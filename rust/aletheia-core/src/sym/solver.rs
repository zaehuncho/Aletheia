//! SMT-LIB solver runner (T09 section 4.4, tier 4; work package T09-P2).
//!
//! A [`Solver`] answers one [`SmtScript`] at a time under [`SolverLimits`].
//! The only implementation is [`ProcessSolver`], a persistent external solver
//! process (Z3 by default; any solver that reads SMT-LIB 2 on standard input
//! works as [`Dialect::Generic`]). The solver is found through
//! [`SolverConfig::from_env`] (`ALETHEIA_SMT_SOLVER`) or an explicit path; no
//! solver is bundled or required, and callers that have none stop at the
//! solver-free tiers.
//!
//! The script is generated text: [`SmtScript::new`] accepts only declarations,
//! definitions, and assertions, in ASCII, without string literals, so a script
//! cannot carry sample strings or paths and cannot issue the protocol commands
//! (`push`, `pop`, `check-sat`, `echo`, `exit`, options) that the runner owns.
//! The printer that turns terms into scripts is T09-M3.
//!
//! Answers are typed. `sat` carries the requested values, parsed as Booleans
//! or bit-vectors of at most 128 bits; callers must re-evaluate every model
//! with [`super::eval`] before reporting a refutation. `unsat` names the
//! solver and version reported by `(get-info :name)` and
//! `(get-info :version)`. Everything else is [`SolverAnswer::Unknown`] with
//! an [`UnknownCause`]: the solver said `unknown`, the query ran out of time,
//! output, or memory, the process failed or printed something outside the
//! protocol, or the request budget was spent. A failed process is killed and
//! the next query starts a new one.
//!
//! Limits (default / hard cap, section 4.13): 2 s / 60 s per query; 512 MiB /
//! 4 GiB of memory; 4 / 64 MiB of query text; 4 / 64 MiB of output per batch
//! of responses; 256 / 10,000 queries and 30 s / 600 s of solver time per
//! request. Out-of-range limits are clamped, never trusted.

pub mod process;
pub mod sexpr;

pub use process::ProcessSolver;
pub use sexpr::{Atom, Reader, Sexpr, SexprError, SexprLimits};

use crate::cancellation::Cancellation;
use serde::{Deserialize, Serialize};
use sexpr::{Lexer, Token};
use std::ffi::OsString;
use std::path::PathBuf;

/// Environment variable naming the solver executable.
pub const SOLVER_ENV: &str = "ALETHEIA_SMT_SOLVER";
/// Deepest nesting a script command may use. The T09-M3 printer binds each
/// shared node with `define-fun`, so real commands stay shallow.
pub const MAX_SCRIPT_DEPTH: usize = 256;
/// Most values one query may request.
pub const MAX_VALUES: usize = 4_096;
/// Longest text of one requested value term.
pub const MAX_VALUE_BYTES: usize = 4_096;
/// Lists a `get-value` reply puts around each echoed term: the reply itself
/// and the term's `(term value)` pair.
const REPLY_NESTING: usize = 2;
/// Nodes a `get-value` reply adds for each term: the `(term value)` pair and
/// the largest value form the runner reads back, `(_ bvN w)`.
const REPLY_NODES_PER_VALUE: usize = 5;
/// Deepest nesting of one requested value term. The solver echoes each term
/// two lists deep in its `get-value` reply, which the runner's reader must
/// accept, so this is the reader's depth limit minus two.
pub const MAX_VALUE_DEPTH: usize = process::READER_LIMITS.max_depth - REPLY_NESTING;
/// Most nodes (atoms plus lists) of all requested value terms together. The
/// whole `get-value` reply is one datum: the reply list, then per term its
/// pair, its echo, and its value; this keeps that within the reader's node
/// limit for [`MAX_VALUES`] terms.
pub const MAX_VALUE_NODES: usize =
    process::READER_LIMITS.max_nodes - 1 - REPLY_NODES_PER_VALUE * MAX_VALUES;

const ALLOWED_COMMANDS: [&str; 6] = [
    "assert",
    "declare-const",
    "declare-fun",
    "declare-sort",
    "define-fun",
    "define-sort",
];

/// Per-query limits. [`SolverLimits::clamped`] brings every field into range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverLimits {
    /// Wall-clock time for one query, in milliseconds (1 to 60,000).
    pub timeout_millis: u32,
    /// Memory of the solver process, in bytes (16 MiB to 4 GiB).
    pub memory_bytes: u64,
    /// Script text of one query, in bytes (1 to 64 MiB).
    pub max_query_bytes: u64,
    /// Output of one batch of responses, in bytes (1 KiB to 64 MiB).
    pub max_output_bytes: u64,
}

impl SolverLimits {
    /// The hard caps.
    pub const HARD: Self = Self {
        timeout_millis: 60_000,
        memory_bytes: 4 << 30,
        max_query_bytes: 64 << 20,
        max_output_bytes: 64 << 20,
    };
    const MIN_MEMORY: u64 = 16 << 20;
    const MIN_OUTPUT: u64 = 1 << 10;

    /// The limits with every field clamped to its range.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            timeout_millis: self.timeout_millis.clamp(1, Self::HARD.timeout_millis),
            memory_bytes: self
                .memory_bytes
                .clamp(Self::MIN_MEMORY, Self::HARD.memory_bytes),
            max_query_bytes: self.max_query_bytes.clamp(1, Self::HARD.max_query_bytes),
            max_output_bytes: self
                .max_output_bytes
                .clamp(Self::MIN_OUTPUT, Self::HARD.max_output_bytes),
        }
    }
}

impl Default for SolverLimits {
    fn default() -> Self {
        Self {
            timeout_millis: 2_000,
            memory_bytes: 512 << 20,
            max_query_bytes: 4 << 20,
            max_output_bytes: 4 << 20,
        }
    }
}

/// Budget of one request (one analysis or CLI run), reset by
/// [`ProcessSolver::begin_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLimits {
    /// Queries per request (1 to 10,000).
    pub max_queries: u32,
    /// Time spent inside [`Solver::check`] per request, in milliseconds
    /// (1 to 600,000).
    pub time_millis: u32,
}

impl RequestLimits {
    /// The hard caps.
    pub const HARD: Self = Self {
        max_queries: 10_000,
        time_millis: 600_000,
    };

    /// The limits with every field clamped to its range.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_queries: self.max_queries.clamp(1, Self::HARD.max_queries),
            time_millis: self.time_millis.clamp(1, Self::HARD.time_millis),
        }
    }
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            max_queries: 256,
            time_millis: 30_000,
        }
    }
}

/// How the runner talks to a solver beyond standard SMT-LIB 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    /// Z3: each query also sends `(set-option :timeout <ms>)`, and the
    /// process gets `-memory:<MiB>`. The runner kills it 500 ms after the
    /// timeout if it has not answered.
    Z3,
    /// Standard commands only. The runner kills the process at the timeout.
    Generic,
}

/// How to start a solver. Starting it is lazy: the first query does it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverConfig {
    /// The executable: a path, or a bare file name searched in the absolute
    /// directories of `PATH` (never the current directory).
    pub program: PathBuf,
    /// Arguments after the program name.
    pub args: Vec<OsString>,
    pub dialect: Dialect,
    /// An SMT-LIB logic such as `QF_BV`, sent once per process.
    pub logic: Option<String>,
    /// Time for the process to start and answer the handshake, in
    /// milliseconds (1 to 60,000; default 10,000).
    pub startup_timeout_millis: u32,
    pub request: RequestLimits,
}

impl SolverConfig {
    /// Default handshake time.
    pub const DEFAULT_STARTUP_MILLIS: u32 = 10_000;
    /// Longest handshake time.
    pub const HARD_STARTUP_MILLIS: u32 = 60_000;

    /// Z3 reading SMT-LIB 2 from standard input (`-in -smt2`).
    pub fn z3(program: impl Into<PathBuf>) -> Self {
        Self::custom(
            program,
            vec![OsString::from("-in"), OsString::from("-smt2")],
            Dialect::Z3,
        )
    }

    /// Any solver started with exactly `args`.
    pub fn custom(program: impl Into<PathBuf>, args: Vec<OsString>, dialect: Dialect) -> Self {
        Self {
            program: program.into(),
            args,
            dialect,
            logic: None,
            startup_timeout_millis: Self::DEFAULT_STARTUP_MILLIS,
            request: RequestLimits::default(),
        }
    }

    /// The Z3 configuration when the file stem is `z3`, otherwise a generic
    /// solver with no arguments.
    pub fn detect(program: impl Into<PathBuf>) -> Self {
        let program = program.into();
        let z3 = program
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem.eq_ignore_ascii_case("z3"));
        if z3 {
            Self::z3(program)
        } else {
            Self::custom(program, Vec::new(), Dialect::Generic)
        }
    }

    /// [`SolverConfig::detect`] on `ALETHEIA_SMT_SOLVER`, or `None` when it
    /// is unset or empty.
    pub fn from_env() -> Option<Self> {
        let program = std::env::var_os(SOLVER_ENV).filter(|value| !value.is_empty())?;
        Some(Self::detect(PathBuf::from(program)))
    }
}

/// A query: declarations, definitions, and assertions, plus the terms whose
/// values a `sat` answer should report.
///
/// The runner wraps the body in `(push 1)` ... `(check-sat)` ...
/// `(pop 1)`, so declarations do not outlive the query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtScript {
    body: String,
    values: Vec<String>,
}

impl SmtScript {
    /// Hard cap on the body text.
    pub const HARD_MAX_BYTES: u64 = SolverLimits::HARD.max_query_bytes;

    /// Validates `body` and `values`; see [`ScriptError`] for what is refused.
    pub fn new(body: impl Into<String>, values: Vec<String>) -> Result<Self, ScriptError> {
        let body = body.into();
        let bytes = body.len() as u64;
        if bytes > Self::HARD_MAX_BYTES {
            return Err(ScriptError::TooLarge {
                bytes,
                limit: Self::HARD_MAX_BYTES,
            });
        }
        validate_commands(body.as_bytes())?;
        if values.len() > MAX_VALUES {
            return Err(ScriptError::TooManyValues {
                count: values.len(),
                limit: MAX_VALUES,
            });
        }
        let mut nodes = 0usize;
        for (index, value) in values.iter().enumerate() {
            let term = validate_term(value.as_bytes())
                .map_err(|detail| ScriptError::Value { index, detail })?;
            nodes = nodes.saturating_add(term);
            if nodes > MAX_VALUE_NODES {
                return Err(ScriptError::Value {
                    index,
                    detail: format!(
                        "the terms so far have {nodes} nodes; the limit is {MAX_VALUE_NODES}"
                    ),
                });
            }
        }
        Ok(Self { body, values })
    }

    pub fn body(&self) -> &str {
        &self.body
    }

    pub fn values(&self) -> &[String] {
        &self.values
    }

    /// Bytes counted against [`SolverLimits::max_query_bytes`].
    pub fn text_len(&self) -> u64 {
        let values: usize = self.values.iter().map(|value| value.len() + 1).sum();
        (self.body.len() + values) as u64
    }
}

/// Why [`SmtScript::new`] refused a script.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScriptError {
    #[error("script is {bytes} bytes; the hard cap is {limit}")]
    TooLarge { bytes: u64, limit: u64 },
    #[error("script syntax: {0}")]
    Syntax(#[from] SexprError),
    #[error("string literal at offset {offset}; scripts are generated text without strings")]
    StringLiteral { offset: usize },
    #[error("atom outside a command at offset {offset}")]
    TopLevelAtom { offset: usize },
    #[error(
        "command at offset {offset} is not allowed; scripts may only declare, define, and assert"
    )]
    Command { offset: usize },
    #[error("script nesting exceeds {limit} levels")]
    TooDeep { limit: usize },
    #[error("script ends inside a command")]
    Unterminated,
    #[error("{count} values requested; the limit is {limit}")]
    TooManyValues { count: usize, limit: usize },
    #[error("value {index}: {detail}")]
    Value { index: usize, detail: String },
}

/// The solver's self-description from `(get-info :name)` and
/// `(get-info :version)`, as printable ASCII of at most 64 characters each;
/// `unknown` when the solver did not say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverIdentity {
    pub name: String,
    pub version: String,
}

/// A value from a `get-value` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sort", rename_all = "snake_case")]
pub enum SmtValue {
    Bool {
        value: bool,
    },
    /// A bit-vector of 1 to 128 bits.
    BitVec {
        width: u8,
        #[serde(with = "crate::sym::hex128")]
        value: u128,
    },
}

impl SmtValue {
    /// Reads `true`, `false`, `#x...`, `#b...`, or `(_ bvN W)`. Wider than 128
    /// bits, or any other form, gives `None`.
    pub fn from_sexpr(value: &Sexpr) -> Option<Self> {
        match value {
            Sexpr::Atom(Atom::Symbol(symbol)) => match symbol.as_str() {
                "true" => Some(Self::Bool { value: true }),
                "false" => Some(Self::Bool { value: false }),
                _ => None,
            },
            Sexpr::Atom(Atom::Hex(digits)) => {
                let width = digits.len().checked_mul(4)?;
                let width = u8::try_from(width).ok().filter(|width| *width <= 128)?;
                let value = u128::from_str_radix(digits, 16).ok()?;
                Some(Self::BitVec { width, value })
            }
            Sexpr::Atom(Atom::Binary(digits)) => {
                let width = u8::try_from(digits.len())
                    .ok()
                    .filter(|width| *width <= 128)?;
                let value = u128::from_str_radix(digits, 2).ok()?;
                Some(Self::BitVec { width, value })
            }
            Sexpr::List(items) => match items.as_slice() {
                [
                    Sexpr::Atom(Atom::Symbol(underscore)),
                    Sexpr::Atom(Atom::Symbol(literal)),
                    Sexpr::Atom(Atom::Numeral(width)),
                ] if underscore == "_" => {
                    let digits = literal.strip_prefix("bv")?;
                    if digits.is_empty()
                        || digits.len() > 39
                        || !digits.bytes().all(|byte| byte.is_ascii_digit())
                        || (digits.len() > 1 && digits.starts_with('0'))
                    {
                        return None;
                    }
                    let value: u128 = digits.parse().ok()?;
                    let width: u8 = width
                        .parse()
                        .ok()
                        .filter(|width| (1..=128).contains(width))?;
                    if width < 128 && value >> width != 0 {
                        return None;
                    }
                    Some(Self::BitVec { width, value })
                }
                _ => None,
            },
            _ => None,
        }
    }
}

/// One requested term and its value. `term` is the text the caller asked
/// for, not the solver's echo of it; values are matched by position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelValue {
    pub term: String,
    pub value: SmtValue,
}

/// The answer to one query. `millis` is the time spent in the call,
/// including a process start when one was needed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum SolverAnswer {
    /// Satisfiable. The model is not yet confirmed: re-evaluate it.
    Sat {
        model: Vec<ModelValue>,
        solver: SolverIdentity,
        millis: u32,
    },
    /// Unsatisfiable, as reported by `solver`.
    Unsat {
        solver: SolverIdentity,
        millis: u32,
    },
    Unknown {
        cause: UnknownCause,
        millis: u32,
    },
}

/// Why a query has no `sat` or `unsat` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnknownCause {
    /// The solver answered `unknown`; `reason` is its `:reason-unknown`.
    SolverUnknown { reason: Option<String> },
    /// No answer within the query's wall-clock limit; the process was killed.
    Timeout { limit_millis: u32 },
    /// A batch of responses exceeded the output cap; the process was killed.
    OutputLimit { limit_bytes: u64 },
    /// The process failed after its peak committed memory came within 1/16 of
    /// its job limit (Windows job accounting).
    MemoryLimit { limit_bytes: u64, peak_bytes: u64 },
    /// The process exited or crashed. `stderr_prefix` is sanitized and at most
    /// 256 characters.
    Failed {
        exit_code: Option<i64>,
        stderr_prefix: String,
    },
    /// Output outside the expected grammar or protocol; the process was
    /// killed.
    Protocol { detail: String },
    /// The solver reported `(error ...)`; the process was replaced.
    SolverError { message: String },
    /// The solver could not be started or did not complete its handshake.
    Unavailable { detail: String },
    /// The script exceeds this query's text limit; nothing was sent.
    QueryTooLarge { bytes: u64, limit_bytes: u64 },
    /// The request budget is spent; nothing was sent.
    Budget { which: SolverBudget },
    /// The caller cancelled; the process was killed.
    Cancelled,
}

/// Which request budget ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SolverBudget {
    Queries,
    RequestTime,
}

/// A decision procedure for SMT-LIB scripts.
pub trait Solver {
    /// Checks `script` under `limits`.
    fn check(&mut self, script: &SmtScript, limits: &SolverLimits) -> SolverAnswer {
        self.check_cancellable(script, limits, Cancellation::NEVER)
    }

    /// Checks `script`, polling `cancel` at least every 50 ms.
    fn check_cancellable(
        &mut self,
        script: &SmtScript,
        limits: &SolverLimits,
        cancel: Cancellation<'_>,
    ) -> SolverAnswer;
}

fn validate_commands(text: &[u8]) -> Result<(), ScriptError> {
    let mut lexer = Lexer::new(text);
    let mut depth = 0usize;
    let mut expect_head = false;
    while let Some((offset, token)) = lexer.next_token()? {
        match token {
            Token::Open => {
                if expect_head {
                    return Err(ScriptError::Command { offset });
                }
                expect_head = depth == 0;
                depth += 1;
                if depth > MAX_SCRIPT_DEPTH {
                    return Err(ScriptError::TooDeep {
                        limit: MAX_SCRIPT_DEPTH,
                    });
                }
            }
            Token::Close => {
                if expect_head {
                    return Err(ScriptError::Command { offset });
                }
                depth = depth
                    .checked_sub(1)
                    .ok_or(ScriptError::Syntax(SexprError::Unbalanced { offset }))?;
            }
            Token::Atom(atom) => {
                if matches!(atom, Atom::String(_)) {
                    return Err(ScriptError::StringLiteral { offset });
                }
                if depth == 0 {
                    return Err(ScriptError::TopLevelAtom { offset });
                }
                if expect_head {
                    expect_head = false;
                    let allowed = matches!(&atom, Atom::Symbol(head) if ALLOWED_COMMANDS.contains(&head.as_str()));
                    if !allowed {
                        return Err(ScriptError::Command { offset });
                    }
                }
            }
        }
    }
    if depth != 0 {
        return Err(ScriptError::Unterminated);
    }
    Ok(())
}

/// Checks one value term and returns its node count (atoms plus lists).
fn validate_term(text: &[u8]) -> Result<usize, String> {
    if text.len() > MAX_VALUE_BYTES {
        return Err(format!(
            "{} bytes; the limit is {MAX_VALUE_BYTES}",
            text.len()
        ));
    }
    let mut lexer = Lexer::new(text);
    let mut depth = 0usize;
    let mut data = 0usize;
    let mut nodes = 0usize;
    while let Some((offset, token)) = lexer.next_token().map_err(|error| error.to_string())? {
        if depth == 0 && data == 1 {
            return Err(format!("more than one term (offset {offset})"));
        }
        if !matches!(token, Token::Close) {
            nodes += 1;
        }
        match token {
            Token::Open => {
                depth += 1;
                if depth > MAX_VALUE_DEPTH {
                    return Err(format!("nesting exceeds {MAX_VALUE_DEPTH} levels"));
                }
            }
            Token::Close => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| format!("unbalanced ')' at offset {offset}"))?;
                if depth == 0 {
                    data += 1;
                }
            }
            Token::Atom(Atom::String(_)) => {
                return Err(format!("string literal at offset {offset}"));
            }
            Token::Atom(_) => {
                if depth == 0 {
                    data += 1;
                }
            }
        }
    }
    if depth != 0 {
        return Err("unterminated term".to_owned());
    }
    if data == 0 {
        return Err("empty term".to_owned());
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(body: &str) -> Result<SmtScript, ScriptError> {
        SmtScript::new(body, Vec::new())
    }

    #[test]
    fn scripts_accept_only_declarations_definitions_and_assertions() {
        let body = "; generated\n(declare-const |v0| (_ BitVec 8))\n\
                    (declare-fun f ((_ BitVec 8)) (_ BitVec 8))\n\
                    (define-fun |v1| () (_ BitVec 8) (bvadd |v0| #x01))\n\
                    (assert (! (= |v1| #b00000000) :named a0))";
        let accepted = SmtScript::new(body, vec!["|v0|".into(), "(f |v0|)".into()]).unwrap();
        assert_eq!(accepted.values().len(), 2);
        assert_eq!(accepted.text_len(), (body.len() + 5 + 9) as u64);

        for refused in [
            "(check-sat)",
            "(push 1)",
            "(pop 1)",
            "(exit)",
            "(reset)",
            "(set-option :timeout 1)",
            "(get-value (x))",
            "(assert true) (echo sync)",
            "(|push| 1)",
            "((assert true))",
            "()",
        ] {
            assert!(
                matches!(script(refused), Err(ScriptError::Command { .. })),
                "{refused}"
            );
        }
        assert!(matches!(
            script("(assert (= x \"s1\"))"),
            Err(ScriptError::StringLiteral { offset: 13 })
        ));
        assert!(matches!(
            script("assert"),
            Err(ScriptError::TopLevelAtom { offset: 0 })
        ));
        assert!(matches!(
            script("(assert true"),
            Err(ScriptError::Unterminated)
        ));
        assert!(matches!(
            script("(assert true))"),
            Err(ScriptError::Syntax(SexprError::Unbalanced { offset: 13 }))
        ));
        assert!(matches!(
            script("(assert caf\u{e9})"),
            Err(ScriptError::Syntax(SexprError::InvalidByte { .. }))
        ));
        assert!(matches!(
            script("(assert\x0ctrue)"),
            Err(ScriptError::Syntax(SexprError::InvalidByte {
                offset: 7,
                ..
            }))
        ));
    }

    #[test]
    fn script_nesting_and_value_limits_are_exact() {
        let nested = |depth: usize| {
            format!(
                "(assert {}true{})",
                "(not ".repeat(depth - 1),
                ")".repeat(depth - 1)
            )
        };
        assert!(script(&nested(MAX_SCRIPT_DEPTH)).is_ok());
        assert!(matches!(
            script(&nested(MAX_SCRIPT_DEPTH + 1)),
            Err(ScriptError::TooDeep { .. })
        ));

        let value = |text: &str| SmtScript::new("", vec![text.to_owned()]);
        assert!(value("x").is_ok());
        let deep = |depth: usize| format!("{}x{}", "(f ".repeat(depth), ")".repeat(depth));
        assert!(value(&deep(MAX_VALUE_DEPTH)).is_ok());
        for bad in ["", "x y", "(f x) y", "(f x", "f)", "\"x\""] {
            assert!(
                matches!(value(bad), Err(ScriptError::Value { index: 0, .. })),
                "{bad:?}"
            );
        }
        assert!(value(&deep(MAX_VALUE_DEPTH + 1)).is_err());
        assert!(value(&"x".repeat(MAX_VALUE_BYTES)).is_ok());
        assert!(value(&"x".repeat(MAX_VALUE_BYTES + 1)).is_err());
        assert!(matches!(
            SmtScript::new("", vec!["x".to_owned(); MAX_VALUES + 1]),
            Err(ScriptError::TooManyValues { .. })
        ));
    }

    /// The `get-value` reply a solver gives for `values`, echoing each term
    /// with the largest value form the runner reads back.
    fn reply(values: &[String]) -> String {
        let pairs: Vec<String> = values
            .iter()
            .map(|value| format!("({value} (_ bv255 8))"))
            .collect();
        format!("({})", pairs.join(" "))
    }

    fn reads(values: &[String]) -> Result<Sexpr, SexprError> {
        sexpr::parse(reply(values).as_bytes(), &process::READER_LIMITS)
    }

    /// A term of exactly `nodes` nodes (at least 2): `(f x x ...)`.
    fn wide(nodes: usize) -> String {
        format!("(f{})", " x".repeat(nodes - 2))
    }

    #[test]
    fn every_accepted_value_fits_the_reply_that_echoes_it() {
        let deep = |depth: usize| format!("{}x{}", "(f ".repeat(depth), ")".repeat(depth));
        let deepest = vec![deep(MAX_VALUE_DEPTH)];
        assert!(SmtScript::new("", deepest.clone()).is_ok());
        assert!(reads(&deepest).is_ok());
        // One level deeper is refused, and its reply would not read.
        let deeper = vec![deep(MAX_VALUE_DEPTH + 1)];
        assert!(SmtScript::new("", deeper.clone()).is_err());
        assert!(matches!(reads(&deeper), Err(SexprError::TooDeep { .. })));

        // The most values, together exactly at the node limit: the reply is
        // exactly at the reader's node limit.
        let per_value = MAX_VALUE_NODES / MAX_VALUES + 1;
        let short = per_value * MAX_VALUES - MAX_VALUE_NODES;
        let mut values = vec![wide(per_value); MAX_VALUES - short];
        values.extend(vec![wide(per_value - 1); short]);
        assert!(values.iter().all(|value| value.len() <= MAX_VALUE_BYTES));
        assert!(SmtScript::new("", values.clone()).is_ok());
        assert!(reads(&values).is_ok());
        // One node more is refused at the value that crosses the limit, and
        // its reply would not read.
        let last = values.len() - 1;
        values[last] = wide(per_value);
        assert_eq!(
            SmtScript::new("", values.clone()),
            Err(ScriptError::Value {
                index: last,
                detail: format!(
                    "the terms so far have {} nodes; the limit is {MAX_VALUE_NODES}",
                    MAX_VALUE_NODES + 1
                ),
            })
        );
        assert!(matches!(
            reads(&values),
            Err(SexprError::TooManyNodes { .. })
        ));
        // Fewer, larger terms hit the same total.
        let big = vec![wide(MAX_VALUE_BYTES / 2); MAX_VALUE_NODES / (MAX_VALUE_BYTES / 2) + 1];
        assert!(big.iter().all(|value| value.len() <= MAX_VALUE_BYTES));
        assert!(matches!(
            SmtScript::new("", big),
            Err(ScriptError::Value { .. })
        ));
    }

    #[test]
    fn values_are_read_exactly() {
        let read = |text: &str| {
            SmtValue::from_sexpr(&sexpr::parse(text.as_bytes(), &SexprLimits::default()).unwrap())
        };
        assert_eq!(read("true"), Some(SmtValue::Bool { value: true }));
        assert_eq!(read("false"), Some(SmtValue::Bool { value: false }));
        assert_eq!(
            read("#x2a"),
            Some(SmtValue::BitVec {
                width: 8,
                value: 42
            })
        );
        assert_eq!(read("#b101"), Some(SmtValue::BitVec { width: 3, value: 5 }));
        assert_eq!(
            read(&format!("#x{}", "f".repeat(32))),
            Some(SmtValue::BitVec {
                width: 128,
                value: u128::MAX
            })
        );
        assert_eq!(read(&format!("#x{}", "0".repeat(33))), None);
        assert_eq!(read(&format!("#b{}", "1".repeat(129))), None);
        assert_eq!(
            read("(_ bv255 8)"),
            Some(SmtValue::BitVec {
                width: 8,
                value: 255
            })
        );
        assert_eq!(
            read(&format!("(_ bv{} 128)", u128::MAX)),
            Some(SmtValue::BitVec {
                width: 128,
                value: u128::MAX
            })
        );
        for bad in [
            "(_ bv256 8)",
            "(_ bv1 0)",
            "(_ bv1 129)",
            "(_ bv01 8)",
            "(_ bv 8)",
            "(_ bvx 8)",
            "(_ bv1 8 9)",
            "(- 1)",
            "1",
            "maybe",
            "\"true\"",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }

    #[test]
    fn limits_are_clamped() {
        let zero = SolverLimits {
            timeout_millis: 0,
            memory_bytes: 0,
            max_query_bytes: 0,
            max_output_bytes: 0,
        }
        .clamped();
        assert_eq!(zero.timeout_millis, 1);
        assert_eq!(zero.memory_bytes, 16 << 20);
        assert_eq!(zero.max_query_bytes, 1);
        assert_eq!(zero.max_output_bytes, 1 << 10);
        let huge = SolverLimits {
            timeout_millis: u32::MAX,
            memory_bytes: u64::MAX,
            max_query_bytes: u64::MAX,
            max_output_bytes: u64::MAX,
        };
        assert_eq!(huge.clamped(), SolverLimits::HARD);
        assert_eq!(SolverLimits::default().clamped(), SolverLimits::default());
        let request = RequestLimits {
            max_queries: 0,
            time_millis: u32::MAX,
        }
        .clamped();
        assert_eq!(request.max_queries, 1);
        assert_eq!(request.time_millis, 600_000);
    }

    #[test]
    fn solver_configs_are_detected_from_the_file_name() {
        let z3 = SolverConfig::detect("C:/tools/Z3.EXE");
        assert_eq!(z3.dialect, Dialect::Z3);
        assert_eq!(z3.args, ["-in", "-smt2"]);
        let other = SolverConfig::detect("/opt/cvc5");
        assert_eq!(other.dialect, Dialect::Generic);
        assert!(other.args.is_empty());
    }

    #[test]
    fn answers_serialize_with_hex_values() {
        let answer = SolverAnswer::Sat {
            model: vec![ModelValue {
                term: "|v0|".into(),
                value: SmtValue::BitVec {
                    width: 128,
                    value: u128::MAX,
                },
            }],
            solver: SolverIdentity {
                name: "Z3".into(),
                version: "4.13.4".into(),
            },
            millis: 3,
        };
        let json = serde_json::to_value(&answer).unwrap();
        assert_eq!(json["answer"], "sat");
        assert_eq!(json["model"][0]["value"]["sort"], "bit_vec");
        assert_eq!(
            json["model"][0]["value"]["value"],
            "0xffffffffffffffffffffffffffffffff"
        );
        let back: SolverAnswer = serde_json::from_value(json).unwrap();
        assert_eq!(back, answer);
        let unknown = SolverAnswer::Unknown {
            cause: UnknownCause::Budget {
                which: SolverBudget::Queries,
            },
            millis: 0,
        };
        let json = serde_json::to_value(&unknown).unwrap();
        assert_eq!(json["cause"]["kind"], "budget");
        assert_eq!(json["cause"]["which"], "queries");
    }
}
