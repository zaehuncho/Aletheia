//! Persistent SMT-LIB solver process under job limits (T09-P2).
//!
//! [`ProcessSolver`] keeps one solver process across queries. A query is two
//! batches of commands:
//!
//! 1. `[(set-option :timeout <ms>)] (push 1) <script> (check-sat)`;
//! 2. `[(get-value (...)) | (get-info :reason-unknown)] (pop 1)`.
//!
//! Every batch, and the start-up handshake
//! (`:print-success false`, `:produce-models true`, an optional logic,
//! `(get-info :name)`, `(get-info :version)`), ends with `(echo "s<n>")`
//! using a fresh `n`. Responses are read up to that sentinel (quoted or not),
//! so a missing, extra, or late response is detected rather than shifting the
//! answers of later queries. `success` and `unsupported` are ignored.
//!
//! Limits are enforced by the runner, never trusted to the solver:
//! - wall clock: the process is killed at the query timeout (500 ms later for
//!   Z3, which is also told the timeout and normally answers `unknown`);
//! - output: at most `max_output_bytes` per batch, read through the bounded
//!   [`super::sexpr::Reader`] ([`READER_LIMITS`]: depth 64, 262,144 nodes per
//!   response, 64 MiB pending); an output fault reports the cap that fired;
//! - memory: on Windows the process runs in its own job object (one active
//!   process, kill on job close, die on unhandled exception, a per-process
//!   commit limit), attached before its first instruction with
//!   `PROC_THREAD_ATTRIBUTE_JOB_LIST` and `CREATE_SUSPENDED` and verified with
//!   `IsProcessInJob` before `ResumeThread`: the approach of the desktop
//!   static worker's `job` and `launch`, without the AppContainer. Elsewhere
//!   Z3 gets its own `-memory:` option and other solvers only the wall clock.
//! - per request: [`super::RequestLimits`].
//!
//! Any fault (timeout, output cap, exit, unparseable or unexpected output, a
//! solver `(error ...)`, cancellation) kills the process, and the next query
//! starts a new one. Waits poll every 50 ms for cancellation and process exit,
//! and do not depend on end-of-file, so a pipe handle that leaked into an
//! unrelated child cannot stall the runner. The child gets only its three
//! standard handles, an environment of `SYSTEMROOT`, `TEMP`, and `TMP`
//! (Windows) or `TMPDIR` (elsewhere), and on Windows `System32` as its
//! working directory. Standard input is written by a separate thread, so a
//! solver that stops reading cannot block the caller.

use super::sexpr::{Atom, Reader, Sexpr, SexprError, SexprLimits};
use super::{
    Dialect, ModelValue, SmtScript, SmtValue, Solver, SolverAnswer, SolverBudget, SolverConfig,
    SolverIdentity, SolverLimits, UnknownCause,
};
use crate::cancellation::Cancellation;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Limits of the reader that frames solver output. [`super::MAX_VALUE_DEPTH`]
/// and [`super::MAX_VALUE_NODES`] are derived from them, so every value term a
/// script may request fits in the `get-value` reply that echoes it.
pub(super) const READER_LIMITS: SexprLimits = SexprLimits {
    max_depth: super::sexpr::DEFAULT_MAX_DEPTH,
    max_bytes: SolverLimits::HARD.max_output_bytes as usize,
    max_nodes: super::sexpr::DEFAULT_MAX_NODES,
};

/// How often waits check for cancellation and process exit.
const POLL: Duration = Duration::from_millis(50);
/// Extra time Z3 gets after its own timeout before it is killed.
const Z3_GRACE: Duration = Duration::from_millis(500);
/// How long to wait for an exit code after the output closes.
const EXIT_WAIT: Duration = Duration::from_millis(500);
/// How long to wait for the rest of standard error after an exit.
const STDERR_WAIT: Duration = Duration::from_millis(200);
/// Output allowed for the handshake.
const HANDSHAKE_OUTPUT: u64 = 64 << 10;
/// Responses allowed in one batch before the sentinel.
const MAX_RESPONSES: usize = 16;
/// Standard-output bytes buffered before the reading thread waits.
const INBOX_CAP: usize = 1 << 20;
/// Standard-error bytes kept.
const STDERR_KEEP: usize = 4 << 10;
/// Characters kept from standard error, error messages, and reasons.
const TEXT_KEEP: usize = 256;
/// Characters kept from the solver's name and version.
const IDENTITY_KEEP: usize = 64;
const READ_CHUNK: usize = 64 << 10;

/// A persistent solver process; see the module documentation.
pub struct ProcessSolver {
    config: SolverConfig,
    session: Option<Session>,
    starts: u32,
    queries: u32,
    request_time: Duration,
    tag: u64,
}

impl ProcessSolver {
    /// A runner for `config`. No process starts until the first query.
    pub fn new(config: SolverConfig) -> Self {
        Self {
            config,
            session: None,
            starts: 0,
            queries: 0,
            request_time: Duration::ZERO,
            tag: 0,
        }
    }

    pub fn config(&self) -> &SolverConfig {
        &self.config
    }

    /// The running solver's identity, if a process is running.
    pub fn identity(&self) -> Option<&SolverIdentity> {
        self.session.as_ref().map(|session| &session.identity)
    }

    pub fn is_running(&self) -> bool {
        self.session.is_some()
    }

    /// Processes started so far, counting restarts.
    pub fn starts(&self) -> u32 {
        self.starts
    }

    /// Queries counted against the current request.
    pub fn queries(&self) -> u32 {
        self.queries
    }

    /// Starts a new request budget; the process keeps running.
    pub fn begin_request(&mut self) {
        self.queries = 0;
        self.request_time = Duration::ZERO;
    }

    /// Starts the process now, if it is not running with `limits.memory_bytes`.
    pub fn ensure_started(
        &mut self,
        limits: &SolverLimits,
    ) -> Result<&SolverIdentity, UnknownCause> {
        let limits = limits.clamped();
        self.prepare(limits.memory_bytes, Cancellation::NEVER)?;
        self.identity()
            .ok_or_else(|| unavailable("the solver is not running"))
    }

    /// Kills the process, if any.
    pub fn stop(&mut self) {
        self.session = None;
    }

    fn next_tag(&mut self) -> u64 {
        self.tag += 1;
        self.tag
    }

    fn prepare(&mut self, memory_bytes: u64, cancel: Cancellation<'_>) -> Result<(), UnknownCause> {
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.memory_bytes != memory_bytes)
        {
            self.stop();
        }
        if self.session.is_none() {
            self.start(memory_bytes, cancel)?;
        }
        Ok(())
    }

    fn start(&mut self, memory_bytes: u64, cancel: Cancellation<'_>) -> Result<(), UnknownCause> {
        let program = resolve_program(&self.config.program)
            .map_err(|error| unavailable(&format!("solver executable not found: {error}")))?;
        let mut args = self.config.args.clone();
        if self.config.dialect == Dialect::Z3 {
            args.push(OsString::from(format!("-memory:{}", memory_bytes >> 20)));
        }
        let mut handshake =
            String::from("(set-option :print-success false)\n(set-option :produce-models true)\n");
        if let Some(logic) = &self.config.logic {
            let valid = !logic.is_empty()
                && logic.len() <= 32
                && logic
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte == b'_');
            if !valid {
                return Err(unavailable(
                    "the configured logic is not an SMT-LIB logic name",
                ));
            }
            let _ = writeln!(handshake, "(set-logic {logic})");
        }
        handshake.push_str("(get-info :name)\n(get-info :version)\n");

        let spawned = platform::spawn(&program, &args, memory_bytes)
            .map_err(|error| unavailable(&format!("could not start the solver: {error}")))?;
        self.starts += 1;
        let mut session = Session::new(spawned, memory_bytes)
            .map_err(|error| unavailable(&format!("could not start the solver: {error}")))?;
        let startup = Duration::from_millis(u64::from(
            self.config
                .startup_timeout_millis
                .clamp(1, SolverConfig::HARD_STARTUP_MILLIS),
        ));
        let tag = self.next_tag();
        let responses = match session.exchange(
            handshake,
            tag,
            Instant::now() + startup,
            cancel,
            HANDSHAKE_OUTPUT,
        ) {
            Ok(responses) => responses,
            Err(Fault::Cancelled) => return Err(UnknownCause::Cancelled),
            Err(fault) => {
                let cause = session.describe(fault, startup);
                return Err(unavailable(&format!(
                    "solver handshake failed: {}",
                    describe_cause(&cause)
                )));
            }
        };
        let mut name = None;
        let mut version = None;
        for response in responses.iter().filter(|response| !ignorable(response)) {
            if let Some(message) = error_message(response) {
                return Err(unavailable(&format!(
                    "solver handshake failed: solver error: {message}"
                )));
            }
            match info(response) {
                Some(("name", value)) if name.is_none() => name = Some(value),
                Some(("version", value)) if version.is_none() => version = Some(value),
                _ => {
                    return Err(unavailable(&format!(
                        "solver handshake failed: unexpected response {}",
                        response.summary(80)
                    )));
                }
            }
        }
        session.identity = SolverIdentity {
            name: name.map_or_else(
                || "unknown".to_owned(),
                |text| sanitize(&text, IDENTITY_KEEP),
            ),
            version: version.map_or_else(
                || "unknown".to_owned(),
                |text| sanitize(&text, IDENTITY_KEEP),
            ),
        };
        self.session = Some(session);
        Ok(())
    }

    /// Sends one batch, killing the process on any fault.
    fn exchange(
        &mut self,
        commands: String,
        deadline: Instant,
        span: Duration,
        cancel: Cancellation<'_>,
        max_output: u64,
    ) -> Result<Vec<Sexpr>, UnknownCause> {
        let tag = self.next_tag();
        let Some(session) = self.session.as_mut() else {
            return Err(unavailable("the solver is not running"));
        };
        match session.exchange(commands, tag, deadline, cancel, max_output) {
            Ok(responses) => Ok(responses),
            Err(fault) => {
                let cause = session.describe(fault, span);
                self.stop();
                Err(cause)
            }
        }
    }

    /// Stops the process and returns `cause`.
    fn abandon(&mut self, cause: UnknownCause) -> UnknownCause {
        self.stop();
        cause
    }

    fn query(
        &mut self,
        script: &SmtScript,
        limits: &SolverLimits,
        remaining: Duration,
        cancel: Cancellation<'_>,
    ) -> Result<Answer, UnknownCause> {
        self.prepare(limits.memory_bytes, cancel)?;
        let timeout = Duration::from_millis(u64::from(limits.timeout_millis));
        let span = match self.config.dialect {
            Dialect::Z3 => timeout + Z3_GRACE,
            Dialect::Generic => timeout,
        }
        .min(remaining);
        let deadline = Instant::now() + span;

        let mut first = String::with_capacity(script.body().len() + 96);
        if self.config.dialect == Dialect::Z3 {
            let _ = writeln!(first, "(set-option :timeout {})", limits.timeout_millis);
        }
        first.push_str("(push 1)\n");
        first.push_str(script.body());
        first.push_str("\n(check-sat)\n");
        let responses = self.exchange(first, deadline, span, cancel, limits.max_output_bytes)?;
        let verdict = match check_verdict(&responses) {
            Ok(verdict) => verdict,
            Err(cause) => return Err(self.abandon(cause)),
        };

        let mut second = String::new();
        match verdict {
            Verdict::Sat if !script.values().is_empty() => {
                second.push_str("(get-value (");
                second.push_str(&script.values().join(" "));
                second.push_str("))\n");
            }
            Verdict::Unknown => second.push_str("(get-info :reason-unknown)\n"),
            Verdict::Sat | Verdict::Unsat => {}
        }
        second.push_str("(pop 1)\n");
        let responses = self.exchange(second, deadline, span, cancel, limits.max_output_bytes)?;
        let responses: Vec<&Sexpr> = responses
            .iter()
            .filter(|response| !ignorable(response))
            .collect();
        if let Some(message) = responses
            .iter()
            .find_map(|response| error_message(response))
        {
            return Err(self.abandon(UnknownCause::SolverError { message }));
        }
        let answer = match verdict {
            Verdict::Unsat if responses.is_empty() => Ok(Answer::Unsat),
            Verdict::Sat if script.values().is_empty() => match responses.first() {
                None => Ok(Answer::Sat(Vec::new())),
                Some(response) => Err(unexpected(response)),
            },
            Verdict::Sat => read_model(&responses, script.values()).map(Answer::Sat),
            Verdict::Unknown => match responses.as_slice() {
                [] => Ok(Answer::Unknown(None)),
                [response] => match info(response) {
                    Some(("reason-unknown", reason)) => {
                        Ok(Answer::Unknown(Some(sanitize(&reason, TEXT_KEEP))))
                    }
                    _ => Err(unexpected(response)),
                },
                [_, extra, ..] => Err(unexpected(extra)),
            },
            Verdict::Unsat => Err(unexpected(responses[0])),
        };
        answer.map_err(|cause| self.abandon(cause))
    }
}

impl Solver for ProcessSolver {
    fn check_cancellable(
        &mut self,
        script: &SmtScript,
        limits: &SolverLimits,
        cancel: Cancellation<'_>,
    ) -> SolverAnswer {
        let started = Instant::now();
        let limits = limits.clamped();
        let request = self.config.request.clamped();
        let unknown = |cause| SolverAnswer::Unknown { cause, millis: 0 };
        if self.queries >= request.max_queries {
            return unknown(UnknownCause::Budget {
                which: SolverBudget::Queries,
            });
        }
        let budget = Duration::from_millis(u64::from(request.time_millis));
        if self.request_time >= budget {
            return unknown(UnknownCause::Budget {
                which: SolverBudget::RequestTime,
            });
        }
        let bytes = script.text_len();
        if bytes > limits.max_query_bytes {
            return unknown(UnknownCause::QueryTooLarge {
                bytes,
                limit_bytes: limits.max_query_bytes,
            });
        }
        if cancel.check().is_err() {
            return unknown(UnknownCause::Cancelled);
        }
        self.queries += 1;
        let outcome = self.query(script, &limits, budget - self.request_time, cancel);
        let elapsed = started.elapsed();
        self.request_time += elapsed;
        let millis = u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX);
        let solver = || {
            self.identity().cloned().unwrap_or_else(|| SolverIdentity {
                name: "unknown".to_owned(),
                version: "unknown".to_owned(),
            })
        };
        match outcome {
            Ok(Answer::Sat(model)) => SolverAnswer::Sat {
                model,
                solver: solver(),
                millis,
            },
            Ok(Answer::Unsat) => SolverAnswer::Unsat {
                solver: solver(),
                millis,
            },
            Ok(Answer::Unknown(reason)) => SolverAnswer::Unknown {
                cause: UnknownCause::SolverUnknown { reason },
                millis,
            },
            Err(cause) => SolverAnswer::Unknown { cause, millis },
        }
    }
}

impl Drop for ProcessSolver {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Sat,
    Unsat,
    Unknown,
}

enum Answer {
    Sat(Vec<ModelValue>),
    Unsat,
    Unknown(Option<String>),
}

/// A session failure, before it is described with its limits.
#[derive(Debug)]
enum Fault {
    Timeout,
    /// More output than `limit_bytes`: the batch's `max_output_bytes`, or the
    /// reader's pending-byte limit when that fired first.
    Output {
        limit_bytes: u64,
    },
    Exited,
    Protocol(String),
    Cancelled,
}

fn unavailable(detail: &str) -> UnknownCause {
    UnknownCause::Unavailable {
        detail: sanitize(detail, TEXT_KEEP),
    }
}

fn unexpected(response: &Sexpr) -> UnknownCause {
    UnknownCause::Protocol {
        detail: format!("unexpected response {}", response.summary(80)),
    }
}

fn describe_cause(cause: &UnknownCause) -> String {
    match cause {
        UnknownCause::Timeout { limit_millis } => format!("no answer within {limit_millis} ms"),
        UnknownCause::OutputLimit { limit_bytes } => {
            format!("more than {limit_bytes} bytes of output")
        }
        UnknownCause::MemoryLimit { limit_bytes, .. } => {
            format!("memory limit of {limit_bytes} bytes reached")
        }
        UnknownCause::Failed {
            exit_code,
            stderr_prefix,
        } => match exit_code {
            Some(code) => format!("exited with code {code:#x}: {stderr_prefix}"),
            None => format!("exited: {stderr_prefix}"),
        },
        UnknownCause::Protocol { detail } => detail.clone(),
        other => format!("{other:?}"),
    }
}

fn sexpr_fault(error: SexprError) -> Fault {
    match error {
        SexprError::TooLarge { limit } => Fault::Output {
            limit_bytes: u64::try_from(limit).unwrap_or(u64::MAX),
        },
        other => Fault::Protocol(format!("unparseable solver output: {other}")),
    }
}

/// `success` and `unsupported` carry no answer.
fn ignorable(response: &Sexpr) -> bool {
    matches!(response.as_symbol(), Some("success" | "unsupported"))
}

/// The message of `(error "...")`.
fn error_message(response: &Sexpr) -> Option<String> {
    let Sexpr::List(items) = response else {
        return None;
    };
    match items.as_slice() {
        [Sexpr::Atom(Atom::Symbol(head)), rest @ ..] if head == "error" => {
            let message = match rest {
                [Sexpr::Atom(Atom::String(text) | Atom::Symbol(text))] => text.clone(),
                _ => response.summary(TEXT_KEEP),
            };
            Some(sanitize(&message, TEXT_KEEP))
        }
        _ => None,
    }
}

/// `(:keyword value)` with a string or symbol value.
fn info(response: &Sexpr) -> Option<(&str, String)> {
    let Sexpr::List(items) = response else {
        return None;
    };
    match items.as_slice() {
        [
            Sexpr::Atom(Atom::Keyword(key)),
            Sexpr::Atom(Atom::String(value) | Atom::Symbol(value)),
        ] => Some((key.as_str(), value.clone())),
        [Sexpr::Atom(Atom::Keyword(key)), value] => Some((key.as_str(), value.summary(TEXT_KEEP))),
        _ => None,
    }
}

fn is_sentinel(response: &Sexpr, tag: &str) -> bool {
    matches!(response, Sexpr::Atom(Atom::Symbol(text) | Atom::String(text)) if text == tag)
}

fn check_verdict(responses: &[Sexpr]) -> Result<Verdict, UnknownCause> {
    let mut verdict = None;
    for response in responses.iter().filter(|response| !ignorable(response)) {
        if let Some(message) = error_message(response) {
            return Err(UnknownCause::SolverError { message });
        }
        let this = match response.as_symbol() {
            Some("sat") => Verdict::Sat,
            Some("unsat") => Verdict::Unsat,
            Some("unknown") => Verdict::Unknown,
            _ => return Err(unexpected(response)),
        };
        if verdict.replace(this).is_some() {
            return Err(unexpected(response));
        }
    }
    verdict.ok_or_else(|| UnknownCause::Protocol {
        detail: "no answer to check-sat".to_owned(),
    })
}

fn read_model(responses: &[&Sexpr], terms: &[String]) -> Result<Vec<ModelValue>, UnknownCause> {
    let [response] = responses else {
        return Err(UnknownCause::Protocol {
            detail: format!("expected one get-value response, got {}", responses.len()),
        });
    };
    let Sexpr::List(pairs) = response else {
        return Err(unexpected(response));
    };
    if pairs.len() != terms.len() {
        return Err(UnknownCause::Protocol {
            detail: format!(
                "get-value returned {} values for {} terms",
                pairs.len(),
                terms.len()
            ),
        });
    }
    let mut model = Vec::with_capacity(pairs.len());
    for (pair, term) in pairs.iter().zip(terms) {
        let value = match pair {
            Sexpr::List(items) if items.len() == 2 => SmtValue::from_sexpr(&items[1]),
            _ => None,
        };
        let Some(value) = value else {
            return Err(UnknownCause::Protocol {
                detail: format!("unsupported value form {}", pair.summary(80)),
            });
        };
        model.push(ModelValue {
            term: term.clone(),
            value,
        });
    }
    Ok(model)
}

/// Printable ASCII, whitespace folded to spaces, other bytes as `?`, trimmed,
/// at most `keep` characters.
fn sanitize(text: &str, keep: usize) -> String {
    let mut out = String::new();
    for character in text.chars() {
        if out.len() >= keep {
            break;
        }
        out.push(match character {
            ' '..='~' => character,
            '\t' | '\n' | '\r' => ' ',
            _ => '?',
        });
    }
    out.trim().to_owned()
}

/// A bare file name is searched in the absolute `PATH` entries (never the
/// current directory); on Windows `.exe` is tried when no extension is given.
fn resolve_program(program: &Path) -> io::Result<PathBuf> {
    let mut components = program.components();
    let bare = matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    );
    if !bare {
        if cfg!(windows) && program.extension().is_none() && !program.is_file() {
            let exe = program.with_extension("exe");
            if exe.is_file() {
                return Ok(exe);
            }
        }
        return Ok(program.to_path_buf());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for directory in std::env::split_paths(&path) {
        if !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join(program);
        if candidate.is_file() {
            return Ok(candidate);
        }
        if cfg!(windows) && candidate.extension().is_none() {
            let exe = candidate.with_extension("exe");
            if exe.is_file() {
                return Ok(exe);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no such file in the PATH directories",
    ))
}

/// Bytes from one of the child's output pipes.
struct Inbox {
    state: Mutex<InboxState>,
    changed: Condvar,
}

#[derive(Default)]
struct InboxState {
    bytes: Vec<u8>,
    eof: bool,
    closed: bool,
}

enum Arrival {
    Bytes(Vec<u8>),
    Eof,
    Idle,
}

impl Inbox {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(InboxState::default()),
            changed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, InboxState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads `source` until end of file. With `keep`, only the first `keep`
    /// bytes are stored and the rest is discarded; without it, the thread
    /// waits while `INBOX_CAP` bytes are unread.
    fn pump(&self, mut source: Box<dyn Read + Send>, keep: Option<usize>) {
        let mut chunk = vec![0u8; READ_CHUNK];
        loop {
            let count = match source.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let mut state = self.lock();
            match keep {
                Some(keep) => {
                    let room = keep.saturating_sub(state.bytes.len());
                    state.bytes.extend_from_slice(&chunk[..count.min(room)]);
                }
                None => {
                    while state.bytes.len() >= INBOX_CAP && !state.closed {
                        state = self
                            .changed
                            .wait(state)
                            .unwrap_or_else(PoisonError::into_inner);
                    }
                    if state.closed {
                        break;
                    }
                    state.bytes.extend_from_slice(&chunk[..count]);
                }
            }
            drop(state);
            self.changed.notify_all();
        }
        self.lock().eof = true;
        self.changed.notify_all();
    }

    /// Takes what has arrived, waiting at most `wait` when nothing has.
    fn take(&self, wait: Duration) -> Arrival {
        let mut state = self.lock();
        if state.bytes.is_empty() && !state.eof {
            state = self
                .changed
                .wait_timeout(state, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        if !state.bytes.is_empty() {
            let bytes = std::mem::take(&mut state.bytes);
            drop(state);
            self.changed.notify_all();
            Arrival::Bytes(bytes)
        } else if state.eof {
            Arrival::Eof
        } else {
            Arrival::Idle
        }
    }

    /// Waits up to `wait` for end of file, then returns the stored bytes.
    fn finish(&self, wait: Duration) -> Vec<u8> {
        let deadline = Instant::now() + wait;
        let mut state = self.lock();
        while !state.eof {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        std::mem::take(&mut state.bytes)
    }

    /// Releases a reading thread that waits for room.
    fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }
}

/// One running solver process and its I/O threads.
struct Session {
    child: platform::Child,
    input: Option<mpsc::Sender<Vec<u8>>>,
    output: Arc<Inbox>,
    errors: Arc<Inbox>,
    reader: Reader,
    memory_bytes: u64,
    identity: SolverIdentity,
}

impl Session {
    fn new(spawned: platform::Spawned, memory_bytes: u64) -> io::Result<Self> {
        let platform::Spawned {
            mut child,
            stdin,
            stdout,
            stderr,
        } = spawned;
        let output = Inbox::new();
        let errors = Inbox::new();
        let (input, batches) = mpsc::channel::<Vec<u8>>();
        let threads = start_threads(&output, &errors, stdin, stdout, stderr, batches);
        if let Err(error) = threads {
            child.kill();
            output.close();
            return Err(error);
        }
        Ok(Self {
            child,
            input: Some(input),
            output,
            errors,
            reader: Reader::new(READER_LIMITS),
            memory_bytes,
            identity: SolverIdentity {
                name: "unknown".to_owned(),
                version: "unknown".to_owned(),
            },
        })
    }

    /// Sends `commands` and an `(echo "s<tag>")` sentinel, and returns the
    /// responses before the sentinel.
    fn exchange(
        &mut self,
        mut commands: String,
        tag: u64,
        deadline: Instant,
        cancel: Cancellation<'_>,
        max_output: u64,
    ) -> Result<Vec<Sexpr>, Fault> {
        let sentinel = format!("s{tag}");
        let _ = writeln!(commands, "(echo \"{sentinel}\")");
        let sent = self
            .input
            .as_ref()
            .is_some_and(|input| input.send(commands.into_bytes()).is_ok());
        if !sent {
            return Err(Fault::Exited);
        }
        let mut responses = Vec::new();
        let mut received = 0u64;
        loop {
            while let Some(response) = self.reader.next().map_err(sexpr_fault)? {
                if is_sentinel(&response, &sentinel) {
                    return Ok(responses);
                }
                if responses.len() >= MAX_RESPONSES {
                    return Err(Fault::Protocol(format!(
                        "more than {MAX_RESPONSES} responses to one batch"
                    )));
                }
                responses.push(response);
            }
            if cancel.check().is_err() {
                return Err(Fault::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Fault::Timeout);
            }
            match self.output.take((deadline - now).min(POLL)) {
                Arrival::Bytes(bytes) => {
                    received = received.saturating_add(bytes.len() as u64);
                    if received > max_output {
                        return Err(Fault::Output {
                            limit_bytes: max_output,
                        });
                    }
                    self.reader.feed(&bytes).map_err(sexpr_fault)?;
                }
                Arrival::Eof => return Err(Fault::Exited),
                Arrival::Idle => {
                    if self.child.has_exited() {
                        return Err(Fault::Exited);
                    }
                }
            }
        }
    }

    /// The cause for `fault`; `span` is the time limit that applied.
    fn describe(&mut self, fault: Fault, span: Duration) -> UnknownCause {
        match fault {
            Fault::Timeout => UnknownCause::Timeout {
                limit_millis: u32::try_from(span.as_millis()).unwrap_or(u32::MAX),
            },
            Fault::Output { limit_bytes } => UnknownCause::OutputLimit { limit_bytes },
            Fault::Protocol(detail) => UnknownCause::Protocol {
                detail: sanitize(&detail, TEXT_KEEP),
            },
            Fault::Cancelled => UnknownCause::Cancelled,
            Fault::Exited => {
                let exit_code = self.child.wait_exit(EXIT_WAIT);
                let stderr = self.errors.finish(STDERR_WAIT);
                let peak = self.child.peak_memory();
                let limit = self.memory_bytes;
                if let Some(peak) = peak
                    && limit > 0
                    && peak.saturating_add(limit / 16) >= limit
                {
                    return UnknownCause::MemoryLimit {
                        limit_bytes: limit,
                        peak_bytes: peak,
                    };
                }
                UnknownCause::Failed {
                    exit_code,
                    stderr_prefix: sanitize(&String::from_utf8_lossy(&stderr), TEXT_KEEP),
                }
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.child.kill();
        self.input = None;
        self.output.close();
        self.errors.close();
    }
}

/// Starts the three I/O threads; they end when their pipe or channel closes.
fn start_threads(
    output: &Arc<Inbox>,
    errors: &Arc<Inbox>,
    stdin: Box<dyn Write + Send>,
    stdout: Box<dyn Read + Send>,
    stderr: Box<dyn Read + Send>,
    batches: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let inbox = Arc::clone(output);
    thread::Builder::new()
        .name("smt-solver-stdout".into())
        .spawn(move || inbox.pump(stdout, None))?;
    let inbox = Arc::clone(errors);
    thread::Builder::new()
        .name("smt-solver-stderr".into())
        .spawn(move || inbox.pump(stderr, Some(STDERR_KEEP)))?;
    thread::Builder::new()
        .name("smt-solver-stdin".into())
        .spawn(move || feed(stdin, &batches))?;
    Ok(())
}

/// Writes batches to the solver until the channel closes or a write fails.
fn feed(mut sink: Box<dyn Write + Send>, batches: &mpsc::Receiver<Vec<u8>>) {
    for batch in batches {
        if sink.write_all(&batch).and_then(|()| sink.flush()).is_err() {
            break;
        }
    }
}

#[cfg(windows)]
mod platform {
    //! The job object and suspended launch, after
    //! `aletheia-app/src-tauri/src/static_worker/windows.rs::{job, launch}`
    //! without the AppContainer.

    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::mem::{size_of, size_of_val, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
        InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
        ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject,
    };

    /// Longest command line `CreateProcessW` accepts, in UTF-16 units.
    const MAX_COMMAND_LINE: usize = 32_767;
    const PIPE_BUFFER: u32 = 64 << 10;

    pub(super) struct Spawned {
        pub(super) child: Child,
        pub(super) stdin: Box<dyn Write + Send>,
        pub(super) stdout: Box<dyn Read + Send>,
        pub(super) stderr: Box<dyn Read + Send>,
    }

    /// The process and the job that contains it. Closing the job kills it.
    pub(super) struct Child {
        job: OwnedHandle,
        process: OwnedHandle,
    }

    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
        let mut units: Vec<u16> = value.encode_wide().collect();
        if units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "text contains a NUL character",
            ));
        }
        units.push(0);
        Ok(units)
    }

    /// Appends `arg` quoted for the Microsoft C runtime's argument parser.
    pub(super) fn append_argument(line: &mut Vec<u16>, arg: &OsStr) -> io::Result<()> {
        const QUOTE: u16 = b'"' as u16;
        const BACKSLASH: u16 = b'\\' as u16;
        let units: Vec<u16> = arg.encode_wide().collect();
        if units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "argument contains a NUL character",
            ));
        }
        let plain = !units.is_empty()
            && !units
                .iter()
                .any(|&unit| matches!(unit, 0x20 | 0x09 | 0x0a | 0x0b | QUOTE));
        if plain {
            line.extend_from_slice(&units);
            return Ok(());
        }
        line.push(QUOTE);
        let mut backslashes = 0usize;
        for &unit in &units {
            match unit {
                BACKSLASH => backslashes += 1,
                QUOTE => {
                    line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2 + 1));
                    line.push(QUOTE);
                    backslashes = 0;
                }
                _ => {
                    line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
                    line.push(unit);
                    backslashes = 0;
                }
            }
        }
        line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
        line.push(QUOTE);
        Ok(())
    }

    fn command_line(args: &[OsString]) -> io::Result<Vec<u16>> {
        // argv[0] is fixed; lpApplicationName selects the exact binary.
        let mut line: Vec<u16> = "solver".encode_utf16().collect();
        for arg in args {
            line.push(u16::from(b' '));
            append_argument(&mut line, arg)?;
        }
        if line.len() >= MAX_COMMAND_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "solver command line is too long",
            ));
        }
        line.push(0);
        Ok(line)
    }

    fn environment() -> Vec<u16> {
        let mut block = Vec::new();
        for name in ["SYSTEMROOT", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                let mut entry = OsString::from(format!("{name}="));
                entry.push(value);
                if let Ok(entry) = wide(&entry) {
                    block.extend(entry);
                }
            }
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    }

    fn pipe(child_reads: bool) -> io::Result<(OwnedHandle, File)> {
        let (mut read, mut write) = (null_mut(), null_mut());
        let security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        // SAFETY: CreatePipe writes two new handles on success; each is owned
        // exactly once below. Only the child's end stays inheritable, and
        // CreateProcessW receives an explicit handle list.
        unsafe {
            check(CreatePipe(&mut read, &mut write, &security, PIPE_BUFFER))?;
            let (read, write) = (
                OwnedHandle::from_raw_handle(read),
                OwnedHandle::from_raw_handle(write),
            );
            let (child, parent) = if child_reads {
                (read, write)
            } else {
                (write, read)
            };
            check(SetHandleInformation(
                parent.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                0,
            ))?;
            Ok((child, File::from(parent)))
        }
    }

    struct Attributes(Vec<usize>);

    impl Attributes {
        fn new(count: u32) -> io::Result<Self> {
            let mut length = 0;
            // SAFETY: the first call only reports the size; the second
            // initializes storage of at least that size, which Self owns.
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), count, 0, &mut length);
                if GetLastError() != ERROR_INSUFFICIENT_BUFFER || length == 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut storage = vec![0usize; length.div_ceil(size_of::<usize>())];
                check(InitializeProcThreadAttributeList(
                    storage.as_mut_ptr().cast(),
                    count,
                    0,
                    &mut length,
                ))?;
                Ok(Self(storage))
            }
        }

        fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.0.as_mut_ptr().cast()
        }

        fn set<T: ?Sized>(&mut self, kind: u32, value: &T) -> io::Result<()> {
            // SAFETY: Windows borrows `value` until CreateProcessW returns;
            // spawn() keeps both attribute values alive across that call.
            unsafe {
                check(UpdateProcThreadAttribute(
                    self.as_ptr(),
                    0,
                    kind as usize,
                    (value as *const T).cast(),
                    size_of_val(value),
                    null_mut(),
                    null(),
                ))
            }
        }
    }

    impl Drop for Attributes {
        fn drop(&mut self) {
            // SAFETY: the list was initialized in new(); Rust frees the storage.
            unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
        }
    }

    fn job(memory_bytes: u64) -> io::Result<OwnedHandle> {
        // SAFETY: the job handle is owned once; the limit structure is a
        // zero-initialized plain C struct of the size passed.
        unsafe {
            let handle = CreateJobObjectW(null(), null());
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let handle = OwnedHandle::from_raw_handle(handle);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            limits.BasicLimitInformation.ActiveProcessLimit = 1;
            limits.ProcessMemoryLimit = usize::try_from(memory_bytes).unwrap_or(usize::MAX);
            check(SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            ))?;
            Ok(handle)
        }
    }

    pub(super) fn spawn(
        program: &Path,
        args: &[OsString],
        memory_bytes: u64,
    ) -> io::Result<Spawned> {
        let image = wide(program.as_os_str())?;
        let mut command = command_line(args)?;
        let environment = environment();
        let directory = std::env::var_os("SYSTEMROOT")
            .and_then(|root| wide(Path::new(&root).join("System32").as_os_str()).ok());
        let (child_stdin, stdin) = pipe(true)?;
        let (child_stdout, stdout) = pipe(false)?;
        let (child_stderr, stderr) = pipe(false)?;
        let job = job(memory_bytes)?;
        let inherited: [HANDLE; 3] = [
            child_stdin.as_raw_handle(),
            child_stdout.as_raw_handle(),
            child_stderr.as_raw_handle(),
        ];
        let jobs: [HANDLE; 1] = [job.as_raw_handle()];
        let mut attributes = Attributes::new(2)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;

        // SAFETY: every pointer passed lives across the call: the image and
        // command buffers, the environment block, the directory, the startup
        // structure, and the attribute list with the two arrays it borrows.
        // On success the two returned handles are owned exactly once.
        let (process, thread) = unsafe {
            let mut startup: STARTUPINFOEXW = zeroed();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = child_stdin.as_raw_handle();
            startup.StartupInfo.hStdOutput = child_stdout.as_raw_handle();
            startup.StartupInfo.hStdError = child_stderr.as_raw_handle();
            startup.lpAttributeList = attributes.as_ptr();
            let mut info: PROCESS_INFORMATION = zeroed();
            check(CreateProcessW(
                image.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_NO_WINDOW
                    | CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT,
                environment.as_ptr().cast(),
                directory
                    .as_ref()
                    .map_or(null(), |directory| directory.as_ptr()),
                &startup.StartupInfo,
                &mut info,
            ))?;
            (
                OwnedHandle::from_raw_handle(info.hProcess),
                OwnedHandle::from_raw_handle(info.hThread),
            )
        };
        drop(attributes);
        drop((child_stdin, child_stdout, child_stderr));

        let mut attached = 0;
        // SAFETY: both handles are live and owned here.
        let verified = unsafe {
            check(IsProcessInJob(
                process.as_raw_handle(),
                job.as_raw_handle(),
                &mut attached,
            ))
        };
        if verified.is_err() || attached == 0 {
            // The suspended process is outside the job, so closing the job
            // would not end it.
            // SAFETY: the process handle is live and owned here.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return Err(io::Error::other("solver process is outside its job"));
        }
        // Resume only after the job is verified on the suspended process.
        // SAFETY: the thread handle is live and owned here.
        if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
            let error = io::Error::last_os_error();
            // SAFETY: the job handle is live; ending it ends the process.
            unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
            return Err(error);
        }
        drop(thread);
        Ok(Spawned {
            child: Child { job, process },
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            stderr: Box::new(stderr),
        })
    }

    impl Child {
        pub(super) fn has_exited(&mut self) -> bool {
            // SAFETY: a zero timeout only checks the live process handle.
            unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) != WAIT_TIMEOUT }
        }

        /// The exit code once the process has ended, waiting up to `wait`;
        /// otherwise the process is killed and the code is unknown.
        pub(super) fn wait_exit(&mut self, wait: Duration) -> Option<i64> {
            let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX - 1);
            // SAFETY: the process handle is live and owned by self.
            unsafe {
                if WaitForSingleObject(self.process.as_raw_handle(), millis) != WAIT_OBJECT_0 {
                    self.kill();
                    return None;
                }
                let mut code = 0u32;
                check(GetExitCodeProcess(self.process.as_raw_handle(), &mut code)).ok()?;
                Some(i64::from(code))
            }
        }

        pub(super) fn kill(&mut self) {
            // SAFETY: the job handle is live and owned by self.
            unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) };
        }

        /// Peak committed memory of any process in the job.
        pub(super) fn peak_memory(&self) -> Option<u64> {
            // SAFETY: the job handle is live; the output structure is a
            // zero-initialized plain C struct of the size passed.
            unsafe {
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
                check(QueryInformationJobObject(
                    self.job.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of_val(&info) as u32,
                    null_mut(),
                ))
                .ok()?;
                u64::try_from(info.PeakProcessMemoryUsed).ok()
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    //! `std::process` with piped standard handles. There is no job object;
    //! the runner kills the process at the deadline, and Z3 gets `-memory:`.

    use std::ffi::OsString;
    use std::io::{self, Read, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    pub(super) struct Spawned {
        pub(super) child: Child,
        pub(super) stdin: Box<dyn Write + Send>,
        pub(super) stdout: Box<dyn Read + Send>,
        pub(super) stderr: Box<dyn Read + Send>,
    }

    pub(super) struct Child(std::process::Child);

    pub(super) fn spawn(
        program: &Path,
        args: &[OsString],
        _memory_bytes: u64,
    ) -> io::Result<Spawned> {
        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(temporary) = std::env::var_os("TMPDIR") {
            command.env("TMPDIR", temporary);
        }
        let mut child = command.spawn()?;
        let missing = || io::Error::other("solver pipe missing");
        let stdin = child.stdin.take().ok_or_else(missing)?;
        let stdout = child.stdout.take().ok_or_else(missing)?;
        let stderr = child.stderr.take().ok_or_else(missing)?;
        Ok(Spawned {
            child: Child(child),
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            stderr: Box::new(stderr),
        })
    }

    impl Child {
        pub(super) fn has_exited(&mut self) -> bool {
            !matches!(self.0.try_wait(), Ok(None))
        }

        pub(super) fn wait_exit(&mut self, wait: Duration) -> Option<i64> {
            let deadline = Instant::now() + wait;
            loop {
                match self.0.try_wait() {
                    Ok(Some(status)) => return status.code().map(i64::from),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    _ => {
                        self.kill();
                        return None;
                    }
                }
            }
        }

        pub(super) fn kill(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        pub(super) fn peak_memory(&self) -> Option<u64> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn atom(text: &str) -> Sexpr {
        super::super::sexpr::parse(text.as_bytes(), &SexprLimits::default()).unwrap()
    }

    #[test]
    fn an_output_fault_names_the_cap_that_fired() {
        // The reader's own limit is the hard output cap, above every batch
        // cap, and a fault from it reports that limit, not the batch's.
        assert_eq!(
            READER_LIMITS.max_bytes as u64,
            SolverLimits::HARD.max_output_bytes
        );
        let mut reader = Reader::new(SexprLimits {
            max_bytes: 16,
            ..READER_LIMITS
        });
        let error = reader.feed(&[b'('; 17]).unwrap_err();
        assert!(matches!(
            sexpr_fault(error),
            Fault::Output { limit_bytes: 16 }
        ));
        assert!(matches!(
            sexpr_fault(SexprError::TooDeep { limit: 64 }),
            Fault::Protocol(_)
        ));
    }

    #[test]
    fn verdicts_need_exactly_one_answer() {
        assert_eq!(check_verdict(&[atom("sat")]), Ok(Verdict::Sat));
        assert_eq!(
            check_verdict(&[atom("unsupported"), atom("unsat"), atom("success")]),
            Ok(Verdict::Unsat)
        );
        assert_eq!(check_verdict(&[atom("unknown")]), Ok(Verdict::Unknown));
        assert!(matches!(
            check_verdict(&[]),
            Err(UnknownCause::Protocol { .. })
        ));
        assert!(matches!(
            check_verdict(&[atom("sat"), atom("sat")]),
            Err(UnknownCause::Protocol { .. })
        ));
        assert!(matches!(
            check_verdict(&[atom("(model)")]),
            Err(UnknownCause::Protocol { .. })
        ));
        assert_eq!(
            check_verdict(&[atom("(error \"line 1:\tbad\")"), atom("sat")]),
            Err(UnknownCause::SolverError {
                message: "line 1: bad".to_owned()
            })
        );
    }

    #[test]
    fn models_are_matched_by_position() {
        let response = atom("((|v0| #x2a) (b true))");
        let terms = ["|v0|".to_owned(), "b".to_owned()];
        let model = read_model(&[&response], &terms).unwrap();
        assert_eq!(
            model,
            [
                ModelValue {
                    term: "|v0|".into(),
                    value: SmtValue::BitVec {
                        width: 8,
                        value: 42
                    }
                },
                ModelValue {
                    term: "b".into(),
                    value: SmtValue::Bool { value: true }
                },
            ]
        );
        assert!(read_model(&[&response], &terms[..1]).is_err());
        assert!(read_model(&[&atom("((x (f 1)))")], &terms[..1]).is_err());
        assert!(read_model(&[&atom("(x)")], &terms[..1]).is_err());
        assert!(read_model(&[], &terms).is_err());
    }

    #[test]
    fn sentinels_and_info_responses_are_recognised() {
        assert!(is_sentinel(&atom("s12"), "s12"));
        assert!(is_sentinel(&atom("\"s12\""), "s12"));
        assert!(!is_sentinel(&atom("s1"), "s12"));
        assert!(!is_sentinel(&atom("(s12)"), "s12"));
        assert_eq!(
            info(&atom("(:version \"4.13.4\")")),
            Some(("version", "4.13.4".to_owned()))
        );
        assert_eq!(
            info(&atom("(:reason-unknown incomplete)")),
            Some(("reason-unknown", "incomplete".to_owned()))
        );
        assert_eq!(info(&atom("(:name)")), None);
        assert_eq!(error_message(&atom("(error)")), Some("(error)".to_owned()));
        assert_eq!(error_message(&atom("(errors \"x\")")), None);
    }

    #[test]
    fn sanitized_text_is_bounded_ascii() {
        assert_eq!(sanitize("  caf\u{e9}\r\n\tok\u{0} ", 64), "caf?   ok?");
        assert_eq!(sanitize(&"x".repeat(1_000), 256).len(), 256);
    }

    #[test]
    fn bare_names_are_not_searched_in_the_current_directory() {
        let missing = resolve_program(Path::new("aletheia-no-such-solver-binary"));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);
        // Tests run in the package directory, which holds Cargo.toml.
        assert!(Path::new("Cargo.toml").is_file());
        let local = resolve_program(Path::new("Cargo.toml"));
        assert_eq!(local.unwrap_err().kind(), io::ErrorKind::NotFound);
        let explicit = Path::new("tools").join("solver-binary");
        assert!(
            resolve_program(&explicit)
                .unwrap()
                .ends_with("solver-binary")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_arguments_round_trip_through_the_c_runtime_rules() {
        let quote = |arg: &str| {
            let mut line = Vec::new();
            platform::append_argument(&mut line, std::ffi::OsStr::new(arg)).unwrap();
            String::from_utf16(&line).unwrap()
        };
        assert_eq!(quote("-in"), "-in");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote("a\\\\\"b"), "\"a\\\\\\\\\\\"b\"");
        assert_eq!(quote("C:\\dir\\"), "C:\\dir\\");
        assert_eq!(quote("C:\\my dir\\"), "\"C:\\my dir\\\\\"");
        assert_eq!(quote("x\\y z"), "\"x\\y z\"");
        assert_eq!(quote("line\nbreak"), "\"line\nbreak\"");
        let mut line = Vec::new();
        assert!(platform::append_argument(&mut line, std::ffi::OsStr::new("a\0b")).is_err());
    }
}
