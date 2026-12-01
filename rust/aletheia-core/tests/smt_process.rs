//! T09-P2: the SMT-LIB process runner against fake solvers and, when
//! `ALETHEIA_SMT_SOLVER` names one, a real solver.
//!
//! Each fake is `ALETHEIA_PYTHON -I -c FAKE <mode>` (Python from `PATH` when
//! the variable is unset): a small SMT-LIB REPL that answers `sat` with the
//! values of `(assert (= name value))` assertions in scope, `unsat` when an
//! `(assert false)` is in scope, and `unknown` when a `maybe` declaration is.
//! A query that declares `trigger` makes the fake misbehave as its mode says:
//! sleep past the timeout, print garbage, print 100 MB, crash, or allocate past
//! a 64 MiB job. Every misbehavior must give a typed `Unknown` within the
//! timeout plus one second, and the next query on the same runner must
//! succeed in a new process.

use aletheia_core::cancellation::Cancellation;
use aletheia_core::sym::solver::{
    Dialect, ModelValue, ProcessSolver, RequestLimits, SmtScript, SmtValue, Solver, SolverAnswer,
    SolverBudget, SolverConfig, SolverIdentity, SolverLimits, UnknownCause,
};
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const FAKE: &str = r#"
import os, sys, time
mode = sys.argv[1]
out = sys.stdout.buffer
frames = [[]]
timeout = [None]
reason = ['incomplete']

def say(text):
    out.write(text.encode('ascii') + b'\n')
    out.flush()

def words(text):
    return text.replace('(', ' ').replace(')', ' ').split()

def scope():
    return [words(text) for frame in frames for text in frame]

def misbehave():
    if mode == 'sleep':
        time.sleep(30)
    elif mode == 'soft-timeout':
        time.sleep(timeout[0] / 1000.0)
        reason[0] = 'timeout'
        say('unknown')
    elif mode == 'garbage-paren':
        say(')(')
    elif mode == 'garbage-binary':
        out.write(b'\x00\xff\xfe\n')
        out.flush()
    elif mode == 'garbage-extra':
        say('sat')
        say('unsat')
    elif mode == 'garbage-deep':
        say('(' * 100 + ')' * 100)
    elif mode == 'oversize':
        out.write(b'(')
        chunk = b'x ' * (1 << 19)
        for _ in range(100):
            out.write(chunk)
        out.flush()
    elif mode == 'crash':
        sys.stderr.write('fake solver crashed\n')
        sys.stderr.flush()
        os._exit(3)
    elif mode == 'memory':
        hold = []
        for _ in range(256):
            hold.append(bytearray(1 << 20))
        say('sat')
    elif mode == 'spawn':
        import subprocess
        try:
            subprocess.run([sys.executable, '-c', 'pass'], timeout=5)
            say('sat')
        except OSError:
            say('(error "child process refused")')
    else:
        return False
    return True

def command(text):
    parts = text[1:-1].split(None, 1)
    head = parts[0] if parts else ''
    rest = parts[1].strip() if len(parts) > 1 else ''
    if head == 'push':
        frames.append([])
    elif head == 'pop':
        if len(frames) > 1:
            frames.pop()
        else:
            say('(error "pop without push")')
    elif head == 'set-option':
        option = rest.split()
        if option and option[0] == ':timeout':
            timeout[0] = int(option[1])
    elif head == 'set-logic':
        pass
    elif head == 'check-sat':
        reason[0] = 'incomplete'
        names = [word for item in scope() for word in item]
        if 'trigger' in names and misbehave():
            return
        if 'broken' in names:
            say('(error "fake error")')
        if 'maybe' in names:
            say('unknown')
        elif ['assert', 'false'] in scope():
            say('unsat')
        else:
            say('sat')
    elif head == 'get-value':
        found = {}
        for item in scope():
            if len(item) == 4 and item[0] == 'assert' and item[1] == '=':
                found[item[2]] = item[3]
        names = words(rest)
        say('(' + ' '.join('(%s %s)' % (name, found.get(name, '#x00')) for name in names) + ')')
    elif head == 'get-info':
        if rest == ':name':
            say('(:name "fake")')
        elif rest == ':version':
            say('(:version "0.1")')
        elif rest == ':reason-unknown':
            say('(:reason-unknown %s)' % reason[0])
        else:
            say('unsupported')
    elif head == 'echo':
        say(rest.strip('"') if mode == 'bare-echo' else rest)
    elif head == 'exit':
        sys.exit(0)
    else:
        frames[-1].append(text)

depth = 0
text = []
quoted = False
while True:
    line = sys.stdin.buffer.readline()
    if not line:
        break
    for ch in line.decode('ascii'):
        if quoted:
            text.append(ch)
            if ch == '"':
                quoted = False
            continue
        if ch == '"':
            quoted = True
        elif ch == '(':
            depth += 1
        if depth > 0:
            text.append(ch)
        if ch == ')':
            depth -= 1
            if depth == 0:
                command(''.join(text))
                text = []
"#;

fn python() -> PathBuf {
    std::env::var_os("ALETHEIA_PYTHON")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("python"), PathBuf::from)
}

fn fake_config(mode: &str, dialect: Dialect) -> SolverConfig {
    let args = ["-I", "-c", FAKE, mode].map(OsString::from).to_vec();
    SolverConfig::custom(python(), args, dialect)
}

fn fake(mode: &str) -> ProcessSolver {
    let mut solver = ProcessSolver::new(fake_config(mode, Dialect::Generic));
    let started = solver.ensure_started(&limits(5_000));
    assert!(
        started.is_ok(),
        "Python 3 is required for the fake solvers; set ALETHEIA_PYTHON ({started:?})"
    );
    solver
}

fn limits(timeout_millis: u32) -> SolverLimits {
    SolverLimits {
        timeout_millis,
        ..SolverLimits::default()
    }
}

fn script(body: &str, values: &[&str]) -> SmtScript {
    SmtScript::new(
        body,
        values.iter().map(|value| (*value).to_owned()).collect(),
    )
    .unwrap()
}

fn fake_identity() -> SolverIdentity {
    SolverIdentity {
        name: "fake".into(),
        version: "0.1".into(),
    }
}

fn bv(width: u8, value: u128) -> SmtValue {
    SmtValue::BitVec { width, value }
}

/// A normal query that must succeed: `x` is 0x2a.
fn assert_answers(solver: &mut ProcessSolver) {
    let answer = solver.check(
        &script(
            "(declare-const x (_ BitVec 8))\n(assert (= x #x2a))",
            &["x"],
        ),
        &limits(5_000),
    );
    let SolverAnswer::Sat { model, solver, .. } = answer else {
        panic!("expected sat, got {answer:?}");
    };
    assert_eq!(solver, fake_identity());
    assert_eq!(
        model,
        [ModelValue {
            term: "x".into(),
            value: bv(8, 0x2a)
        }]
    );
}

fn unknown_cause(answer: SolverAnswer) -> (UnknownCause, u32) {
    match answer {
        SolverAnswer::Unknown { cause, millis } => (cause, millis),
        other => panic!("expected unknown, got {other:?}"),
    }
}

/// Runs a triggered query, checks the time bound, and checks that the next
/// query succeeds in a new process.
fn misbehave(mode: &str, limits: SolverLimits) -> UnknownCause {
    let mut solver = fake(mode);
    assert_answers(&mut solver);
    assert_eq!(solver.starts(), 1);
    let started = Instant::now();
    let answer = solver.check(
        &script(
            "(declare-const trigger Bool)\n(assert (= trigger true))",
            &["trigger"],
        ),
        &limits,
    );
    let elapsed = started.elapsed();
    let (cause, millis) = unknown_cause(answer);
    let bound = Duration::from_millis(u64::from(limits.timeout_millis) + 1_000);
    assert!(
        elapsed < bound,
        "{mode}: {cause:?} after {elapsed:?}, bound {bound:?}"
    );
    assert!(u128::from(millis) <= elapsed.as_millis());
    assert!(!solver.is_running(), "{mode}: the faulty process was kept");
    assert_answers(&mut solver);
    assert_eq!(solver.starts(), 2, "{mode}: no restart");
    cause
}

#[test]
fn fake_solver_answers_sat_unsat_and_unknown_in_one_process() {
    let mut solver = fake("normal");
    assert_eq!(solver.identity(), Some(&fake_identity()));
    let limits = limits(5_000);

    let answer = solver.check(
        &script(
            "(declare-const |v0| (_ BitVec 8))\n(declare-const |v1| (_ BitVec 3))\n\
             (declare-const flag Bool)\n(assert (= |v0| #x2a))\n(assert (= |v1| #b101))\n\
             (assert (= flag true))",
            &["|v0|", "|v1|", "flag"],
        ),
        &limits,
    );
    let SolverAnswer::Sat { model, .. } = answer else {
        panic!("expected sat, got {answer:?}");
    };
    let values: Vec<SmtValue> = model.iter().map(|value| value.value).collect();
    assert_eq!(
        values,
        [bv(8, 42), bv(3, 5), SmtValue::Bool { value: true }]
    );
    assert_eq!(model[0].term, "|v0|");

    // The previous query's assertions were popped: the fake reports its
    // default for a name nothing in scope assigns.
    let answer = solver.check(
        &script("(declare-const |v0| (_ BitVec 8))", &["|v0|"]),
        &limits,
    );
    let SolverAnswer::Sat { model, .. } = answer else {
        panic!("expected sat, got {answer:?}");
    };
    assert_eq!(model[0].value, bv(8, 0));

    let answer = solver.check(&script("(assert false)", &["x"]), &limits);
    assert!(
        matches!(&answer, SolverAnswer::Unsat { solver, .. } if *solver == fake_identity()),
        "{answer:?}"
    );

    let (cause, _) =
        unknown_cause(solver.check(&script("(declare-const maybe Bool)", &[]), &limits));
    assert_eq!(
        cause,
        UnknownCause::SolverUnknown {
            reason: Some("incomplete".into())
        }
    );

    let answer = solver.check(&script("(declare-const y Bool)", &[]), &limits);
    assert!(
        matches!(&answer, SolverAnswer::Sat { model, .. } if model.is_empty()),
        "{answer:?}"
    );
    assert_eq!(solver.starts(), 1);
    assert_eq!(solver.queries(), 5);
}

#[test]
fn unquoted_echo_sentinels_are_accepted() {
    let mut solver = fake("bare-echo");
    assert_answers(&mut solver);
    assert_answers(&mut solver);
    assert_eq!(solver.starts(), 1);
}

#[test]
fn a_solver_that_sleeps_past_the_timeout_is_killed() {
    let cause = misbehave("sleep", limits(1_000));
    assert_eq!(
        cause,
        UnknownCause::Timeout {
            limit_millis: 1_000
        }
    );
}

#[test]
fn z3_dialect_sends_the_timeout_and_keeps_a_solver_that_honours_it() {
    let mut solver = ProcessSolver::new(fake_config("soft-timeout", Dialect::Z3));
    assert_answers(&mut solver);
    let started = Instant::now();
    let (cause, _) =
        unknown_cause(solver.check(&script("(declare-const trigger Bool)", &[]), &limits(700)));
    assert!(started.elapsed() < Duration::from_millis(700 + 1_000));
    assert_eq!(
        cause,
        UnknownCause::SolverUnknown {
            reason: Some("timeout".into())
        }
    );
    assert!(solver.is_running());
    assert_answers(&mut solver);
    assert_eq!(solver.starts(), 1);
}

#[test]
fn garbage_output_is_a_protocol_failure() {
    for mode in [
        "garbage-paren",
        "garbage-binary",
        "garbage-extra",
        "garbage-deep",
    ] {
        let cause = misbehave(mode, limits(5_000));
        let UnknownCause::Protocol { detail } = &cause else {
            panic!("{mode}: expected a protocol failure, got {cause:?}");
        };
        let expected = match mode {
            "garbage-paren" => "unbalanced",
            "garbage-binary" => "unexpected byte",
            "garbage-extra" => "unexpected response unsat",
            _ => "nesting exceeds 64",
        };
        assert!(detail.contains(expected), "{mode}: {detail}");
    }
}

#[test]
fn oversized_output_is_cut_off_at_the_cap() {
    let cause = misbehave(
        "oversize",
        SolverLimits {
            max_output_bytes: 1 << 20,
            ..limits(5_000)
        },
    );
    assert_eq!(
        cause,
        UnknownCause::OutputLimit {
            limit_bytes: 1 << 20
        }
    );
}

#[test]
fn a_crash_reports_its_exit_code_and_standard_error() {
    let cause = misbehave("crash", limits(5_000));
    let UnknownCause::Failed {
        exit_code,
        stderr_prefix,
    } = &cause
    else {
        panic!("expected a failure, got {cause:?}");
    };
    assert_eq!(*exit_code, Some(3));
    assert_eq!(stderr_prefix, "fake solver crashed");
}

#[cfg(windows)]
#[test]
fn allocation_beyond_the_job_memory_limit_is_typed() {
    let memory = 64 << 20;
    let mut solver = ProcessSolver::new(fake_config("memory", Dialect::Generic));
    let limits = SolverLimits {
        memory_bytes: memory,
        ..limits(10_000)
    };
    assert_answers_with(&mut solver, &limits);
    let started = Instant::now();
    let (cause, _) =
        unknown_cause(solver.check(&script("(declare-const trigger Bool)", &[]), &limits));
    assert!(started.elapsed() < Duration::from_millis(10_000 + 1_000));
    let UnknownCause::MemoryLimit {
        limit_bytes,
        peak_bytes,
    } = cause
    else {
        panic!("expected the memory limit, got {cause:?}");
    };
    assert_eq!(limit_bytes, memory);
    assert!(
        peak_bytes <= memory && peak_bytes + memory / 16 >= memory,
        "{peak_bytes}"
    );
    assert_answers_with(&mut solver, &limits);
    assert_eq!(solver.starts(), 2);
}

/// The job allows one active process, so the solver cannot start children;
/// the job is attached before the solver's first instruction.
#[cfg(windows)]
#[test]
fn the_solver_job_refuses_child_processes() {
    let mut solver = fake("spawn");
    let (cause, _) = unknown_cause(solver.check(
        &script("(declare-const trigger Bool)", &[]),
        &limits(10_000),
    ));
    assert_eq!(
        cause,
        UnknownCause::SolverError {
            message: "child process refused".into()
        }
    );
}

#[cfg(windows)]
fn assert_answers_with(solver: &mut ProcessSolver, limits: &SolverLimits) {
    let answer = solver.check(&script("(assert (= x #x07))", &["x"]), limits);
    assert!(
        matches!(&answer, SolverAnswer::Sat { model, .. } if model[0].value == bv(8, 7)),
        "{answer:?}"
    );
}

#[test]
fn a_solver_error_replaces_the_process() {
    let mut solver = fake("normal");
    let (cause, _) =
        unknown_cause(solver.check(&script("(declare-const broken Bool)", &[]), &limits(5_000)));
    assert_eq!(
        cause,
        UnknownCause::SolverError {
            message: "fake error".into()
        }
    );
    assert!(!solver.is_running());
    assert_answers(&mut solver);
    assert_eq!(solver.starts(), 2);
}

#[test]
fn cancellation_stops_a_running_query() {
    let mut solver = fake("sleep");
    let started = Instant::now();
    let cancel_after = || started.elapsed() >= Duration::from_millis(300);
    let (cause, _) = unknown_cause(solver.check_cancellable(
        &script("(declare-const trigger Bool)", &[]),
        &limits(20_000),
        Cancellation::new(&cancel_after),
    ));
    assert_eq!(cause, UnknownCause::Cancelled);
    assert!(started.elapsed() < Duration::from_millis(1_500));
    assert!(!solver.is_running());
}

#[test]
fn request_budgets_and_query_size_are_enforced_before_sending() {
    let mut config = fake_config("normal", Dialect::Generic);
    config.request = RequestLimits {
        max_queries: 2,
        ..RequestLimits::default()
    };
    let mut solver = ProcessSolver::new(config);
    let query = script("(assert (= x #x2a))", &["x"]);
    let tight = SolverLimits {
        max_query_bytes: 10,
        ..limits(5_000)
    };
    let (cause, _) = unknown_cause(solver.check(&query, &tight));
    assert_eq!(
        cause,
        UnknownCause::QueryTooLarge {
            bytes: query.text_len(),
            limit_bytes: 10
        }
    );
    assert!(!solver.is_running(), "a refused query started the solver");
    for _ in 0..2 {
        assert!(matches!(
            solver.check(&query, &limits(5_000)),
            SolverAnswer::Sat { .. }
        ));
    }
    let (cause, _) = unknown_cause(solver.check(&query, &limits(5_000)));
    assert_eq!(
        cause,
        UnknownCause::Budget {
            which: SolverBudget::Queries
        }
    );
    solver.begin_request();
    assert!(matches!(
        solver.check(&query, &limits(5_000)),
        SolverAnswer::Sat { .. }
    ));
    assert_eq!(solver.starts(), 1);
}

#[test]
fn a_missing_solver_is_unavailable() {
    let missing = std::env::temp_dir().join("aletheia-t09-no-such-solver.exe");
    let mut solver =
        ProcessSolver::new(SolverConfig::custom(missing, Vec::new(), Dialect::Generic));
    let (cause, _) = unknown_cause(solver.check(&script("(assert true)", &[]), &limits(1_000)));
    assert!(
        matches!(cause, UnknownCause::Unavailable { .. }),
        "{cause:?}"
    );
    assert_eq!(solver.starts(), 0);
}

#[test]
fn a_changed_memory_limit_restarts_the_process() {
    let mut solver = fake("normal");
    assert_answers(&mut solver);
    let smaller = SolverLimits {
        memory_bytes: 256 << 20,
        ..limits(5_000)
    };
    let answer = solver.check(&script("(assert (= x #x2a))", &["x"]), &smaller);
    assert!(matches!(answer, SolverAnswer::Sat { .. }), "{answer:?}");
    assert_eq!(solver.starts(), 2);
}

/// With `ALETHEIA_SMT_SOLVER` set (for example to a Z3 binary), the real
/// solver must decide two small bit-vector queries correctly.
#[test]
fn real_solver_smoke_or_explicit_skip() {
    let Some(config) = SolverConfig::from_env() else {
        println!(
            "skipped: ALETHEIA_SMT_SOLVER is not set; set it to a Z3 (or other SMT-LIB 2) \
             executable to run the real-solver smoke test"
        );
        return;
    };
    let mut solver = ProcessSolver::new(config);
    let limits = SolverLimits::default();
    let identity = solver.ensure_started(&limits).cloned();
    let identity = identity.unwrap_or_else(|cause| panic!("solver did not start: {cause:?}"));
    println!("real solver: {} {}", identity.name, identity.version);
    assert!(!identity.version.is_empty());

    let answer = solver.check(
        &script(
            "(declare-const |v0| (_ BitVec 8))\n(assert (= (bvadd |v0| #x01) #x00))",
            &["|v0|"],
        ),
        &limits,
    );
    let SolverAnswer::Sat { model, .. } = &answer else {
        panic!("expected sat, got {answer:?}");
    };
    assert_eq!(model[0].value, bv(8, 0xff));

    // The same name again: the previous declaration was popped.
    let answer = solver.check(
        &script(
            "(declare-const |v0| (_ BitVec 64))\n\
             (assert (not (= (bvmul |v0| #x0000000000000002) (bvshl |v0| #x0000000000000001))))",
            &[],
        ),
        &limits,
    );
    assert!(
        matches!(answer, SolverAnswer::Unsat { .. }),
        "expected unsat, got {answer:?}"
    );
    assert_eq!(solver.starts(), 1);
}
