//! T21-M1 acceptance: the class reader and bytecode listing are compared with
//! `javap -c -p -v` on fixtures compiled at `--release 8`, `17`, and `21`.
//!
//! The javap text is parsed once by `tests/fixtures/java/gen_class.py`; this
//! test never rewrites javap output. A missing `javac`, `javap`, or `python`
//! prints `NOT RUN` through the shared test support instead of passing.

use aletheia_core::jvm::{self, JvmError};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/mutations.rs"]
mod mutations;

const RELEASES: &str = "8,17,21";
const MUTATION_CASES: usize = 2_048;

#[derive(Debug, Deserialize)]
struct TruthDoc {
    releases: Vec<TruthRelease>,
}

#[derive(Debug, Deserialize)]
struct TruthRelease {
    release: u32,
    classes: Vec<TruthClass>,
}

#[derive(Debug, Deserialize)]
struct TruthClass {
    name: String,
    super_name: Option<String>,
    major: u16,
    sha256: String,
    fields: Vec<TruthField>,
    methods: Vec<TruthMethod>,
}

#[derive(Debug, Deserialize)]
struct TruthField {
    name: String,
    descriptor: String,
}

#[derive(Debug, Deserialize)]
struct TruthMethod {
    name: String,
    descriptor: Option<String>,
    max_stack: u16,
    max_locals: u16,
    code: Vec<TruthInstruction>,
    lines: Vec<(u16, u16)>,
    locals: Vec<TruthLocal>,
    exceptions: Vec<TruthException>,
    stack_map_entries: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct TruthInstruction {
    offset: u32,
    mnemonic: String,
    operand: String,
    comment: Option<String>,
    switch: Option<TruthSwitch>,
}

#[derive(Debug, Deserialize)]
struct TruthSwitch {
    default: i64,
    low: Option<i32>,
    high: Option<i32>,
    targets: Vec<(i32, i64)>,
}

#[derive(Debug, Deserialize)]
struct TruthLocal {
    start_pc: u16,
    length: u16,
    slot: u16,
    name: String,
    descriptor: String,
}

#[derive(Debug, Deserialize)]
struct TruthException {
    start_pc: u16,
    end_pc: u16,
    handler_pc: u16,
    catch_type: Option<String>,
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/java")
}

fn work_dir() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("jvm_truth")
}

fn truth() -> Option<&'static TruthDoc> {
    static TRUTH: OnceLock<Option<TruthDoc>> = OnceLock::new();
    TRUTH.get_or_init(generate_truth).as_ref()
}

fn generate_truth() -> Option<TruthDoc> {
    let python = corpus::find_tool("python").or_else(|| corpus::find_tool("python3"));
    let python = corpus::require_found("python or python3", python)?;
    corpus::require_tool("javac")?;
    corpus::require_tool("javap")?;
    let work = work_dir();
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("create javap work directory");
    let output_path = work.join("truth.json");
    let output = Command::new(python)
        .current_dir(fixtures())
        .arg("-I")
        .arg("gen_class.py")
        .arg("--source")
        .arg("JavaBasic.java")
        .arg("--source")
        .arg("JavaModern.java:17")
        .arg("--releases")
        .arg(RELEASES)
        .arg("--out")
        .arg(&output_path)
        .arg("--work")
        .arg(work.join("classes"))
        .output()
        .expect("run gen_class.py");
    assert!(
        output.status.success(),
        "gen_class.py failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&output_path).expect("read truth.json");
    Some(serde_json::from_str(&text).expect("parse truth.json"))
}

fn hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

fn class_path(release: u32, name: &str) -> PathBuf {
    let file = name.rsplit('/').next().unwrap_or(name);
    work_dir()
        .join("classes")
        .join(format!("release-{release}"))
        .join(format!("{file}.class"))
}

fn read_class(release: u32, name: &str) -> Vec<u8> {
    let path = class_path(release, name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

#[test]
fn nested_annotations_from_javac_keep_the_method_available() {
    let Some(truth) = truth() else {
        return;
    };
    for release in &truth.releases {
        let bytes = read_class(release.release, "JavaBasic");
        let class = jvm::class::parse(&bytes).unwrap();
        let method = class
            .methods
            .iter()
            .find(|method| class.utf8(method.name_index).ok() == Some("add"))
            .unwrap();
        assert!(method.code().is_some());
        assert!(method.attributes.iter().any(|attribute| matches!(
            &attribute.data,
            jvm::attrs::AttrData::RuntimeInvisibleAnnotations(annotations)
                if annotations.len() == 1
        )));
        assert!(
            !class
                .diagnostics
                .iter()
                .any(|d| d.code.starts_with("jvm.attribute.")),
            "{:?}",
            class.diagnostics
        );
    }
}

#[test]
fn listing_and_debug_tables_match_javap_at_each_release() {
    let Some(truth) = truth() else {
        return;
    };
    for release in &truth.releases {
        for expected in &release.classes {
            let bytes = read_class(release.release, &expected.name);
            assert_eq!(
                hex(&bytes),
                expected.sha256,
                "{}: class file changed after javap read it",
                expected.name
            );
            let report = jvm::report(&bytes, expected.sha256.clone())
                .unwrap_or_else(|error| panic!("{}: {error}", expected.name));
            assert_eq!(report.kind, jvm::JavaKind::Class);
            let class = &report.classes[0];
            assert_eq!(class.name, expected.name);
            assert_eq!(class.major_version, expected.major);
            assert_eq!(class.super_name, expected.super_name);

            assert_eq!(
                class.fields.len(),
                expected.fields.len(),
                "{}: field count",
                expected.name
            );
            for (got, want) in class.fields.iter().zip(&expected.fields) {
                assert_eq!(got.name, want.name, "{}: field name", expected.name);
                assert_eq!(
                    got.descriptor, want.descriptor,
                    "{}: field {} descriptor",
                    expected.name, want.name
                );
            }

            assert_eq!(
                report.methods.len(),
                expected.methods.len(),
                "{}: method count",
                expected.name
            );
            for (index, (got, want)) in report.methods.iter().zip(&expected.methods).enumerate() {
                let context = format!("{}.{}[{}]", expected.name, want.name, index);
                assert_eq!(got.name, want.name, "{context}: name");
                assert_eq!(
                    Some(got.descriptor.as_str()),
                    want.descriptor.as_deref(),
                    "{context}: descriptor"
                );
                assert_eq!(got.max_stack, want.max_stack, "{context}: max_stack");
                assert_eq!(got.max_locals, want.max_locals, "{context}: max_locals");
                assert_eq!(
                    got.stack_map_entries, want.stack_map_entries,
                    "{context}: StackMapTable entry count"
                );

                assert_eq!(
                    got.line_numbers.len(),
                    want.lines.len(),
                    "{context}: LineNumberTable rows"
                );
                for (entry, (start_pc, line)) in got.line_numbers.iter().zip(&want.lines) {
                    assert_eq!(entry.start_pc, *start_pc, "{context}: line start_pc");
                    assert_eq!(entry.line, *line, "{context}: line number");
                }

                assert_eq!(
                    got.locals.len(),
                    want.locals.len(),
                    "{context}: LocalVariableTable rows"
                );
                for (local, want) in got.locals.iter().zip(&want.locals) {
                    assert_eq!(local.start_pc, want.start_pc, "{context}: local start_pc");
                    assert_eq!(local.length, want.length, "{context}: local length");
                    assert_eq!(local.slot, want.slot, "{context}: local slot");
                    assert_eq!(local.name, want.name, "{context}: local name");
                    assert_eq!(
                        local.descriptor, want.descriptor,
                        "{context}: local descriptor"
                    );
                }

                assert_eq!(
                    got.exceptions.len(),
                    want.exceptions.len(),
                    "{context}: exception table rows"
                );
                for (handler, want) in got.exceptions.iter().zip(&want.exceptions) {
                    assert_eq!(handler.start_pc, want.start_pc, "{context}: handler start");
                    assert_eq!(handler.end_pc, want.end_pc, "{context}: handler end");
                    assert_eq!(
                        handler.handler_pc, want.handler_pc,
                        "{context}: handler target"
                    );
                    assert_eq!(
                        handler.catch_type, want.catch_type,
                        "{context}: handler catch type"
                    );
                }

                assert_eq!(
                    got.listing.len(),
                    want.code.len(),
                    "{context}: decoded instruction count"
                );
                for (insn, want) in got.listing.iter().zip(&want.code) {
                    assert_eq!(insn.offset, want.offset, "{context}: offset");
                    assert_eq!(insn.mnemonic, want.mnemonic, "{context}: mnemonic");
                    assert_eq!(insn.operand, want.operand, "{context}: operand");
                    assert_eq!(
                        insn.comment, want.comment,
                        "{context}: comment at offset {}",
                        want.offset
                    );
                    match (&insn.switch, &want.switch) {
                        (None, None) => {}
                        (Some(table), Some(want_switch)) => {
                            assert_eq!(
                                table.default, want_switch.default,
                                "{context}: switch default at offset {}",
                                insn.offset
                            );
                            assert_eq!(
                                table.low, want_switch.low,
                                "{context}: switch low at offset {}",
                                insn.offset
                            );
                            assert_eq!(
                                table.high, want_switch.high,
                                "{context}: switch high at offset {}",
                                insn.offset
                            );
                            assert_eq!(
                                table.targets, want_switch.targets,
                                "{context}: switch targets at offset {}",
                                insn.offset
                            );
                        }
                        (got, want_switch) => {
                            panic!(
                                "{context}: switch table mismatch at offset {}: {got:?} vs {want_switch:?}",
                                insn.offset
                            )
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unknown_major_version_is_reported_and_still_listed() {
    let Some(truth) = truth() else {
        return;
    };
    let release = truth
        .releases
        .iter()
        .find(|release| release.release == 21)
        .expect("release 21 in truth");
    let expected = release
        .classes
        .iter()
        .find(|class| class.name == "JavaBasic")
        .expect("JavaBasic in release 21");
    let bytes = read_class(21, "JavaBasic");
    let original = jvm::report(&bytes, hex(&bytes)).expect("original class parses");

    let mut newer = bytes.clone();
    newer[6..8].copy_from_slice(&99u16.to_be_bytes());
    let report = jvm::report(&newer, hex(&newer)).expect("unknown version must still be listed");
    assert_eq!(report.classes[0].major_version, 99);
    assert_eq!(report.classes[0].version, "unknown");
    let diagnostic = report
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "jvm.version.unknown")
        .expect("jvm.version.unknown diagnostic");
    assert_eq!(diagnostic.offset, Some(4));
    assert_eq!(report.methods.len(), original.methods.len());
    for (got, want) in report.methods.iter().zip(&original.methods) {
        assert_eq!(got.listing, want.listing, "{}: listing changed", got.name);
        assert_eq!(got.line_numbers, want.line_numbers);
        assert_eq!(got.locals, want.locals);
    }
    assert_eq!(report.classes[0].fields.len(), expected.fields.len());
}

#[test]
fn truncation_is_a_typed_error_and_never_a_panic() {
    let Some(truth) = truth() else {
        return;
    };
    let release = truth
        .releases
        .iter()
        .find(|release| release.release == 21)
        .expect("release 21 in truth");
    let expected = release
        .classes
        .iter()
        .find(|class| class.name == "JavaBasic")
        .expect("JavaBasic in release 21");
    let bytes = read_class(21, "JavaBasic");
    let cuts = [
        0,
        1,
        3,
        4,
        8,
        12,
        24,
        bytes.len() / 3,
        bytes.len() / 2,
        bytes.len() - 1,
    ];
    for cut in cuts {
        let result = std::panic::catch_unwind(|| jvm::report(&bytes[..cut], hex(&bytes[..cut])));
        let result = result.unwrap_or_else(|_| panic!("truncated at {cut} panicked"));
        let error = result.expect_err(&format!("truncated at {cut} must not parse"));
        assert!(
            !error.to_string().is_empty(),
            "truncated at {cut}: empty error text"
        );
    }
    // The fixture itself must remain parseable; otherwise the cuts above prove
    // nothing about the reader.
    let report = jvm::report(&bytes, hex(&bytes)).expect("fixture parses");
    assert_eq!(report.classes[0].name, expected.name);
}

#[test]
fn two_thousand_mutations_are_typed_and_never_panic() {
    if truth().is_none() {
        return;
    }
    let bytes = read_class(21, "JavaBasic");
    let mut parsed = 0usize;
    for (case, mutant) in mutations::byte_mutations(&bytes, MUTATION_CASES, 0x21_4d31).enumerate() {
        let result = std::panic::catch_unwind(|| jvm::report(&mutant, hex(&mutant)));
        let result = result.unwrap_or_else(|_| panic!("mutation {case} panicked"));
        match result {
            Ok(report) => {
                parsed += 1;
                for method in &report.methods {
                    let mut previous = None;
                    for insn in &method.listing {
                        if let Some(previous) = previous {
                            assert!(
                                insn.offset > previous,
                                "mutation {case}: {} offsets not strictly increasing",
                                method.name
                            );
                        }
                        assert!(
                            insn.offset as usize <= method.code_length,
                            "mutation {case}: {} offset {} beyond code length {}",
                            method.name,
                            insn.offset,
                            method.code_length
                        );
                        previous = Some(insn.offset);
                    }
                }
                serde_json::to_value(&report).expect("parsed report serializes");
            }
            Err(error) => {
                assert!(
                    matches!(
                        &error,
                        JvmError::ClassTooLarge { .. }
                            | JvmError::ResourceLimit { .. }
                            | JvmError::AnnotationDepth { .. }
                            | JvmError::BadMagic { .. }
                            | JvmError::Truncated { .. }
                            | JvmError::UnsupportedVersion { .. }
                            | JvmError::BadConstantPool { .. }
                            | JvmError::BadConstantTag { .. }
                            | JvmError::TooManyEntries { .. }
                            | JvmError::BadConstantPoolIndex { .. }
                            | JvmError::WrongConstant { .. }
                            | JvmError::CodeTooLarge { .. }
                            | JvmError::AttributeDepth { .. }
                            | JvmError::AttributeLength { .. }
                            | JvmError::AttributeTooLarge { .. }
                            | JvmError::BadStackMapFrame { .. }
                            | JvmError::BadVerificationType { .. }
                            | JvmError::BadAnnotationTag { .. }
                            | JvmError::BadOpcode { .. }
                            | JvmError::TruncatedInstruction { .. }
                            | JvmError::BadInstructionLength { .. }
                            | JvmError::BadWide { .. }
                            | JvmError::BadSwitch { .. }
                            | JvmError::BadMethodHandleKind { .. }
                            | JvmError::BadArrayType { .. }
                    ),
                    "mutation {case}: unexpected error variant: {error:?}"
                );
            }
        }
    }
    assert!(
        parsed > 0,
        "no mutation parsed; the success path was not exercised"
    );
}
