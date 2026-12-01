//! YARA rule generation over MSVC-built fixtures (suite plan T11-P4, the
//! T11-M4 acceptance shape). `tests/fixtures/intel_yara_gen.c` is compiled
//! twice into DLLs with no entry point and no CRT: build A as is and build B
//! with `/DSHIFT` (a leading function), each in its own scratch directory.
//! `ir_integer.c`, `ir_switch.c`, and `ir_calls.c` serve as goodware. Every
//! DLL is only parsed and scanned.
//!
//! Run with `cargo test -p aletheia-core --test yara_gen_msvc --features
//! yara-rules -- --ignored`. Without the feature only the generation test
//! runs.

#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::{
    analysis::AnalysisSnapshot,
    cancellation::Cancellation,
    intel::yara_gen::{self, GeneratedRule, Selection, YaraGenInputs, YaraGenOptions},
};
use std::{fs, ops::Range, path::Path};

const TARGET: &str = "yara_gen_target";

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Builds `source` with `/O2` and `flags` in a new scratch directory. `None`
/// (after a `NOT RUN` line) when the toolchain is absent.
fn build(source: &str, flags: &[&str]) -> Option<(msvc::ScratchDir, AnalysisSnapshot)> {
    let cl = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl())?;
    let scratch = msvc::new_scratch();
    let dll = corpus::require_found(
        msvc::MSVC_X64_LINK,
        msvc::build_fixture(
            &cl,
            &fixture(source),
            scratch.path(),
            "/O2",
            false,
            &[],
            flags,
        ),
    )?;
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    Some((scratch, snapshot))
}

fn export_rva(snapshot: &AnalysisSnapshot, name: &str) -> u32 {
    let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
    metadata
        .exports
        .as_ref()
        .expect("fixture exports")
        .entries
        .iter()
        .find(|export| export.names.iter().any(|export| export.text == name))
        .unwrap_or_else(|| panic!("no export {name}"))
        .target_rva
}

/// The file ranges of the function traversal at `rva`, one per contiguous
/// run of instructions, and the index of the run that holds `rva`. The
/// traversal follows tail calls, so later runs can be other functions (the
/// target's `jmp yara_gen_mix`); only the entry run is the target's own code.
fn traversal_runs(snapshot: &AnalysisSnapshot, rva: u32) -> (Vec<Range<usize>>, usize) {
    let base = snapshot.pe.image_base;
    let view = snapshot
        .disassemble_function(base + u64::from(rva), 512)
        .unwrap();
    let mut spans: Vec<_> = view
        .instructions
        .iter()
        .map(|i| (i.address, i.address + u64::from(i.size)))
        .collect();
    spans.sort_unstable();
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (start, end) in spans {
        match runs.last_mut() {
            Some(run) if start <= run.1 => run.1 = run.1.max(end),
            _ => runs.push((start, end)),
        }
    }
    let text = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.executable && section.contains_rva(rva))
        .unwrap();
    let offset = |va: u64| (va - base - u64::from(text.vaddr)) as usize + text.raw_ptr as usize;
    let entry = base + u64::from(rva);
    let entry_run = runs
        .iter()
        .position(|&(start, end)| start <= entry && entry < end)
        .expect("the traversal holds its entry");
    let runs = runs
        .into_iter()
        .map(|(start, end)| offset(start)..offset(end))
        .collect();
    (runs, entry_run)
}

/// The run of `runs` that holds `size` bytes at file offset `at`.
fn run_holding(runs: &[Range<usize>], at: usize, size: usize) -> Option<usize> {
    runs.iter()
        .position(|run| run.start <= at && at + size <= run.end)
}

fn rule_for(snapshot: &AnalysisSnapshot, rva: u32) -> GeneratedRule {
    let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
    let inputs = YaraGenInputs::from_metadata(snapshot, &metadata);
    yara_gen::generate(
        snapshot,
        Selection::Function {
            entry_rva: rva,
            max_instructions: yara_gen::MAX_INSTRUCTIONS,
        },
        &inputs,
        &YaraGenOptions {
            author: "fixture".into(),
            ..YaraGenOptions::default()
        },
        Cancellation::NEVER,
    )
    .unwrap()
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn msvc_rule_patterns_match_the_target_bytes_and_mask_its_addresses() {
    let Some((_scratch, snapshot)) = build("intel_yara_gen.c", &[]) else {
        return;
    };
    let target = export_rva(&snapshot, TARGET);
    let rule = rule_for(&snapshot, target);
    println!("{}", rule.text);
    let (runs, entry_run) = traversal_runs(&snapshot, target);
    assert!(!rule.patterns.is_empty());
    let mut masked_call = false;
    let mut masked_rip = false;
    let mut own_patterns = 0;
    for pattern in &rule.patterns {
        let span = pattern.span;
        let run = run_holding(&runs, span.file_offset, span.size);
        assert!(run.is_some(), "{pattern:?} outside the traversal {runs:?}");
        if run != Some(entry_run) {
            continue;
        }
        own_patterns += 1;
        let bytes = snapshot
            .file_bytes(span.file_offset..span.file_offset + span.size)
            .unwrap();
        let tokens: Vec<_> = pattern.hex.split(' ').collect();
        assert_eq!(tokens.len(), span.size);
        for (token, byte) in tokens.iter().zip(bytes) {
            if *token != "??" {
                assert_eq!(u8::from_str_radix(token, 16).unwrap(), *byte, "{pattern:?}");
            }
        }
        assert!(pattern.fixed_bytes >= yara_gen::MIN_FIXED_BYTES);
        for instruction in &pattern.instructions {
            let start = (instruction.rva - span.rva.unwrap()) as usize;
            let masked = |token: &&str| *token == "??";
            let own = &tokens[start.min(tokens.len())
                ..(start + usize::from(instruction.size)).min(tokens.len())];
            if instruction.text.starts_with("call ") {
                masked_call |= own.iter().skip(1).all(masked) && own.len() == 5;
            }
            if instruction.text.contains("[0x") && !instruction.text.starts_with("call") {
                masked_rip |= own.iter().filter(|token| masked(token)).count() >= 4;
            }
        }
    }
    assert!(own_patterns > 0, "no pattern from the target's own code");
    assert!(
        masked_call,
        "a direct call keeps its opcode and masks rel32"
    );
    assert!(
        masked_rip,
        "a RIP-relative table access masks its displacement"
    );
    // The target's distinctive multiplier stays literal, in its own code.
    assert!(
        rule.patterns.iter().any(|p| p.hex.contains("93 01 00 01")
            && run_holding(&runs, p.span.file_offset, p.span.size) == Some(entry_run)),
        "{}",
        rule.text
    );
}

#[cfg(feature = "yara-rules")]
#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn msvc_rule_from_build_a_hits_a_and_shifted_b_and_misses_goodware() {
    let Some((_a_dir, a)) = build("intel_yara_gen.c", &[]) else {
        return;
    };
    let Some((_b_dir, b)) = build("intel_yara_gen.c", &["/DSHIFT"]) else {
        return;
    };
    let target_a = export_rva(&a, TARGET);
    let target_b = export_rva(&b, TARGET);
    assert_ne!(target_a, target_b, "/DSHIFT must move the target");

    let rule = rule_for(&a, target_a);
    let validation = yara_gen::validate_against_sample(&a, &rule, Cancellation::NEVER).unwrap();
    assert!(validation.passed(), "{validation:#?}\n{}", rule.text);

    let report = b.yara_rules(&rule.text, Cancellation::NEVER).unwrap();
    assert_eq!(report.matching_rule_count, 1, "{}", rule.text);
    // Every hit lies in B's traversal from its target (the target and the
    // helper it calls), and at least one lies in the target's own code.
    let (runs_b, entry_run_b) = traversal_runs(&b, target_b);
    let hits = &report.rules[0].matches;
    assert!(hits.len() >= rule.patterns.len());
    let mut own_hits = 0;
    for hit in hits {
        let run = run_holding(&runs_b, hit.span.file_offset, hit.span.size);
        assert!(run.is_some(), "{hit:?} outside B's traversal {runs_b:?}");
        own_hits += usize::from(run == Some(entry_run_b));
    }
    assert!(own_hits > 0, "no hit in B's target itself: {hits:?}");

    for goodware in ["ir_integer.c", "ir_switch.c", "ir_calls.c"] {
        let Some((_dir, snapshot)) = build(goodware, &[]) else {
            return;
        };
        let report = snapshot
            .yara_rules(&rule.text, Cancellation::NEVER)
            .unwrap();
        assert_eq!(report.matching_rule_count, 0, "{goodware} matched");
    }
}
