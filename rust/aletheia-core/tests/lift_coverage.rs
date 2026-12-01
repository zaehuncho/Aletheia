use aletheia_core::{
    analysis::{self, AnalysisError, AnalysisSnapshot},
    arm64,
    cancellation::{self, Cancellation},
    disasm::{DisassemblyLimits, DisassemblyStopReason},
    ir::Operation,
    lift_coverage::{Counts, Lifter, analyze},
    pe,
};
use iced_x86::{Decoder, DecoderOptions};
use pe_builder::PeBuilder;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

const CODE: u32 = 0x6000_0020;

fn mixed_x64() -> pe_builder::BuiltPe {
    let mut image = PeBuilder::pe32_plus();
    let entry = image.section(
        ".text",
        &[
            0xf3, 0x0f, 0x58, 0xc1, // addss xmm0,xmm1 (mandatory F3)
            0xc5, 0xf8, 0x58, 0xc1, // vaddps xmm0,xmm0,xmm1
            0xd9, 0xe8, // fld1
            0xf3, 0xa4, // rep movsb
            0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0, // mov rax,gs:[0x60]
            0xf0, 0x0f, 0xb1, 0x08, // lock cmpxchg [rax],ecx
            0xf7, 0xd8, // neg eax
            0x0f, 0x94, 0xc0, // sete al
            0xc3, // ret
            0x90, 0x90, // deliberately unreachable bytes
        ],
        CODE,
    );
    let other = image.section(".other", &[0xb8, 1, 0, 0, 0, 0xc3], CODE);
    image
        .entry(entry, 0)
        .export("entry_alias", entry, 0)
        .export("other_entry", other, 0);
    image.build()
}

fn lifted(count: usize) -> Counts {
    Counts {
        lifted: count,
        ..Counts::default()
    }
}

fn unknown(count: usize) -> Counts {
    Counts {
        unknown: count,
        ..Counts::default()
    }
}

fn include(bucket: &mut BTreeMap<String, Counts>, name: String, unknown: bool) {
    let entry = bucket.entry(name).or_default();
    if unknown {
        entry.unknown += 1;
    } else {
        entry.lifted += 1;
    }
}

#[test]
fn x64_counts_agree_with_the_decoder_and_lifter_for_every_catalog_seed() {
    let fixture = mixed_x64();
    let image = AnalysisSnapshot::from_bytes(fixture.bytes);
    let census = analyze(&image, DisassemblyLimits::default(), Cancellation::NEVER).unwrap();
    assert!(census.complete, "{:?}", census.warnings);
    assert_eq!(census.lifter, Lifter::X86_64);
    assert_eq!((census.catalog_seeds, census.mapped_seeds), (2, 2));
    assert_eq!(census.recursive.counts.total(), 11);

    let mut mnemonic = BTreeMap::new();
    let mut extension = BTreeMap::new();
    for seed in &image.function_catalog.candidates {
        let addr = u64::from(seed.rva);
        let ir = image.lift_ir(addr, 40).unwrap();
        let decoded = image.disassemble_function(addr, 40).unwrap();
        assert_eq!(ir.instructions.len(), decoded.instructions.len());
        for (op, row) in ir.instructions.iter().zip(&decoded.instructions) {
            let unsupported = matches!(op.operation, Operation::Unknown { .. });
            assert_eq!(row.address, op.source.va);
            let instruction =
                Decoder::with_ip(64, &row.bytes, row.address, DecoderOptions::NONE).decode();
            include(
                &mut mnemonic,
                format!("{:?}", instruction.mnemonic()).to_ascii_lowercase(),
                unsupported,
            );
            for feature in instruction.cpuid_features() {
                include(&mut extension, format!("{feature:?}"), unsupported);
            }
        }
    }
    let pass = &census.recursive;
    assert_eq!(pass.by_mnemonic, mnemonic);
    assert_eq!(pass.by_isa_extension, extension);
    assert_eq!(pass.by_mnemonic["addss"], lifted(1));
    assert_eq!(pass.by_mnemonic["vaddps"], lifted(1));
    assert_eq!(pass.by_mnemonic["fld1"], unknown(1));
    assert_eq!(pass.by_mnemonic["movsb"], lifted(1));
    assert_eq!(pass.by_mnemonic["neg"], lifted(1));
    assert_eq!(pass.by_mnemonic["sete"], lifted(1));
    assert_eq!(
        pass.by_mnemonic["mov"],
        Counts {
            lifted: 1,
            unknown: 1,
            no_lifter: 0
        }
    );
    assert_eq!(
        pass.by_prefix,
        BTreeMap::from([("lock".into(), unknown(1)), ("rep".into(), lifted(1))])
    );
    assert_eq!(pass.by_segment, BTreeMap::from([("gs".into(), unknown(1))]));
    assert!(!pass.may_decode_data);
    assert!(census.linear.may_decode_data);
    assert!(!pass.by_mnemonic.contains_key("nop"));
    assert!(census.linear.by_mnemonic["nop"].total() >= 2);
}

#[test]
fn pe32_and_arm64_use_their_own_lift_status() {
    let mut x86 = PeBuilder::pe32();
    let text = x86.section(".text", &[0x31, 0xc0, 0xc3], CODE);
    x86.entry(text, 0);
    let image = AnalysisSnapshot::from_bytes(x86.build().bytes);
    let census = analyze(&image, DisassemblyLimits::default(), Cancellation::NEVER).unwrap();
    assert_eq!(census.lifter, Lifter::NoLifter);
    assert_eq!(
        census.recursive.counts,
        Counts {
            no_lifter: 2,
            ..Counts::default()
        }
    );
    assert_eq!(census.recursive.by_mnemonic["xor"].no_lifter, 1);

    let words = [
        0x1e62_2820u32, // fadd d0,d1,d2
        0xd65f_03c0,    // ret
        0xd503_201f,    // nop beyond the first function
        0xd65f_03c0,    // exported ret
    ];
    let code: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    let mut arm = PeBuilder::pe32_plus();
    let text = arm.section(".text", &code, CODE);
    arm.machine(0xaa64)
        .entry(text, 0)
        .export("arm64_export", text, 12)
        .export("unaligned", text, 1);
    let image = AnalysisSnapshot::from_bytes(arm.build().bytes);
    let evidence = image
        .analyze_arm64(0, 10, true, Cancellation::NEVER)
        .unwrap();
    assert!(matches!(
        evidence.effects[0].effect,
        arm64::Effect::Unsupported { .. }
    ));
    let census = analyze(&image, DisassemblyLimits::default(), Cancellation::NEVER).unwrap();
    assert_eq!(census.lifter, Lifter::Arm64);
    assert_eq!((census.catalog_seeds, census.mapped_seeds), (2, 2));
    assert_eq!(
        census.recursive.counts,
        Counts {
            lifted: 2,
            unknown: 1,
            no_lifter: 0
        }
    );
    assert_eq!(
        census.recursive.by_isa_extension["aarch64"],
        census.recursive.counts
    );
    assert_eq!(census.recursive.by_mnemonic["fadd"], unknown(1));
    assert_eq!(census.recursive.by_mnemonic["ret"], lifted(2));
}

#[test]
fn budgets_apply_to_each_pass_across_regions_and_cancellation_is_reported() {
    let image = AnalysisSnapshot::from_bytes(mixed_x64().bytes);
    let limits = DisassemblyLimits {
        max_instructions: 300,
        ..DisassemblyLimits::default()
    };
    let census = analyze(&image, limits, Cancellation::NEVER).unwrap();
    assert!(census.recursive.diagnostics.complete);
    assert_eq!(census.recursive.counts.total(), 11);
    assert!(!census.complete);
    assert_eq!(census.linear.counts.total(), 300);
    assert_eq!(
        census.linear.diagnostics.stop_reason,
        Some(DisassemblyStopReason::InstructionLimit)
    );
    assert_eq!(census.linear.by_mnemonic["ret"].total(), 2);

    let limits = DisassemblyLimits {
        max_decode_attempts: 2,
        ..limits
    };
    let census = analyze(&image, limits, Cancellation::NEVER).unwrap();
    for scan in [&census.recursive, &census.linear] {
        assert_eq!(scan.diagnostics.decode_attempts, 2);
        assert_eq!(
            scan.diagnostics.stop_reason,
            Some(DisassemblyStopReason::DecodeLimit)
        );
    }
    let stopped = || true;
    assert!(matches!(
        analyze(&image, limits, Cancellation::new(&stopped)),
        Err(AnalysisError::Cancelled(_))
    ));
}

struct TempPe(PathBuf);

impl Drop for TempPe {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn cli_emits_the_optional_census_with_both_analysis_entry_points() {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let fixture = TempPe(std::env::temp_dir().join(format!(
        "aletheia lift coverage {} {time}.exe",
        std::process::id()
    )));
    fs::write(&fixture.0, mixed_x64().bytes).unwrap();

    let run = |modern: bool, coverage: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_aletheia"));
        if modern {
            command.arg("analyze");
        }
        command.arg(&fixture.0);
        if coverage {
            command.arg("--lift-coverage");
        }
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice::<Value>(&result.stdout).unwrap()
    };
    let modern = run(true, true);
    assert_eq!(modern, run(false, true));
    assert!(modern["errors"].as_array().unwrap().is_empty());
    assert!(modern["disassembly"].is_null());
    assert!(modern["decompiled"].is_null());
    assert_eq!(modern["lift_coverage"]["schema_version"], 1);
    assert_eq!(modern["lift_coverage"]["lifter"], "x86_64");
    assert_eq!(
        modern["lift_coverage"]["recursive"]["may_decode_data"],
        false
    );
    assert_eq!(modern["lift_coverage"]["linear"]["may_decode_data"], true);
    assert!(run(false, false).get("lift_coverage").is_none());

    let mut dll = PeBuilder::pe32_plus();
    let text = dll.section(".text", &[0xc3], CODE);
    dll.dll().export("only_function", text, 0);
    fs::write(&fixture.0, dll.build().bytes).unwrap();
    let export_only = run(true, true);
    assert_eq!(export_only["pe"]["entry_rva"], 0);
    assert_eq!(export_only["lift_coverage"]["catalog_seeds"], 1);
    assert_eq!(
        export_only["lift_coverage"]["recursive"]["counts"]["lifted"],
        1
    );
}
