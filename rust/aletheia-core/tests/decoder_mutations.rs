use aletheia_core::disasm::{
    DisassemblyLimits, DisassemblyResult, build_cfg, disassemble_linear_bounded,
    disassemble_recursive_bounded,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

#[path = "../../test-support/mutations.rs"]
mod mutations;

#[test]
fn bounded_decoder_mutation_corpus() {
    let started = Instant::now();
    let seeds: [&[u8]; 4] = [
        // Integer arithmetic, a conditional edge, and a backward jump.
        b"\x31\xc0\x83\xc0\x01\x83\xf8\x04\x73\x02\xeb\xf6\xc3",
        // Direct call, RIP-relative load in x64, and indirect jump.
        b"\xe8\x06\x00\x00\x00\x8b\x05\x04\x00\x00\x00\xff\xe0\xc3",
        // Overlong prefixes followed by a return and an incomplete opcode.
        b"\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\xc3\x0f",
        // Branch enters an instruction body. The recursive result can overlap.
        b"\x75\x02\xb8\x00\xc3\x00\x00\xc3",
    ];
    let mut cases = 0;
    for (seed_index, seed) in seeds.into_iter().enumerate() {
        for (case, bytes) in
            mutations::byte_mutations(seed, 256, 0x6157 + seed_index as u64).enumerate()
        {
            let base = match case % 7 {
                0 => u64::MAX,
                1 => u64::MAX - bytes.len() as u64,
                2 => u64::from(u32::MAX) - 3,
                _ => 0x401000,
            };
            let bits = if case % 2 == 0 { 64 } else { 32 };
            let limits = DisassemblyLimits {
                max_instructions: case % 17,
                max_decode_attempts: case % 23,
                max_work_items: case % 11,
                follow_calls: case % 3 == 0,
            };
            let entries = [base, base.saturating_add(2), base, base.saturating_sub(1)];
            let results = [
                disassemble_linear_bounded(&bytes, base, bits, limits),
                disassemble_recursive_bounded(&bytes, base, &entries, bits, limits),
            ];
            for (mode, result) in results.iter().enumerate() {
                check_result(result, &bytes, base, limits, (seed_index, case, mode));
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 2048);
    eprintln!("{cases} decoder runs checked in {:?}", started.elapsed());
}

fn check_result(
    result: &DisassemblyResult,
    bytes: &[u8],
    base: u64,
    limits: DisassemblyLimits,
    case: (usize, usize, usize),
) {
    let diagnostics = &result.diagnostics;
    assert!(
        result.instructions.len() <= limits.max_instructions,
        "{case:?}"
    );
    assert!(
        diagnostics.decode_attempts <= limits.max_decode_attempts,
        "{case:?}"
    );
    assert!(diagnostics.work_items <= limits.max_work_items, "{case:?}");
    assert_eq!(
        diagnostics.complete,
        diagnostics.stop_reason.is_none(),
        "{case:?}"
    );
    assert!(
        diagnostics.invalid_instructions <= diagnostics.decode_attempts,
        "{case:?}"
    );
    for entry in &result.function_entries {
        assert!(
            entry
                .checked_sub(base)
                .is_some_and(|off| off < bytes.len() as u64),
            "{case:?}"
        );
    }

    let mut ends = BTreeMap::new();
    for instruction in &result.instructions {
        let offset = instruction.address.checked_sub(base).unwrap() as usize;
        let size = instruction.size as usize;
        assert!((1..=15).contains(&size), "{case:?}");
        assert_eq!(
            bytes.get(offset..offset + size),
            Some(instruction.bytes.as_slice()),
            "{case:?}"
        );
        assert!(
            ends.insert(instruction.address, instruction.end())
                .is_none(),
            "{case:?}"
        );
    }
    let cfg = build_cfg(&result.instructions);
    let block_starts: BTreeSet<_> = cfg.iter().map(|block| block.start).collect();
    let mut seen = BTreeSet::new();
    for block in &cfg {
        assert_eq!(block.instructions.first(), Some(&block.start), "{case:?}");
        assert_eq!(
            ends.get(block.instructions.last().unwrap()),
            Some(&block.end),
            "{case:?}"
        );
        for address in &block.instructions {
            assert!(
                ends.contains_key(address) && seen.insert(*address),
                "{case:?}"
            );
        }
        assert!(
            block
                .succs
                .iter()
                .all(|target| block_starts.contains(target)),
            "{case:?}"
        );
    }
    assert_eq!(seen.len(), ends.len(), "{case:?}");
}
