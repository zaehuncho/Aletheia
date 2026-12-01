use aletheia_core::analysis::{self, AnalysisSnapshot};
use aletheia_core::arch::ArchId;
use aletheia_core::cancellation::{self, Cancellation};
use aletheia_core::disasm::DisassemblyLimits;
use aletheia_core::image::{ByteOrder, FileSpan};
use aletheia_core::pe;
use aletheia_core::program::{
    BindingSource, Coverage, ExportTarget, Format, LoadError, Origin, Program, RawSpec, SeedSource,
};
use aletheia_core::recovered;

#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

const BASE: u64 = 0x0040_1000;
const MACH_BASE: u64 = 0x1_0000_0000;
const INTEL: [u8; 6] = [0xb8, 42, 0, 0, 0, 0xc3];
const A64: [u8; 8] = [0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
const NEVER: Cancellation<'static> = Cancellation::NEVER;

fn write<const N: usize>(raw: &mut [u8], offset: usize, bytes: [u8; N]) {
    raw[offset..offset + N].copy_from_slice(&bytes);
}

fn le16(raw: &mut [u8], offset: usize, value: u16) {
    write(raw, offset, value.to_le_bytes());
}

fn le32(raw: &mut [u8], offset: usize, value: u32) {
    write(raw, offset, value.to_le_bytes());
}

fn le64(raw: &mut [u8], offset: usize, value: u64) {
    write(raw, offset, value.to_le_bytes());
}

// These builders use the existing portable-image fixture layouts.
fn elf64(machine: u16, order: ByteOrder, code: &[u8]) -> Vec<u8> {
    let mut raw = vec![0; 0x400];
    write(&mut raw, 0, *b"\x7fELF\x02\x01\x01");
    raw[5] = if order == ByteOrder::Big { 2 } else { 1 };
    let put16 = if order == ByteOrder::Big {
        |raw: &mut [u8], offset, value: u16| write(raw, offset, value.to_be_bytes())
    } else {
        le16
    };
    let put32 = if order == ByteOrder::Big {
        |raw: &mut [u8], offset, value: u32| write(raw, offset, value.to_be_bytes())
    } else {
        le32
    };
    let put64 = if order == ByteOrder::Big {
        |raw: &mut [u8], offset, value: u64| write(raw, offset, value.to_be_bytes())
    } else {
        le64
    };
    put16(&mut raw, 16, 2);
    put16(&mut raw, 18, machine);
    put32(&mut raw, 20, 1);
    put64(&mut raw, 24, BASE);
    put64(&mut raw, 32, 64);
    put16(&mut raw, 52, 64);
    put16(&mut raw, 54, 56);
    put16(&mut raw, 56, 2);
    for (at, flags, va, offset) in [(64, 5, BASE, 0x200), (120, 6, BASE + 0x1000, 0x300)] {
        put32(&mut raw, at, 1);
        put32(&mut raw, at + 4, flags);
        put64(&mut raw, at + 8, offset);
        put64(&mut raw, at + 16, va);
        put64(&mut raw, at + 32, 0x10);
        put64(&mut raw, at + 40, 0x20);
        put64(&mut raw, at + 48, 0x100);
    }
    raw[0x200..0x200 + code.len()].copy_from_slice(code);
    raw
}

fn macho64(machine: u32, subtype: u32, code: &[u8]) -> Vec<u8> {
    let mut raw = vec![0; 0x400];
    le32(&mut raw, 0, 0xfeedfacf);
    le32(&mut raw, 4, machine);
    le32(&mut raw, 8, subtype);
    le32(&mut raw, 12, 2);
    le32(&mut raw, 16, 3);
    le32(&mut raw, 20, 168);
    for (at, name, address, vm_size, file_offset, file_size, protection) in [
        (32, *b"__TEXT", MACH_BASE, 0x1000, 0, 0x300, 5),
        (104, *b"__DATA", MACH_BASE + 0x1000, 0x1000, 0x300, 0x100, 3),
    ] {
        le32(&mut raw, at, 0x19);
        le32(&mut raw, at + 4, 72);
        write(&mut raw, at + 8, name);
        le64(&mut raw, at + 24, address);
        le64(&mut raw, at + 32, vm_size);
        le64(&mut raw, at + 40, file_offset);
        le64(&mut raw, at + 48, file_size);
        le32(&mut raw, at + 56, protection);
        le32(&mut raw, at + 60, protection);
    }
    le32(&mut raw, 104 + 68, 1); // SG_HIGHVM on the data segment
    le32(&mut raw, 176, 0x80000028);
    le32(&mut raw, 180, 24);
    le64(&mut raw, 184, 0x200);
    raw[0x200..0x200 + code.len()].copy_from_slice(code);
    raw[0x300] = 0x5a;
    raw
}

fn universal() -> Vec<u8> {
    let mut raw = vec![0u8; 0x2400];
    write(&mut raw, 0, 0xcafebabe_u32.to_be_bytes());
    write(&mut raw, 4, 2_u32.to_be_bytes());
    for (index, machine, subtype, offset, code) in [
        (0, 0x0100_0007_u32, 3_u32, 0x1000_u32, INTEL.as_slice()),
        (1, 0x0100_000c, 0, 0x2000, A64.as_slice()),
    ] {
        let at = 8 + index * 20;
        write(&mut raw, at, machine.to_be_bytes());
        write(&mut raw, at + 4, subtype.to_be_bytes());
        write(&mut raw, at + 8, offset.to_be_bytes());
        write(&mut raw, at + 12, 0x400_u32.to_be_bytes());
        write(&mut raw, at + 16, 12_u32.to_be_bytes());
        let start = offset as usize;
        raw[start..start + 0x400].copy_from_slice(&macho64(machine, subtype, code));
    }
    raw
}

fn verify_two_instructions(program: &Program<'_>, entry: u64, code: &[u8], lengths: [usize; 2]) {
    let decoded = program
        .disassemble(&[entry], DisassemblyLimits::default(), NEVER)
        .unwrap();
    assert!(decoded.diagnostics.complete);
    assert_eq!(decoded.function_entries, [entry]);
    assert_eq!(
        decoded
            .instructions
            .iter()
            .map(|insn| (insn.address, insn.bytes.as_slice()))
            .collect::<Vec<_>>(),
        [
            (entry, &code[..lengths[0]]),
            (entry + lengths[0] as u64, &code[lengths[0]..])
        ]
    );
    assert!(decoded.instructions[1].is_ret);
}

#[test]
fn elf_x64_and_arm64_decode_from_link_time_addresses() {
    for (machine, arch, order, code, sizes) in [
        (
            62,
            ArchId::X86_64,
            ByteOrder::Little,
            INTEL.as_slice(),
            [5, 1],
        ),
        (
            183,
            ArchId::Aarch64,
            ByteOrder::Little,
            A64.as_slice(),
            [4, 4],
        ),
        (183, ArchId::Aarch64, ByteOrder::Big, A64.as_slice(), [4, 4]),
    ] {
        let snapshot = AnalysisSnapshot::from_bytes(elf64(machine, order, code));
        let program = Program::from_portable(&snapshot, 0, NEVER).unwrap();
        assert_eq!(
            (program.format, program.arch, program.address_bits),
            (Format::Elf, arch, 64)
        );
        assert_eq!(program.byte_order, order);
        assert_eq!(program.image_base, BASE);
        assert_eq!(program.entry, Some(BASE));
        assert_eq!(program.seeds[0].sources, [SeedSource::Entry]);
        assert_eq!(program.sample_sha256, snapshot.sha256(NEVER).unwrap());
        let mapped = program.map.bytes(BASE, code.len()).unwrap();
        let pinned = snapshot.file_bytes(0x200..0x200 + code.len()).unwrap();
        assert!(std::ptr::eq(mapped, pinned));
        assert_eq!(
            program.map.range_at(BASE + 0x10).unwrap().coverage(),
            Coverage::ZeroFilled
        );
        assert_eq!(
            program.map.range_at(BASE + 0x10).unwrap().origin,
            Origin::ElfLoad(0)
        );
        assert!(program.map.bytes(BASE + 0xf, 2).is_none());
        assert!(program.map.range_at(BASE + 0x20).is_none());
        verify_two_instructions(&program, BASE, code, sizes);
    }
}

#[test]
fn universal_mach_o_uses_an_explicit_slice_and_absolute_file_offsets() {
    let snapshot = AnalysisSnapshot::from_bytes(universal());
    let x64 = Program::from_portable(&snapshot, 0, NEVER).unwrap();
    let arm64 = Program::from_portable(&snapshot, 1, NEVER).unwrap();
    assert!(matches!(
        Program::from_portable(&snapshot, 2, NEVER),
        Err(LoadError::Slice(2))
    ));
    assert_eq!(
        (arm64.format, arm64.arch, arm64.image_base),
        (Format::MachO, ArchId::Aarch64, MACH_BASE)
    );
    let entry = MACH_BASE + 0x200;
    assert_eq!(arm64.entry, Some(entry));
    assert_eq!(arm64.rva(entry), Some(0x200));
    assert_ne!(arm64.map.bytes(entry, 4), x64.map.bytes(entry, 4));
    assert_eq!(
        arm64.map.range_at(entry).unwrap().file_span(),
        Some(FileSpan {
            offset: 0x2000,
            length: 0x300
        })
    );
    assert_eq!(
        arm64.map.range_at(MACH_BASE + 0x1000).unwrap().coverage(),
        Coverage::ZeroFilled
    );
    assert_eq!(arm64.map.bytes(MACH_BASE + 0x1f00, 1).unwrap(), [0x5a]);
    assert_eq!(
        arm64
            .map
            .range_at(MACH_BASE + 0x1f00)
            .unwrap()
            .file_span()
            .unwrap()
            .offset,
        0x2300
    );
    assert_eq!(arm64.map.code_regions().len(), 1);
    verify_two_instructions(&arm64, entry, &A64, [4, 4]);
}

#[test]
fn raw_ranges_borrow_exact_bytes_and_never_invent_a_seed() {
    for (arch, code, lengths) in [
        (ArchId::X86_32, INTEL.as_slice(), [5, 1]),
        (ArchId::X86_64, INTEL.as_slice(), [5, 1]),
        (ArchId::Aarch64, A64.as_slice(), [4, 4]),
    ] {
        let raw = [&[0xcc][..], code, &[0xcc][..]].concat();
        let mut spec = RawSpec {
            arch,
            base: BASE,
            entries: vec![],
            file_range: 1..1 + code.len(),
        };
        let unseeded = Program::from_raw(&raw, &spec, NEVER).unwrap();
        assert!(unseeded.entry.is_none() && unseeded.seeds.is_empty());
        assert!(
            unseeded
                .disassemble(&[], DisassemblyLimits::default(), NEVER)
                .unwrap()
                .instructions
                .is_empty()
        );
        spec.entries = vec![BASE, BASE];
        let program = Program::from_raw(&raw, &spec, NEVER).unwrap();
        assert_eq!(program.format, Format::Raw);
        assert_eq!(program.entry, Some(BASE));
        assert_eq!(program.seeds.len(), 1);
        assert_eq!(program.seeds[0].sources, [SeedSource::Explicit]);
        assert!(std::ptr::eq(
            program.map.bytes(BASE, code.len()).unwrap(),
            &raw[spec.file_range]
        ));
        verify_two_instructions(&program, BASE, code, lengths);
    }
}

#[test]
fn raw_rejects_invalid_ranges_entries_and_cancellation() {
    let mut spec = RawSpec {
        arch: ArchId::Aarch64,
        base: BASE,
        entries: vec![BASE + 1],
        file_range: 0..A64.len(),
    };
    assert!(
        matches!(Program::from_raw(&A64, &spec, NEVER), Err(LoadError::Entry(va)) if va == BASE + 1)
    );
    spec.entries.clear();
    spec.file_range.end += 1;
    assert!(matches!(
        Program::from_raw(&A64, &spec, NEVER),
        Err(LoadError::Mapping(_))
    ));
    spec.file_range.end -= 1;
    spec.base = u64::MAX;
    assert!(matches!(
        Program::from_raw(&A64, &spec, NEVER),
        Err(LoadError::Mapping(_))
    ));
    spec.arch = ArchId::X86_32;
    spec.base = (1u64 << 32) - 4;
    assert!(matches!(
        Program::from_raw(&A64, &spec, NEVER),
        Err(LoadError::Mapping(_))
    ));

    assert!(matches!(
        Program::from_raw(&A64, &spec, Cancellation::new(&|| true)),
        Err(LoadError::Cancelled(_))
    ));
}

#[test]
fn pe_loader_maps_sections_and_adapts_entry_exports_imports_and_unwind() {
    let mut builder = pe_builder::PeBuilder::pe32_plus();
    let text = builder.section_with_virtual_size(".text", &INTEL, 0x300, pe_builder::CODE);
    builder.entry(text, 0).export("fixture_entry", text, 0);
    builder.import("KERNEL32.dll", &[pe_builder::Import::named("GetTickCount")]);
    let start_rva = builder.section_rva(text);
    let mut unwind = Vec::new();
    unwind.extend_from_slice(&start_rva.to_le_bytes());
    unwind.extend_from_slice(&(start_rva + INTEL.len() as u32).to_le_bytes());
    unwind.extend_from_slice(&(start_rva + 0x1000 + 12).to_le_bytes());
    unwind.extend_from_slice(&[1, 0, 0, 0]);
    let section = builder.section(".pdata", &unwind, pe_builder::RDATA);
    builder.directory(pe_builder::DIR_EXCEPTION, section, 0, 12);
    let built = builder.build();
    let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
    let program = Program::from_pe(&snapshot, NEVER).unwrap();
    let entry = program.image_base + u64::from(start_rva);
    assert_eq!(program.entry, Some(entry));
    assert_eq!(program.rva(entry), Some(u64::from(start_rva)));
    assert_eq!(program.map.bytes(program.image_base, 2).unwrap(), b"MZ");
    assert_eq!(
        program.map.range_at(entry + 0x200).unwrap().coverage(),
        Coverage::ZeroFilled
    );
    assert_eq!(program.exports[0].target, ExportTarget::Code(entry));
    assert_eq!(program.exports[0].names, ["fixture_entry"]);
    assert_eq!(program.symbols[0].va, entry);
    assert!(program.seeds[0].sources.contains(&SeedSource::Export));
    assert_eq!(program.bindings[0].source, BindingSource::ImportTable);
    assert_eq!(program.bindings[0].symbol, "GetTickCount");
    assert!(program.map.bytes(program.bindings[0].slot_va, 8).is_some());
    assert_eq!(program.unwind[0].start, entry);
    assert_eq!(program.unwind[0].end, entry + INTEL.len() as u64);
    verify_two_instructions(&program, entry, &INTEL, [5, 1]);
}

#[test]
fn recovered_artifact_maps_captured_bytes_and_leaves_missing_memory_unavailable() {
    let manifest = serde_json::json!({
        "machine": "x64",
        "entry_va": BASE,
        "mappings": [
            {"base_va": BASE + 0x1000, "memory_size": 16, "readable": true, "writable": true, "executable": false},
            {"base_va": BASE, "memory_size": 12, "readable": true, "writable": false, "executable": true,
             "payload": {"offset": 0, "byte_len": INTEL.len()}}
        ],
        "capture": {"event": "fixture"},
        "imports": {"coverage": "partial", "entries": [{
            "slot_va": BASE + 0x1000, "library": "fixture.dll", "symbol": "known_symbol"
        }]}
    });
    let artifact = recovered::encode(&serde_json::to_vec(&manifest).unwrap(), &INTEL).unwrap();
    let snapshot = recovered::Snapshot::from_bytes(artifact, NEVER).unwrap();
    let program = Program::from_recovered(&snapshot, NEVER).unwrap();
    assert_eq!(program.sample_sha256, snapshot.metadata().sha256);
    assert_eq!(
        (program.format, program.entry),
        (Format::Recovered, Some(BASE))
    );
    assert_eq!(program.map.ranges().len(), 3);
    let backing = program.map.range_at(BASE).unwrap();
    assert_eq!(
        backing.origin,
        Origin::Recovered {
            sha256: program.sample_sha256.clone(),
            mapping: 1
        }
    );
    let offset = snapshot.metadata().payload_file_offset;
    let captured = snapshot
        .captured_file_bytes(offset..offset + INTEL.len())
        .unwrap();
    assert!(std::ptr::eq(backing.file_bytes().unwrap(), captured));
    for va in [BASE + INTEL.len() as u64, BASE + 0x1000] {
        assert_eq!(
            program.map.range_at(va).unwrap().coverage(),
            Coverage::Unavailable
        );
        assert!(program.map.bytes(va, 1).is_none());
    }
    assert_eq!(program.bindings[0].source, BindingSource::Capture);
    assert!(
        program
            .diagnostics
            .iter()
            .any(|warning| warning.contains("unavailable"))
    );
    verify_two_instructions(&program, BASE, &INTEL, [5, 1]);
    assert_eq!(
        serde_json::to_value(
            program
                .disassemble(&[BASE], DisassemblyLimits::default(), NEVER)
                .unwrap()
                .instructions
        )
        .unwrap(),
        serde_json::to_value(
            snapshot
                .disassemble(BASE, 32, true, NEVER)
                .unwrap()
                .instructions
        )
        .unwrap(),
    );
}

#[test]
fn overlapping_pe_virtual_ranges_are_refused_before_disassembly() {
    let mut builder = pe_builder::PeBuilder::pe32_plus();
    let entry = builder.section(".text", &INTEL, pe_builder::CODE);
    builder.entry(entry, 0);
    builder.section(".extra", &[0xc3], pe_builder::CODE);
    let mut built = builder.build();
    let second_rva_field = built.layout.section_table + 40 + 12;
    le32(&mut built.bytes, second_rva_field, built.layout.entry_rva);
    let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
    assert!(snapshot.pe.ok);
    assert!(matches!(
        Program::from_pe(&snapshot, NEVER),
        Err(LoadError::Mapping("virtual ranges overlap"))
    ));
}
