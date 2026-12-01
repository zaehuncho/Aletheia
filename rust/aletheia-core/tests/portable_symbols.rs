use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::image::{
    Error, Image,
    symbols::{Limits, Source, SymbolTable, read},
};
use object::{elf, macho};

#[path = "../../test-support/mutations.rs"]
mod mutations;

const NEVER: Cancellation<'static> = Cancellation::NEVER;
const ELF_BASE: u64 = 0x401000;
const MACH_BASE: u64 = 0x1_0000_0000;

fn put<const N: usize>(raw: &mut [u8], at: usize, bytes: [u8; N]) {
    raw[at..at + N].copy_from_slice(&bytes);
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

impl Order {
    fn u16(self, raw: &mut [u8], at: usize, value: u16) {
        put(
            raw,
            at,
            match self {
                Self::Little => value.to_le_bytes(),
                Self::Big => value.to_be_bytes(),
            },
        );
    }

    fn u32(self, raw: &mut [u8], at: usize, value: u32) {
        put(
            raw,
            at,
            match self {
                Self::Little => value.to_le_bytes(),
                Self::Big => value.to_be_bytes(),
            },
        );
    }

    fn u64(self, raw: &mut [u8], at: usize, value: u64) {
        put(
            raw,
            at,
            match self {
                Self::Little => value.to_le_bytes(),
                Self::Big => value.to_be_bytes(),
            },
        );
    }
}

fn elf64(order: Order, machine: u16) -> Vec<u8> {
    let mut raw = vec![0; 0x800];
    put(&mut raw, 0, *b"\x7fELF\x02\x01\x01");
    raw[5] = match order {
        Order::Little => elf::ELFDATA2LSB,
        Order::Big => elf::ELFDATA2MSB,
    };
    order.u16(&mut raw, 16, elf::ET_EXEC);
    order.u16(&mut raw, 18, machine);
    order.u32(&mut raw, 20, 1);
    order.u64(&mut raw, 24, ELF_BASE);
    order.u64(&mut raw, 32, 64);
    order.u64(&mut raw, 40, 0x400);
    order.u16(&mut raw, 52, 64);
    order.u16(&mut raw, 54, 56);
    order.u16(&mut raw, 56, 1);
    order.u16(&mut raw, 58, 64);
    order.u16(&mut raw, 60, 7);
    order.u32(&mut raw, 64, elf::PT_LOAD);
    order.u32(&mut raw, 68, elf::PF_R | elf::PF_X);
    order.u64(&mut raw, 72, 0x100);
    order.u64(&mut raw, 80, ELF_BASE);
    order.u64(&mut raw, 96, 0x80);
    order.u64(&mut raw, 104, 0x100);
    order.u64(&mut raw, 112, 0x100);
    raw[0x100..0x180].fill(0xcc);

    let strings = b"\0entry\0alias\0later\0\xffraw\0";
    raw[0x320..0x320 + strings.len()].copy_from_slice(strings);
    for (i, (kind, flags, va, offset, size, link, entsize)) in [
        (
            elf::SHT_PROGBITS,
            elf::SHF_ALLOC | elf::SHF_EXECINSTR,
            ELF_BASE,
            0x100,
            0x60,
            0,
            0,
        ),
        (
            elf::SHT_PROGBITS,
            elf::SHF_ALLOC,
            ELF_BASE + 0x60,
            0x160,
            0x20,
            0,
            0,
        ),
        (elf::SHT_STRTAB, 0, 0, 0x320, strings.len() as u64, 0, 0),
        (elf::SHT_SYMTAB, 0, 0, 0x200, 8 * 24, 3, 24),
        (elf::SHT_DYNSYM, 0, 0, 0x2c0, 4 * 24, 3, 24),
        (elf::SHT_SYMTAB_SHNDX, 0, 0, 0x380, 8 * 4, 4, 4),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x400 + (i + 1) * 64;
        order.u32(&mut raw, at + 4, kind);
        order.u64(&mut raw, at + 8, u64::from(flags));
        order.u64(&mut raw, at + 16, va);
        order.u64(&mut raw, at + 24, offset);
        order.u64(&mut raw, at + 32, size);
        order.u32(&mut raw, at + 40, link);
        order.u64(&mut raw, at + 56, entsize);
    }
    let mut symbol = |at, name, kind, index, va, size| {
        order.u32(&mut raw, at, name);
        raw[at + 4] = 0x10 | kind;
        order.u16(&mut raw, at + 6, index);
        order.u64(&mut raw, at + 8, va);
        order.u64(&mut raw, at + 16, size);
    };
    for (i, (name, kind, index, offset, size)) in [
        (1, elf::STT_FUNC, 1, 0, 8),
        (1, elf::STT_FUNC, elf::SHN_UNDEF, 0, 0),
        (1, elf::STT_OBJECT, 1, 0x10, 4),
        (1, elf::STT_FUNC, 2, 0x60, 4),
        (1, elf::STT_FUNC, 1, 0x20, 0x80),
        (7, elf::STT_FUNC, elf::SHN_XINDEX, 0x10, 0),
        (19, elf::STT_FUNC, 1, 0x20, 4),
    ]
    .into_iter()
    .enumerate()
    {
        symbol(
            0x200 + (i + 1) * 24,
            name,
            kind,
            index,
            ELF_BASE + offset,
            size,
        );
    }
    symbol(0x2c0 + 24, 7, elf::STT_FUNC, 1, ELF_BASE, 8);
    symbol(0x2c0 + 48, 13, elf::STT_FUNC, 1, ELF_BASE + 0x30, 4);
    symbol(0x2c0 + 72, 1, elf::STT_GNU_IFUNC, 1, ELF_BASE + 0x40, 8);
    order.u32(&mut raw, 0x380 + 6 * 4, 1);
    raw
}

fn macho64(machine: u32, subtype: u32) -> Vec<u8> {
    let mut raw = vec![0; 0x500];
    let w = Order::Little;
    w.u32(&mut raw, 0, macho::MH_MAGIC_64);
    w.u32(&mut raw, 4, machine);
    w.u32(&mut raw, 8, subtype);
    w.u32(&mut raw, 12, macho::MH_EXECUTE);
    w.u32(&mut raw, 16, 4);
    w.u32(&mut raw, 20, 296);
    let at = 32;
    w.u32(&mut raw, at, macho::LC_SEGMENT_64);
    w.u32(&mut raw, at + 4, 232);
    put(&mut raw, at + 8, *b"__TEXT");
    w.u64(&mut raw, at + 24, MACH_BASE);
    w.u64(&mut raw, at + 32, 0x1000);
    w.u64(&mut raw, at + 48, 0x300);
    w.u32(&mut raw, at + 56, 5);
    w.u32(&mut raw, at + 60, 5);
    w.u32(&mut raw, at + 64, 2);
    for (at, name, offset, flags) in [
        (104, *b"__text\0", 0x200, macho::S_ATTR_PURE_INSTRUCTIONS),
        (184, *b"__const", 0x280, 0),
    ] {
        put(&mut raw, at, name);
        put(&mut raw, at + 16, *b"__TEXT");
        w.u64(&mut raw, at + 32, MACH_BASE + u64::from(offset));
        w.u64(&mut raw, at + 40, 0x40);
        w.u32(&mut raw, at + 48, offset);
        w.u32(&mut raw, at + 64, flags);
    }
    w.u32(&mut raw, 264, macho::LC_MAIN);
    w.u32(&mut raw, 268, 24);
    w.u64(&mut raw, 272, 0x200);
    w.u32(&mut raw, 288, macho::LC_SYMTAB);
    w.u32(&mut raw, 292, 24);
    w.u32(&mut raw, 296, 0x300);
    w.u32(&mut raw, 300, 6);
    w.u32(&mut raw, 304, 0x380);
    let strings = b"\0_good\0_alt\0_data\0_bad\0_hint\0";
    w.u32(&mut raw, 308, strings.len() as u32);
    raw[0x380..0x380 + strings.len()].copy_from_slice(strings);
    w.u32(&mut raw, 312, macho::LC_FUNCTION_STARTS);
    w.u32(&mut raw, 316, 16);
    w.u32(&mut raw, 320, 0x420);
    w.u32(&mut raw, 324, 4);
    put(&mut raw, 0x420, [0x80, 0x04, 0x20, 0]);
    for (index, (name, kind, section, desc, offset)) in [
        (1, macho::N_SECT | macho::N_EXT, 1, 0, 0x200),
        (7, macho::N_SECT, 1, macho::N_ALT_ENTRY, 0x210),
        (12, macho::N_SECT, 2, 0, 0x280),
        (18, macho::N_SECT, 2, 0, 0x220),
        (18, macho::N_UNDF, 0, 0, 0),
        (23, macho::N_SECT, 1, 0, 0x230),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x300 + index * 16;
        w.u32(&mut raw, at, name);
        raw[at + 4] = kind;
        raw[at + 5] = section;
        w.u16(&mut raw, at + 6, desc);
        w.u64(
            &mut raw,
            at + 8,
            if offset == 0 { 0 } else { MACH_BASE + offset },
        );
    }
    raw
}

fn elf32() -> Vec<u8> {
    let mut raw = vec![0; 0x300];
    let w = Order::Little;
    put(&mut raw, 0, *b"\x7fELF\x01\x01\x01");
    w.u16(&mut raw, 16, elf::ET_EXEC);
    w.u16(&mut raw, 18, elf::EM_386);
    w.u32(&mut raw, 20, 1);
    w.u32(&mut raw, 24, ELF_BASE as u32);
    w.u32(&mut raw, 28, 52);
    w.u32(&mut raw, 32, 0x200);
    w.u16(&mut raw, 40, 52);
    w.u16(&mut raw, 42, 32);
    w.u16(&mut raw, 44, 1);
    w.u16(&mut raw, 46, 40);
    w.u16(&mut raw, 48, 4);
    w.u32(&mut raw, 52, elf::PT_LOAD);
    w.u32(&mut raw, 56, 0x100);
    w.u32(&mut raw, 60, ELF_BASE as u32);
    w.u32(&mut raw, 68, 0x10);
    w.u32(&mut raw, 72, 0x20);
    w.u32(&mut raw, 76, elf::PF_R | elf::PF_X);
    w.u32(&mut raw, 80, 0x100);
    raw[0x100] = 0xc3;
    put(&mut raw, 0x180, *b"\0leaf\0");
    w.u32(&mut raw, 0x150, 1);
    w.u32(&mut raw, 0x154, ELF_BASE as u32);
    w.u32(&mut raw, 0x158, 1);
    raw[0x15c] = elf::STT_FUNC;
    w.u16(&mut raw, 0x15e, 1);
    for (index, (kind, flags, va, off, len, link, entry_size)) in [
        (
            elf::SHT_PROGBITS,
            elf::SHF_ALLOC | elf::SHF_EXECINSTR,
            ELF_BASE as u32,
            0x100,
            0x10,
            0,
            0,
        ),
        (elf::SHT_STRTAB, 0, 0, 0x180, 6, 0, 0),
        (elf::SHT_SYMTAB, 0, 0, 0x140, 32, 2, 16),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x200 + (index + 1) * 40;
        w.u32(&mut raw, at + 4, kind);
        w.u32(&mut raw, at + 8, flags);
        w.u32(&mut raw, at + 12, va);
        w.u32(&mut raw, at + 16, off);
        w.u32(&mut raw, at + 20, len);
        w.u32(&mut raw, at + 24, link);
        w.u32(&mut raw, at + 36, entry_size);
    }
    raw
}

fn image(snapshot: &AnalysisSnapshot) -> &Image {
    &snapshot.portable_images().unwrap().unwrap().images()[0]
}

fn inventory(snapshot: &AnalysisSnapshot, limits: Limits) -> SymbolTable<'_> {
    read(
        snapshot.file_bytes(0..snapshot.byte_len()).unwrap(),
        image(snapshot),
        limits,
        NEVER,
    )
    .unwrap()
}

#[test]
fn elf_keeps_exact_function_records_and_both_table_sources() {
    for (order, machine) in [
        (Order::Little, elf::EM_X86_64),
        (Order::Big, elf::EM_AARCH64),
    ] {
        let snapshot = AnalysisSnapshot::from_bytes(elf64(order, machine));
        let table = inventory(&snapshot, Limits::default());
        let symbols: Vec<_> = table
            .symbols
            .iter()
            .map(|s| (s.va, s.size, s.name, s.evidence.source))
            .collect();
        assert_eq!(
            symbols,
            [
                (
                    ELF_BASE,
                    Some(8),
                    Some(b"entry".as_slice()),
                    Source::ElfSymtab
                ),
                (
                    ELF_BASE + 0x10,
                    None,
                    Some(b"alias".as_slice()),
                    Source::ElfSymtab
                ),
                (
                    ELF_BASE + 0x20,
                    Some(4),
                    Some(b"\xffraw".as_slice()),
                    Source::ElfSymtab
                ),
                (
                    ELF_BASE,
                    Some(8),
                    Some(b"alias".as_slice()),
                    Source::ElfDynsym
                ),
                (
                    ELF_BASE + 0x30,
                    Some(4),
                    Some(b"later".as_slice()),
                    Source::ElfDynsym
                ),
            ]
        );
        assert_eq!(table.symbols[1].evidence.file_offset, 0x200 + 6 * 24);
        let starts: Vec<_> = table.function_starts.iter().map(|start| start.va).collect();
        assert_eq!(
            starts,
            [ELF_BASE, ELF_BASE + 0x10, ELF_BASE + 0x20, ELF_BASE + 0x30]
        );
        assert_eq!(
            table.function_starts[0]
                .evidence
                .iter()
                .map(|item| item.source)
                .collect::<Vec<_>>(),
            [Source::ElfSymtab, Source::ElfDynsym]
        );
        assert!(!table.truncated_symbols && !table.truncated_function_starts);
    }
}

#[test]
fn elf32_uses_the_declared_record_width() {
    let snapshot = AnalysisSnapshot::from_bytes(elf32());
    let table = inventory(&snapshot, Limits::default());
    assert_eq!(table.symbols.len(), 1);
    let symbol = &table.symbols[0];
    assert_eq!(
        (symbol.va, symbol.size, symbol.name),
        (ELF_BASE, Some(1), Some(b"leaf".as_slice()))
    );
    assert_eq!(symbol.evidence.file_offset, 0x150);
    assert_eq!(table.function_starts[0].evidence, [symbol.evidence]);
}

#[test]
fn limits_bound_work_and_keep_a_deterministic_prefix() {
    let snapshot = AnalysisSnapshot::from_bytes(elf64(Order::Little, elf::EM_X86_64));
    let table = inventory(
        &snapshot,
        Limits {
            max_symbols: 6,
            max_function_starts: 1,
        },
    );
    assert_eq!(
        table.symbols.iter().map(|sym| sym.va).collect::<Vec<_>>(),
        [ELF_BASE, ELF_BASE + 0x10]
    );
    assert_eq!(table.function_starts.len(), 1);
    assert_eq!(table.function_starts[0].va, ELF_BASE);
    assert!(table.truncated_symbols && table.truncated_function_starts);
    assert!(
        table
            .warnings
            .iter()
            .any(|message| message.contains("entry limit"))
    );
}

#[test]
fn macho_distinguishes_encoded_starts_from_code_symbols_and_alternate_entries() {
    let snapshot = AnalysisSnapshot::from_bytes(macho64(macho::CPU_TYPE_ARM64, 0));
    let table = inventory(&snapshot, Limits::default());
    assert_eq!(
        table
            .symbols
            .iter()
            .map(|sym| (sym.name.unwrap(), sym.executable))
            .collect::<Vec<_>>(),
        [
            (b"_good".as_slice(), true),
            (b"_alt".as_slice(), true),
            (b"_data".as_slice(), false),
            (b"_hint".as_slice(), true),
        ]
    );
    let origins: Vec<_> = table
        .function_starts
        .iter()
        .map(|start| {
            (
                start.va,
                start
                    .evidence
                    .iter()
                    .map(|item| (item.source, item.file_offset))
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        origins,
        [
            (
                MACH_BASE + 0x200,
                vec![
                    (Source::MachFunctionStarts, 0x420),
                    (Source::MachSymtab, 0x300)
                ]
            ),
            (MACH_BASE + 0x220, vec![(Source::MachFunctionStarts, 0x422)]),
            (MACH_BASE + 0x230, vec![(Source::MachSymtab, 0x350)]),
        ]
    );
    let limited = inventory(
        &snapshot,
        Limits {
            max_symbols: 0,
            max_function_starts: 1,
        },
    );
    assert!(limited.truncated_symbols && limited.truncated_function_starts);
    assert_eq!(limited.function_starts.len(), 1);
    assert_eq!(
        limited.function_starts[0].evidence[0].source,
        Source::MachFunctionStarts
    );
}

fn fat_macho() -> Vec<u8> {
    let mut raw = vec![0; 0x2500];
    let w = Order::Big;
    w.u32(&mut raw, 0, macho::FAT_MAGIC);
    w.u32(&mut raw, 4, 2);
    for (index, machine, subtype, offset) in [
        (0, macho::CPU_TYPE_X86_64, 3, 0x1000),
        (1, macho::CPU_TYPE_ARM64, 0, 0x2000),
    ] {
        let at = 8 + index * 20;
        w.u32(&mut raw, at, machine);
        w.u32(&mut raw, at + 4, subtype);
        w.u32(&mut raw, at + 8, offset);
        w.u32(&mut raw, at + 12, 0x500);
        w.u32(&mut raw, at + 16, 12);
        let slice = offset as usize;
        raw[slice..slice + 0x500].copy_from_slice(&macho64(machine, subtype));
    }
    raw
}

#[test]
fn universal_macho_provenance_and_reads_stay_in_the_selected_slice() {
    let mut bytes = fat_macho();
    // This purported symbol table begins in the second slice of the container.
    Order::Little.u32(&mut bytes, 0x1000 + 296, 0x1300);
    let snapshot = AnalysisSnapshot::from_bytes(bytes);
    let images = snapshot.portable_images().unwrap().unwrap();
    let file = snapshot.file_bytes(0..snapshot.byte_len()).unwrap();
    let table = read(file, &images.images()[0], Limits::default(), NEVER).unwrap();
    assert!(table.symbols.is_empty());
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("selected file slice"))
    );
    assert_eq!(table.function_starts[0].evidence[0].file_offset, 0x1420);
    let table = read(file, &images.images()[1], Limits::default(), NEVER).unwrap();
    assert_eq!(table.symbols[0].evidence.file_offset, 0x2300);
    assert_eq!(table.function_starts[0].evidence[0].file_offset, 0x2420);
    assert!(std::ptr::eq(
        table.symbols[0].name.unwrap(),
        &file[0x2381..0x2386]
    ));
}

#[test]
fn malformed_macho_delta_keeps_the_valid_prefix_and_reports_cancellation() {
    let mut bytes = macho64(macho::CPU_TYPE_ARM64, 0);
    put(&mut bytes, 0x420, [0x80, 0x04, 0x80, 0x80]);
    let snapshot = AnalysisSnapshot::from_bytes(bytes);
    let table = inventory(
        &snapshot,
        Limits {
            max_symbols: 0,
            max_function_starts: 4,
        },
    );
    assert_eq!(table.function_starts.len(), 1);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated or overflowing delta"))
    );
    assert!(matches!(
        read(
            snapshot.file_bytes(0..snapshot.byte_len()).unwrap(),
            image(&snapshot),
            Limits::default(),
            Cancellation::new(&|| true)
        ),
        Err(Error::Cancelled)
    ));
}

#[test]
fn two_thousand_forty_eight_mutations_keep_evidence_in_bounds() {
    let mut accepted = 0;
    let mut declined = 0;
    for seed in [
        elf64(Order::Little, elf::EM_X86_64),
        macho64(macho::CPU_TYPE_ARM64, 0),
    ] {
        for raw in mutations::byte_mutations(&seed, 1024, 0x5e4a_139c_f722_c108) {
            let snapshot = AnalysisSnapshot::from_bytes(raw);
            let file = snapshot.file_bytes(0..snapshot.byte_len()).unwrap();
            let limits = Limits {
                max_symbols: 8,
                max_function_starts: 8,
            };
            let Ok(Some(portable)) = snapshot.portable_images() else {
                declined += 1;
                continue;
            };
            for image in portable.images() {
                let Ok(table) = read(file, image, limits, NEVER) else {
                    declined += 1;
                    continue;
                };
                accepted += 1;
                let span = image.file_span();
                let inside = |offset| (span.offset..span.offset + span.length).contains(&offset);
                assert!(table.symbols.len() <= limits.max_symbols);
                assert!(table.function_starts.len() <= limits.max_function_starts);
                assert!(
                    table
                        .symbols
                        .iter()
                        .all(|sym| inside(sym.evidence.file_offset))
                );
                for start in table.function_starts {
                    assert!(start.evidence.iter().all(|item| inside(item.file_offset)));
                    assert!(image.file_span_at(start.va, 1).is_some());
                    assert!(image.segments().iter().any(|segment| {
                        segment.executable
                            && (segment.backed_address
                                ..segment.backed_address + segment.file.length)
                                .contains(&start.va)
                    }));
                }
            }
        }
    }
    assert_eq!(accepted + declined, 2048);
    assert!(accepted > 0 && declined > 0);
}
