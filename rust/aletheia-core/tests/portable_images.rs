use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::image::{Architecture, ByteOrder, Error, FileSpan, Format, Kind};

#[path = "../../test-support/mutations.rs"]
mod mutations;

const CODE: [u8; 6] = [0xb8, 42, 0, 0, 0, 0xc3];
const ELF_ENTRY: u64 = 0x401000;
const MACH_BASE: u64 = 0x1_0000_0000;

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

fn elf64() -> Vec<u8> {
    let mut raw = vec![0; 0x400];
    write(&mut raw, 0, *b"\x7fELF\x02\x01\x01");
    le16(&mut raw, 16, 2);
    le16(&mut raw, 18, 62);
    le32(&mut raw, 20, 1);
    le64(&mut raw, 24, ELF_ENTRY);
    le64(&mut raw, 32, 64);
    le16(&mut raw, 52, 64);
    le16(&mut raw, 54, 56);
    le16(&mut raw, 56, 2);
    for (at, flags, va, offset) in [(64, 5, ELF_ENTRY, 0x200), (120, 6, 0x402000, 0x300)] {
        le32(&mut raw, at, 1);
        le32(&mut raw, at + 4, flags);
        le64(&mut raw, at + 8, offset);
        le64(&mut raw, at + 16, va);
        le64(&mut raw, at + 32, 0x10);
        le64(&mut raw, at + 40, 0x20);
        le64(&mut raw, at + 48, 0x100);
    }
    write(&mut raw, 0x200, CODE);
    raw
}

#[test]
fn elf_loads_without_sections_and_maps_only_file_backed_ranges() {
    let raw = elf64();
    let loaded = AnalysisSnapshot::from_bytes(raw.clone());
    assert_eq!(loaded.format(), Format::Elf);
    let report = loaded.portable_images().unwrap().unwrap();
    let [image] = report.images() else {
        panic!("expected one ELF image")
    };
    assert_eq!(image.architecture(), Architecture::X86_64);
    assert_eq!(image.address_bits(), 64);
    assert_eq!(image.kind(), Kind::Executable);
    assert_eq!(image.entry(), Some(ELF_ENTRY));
    assert_eq!(
        image.file_span_at(ELF_ENTRY, 6),
        Some(FileSpan {
            offset: 0x200,
            length: 6
        })
    );
    assert_eq!(image.address_at(0x200, 0x10), Some(ELF_ENTRY));
    assert_eq!(
        loaded.portable_bytes_at(0, ELF_ENTRY, 6),
        Some(CODE.as_slice())
    );
    assert!(loaded.matches_bytes(&raw));
    assert!(loaded.portable_bytes_at(1, ELF_ENTRY, 6).is_none());
    assert!(image.file_span_at(ELF_ENTRY + 0x0f, 2).is_none());
    assert!(image.file_span_at(ELF_ENTRY + 0x10, 1).is_none());
    assert!(image.file_span_at(ELF_ENTRY, 0).is_none());
    assert!(image.file_span_at(ELF_ENTRY + 0x100, 1).is_none());
    assert!(image.file_span_at(u64::MAX, 2).is_none());
    assert!(image.address_at(0x3ff, 1).is_none());
    assert!(image.address_at(u64::MAX, 2).is_none());
    assert!(image.segments()[0].executable);
    assert!(image.segments()[1].writable);
}

fn elf32() -> Vec<u8> {
    let mut raw = vec![0; 0x220];
    write(&mut raw, 0, *b"\x7fELF\x01\x02\x01");
    write(&mut raw, 16, 3_u16.to_be_bytes());
    write(&mut raw, 18, 20_u16.to_be_bytes());
    write(&mut raw, 20, 1_u32.to_be_bytes());
    write(&mut raw, 28, 52_u32.to_be_bytes());
    write(&mut raw, 40, 52_u16.to_be_bytes());
    write(&mut raw, 42, 32_u16.to_be_bytes());
    write(&mut raw, 44, 2_u16.to_be_bytes());
    for (at, offset, address) in [(52, 0x200_u32, 0x1000_u32), (84, 0x208, 0x2000)] {
        write(&mut raw, at, 1_u32.to_be_bytes());
        write(&mut raw, at + 4, offset.to_be_bytes());
        write(&mut raw, at + 8, address.to_be_bytes());
        write(&mut raw, at + 16, 0x10_u32.to_be_bytes());
        write(&mut raw, at + 20, 0x10_u32.to_be_bytes());
        write(&mut raw, at + 24, 4_u32.to_be_bytes());
    }
    raw
}

#[test]
fn elf32_reads_big_endian_and_file_aliases_have_no_unique_reverse_mapping() {
    let snapshot = AnalysisSnapshot::from_bytes(elf32());
    let report = snapshot.portable_images().unwrap().unwrap();
    let image = &report.images()[0];
    assert_eq!(image.architecture(), Architecture::PowerPc);
    assert_eq!(image.address_bits(), 32);
    assert_eq!(image.byte_order(), ByteOrder::Big);
    assert_eq!(image.kind(), Kind::SharedObject);
    assert_eq!(image.entry(), None);
    assert_eq!(image.address_at(0x200, 8), Some(0x1000));
    assert_eq!(image.address_at(0x200, 9), None);
    assert_eq!(image.address_at(0x208, 1), None);
    assert_eq!(image.file_span_at(0x1008, 1), image.file_span_at(0x2000, 1));
}

#[test]
fn elf_rejects_invalid_mappings_and_retains_recognized_format() {
    for (field, value) in [
        (24, 0x402000), // Entry in writable data.
        (32, 16),       // Header table overlaps the ELF header.
        (64 + 8, 0x400),
        (64 + 32, 0x21),
        (64 + 40, 0x0f),
        (64 + 48, 3),
        (120 + 16, ELF_ENTRY),
        (120 + 40, u64::MAX),
    ] {
        let mut raw = elf64();
        le64(&mut raw, field, value);
        let snapshot = AnalysisSnapshot::from_bytes(raw);
        assert_eq!(snapshot.format(), Format::Elf);
        assert!(
            snapshot.portable_images().is_err(),
            "{field} accepted {value:#x}"
        );
    }
    let mut relocatable = elf64();
    le16(&mut relocatable, 16, 1);
    assert!(matches!(
        AnalysisSnapshot::from_bytes(relocatable).portable_images(),
        Err(Error::Unsupported(_))
    ));
    let mut oversized = elf64();
    le16(&mut oversized, 56, 8193);
    assert!(matches!(
        AnalysisSnapshot::from_bytes(oversized).portable_images(),
        Err(Error::Limit(_))
    ));
    let truncated = AnalysisSnapshot::from_bytes(elf64()[..100].to_vec());
    assert!(truncated.portable_images().is_err());
    let unknown = AnalysisSnapshot::from_bytes(b"text file".to_vec());
    assert_eq!(unknown.format(), Format::Unknown);
    assert!(unknown.portable_images().unwrap().is_none());
}

fn macho64(machine: u32, subtype: u32) -> Vec<u8> {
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
    le32(&mut raw, 176, 0x80000028);
    le32(&mut raw, 180, 24);
    le64(&mut raw, 184, 0x200);
    write(&mut raw, 0x200, CODE);
    raw
}

#[test]
fn macho_load_commands_map_entry_and_high_vm_backing() {
    let mut raw = macho64(0x0100_0007, 3);
    le32(&mut raw, 104 + 68, 1);
    let snapshot = AnalysisSnapshot::from_bytes(raw);
    let report = snapshot.portable_images().unwrap().unwrap();
    let image = &report.images()[0];
    assert_eq!(report.format(), Format::MachO);
    assert_eq!(image.entry(), Some(MACH_BASE + 0x200));
    assert_eq!(
        snapshot.portable_bytes_at(0, MACH_BASE + 0x200, 6),
        Some(CODE.as_slice())
    );
    let data = &image.segments()[1];
    assert_eq!(data.virtual_address, MACH_BASE + 0x1000);
    assert_eq!(data.backed_address, MACH_BASE + 0x1f00);
    assert_eq!(image.address_at(0x300, 0x100), Some(MACH_BASE + 0x1f00));
    assert!(image.file_span_at(MACH_BASE + 0x1eff, 1).is_none());
    assert!(image.file_span_at(MACH_BASE + 0x1fff, 2).is_none());

    let mut relocated_entry = macho64(0x0100_0007, 3);
    le32(&mut relocated_entry, 104 + 60, 5);
    le64(&mut relocated_entry, 184, 0x1000);
    let snapshot = AnalysisSnapshot::from_bytes(relocated_entry);
    let image = &snapshot.portable_images().unwrap().unwrap().images()[0];
    assert_eq!(image.entry(), Some(MACH_BASE + 0x1000));
    assert_eq!(
        image
            .file_span_at(image.entry().unwrap(), 1)
            .unwrap()
            .offset,
        0x300
    );
}

#[test]
fn macho_rejects_inconsistent_load_commands_and_noncode_entries() {
    for (field, value) in [(16, 2), (20, 160), (36, 71), (32, 1), (96, 1), (92, 1)] {
        let mut raw = macho64(0x0100_0007, 3);
        le32(&mut raw, field, value);
        assert!(
            AnalysisSnapshot::from_bytes(raw).portable_images().is_err(),
            "{field} accepted {value}"
        );
    }
    for (field, value) in [(184, 0x300), (104 + 24, MACH_BASE), (104 + 48, 0x101)] {
        let mut raw = macho64(0x0100_0007, 3);
        le64(&mut raw, field, value);
        assert!(
            AnalysisSnapshot::from_bytes(raw).portable_images().is_err(),
            "{field} accepted {value:#x}"
        );
    }
}

fn universal(fat64: bool) -> Vec<u8> {
    let mut raw = vec![0; 0x2400];
    let magic = if fat64 {
        0xcafebabe_u32 + 1
    } else {
        0xcafebabe
    };
    write(&mut raw, 0, magic.to_be_bytes());
    write(&mut raw, 4, 2_u32.to_be_bytes());
    let width = if fat64 { 32 } else { 20 };
    for (index, machine, subtype, offset) in [
        (0, 0x0100_0007_u32, 3_u32, 0x1000_u32),
        (1, 0x0100_000c, 0, 0x2000),
    ] {
        let at = 8 + index * width;
        write(&mut raw, at, machine.to_be_bytes());
        write(&mut raw, at + 4, subtype.to_be_bytes());
        if fat64 {
            write(&mut raw, at + 8, u64::from(offset).to_be_bytes());
            write(&mut raw, at + 16, 0x400_u64.to_be_bytes());
            write(&mut raw, at + 24, 12_u32.to_be_bytes());
        } else {
            write(&mut raw, at + 8, offset.to_be_bytes());
            write(&mut raw, at + 12, 0x400_u32.to_be_bytes());
            write(&mut raw, at + 16, 12_u32.to_be_bytes());
        }
        let start = offset as usize;
        raw[start..start + 0x400].copy_from_slice(&macho64(machine, subtype));
    }
    raw
}

#[test]
fn universal_macho_keeps_slices_independent_and_offsets_absolute() {
    for fat64 in [false, true] {
        let snapshot = AnalysisSnapshot::from_bytes(universal(fat64));
        let report = snapshot.portable_images().unwrap().unwrap();
        assert_eq!(report.format(), Format::MachOUniversal);
        let [x86, arm] = report.images() else {
            panic!("expected two images")
        };
        assert_eq!(x86.architecture(), Architecture::X86_64);
        assert_eq!(arm.architecture(), Architecture::Arm64);
        let entry = MACH_BASE + 0x200;
        assert_eq!(x86.file_span_at(entry, 6).unwrap().offset, 0x1200);
        assert_eq!(arm.file_span_at(entry, 6).unwrap().offset, 0x2200);
        assert_eq!(arm.address_at(0x2200, 6), Some(entry));
        assert_eq!(arm.address_at(0x1200, 6), None);
        assert_eq!(
            snapshot.portable_bytes_at(1, entry, 6),
            Some(CODE.as_slice())
        );
    }
}

#[test]
fn bounded_portable_image_mutations_keep_mappings_inside_their_slices() {
    const CASES: usize = 256;
    let seeds = [
        ("ELF32 big-endian", elf32(), 0..116),
        ("ELF64", elf64(), 0..176),
        ("Mach-O", macho64(0x0100_0007, 3), 0..0x120),
        ("Mach-O fat32", universal(false), 0..48),
        ("Mach-O fat64", universal(true), 0..72),
    ];
    let start = std::time::Instant::now();
    let mut total = 0;
    let mut accepted = 0;
    let mut backed = 0;
    for (seed_index, (name, seed, header)) in seeds.into_iter().enumerate() {
        assert!(
            AnalysisSnapshot::from_bytes(seed.clone())
                .portable_images()
                .unwrap()
                .is_some()
        );
        let mut accepted_seed = 0;
        for (pass, range) in [0..seed.len(), header].into_iter().enumerate() {
            let state = 0x9b49 + (seed_index * 2 + pass) as u64;
            for (case, payload) in
                mutations::byte_mutations(&seed[range.clone()], CASES, state).enumerate()
            {
                let label = format!("{name}, pass {pass}, case {case}");
                let raw = [&seed[..range.start], &payload, &seed[range.end..]].concat();
                let snapshot =
                    std::panic::catch_unwind(|| AnalysisSnapshot::from_bytes(raw.clone()))
                        .unwrap_or_else(|failure| {
                            eprintln!("Portable image mutation failed at {label}");
                            std::panic::resume_unwind(failure)
                        });
                total += 1;
                let Ok(Some(report)) = snapshot.portable_images() else {
                    continue;
                };
                accepted_seed += 1;
                let mut intervals = Vec::new();
                for (index, image) in report.images().iter().enumerate() {
                    let image_file = image.file_span();
                    let image_end = image_file
                        .offset
                        .checked_add(image_file.length)
                        .expect(&label);
                    assert!(image_end <= raw.len() as u64, "{label}: unbacked image");
                    intervals.push((image_file.offset, image_end));
                    for segment in image.segments() {
                        let va = segment.backed_address;
                        let vm_end = segment
                            .virtual_address
                            .checked_add(segment.memory_size)
                            .expect(&label);
                        let backed_end = va.checked_add(segment.file.length).expect(&label);
                        assert!(
                            va >= segment.virtual_address && backed_end <= vm_end,
                            "{label}: invalid VA bounds"
                        );
                        if segment.file.length != 0 {
                            let file_end = segment
                                .file
                                .offset
                                .checked_add(segment.file.length)
                                .expect(&label);
                            assert!(
                                segment.file.offset >= image_file.offset && file_end <= image_end,
                                "{label}: segment escapes its image"
                            );
                            assert_eq!(
                                image.file_span_at(va, segment.file.length).as_ref(),
                                Some(&segment.file),
                                "{label}"
                            );
                            assert_eq!(
                                snapshot.portable_bytes_at(index, va, segment.file.length),
                                Some(&raw[segment.file.offset as usize..file_end as usize]),
                                "{label}"
                            );
                            backed += 1;
                        }
                        if backed_end < vm_end {
                            assert!(
                                image.file_span_at(backed_end, 1).is_none(),
                                "{label}: backed zero-fill"
                            );
                        }
                    }
                }
                intervals.sort_unstable();
                assert!(
                    intervals.windows(2).all(|pair| pair[0].1 <= pair[1].0),
                    "{label}: overlapping slices"
                );
            }
        }
        assert!(
            (1..2 * CASES).contains(&accepted_seed),
            "{name} must exercise accepted and rejected inputs"
        );
        accepted += accepted_seed;
    }
    assert_eq!(total, 2560);
    assert!(backed > accepted);
    println!(
        "{total} portable image mutations, {accepted} accepted reports and {backed} backed segments in {:?}",
        start.elapsed()
    );
}

#[test]
fn universal_macho_rejects_overlap_misalignment_and_inconsistent_slice_identity() {
    for (field, value) in [
        (4, 0_u32),
        (16, 0x1001),
        (20, 0x280),
        (28, 0x0100_0007),
        (36, 0x1000),
        (40, 0x401),
    ] {
        let mut raw = universal(false);
        write(&mut raw, field, value.to_be_bytes());
        assert!(
            AnalysisSnapshot::from_bytes(raw).portable_images().is_err(),
            "{field} accepted {value:#x}"
        );
    }
    let raw = universal(false);
    assert!(AnalysisSnapshot::from_bytes_cancellable(raw, Cancellation::new(&|| true)).is_err());
    let calls = std::cell::Cell::new(0);
    let cancel = || {
        calls.set(calls.get() + 1);
        calls.get() == 4
    };
    assert!(
        AnalysisSnapshot::from_bytes_cancellable(universal(true), Cancellation::new(&cancel))
            .is_err()
    );
    assert_eq!(calls.get(), 4);
}
