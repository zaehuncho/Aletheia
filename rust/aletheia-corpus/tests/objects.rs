//! Corpus truth-objects package: the declared mutable objects
//! (`globals[]`) and pointer slots (`pointer_slots[]`) the identity
//! extractor writes, on the synthetic fixture of `wp5_fixture`
//! ([`build_with_data`]) and, in the ignored acceptance run, on every
//! MSVC-built ordinary-code variant.
//!
//! The checks that every object and slot lies inside its section, and that
//! the relocation table and the slots agree, read the DLL with the small
//! PE parser below, not with the extractor's reader. Each refusal test
//! changes one fact of one source and expects that check's own code; the
//! hostile PE, PDB, and TPI inputs must give typed errors, and byte
//! mutations must never panic, within a time budget.

#[path = "../../test-support/corpus.rs"]
mod corpus_support;
#[path = "../../test-support/mutations.rs"]
mod mutations;
#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;
mod wp5_fixture;

// pe_builder's self-tests reach the core parsers through these paths; they
// run on the builder's synthetic images only, never on a corpus binary.
#[allow(unused_imports)]
use aletheia_core::{analysis, cancellation, pe};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aletheia_corpus::build::msvc::{self, BuildOptions, MsvcToolchain, ORDINARY_LIBRARIES};
use aletheia_corpus::build::pe::Image;
use aletheia_corpus::freeze::ordinary_variants;
use aletheia_corpus::identity::image::{ImageError, ImageLayout};
use aletheia_corpus::identity::pdb::{Pdb, PdbError};
use aletheia_corpus::identity::tpi::TypeTable;
use aletheia_corpus::identity::{self, Extraction, IdentityError, VariantFiles};
use aletheia_corpus::manifest::{Corpus, VariantId};
use aletheia_corpus::truth::{
    Confidence, DataOrigin, GlobalTruth, PointerSlotTruth, Truth, TruthSource,
};
use pe_builder::{PeBuilder, RDATA, SCN_CNT_UNINITIALIZED_DATA, SCN_MEM_READ, SCN_MEM_WRITE};
use serde_json::Value;
use wp5_fixture::{
    Built, DataKnobs, IMAGE_BASE, Knobs, Repo, S_GDATA32, T_CONST_POINTER, T_UQUAD, build,
    build_with_data, data_layout, default_types, tpi_stream,
};

const OD: &str = "p_one@msvc-od-ord";
/// Time any one hostile or mutated input may take to be refused.
const BUDGET: Duration = Duration::from_secs(2);

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn extract_built(
    corpus: &Corpus,
    variant: &str,
    built: &Built,
) -> Result<Extraction, IdentityError> {
    identity::extract(
        corpus,
        &VariantId::parse(variant).unwrap(),
        VariantFiles {
            dll: &built.dll,
            pdb: &built.pdb,
            map: &built.map,
        },
    )
}

fn data_refusal(name: &str, data: DataKnobs) -> String {
    let repo = Repo::new(name);
    let corpus = Corpus::load(&repo.0).unwrap();
    let built = build_with_data(&Knobs::default(), &data);
    extract_built(&corpus, OD, &built)
        .unwrap_err()
        .code()
        .to_owned()
}

// ----- an independent reader of the PE facts the checks compare -----------

#[derive(Debug, Clone)]
struct TestSection {
    name: String,
    va: u64,
    virtual_size: u64,
    raw_offset: u64,
    raw_size: u64,
    writable: bool,
}

struct TestImage {
    base: u64,
    headers: u64,
    sections: Vec<TestSection>,
    relocations: BTreeSet<u64>,
}

fn le(bytes: &[u8], at: usize, width: usize) -> u64 {
    let mut word = [0u8; 8];
    word[..width].copy_from_slice(&bytes[at..at + width]);
    u64::from_le_bytes(word)
}

/// Section table and `DIR64` relocations, read straight from the headers.
fn test_image(dll: &[u8]) -> TestImage {
    let pe = le(dll, 0x3c, 4) as usize;
    let count = le(dll, pe + 6, 2) as usize;
    let optional_size = le(dll, pe + 20, 2) as usize;
    let optional = pe + 24;
    let base = le(dll, optional + 24, 8);
    let headers = le(dll, optional + 60, 4);
    let mut sections = Vec::new();
    for index in 0..count {
        let at = optional + optional_size + index * 40;
        let name: Vec<u8> = dll[at..at + 8]
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect();
        sections.push(TestSection {
            name: String::from_utf8(name).unwrap(),
            virtual_size: le(dll, at + 8, 4),
            va: le(dll, at + 12, 4),
            raw_size: le(dll, at + 16, 4),
            raw_offset: le(dll, at + 20, 4),
            writable: le(dll, at + 36, 4) & 0x8000_0000 != 0,
        });
    }
    let directory = le(dll, optional + 112 + 5 * 8, 4);
    let size = le(dll, optional + 112 + 5 * 8 + 4, 4);
    let mut relocations = BTreeSet::new();
    if directory != 0 && size != 0 {
        let holder = sections
            .iter()
            .find(|s| directory >= s.va && directory < s.va + s.virtual_size)
            .unwrap();
        let start = (holder.raw_offset + directory - holder.va) as usize;
        let mut at = start;
        while at < start + size as usize {
            let page = le(dll, at, 4);
            let block = le(dll, at + 4, 4) as usize;
            for entry in (at + 8..at + block).step_by(2) {
                let value = le(dll, entry, 2);
                match value >> 12 {
                    0 => {}
                    10 => assert!(relocations.insert(page + (value & 0xfff))),
                    kind => panic!("relocation kind {kind}"),
                }
            }
            at += block;
        }
    }
    TestImage {
        base,
        headers,
        sections,
        relocations,
    }
}

impl TestImage {
    fn section(&self, name: &str) -> &TestSection {
        self.sections.iter().find(|s| s.name == name).unwrap()
    }

    fn holds(&self, name: &str, rva: u64, size: u64) -> bool {
        let section = self.section(name);
        rva >= section.va && rva + size <= section.va + section.virtual_size
    }

    fn word(&self, dll: &[u8], rva: u64) -> u64 {
        let section = self
            .sections
            .iter()
            .find(|s| rva >= s.va && rva + 8 <= s.va + s.raw_size.min(s.virtual_size))
            .unwrap();
        le(dll, (section.raw_offset + rva - section.va) as usize, 8)
    }
}

/// Every object and slot of `truth` lies inside its section; objects are
/// in writable sections, sorted, and disjoint, with their pointer fields
/// inside; slots are exactly the image's `DIR64` relocations, each slot's
/// file value names its `target_rva` inside `target_section`, and a slot
/// naming a writable object lies inside it.
fn check_data_truth(label: &str, dll: &[u8], truth: &Truth) {
    let image = test_image(dll);
    let mut previous_end = 0u64;
    let mut previous_section = String::new();
    for global in &truth.globals {
        let section = global.section.as_deref().unwrap();
        let size = global.size.unwrap();
        assert!(size > 0, "{label}: {}", global.name);
        assert!(
            image.holds(section, global.rva, size),
            "{label}: {} leaves {section}",
            global.name
        );
        assert!(
            image.section(section).writable,
            "{label}: {} is not in writable data",
            global.name
        );
        if section == previous_section {
            assert!(
                global.rva >= previous_end,
                "{label}: {} overlaps",
                global.name
            );
        }
        previous_end = global.rva + size;
        previous_section = section.to_owned();
        for field in &global.pointer_fields {
            assert!(field + 8 <= size, "{label}: {} field {field}", global.name);
        }
        assert!(
            global.origin.is_some() && global.object.is_some(),
            "{label}: {}",
            global.name
        );
    }
    let slots: BTreeSet<u64> = truth.pointer_slots.iter().map(|slot| slot.rva).collect();
    assert_eq!(
        slots, image.relocations,
        "{label}: slots and relocations differ"
    );
    assert_eq!(slots.len(), truth.pointer_slots.len(), "{label}");
    for slot in &truth.pointer_slots {
        assert_eq!(slot.size, 8);
        assert!(
            image.holds(&slot.section, slot.rva, 8),
            "{label}: slot {:#x}",
            slot.rva
        );
        assert_eq!(
            slot.writable,
            image.section(&slot.section).writable,
            "{label}"
        );
        assert_eq!(
            image.word(dll, slot.rva) - image.base,
            slot.target_rva,
            "{label}: slot {:#x}",
            slot.rva
        );
        match &slot.target_section {
            Some(section) => assert!(image.holds(section, slot.target_rva, 1), "{label}"),
            None => assert!(slot.target_rva < image.headers, "{label}"),
        }
        if slot.writable
            && let Some(object) = &slot.object
        {
            let global = truth.globals.iter().find(|g| g.name == *object).unwrap();
            assert!(slot.rva >= global.rva && slot.rva + 8 <= global.rva + global.size.unwrap());
        }
        assert_eq!(slot.source, TruthSource::BaseRelocations);
    }
}

// ----- the fixture -----------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn global(
    name: &str,
    rva: u64,
    size: u64,
    origin: DataOrigin,
    object: &str,
    aliases: &[&str],
    pointer_fields: &[u64],
    typed: bool,
) -> GlobalTruth {
    GlobalTruth {
        name: name.to_owned(),
        rva,
        size: Some(size),
        type_name: None,
        section: Some(".data".to_owned()),
        origin: Some(origin),
        object: Some(object.to_owned()),
        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
        pointer_fields: pointer_fields.to_vec(),
        confidence: if typed {
            Confidence::Exact
        } else {
            Confidence::Approximate
        },
        source: if typed {
            TruthSource::Pdb
        } else {
            TruthSource::Map
        },
    }
}

fn slot(
    rva: u64,
    target_rva: u64,
    section: &str,
    writable: bool,
    target_section: &str,
    object: &str,
) -> PointerSlotTruth {
    PointerSlotTruth {
        rva,
        size: 8,
        target_rva,
        section: section.to_owned(),
        writable,
        target_section: Some(target_section.to_owned()),
        object: Some(object.to_owned()),
        origin: Some(DataOrigin::Corpus),
        confidence: Confidence::Exact,
        source: TruthSource::BaseRelocations,
    }
}

#[test]
fn the_fixture_gives_its_declared_objects_and_pointer_slots() {
    let repo = Repo::new("objects-truth");
    let corpus = Corpus::load(&repo.0).unwrap();
    let knobs = Knobs::default();
    let layout = data_layout(&knobs);
    assert_eq!((layout.rdata_rva, layout.data_rva), (0x3000, 0x4000));
    let built = build_with_data(&knobs, &DataKnobs::default());
    let extraction = extract_built(&corpus, OD, &built).unwrap();
    use DataOrigin::{Corpus as C, Crt, Literal};
    let expected = vec![
        global("table", 0x4000, 16, C, "one.obj", &[], &[], true),
        global("ptr", 0x4010, 8, C, "one.obj", &[], &[0], true),
        // A forward reference to struct rec_t, resolved by unique name.
        global("rec", 0x4018, 16, C, "one.obj", &[], &[8], true),
        global(
            "alpha::count",
            0x4028,
            4,
            C,
            "one.obj",
            &["?count@?1??alpha@@9@9"],
            &[],
            true,
        ),
        // Sized to the end of the MAP `.data` group.
        global("$SG1", 0x4030, 0x10, Literal, "one.obj", &[], &[], false),
        // Runtime support data in a corpus object, then a library member's.
        global(
            "__isa_available",
            0x4040,
            4,
            Crt,
            "one.obj",
            &["__isa_available_default"],
            &[],
            false,
        ),
        global(
            "__crt_flag",
            0x4044,
            4,
            Crt,
            "libcmt:flag.obj",
            &[],
            &[],
            false,
        ),
    ];
    assert_eq!(extraction.globals, expected);
    assert_eq!(
        extraction.pointer_slots,
        vec![
            // `cptr` in read-only data points at `table`.
            slot(0x3000, 0x4000, ".rdata", false, ".data", "cptr"),
            slot(0x4010, 0x4004, ".data", true, ".data", "ptr"),
            slot(0x4020, 0x1000, ".data", true, ".text", "rec"),
        ]
    );
    // The identities are unchanged by the data layout.
    let plain = extract_built(&corpus, OD, &build(&knobs)).unwrap();
    assert_eq!(plain.identities, extraction.identities);
    assert!(plain.globals.is_empty() && plain.pointer_slots.is_empty());

    let truth = extraction.truth();
    assert_eq!(truth.globals, expected);
    let again = Truth::from_slice(&extraction.truth_bytes(), Path::new("truth.json")).unwrap();
    assert_eq!(again, truth);
    check_data_truth("fixture", &built.dll, &truth);
}

type TruthEdit = fn(&mut Truth);

#[test]
fn objects_and_slots_lie_inside_their_sections_and_match_the_relocations() {
    // The independent checker itself refuses wrong truth.
    let repo = Repo::new("objects-inside");
    let corpus = Corpus::load(&repo.0).unwrap();
    let built = build_with_data(&Knobs::default(), &DataKnobs::default());
    let truth = extract_built(&corpus, OD, &built).unwrap().truth();
    check_data_truth("fixture", &built.dll, &truth);
    let edits: Vec<(&str, TruthEdit)> = vec![
        ("object past its section", |t| {
            t.globals[6].size = Some(0x1000)
        }),
        ("object overlapping the next", |t| {
            t.globals[0].size = Some(0x14)
        }),
        ("pointer field past its object", |t| {
            t.globals[1].pointer_fields = vec![4]
        }),
        ("slot moved", |t| t.pointer_slots[1].rva += 8),
        ("slot dropped", |t| {
            t.pointer_slots.pop();
        }),
        ("wrong target", |t| t.pointer_slots[0].target_rva += 4),
        ("wrong writable flag", |t| {
            t.pointer_slots[0].writable = true
        }),
        ("slot outside its object", |t| {
            t.pointer_slots[2].object = Some("table".to_owned());
        }),
    ];
    for (name, edit) in edits {
        let mut wrong = truth.clone();
        edit(&mut wrong);
        let refused =
            std::panic::catch_unwind(|| check_data_truth(name, &built.dll, &wrong)).is_err();
        assert!(refused, "the checker accepted: {name}");
    }
}

#[test]
fn each_disagreement_in_the_data_sources_is_refused_with_its_own_code() {
    let layout = data_layout(&Knobs::default());
    let data_page = layout.data_rva;
    let mut undefined = default_types();
    // The definition's unique name no longer matches the forward reference.
    let last = undefined[4].1.len();
    undefined[4].1[last - 4] = b'X';
    let mut empty = default_types();
    empty[0].1[8..10].copy_from_slice(&0u16.to_le_bytes());
    let cases: Vec<(&str, &str, DataKnobs)> = vec![
        // Each slot below holds a valid image address, so the relocation
        // reader accepts it and the data check is what refuses.
        (
            "relocation in code",
            "relocation_in_code",
            DataKnobs {
                text_patch: Some((0, IMAGE_BASE + 0x4000)),
                extra_relocations: vec![(0x1000, 0xa000)],
                ..DataKnobs::default()
            },
        ),
        (
            "relocation on an integer",
            "relocation_not_pointer",
            DataKnobs {
                data_patches: vec![(0x08, 0x8000_4000), (0x0c, 1)],
                extra_relocations: vec![(data_page, 0xa008)],
                ..DataKnobs::default()
            },
        ),
        (
            "integer-typed pointer",
            "relocation_not_pointer",
            DataKnobs {
                ptr_type: T_UQUAD,
                ..DataKnobs::default()
            },
        ),
        (
            "relocation across an object end",
            "relocation_straddles",
            DataKnobs {
                rec_relocated: false,
                data_patches: vec![(0x24, 0x8000_1000), (0x28, 1)],
                extra_relocations: vec![(data_page, 0xa024)],
                ..DataKnobs::default()
            },
        ),
        (
            "HIGHLOW relocation",
            "layout",
            DataKnobs {
                relocation_kind: 3,
                ..DataKnobs::default()
            },
        ),
        (
            "repeated relocation",
            "layout",
            DataKnobs {
                extra_relocations: vec![(data_page, 0xa010)],
                ..DataKnobs::default()
            },
        ),
        (
            "slot naming no image address",
            "layout",
            DataKnobs {
                ptr_value: Some(0x1234),
                ..DataKnobs::default()
            },
        ),
        (
            "void-typed object",
            "data_type",
            DataKnobs {
                table_type: 0x0003,
                ..DataKnobs::default()
            },
        ),
        (
            "forward reference without definition",
            "data_type",
            DataKnobs {
                types: undefined,
                ..DataKnobs::default()
            },
        ),
        (
            "zero-size object",
            "empty_data",
            DataKnobs {
                types: empty,
                ..DataKnobs::default()
            },
        ),
        (
            "two sizes at one RVA",
            "data_size_conflict",
            DataKnobs {
                extra_global_data: vec![(S_GDATA32, "table_alias", T_UQUAD, 0)],
                ..DataKnobs::default()
            },
        ),
        (
            "no MAP symbol",
            "data_not_in_map",
            DataKnobs {
                map_table: false,
                ..DataKnobs::default()
            },
        ),
        (
            "MAP symbol elsewhere",
            "data_not_in_map",
            DataKnobs {
                table_map_offset: 4,
                ..DataKnobs::default()
            },
        ),
        (
            "MAP Rva+Base moved alone",
            "map_data_rva",
            DataKnobs {
                table_rva_base_delta: 0x10,
                ..DataKnobs::default()
            },
        ),
        (
            "object of an unknown input",
            "unknown_data_origin",
            DataKnobs {
                table_origin: "two.obj",
                ..DataKnobs::default()
            },
        ),
        (
            "module and MAP object disagree",
            "data_origin",
            DataKnobs {
                rec_origin: "libcmt:other.obj",
                ..DataKnobs::default()
            },
        ),
        (
            "object larger than its neighbour's gap",
            "data_overlap",
            DataKnobs {
                ptr_type: 0x78,
                ..DataKnobs::default()
            },
        ),
        (
            "object across its MAP group",
            "data_no_group",
            DataKnobs {
                data_group_length: 0x20,
                ..DataKnobs::default()
            },
        ),
    ];
    for (name, code, data) in cases {
        assert_eq!(
            data_refusal(&format!("objects-{code}"), data),
            code,
            "{name}"
        );
    }
}

// ----- hostile inputs ----------------------------------------------------------

/// An image with one `.data` section holding `data`, an uninitialized
/// `.bss` section, and a `.reloc` section of `reloc`.
fn reloc_image(data: &[u8], reloc: &[u8]) -> Vec<u8> {
    let mut builder = PeBuilder::pe32_plus();
    builder.image_base(IMAGE_BASE).dll();
    builder.section(".data", data, pe_builder::DATA);
    builder.section_with_virtual_size(
        ".bss",
        &[],
        0x100,
        SCN_CNT_UNINITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE,
    );
    let section = builder.section(".reloc", reloc, RDATA);
    builder.directory(5, section, 0, reloc.len() as u32);
    builder.build().bytes
}

fn block(page: u32, entries: &[u16]) -> Vec<u8> {
    let mut bytes = page.to_le_bytes().to_vec();
    bytes.extend_from_slice(&(8 + 2 * entries.len() as u32).to_le_bytes());
    for entry in entries {
        bytes.extend_from_slice(&entry.to_le_bytes());
    }
    bytes
}

fn image_refusal(dll: &[u8]) -> String {
    let started = Instant::now();
    let outcome = ImageLayout::parse(dll).and_then(|layout| layout.relocations(dll));
    assert!(started.elapsed() < BUDGET);
    outcome.unwrap_err().code().to_owned()
}

#[test]
fn hostile_images_give_typed_errors_within_budget() {
    let pointer = (IMAGE_BASE + 0x1008).to_le_bytes();
    let mut data = pointer.to_vec();
    data.resize(0x10, 0);
    // The good image: one slot at .data+0 naming .data+8.
    let good = reloc_image(&data, &block(0x1000, &[0xa000, 0]));
    let layout = ImageLayout::parse(&good).unwrap();
    assert_eq!(layout.sections.len(), 3);
    assert!(layout.sections[0].is_writable_data() && layout.sections[1].is_writable_data());
    assert!(!layout.sections[2].is_writable_data() && layout.sections[2].is_data());
    let relocations = layout.relocations(&good).unwrap();
    assert_eq!(
        (
            relocations.len(),
            relocations[0].rva,
            relocations[0].target_rva
        ),
        (1, 0x1000, 0x1008)
    );

    let mut short_block = block(0x1000, &[0xa000]);
    short_block[4..8].copy_from_slice(&4u32.to_le_bytes());
    let mut long_block = block(0x1000, &[0xa000]);
    long_block[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
    let mut odd_block = block(0x1000, &[0xa000, 0]);
    odd_block[4..8].copy_from_slice(&11u32.to_le_bytes());
    let far = (IMAGE_BASE + 0x10_0000).to_le_bytes();
    let below = 0x1000u64.to_le_bytes();
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "block shorter than its header",
            reloc_image(&data, &short_block),
            "truncated",
        ),
        (
            "block past the directory",
            reloc_image(&data, &long_block),
            "truncated",
        ),
        (
            "odd block size",
            reloc_image(&data, &odd_block),
            "truncated",
        ),
        (
            "HIGHLOW entry",
            reloc_image(&data, &block(0x1000, &[0x3000, 0])),
            "unsupported",
        ),
        (
            "repeated slot",
            reloc_image(&data, &block(0x1000, &[0xa000, 0xa000])),
            "duplicate_relocation",
        ),
        (
            "slot in uninitialized bytes",
            reloc_image(&data, &block(0x2000, &[0xa000, 0])),
            "bad_slot",
        ),
        (
            "slot past every section",
            reloc_image(&data, &block(0x9000, &[0xa000, 0])),
            "bad_slot",
        ),
        (
            "target past the image",
            reloc_image(&far, &block(0x1000, &[0xa000, 0])),
            "bad_slot",
        ),
        (
            "target below the base",
            reloc_image(&below, &block(0x1000, &[0xa000, 0])),
            "bad_slot",
        ),
    ];
    for (name, dll, code) in cases {
        assert_eq!(image_refusal(&dll), code, "{name}");
    }

    // Header damage.
    let pe = u32::from_le_bytes(good[0x3c..0x40].try_into().unwrap()) as usize;
    let mut many = good.clone();
    many[pe + 6..pe + 8].copy_from_slice(&97u16.to_le_bytes());
    assert_eq!(image_refusal(&many), "too_many");
    let mut moved = good.clone();
    let directory = pe + 24 + 112 + 5 * 8;
    moved[directory..directory + 4].copy_from_slice(&0x7000_0000u32.to_le_bytes());
    assert_eq!(image_refusal(&moved), "bad_rva");
    assert_eq!(image_refusal(&good[..0x100]), "truncated");
    assert_eq!(image_refusal(b"MZ"), "truncated");
    assert_eq!(
        ImageLayout::parse(&vec![0u8; 70 * 1024 * 1024]).unwrap_err(),
        ImageError::TooLarge
    );

    // Byte mutations of the relocation image never panic.
    let started = Instant::now();
    for (case, mutated) in mutations::byte_mutations(&good, 300, 0x7e1_0c00).enumerate() {
        let outcome = std::panic::catch_unwind(|| {
            ImageLayout::parse(&mutated).and_then(|layout| layout.relocations(&mutated))
        });
        assert!(outcome.is_ok(), "mutation {case} panicked");
    }
    assert!(started.elapsed() < BUDGET * 10);
}

/// A TPI stream whose records are given as raw `(kind, body)`.
fn types(records: &[(u16, Vec<u8>)]) -> TypeTable {
    TypeTable::parse(&tpi_stream(records)).unwrap()
}

fn type_code(result: Result<impl std::fmt::Debug, PdbError>) -> &'static str {
    result.unwrap_err().code()
}

fn structure(property: u16, fields: u32, size_leaf: &[u8], name: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&property.to_le_bytes());
    body.extend_from_slice(&fields.to_le_bytes());
    body.extend_from_slice(&[0; 8]);
    body.extend_from_slice(size_leaf);
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body
}

fn array(element: u32, size_leaf: &[u8]) -> Vec<u8> {
    let mut body = element.to_le_bytes().to_vec();
    body.extend_from_slice(&0x23u32.to_le_bytes());
    body.extend_from_slice(size_leaf);
    body.push(0);
    body
}

fn ulong(value: u32) -> Vec<u8> {
    let mut leaf = 0x8004u16.to_le_bytes().to_vec();
    leaf.extend_from_slice(&value.to_le_bytes());
    leaf
}

#[test]
fn hostile_type_streams_give_typed_errors_within_budget() {
    let started = Instant::now();
    // The fixture's own types.
    let table = types(&default_types());
    assert_eq!(table.len(), 6);
    assert_eq!(table.size_of(0x1000).unwrap(), 16);
    assert_eq!(table.size_of(0x1003).unwrap(), 16);
    assert_eq!(table.pointer_offsets(0x1003).unwrap(), [8]);
    assert_eq!(table.pointer_offsets(T_CONST_POINTER).unwrap(), [0]);
    assert_eq!(table.pointer_offsets(0x1000).unwrap(), Vec::<u64>::new());
    assert_eq!(table.size_of(0x603).unwrap(), 8);
    assert_eq!(type_code(table.size_of(0x0003)), "bad_type");
    assert_eq!(type_code(table.size_of(0x1006)), "bad_type");

    // A modifier naming itself: the chain is cut, not followed forever.
    let cycle = types(&[(0x1001, [0x00, 0x10, 0x00, 0x00, 0x01, 0x00].to_vec())]);
    assert_eq!(type_code(cycle.size_of(0x1000)), "bad_type");
    assert_eq!(type_code(cycle.pointer_offsets(0x1000)), "bad_type");

    // A field list continuing into itself.
    let mut index = 0x1404u16.to_le_bytes().to_vec();
    index.extend_from_slice(&[0, 0]);
    index.extend_from_slice(&0x1000u32.to_le_bytes());
    let looped = types(&[
        (0x1203, index),
        (0x1505, structure(0, 0x1000, &[16, 0], "s")),
    ]);
    assert_eq!(type_code(looped.pointer_offsets(0x1001)), "bad_type");

    // A huge array of structures holding a pointer: refused by the walk
    // budget before any element is visited.
    let fields = {
        let mut member = 0x150du16.to_le_bytes().to_vec();
        member.extend_from_slice(&3u16.to_le_bytes());
        member.extend_from_slice(&0x603u32.to_le_bytes());
        member.extend_from_slice(&[0, 0, b'p', 0]);
        member
    };
    let huge = types(&[
        (0x1203, fields),
        (0x1505, structure(0, 0x1000, &[16, 0], "s")),
        (0x1503, array(0x1001, &ulong(16 * 1_000_000))),
        (0x1503, array(0x603, &ulong(u32::MAX - 7))),
    ]);
    assert_eq!(huge.size_of(0x1002).unwrap(), 16_000_000);
    assert_eq!(type_code(huge.pointer_offsets(0x1002)), "too_many");
    assert_eq!(type_code(huge.pointer_offsets(0x1003)), "too_many");

    // Walks that each fit their own budget are still capped in all: an
    // array of 60,000 pointers costs 60,000 steps per walk.
    let wide = types(&[(0x1503, array(0x603, &ulong(8 * 60_000)))]);
    let outcomes: Vec<_> = (0..80)
        .map(|_| wide.pointer_offsets(0x1000).map(|f| f.len()))
        .collect();
    assert_eq!(outcomes[0], Ok(60_000));
    assert_eq!(
        outcomes.last().unwrap(),
        &Err(PdbError::TooMany("pointer walk steps in all objects"))
    );

    // Negative sizes, unknown leaves, ambiguous and dangling forward
    // references.
    let mut negative = 0x8003u16.to_le_bytes().to_vec();
    negative.extend_from_slice(&(-16i32).to_le_bytes());
    let bad = types(&[
        (0x1505, structure(0, 0, &negative, "n")),
        (0x1505, structure(0, 0, &[0x05, 0x80, 1, 2], "u")),
        (0x1505, structure(0x0080, 0, &[0, 0], "twice")),
        (0x1505, structure(0, 0, &[8, 0], "twice")),
        (0x1505, structure(0, 0, &[16, 0], "twice")),
        (0x1505, structure(0x0080, 0, &[0, 0], "nowhere")),
        (0x1203, vec![0x01, 0x16, 0, 0]),
        (0x1505, structure(0, 0x1006, &[8, 0], "odd")),
    ]);
    assert_eq!(type_code(bad.size_of(0x1000)), "bad_type");
    assert_eq!(type_code(bad.size_of(0x1001)), "bad_type");
    assert_eq!(type_code(bad.size_of(0x1002)), "bad_type");
    assert_eq!(type_code(bad.size_of(0x1005)), "bad_type");
    assert_eq!(type_code(bad.pointer_offsets(0x1007)), "bad_type");

    // Malformed streams.
    let stream = tpi_stream(&default_types());
    let mut version = stream.clone();
    version[0] ^= 1;
    assert_eq!(type_code(TypeTable::parse(&version)), "unsupported");
    let mut count = stream.clone();
    count[12..16].copy_from_slice(&(0x1000u32 + 2_000_000).to_le_bytes());
    assert_eq!(type_code(TypeTable::parse(&count)), "too_many");
    let mut more = stream.clone();
    more[12..16].copy_from_slice(&0x1007u32.to_le_bytes());
    assert_eq!(type_code(TypeTable::parse(&more)), "truncated");
    let mut fewer = stream.clone();
    fewer[12..16].copy_from_slice(&0x1005u32.to_le_bytes());
    assert_eq!(type_code(TypeTable::parse(&fewer)), "bad_type");
    assert_eq!(type_code(TypeTable::parse(&stream[..40])), "truncated");
    for (case, mutated) in mutations::byte_mutations(&stream, 300, 0x7e1_0c01).enumerate() {
        let outcome = std::panic::catch_unwind(|| {
            if let Ok(table) = TypeTable::parse(&mutated) {
                for index in 0x1000..0x1006 {
                    let _ = table.size_of(index);
                    let _ = table.pointer_offsets(index);
                }
            }
        });
        assert!(outcome.is_ok(), "type mutation {case} panicked");
    }
    assert!(started.elapsed() < BUDGET * 10, "{:?}", started.elapsed());
}

/// `count` `LF_NESTTYPE` members of 12 bytes each, named "abc": members a
/// pointer walk must scan but that give it no (type, offset) pair.
fn nested_types(count: usize) -> Vec<u8> {
    let mut list = Vec::with_capacity(count * 12);
    for _ in 0..count {
        list.extend_from_slice(&0x1510u16.to_le_bytes());
        list.extend_from_slice(&[0, 0]);
        list.extend_from_slice(&0x74u32.to_le_bytes());
        list.extend_from_slice(b"abc\0");
    }
    list
}

#[test]
fn field_list_bytes_are_charged_on_every_visit() {
    use aletheia_corpus::identity::tpi::{
        MAX_POINTER_WALK_BYTES, MAX_TOTAL_POINTER_WALK_BYTES, WalkSpend,
    };
    // One field list of 60,000 bytes: 4,999 nested types and one pointer
    // member `p` at offset 0 (12 bytes: leaf, attributes, type, offset 0,
    // "p"). Arrays of the 8-byte structure visit it once per element.
    const LIST: usize = 60_000;
    let mut fields = nested_types(4_999);
    fields.extend_from_slice(&0x150du16.to_le_bytes());
    fields.extend_from_slice(&3u16.to_le_bytes());
    fields.extend_from_slice(&0x603u32.to_le_bytes());
    fields.extend_from_slice(&[0, 0, b'p', 0]);
    assert_eq!(fields.len(), LIST);
    let records = [
        (0x1203, fields),
        (0x1505, structure(0, 0x1000, &[8, 0], "s")),
        // 1,024 elements: 61,440,000 bytes, over one walk's budget.
        (0x1503, array(0x1001, &ulong(8 * 1_024))),
        // 200 elements: 12,000,000 bytes, within one walk's budget.
        (0x1503, array(0x1001, &ulong(8 * 200))),
    ];

    // One visit is charged the list's bytes exactly, and two pairs (the
    // structure and its member).
    let started = Instant::now();
    let table = types(&records);
    assert_eq!(table.pointer_offsets(0x1001).unwrap(), [0]);
    assert_eq!(
        table.walk_spend(),
        WalkSpend {
            pairs: 2,
            field_list_bytes: LIST
        }
    );

    // A walk that would rescan the list 1,024 times (2,049 pairs, far
    // under the pair budget) is refused once its bytes pass the per-walk
    // budget, before the list over it is scanned; the refused walk's
    // bytes are still charged to the table.
    assert_eq!(
        table.pointer_offsets(0x1002),
        Err(PdbError::TooMany("pointer walk field-list bytes"))
    );
    let visits = MAX_POINTER_WALK_BYTES / LIST + 1;
    assert!(visits < 1_024);
    assert_eq!(table.walk_spend().field_list_bytes, LIST + visits * LIST);
    assert!(started.elapsed() < BUDGET, "{:?}", started.elapsed());

    // Walks that each fit the per-walk budget are capped in all.
    let started = Instant::now();
    let table = types(&records);
    let walks = MAX_TOTAL_POINTER_WALK_BYTES / (200 * LIST);
    let expected: Vec<u64> = (0..200).map(|slot| slot * 8).collect();
    for walk in 0..walks {
        assert_eq!(
            table.pointer_offsets(0x1003).as_ref(),
            Ok(&expected),
            "{walk}"
        );
    }
    let spent = walks * 200 * LIST;
    assert_eq!(table.walk_spend().field_list_bytes, spent);
    // The next walk is refused within the visit that passes the total; the
    // one after it on its first visit. Both are charged.
    let refused = (MAX_TOTAL_POINTER_WALK_BYTES - spent) / LIST + 1;
    for (attempt, total) in [spent + refused * LIST, spent + (refused + 1) * LIST]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            table.pointer_offsets(0x1003),
            Err(PdbError::TooMany(
                "pointer walk field-list bytes in all objects"
            )),
            "{attempt}"
        );
        assert_eq!(table.walk_spend().field_list_bytes, total, "{attempt}");
    }
    // The pair budget alone never refused any of these walks.
    assert!(table.walk_spend().pairs < 10_000);
    assert!(started.elapsed() < BUDGET * 2, "{:?}", started.elapsed());

    // The reviewed shape: a structure whose field list is a chain of 64
    // records of about 64 KiB of nested types each (4,159,224 bytes per
    // visit), in an array of 4,096 elements. Unbudgeted, one walk would
    // scan about 17 GB; it is refused within the fifth visit.
    let started = Instant::now();
    let mut chain: Vec<(u16, Vec<u8>)> = Vec::new();
    for list in 0..64u32 {
        let mut body = nested_types(5_415);
        if list < 63 {
            body.extend_from_slice(&0x1404u16.to_le_bytes());
            body.extend_from_slice(&[0, 0]);
            body.extend_from_slice(&(0x1000 + list + 1).to_le_bytes());
        }
        chain.push((0x1203, body));
    }
    chain.push((0x1505, structure(0, 0x1000, &[8, 0], "chained")));
    chain.push((0x1503, array(0x1040, &ulong(8 * 4_096))));
    let table = types(&chain);
    assert_eq!(table.pointer_offsets(0x1040).unwrap(), Vec::<u64>::new());
    let per_visit = table.walk_spend().field_list_bytes;
    assert_eq!(per_visit, 64 * 5_415 * 12 + 63 * 8);
    assert_eq!(
        table.pointer_offsets(0x1041),
        Err(PdbError::TooMany("pointer walk field-list bytes"))
    );
    let walked = table.walk_spend().field_list_bytes - per_visit;
    assert!(
        walked > MAX_POINTER_WALK_BYTES && walked <= MAX_POINTER_WALK_BYTES + 65_536,
        "{walked}"
    );
    assert!(walked < 5 * per_visit, "{walked}");
    assert!(started.elapsed() < BUDGET, "{:?}", started.elapsed());
}

/// An MSF 7.00 file of `streams` (512-byte blocks) whose stream `repeated`
/// claims `times` blocks, all the same one: larger than the file.
fn msf_repeating(streams: &[Vec<u8>], repeated: usize, times: usize) -> Vec<u8> {
    const BLOCK: usize = 512;
    let mut blocks: Vec<Vec<u8>> = vec![vec![0; BLOCK]; 3];
    let place = |data: &[u8], blocks: &mut Vec<Vec<u8>>| -> Vec<u32> {
        let mut list = Vec::new();
        for chunk in data.chunks(BLOCK) {
            let mut bytes = chunk.to_vec();
            bytes.resize(BLOCK, 0);
            list.push(blocks.len() as u32);
            blocks.push(bytes);
        }
        list
    };
    let mut directory = (streams.len() as u32).to_le_bytes().to_vec();
    let mut lists = Vec::new();
    for (index, stream) in streams.iter().enumerate() {
        let mut list = place(stream, &mut blocks);
        let mut size = stream.len();
        if index == repeated {
            let first = list.first().copied().unwrap_or(1);
            list = vec![first; times];
            size = times * BLOCK;
        }
        directory.extend_from_slice(&(size as u32).to_le_bytes());
        lists.push(list);
    }
    for list in lists {
        for block in list {
            directory.extend_from_slice(&block.to_le_bytes());
        }
    }
    let directory_blocks = place(&directory, &mut blocks);
    let mut map = Vec::new();
    for block in &directory_blocks {
        map.extend_from_slice(&block.to_le_bytes());
    }
    let map_block = place(&map, &mut blocks)[0];
    let mut superblock = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0".to_vec();
    for value in [
        BLOCK as u32,
        1,
        blocks.len() as u32,
        directory.len() as u32,
        0,
        map_block,
    ] {
        superblock.extend_from_slice(&value.to_le_bytes());
    }
    superblock.resize(BLOCK, 0);
    blocks[0] = superblock;
    blocks.concat()
}

#[test]
fn hostile_pdb_streams_give_typed_errors_within_budget() {
    let started = Instant::now();
    let mut info = vec![0u8; 28];
    info.extend_from_slice(&[0; 24]);
    let mut dbi = wp5_fixture::dbi_stream(&[]);
    dbi[20..22].copy_from_slice(&4u16.to_le_bytes());
    let globals = wp5_fixture::data_record(S_GDATA32, "g", 0x74, 1, 0);
    let streams = vec![
        Vec::new(),
        info.clone(),
        tpi_stream(&default_types()),
        dbi.clone(),
        globals.clone(),
    ];
    let pdb_bytes = wp5_fixture::msf(&streams);
    let pdb = Pdb::parse(&pdb_bytes).unwrap();
    let data = pdb.global_data().unwrap();
    assert_eq!(
        (data.len(), data[0].name.as_str(), data[0].global),
        (1, "g", true)
    );
    assert_eq!(pdb.types().unwrap().len(), 6);

    // A type stream and a global stream each larger than the whole file
    // (one block listed again and again) are refused before assembly.
    for (stream, what) in [(2, "TPI stream bytes"), (4, "symbol record stream bytes")] {
        let file = msf_repeating(&streams, stream, 4096);
        let pdb = Pdb::parse(&file).unwrap();
        let outcome = if stream == 2 {
            pdb.types().map(|_| ())
        } else {
            pdb.global_data().map(|_| ())
        };
        assert_eq!(outcome.unwrap_err(), PdbError::TooMany(what));
    }
    // Truncated global records.
    let mut cut = streams.clone();
    cut[4] = globals[..globals.len() - 4].to_vec();
    let pdb_bytes = wp5_fixture::msf(&cut);
    assert_eq!(
        Pdb::parse(&pdb_bytes)
            .unwrap()
            .global_data()
            .unwrap_err()
            .code(),
        "truncated"
    );
    let mut short = streams.clone();
    short[4] = vec![2, 0, 0x0d, 0x11];
    let pdb_bytes = wp5_fixture::msf(&short);
    assert_eq!(
        Pdb::parse(&pdb_bytes)
            .unwrap()
            .global_data()
            .unwrap_err()
            .code(),
        "truncated"
    );
    assert!(started.elapsed() < BUDGET);
}

#[test]
fn mutated_fixture_builds_never_panic_and_stay_within_budget() {
    let repo = Repo::new("objects-mutations");
    let corpus = Corpus::load(&repo.0).unwrap();
    let built = build_with_data(&Knobs::default(), &DataKnobs::default());
    let mut refused = 0usize;
    let started = Instant::now();
    for (which, seed) in [(0usize, &built.dll), (1, &built.pdb), (2, &built.map)] {
        for (case, mutated) in
            mutations::byte_mutations(seed, 200, 0x7e1_0c10 + which as u64).enumerate()
        {
            let mut files = Built {
                dll: built.dll.clone(),
                pdb: built.pdb.clone(),
                map: built.map.clone(),
            };
            match which {
                0 => files.dll = mutated,
                1 => files.pdb = mutated,
                _ => files.map = mutated,
            }
            let one = Instant::now();
            let outcome =
                std::panic::catch_unwind(|| extract_built(&corpus, OD, &files).map(|_| ()));
            assert!(
                one.elapsed() < BUDGET,
                "mutation {which}/{case} took {:?}",
                one.elapsed()
            );
            match outcome {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    assert!(!error.code().is_empty());
                    refused += 1;
                }
                Err(_) => panic!("mutation {which}/{case} panicked"),
            }
        }
    }
    assert!(refused > 100, "only {refused} of 600 mutations refused");
    assert!(started.elapsed() < BUDGET * 60);
}

// ----- the real corpus ----------------------------------------------------------

/// Builds (or, with `ALETHEIA_TRUTH_OBJECTS_BUILDS`, reuses a cache root's
/// builds of) every ordinary-code variant, extracts its truth, and runs
/// [`check_data_truth`]; writes each variant's `globals` and
/// `pointer_slots` under `<cache>/data-truth/`. Also checks each vendored
/// program's final `selection.json` against the build: every file marked
/// `ok` has its wrapper's object in the PDB module list of both variants,
/// no other upstream file does, and every selected function is exported.
/// Executes no built DLL.
#[test]
#[ignore = "needs MSVC and ALETHEIA_CORPUS_DIR (or ALETHEIA_TRUTH_OBJECTS_BUILDS); builds 38 DLLs"]
fn ordinary_variants_give_checked_data_truth() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let reuse = std::env::var_os("ALETHEIA_TRUTH_OBJECTS_BUILDS").map(PathBuf::from);
    let toolchain = match &reuse {
        Some(_) => None,
        None => {
            let found = MsvcToolchain::locate().unwrap();
            let Some(_) = corpus_support::require_found(
                "the MSVC x64 toolchain and a Windows SDK with ucrt.lib",
                found.as_ref().map(|toolchain| toolchain.cl.clone()),
            ) else {
                return;
            };
            Some(found.unwrap())
        }
    };
    let cache = match &reuse {
        Some(path) => path.clone(),
        None => match msvc::cache_root_from_env().unwrap() {
            Some(path) => path,
            None => {
                println!("NOT RUN: needs ALETHEIA_CORPUS_DIR");
                return;
            }
        },
    };
    let out = cache.join("data-truth");
    fs::create_dir_all(&out).unwrap();
    let mut reused: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Some(path) = &reuse {
        for entry in fs::read_dir(path).unwrap() {
            let build = entry.unwrap().path().join("build");
            let Ok(log) = fs::read_to_string(build.join("build.log")) else {
                continue;
            };
            let recipe = if log.contains(" /O2 ") {
                "msvc-o2-ord"
            } else {
                "msvc-od-ord"
            };
            for file in fs::read_dir(&build).unwrap() {
                let file = file.unwrap().path();
                if file.extension().is_some_and(|ext| ext == "dll") {
                    let stem = file.file_stem().unwrap().to_string_lossy().into_owned();
                    reused.insert(format!("{stem}@{recipe}"), file.with_extension(""));
                }
            }
        }
    }
    let id = toolchain
        .as_ref()
        .map(|t| t.identify(&ORDINARY_LIBRARIES).unwrap());
    let mut totals = (0usize, 0usize, 0usize);
    let mut modules_by_variant: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    for variant in ordinary_variants(&corpus) {
        let stem = match (&toolchain, &id) {
            (Some(toolchain), Some(id)) => {
                let (_, built) = msvc::build(
                    &corpus,
                    &variant,
                    toolchain,
                    id,
                    &cache,
                    BuildOptions::default(),
                )
                .unwrap_or_else(|error| panic!("{variant}: {error}"));
                built.dll.with_extension("")
            }
            _ => reused
                .get(&variant.to_string())
                .unwrap_or_else(|| panic!("{variant}: no build to reuse"))
                .clone(),
        };
        let dll = fs::read(stem.with_extension("dll")).unwrap();
        let pdb = fs::read(stem.with_extension("pdb")).unwrap();
        let map = fs::read(stem.with_extension("map")).unwrap();
        let extraction = identity::extract(
            &corpus,
            &variant,
            VariantFiles {
                dll: &dll,
                pdb: &pdb,
                map: &map,
            },
        )
        .unwrap_or_else(|error| panic!("{variant}: {error} ({})", error.code()));
        let truth = extraction.truth();
        check_data_truth(&variant.to_string(), &dll, &truth);
        totals.0 += 1;
        totals.1 += truth.globals.len();
        totals.2 += truth.pointer_slots.len();
        println!(
            "{variant}: {} mutable objects ({}), {} pointer slots",
            truth.globals.len(),
            truth
                .globals
                .iter()
                .map(|g| format!("{} {:?}", g.name, g.origin.unwrap()))
                .collect::<Vec<_>>()
                .join(", "),
            truth.pointer_slots.len()
        );
        let report = serde_json::json!({
            "variant": variant.to_string(),
            "globals": truth.globals,
            "pointer_slots": truth.pointer_slots,
        });
        fs::write(
            out.join(format!("{variant}.json")),
            serde_json::to_vec_pretty(&report).unwrap(),
        )
        .unwrap();
        let parsed = Pdb::parse(&pdb).unwrap();
        let modules = parsed
            .modules()
            .iter()
            .map(|module| module.file_name().to_ascii_lowercase())
            .collect();
        let exports = Image::parse(&dll)
            .unwrap()
            .exports()
            .unwrap()
            .into_iter()
            .map(|export| export.name)
            .collect();
        modules_by_variant.insert(variant.to_string(), (modules, exports));
    }
    println!(
        "{} variants: {} mutable objects, {} pointer slots",
        totals.0, totals.1, totals.2
    );
    assert_eq!(totals.0, 38);

    // The final selections against the build.
    for id in VENDORED {
        let selection: Value = serde_json::from_slice(
            &fs::read(root.join(format!("test-corpus/vendor/{id}/selection.json"))).unwrap(),
        )
        .unwrap();
        let program = corpus.program(id).unwrap();
        let wrappers = wrapper_objects(&root, program);
        for recipe in ["msvc-od-ord", "msvc-o2-ord"] {
            let (modules, exports) = &modules_by_variant[&format!("{id}@{recipe}")];
            for file in selection["files"].as_array().unwrap() {
                let path = file["file"].as_str().unwrap();
                let built = wrappers
                    .get(path)
                    .is_some_and(|object| modules.contains(&object.to_ascii_lowercase()));
                let status = file["compile"]["status"].as_str().unwrap();
                assert_eq!(built, status == "ok", "{id}@{recipe}: {path} is {status}");
            }
            for export in &program.exports {
                assert!(
                    exports.contains(&export.name),
                    "{id}@{recipe}: {}",
                    export.name
                );
            }
        }
    }
    println!("12 vendored selections agree with the WP4 build");
}

const VENDORED: [&str; 12] = [
    "ord_inih",
    "ord_jsmn",
    "ord_musl_ctype",
    "ord_musl_prng",
    "ord_musl_search",
    "ord_musl_stdlib",
    "ord_musl_string",
    "ord_rxi_map",
    "ord_rxi_vec",
    "ord_siphash",
    "ord_xxhash",
    "ord_zlib_inflate",
];

/// Upstream file (relative to the vendor directory) to the `.obj` of the
/// wrapper that includes it.
fn wrapper_objects(
    root: &Path,
    program: &aletheia_corpus::manifest::Program,
) -> BTreeMap<String, String> {
    let marker = format!("../../../vendor/{}/", program.id);
    let mut found = BTreeMap::new();
    for source in &program.sources {
        if !source.ends_with(".c") || source.ends_with("/exports.c") {
            continue;
        }
        let text = fs::read_to_string(root.join(source)).unwrap();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("#include \"")
                && let Some(path) = rest.strip_suffix('"')
                && let Some(upstream) = path.strip_prefix(&marker)
            {
                let stem = source.rsplit('/').next().unwrap().trim_end_matches(".c");
                found.insert(upstream.to_owned(), format!("{stem}.obj"));
            }
        }
    }
    found
}
