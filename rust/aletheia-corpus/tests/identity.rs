//! Corpus WP5 identity extraction: the bounded PDB and `/MAP` readers and
//! every cross-check of [`identity::extract`], on the synthetic fixture of
//! `wp5_fixture` (a hand-written DLL, PDB, and MAP for a two-export
//! program). Each refusal test changes one fact of one source and expects
//! that check's own error code; the readers are also run under byte
//! mutations. The real corpus is covered by `tests/freeze.rs`.

#[path = "../../test-support/mutations.rs"]
mod mutations;
#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;
mod wp5_fixture;

// pe_builder's self-tests reach the core parsers through these paths; they
// run on the builder's synthetic images only, never on a corpus binary.
#[allow(unused_imports)]
use aletheia_core::{analysis, cancellation, pe};

use aletheia_corpus::identity::map::{MapFile, Origin};
use aletheia_corpus::identity::pdb::{
    CHECKSUM_SHA256, LineEntry, MAX_MODULE_STREAM_READS, Msf, Pdb, PdbError, PdbLimits,
};
use aletheia_corpus::identity::tpi::{MAX_POINTER_WALK_BYTES, MAX_TOTAL_POINTER_WALK_BYTES};
use aletheia_corpus::identity::{
    self, ChecksumCheck, LineClass, LineRule, VariantFiles, path_ends_with,
};
use aletheia_corpus::manifest::{Corpus, VariantId};
use aletheia_corpus::truth::{Confidence, Range, Truth, TruthSource};
use wp5_fixture::{
    Built, Knobs, ModuleRow, Repo, S_LPROC32, build, dbi_stream, empty_info_stream, module_rows,
    msf_with,
};

const OD: &str = "p_one@msvc-od-ord";
const O2: &str = "p_one@msvc-o2-ord";

fn extract(repo: &Repo, variant: &str, built: &Built) -> Result<identity::Extraction, String> {
    let corpus = Corpus::load(&repo.0).unwrap();
    identity::extract(
        &corpus,
        &VariantId::parse(variant).unwrap(),
        VariantFiles {
            dll: &built.dll,
            pdb: &built.pdb,
            map: &built.map,
        },
    )
    .map_err(|error| error.code().to_owned())
}

fn refusal(name: &str, variant: &str, knobs: Knobs) -> String {
    let repo = Repo::new(name);
    extract(&repo, variant, &build(&knobs)).unwrap_err()
}

#[test]
fn the_pdb_reader_finds_procedures_lines_checksums_and_names() {
    let knobs = Knobs {
        alpha_separated: Some((0x3c, 4)),
        ..Knobs::default()
    };
    let built = build(&knobs);
    let pdb = Pdb::parse(&built.pdb).unwrap();
    let modules = pdb.modules();
    assert_eq!(modules.len(), 2);
    assert_eq!(modules[0].file_name(), "one.obj");
    assert_eq!(modules[1].name, "VCRUNTIME140.dll");
    let debug = pdb.module_debug(&modules[0]).unwrap();
    let names: Vec<(&str, bool, u32, u32)> = debug
        .procedures
        .iter()
        .map(|p| (p.name.as_str(), p.global, p.offset, p.length))
        .collect();
    assert_eq!(
        names,
        [
            ("alpha", true, 0, 0x10),
            ("beta", true, 0x20, 0x10),
            ("helper", false, 0x30, 0x8)
        ]
    );
    assert_eq!(debug.procedures[0].separated, [(1, 0x3c, 4)]);
    assert!(debug.procedures.iter().all(|p| p.segment == 1));
    assert_eq!(debug.lines.len(), 2);
    assert_eq!(debug.lines[1].offset, 0x20);
    assert_eq!(debug.lines[1].code_size, 0x10);
    assert_eq!(
        debug.lines[1].lines,
        [
            LineEntry { offset: 0, line: 8 },
            LineEntry { offset: 6, line: 9 }
        ]
    );
    let checksum = debug.checksums.get(&debug.lines[0].file).unwrap();
    assert_eq!(checksum.kind, CHECKSUM_SHA256);
    assert_eq!(checksum.bytes.len(), 32);
    assert_eq!(pdb.name(checksum.name).unwrap(), knobs.recorded_path);
    assert_eq!(
        pdb.module_debug(&modules[1]).unwrap().procedures,
        Vec::new()
    );
}

#[test]
fn the_pdb_reader_refuses_malformed_containers() {
    let built = build(&Knobs::default());
    let good = built.pdb;
    let code = |bytes: &[u8]| Pdb::parse(bytes).unwrap_err().code();

    let mut magic = good.clone();
    magic[3] = b'X';
    assert_eq!(code(&magic), "bad_magic");
    let mut block_size = good.clone();
    block_size[32..36].copy_from_slice(&1000u32.to_le_bytes());
    assert_eq!(code(&block_size), "bad_superblock");
    let mut count = good.clone();
    count[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(code(&count), "bad_superblock");
    let mut map = good.clone();
    map[52..56].copy_from_slice(&0x7fffu32.to_le_bytes());
    assert_eq!(code(&map), "bad_block");
    let mut directory = good.clone();
    directory[44..48].copy_from_slice(&(512u32 * 512).to_le_bytes());
    assert_eq!(code(&directory), "unsupported");
    assert_eq!(code(&good[..good.len() - 512]), "bad_superblock");
    assert!(Msf::parse(&good).unwrap().stream(999).is_err());

    // A DBI stream with the wrong version.
    let streams = |dbi_version: u32| {
        let mut dbi = vec![0u8; 64];
        dbi[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        dbi[4..8].copy_from_slice(&dbi_version.to_le_bytes());
        let mut info = vec![0u8; 28];
        info.extend_from_slice(&[0; 24]);
        wp5_fixture::msf(&[Vec::new(), info, Vec::new(), dbi])
    };
    assert!(Pdb::parse(&streams(19_990_903)).is_ok());
    assert_eq!(code(&streams(7)), "unsupported");
}

#[test]
fn three_hundred_mutations_of_a_pdb_never_panic() {
    let built = build(&Knobs::default());
    let mut refused = 0usize;
    for (case, mutated) in mutations::byte_mutations(&built.pdb, 300, 0x5eed_0005).enumerate() {
        let outcome = std::panic::catch_unwind(|| match Pdb::parse(&mutated) {
            Ok(pdb) => pdb
                .modules()
                .iter()
                .any(|module| pdb.module_debug(module).is_err()),
            Err(_) => true,
        });
        match outcome {
            Ok(error) => refused += usize::from(error),
            Err(_) => panic!("mutation {case} panicked"),
        }
    }
    assert!(refused > 0);
}

#[test]
fn the_map_reader_reads_publics_statics_and_origins() {
    let built = build(&Knobs::default());
    let map = MapFile::parse(&built.map).unwrap();
    assert_eq!(map.preferred_base, wp5_fixture::IMAGE_BASE);
    let alpha: Vec<_> = map.publics("alpha").collect();
    assert_eq!(alpha.len(), 1);
    assert_eq!(
        (alpha[0].section, alpha[0].offset, alpha[0].address),
        (1, 0, 0x1_8000_1000)
    );
    assert!(alpha[0].function && !alpha[0].is_static);
    assert_eq!(alpha[0].origin, Origin::Object("one.obj".to_owned()));
    let memcpy = map.publics("memcpy").next().unwrap();
    assert_eq!(
        memcpy.origin,
        Origin::Library {
            lib: "vcruntime".to_owned(),
            member: "VCRUNTIME140.dll".to_owned()
        }
    );
    let imp = map.publics("__imp_memcpy").next().unwrap();
    assert!(!imp.function);
    assert_eq!(map.publics("helper").count(), 0);
    let helper = map.symbols.iter().find(|s| s.name == "helper").unwrap();
    assert!(helper.is_static);
    let absolute = map.publics("__AbsoluteZero").next().unwrap();
    assert_eq!(absolute.origin, Origin::Linker("<absolute>".to_owned()));
}

#[test]
fn the_map_reader_refuses_malformed_files() {
    let text = String::from_utf8(build(&Knobs::default()).map).unwrap();
    let code = |text: &str| MapFile::parse(text.as_bytes()).unwrap_err().code();
    assert_eq!(
        code(&text.replace("Publics by Value", "Exports")),
        "no_publics"
    );
    assert_eq!(
        code(&text.replace("Preferred load address is", "Load")),
        "no_base"
    );
    assert_eq!(
        code(&text.replace("0000000180000000", "180000000")),
        "bad_base"
    );
    assert_eq!(code(&text.replace("0001:00000000 ", "1:0 ")), "bad_symbol");
    assert_eq!(
        code(&text.replace(" f   one.obj", " q   one.obj")),
        "bad_symbol"
    );
    assert_eq!(
        code(&text.replace("alpha  ", "alpha extra words here  ")),
        "bad_symbol"
    );
    assert_eq!(code(&format!("{text}{}\n", "x".repeat(5000))), "long_line");
    assert_eq!(
        MapFile::parse(&[0xff, 0xfe]).unwrap_err().code(),
        "not_text"
    );
    let bytes = build(&Knobs::default()).map;
    for (case, mutated) in mutations::byte_mutations(&bytes, 300, 0x5eed_0006).enumerate() {
        let outcome = std::panic::catch_unwind(|| MapFile::parse(&mutated).is_err());
        assert!(outcome.is_ok(), "mutation {case} panicked");
    }
}

#[test]
fn extraction_writes_checked_truth_for_both_levels() {
    let repo = Repo::new("extract");
    let knobs = Knobs {
        alpha_separated: Some((0x3c, 4)),
        ..Knobs::default()
    };
    let built = build(&knobs);
    for variant in [OD, O2] {
        let extraction = extract(&repo, variant, &built).unwrap();
        let rule = if variant == OD {
            LineRule::Strict
        } else {
            LineRule::Approximate
        };
        assert_eq!(extraction.rule, rule);
        let names: Vec<(&str, u64)> = extraction
            .identities
            .iter()
            .map(|identity| (identity.name.as_str(), identity.rva))
            .collect();
        assert_eq!(names, [("alpha", 0x1000), ("beta", 0x1020)]);
        let alpha = &extraction.identities[0];
        assert_eq!(
            alpha.chunks,
            [
                Range {
                    start: 0x1000,
                    size: 0x10
                },
                Range {
                    start: 0x103c,
                    size: 4
                }
            ]
        );
        assert_eq!(alpha.object, "one.obj");
        assert_eq!(alpha.unwind_entries, 1);
        assert_eq!(
            (alpha.line.declared, alpha.line.header_end, alpha.line.first),
            (3, 4, 4)
        );
        assert_eq!(alpha.line.class, LineClass::Exact);
        assert_eq!(alpha.line.checksum, ChecksumCheck::Sha256Match);
        let beta = &extraction.identities[1];
        assert_eq!(
            (beta.line.declared, beta.line.header_end, beta.line.first),
            (8, 8, 8)
        );
        assert_eq!(beta.unwind_entries, 0);
        assert_eq!(extraction.static_functions, ["helper"]);
        assert!(extraction.unexported_globals.is_empty());
        assert_eq!(extraction.import_thunks, ["VCRUNTIME140.dll!memcpy"]);

        // The truth document reads back with the strict reader.
        let bytes = extraction.truth_bytes();
        let truth = Truth::from_slice(&bytes, std::path::Path::new("truth.json")).unwrap();
        assert_eq!(truth.variant.to_string(), variant);
        assert_eq!(truth.functions.len(), 2);
        assert_eq!(truth.functions[0].name, "alpha");
        assert_eq!(truth.functions[0].chunks, alpha.chunks);
        assert_eq!(truth.functions[1].rva, 0x1020);
        assert!(
            truth
                .functions
                .iter()
                .all(|f| { f.confidence == Confidence::Exact && f.source == TruthSource::Pdb })
        );
        assert!(bytes.ends_with(b"}\n"));
    }
}

#[test]
fn each_disagreement_between_sources_is_refused_with_its_own_code() {
    let cases: Vec<(&str, &str, Knobs, &str)> = vec![
        (
            "map-rva",
            OD,
            Knobs {
                map_alpha_offset: 0x10,
                ..Knobs::default()
            },
            "map_rva",
        ),
        (
            // Only `section:offset` moves, by the same delta; `Rva+Base`
            // still agrees with the PDB.
            "map-section-only",
            OD,
            Knobs {
                map_alpha_offset: 0x10,
                map_alpha_rva_base_offset: Some(0),
                ..Knobs::default()
            },
            "map_rva",
        ),
        (
            // Only `Rva+Base` moves, by the same delta; `section:offset`
            // still agrees with the PDB.
            "map-rva-base-only",
            OD,
            Knobs {
                map_alpha_rva_base_offset: Some(0x10),
                ..Knobs::default()
            },
            "map_rva",
        ),
        (
            "pdb-shared-stream",
            OD,
            Knobs {
                shared_stream_modules: 3,
                ..Knobs::default()
            },
            "pdb",
        ),
        (
            "pdb-aliased-streams",
            OD,
            Knobs {
                aliased_stream_modules: 40,
                ..Knobs::default()
            },
            "pdb",
        ),
        (
            "map-origin",
            OD,
            Knobs {
                map_alpha_origin: "vcruntime:VCRUNTIME140.dll",
                ..Knobs::default()
            },
            "map_origin",
        ),
        (
            "map-other-object",
            OD,
            Knobs {
                map_alpha_origin: "two.obj",
                ..Knobs::default()
            },
            "map_origin",
        ),
        (
            "map-flag",
            OD,
            Knobs {
                map_alpha_flags: "",
                ..Knobs::default()
            },
            "map_not_function",
        ),
        (
            "map-base",
            OD,
            Knobs {
                map_base: 0x1_4000_0000,
                ..Knobs::default()
            },
            "base_mismatch",
        ),
        (
            "pdb-rva",
            OD,
            Knobs {
                alpha_pdb_offset: 0x8,
                ..Knobs::default()
            },
            "export_rva",
        ),
        (
            "pdb-static",
            OD,
            Knobs {
                alpha_kind: S_LPROC32,
                ..Knobs::default()
            },
            "pdb_count",
        ),
        (
            "pdb-twice",
            OD,
            Knobs {
                alpha_twice: true,
                ..Knobs::default()
            },
            "pdb_count",
        ),
        (
            "pdb-crt",
            OD,
            Knobs {
                alpha_in_crt_module: true,
                ..Knobs::default()
            },
            "not_corpus_module",
        ),
        (
            "export-missing",
            OD,
            Knobs {
                export_beta: false,
                ..Knobs::default()
            },
            "export_count",
        ),
        (
            "shared",
            OD,
            Knobs {
                beta_offset: 0,
                pdata: Vec::new(),
                ..Knobs::default()
            },
            "shared_rva",
        ),
        (
            "outside-text",
            OD,
            Knobs {
                alpha_length: 0x1000,
                ..Knobs::default()
            },
            "chunk_outside_text",
        ),
        (
            "unwind",
            OD,
            Knobs {
                pdata: vec![(0, 0x18)],
                ..Knobs::default()
            },
            "unwind_outside",
        ),
        (
            "no-lines",
            OD,
            Knobs {
                alpha_lines: false,
                ..Knobs::default()
            },
            "no_lines",
        ),
        (
            "line-file",
            OD,
            Knobs {
                recorded_path: "C:\\work\\repo\\test-corpus\\programs\\p_one\\src\\two.c",
                ..Knobs::default()
            },
            "line_file",
        ),
        (
            "checksum",
            OD,
            Knobs {
                checksum_matches: false,
                ..Knobs::default()
            },
            "checksum",
        ),
        (
            "line-od",
            OD,
            Knobs {
                alpha_first_line: 5,
                ..Knobs::default()
            },
            "line",
        ),
        (
            "line-before",
            O2,
            Knobs {
                alpha_first_line: 2,
                ..Knobs::default()
            },
            "line",
        ),
    ];
    for (name, variant, knobs, expected) in cases {
        assert_eq!(refusal(name, variant, knobs), expected, "{name}");
    }
}

#[test]
fn optimized_code_may_start_on_a_body_line() {
    let repo = Repo::new("approximate");
    let built = build(&Knobs {
        alpha_first_line: 5,
        ..Knobs::default()
    });
    let extraction = extract(&repo, O2, &built).unwrap();
    let alpha = &extraction.identities[0];
    assert_eq!(alpha.line.first, 5);
    assert_eq!(alpha.line.class, LineClass::Approximate);
    assert_eq!(extraction.identities[1].line.class, LineClass::Exact);
    // The RVA is still exact: the approximation is the line mapping only.
    assert_eq!(
        extraction.truth().functions[0].confidence,
        Confidence::Exact
    );
    assert_eq!(extract(&repo, OD, &built).unwrap_err(), "line");
}

#[test]
fn declared_sources_and_recipes_are_checked() {
    let repo = Repo::new("declared");
    let built = build(&Knobs::default());
    // The declared file changes after the build: the PDB checksum disagrees.
    repo.write(
        wp5_fixture::SOURCE,
        wp5_fixture::SOURCE_TEXT
            .replace("x + 1", "x + 2")
            .as_bytes(),
    );
    assert_eq!(extract(&repo, OD, &built).unwrap_err(), "checksum");

    let repo = Repo::new("recipe");
    let recipe = repo.0.join("test-corpus/recipes/msvc-od-ord.json");
    let text = std::fs::read_to_string(&recipe).unwrap();
    std::fs::write(&recipe, text.replace("\"/Od\"", "\"/Od\", \"/O2\"")).unwrap();
    assert_eq!(
        extract(&repo, OD, &built).unwrap_err(),
        "unsupported_recipe"
    );
    assert_eq!(
        extract(&repo, "p_one@missing", &built).unwrap_err(),
        "unknown_variant"
    );
}

#[test]
fn recorded_paths_match_by_normalized_suffix() {
    let declared = "test-corpus/vendor/ord_x/upstream/a.c";
    for (recorded, expected) in [
        ("C:\\r\\test-corpus\\vendor\\ord_x\\upstream\\a.c", true),
        (
            "C:\\r\\test-corpus\\programs\\ord_x\\src\\..\\..\\..\\vendor\\ord_x\\upstream\\a.c",
            true,
        ),
        ("C:/R/Test-Corpus/Vendor/ORD_X/upstream/A.C", true),
        ("C:\\r\\test-corpus\\vendor\\ord_y\\upstream\\a.c", false),
        ("C:\\r\\vendor\\ord_x\\upstream\\a.c", false),
        ("a.c", false),
    ] {
        assert_eq!(path_ends_with(recorded, declared), expected, "{recorded}");
    }
}

#[test]
fn one_moved_map_address_form_is_refused_on_its_own() {
    let repo = Repo::new("map-one-form");
    let corpus = Corpus::load(&repo.0).unwrap();
    let variant = VariantId::parse(OD).unwrap();
    // Each knob set moves exactly one of alpha's two MAP address forms by
    // 0x10, so an extractor that checked only the other form would accept.
    let cases = [
        (
            Knobs {
                map_alpha_offset: 0x10,
                map_alpha_rva_base_offset: Some(0),
                ..Knobs::default()
            },
            "section:offset",
        ),
        (
            Knobs {
                map_alpha_rva_base_offset: Some(0x10),
                ..Knobs::default()
            },
            "Rva+Base",
        ),
    ];
    for (knobs, form) in cases {
        let built = build(&knobs);
        let map = MapFile::parse(&built.map).unwrap();
        let alpha = map.publics("alpha").next().unwrap();
        assert_eq!(alpha.section, 1);
        let by_address = alpha.address - wp5_fixture::IMAGE_BASE;
        let by_section = 0x1000 + u64::from(alpha.offset);
        let (moved, kept) = if form == "Rva+Base" {
            (by_address, by_section)
        } else {
            (by_section, by_address)
        };
        assert_eq!((moved, kept), (0x1010, 0x1000), "{form}");
        let error = identity::extract(
            &corpus,
            &variant,
            VariantFiles {
                dll: &built.dll,
                pdb: &built.pdb,
                map: &built.map,
            },
        )
        .unwrap_err();
        assert_eq!(error.code(), "map_rva", "{form}");
        assert_eq!(
            error.to_string(),
            format!("alpha: MAP {form} gives RVA 0x1010, PDB 0x1000")
        );
    }
}

const MIB: usize = 1 << 20;

/// A PDB whose stream 5 is `module` and whose DBI module list is `rows`,
/// followed by `aliases` extra streams that reuse stream 5's blocks.
fn hostile_pdb(block: usize, module: Vec<u8>, rows: &[ModuleRow], aliases: usize) -> Vec<u8> {
    let dbi = dbi_stream(&module_rows(rows));
    let streams = vec![
        Vec::new(),
        empty_info_stream(),
        Vec::new(),
        dbi,
        Vec::new(),
        module,
    ];
    msf_with(block, &streams, &vec![5; aliases])
}

/// A 1 MiB module stream: the C13 signature, then padding no record uses.
fn large_module_stream() -> Vec<u8> {
    let mut stream = 4u32.to_le_bytes().to_vec();
    stream.resize(MIB, 0);
    stream
}

fn row(name: String, stream: u16, symbol_bytes: u32) -> ModuleRow {
    ModuleRow {
        name,
        stream,
        symbol_bytes,
        c13_bytes: 0,
    }
}

#[test]
fn many_modules_naming_one_large_stream_are_refused() {
    // 2,000 DBI modules all naming one 1 MiB stream: without the aggregate
    // budget, reading every module (as `identity::extract` does) would
    // rebuild that stream 2,000 times, about 2 GB of copying from a file
    // under 2 MiB.
    let rows: Vec<ModuleRow> = (0..2000)
        .map(|index| row(format!("m{index}.obj"), 5, 4))
        .collect();
    let file = hostile_pdb(512, large_module_stream(), &rows, 0);
    assert!(file.len() < 2 * MIB);
    assert_eq!(Pdb::parse(&file).unwrap_err(), PdbError::SharedStream(5));
    assert_eq!(Pdb::parse(&file).unwrap_err().code(), "shared_stream");

    // One module naming it is fine, and costs the stream once.
    let file = hostile_pdb(512, large_module_stream(), &rows[..1], 0);
    let pdb = Pdb::parse(&file).unwrap();
    assert_eq!(pdb.modules().len(), 1);
    assert!(pdb.module_debug(&pdb.modules()[0]).is_ok());
    assert_eq!(pdb.spent().module_stream_bytes, MIB);
    assert_eq!(pdb.spent().module_stream_reads, 1);
}

#[test]
fn streams_that_share_blocks_cannot_rebuild_more_than_the_file() {
    // 201 modules with 201 distinct stream indices whose block lists are
    // all the same 1 MiB: each stream is valid on its own, but together they
    // would rebuild 201 MiB from a file under 2 MiB.
    let rows: Vec<ModuleRow> = (0..201)
        .map(|index| row(format!("m{index}.obj"), 5 + index as u16, 4))
        .collect();
    let file = hostile_pdb(4096, large_module_stream(), &rows, 200);
    assert!(file.len() > MIB && file.len() < 2 * MIB);
    let msf = Msf::parse(&file).unwrap();
    assert_eq!(msf.stream(205).unwrap(), large_module_stream());
    let pdb = Pdb::parse(&file).unwrap();
    assert_eq!(pdb.modules().len(), 201);
    let mut read = 0usize;
    let mut refusal = None;
    for module in pdb.modules() {
        match pdb.module_debug(module) {
            Ok(_) => read += 1,
            Err(error) => {
                refusal = Some(error);
                break;
            }
        }
    }
    assert_eq!(read, 1, "only the first stream fits in the file's length");
    assert_eq!(
        refusal,
        Some(PdbError::TooMany("module stream bytes in all modules"))
    );
    // The refused read was charged but never assembled.
    assert_eq!(pdb.spent().module_stream_bytes, 2 * MIB);
    assert_eq!(pdb.spent().module_stream_reads, 2);
    // Reading the first module again is refused too: the budget is spent.
    assert!(pdb.module_debug(&pdb.modules()[0]).is_err());
}

#[test]
fn module_stream_reads_are_capped_in_all() {
    // An empty module stream costs no bytes, so only the read count can
    // stop a caller that reads it over and over.
    let file = hostile_pdb(512, Vec::new(), &[row("m.obj".to_owned(), 5, 0)], 0);
    let pdb = Pdb::parse(&file).unwrap();
    let module = &pdb.modules()[0];
    for _ in 0..MAX_MODULE_STREAM_READS {
        assert_eq!(pdb.module_debug(module).unwrap(), Default::default());
    }
    assert_eq!(
        pdb.module_debug(module).unwrap_err(),
        PdbError::TooMany("module stream reads in all modules")
    );
    assert_eq!(pdb.limits(), PdbLimits::default());
}

#[test]
fn retained_records_are_capped_across_modules() {
    // Modules: one.obj (alpha, beta, helper; 4 line entries; 1 checksum),
    // VCRUNTIME140.dll (nothing), and a second one.obj (alpha).
    let built = build(&Knobs {
        alpha_twice: true,
        ..Knobs::default()
    });
    let spend = |limits: PdbLimits| {
        let pdb = Pdb::parse_with_limits(&built.pdb, limits).unwrap();
        let outcomes: Vec<Result<(), PdbError>> = pdb
            .modules()
            .iter()
            .map(|module| pdb.module_debug(module).map(|_| ()))
            .collect();
        (outcomes, pdb.spent())
    };
    let (outcomes, spent) = spend(PdbLimits::default());
    assert!(outcomes.iter().all(Result::is_ok));
    let sizes: Vec<usize> = {
        let msf = Msf::parse(&built.pdb).unwrap();
        (6..9)
            .map(|index| msf.stream(index).unwrap().len())
            .collect()
    };
    assert_eq!(
        spent,
        PdbLimits {
            module_stream_bytes: sizes.iter().sum(),
            module_stream_reads: 3,
            procedures: 4,
            line_entries: 4,
            file_checksums: 1,
        }
    );

    let refused = |error: &'static str| Err(PdbError::TooMany(error));
    let cases = [
        (
            PdbLimits {
                procedures: 3,
                ..PdbLimits::default()
            },
            [Ok(()), Ok(()), refused("procedures in all modules")],
        ),
        (
            PdbLimits {
                line_entries: 3,
                ..PdbLimits::default()
            },
            // What a refused call returned stays charged, so the later
            // modules are refused too.
            std::array::from_fn(|_| refused("line entries in all modules")),
        ),
        (
            PdbLimits {
                file_checksums: 0,
                ..PdbLimits::default()
            },
            std::array::from_fn(|_| refused("file checksums in all modules")),
        ),
        (
            PdbLimits {
                module_stream_bytes: sizes[0],
                ..PdbLimits::default()
            },
            [
                Ok(()),
                refused("module stream bytes in all modules"),
                refused("module stream bytes in all modules"),
            ],
        ),
        (
            PdbLimits {
                module_stream_reads: 2,
                ..PdbLimits::default()
            },
            [
                Ok(()),
                Ok(()),
                refused("module stream reads in all modules"),
            ],
        ),
    ];
    for (limits, expected) in cases {
        assert_eq!(spend(limits).0, expected, "{limits:?}");
    }
}

/// Reads every module of every `.pdb` under `ALETHEIA_WP5_PDB_DIR` (for
/// example the WP5 acceptance run's build cache) under the default budget,
/// to show that the budget refuses no real MSVC PDB, and walks the type of
/// every global data symbol under the TPI pointer-walk budgets (pairs and
/// field-list bytes), printing the largest spend. Ignored: it needs
/// built outputs. It reads them as bytes and executes nothing.
#[test]
#[ignore = "needs ALETHEIA_WP5_PDB_DIR with MSVC-built PDBs"]
fn real_pdbs_fit_the_aggregate_budget() {
    let Some(root) = std::env::var_os("ALETHEIA_WP5_PDB_DIR") else {
        println!("NOT RUN: real_pdbs_fit_the_aggregate_budget needs ALETHEIA_WP5_PDB_DIR");
        return;
    };
    let mut pending = vec![std::path::PathBuf::from(root)];
    let mut pdbs = Vec::new();
    let mut visited = 0usize;
    while let Some(dir) = pending.pop() {
        visited += 1;
        assert!(visited < 100_000, "too many directories");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "pdb") {
                pdbs.push(path);
            }
        }
    }
    pdbs.sort();
    assert!(!pdbs.is_empty());
    let mut largest = PdbLimits::ZERO;
    let (mut walks, mut largest_walk_bytes, mut largest_table) = (0usize, 0usize, 0usize);
    for path in &pdbs {
        let bytes = std::fs::read(path).unwrap();
        let pdb = Pdb::parse(&bytes).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        for module in pdb.modules() {
            pdb.module_debug(module)
                .unwrap_or_else(|error| panic!("{}: {}: {error}", path.display(), module.name));
        }
        let spent = pdb.spent();
        assert!(spent.module_stream_bytes <= bytes.len());
        largest.module_stream_bytes = largest.module_stream_bytes.max(spent.module_stream_bytes);
        largest.module_stream_reads = largest.module_stream_reads.max(spent.module_stream_reads);
        largest.procedures = largest.procedures.max(spent.procedures);
        largest.line_entries = largest.line_entries.max(spent.line_entries);
        largest.file_checksums = largest.file_checksums.max(spent.file_checksums);

        // The pointer walk of every global data symbol's type, on one
        // table (more walks than the extractor makes): no walk may hit a
        // walk budget. A type the walk cannot read is not a budget matter.
        let types = pdb
            .types()
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let globals = pdb
            .global_data()
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        for symbol in &globals {
            let before = types.walk_spend();
            if let Err(PdbError::TooMany(what)) = types.pointer_offsets(symbol.type_index) {
                panic!("{}: {}: walk refused: {what}", path.display(), symbol.name);
            }
            let after = types.walk_spend();
            largest_walk_bytes =
                largest_walk_bytes.max(after.field_list_bytes - before.field_list_bytes);
        }
        walks += globals.len();
        largest_table = largest_table.max(types.walk_spend().field_list_bytes);
    }
    println!(
        "{} PDBs read in full under the default budget; largest spend {largest:?}",
        pdbs.len()
    );
    println!(
        "{walks} pointer walks: largest walk scanned {largest_walk_bytes} field-list bytes \
         (budget {MAX_POINTER_WALK_BYTES}), largest table {largest_table} \
         (budget {MAX_TOTAL_POINTER_WALK_BYTES})"
    );
}
