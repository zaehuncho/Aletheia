//! Ordinary-code corpus input plans (corpus WP7): every plan in
//! `test-corpus/plans/` loads with the `aletheia.inputs` reader and checks
//! against its program manifest; every referenced block and callback
//! exists and every pointer, relocation, and layout is in bounds; the plans
//! keep the gap routines' input domains and the upstream contracts the
//! generator claims; and the generator (`test-corpus/plans/tools/
//! generate.rs`, included here) expands to identical bytes twice and to the
//! files on disk. No DLL is loaded or run.

#[path = "../../../test-corpus/plans/tools/generate.rs"]
mod generate;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::inputs::{
    ARENA_BYTES, Arg, Block, Callback, CallbackKind, Case, CaseClass, InputPlan, MAX_CASES,
    derived_seed,
};
use aletheia_corpus::manifest::Program;

fn root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn plan_path(id: &str) -> PathBuf {
    root()
        .join("test-corpus/plans")
        .join(id)
        .join("inputs.json")
}

/// The program manifest, wherever WP4 has put it.
fn program(id: &str) -> Program {
    for dir in ["test-corpus/programs", "test-corpus/pending"] {
        let path = root().join(dir).join(id).join("program.json");
        if let Ok(bytes) = fs::read(&path) {
            return Program::from_slice(&bytes, &path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        }
    }
    panic!("{id}: no program.json under test-corpus/programs or test-corpus/pending");
}

fn load(id: &str) -> InputPlan {
    let path = plan_path(id);
    InputPlan::load(&path).unwrap_or_else(|error| panic!("{error}"))
}

fn block<'a>(case: &'a Case, name: &str) -> Option<&'a Block> {
    case.blocks.get(name)
}

fn bytes(case: &Case, name: &str) -> Vec<u8> {
    block(case, name)
        .and_then(Block::bytes)
        .unwrap_or_else(|| panic!("no valid block {name}"))
}

/// The bytes after a pointer argument, as (block, offset, bytes).
fn pointee(case: &Case, index: usize) -> Option<(String, usize, Vec<u8>)> {
    match case.args.get(index)? {
        Arg::Pointer { block, offset } => {
            let all = bytes(case, block);
            Some((
                block.clone(),
                *offset as usize,
                all[*offset as usize..].to_vec(),
            ))
        }
        _ => None,
    }
}

fn int(case: &Case, index: usize) -> i128 {
    match case.args.get(index) {
        Some(Arg::Int { value }) => *value,
        other => panic!("argument {index} is not an int: {other:?}"),
    }
}

fn reloc_at(case: &Case, block: &str, at: usize) -> Option<(String, usize)> {
    case.relocs
        .iter()
        .find(|r| r.block == block && r.at as usize == at)
        .map(|r| (r.target.clone(), r.offset as usize))
}

/// A pointer field: the relocation's target, or NULL when the 8 bytes
/// are zero; anything else is a garbage pointer and a plan bug.
fn pointer_field(case: &Case, block: &str, at: usize) -> Option<(String, usize)> {
    if let Some(target) = reloc_at(case, block, at) {
        return Some(target);
    }
    let all = bytes(case, block);
    assert!(
        all[at..at + 8].iter().all(|&b| b == 0),
        "{block}+{at}: a pointer field that is neither relocated nor NULL"
    );
    None
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn i32_at(bytes: &[u8], at: usize) -> i32 {
    u32_at(bytes, at) as i32
}

// ---------------------------------------------------------------------------
// Structure: every plan loads, checks against its manifest, and is in bounds
// ---------------------------------------------------------------------------

#[test]
fn every_plan_loads_checks_against_its_program_and_stays_in_bounds() {
    let unplanned: BTreeSet<(&str, &str)> = generate::UNPLANNED
        .iter()
        .map(|(program, export, _)| (*program, *export))
        .collect();
    let mut total_exports = 0usize;
    let mut total_cases = 0usize;
    for id in generate::PROGRAMS {
        let plan = load(id);
        let program = program(id);
        plan.check_against(&program, &plan_path(id))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(plan.program, id);

        // Every oracle export is planned unless listed as unplanned, with a
        // reason, and no export is planned twice.
        let planned: BTreeSet<&str> = plan.exports.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(planned.len(), plan.exports.len(), "{id}: duplicate export");
        for export in &program.exports {
            let listed = unplanned.contains(&(id, export.name.as_str()));
            if listed {
                assert!(
                    !planned.contains(export.name.as_str()),
                    "{id}/{}: listed as unplanned but planned",
                    export.name
                );
            } else if export.oracle {
                assert!(
                    planned.contains(export.name.as_str()),
                    "{id}/{}: oracle export without a plan",
                    export.name
                );
            }
        }
        for (program_id, export, reason) in generate::UNPLANNED {
            if program_id == id {
                assert!(
                    program.exports.iter().any(|e| e.name == export),
                    "{id}/{export}: unplanned entry for an export the program does not have"
                );
                assert!(!reason.is_empty());
            }
        }

        for export in &plan.exports {
            let at = format!("{id}/{}", export.name);
            assert!(
                !export.cases.is_empty() && export.cases.len() <= MAX_CASES,
                "{at}: {} cases",
                export.cases.len()
            );
            let deterministic = export
                .cases
                .iter()
                .filter(|c| c.class == CaseClass::Deterministic)
                .count();
            if deterministic != 0 {
                assert_eq!(
                    export.seed.as_deref(),
                    Some(format!("{:016x}", derived_seed(id, &export.name)).as_str()),
                    "{at}: seed"
                );
            }
            let mut ids = BTreeSet::new();
            for case in &export.cases {
                assert!(
                    ids.insert(case.id.as_str()),
                    "{at}: duplicate case {}",
                    case.id
                );
                check_case_bounds(&format!("{at}/{}", case.id), case);
            }
            total_cases += export.cases.len();
        }
        total_exports += plan.exports.len();
    }
    // 235 exports in the 19 manifests, two of them unplanned.
    assert_eq!(total_exports, 233, "planned exports");
    assert!(total_cases > 10_000, "only {total_cases} cases");
}

/// Re-checks, independently of the reader, that every reference resolves
/// and every pointer, relocation, and the layout stay in bounds.
fn check_case_bounds(at: &str, case: &Case) {
    let names: BTreeMap<&str, u64> = case
        .blocks
        .entries()
        .iter()
        .map(|(name, block)| (name.as_str(), block.len()))
        .collect();
    assert_eq!(names.len(), case.blocks.len(), "{at}: duplicate block");
    for (name, block) in case.blocks.entries() {
        let data = block
            .bytes()
            .unwrap_or_else(|| panic!("{at}: block {name} does not decode"));
        assert_eq!(data.len() as u64, block.len());
    }
    let callbacks: BTreeMap<&str, &Callback> = case
        .callbacks
        .entries()
        .iter()
        .map(|(n, c)| (n.as_str(), c))
        .collect();
    for arg in &case.args {
        match arg {
            Arg::Pointer { block, offset } => {
                let len = names
                    .get(block.as_str())
                    .unwrap_or_else(|| panic!("{at}: no block {block}"));
                assert!(u64::from(*offset) <= *len, "{at}: pointer past {block}");
            }
            Arg::Callback { id } => {
                assert!(
                    callbacks.contains_key(id.as_str()),
                    "{at}: no callback {id}"
                );
            }
            Arg::Record { hex, relocs } => {
                let len = (hex.len() / 2) as u64;
                let mut sites: Vec<u64> = Vec::new();
                for reloc in relocs {
                    let target = names
                        .get(reloc.target.as_str())
                        .unwrap_or_else(|| panic!("{at}: no block {}", reloc.target));
                    let site = u64::from(reloc.at);
                    assert!(
                        site % 8 == 0 && site + 8 <= len,
                        "{at}: record relocation site {site} in a {len}-byte record"
                    );
                    assert!(
                        u64::from(reloc.offset) <= *target,
                        "{at}: record relocation target past {}",
                        reloc.target
                    );
                    sites.push(site);
                }
                sites.sort_unstable();
                assert!(
                    sites.windows(2).all(|pair| pair[0] + 8 <= pair[1]),
                    "{at}: overlapping record relocations"
                );
            }
            _ => {}
        }
    }
    for callback in callbacks.values() {
        if callback.kind == CallbackKind::Reader {
            let block = callback.block.as_deref().expect("reader block");
            assert!(
                names.contains_key(block),
                "{at}: reader over missing block {block}"
            );
        }
    }
    for reloc in &case.relocs {
        let len = names
            .get(reloc.block.as_str())
            .unwrap_or_else(|| panic!("{at}: no block {}", reloc.block));
        let target = names
            .get(reloc.target.as_str())
            .unwrap_or_else(|| panic!("{at}: no block {}", reloc.target));
        assert!(
            u64::from(reloc.at) + 8 <= *len,
            "{at}: relocation site past {}",
            reloc.block
        );
        assert!(
            u64::from(reloc.offset) <= *target,
            "{at}: relocation target past {}",
            reloc.target
        );
    }
    let (_, arena) = case.layout();
    assert!(arena <= ARENA_BYTES, "{at}: {arena} arena bytes");
}

// ---------------------------------------------------------------------------
// Domains: the gap routines' Input domain comments and upstream contracts
// ---------------------------------------------------------------------------

/// One documented precondition of an export, over its arguments.
#[derive(Clone, Copy)]
enum Rule {
    /// `args[len] * unit` bytes fit after pointer `args[ptr]` (skipped when
    /// the pointer is NULL; negative lengths count as zero).
    Len { len: usize, ptr: usize, unit: u64 },
    /// `args[a] * args[b] * unit` bytes fit after `args[ptr]`.
    Product {
        a: usize,
        b: usize,
        ptr: usize,
        unit: u64,
    },
    /// `args[ptr]` points at a NUL-terminated string inside its block.
    CStr { ptr: usize },
    /// `args[count]` records of `args[stride]` bytes fit after `args[ptr]`,
    /// each NUL-terminated within its stride.
    Records {
        ptr: usize,
        stride: usize,
        count: usize,
    },
    /// The first `args[count]` 32-bit words after `args[ptr]` are sorted.
    Sorted { ptr: usize, count: usize },
    /// Two pointer arguments are in different blocks (restrict, memcpy).
    Distinct { a: usize, b: usize },
    /// An integer argument is within a range.
    Range { arg: usize, low: i128, high: i128 },
    /// quicksort_i32: low >= 0 and values hold index high when low < high.
    QuickSort,
    /// An acyclic NULL-terminated list from the head pointer (`head`: the
    /// list starts at the pointer stored in `args[0]`'s block, or at
    /// `args[0]` itself), not containing `args[1]` (`insert`).
    List { head: bool, insert: bool },
    /// Index-linked tree nodes: no node has two parents or is its own
    /// descendant.
    Tree,
    /// The grid's height and widths match the arrays they describe.
    Grid,
    /// Comparator callback `args[cb]` matches element width `args[width]`.
    Comparator { cb: usize, width: usize },
    /// A pointer argument is NULL.
    Null { arg: usize },
}

use Rule::*;

fn rules() -> Vec<(&'static str, &'static str, Vec<Rule>)> {
    let s = |ptr| CStr { ptr };
    vec![
        // Gap routines (each source file's Input domain comment).
        (
            "ord_gap_switch",
            "count_char_classes",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_gap_switch",
            "parse_mode_flags",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_gap_switch",
            "run_stack_machine",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 3,
                    ptr: 2,
                    unit: 4,
                },
            ],
        ),
        ("ord_gap_switch", "month_from_abbrev", vec![s(0)]),
        (
            "ord_gap_loops",
            "parse_decimal_u32",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_gap_loops",
            "checksum_until_zero",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_gap_loops",
            "find_pair_with_sum",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 4,
            }],
        ),
        (
            "ord_gap_loops",
            "matrix_find",
            vec![Product {
                a: 1,
                b: 2,
                ptr: 0,
                unit: 4,
            }],
        ),
        (
            "ord_gap_loops",
            "scan_frame",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_gap_loops",
            "decode_hex",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 3,
                    ptr: 2,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_gap_loops",
            "clear_words",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 4,
            }],
        ),
        (
            "ord_gap_loops",
            "copy_block",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_gap_recursion",
            "tree_depth",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 12,
                },
                Tree,
            ],
        ),
        (
            "ord_gap_recursion",
            "tree_sum",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 12,
                },
                Tree,
            ],
        ),
        ("ord_gap_recursion", "quicksort_i32", vec![QuickSort]),
        (
            "ord_gap_recursion",
            "eval_expression",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_gap_records",
            "list_insert_sorted",
            vec![List {
                head: true,
                insert: true,
            }],
        ),
        (
            "ord_gap_records",
            "list_remove_key",
            vec![List {
                head: true,
                insert: false,
            }],
        ),
        (
            "ord_gap_records",
            "list_reverse",
            vec![List {
                head: false,
                insert: false,
            }],
        ),
        ("ord_gap_records", "grid_cell_value", vec![Grid]),
        (
            "ord_gap_records",
            "wire_records_checksum",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 15,
            }],
        ),
        (
            "ord_gap_records",
            "array_min_max",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 4,
            }],
        ),
        (
            "ord_gap_records",
            "rect_intersect",
            vec![Distinct { a: 0, b: 1 }, Distinct { a: 0, b: 2 }],
        ),
        (
            "ord_gap_calls",
            "mix_with_calls",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 4,
            }],
        ),
        (
            "ord_gap_calls",
            "sum_of_squares",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 4,
            }],
        ),
        (
            "ord_gap_crt",
            "rotate_buffer_left",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        ("ord_gap_crt", "field_span", vec![s(0)]),
        (
            "ord_gap_crt",
            "sort_unique_u32",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 4,
            }],
        ),
        (
            "ord_gap_crt",
            "find_sorted_u32",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 4,
                },
                Sorted { ptr: 0, count: 1 },
            ],
        ),
        (
            "ord_gap_crt",
            "count_name_matches",
            vec![
                Records {
                    ptr: 0,
                    stride: 1,
                    count: 2,
                },
                s(3),
            ],
        ),
        (
            "ord_gap_crt",
            "upper_pad_copy",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 1,
                },
                s(2),
            ],
        ),
        (
            "ord_gap_crt",
            "abs_histogram",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 4,
                },
                Len {
                    len: 3,
                    ptr: 2,
                    unit: 4,
                },
            ],
        ),
        (
            "ord_gap_crt",
            "join_fields",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 1,
                },
                Records {
                    ptr: 2,
                    stride: 3,
                    count: 4,
                },
            ],
        ),
        (
            "ord_gap_crt",
            "count_equal_blocks",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
            ],
        ),
        // musl (C17 7.24, POSIX).
        (
            "ord_musl_string",
            "musl_bcopy",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_musl_string",
            "musl_bzero",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_musl_string",
            "musl_memccpy",
            vec![
                Len {
                    len: 3,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 3,
                    ptr: 1,
                    unit: 1,
                },
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_musl_string",
            "musl_memcmp",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_musl_string",
            "musl_memcpy",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_musl_string",
            "musl_mempcpy",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_musl_string",
            "musl_memmove",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_musl_string",
            "musl_memset",
            vec![Len {
                len: 2,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_musl_string",
            "musl_memmem",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 3,
                    ptr: 2,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_musl_string",
            "musl___stpcpy",
            vec![s(1), Distinct { a: 0, b: 1 }],
        ),
        (
            "ord_musl_string",
            "musl_strcpy",
            vec![s(1), Distinct { a: 0, b: 1 }],
        ),
        (
            "ord_musl_string",
            "musl___stpncpy",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                s(1),
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_musl_string",
            "musl_strncpy",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                s(1),
                Distinct { a: 0, b: 1 },
            ],
        ),
        ("ord_musl_string", "musl_strcasecmp", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strcmp", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strncasecmp", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strncmp", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strcasestr", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strstr", vec![s(0), s(1)]),
        (
            "ord_musl_string",
            "musl_strcat",
            vec![s(0), s(1), Distinct { a: 0, b: 1 }],
        ),
        (
            "ord_musl_string",
            "musl_strncat",
            vec![s(0), Distinct { a: 0, b: 1 }],
        ),
        ("ord_musl_string", "musl_strchr", vec![s(0)]),
        ("ord_musl_string", "musl___strchrnul", vec![s(0)]),
        ("ord_musl_string", "musl_strrchr", vec![s(0)]),
        ("ord_musl_string", "musl_strcspn", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strspn", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strpbrk", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strdup", vec![s(0)]),
        ("ord_musl_string", "musl_strlen", vec![s(0)]),
        (
            "ord_musl_string",
            "musl_strlcpy",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                s(1),
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_musl_string",
            "musl_strlcat",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                s(1),
            ],
        ),
        ("ord_musl_string", "musl_strsep", vec![s(1)]),
        ("ord_musl_string", "musl_strtok", vec![s(0), s(1)]),
        ("ord_musl_string", "musl_strtok_r", vec![s(1)]),
        ("ord_musl_string", "musl_strverscmp", vec![s(0), s(1)]),
        (
            "ord_musl_string",
            "musl_swab",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_musl_stdlib",
            "musl_abs",
            vec![Range {
                arg: 0,
                low: -0x7fff_ffff,
                high: 0x7fff_ffff,
            }],
        ),
        (
            "ord_musl_stdlib",
            "musl_labs",
            vec![Range {
                arg: 0,
                low: -0x7fff_ffff,
                high: 0x7fff_ffff,
            }],
        ),
        (
            "ord_musl_stdlib",
            "musl_llabs",
            vec![Range {
                arg: 0,
                low: -i128::from(i64::MAX),
                high: i128::from(i64::MAX),
            }],
        ),
        (
            "ord_musl_stdlib",
            "musl_imaxabs",
            vec![Range {
                arg: 0,
                low: -i128::from(i64::MAX),
                high: i128::from(i64::MAX),
            }],
        ),
        ("ord_musl_stdlib", "musl_atoi", vec![s(0)]),
        ("ord_musl_stdlib", "musl_atol", vec![s(0)]),
        ("ord_musl_stdlib", "musl_atoll", vec![s(0)]),
        (
            "ord_musl_stdlib",
            "musl_bsearch",
            vec![
                Product {
                    a: 2,
                    b: 3,
                    ptr: 1,
                    unit: 1,
                },
                Comparator { cb: 4, width: 3 },
            ],
        ),
        (
            "ord_musl_stdlib",
            "musl_qsort",
            vec![
                Product {
                    a: 1,
                    b: 2,
                    ptr: 0,
                    unit: 1,
                },
                Comparator { cb: 3, width: 2 },
            ],
        ),
        (
            "ord_musl_stdlib",
            "musl___qsort_r",
            vec![
                Product {
                    a: 1,
                    b: 2,
                    ptr: 0,
                    unit: 1,
                },
                Comparator { cb: 3, width: 2 },
            ],
        ),
        ("ord_musl_search", "musl_tdestroy", vec![Null { arg: 0 }]),
        ("ord_musl_search", "musl_hcreate", vec![]),
        // zlib, xxHash, SipHash, jsmn, inih.
        (
            "ord_zlib_inflate",
            "adler32_z",
            vec![Len {
                len: 2,
                ptr: 1,
                unit: 1,
            }],
        ),
        (
            "ord_zlib_inflate",
            "crc32_z",
            vec![Len {
                len: 2,
                ptr: 1,
                unit: 1,
            }],
        ),
        (
            "ord_zlib_inflate",
            "crc32_combine64",
            vec![Range {
                arg: 2,
                low: 0,
                high: i128::from(i64::MAX),
            }],
        ),
        (
            "ord_zlib_inflate",
            "crc32_combine_gen64",
            vec![Range {
                arg: 0,
                low: 0,
                high: i128::from(i64::MAX),
            }],
        ),
        (
            "ord_zlib_inflate",
            "zError",
            vec![Range {
                arg: 0,
                low: -6,
                high: 2,
            }],
        ),
        (
            "ord_zlib_inflate",
            "zmemcpy",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
                Distinct { a: 0, b: 1 },
            ],
        ),
        (
            "ord_zlib_inflate",
            "zmemcmp",
            vec![
                Len {
                    len: 2,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_zlib_inflate",
            "zmemzero",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_xxhash",
            "XXH32",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_xxhash",
            "XXH64",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
        (
            "ord_xxhash",
            "XXH32_update",
            vec![Len {
                len: 2,
                ptr: 1,
                unit: 1,
            }],
        ),
        (
            "ord_xxhash",
            "XXH64_update",
            vec![Len {
                len: 2,
                ptr: 1,
                unit: 1,
            }],
        ),
        ("ord_xxhash", "XXH32_freeState", vec![Null { arg: 0 }]),
        ("ord_xxhash", "XXH64_freeState", vec![Null { arg: 0 }]),
        (
            "ord_siphash",
            "siphash",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 4,
                    ptr: 3,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_siphash",
            "halfsiphash",
            vec![
                Len {
                    len: 1,
                    ptr: 0,
                    unit: 1,
                },
                Len {
                    len: 4,
                    ptr: 3,
                    unit: 1,
                },
            ],
        ),
        (
            "ord_jsmn",
            "jsmn_parse",
            vec![
                Len {
                    len: 2,
                    ptr: 1,
                    unit: 1,
                },
                Len {
                    len: 4,
                    ptr: 3,
                    unit: 16,
                },
            ],
        ),
        ("ord_inih", "ini_parse_string", vec![s(0)]),
        (
            "ord_inih",
            "ini_parse_string_length",
            vec![Len {
                len: 1,
                ptr: 0,
                unit: 1,
            }],
        ),
    ]
}

fn check_rule(at: &str, case: &Case, rule: Rule) {
    match rule {
        Len { len, ptr, unit } => {
            if let Some((_, _, after)) = pointee(case, ptr) {
                let n = int(case, len).max(0) as u128 * u128::from(unit);
                assert!(
                    n <= after.len() as u128,
                    "{at}: argument {len} needs {n} bytes, {} after argument {ptr}",
                    after.len()
                );
            }
        }
        Product { a, b, ptr, unit } => {
            let (_, _, after) = pointee(case, ptr)
                .unwrap_or_else(|| panic!("{at}: argument {ptr} is not a pointer"));
            let n = int(case, a) as u128 * int(case, b) as u128 * u128::from(unit);
            assert!(
                n <= after.len() as u128,
                "{at}: needs {n} bytes, {} after argument {ptr}",
                after.len()
            );
        }
        CStr { ptr } => {
            let (block, _, after) = pointee(case, ptr)
                .unwrap_or_else(|| panic!("{at}: argument {ptr} is not a string pointer"));
            assert!(
                after.contains(&0),
                "{at}: string in {block} is not NUL-terminated"
            );
        }
        Records { ptr, stride, count } => {
            let (_, _, after) = pointee(case, ptr).expect("records pointer");
            let (stride, count) = (int(case, stride) as usize, int(case, count) as usize);
            assert!(
                stride * count <= after.len(),
                "{at}: {count} records of {stride} bytes do not fit"
            );
            for i in 0..count {
                assert!(
                    after[i * stride..(i + 1) * stride].contains(&0),
                    "{at}: record {i} is not NUL-terminated within its stride"
                );
            }
        }
        Sorted { ptr, count } => {
            let (_, _, after) = pointee(case, ptr).expect("values pointer");
            let words: Vec<u32> = (0..int(case, count) as usize)
                .map(|i| u32_at(&after, 4 * i))
                .collect();
            assert!(
                words.windows(2).all(|w| w[0] <= w[1]),
                "{at}: values are not sorted"
            );
        }
        Distinct { a, b } => {
            let (ba, _, _) = pointee(case, a).expect("pointer a");
            let (bb, _, _) = pointee(case, b).expect("pointer b");
            assert_ne!(ba, bb, "{at}: arguments {a} and {b} share a block");
        }
        Range { arg, low, high } => {
            let v = int(case, arg);
            assert!(
                (low..=high).contains(&v),
                "{at}: argument {arg} = {v} outside {low}..={high}"
            );
        }
        QuickSort => {
            let (low, high) = (int(case, 1), int(case, 2));
            if low < high {
                let (_, _, after) = pointee(case, 0).expect("values");
                assert!(
                    low >= 0 && (high + 1) * 4 <= after.len() as i128,
                    "{at}: low {low} high {high}"
                );
            }
        }
        List { head, insert } => {
            let (block, offset, _) = pointee(case, 0).expect("list pointer");
            let mut node = if head {
                pointer_field(case, &block, offset)
            } else {
                Some((block, offset))
            };
            let mut seen = BTreeSet::new();
            while let Some((b, off)) = node {
                assert!(seen.insert((b.clone(), off)), "{at}: the list is cyclic");
                assert!(seen.len() <= 4096, "{at}: list too long");
                node = pointer_field(case, &b, off);
            }
            if insert {
                let (b, off, _) = pointee(case, 1).expect("node");
                assert!(
                    !seen.contains(&(b, off)),
                    "{at}: the inserted node is already in the list"
                );
            }
        }
        Tree => {
            let (_, _, nodes) = pointee(case, 0).expect("nodes");
            let count = (int(case, 1) as usize).min(nodes.len() / 12);
            let mut parent = vec![None; count];
            for i in 0..count {
                for side in [4, 8] {
                    let child = i32_at(&nodes, 12 * i + side);
                    if child >= 0 && (child as usize) < count {
                        assert!(
                            parent[child as usize].is_none(),
                            "{at}: node {child} has two parents"
                        );
                        parent[child as usize] = Some(i);
                    }
                }
            }
            for start in 0..count {
                let mut steps = 0;
                let mut node = parent[start];
                while let Some(p) = node {
                    assert!(
                        p != start && steps <= count,
                        "{at}: node {start} is its own descendant"
                    );
                    steps += 1;
                    node = parent[p];
                }
            }
        }
        Grid => {
            let (block, offset, grid) = pointee(case, 0).expect("grid");
            let height = u32_at(&grid, 0) as usize;
            match pointer_field(case, &block, offset + 8) {
                None => assert_eq!(height, 0, "{at}: NULL rows with height {height}"),
                Some((rows, roff)) => {
                    let rows_bytes = bytes(case, &rows);
                    assert!(
                        roff + 8 * height <= rows_bytes.len(),
                        "{at}: height {height} past the rows array"
                    );
                    for y in 0..height {
                        if let Some((rb, ro)) = pointer_field(case, &rows, roff + 8 * y) {
                            let row = bytes(case, &rb);
                            let width = u32_at(&row, ro) as usize;
                            match pointer_field(case, &rb, ro + 8) {
                                None => assert_eq!(width, 0, "{at}: NULL cells with width {width}"),
                                Some((cb, co)) => {
                                    let cells = bytes(case, &cb);
                                    assert!(
                                        co + 8 * width <= cells.len(),
                                        "{at}: width {width} past the cell array"
                                    );
                                    for x in 0..width {
                                        if let Some((cell, off)) =
                                            pointer_field(case, &cb, co + 8 * x)
                                        {
                                            assert!(
                                                off + 8 <= bytes(case, &cell).len(),
                                                "{at}: cell past its block"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Comparator { cb, width } => {
            let Some(Arg::Callback { id }) = case.args.get(cb) else {
                panic!("{at}: argument {cb} is not a callback");
            };
            let callback = case.callbacks.get(id).expect("callback");
            let width = int(case, width) as u32;
            match callback.kind {
                CallbackKind::CompareU32 => {
                    assert_eq!(width, 4, "{at}: compare_u32 on {width}-byte elements")
                }
                CallbackKind::CompareBytes => {
                    assert_eq!(callback.width, Some(width), "{at}: compare_bytes width")
                }
                other => panic!("{at}: comparator of kind {other:?}"),
            }
        }
        Null { arg } => {
            assert_eq!(
                case.args.get(arg),
                Some(&Arg::Null),
                "{at}: argument {arg} must be NULL"
            );
        }
    }
}

#[test]
fn plans_keep_input_domains_and_upstream_contracts() {
    let rules = rules();
    let mut checked = 0usize;
    for (id, export, list) in &rules {
        let plan = load(id);
        let plan_export = plan
            .exports
            .iter()
            .find(|e| e.name == *export)
            .unwrap_or_else(|| panic!("{id}/{export}: no plan"));
        for case in &plan_export.cases {
            for &rule in list {
                check_rule(&format!("{id}/{export}/{}", case.id), case, rule);
                checked += 1;
            }
        }
    }
    assert!(checked > 5_000, "only {checked} rule checks");

    // ctype: EOF or an unsigned char value, except isascii and toascii.
    let plan = load("ord_musl_ctype");
    for export in &plan.exports {
        let any_int = export.name == "isascii" || export.name == "toascii";
        for case in &export.cases {
            let v = int(case, 0);
            assert!(
                any_int || (-1..=255).contains(&v),
                "ord_musl_ctype/{}: {v}",
                export.name
            );
        }
    }
    // div family: a non-zero divisor and a representable quotient.
    let plan = load("ord_musl_stdlib");
    for (name, min) in [
        ("musl_div", i128::from(i32::MIN)),
        ("musl_ldiv", i128::from(i32::MIN)),
        ("musl_lldiv", i128::from(i64::MIN)),
        ("musl_imaxdiv", i128::from(i64::MIN)),
    ] {
        let export = plan.exports.iter().find(|e| e.name == name).expect(name);
        for case in &export.cases {
            let (n, d) = (int(case, 0), int(case, 1));
            assert!(
                d != 0 && !(n == min && d == -1),
                "{name}/{}: {n} / {d}",
                case.id
            );
        }
    }
    // strtok never continues from its static pointer.
    let plan = load("ord_musl_string");
    let strtok = plan
        .exports
        .iter()
        .find(|e| e.name == "musl_strtok")
        .expect("strtok");
    assert!(
        strtok
            .cases
            .iter()
            .all(|c| matches!(c.args[0], Arg::Pointer { .. }))
    );
    // hcreate's last case leaves a table (a small, allocatable size).
    let plan = load("ord_musl_search");
    let hcreate = plan
        .exports
        .iter()
        .find(|e| e.name == "musl_hcreate")
        .expect("hcreate");
    let last = int(hcreate.cases.last().expect("case"), 0);
    assert!((1..=1024).contains(&last), "hcreate's last nel is {last}");
    // SipHash output lengths are the documented ones.
    let plan = load("ord_siphash");
    for (name, allowed) in [("siphash", [8, 16]), ("halfsiphash", [4, 8])] {
        let export = plan.exports.iter().find(|e| e.name == name).expect(name);
        assert!(
            export.cases.iter().all(|c| allowed.contains(&int(c, 4))),
            "{name} outlen"
        );
    }
}

#[test]
fn domain_rules_catch_broken_cases() {
    // The rules must fail on a plan that breaks them, or they prove nothing.
    let plan = load("ord_gap_crt");
    let find = plan
        .exports
        .iter()
        .find(|e| e.name == "find_sorted_u32")
        .expect("find_sorted_u32");
    let mut case = find
        .cases
        .iter()
        .find(|c| int(c, 1) >= 2)
        .expect("a case with two values")
        .clone();
    let mut entries: Vec<(String, Block)> = case.blocks.entries().to_vec();
    if let Block::Hex(hex) = &mut entries[0].1 {
        // Swap the first two words so they are descending.
        let mut raw = Block::Hex(hex.clone()).bytes().expect("hex");
        let (a, b) = (raw[0..4].to_vec(), raw[4..8].to_vec());
        if a == b {
            raw[0] = raw[0].wrapping_add(1);
        }
        raw[0..4].copy_from_slice(&b);
        raw[4..8].copy_from_slice(&a);
        if u32_at(&raw, 0) <= u32_at(&raw, 4) {
            raw[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        *hex = raw.iter().map(|b| format!("{b:02x}")).collect();
    }
    case.blocks = entries.into();
    let result =
        std::panic::catch_unwind(|| check_rule("mutant", &case, Sorted { ptr: 0, count: 1 }));
    assert!(result.is_err(), "an unsorted array passed the sorted rule");

    let plan = load("ord_gap_records");
    let list = plan
        .exports
        .iter()
        .find(|e| e.name == "list_reverse")
        .expect("list_reverse");
    let mut case = list
        .cases
        .iter()
        .find(|c| c.relocs.len() >= 2)
        .expect("a list of three")
        .clone();
    // Point the last link back at the first node: a cycle.
    let Arg::Pointer { block, offset } = case.args[0].clone() else {
        panic!("pointer")
    };
    let last = case.relocs.last().expect("reloc").clone();
    let mut cyclic = last.clone();
    cyclic.at = last.offset;
    cyclic.block = last.target.clone();
    cyclic.target = block;
    cyclic.offset = offset;
    if !case
        .relocs
        .iter()
        .any(|r| r.block == cyclic.block && r.at == cyclic.at)
    {
        case.relocs.push(cyclic);
        let result = std::panic::catch_unwind(|| {
            check_rule(
                "mutant",
                &case,
                List {
                    head: false,
                    insert: false,
                },
            )
        });
        assert!(result.is_err(), "a cyclic list passed the list rule");
    }

    let plan = load("ord_musl_string");
    let strlen = plan
        .exports
        .iter()
        .find(|e| e.name == "musl_strlen")
        .expect("strlen");
    let mut case = strlen.cases[3].clone();
    let entries: Vec<(String, Block)> = case
        .blocks
        .entries()
        .iter()
        .map(|(n, b)| {
            let raw = b.bytes().expect("bytes");
            let fixed: String = raw
                .iter()
                .map(|&b| {
                    if b == 0 {
                        "41".to_owned()
                    } else {
                        format!("{b:02x}")
                    }
                })
                .collect();
            (n.clone(), Block::Hex(fixed))
        })
        .collect();
    case.blocks = entries.into();
    let result = std::panic::catch_unwind(|| check_rule("mutant", &case, CStr { ptr: 0 }));
    assert!(
        result.is_err(),
        "an unterminated string passed the string rule"
    );
}

// ---------------------------------------------------------------------------
// API-reachable states: musl trees, rxi maps and vectors, musl random
// state slots, and zlib streams that never reach ZALLOC or ZFREE
// ---------------------------------------------------------------------------

/// Walks a musl tsearch tree from the node at `root`, checking the AVL
/// invariants musl keeps (h = 1 + the taller child, children differ by at
/// most one) and the search order of the uint32_t keys. Returns the keys.
fn avl_keys(at: &str, case: &Case, root: Option<(String, usize)>) -> Vec<u32> {
    fn walk(
        at: &str,
        case: &Case,
        node: Option<(String, usize)>,
        seen: &mut BTreeSet<(String, usize)>,
        keys: &mut Vec<u32>,
    ) -> i32 {
        let Some((block, off)) = node else { return 0 };
        assert!(
            seen.insert((block.clone(), off)),
            "{at}: a node is reached twice"
        );
        assert!(seen.len() <= 4096, "{at}: tree too large");
        let (kb, ko) = pointer_field(case, &block, off).unwrap_or_else(|| panic!("{at}: NULL key"));
        let left = walk(at, case, pointer_field(case, &block, off + 8), seen, keys);
        keys.push(u32_at(&bytes(case, &kb), ko));
        let right = walk(at, case, pointer_field(case, &block, off + 16), seen, keys);
        let h = i32_at(&bytes(case, &block), off + 24);
        assert_eq!(h, 1 + left.max(right), "{at}: node height");
        assert!((left - right).abs() <= 1, "{at}: unbalanced node");
        h
    }
    let mut keys = Vec::new();
    walk(at, case, root, &mut BTreeSet::new(), &mut keys);
    assert!(
        keys.windows(2).all(|w| w[0] < w[1]),
        "{at}: keys out of search order"
    );
    keys
}

#[test]
fn musl_trees_are_avl_trees_tsearch_builds() {
    let plan = load("ord_musl_search");
    let mut trees = 0;
    for name in ["musl_tdelete", "musl_tfind", "musl_tsearch", "musl_twalk"] {
        let export = plan.exports.iter().find(|e| e.name == name).expect(name);
        for case in &export.cases {
            let at = format!("{name}/{}", case.id);
            let (root, probe) = if name == "musl_twalk" {
                (pointee(case, 0).map(|(b, o, _)| (b, o)), None)
            } else {
                match pointee(case, 1) {
                    Some((b, o, _)) => (
                        pointer_field(case, &b, o),
                        pointee(case, 0).map(|(_, _, k)| u32_at(&k, 0)),
                    ),
                    None => continue,
                }
            };
            let keys = avl_keys(&at, case, root);
            trees += 1;
            if name == "musl_tdelete" {
                let probe = probe.expect("probe key");
                assert!(
                    !keys.contains(&probe),
                    "{at}: tdelete of a present key would free a plan node"
                );
            }
        }
    }
    assert!(trees > 100, "only {trees} trees");
}

fn rxi_hash(key: &[u8]) -> u32 {
    key.iter().fold(5381u32, |h, &c| {
        (h << 5).wrapping_add(h) ^ (c as i8 as i32 as u32)
    })
}

/// Checks an rxi map the way map_set_ leaves it and returns its keys and
/// (nnodes, nbuckets).
fn rxi_map(at: &str, case: &Case) -> (Vec<Vec<u8>>, u32, u32) {
    let (block, off, map) = pointee(case, 0).expect("map");
    let (nbuckets, nnodes) = (u32_at(&map, 8), u32_at(&map, 12));
    let buckets = pointer_field(case, &block, off);
    assert_eq!(
        buckets.is_none(),
        nbuckets == 0,
        "{at}: buckets NULL exactly when nbuckets is 0"
    );
    assert!(
        nbuckets == 0 || nbuckets.is_power_of_two(),
        "{at}: nbuckets {nbuckets}"
    );
    let mut keys = Vec::new();
    if let Some((bb, bo)) = buckets {
        let mut seen = BTreeSet::new();
        for b in 0..nbuckets as usize {
            let mut node = pointer_field(case, &bb, bo + 8 * b);
            while let Some((nb, no)) = node {
                assert!(seen.insert((nb.clone(), no)), "{at}: node reached twice");
                let all = bytes(case, &nb);
                let key: Vec<u8> = all[no + 24..]
                    .iter()
                    .take_while(|&&c| c != 0)
                    .copied()
                    .collect();
                let hash = u32_at(&all, no);
                assert_eq!(hash, rxi_hash(&key), "{at}: stored hash");
                assert_eq!(
                    hash as usize & (nbuckets as usize - 1),
                    b,
                    "{at}: node in the wrong bucket"
                );
                let voffset = (key.len() + 1).div_ceil(8) * 8;
                assert_eq!(
                    pointer_field(case, &nb, no + 8),
                    Some((nb.clone(), no + 24 + voffset)),
                    "{at}: value pointer"
                );
                keys.push(key);
                node = pointer_field(case, &nb, no + 16);
            }
        }
        assert_eq!(keys.len(), nnodes as usize, "{at}: nnodes");
    } else {
        assert_eq!(nnodes, 0, "{at}: nodes without buckets");
    }
    (keys, nnodes, nbuckets)
}

#[test]
fn rxi_maps_and_vectors_are_consistent_and_never_realloc_plan_blocks() {
    let plan = load("ord_rxi_map");
    for export in &plan.exports {
        for case in &export.cases {
            let at = format!("{}/{}", export.name, case.id);
            if export.name == "map_iter_" {
                assert!(case.args.is_empty());
                continue;
            }
            let (keys, nnodes, nbuckets) = rxi_map(&at, case);
            let key = || {
                pointee(case, 1).map(|(_, _, k)| {
                    k.iter()
                        .take_while(|&&c| c != 0)
                        .copied()
                        .collect::<Vec<u8>>()
                })
            };
            match export.name.as_str() {
                "map_deinit_" => assert_eq!(nbuckets, 0, "{at}: deinit frees plan nodes"),
                "map_remove_" => assert!(
                    !keys.contains(&key().expect("key")),
                    "{at}: remove frees a plan node"
                ),
                "map_set_" => {
                    let present = keys.contains(&key().expect("key"));
                    assert!(
                        present || nbuckets == 0 || nnodes < nbuckets,
                        "{at}: set would realloc plan buckets"
                    );
                    assert_eq!(int(case, 3), 4, "{at}: vsize");
                }
                "map_next_" => {
                    let (ib, io, iter) = pointee(case, 1).expect("iter");
                    let bucket = u32_at(&iter, 0);
                    if let Some(node) = pointer_field(case, &ib, io + 8) {
                        assert!(bucket < nbuckets, "{at}: iterator node outside the buckets");
                        let (bb, bo) = pointer_field(
                            case,
                            &pointee(case, 0).unwrap().0,
                            pointee(case, 0).unwrap().1,
                        )
                        .expect("buckets");
                        let mut cursor = pointer_field(case, &bb, bo + 8 * bucket as usize);
                        let mut found = false;
                        while let Some(n) = cursor {
                            found |= n == node;
                            cursor = pointer_field(case, &n.0, n.1 + 16);
                        }
                        assert!(found, "{at}: iterator node is not in its bucket");
                    }
                }
                _ => {}
            }
        }
    }

    let plan = load("ord_rxi_vec");
    for export in &plan.exports {
        for case in &export.cases {
            let at = format!("{}/{}", export.name, case.id);
            let (vb, vo, v) = pointee(case, 0).expect("vec");
            assert_eq!(
                pointee(case, 1).map(|(b, o, _)| (b, o)),
                Some((vb.clone(), vo + 8)),
                "{at}: length pointer"
            );
            assert_eq!(
                pointee(case, 2).map(|(b, o, _)| (b, o)),
                Some((vb.clone(), vo + 12)),
                "{at}: capacity pointer"
            );
            let (length, capacity, memsz) = (i32_at(&v, 8), i32_at(&v, 12), int(case, 3));
            let data = pointer_field(case, &vb, vo);
            assert!(
                0 <= length && length <= capacity,
                "{at}: length {length} capacity {capacity}"
            );
            match &data {
                None => assert_eq!(capacity, 0, "{at}: NULL data with capacity"),
                Some((db, d0)) => assert!(
                    i128::from(capacity) * memsz <= (bytes(case, db).len() - d0) as i128,
                    "{at}: data shorter than capacity"
                ),
            }
            let grows_from_null = data.is_none();
            let arg = |i| int(case, i);
            match export.name.as_str() {
                "vec_expand_" | "vec_insert_" => assert!(
                    grows_from_null || length < capacity,
                    "{at}: would realloc plan data"
                ),
                "vec_reserve_" => assert!(
                    grows_from_null || arg(4) <= i128::from(capacity),
                    "{at}: would realloc plan data"
                ),
                "vec_reserve_po2_" => {
                    let n = arg(4);
                    let n2 = if n <= 0 {
                        1
                    } else {
                        (n as u64).next_power_of_two() as i128
                    };
                    assert!(
                        grows_from_null || n == 0 || n2 <= i128::from(capacity),
                        "{at}: would realloc plan data"
                    );
                }
                "vec_compact_" => assert!(
                    grows_from_null && length == 0,
                    "{at}: would free or realloc plan data"
                ),
                "vec_splice_" | "vec_swapsplice_" => {
                    let (start, count) = (arg(4), arg(5));
                    assert!(
                        start >= 0 && count >= 0 && start + count <= i128::from(length),
                        "{at}: splice range"
                    );
                }
                "vec_swap_" => {
                    let (i, j) = (arg(4), arg(5));
                    assert!(
                        (0..i128::from(length)).contains(&i)
                            && (0..i128::from(length)).contains(&j),
                        "{at}: swap indexes"
                    );
                }
                _ => {}
            }
            if export.name == "vec_insert_" {
                assert!(
                    (0..=i128::from(length)).contains(&arg(4)),
                    "{at}: insert index"
                );
            }
        }
    }
}

#[test]
fn musl_random_state_pointer_always_lands_in_the_current_case() {
    // initstate (size >= 8) and setstate leave musl's state pointer on the
    // state the case passed; the next such case must pass the other slot,
    // at the same arena offset, so the old header musl writes lands in
    // memory of that case.
    let plan = load("ord_musl_prng");
    let mut current: Option<(String, u64)> = None;
    let names: Vec<&str> = plan.exports.iter().map(|e| e.name.as_str()).collect();
    let position = |name: &str| names.iter().position(|n| *n == name).expect(name);
    assert!(
        position("musl_random") < position("musl_initstate"),
        "random runs after a state pointer into a plan block"
    );
    assert!(position("musl_srandom") < position("musl_random"));
    assert_eq!(
        position("musl_setstate"),
        names.len() - 1,
        "nothing runs after setstate"
    );
    for name in ["musl_initstate", "musl_setstate"] {
        let export = plan.exports.iter().find(|e| e.name == name).expect(name);
        for case in &export.cases {
            let index = if name == "musl_initstate" { 1 } else { 0 };
            let (block, offset, state) = pointee(case, index).expect("state");
            assert_eq!(offset, 0);
            let (offsets, _) = case.layout();
            let names: Vec<&str> = case
                .blocks
                .entries()
                .iter()
                .map(|(n, _)| n.as_str())
                .collect();
            let arena = |b: &str| offsets[names.iter().position(|n| *n == b).expect("block")];
            if let Some((previous, at)) = &current {
                assert_ne!(
                    previous, &block,
                    "{name}/{}: reuses the slot musl points at",
                    case.id
                );
                assert_eq!(
                    arena(previous),
                    *at,
                    "{name}/{}: the previous slot moved",
                    case.id
                );
                assert!(block_len(case, previous) >= 4);
            }
            if name == "musl_setstate" {
                let header = u32_at(&state, 0);
                let (n, i, j) = (header >> 16, (header >> 8) & 0xff, header & 0xff);
                assert!([0, 7, 15, 31, 63].contains(&n), "setstate n {n}");
                assert!(
                    n == 0
                        || (i < n
                            && j < n
                            && (i + n - j) % n == if n == 7 || n == 31 { 3 } else { 1 }),
                    "setstate i {i} j {j}"
                );
                assert!(state.len() >= 4 + 4 * n.max(1) as usize);
            }
            let moved = name == "musl_setstate" || int(case, 2) >= 8;
            if moved {
                current = Some((block.clone(), arena(&block)));
            }
        }
    }
}

fn block_len(case: &Case, name: &str) -> u64 {
    block(case, name).map_or(0, Block::len)
}

/// A block location: (block, offset).
type Place = (String, usize);

/// A z_stream argument: (strm, state, zalloc set, zfree set).
type ZStream = (Place, Option<Place>, bool, bool);

/// The z_stream at argument `index`; panics if zalloc or zfree point at
/// anything but a sentinel block.
fn z_stream(case: &Case, index: usize) -> Option<ZStream> {
    let (sb, so, _) = pointee(case, index)?;
    let state = pointer_field(case, &sb, so + 40);
    let zalloc = pointer_field(case, &sb, so + 48);
    let zfree = pointer_field(case, &sb, so + 56);
    for target in [&zalloc, &zfree].into_iter().flatten() {
        assert!(
            target.0.ends_with("_sentinel"),
            "zalloc/zfree point at {}",
            target.0
        );
    }
    Some(((sb, so), state, zalloc.is_some(), zfree.is_some()))
}

/// Whether inflateStateCheck refuses the stream.
fn state_check_fails(case: &Case, index: usize) -> bool {
    let Some((strm, state, zalloc, zfree)) = z_stream(case, index) else {
        return true;
    };
    let Some((b, o)) = state else { return true };
    if !zalloc || !zfree {
        return true;
    }
    let mode = u32_at(&bytes(case, &b), o + 8);
    pointer_field(case, &b, o) != Some(strm) || !(16180..=16211).contains(&mode)
}

#[test]
fn zlib_cases_never_reach_zalloc_or_zfree() {
    let plan = load("ord_zlib_inflate");
    let export = |name: &str| {
        plan.exports
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let version_ok = |case: &Case, index: usize| {
        pointee(case, index).is_some_and(|(_, _, v)| v.first() == Some(&b'1'))
    };
    for name in ["inflateInit2_", "inflateInit_"] {
        let (vi, si) = if name == "inflateInit2_" {
            (2, 3)
        } else {
            (1, 2)
        };
        for case in &export(name).cases {
            let refused = !version_ok(case, vi)
                || int(case, si) != 88
                || match z_stream(case, 0) {
                    None => true,
                    Some((_, _, zalloc, zfree)) => !zalloc || !zfree,
                };
            assert!(refused, "{name}/{}: would allocate a state", case.id);
        }
    }
    for case in &export("inflateBackInit_").cases {
        let wb = int(case, 1);
        let refused = !version_ok(case, 3)
            || int(case, 4) != 88
            || pointee(case, 2).is_none()
            || !(8..=15).contains(&wb)
            || match z_stream(case, 0) {
                None => true,
                Some((_, _, zalloc, zfree)) => !zalloc || !zfree,
            };
        assert!(
            refused,
            "inflateBackInit_/{}: would allocate a state",
            case.id
        );
    }
    for case in &export("inflateEnd").cases {
        assert!(
            state_check_fails(case, 0),
            "inflateEnd/{}: would free the state",
            case.id
        );
    }
    for case in &export("inflateCopy").cases {
        assert!(
            state_check_fails(case, 1) || pointee(case, 0).is_none(),
            "inflateCopy/{}: would allocate",
            case.id
        );
    }
    for case in &export("inflateBackEnd").cases {
        let refused = match z_stream(case, 0) {
            None => true,
            Some((_, state, _, zfree)) => state.is_none() || !zfree,
        };
        assert!(refused, "inflateBackEnd/{}: would free the state", case.id);
    }
    // inflate and inflateSetDictionary allocate a window only when the state
    // has none; inflateReset2 frees one only when the window bits change.
    for name in ["inflate", "inflateSetDictionary"] {
        for case in &export(name).cases {
            if let Some((_, Some((b, o)), true, true)) = z_stream(case, 0) {
                let window = pointer_field(case, &b, o + 64)
                    .unwrap_or_else(|| panic!("{name}/{}: no window", case.id));
                let wbits = u32_at(&bytes(case, &b), o + 48);
                let need = if wbits == 0 { 1 << 15 } else { 1u64 << wbits };
                assert!(
                    block_len(case, &window.0) >= need,
                    "{name}/{}: window smaller than 1 << wbits",
                    case.id
                );
            }
        }
    }
    for case in &export("inflateReset2").cases {
        if state_check_fails(case, 0) {
            continue;
        }
        let (_, Some((b, o)), _, _) = z_stream(case, 0).expect("stream") else {
            continue;
        };
        let wb = int(case, 1);
        let new_bits = if wb < 0 {
            -wb
        } else if wb < 48 {
            wb & 15
        } else {
            wb
        };
        let valid = wb >= -15 && (new_bits == 0 || (8..=15).contains(&new_bits));
        let wbits = i128::from(u32_at(&bytes(case, &b), o + 48));
        let window = pointer_field(case, &b, o + 64);
        assert!(
            !valid || window.is_none() || new_bits == wbits,
            "inflateReset2/{}: would free the window",
            case.id
        );
    }
    // inflate_fast's entry assumptions (inffast.c).
    for case in &export("inflate_fast").cases {
        let (_, Some((b, o)), _, _) = z_stream(case, 0).expect("stream") else {
            panic!("state")
        };
        let (sb, so, strm) = pointee(case, 0).expect("strm");
        let state = bytes(case, &b);
        let (avail_in, avail_out) = (u32_at(&strm, 8), u32_at(&strm, 24));
        assert_eq!(
            u32_at(&state, o + 8),
            16200,
            "inflate_fast/{}: mode LEN",
            case.id
        );
        assert!(
            avail_in >= 6 && avail_out >= 258,
            "inflate_fast/{}: avail_in {avail_in} avail_out {avail_out}",
            case.id
        );
        assert!(
            int(case, 1) >= i128::from(avail_out),
            "inflate_fast/{}: start < avail_out",
            case.id
        );
        assert!(u32_at(&state, o + 76) < 8, "inflate_fast/{}: bits", case.id);
        let (ob, oo) = pointer_field(case, &sb, so + 16).expect("next_out");
        let prefix = int(case, 1) as usize - avail_out as usize;
        assert!(
            oo >= prefix && oo + avail_out as usize <= bytes(case, &ob).len(),
            "inflate_fast/{}: output bounds",
            case.id
        );
        let (ib, io) = pointer_field(case, &sb, so).expect("next_in");
        assert!(
            io + avail_in as usize <= bytes(case, &ib).len(),
            "inflate_fast/{}: input bounds",
            case.id
        );
    }
}

// ---------------------------------------------------------------------------
// The generator: deterministic, independent seed, and matches the files
// ---------------------------------------------------------------------------

#[test]
fn generator_primitives_match_published_values() {
    // FIPS 180-4 example "abc".
    let digest = generate::sha256(b"abc");
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let digest = generate::sha256(&[b'a'; 1000]);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
    );
    // splitmix64 reference outputs (seed 0, and seed 1234567).
    let mut rng = generate::Rng::new(0);
    assert_eq!(rng.next_u64(), 0xe220_a839_7b1d_cdaf);
    let mut rng = generate::Rng::new(1_234_567);
    assert_eq!(rng.next_u64(), 6_457_827_717_110_365_317);
    assert_eq!(rng.next_u64(), 3_203_168_211_198_807_973);
    assert_eq!(rng.next_u64(), 9_817_491_932_198_370_423);
    // The generator's seed equals the reader's for every planned export.
    for id in generate::PROGRAMS {
        for export in load(id).exports {
            assert_eq!(
                generate::derived_seed(id, &export.name),
                derived_seed(id, &export.name)
            );
        }
    }
}

#[test]
fn expanding_twice_gives_identical_bytes_equal_to_the_files() {
    let first = generate::generate_all();
    let second = generate::generate_all();
    assert_eq!(first.len(), generate::PROGRAMS.len());
    for ((path_a, bytes_a), (path_b, bytes_b)) in first.iter().zip(&second) {
        assert_eq!(path_a, path_b);
        assert!(bytes_a == bytes_b, "{path_a}: two expansions differ");
        let on_disk =
            fs::read(root().join(path_a)).unwrap_or_else(|error| panic!("{path_a}: {error}"));
        assert!(
            on_disk == *bytes_a,
            "{path_a}: the file differs from the generator; regenerate with test-corpus/plans/tools/generate.rs --write"
        );
        // Each file parses as a plan.
        InputPlan::from_slice(bytes_a, Path::new(path_a)).unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn ported_inflate_table_matches_upstream_fixed_tables() {
    // inffixed.h holds zlib's own fixed tables; makefixed() writes op 64 for
    // the two unused 8-bit codes at index low & 127 == 99.
    let text =
        fs::read_to_string(root().join("test-corpus/vendor/ord_zlib_inflate/upstream/inffixed.h"))
            .unwrap();
    let parse = |name: &str| -> Vec<(u8, u8, u16)> {
        let start = text.find(name).expect("table");
        let body = &text[start..];
        let body = &body[body.find('{').unwrap() + 1..body.find("};").unwrap()];
        body.split('}')
            .filter_map(|entry| {
                let entry = entry.trim_start_matches([',', ' ', '\n', '\r', '{']).trim();
                let fields: Vec<&str> = entry.split(',').map(str::trim).collect();
                (fields.len() == 3).then(|| {
                    (
                        fields[0].parse().unwrap(),
                        fields[1].parse().unwrap(),
                        fields[2].parse().unwrap(),
                    )
                })
            })
            .collect()
    };
    let lenfix = parse("lenfix[512]");
    let distfix = parse("distfix[32]");
    assert_eq!((lenfix.len(), distfix.len()), (512, 32));
    let mut lens = vec![8u16; 288];
    lens[144..256].fill(9);
    lens[256..280].fill(7);
    let (status, table, bits) = generate::zlib::inflate_table(1, &lens, 9);
    assert_eq!((status, bits, table.len()), (0, 9, 512));
    for (i, (entry, expected)) in table.iter().zip(&lenfix).enumerate() {
        let op = if i & 127 == 99 { 64 } else { entry.op };
        assert_eq!((op, entry.bits, entry.val), *expected, "lenfix[{i}]");
    }
    let (status, table, bits) = generate::zlib::inflate_table(2, &[5u16; 32], 5);
    assert_eq!((status, bits, table.len()), (0, 5, 32));
    for (i, (entry, expected)) in table.iter().zip(&distfix).enumerate() {
        assert_eq!((entry.op, entry.bits, entry.val), *expected, "distfix[{i}]");
    }
}

// ---------------------------------------------------------------------------
// musl hsearch: a live table, keys that stay valid, and table growth
// ---------------------------------------------------------------------------

/// What one walk over the hsearch cases saw.
#[derive(Debug, Default)]
struct HsearchWalk {
    finds_present: usize,
    finds_absent: usize,
    enters_new: usize,
    enters_present: usize,
    probe_keys: usize,
    data_pointers: usize,
    resizes: usize,
}

/// Re-checks musl's hsearch contract over `plan`, independently of the
/// generator: hcreate (whose last case leaves a table) runs before hsearch
/// and hdestroy after it; every case passes the same key pool as its first
/// block, so key pointers the table keeps from earlier cases still name the
/// same strings; ENTRY is a 16-byte record whose key is always a relocated,
/// NUL-terminated string and whose data is NULL or a pool pointer; the
/// action is FIND (0) or ENTER (1); and an ENTER that stores its key (the
/// key is absent) passes a pool key. Tracks the table's mask and used
/// count as musl's resize does.
fn walk_hsearch(plan: &InputPlan) -> Result<HsearchWalk, String> {
    let position = |name: &str| {
        plan.exports
            .iter()
            .position(|e| e.name == name)
            .ok_or_else(|| format!("no {name}"))
    };
    let (create, search, destroy) = (
        position("musl_hcreate")?,
        position("musl_hsearch")?,
        position("musl_hdestroy")?,
    );
    if !(create < search && search < destroy) {
        return Err("exports must run hcreate, hsearch, hdestroy in that order".to_owned());
    }
    let nel = int(
        plan.exports[create].cases.last().ok_or("no hcreate case")?,
        0,
    );
    if !(1..=1024).contains(&nel) {
        return Err(format!("hcreate's last nel {nel} leaves no small table"));
    }
    let mut size = 8u64;
    while i128::from(size) < nel {
        size *= 2;
    }
    let (mut mask, mut used) = (size - 1, 0u64);
    let mut stored: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut pool: Option<Vec<u8>> = None;
    let mut walk = HsearchWalk::default();
    for case in &plan.exports[search].cases {
        let at = &case.id;
        let (first, first_block) = case
            .blocks
            .entries()
            .first()
            .ok_or_else(|| format!("{at}: no blocks"))?;
        let first_bytes = first_block
            .bytes()
            .ok_or_else(|| format!("{at}: bad pool"))?;
        if first != "keys" {
            return Err(format!("{at}: the first block is {first}, not the pool"));
        }
        match &pool {
            None => pool = Some(first_bytes),
            Some(pool) if *pool != first_bytes => {
                return Err(format!("{at}: the key pool differs from the first case's"));
            }
            Some(_) => {}
        }
        let [Arg::Record { hex, relocs }, Arg::Int { value: action }] = case.args.as_slice() else {
            return Err(format!("{at}: arguments are not (ENTRY record, action)"));
        };
        if hex.len() != 32 {
            return Err(format!("{at}: ENTRY is not 16 bytes"));
        }
        let field = |site: u32| relocs.iter().find(|r| r.at == site);
        let key = field(0).ok_or_else(|| format!("{at}: the key pointer is NULL"))?;
        let text = block(case, &key.target)
            .and_then(Block::bytes)
            .ok_or_else(|| format!("{at}: no key block {}", key.target))?;
        let after = text.get(key.offset as usize..).unwrap_or(&[]);
        let end = after
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| format!("{at}: the key is not NUL-terminated in its block"))?;
        let key_text = after[..end].to_vec();
        match field(8) {
            Some(data) if data.target != "keys" => {
                return Err(format!("{at}: data points outside the pool"));
            }
            Some(_) => walk.data_pointers += 1,
            None if hex[16..].bytes().any(|b| b != b'0') => {
                return Err(format!("{at}: data is neither NULL nor relocated"));
            }
            None => {}
        }
        if key.target != "keys" {
            walk.probe_keys += 1;
        }
        let present = stored.contains(&key_text);
        match (*action, present) {
            (0, true) => walk.finds_present += 1,
            (0, false) => walk.finds_absent += 1,
            (1, true) => walk.enters_present += 1,
            (1, false) => {
                if key.target != "keys" {
                    return Err(format!("{at}: ENTER stores a key outside the pool"));
                }
                walk.enters_new += 1;
                stored.insert(key_text);
                used += 1;
                if used > mask - mask / 4 {
                    let mut size = 8u64;
                    while size < 2 * used {
                        size *= 2;
                    }
                    mask = size - 1;
                    walk.resizes += 1;
                }
            }
            (other, _) => {
                return Err(format!("{at}: action {other} is neither FIND nor ENTER"));
            }
        }
    }
    Ok(walk)
}

#[test]
fn musl_hsearch_keys_stay_valid_and_the_table_grows() {
    let plan = load("ord_musl_search");
    let walk = walk_hsearch(&plan).unwrap_or_else(|error| panic!("{error}"));
    for (what, count) in [
        ("FIND of a present key", walk.finds_present),
        ("FIND of an absent key", walk.finds_absent),
        ("ENTER of a new key", walk.enters_new),
        ("ENTER of a present key", walk.enters_present),
        ("key copy outside the pool", walk.probe_keys),
        ("data pointer", walk.data_pointers),
    ] {
        assert!(count > 0, "no case has a {what}: {walk:?}");
    }
    // From hcreate(32): used > 24 grows to 64 entries, used > 48 to 128.
    assert!(walk.resizes >= 2, "the table grows {} times", walk.resizes);
}

#[test]
fn hsearch_walk_catches_broken_cases() {
    // The walk must fail on a plan that breaks the contract, or it proves
    // nothing.
    let plan = load("ord_musl_search");
    walk_hsearch(&plan).unwrap_or_else(|error| panic!("{error}"));
    let search = plan
        .exports
        .iter()
        .position(|e| e.name == "musl_hsearch")
        .expect("hsearch");
    // The first ENTER meets an empty table, so it stores its key.
    let enter = plan.exports[search]
        .cases
        .iter()
        .position(|c| c.args[1] == Arg::Int { value: 1 })
        .expect("an ENTER case");
    type Mutation = fn(&mut Case);
    let mutations: Vec<(&str, usize, Mutation)> = vec![
        ("an ENTER that stores a probe copy", enter, |case| {
            let mut entries = case.blocks.entries().to_vec();
            entries.push(("probe".to_owned(), Block::Hex("6100".to_owned())));
            case.blocks = entries.into();
            if let Arg::Record { relocs, .. } = &mut case.args[0] {
                relocs[0].target = "probe".to_owned();
                relocs[0].offset = 0;
            }
        }),
        ("a pool that changes", 7, |case| {
            let mut entries = case.blocks.entries().to_vec();
            entries[0].1 = Block::Hex("4100".to_owned());
            case.blocks = entries.into();
        }),
        ("an unterminated key", 2, |case| {
            let len = case.blocks.entries()[0].1.len() as u32;
            if let Arg::Record { relocs, .. } = &mut case.args[0] {
                relocs[0].target = "keys".to_owned();
                relocs[0].offset = len;
            }
        }),
        ("an action other than FIND or ENTER", 1, |case| {
            case.args[1] = Arg::Int { value: 2 };
        }),
        ("a NULL key", 0, |case| {
            if let Arg::Record { relocs, .. } = &mut case.args[0] {
                relocs.retain(|r| r.at != 0);
            }
        }),
    ];
    for (name, index, mutate) in mutations {
        let mut broken = plan.clone();
        mutate(&mut broken.exports[search].cases[index]);
        assert!(walk_hsearch(&broken).is_err(), "{name} passed the walk");
    }
    // Running hdestroy before hsearch leaves no table.
    let mut broken = plan.clone();
    let destroy = broken
        .exports
        .iter()
        .position(|e| e.name == "musl_hdestroy")
        .expect("hdestroy");
    broken.exports.swap(search, destroy);
    assert!(
        walk_hsearch(&broken).is_err(),
        "hdestroy before hsearch passed"
    );
}
