#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::{
    analysis::AnalysisSnapshot,
    cancellation::Cancellation,
    ir::{Gpr, Location, Operation, Value, Width},
    pe::metadata::ImportSymbol,
    similarity::features::{FeatureBudgets, extract},
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::{env, fs};

const NEVER: Cancellation<'_> = Cancellation::NEVER;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    base_source: String,
    comparison_source: String,
    pairs: Vec<Pair>,
    added: Vec<Single>,
    removed: Vec<Single>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    base: String,
    comparison: String,
    status: Status,
    #[serde(default)]
    expected_rules: Vec<Rule>,
    #[serde(default)]
    base_lines: Vec<Line>,
    #[serde(default)]
    comparison_lines: Vec<Line>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Unchanged,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
enum Rule {
    R1,
    R2,
    R3,
    R4,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Single {
    name: String,
    lines: Vec<Line>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    line: u32,
    text: String,
}

struct Fixture {
    source_name: String,
    source: String,
    snapshot: AnalysisSnapshot,
    pdb: Vec<u8>,
    publics: BTreeMap<String, u32>,
}

impl Fixture {
    fn build(
        cl: &Path,
        kernel: &Path,
        dir: &Path,
        source_name: String,
        scratch: &Path,
    ) -> Option<Self> {
        let source_path = dir.join(&source_name);
        let dll = msvc::build_fixture(
            cl,
            &source_path,
            scratch,
            "/O2",
            true,
            &[kernel.into()],
            &["/Gy-", "/WX"],
        )?;
        let source = fs::read_to_string(&source_path).unwrap();
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let pdb = fs::read(dll.with_extension("pdb")).unwrap();
        let mut publics = BTreeMap::new();
        for function in snapshot.pdb_public_symbols(&pdb, NEVER).unwrap().functions {
            for symbol in function.symbols {
                let old = publics.insert(symbol.name, function.rva);
                assert!(
                    old.is_none_or(|rva| rva == function.rva),
                    "ambiguous public in {source_name}"
                );
            }
        }
        Some(Self {
            source_name,
            source,
            snapshot,
            pdb,
            publics,
        })
    }

    fn rva(&self, name: &str) -> u32 {
        *self
            .publics
            .get(name)
            .unwrap_or_else(|| panic!("{} is missing public {name}", self.source_name))
    }

    fn check_lines(&self, name: &str, expected: &[Line]) -> Vec<u32> {
        let rva = self.rva(name);
        if expected.is_empty() {
            return Vec::new();
        }
        let report = self
            .snapshot
            .debug_types(u64::from(rva), &self.pdb)
            .unwrap();
        assert_eq!(report.procedure.rva, rva);
        assert_eq!(report.procedure.name, name);
        let locations = report.source_lines.unwrap().locations;
        expected
            .iter()
            .map(|line| {
                assert_eq!(
                    self.source
                        .lines()
                        .nth(line.line as usize - 1)
                        .unwrap()
                        .trim(),
                    line.text
                );
                let location = locations
                    .iter()
                    .find(|location| {
                        location
                            .path
                            .rsplit(['\\', '/'])
                            .next()
                            .is_some_and(|file| file.eq_ignore_ascii_case(&self.source_name))
                            && (location.line_start..=location.line_end).contains(&line.line)
                            && location.rva >= rva
                            && location.rva - rva < report.procedure.byte_size
                            && self.snapshot.has_file_backed_code_at(location.rva)
                    })
                    .unwrap_or_else(|| {
                        panic!(
                            "{}:{} has no mapped code in {name}. PDB locations: {locations:?}",
                            self.source_name, line.line
                        )
                    });
                location.rva
            })
            .collect()
    }

    fn assert_fixture_image(&self) {
        let metadata = self.snapshot.pe_metadata(NEVER).unwrap();
        assert_eq!(self.snapshot.pe.entry_rva, 0);
        assert!(metadata.exports.is_none());
        let imports = metadata.import_fingerprint.unwrap();
        assert_eq!(imports.entry_count, 2);
        let [kernel] = imports.modules.as_slice() else {
            panic!("expected one import library")
        };
        assert_eq!(kernel.library, "kernel32.dll");
        let names: BTreeSet<_> = kernel
            .entries
            .iter()
            .map(|entry| {
                assert!(entry.slot_rva.is_some());
                let ImportSymbol::Name { text, .. } = &entry.symbol else {
                    panic!("expected a named import")
                };
                text.as_str()
            })
            .collect();
        assert_eq!(names, BTreeSet::from(["HeapAlloc", "HeapFree"]));
    }
}

fn kernel32() -> Option<PathBuf> {
    let sdk = env::var_os("WindowsSdkDir")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("ProgramFiles(x86)").map(|root| PathBuf::from(root).join("Windows Kits/10"))
        })?;
    fs::read_dir(sdk.join("Lib"))
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("um/x64/kernel32.lib"))
        .filter(|library| library.is_file())
        .max()
}

fn assert_compare_jumps(base: &Fixture, comparison: &Fixture) {
    for (image, jumps) in [
        (base, ["jl", "jle", "jg", "jge"]),
        (comparison, ["jb", "jbe", "ja", "jae"]),
    ] {
        let rva = image.rva("read_chunk");
        let decoded = image
            .snapshot
            .disassemble_function(u64::from(rva), 64)
            .unwrap();
        assert!(
            decoded
                .instructions
                .iter()
                .any(|instruction| instruction.is_cond_jmp
                    && jumps.contains(&instruction.mnemonic.as_str())),
            "{} did not contain a conditional jump from {jumps:?}",
            image.source_name
        );
    }
}

fn assert_release_order(fixture: &Fixture, clear_before_call: bool) {
    // Optimized PDBs can group a slot store with the adjacent call statement.
    let rva = fixture.rva("release_item");
    let function = fixture.snapshot.lift_ir(u64::from(rva), 64).unwrap();
    let call = function
        .instructions
        .iter()
        .find(|item| matches!(item.operation, Operation::Call { .. }))
        .unwrap();
    let clear = function
        .instructions
        .iter()
        .find(|item| {
            matches!(item.operation, Operation::Move {
            destination: Location::Memory { address, width: Width::W64 },
            source: Value::Immediate { bits: 0, .. },
            ..
        } if address.base == Some(Gpr::Rsp))
        })
        .unwrap();
    assert_eq!(
        clear.source.va < call.source.va,
        clear_before_call,
        "{} local pointer slot order",
        fixture.source_name
    );
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn patch_fixture_pair_matches_publics_and_source_ranges() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(kernel) =
        corpus::require_found("the Windows SDK x64 kernel32 import library", kernel32())
    else {
        return;
    };
    let manifest: Manifest =
        serde_json::from_str(include_str!("fixtures/diff/patch.expected.json")).unwrap();
    assert_eq!(manifest.schema_version, 1);
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/diff");
    let scratch = msvc::new_scratch();
    let Some(base) = Fixture::build(&cl, &kernel, &sources, manifest.base_source, &scratch) else {
        corpus::require_found(msvc::MSVC_X64_LINK, None);
        return;
    };
    let Some(comparison) =
        Fixture::build(&cl, &kernel, &sources, manifest.comparison_source, &scratch)
    else {
        corpus::require_found(msvc::MSVC_X64_LINK, None);
        return;
    };
    base.assert_fixture_image();
    comparison.assert_fixture_image();
    assert_compare_jumps(&base, &comparison);
    assert_release_order(&base, true);
    assert_release_order(&comparison, false);

    let mut base_names = BTreeSet::new();
    let mut comparison_names = BTreeSet::new();
    let mut rules = BTreeSet::new();
    let mut unchanged = Vec::new();
    let mut moved = 0;
    let mut mapped_lines = 0;
    for pair in &manifest.pairs {
        assert!(base_names.insert(pair.base.as_str()));
        assert!(comparison_names.insert(pair.comparison.as_str()));
        let left = base.rva(&pair.base);
        let right = comparison.rva(&pair.comparison);
        moved += usize::from(left != right);
        rules.extend(pair.expected_rules.iter().copied());
        let left_lines = base.check_lines(&pair.base, &pair.base_lines);
        let right_lines = comparison.check_lines(&pair.comparison, &pair.comparison_lines);
        mapped_lines += left_lines.len() + right_lines.len();
        match pair.status {
            Status::Unchanged => {
                assert!(left_lines.is_empty() && right_lines.is_empty());
                assert!(pair.expected_rules.is_empty());
                unchanged.push((left, right));
            }
            Status::Modified => assert!(!left_lines.is_empty() && !right_lines.is_empty()),
        }
    }
    for added in &manifest.added {
        assert!(comparison_names.insert(added.name.as_str()));
        assert!(!base.publics.contains_key(&added.name));
        mapped_lines += comparison.check_lines(&added.name, &added.lines).len();
    }
    for removed in &manifest.removed {
        assert!(base_names.insert(removed.name.as_str()));
        assert!(!comparison.publics.contains_key(&removed.name));
        mapped_lines += base.check_lines(&removed.name, &removed.lines).len();
    }
    assert_eq!(
        (
            manifest.pairs.len(),
            manifest.added.len(),
            manifest.removed.len()
        ),
        (8, 1, 1)
    );
    assert_eq!(unchanged.len(), 4);
    assert!(moved > 0);
    assert_eq!(
        rules,
        BTreeSet::from([Rule::R1, Rule::R2, Rule::R3, Rule::R4])
    );

    let hashes = |fixture: &Fixture, rvas: &[u32]| -> BTreeMap<_, _> {
        extract(&fixture.snapshot, rvas, &FeatureBudgets::default(), NEVER)
            .unwrap()
            .functions
            .into_iter()
            .map(|function| (function.rva, function.exact.masked_bytes_sha256))
            .collect()
    };
    let (left, right): (Vec<_>, Vec<_>) = unchanged.iter().copied().unzip();
    let left_hashes = hashes(&base, &left);
    let right_hashes = hashes(&comparison, &right);
    for (left, right) in unchanged {
        assert!(left_hashes[&left].is_some());
        assert_eq!(left_hashes[&left], right_hashes[&right]);
    }
    println!(
        "{} pairs, {moved} moved, {mapped_lines} mapped source lines",
        manifest.pairs.len()
    );
}
