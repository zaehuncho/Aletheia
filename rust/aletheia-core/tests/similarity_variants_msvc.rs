#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::{
    analysis::AnalysisSnapshot,
    cancellation::Cancellation,
    pe::{function_catalog::FunctionSource, metadata::ImportSymbol},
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
    builds: Vec<Build>,
    ubiquitous_functions: Vec<String>,
    clusters: Vec<Cluster>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    id: String,
    source: String,
    variant: u8,
    root: String,
    variant_function: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cluster {
    members: Vec<String>,
    family_core: Vec<String>,
}

struct Specimen {
    file_sha256: String,
    functions: BTreeMap<String, String>,
    hashes: BTreeSet<String>,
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

fn checked_image(snapshot: &AnalysisSnapshot) {
    assert_eq!(snapshot.pe.entry_rva, 0);
    let metadata = snapshot.pe_metadata(NEVER).unwrap();
    assert!(metadata.exports.is_none());
    assert!(metadata.delay_imports.is_empty());
    let imports = metadata.import_fingerprint.unwrap();
    let [kernel] = imports.modules.as_slice() else {
        panic!("expected one import library")
    };
    let [entry] = kernel.entries.as_slice() else {
        panic!("expected one import slot")
    };
    assert_eq!(kernel.library, "kernel32.dll");
    assert!(
        matches!(&entry.symbol, ImportSymbol::Name { text, .. } if text == "GetCurrentProcessId")
    );
    assert!(entry.slot_rva.is_some());
}

fn build_specimen(
    cl: &Path,
    kernel: &Path,
    source_dir: &Path,
    scratch: &Path,
    build: &Build,
) -> Option<Specimen> {
    let out = scratch.join(&build.id);
    fs::create_dir(&out).unwrap();
    let define = format!("/DVARIANT={}", build.variant);
    let dll = msvc::build_fixture(
        cl,
        &source_dir.join(&build.source),
        &out,
        "/O2",
        true,
        &[kernel.into()],
        &["/Gy-", "/WX", &define],
    )?;
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    checked_image(&snapshot);
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let publics = snapshot.pdb_public_symbols(&pdb, NEVER).unwrap().functions;
    let root = publics
        .iter()
        .find(|function| {
            function
                .symbols
                .iter()
                .any(|symbol| symbol.name == build.root)
        })
        .unwrap_or_else(|| panic!("{} has no PDB public {}", build.id, build.root))
        .rva;
    assert!(
        snapshot.function_catalog.candidates.iter().any(|entry| {
            entry.rva == root && entry.sources.contains(&FunctionSource::ExceptionRange)
        }),
        "{} is missing its PE catalog root",
        build.id
    );
    let seeds: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .map(|entry| entry.rva)
        .collect();
    let report = extract(&snapshot, &seeds, &FeatureBudgets::default(), NEVER).unwrap();
    assert!(
        report.complete && report.skipped.is_empty(),
        "{} incomplete extraction",
        build.id
    );
    let by_rva: BTreeMap<_, _> = publics
        .into_iter()
        .map(|function| (function.rva, function.symbols))
        .collect();
    let mut functions = BTreeMap::new();
    let mut hashes = BTreeSet::new();
    for function in report.functions {
        let hash = function.exact.masked_bytes_sha256.unwrap_or_else(|| {
            panic!(
                "{} lacks complete masked bytes for {:#x}",
                build.id, function.rva
            )
        });
        let [symbol] = by_rva[&function.rva].as_slice() else {
            panic!(
                "{} has ambiguous public names for {:#x}",
                build.id, function.rva
            )
        };
        assert!(
            hashes.insert(hash.clone()),
            "{} has duplicate code bodies",
            build.id
        );
        assert!(functions.insert(symbol.name.clone(), hash).is_none());
    }
    Some(Specimen {
        file_sha256: snapshot.sha256(NEVER).unwrap().into(),
        functions,
        hashes,
    })
}

fn verify_family_core(
    manifest: &Manifest,
    samples: &BTreeMap<&str, Specimen>,
    frequency: &BTreeMap<&str, usize>,
) -> BTreeMap<String, usize> {
    let mut membership = BTreeMap::new();
    for (index, cluster) in manifest.clusters.iter().enumerate() {
        for member in &cluster.members {
            assert!(membership.insert(member.clone(), index).is_none());
            assert!(samples.contains_key(member.as_str()));
        }
        let mut counts = BTreeMap::<&str, usize>::new();
        for member in &cluster.members {
            for hash in &samples[member.as_str()].hashes {
                *counts.entry(hash).or_default() += 1;
            }
        }
        let expected: BTreeSet<_> = cluster
            .family_core
            .iter()
            .map(|name| {
                let hash = &samples[cluster.members[0].as_str()].functions[name];
                for member in &cluster.members {
                    assert_eq!(
                        samples[member.as_str()].functions[name],
                        *hash,
                        "{member} {name}"
                    );
                }
                hash.as_str()
            })
            .collect();
        let core: BTreeSet<_> = counts
            .into_iter()
            .filter_map(|(hash, count)| {
                (count * 10 >= cluster.members.len() * 9 && frequency[hash] == count)
                    .then_some(hash)
            })
            .collect();
        assert_eq!(core, expected, "family core for {:?}", cluster.members);

        let mut variant_hashes = BTreeSet::new();
        for member in &cluster.members {
            let build = manifest
                .builds
                .iter()
                .find(|build| build.id == *member)
                .unwrap();
            if let Some(name) = &build.variant_function {
                let hash = samples[member.as_str()].functions[name].as_str();
                assert!(
                    variant_hashes.insert(hash),
                    "{member} repeats another variant body"
                );
                assert!(!core.contains(hash));
            }
        }
    }
    assert_eq!(membership.len(), samples.len());
    membership
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn variant_fixtures_have_expected_function_sets_and_family_core() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(kernel) =
        corpus::require_found("the Windows SDK x64 kernel32 import library", kernel32())
    else {
        return;
    };
    let manifest: Manifest =
        serde_json::from_str(include_str!("fixtures/variants/variants.expected.json")).unwrap();
    assert_eq!(manifest.schema_version, 1);
    let source_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/variants");
    let scratch = msvc::new_scratch();
    let mut samples = BTreeMap::new();
    for build in &manifest.builds {
        let Some(specimen) = build_specimen(&cl, &kernel, &source_dir, &scratch, build) else {
            corpus::require_found(msvc::MSVC_X64_LINK, None);
            return;
        };
        assert!(samples.insert(build.id.as_str(), specimen).is_none());
    }
    assert_eq!(
        samples.keys().copied().collect::<Vec<_>>(),
        ["A1", "A2", "A3", "B1", "B2", "C", "D"]
    );
    assert_eq!(
        samples
            .values()
            .map(|sample| &sample.file_sha256)
            .collect::<BTreeSet<_>>()
            .len(),
        7
    );
    let mut frequency = BTreeMap::<&str, usize>::new();
    for specimen in samples.values() {
        for hash in &specimen.hashes {
            *frequency.entry(hash).or_default() += 1;
        }
    }
    let expected_ubiquitous: BTreeSet<_> = manifest
        .ubiquitous_functions
        .iter()
        .map(|name| {
            let hash = &samples["A1"].functions[name];
            for sample in samples.values() {
                assert_eq!(sample.functions[name], *hash, "ubiquitous function {name}");
            }
            hash.as_str()
        })
        .collect();
    let suppressed: BTreeSet<_> = frequency
        .iter()
        .filter_map(|(&hash, &count)| (count * 2 > samples.len()).then_some(hash))
        .collect();
    assert_eq!(suppressed, expected_ubiquitous);
    let membership = verify_family_core(&manifest, &samples, &frequency);
    let filtered: Vec<_> = samples
        .iter()
        .map(|(&id, sample)| {
            let hashes: BTreeSet<_> = sample
                .hashes
                .iter()
                .map(String::as_str)
                .filter(|hash| !suppressed.contains(hash))
                .collect();
            (id, hashes)
        })
        .collect();
    let mut edges = 0;
    for (index, (left, hashes)) in filtered.iter().enumerate() {
        for (right, others) in &filtered[index + 1..] {
            let shared = hashes.intersection(others).count();
            let union = hashes.union(others).count();
            let accepts = shared >= 3 && 2 * shared >= union;
            assert_eq!(
                accepts,
                membership[*left] == membership[*right],
                "{left}/{right} shares {shared}/{union}"
            );
            edges += usize::from(accepts);
        }
    }
    println!(
        "{} builds, {} expected clusters, {edges} pairs meeting both thresholds",
        samples.len(),
        manifest.clusters.len()
    );
}
