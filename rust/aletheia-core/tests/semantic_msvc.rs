#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::{
    analysis::AnalysisSnapshot,
    cancellation::Cancellation,
    pe::{function_catalog::FunctionSource, metadata::ImportSymbol},
    references::{ReferenceDetail, ReferenceKind},
    similarity::features::{FeatureBudgets, extract},
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

const NEVER: Cancellation<'_> = Cancellation::NEVER;
const SDK_IMPORT_LIBS: [&str; 2] = ["kernel32.lib", "advapi32.lib"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    source: String,
    root: String,
    functions: Vec<KnownFunction>,
    queries: Vec<Query>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KnownFunction {
    name: String,
    purpose: String,
    #[serde(default)]
    strings: Vec<String>,
    #[serde(default)]
    imports: Vec<String>,
    #[serde(default)]
    callees: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    text: String,
    expected: String,
}

fn sdk_libraries() -> Option<PathBuf> {
    let sdk = env::var_os("WindowsSdkDir")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("ProgramFiles(x86)").map(|root| PathBuf::from(root).join("Windows Kits/10"))
        })?;
    fs::read_dir(sdk.join("Lib"))
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("um/x64"))
        .filter(|dir| {
            SDK_IMPORT_LIBS
                .iter()
                .all(|library| dir.join(library).is_file())
        })
        .max()
}

fn named_winsock_library(lib: &Path, scratch: &Path) -> PathBuf {
    // Retain the API name in the PE when the SDK's import library uses an ordinal.
    fs::write(
        scratch.join("winsock.def"),
        "LIBRARY WS2_32.dll\nEXPORTS\n    send\n",
    )
    .unwrap();
    let output = Command::new(lib)
        .current_dir(scratch)
        .args([
            "/NOLOGO",
            "/MACHINE:X64",
            "/DEF:winsock.def",
            "/OUT:winsock.lib",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("start the MSVC librarian");
    assert!(
        output.status.success(),
        "lib.exe failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    scratch.join("winsock.lib")
}

fn public_addresses(snapshot: &AnalysisSnapshot, pdb: &[u8]) -> BTreeMap<String, u32> {
    let mut addresses = BTreeMap::new();
    for function in snapshot.pdb_public_symbols(pdb, NEVER).unwrap().functions {
        for symbol in function.symbols {
            let previous = addresses.insert(symbol.name, function.rva);
            assert!(previous.is_none_or(|rva| rva == function.rva));
        }
    }
    addresses
}

fn assert_import_table(snapshot: &AnalysisSnapshot, manifest: &Manifest) {
    let metadata = snapshot.pe_metadata(NEVER).unwrap();
    assert_eq!(snapshot.pe.entry_rva, 0);
    assert!(metadata.exports.is_none() && metadata.delay_imports.is_empty());
    let mut actual = BTreeSet::new();
    for module in metadata.import_fingerprint.unwrap().modules {
        for entry in module.entries {
            let ImportSymbol::Name { text, .. } = entry.symbol else {
                panic!("unexpected ordinal import")
            };
            assert!(entry.slot_rva.is_some());
            actual.insert(format!("{}!{text}", module.library));
        }
    }
    let expected: BTreeSet<_> = manifest
        .functions
        .iter()
        .flat_map(|function| function.imports.iter().cloned())
        .collect();
    assert_eq!(actual, expected);
}

fn assert_evidence(
    snapshot: &AnalysisSnapshot,
    names: &BTreeMap<u32, &str>,
    rva: u32,
    function: &KnownFunction,
) -> usize {
    let view = snapshot.disassemble_function(u64::from(rva), 1024).unwrap();
    assert!(
        view.diagnostics.complete && view.diagnostics.invalid_instructions == 0,
        "{} incomplete",
        function.name
    );
    let mut strings = BTreeSet::new();
    let mut imports = BTreeSet::new();
    let mut callees = BTreeSet::new();
    for reference in view.references {
        match reference.detail {
            Some(ReferenceDetail::String { text, .. }) => {
                strings.insert(text);
            }
            Some(ReferenceDetail::Import {
                library, symbol, ..
            }) => {
                imports.insert(format!("{}!{symbol}", library.to_ascii_lowercase()));
            }
            _ => {}
        }
        if reference.kind == ReferenceKind::Call
            && reference.code_target
            && let Some(target) = reference
                .target
                .checked_sub(snapshot.pe.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
            && let Some(name) = names.get(&target)
        {
            callees.insert(*name);
        }
    }
    for literal in &function.strings {
        assert!(
            strings.contains(literal),
            "{} missing {literal:?} in {strings:?}",
            function.name
        );
    }
    for import in &function.imports {
        assert!(
            imports.contains(import),
            "{} missing {import:?} in {imports:?}",
            function.name
        );
    }
    for callee in &function.callees {
        assert!(
            callees.contains(callee.as_str()),
            "{} missing {callee:?} in {callees:?}",
            function.name
        );
    }
    function.strings.len() + function.imports.len() + function.callees.len()
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn semantic_fixture_has_named_functions_and_query_evidence() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(sdk) = corpus::require_found(
        "the Windows SDK x64 kernel32 and advapi32 import libraries",
        sdk_libraries(),
    ) else {
        return;
    };
    let manifest: Manifest =
        serde_json::from_str(include_str!("fixtures/semantic/semantic.expected.json")).unwrap();
    assert_eq!(manifest.schema_version, 1);
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/semantic")
        .join(&manifest.source);
    let sibling_lib = cl.with_file_name("lib.exe");
    let Some(lib) = corpus::require_found(
        "the MSVC x64 librarian (lib.exe)",
        sibling_lib.is_file().then_some(sibling_lib),
    ) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let mut libraries: Vec<_> = SDK_IMPORT_LIBS
        .iter()
        .map(|library| sdk.join(library))
        .collect();
    libraries.push(named_winsock_library(&lib, &scratch));
    let Some(image) = corpus::require_found(
        msvc::MSVC_X64_LINK,
        msvc::build_fixture(
            &cl,
            &source,
            &scratch,
            "/O2",
            true,
            &libraries,
            &["/Gy-", "/WX"],
        ),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&image).unwrap());
    let pdb = fs::read(image.with_extension("pdb")).unwrap();
    let addresses = public_addresses(&snapshot, &pdb);
    assert_import_table(&snapshot, &manifest);

    let mut names = BTreeMap::new();
    let mut indexed = BTreeSet::new();
    for function in &manifest.functions {
        assert!(!function.purpose.trim().is_empty());
        assert!(indexed.insert(function.name.as_str()));
        let rva = addresses
            .get(&function.name)
            .unwrap_or_else(|| panic!("missing PDB public {}", function.name));
        assert!(snapshot.has_file_backed_code_at(*rva));
        assert!(names.insert(*rva, function.name.as_str()).is_none());
    }
    assert_eq!(names.len(), 12);
    assert!(
        snapshot
            .function_catalog
            .candidates
            .iter()
            .any(|candidate| {
                candidate.rva == addresses[&manifest.root]
                    && candidate.sources.contains(&FunctionSource::ExceptionRange)
            })
    );
    let roots: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .map(|entry| entry.rva)
        .collect();
    let report = extract(&snapshot, &roots, &FeatureBudgets::default(), NEVER).unwrap();
    assert!(report.complete && report.skipped.is_empty());
    let recovered: BTreeSet<_> = report
        .functions
        .iter()
        .map(|function| function.rva)
        .collect();
    assert!(names.keys().all(|rva| recovered.contains(rva)));

    let mut evidence = 0;
    for function in &manifest.functions {
        let count = assert_evidence(&snapshot, &names, addresses[&function.name], function);
        assert!(count > 0, "{} has no expected evidence", function.name);
        evidence += count;
    }
    let mut queries = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for query in &manifest.queries {
        assert!(queries.insert(query.text.as_str()));
        assert!(indexed.contains(query.expected.as_str()));
        assert!(!query.text.contains(&query.expected));
        targets.insert(query.expected.as_str());
    }
    assert!(queries.len() >= 8 && targets.len() >= 8);
    println!(
        "{} functions, {} semantic queries, {evidence} verified evidence items",
        names.len(),
        queries.len()
    );
}
