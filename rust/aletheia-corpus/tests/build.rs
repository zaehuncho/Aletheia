//! Corpus WP4 build driver tests: toolchain layout, build plans from the
//! checked-in corpus, every refusal class, the C runtime import allowlist,
//! the bounded PE reader (on images from `pe_builder`, and under byte
//! mutations), and lock input collection. None of these runs a tool.
//!
//! `ordinary_variants_build_reproducibly` is the WP4 acceptance run. It is
//! ignored by default: it needs MSVC and `ALETHEIA_CORPUS_DIR`, builds every
//! `-ord` variant twice in two cache roots and once without debug
//! information, and never executes a built DLL.

#[path = "../../test-support/corpus.rs"]
mod corpus_support;
#[path = "../../test-support/mutations.rs"]
mod mutations;
#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

// pe_builder's self-tests reach the core parsers through these paths; they
// run on the builder's synthetic images only, never on a corpus binary.
#[allow(unused_imports)]
use aletheia_core::{analysis, cancellation, pe};

use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::build::lock::{Lock, collect_inputs, sha256_file};
use aletheia_corpus::build::msvc::{
    self, BuildOptions, MsvcToolchain, ORDINARY_LIBRARIES, ToolchainId, UCRT_IMPORT_ALLOWLIST,
    check_cache_root, check_imports, parse_tool_version, plain_path,
};
use aletheia_corpus::build::pe::{ExportedSymbol, Image, ImportedModule, ImportedSymbol, PeError};
use aletheia_corpus::build::{BuildError, sha256_hex};
use aletheia_corpus::manifest::{Corpus, Filter, VariantId};
use pe_builder::{CODE, Import, PeBuilder};
use serde_json::{Value, json};

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

/// A directory under the cargo target's temporary directory, removed on
/// drop.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("aletheia-corpus-wp4-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }

    fn dir(&self, relative: &str) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A fake MSVC and Windows SDK layout: tools and libraries are short text
/// files, so only paths and hashes matter. The SDK folder also holds the
/// WDK's `wdf` and an older SDK without `ucrt.lib`.
fn fake_toolchain(temp: &Temp) -> (PathBuf, PathBuf) {
    let msvc = "VC/Tools/MSVC/14.44.35207";
    for tool in ["cl.exe", "link.exe", "c1.dll", "c2.dll"] {
        temp.write(&format!("{msvc}/bin/Hostx64/x64/{tool}"), tool.as_bytes());
    }
    temp.dir(&format!("{msvc}/include"));
    temp.write(&format!("{msvc}/lib/x64/vcruntime.lib"), b"vcruntime");
    for sdk in ["10.0.26100.0", "10.0.19041.0", "wdf"] {
        for dir in [
            "Include/{sdk}/ucrt",
            "Include/{sdk}/shared",
            "Include/{sdk}/um",
            "Lib/{sdk}/um/x64",
        ] {
            temp.dir(&format!("Kits/{}", dir.replace("{sdk}", sdk)));
        }
        temp.dir(&format!("Kits/Lib/{sdk}/ucrt/x64"));
    }
    temp.write("Kits/Lib/10.0.26100.0/ucrt/x64/ucrt.lib", b"ucrt");
    temp.write("Kits/Lib/wdf/ucrt/x64/ucrt.lib", b"not an sdk");
    (
        temp.0.join(msvc).join("bin/Hostx64/x64/cl.exe"),
        temp.0.join("Kits"),
    )
}

fn fake_id() -> ToolchainId {
    serde_json::from_value(json!({
        "cl_version": "19.44.35228", "link_version": "14.44.35228.0",
        "toolset": "14.44.35207", "windows_sdk": "10.0.26100.0", "target": "x64",
        "files": [{"name": "cl.exe", "bytes": 6, "sha256": sha256_hex(b"cl.exe")}]
    }))
    .unwrap()
}

fn variant(text: &str) -> VariantId {
    VariantId::parse(text).unwrap()
}

#[test]
fn from_layout_finds_the_tools_and_the_newest_complete_sdk() {
    let temp = Temp::new("layout");
    let (cl, kits) = fake_toolchain(&temp);
    let toolchain = MsvcToolchain::from_layout(&cl, &kits).unwrap();
    assert_eq!(toolchain.toolset, "14.44.35207");
    assert_eq!(toolchain.windows_sdk, "10.0.26100.0");
    assert_eq!(toolchain.link, cl.with_file_name("link.exe"));
    assert_eq!(toolchain.c2, cl.with_file_name("c2.dll"));
    let msvc = temp.0.join("VC/Tools/MSVC/14.44.35207");
    let sdk = |part: &str| kits.join(part.replace("{v}", "10.0.26100.0"));
    assert_eq!(
        toolchain.include_dirs,
        [
            msvc.join("include"),
            sdk("Include/{v}/ucrt"),
            sdk("Include/{v}/shared"),
            sdk("Include/{v}/um")
        ]
    );
    assert_eq!(
        toolchain.library_dirs,
        [
            msvc.join("lib/x64"),
            sdk("Lib/{v}/ucrt/x64"),
            sdk("Lib/{v}/um/x64")
        ]
    );
    assert_eq!(
        toolchain.library("ucrt.lib").unwrap(),
        sdk("Lib/{v}/ucrt/x64/ucrt.lib")
    );
    assert_eq!(
        toolchain.library("vcruntime.lib").unwrap(),
        msvc.join("lib/x64/vcruntime.lib")
    );
    for refused in ["kernel32.lib", "../ucrt.lib", "ucrt.dll", "C:/x/ucrt.lib"] {
        assert_eq!(
            toolchain.library(refused).unwrap_err().code(),
            "library_not_found"
        );
    }

    fs::remove_file(cl.with_file_name("c2.dll")).unwrap();
    assert_eq!(
        MsvcToolchain::from_layout(&cl, &kits).unwrap_err().code(),
        "tool_missing"
    );
    temp.write("VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/c2.dll", b"c2");
    fs::remove_file(kits.join("Lib/10.0.26100.0/ucrt/x64/ucrt.lib")).unwrap();
    assert_eq!(
        MsvcToolchain::from_layout(&cl, &kits).unwrap_err().code(),
        "toolchain"
    );
}

#[test]
fn musl_string_plan_follows_the_recipe_and_the_manifest() {
    let temp = Temp::new("plan");
    let (cl, kits) = fake_toolchain(&temp);
    let toolchain = MsvcToolchain::from_layout(&cl, &kits).unwrap();
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let id = variant("ord_musl_string@msvc-o2-ord");
    let plan = msvc::plan(&corpus, &id, &toolchain).unwrap();
    let program = corpus.program("ord_musl_string").unwrap();
    let recipe = corpus.recipe("msvc-o2-ord").unwrap();

    assert_eq!(plan.stem, "ord_musl_string");
    let compiled: Vec<&String> = program
        .sources
        .iter()
        .filter(|s| s.ends_with(".c"))
        .collect();
    assert_eq!(compiled.len(), 41);
    assert_eq!(plan.sources.len(), 41);
    for (path, source) in plan.sources.iter().zip(&compiled) {
        assert!(
            !path.to_string_lossy().starts_with(r"\\?\"),
            "{}",
            path.display()
        );
        assert_eq!(*path, plain_path(&root.join(source)));
    }
    assert_eq!(plan.objects[0], "bcopy.obj");
    assert_eq!(plan.objects.last().unwrap(), "exports.obj");
    let shim = plain_path(&root.join("test-corpus/programs/ord_musl_string/shim"));
    assert_eq!(plan.header_dirs, std::slice::from_ref(&shim));
    let mut flags = recipe.toolchain.flags.clone();
    flags.push(format!("/I{}", shim.display()));
    assert_eq!(plan.compiler_flags, flags);

    let link_flags = recipe.link_flags.as_ref().unwrap();
    let expected: Vec<String> = link_flags
        .iter()
        .filter(|flag| !flag.ends_with(".lib"))
        .map(|flag| flag.replace("{stem}", "ord_musl_string"))
        .collect();
    assert_eq!(plan.link_flags, expected);
    assert!(
        plan.link_flags
            .contains(&"/PDB:ord_musl_string.pdb".to_owned())
    );
    assert!(plan.link_flags.contains(&"/PDBALTPATH:%_PDB%".to_owned()));
    assert_eq!(plan.library_names, ORDINARY_LIBRARIES);
    assert_eq!(
        plan.libraries,
        [
            toolchain.library("vcruntime.lib").unwrap(),
            toolchain.library("ucrt.lib").unwrap()
        ]
    );

    // Inputs: the program and vendor trees, sorted, each hashed.
    let paths: Vec<&str> = plan
        .inputs
        .iter()
        .map(|input| input.path.as_str())
        .collect();
    assert!(paths.windows(2).all(|pair| pair[0] < pair[1]));
    for needed in [
        "test-corpus/programs/ord_musl_string/program.json",
        "test-corpus/programs/ord_musl_string/shim/prelude.h",
        "test-corpus/vendor/ord_musl_string/UPSTREAM.json",
        "test-corpus/vendor/ord_musl_string/selection.json",
        "test-corpus/vendor/ord_musl_string/upstream/memcpy.c",
        "test-corpus/vendor/ord_musl_string/upstream/bcmp.c",
        "test-corpus/recipes/msvc-o2-ord.json",
    ] {
        assert!(paths.contains(&needed), "{needed}");
    }
    assert!(!paths.iter().any(|path| path.contains("ord_musl_ctype")));
    let memcpy = plan
        .inputs
        .iter()
        .find(|input| input.path.ends_with("upstream/memcpy.c"))
        .unwrap();
    let bytes = fs::read(root.join(&memcpy.path)).unwrap();
    assert_eq!(memcpy.sha256, sha256_hex(&bytes));
    assert_eq!(memcpy.bytes, bytes.len() as u64);

    // The digest is a function of the plan and the toolchain id.
    let id_a = fake_id();
    let mut id_b = fake_id();
    id_b.cl_version = "19.44.35229".to_owned();
    let digest = plan.input_digest(&id_a);
    assert_eq!(digest.len(), 64);
    assert_eq!(
        digest,
        msvc::plan(&corpus, &id, &toolchain)
            .unwrap()
            .input_digest(&id_a)
    );
    assert_ne!(digest, plan.input_digest(&id_b));
    let od = msvc::plan(&corpus, &variant("ord_musl_string@msvc-od-ord"), &toolchain).unwrap();
    assert_ne!(digest, od.input_digest(&id_a));

    let plain = plan.without_debug_info();
    assert!(!plain.compiler_flags.iter().any(|flag| flag == "/Z7"));
    assert_eq!(plain.compiler_flags.len(), plan.compiler_flags.len() - 1);
    for gone in [
        "/DEBUG:FULL",
        "/PDB:ord_musl_string.pdb",
        "/PDBALTPATH:%_PDB%",
    ] {
        assert!(!plain.link_flags.iter().any(|flag| flag == gone), "{gone}");
    }
    for kept in ["/OPT:REF", "/OPT:NOICF", "/MAP", "/Brepro"] {
        assert!(plain.link_flags.iter().any(|flag| flag == kept), "{kept}");
    }
}

#[test]
fn gap_and_vendored_plans_cover_every_ordinary_variant() {
    let temp = Temp::new("all-plans");
    let (cl, kits) = fake_toolchain(&temp);
    let toolchain = MsvcToolchain::from_layout(&cl, &kits).unwrap();
    let corpus = Corpus::load(repo_root()).unwrap();
    let mut planned = 0;
    for variant in corpus.variants(&Filter::default()) {
        let result = msvc::plan(&corpus, &variant.id, &toolchain);
        if variant.id.recipe().ends_with("-ord") {
            let plan = result.unwrap();
            planned += 1;
            if variant.id.program().starts_with("ord_gap_") {
                assert!(plan.header_dirs.is_empty());
                assert_eq!(plan.sources.len(), 1, "{}", variant.id);
            } else {
                assert!(
                    plan.objects.contains(&"exports.obj".to_owned()),
                    "{}",
                    variant.id
                );
            }
        } else {
            // The older recipes describe their link line in notes only.
            assert_eq!(
                result.unwrap_err().code(),
                "unsupported_recipe",
                "{}",
                variant.id
            );
        }
    }
    assert_eq!(planned, 38);
    let wrong = msvc::plan(&corpus, &variant("ord_gap_crt@msvc-od"), &toolchain);
    assert_eq!(wrong.unwrap_err().code(), "unknown_variant");
}

/// A temporary corpus with one recipe per refusal and programs whose
/// sources are refused.
fn refusal_corpus(temp: &Temp) -> Corpus {
    let recipe = |id: &str, kind: &str, flags: Value, link: Option<Value>| {
        let mut value = json!({
            "format": "aletheia.recipe", "version": 1, "id": id, "tier": "A",
            "target": {"format": "pe", "arch": "x64"},
            "toolchain": {"kind": kind, "min_version": "14.44", "flags": flags},
            "deterministic": true, "produces_pdb": true, "needs_network": false
        });
        if let Some(link) = link {
            value["link_flags"] = link;
        }
        temp.write(
            &format!("test-corpus/recipes/{id}.json"),
            &serde_json::to_vec(&value).unwrap(),
        );
    };
    let good_link = json!(["/DLL", "/PDB:{stem}.pdb", "vcruntime.lib", "ucrt.lib"]);
    recipe(
        "good",
        "msvc",
        json!(["/nologo", "/c", "/O2"]),
        Some(good_link.clone()),
    );
    recipe(
        "bad-fo",
        "msvc",
        json!(["/c", "/Fofixed.obj"]),
        Some(good_link.clone()),
    );
    recipe(
        "bad-include",
        "msvc",
        json!(["/c", "/Ielsewhere"]),
        Some(good_link.clone()),
    );
    recipe(
        "bad-rsp",
        "msvc",
        json!(["@flags.rsp"]),
        Some(good_link.clone()),
    );
    recipe(
        "bad-brace",
        "msvc",
        json!(["/c"]),
        Some(json!(["/PDB:{name}.pdb"])),
    );
    recipe(
        "bad-out",
        "msvc",
        json!(["/c"]),
        Some(json!(["/OUT:fixed.dll"])),
    );
    recipe(
        "bad-libpath",
        "msvc",
        json!(["/c"]),
        Some(json!(["-LIBPATH:C:/x"])),
    );
    recipe(
        "missing-lib",
        "msvc",
        json!(["/c"]),
        Some(json!(["nosuch.lib"])),
    );
    recipe("no-link", "msvc", json!(["/c"]), None);
    recipe("clang", "clang-cl", json!(["/c"]), Some(good_link));
    let program = |id: &str, sources: &[&str], recipes: &[&str]| {
        for source in sources {
            temp.write(source, b"int f(void) { return 0; }\n");
        }
        let value = json!({
            "format": "aletheia.program", "version": 1, "id": id, "license": "MIT",
            "language": "c", "sources": sources, "execution": "oracle",
            "exports": [], "recipes": recipes
        });
        temp.write(
            &format!("test-corpus/programs/{id}/program.json"),
            &serde_json::to_vec(&value).unwrap(),
        );
    };
    program(
        "p_ok",
        &["src/ok.c", "include/ok.h"],
        &[
            "good",
            "bad-fo",
            "bad-include",
            "bad-rsp",
            "bad-brace",
            "bad-out",
            "bad-libpath",
            "missing-lib",
            "no-link",
            "clang",
        ],
    );
    program("p_cpp", &["src/p.cpp"], &["good"]);
    program("p_dup", &["src/a/x.c", "src/b/X.c"], &["good"]);
    program("p_hdr", &["include/only.h"], &["good"]);
    Corpus::load(&temp.0).unwrap()
}

#[test]
fn every_refusal_has_its_own_code() {
    let temp = Temp::new("refusals");
    let tools = Temp::new("refusal-tools");
    let (cl, kits) = fake_toolchain(&tools);
    let toolchain = MsvcToolchain::from_layout(&cl, &kits).unwrap();
    let corpus = refusal_corpus(&temp);
    let plan = msvc::plan(&corpus, &variant("p_ok@good"), &toolchain).unwrap();
    assert_eq!(plan.objects, ["ok.obj"]);
    assert_eq!(
        plan.header_dirs,
        [plain_path(&corpus.root().join("include"))]
    );
    assert_eq!(plan.link_flags, ["/DLL", "/PDB:p_ok.pdb"]);
    for (text, code) in [
        ("p_ok@bad-fo", "invalid_flag"),
        ("p_ok@bad-include", "invalid_flag"),
        ("p_ok@bad-rsp", "invalid_flag"),
        ("p_ok@bad-brace", "invalid_flag"),
        ("p_ok@bad-out", "invalid_flag"),
        ("p_ok@bad-libpath", "invalid_flag"),
        // A library outside the recipe allow-list is a flag refusal; an
        // allowed library the toolchain lacks is `library_not_found`
        // (tests/recipe_flags.rs).
        ("p_ok@missing-lib", "invalid_flag"),
        ("p_ok@no-link", "unsupported_recipe"),
        ("p_ok@clang", "unsupported_recipe"),
        ("p_cpp@good", "unsupported_source"),
        ("p_dup@good", "duplicate_object"),
        ("p_hdr@good", "unsupported_source"),
        ("p_ok@missing", "unknown_variant"),
        ("missing@good", "unknown_variant"),
    ] {
        let error = msvc::plan(&corpus, &variant(text), &toolchain).unwrap_err();
        assert_eq!(error.code(), code, "{text}: {error}");
    }
}

#[test]
fn cache_roots_must_be_absolute_plain_directories() {
    let temp = Temp::new("cache");
    let file = temp.write("file", b"x");
    assert!(check_cache_root(&temp.0).is_ok());
    for refused in [PathBuf::from("relative/dir"), temp.0.join("missing"), file] {
        assert_eq!(check_cache_root(&refused).unwrap_err().code(), "cache_root");
    }
}

#[test]
fn the_import_allowlist_is_exact() {
    let module = |dll: &str, symbols: &[&str]| ImportedModule {
        dll: dll.to_owned(),
        symbols: symbols
            .iter()
            .map(|name| ImportedSymbol::Name((*name).to_owned()))
            .collect(),
    };
    // Every listed pair is accepted, all at once.
    let all: Vec<ImportedModule> = UCRT_IMPORT_ALLOWLIST
        .iter()
        .map(|(dll, symbols)| module(dll, symbols))
        .collect();
    check_imports(&all).unwrap();
    check_imports(&[]).unwrap();
    for (dll, symbol) in [
        ("KERNEL32.dll", "VirtualAlloc"),
        ("api-ms-win-crt-stdio-l1-1-0.dll", "fopen"),
        ("VCRUNTIME140.dll", "strstr"),
        ("vcruntime140.dll", "memcpy"),
        ("api-ms-win-crt-heap-l1-1-0.dll", "Malloc"),
        ("api-ms-win-crt-utility-l1-1-0.dll", "malloc"),
    ] {
        let error = check_imports(&[
            module("VCRUNTIME140.dll", &["memcpy"]),
            module(dll, &[symbol]),
        ])
        .unwrap_err();
        match error {
            BuildError::ImportNotAllowed { dll: d, symbol: s } => {
                assert_eq!((d.as_str(), s.as_str()), (dll, symbol))
            }
            other => panic!("{other}"),
        }
    }
    let by_ordinal = ImportedModule {
        dll: "VCRUNTIME140.dll".to_owned(),
        symbols: vec![ImportedSymbol::Ordinal(7)],
    };
    assert_eq!(
        check_imports(&[by_ordinal]).unwrap_err().code(),
        "import_not_allowed"
    );
    // The list is sorted and has no duplicate, so a review sees each pair once.
    for (_, symbols) in UCRT_IMPORT_ALLOWLIST {
        assert!(
            symbols.windows(2).all(|pair| pair[0] < pair[1]),
            "{symbols:?}"
        );
    }
}

#[test]
fn tool_versions_come_from_the_banner() {
    assert_eq!(
        parse_tool_version(
            "Microsoft (R) C/C++ Optimizing Compiler Version 19.44.35228 for x64\r\nCopyright"
        )
        .as_deref(),
        Some("19.44.35228")
    );
    assert_eq!(
        parse_tool_version("Microsoft (R) Incremental Linker Version 14.44.35228.0\r\n").as_deref(),
        Some("14.44.35228.0")
    );
    for refused in [
        "",
        "Version",
        "Version x.1",
        "Version 19",
        "no banner at all",
    ] {
        assert_eq!(parse_tool_version(refused), None, "{refused:?}");
    }
}

#[test]
fn plain_paths_drop_only_the_verbatim_prefix() {
    for (given, plain) in [
        (r"\\?\C:\Users\x\a.c", r"C:\Users\x\a.c"),
        (r"\\?\UNC\host\share\a.c", r"\\host\share\a.c"),
        (r"C:\plain\a.c", r"C:\plain\a.c"),
        (r"\\?\Volume{0}\a.c", r"\\?\Volume{0}\a.c"),
        ("relative/a.c", "relative/a.c"),
    ] {
        assert_eq!(
            plain_path(Path::new(given)),
            PathBuf::from(plain),
            "{given}"
        );
    }
}

fn sample_image() -> (Vec<u8>, Vec<u8>) {
    let code = vec![0xc3u8, 0x90, 0x90, 0xcc, 0x48, 0x31, 0xc0, 0xc3];
    let mut builder = PeBuilder::pe32_plus();
    let text = builder.section(".text", &code, CODE);
    builder
        .dll()
        .import(
            "VCRUNTIME140.dll",
            &[Import::named("memcpy"), Import::named("memset")],
        )
        .import("api-ms-win-crt-heap-l1-1-0.dll", &[Import::Ordinal(3)])
        .export("first", text, 0)
        .export("second", text, 4);
    (builder.build().bytes, code)
}

#[test]
fn the_pe_reader_reads_sections_imports_and_exports() {
    let (bytes, code) = sample_image();
    let image = Image::parse(&bytes).unwrap();
    assert_eq!(image.machine(), 0x8664);
    assert_ne!(image.characteristics() & 0x2000, 0);
    assert!(!image.has_tls());
    assert_eq!(
        image.section_data(".text").unwrap().unwrap(),
        code.as_slice()
    );
    assert_eq!(image.section_data(".missing").unwrap(), None);
    let text_rva = image.sections()[0].virtual_address;
    assert_eq!(
        image.imports().unwrap(),
        [
            ImportedModule {
                dll: "VCRUNTIME140.dll".to_owned(),
                symbols: vec![
                    ImportedSymbol::Name("memcpy".to_owned()),
                    ImportedSymbol::Name("memset".to_owned())
                ],
            },
            ImportedModule {
                dll: "api-ms-win-crt-heap-l1-1-0.dll".to_owned(),
                symbols: vec![ImportedSymbol::Ordinal(3)],
            },
        ]
    );
    let mut exports = image.exports().unwrap();
    exports.sort();
    assert_eq!(
        exports,
        [
            ExportedSymbol {
                name: "first".to_owned(),
                rva: text_rva
            },
            ExportedSymbol {
                name: "second".to_owned(),
                rva: text_rva + 4
            },
        ]
    );
    let lists = check_imports(&image.imports().unwrap());
    assert_eq!(lists.unwrap_err().code(), "import_not_allowed");
}

#[test]
fn the_pe_reader_refuses_malformed_images() {
    let (bytes, _) = sample_image();
    let image = Image::parse(&bytes).unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;

    let mut pe32 = bytes.clone();
    pe32[pe + 24] = 0x0b;
    pe32[pe + 25] = 0x01;
    assert_eq!(Image::parse(&pe32).unwrap_err(), PeError::NotPe32Plus);

    let mut many = bytes.clone();
    many[pe + 6..pe + 8].copy_from_slice(&200u16.to_le_bytes());
    assert_eq!(
        Image::parse(&many).unwrap_err(),
        PeError::TooMany("sections")
    );

    // The import directory pointed past the end of the image.
    let optional = pe + 24;
    let mut far = bytes.clone();
    far[optional + 120..optional + 124].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    assert_eq!(
        Image::parse(&far).unwrap().imports().unwrap_err(),
        PeError::BadRva("import descriptor")
    );
    // An export name count above the limit.
    let (export_rva, _) = image.directory(0).unwrap();
    let section = &image.sections()[image
        .sections()
        .iter()
        .position(|s| {
            export_rva >= s.virtual_address && export_rva < s.virtual_address + s.raw_size
        })
        .unwrap()];
    let at = (section.raw_offset + export_rva - section.virtual_address) as usize;
    let mut names = bytes.clone();
    names[at + 24..at + 28].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Image::parse(&names).unwrap().exports().unwrap_err(),
        PeError::TooMany("exports")
    );
    assert_eq!(Image::parse(&bytes[..bytes.len() / 2]).map(|_| ()), Ok(()));
    assert!(Image::parse(&bytes[..0x90]).is_err());
}

#[test]
fn five_hundred_mutations_of_an_image_never_panic() {
    let (bytes, _) = sample_image();
    let mut refused = 0usize;
    for (case, mutated) in mutations::byte_mutations(&bytes, 500, 0x5eed_0004).enumerate() {
        let outcome = std::panic::catch_unwind(|| match Image::parse(&mutated) {
            Ok(image) => {
                let sections = image.section_data(".text").is_err();
                let imports = image.imports().is_err();
                let exports = image.exports().is_err();
                sections || imports || exports
            }
            Err(_) => true,
        });
        match outcome {
            Ok(error) => refused += usize::from(error),
            Err(_) => panic!("mutation {case} panicked"),
        }
    }
    // Truncations and header flips make a share of the cases errors.
    assert!(refused > 0);
}

#[test]
fn inputs_are_walked_sorted_merged_and_bounded() {
    let temp = Temp::new("inputs");
    temp.write("tree/b.c", b"b");
    temp.write("tree/a/deep/z.h", b"z");
    temp.write("tree/a.c", b"a");
    temp.write("other/file.json", b"{}");
    let root = fs::canonicalize(&temp.0).unwrap();
    let inputs = collect_inputs(
        &root,
        &["tree".to_owned(), "absent".to_owned()],
        &["other/file.json".to_owned(), "tree/a.c".to_owned()],
    )
    .unwrap();
    let paths: Vec<&str> = inputs.iter().map(|input| input.path.as_str()).collect();
    assert_eq!(
        paths,
        ["other/file.json", "tree/a.c", "tree/a/deep/z.h", "tree/b.c"]
    );
    assert_eq!(inputs[1].sha256, sha256_hex(b"a"));
    assert_eq!(inputs[1].bytes, 1);

    let missing = collect_inputs(&root, &[], &["other/none.json".to_owned()]).unwrap_err();
    assert_eq!(missing.code(), "input");
    let escape = collect_inputs(&root, &["../tree".to_owned()], &[]).unwrap_err();
    assert_eq!(escape.code(), "input");
    let not_dir = collect_inputs(&root, &["tree/b.c".to_owned()], &[]).unwrap_err();
    assert_eq!(not_dir.code(), "input");

    let deep = (0..18)
        .map(|level| format!("d{level}"))
        .collect::<Vec<_>>()
        .join("/");
    temp.write(&format!("deep/{deep}/f.c"), b"f");
    let too_deep = collect_inputs(&root, &["deep".to_owned()], &[]).unwrap_err();
    assert_eq!(too_deep.code(), "too_many");

    let (bytes, sha) = sha256_file(&root.join("tree/b.c"), 1).unwrap();
    assert_eq!((bytes, sha.as_str()), (1, sha256_hex(b"b").as_str()));
    assert_eq!(
        sha256_file(&root.join("other/file.json"), 1)
            .unwrap_err()
            .code(),
        "too_large"
    );
}

/// WP4 acceptance (design section 6, WP4 row): every `-ord` variant built
/// twice in two cache roots gives identical DLL, MAP, and export-table
/// hashes; a build without `/Z7` and `/DEBUG` has the same `.text`; every
/// import is on the allowlist (checked by `build`); and the toolchain id is
/// recorded. Writes `toolchain.json`, `manifest.lock.json`, and
/// `acceptance.json` under `$ALETHEIA_CORPUS_DIR`. Executes no built DLL.
#[test]
#[ignore = "needs MSVC and ALETHEIA_CORPUS_DIR; builds 114 DLLs"]
fn ordinary_variants_build_reproducibly() {
    let found = MsvcToolchain::locate().unwrap();
    let Some(cl) = corpus_support::require_found(
        "the MSVC x64 toolchain (cl.exe, link.exe, c1.dll, c2.dll) and a Windows SDK with ucrt.lib",
        found.as_ref().map(|toolchain| toolchain.cl.clone()),
    ) else {
        return;
    };
    let toolchain = found.unwrap();
    assert_eq!(toolchain.cl, cl);
    let Some(cache) = msvc::cache_root_from_env().unwrap() else {
        println!("NOT RUN: ordinary_variants_build_reproducibly needs ALETHEIA_CORPUS_DIR");
        return;
    };
    let corpus = Corpus::load(repo_root()).unwrap();
    let id = toolchain.identify(&ORDINARY_LIBRARIES).unwrap();
    let names: Vec<&str> = id.files.iter().map(|file| file.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "cl.exe",
            "c1.dll",
            "c2.dll",
            "link.exe",
            "vcruntime.lib",
            "ucrt.lib"
        ]
    );

    let (first, second) = (cache.join("a"), cache.join("b"));
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    let mut entries = Vec::new();
    let mut report = Vec::new();
    let variants: Vec<VariantId> = corpus
        .variants(&Filter::default())
        .filter(|variant| variant.id.recipe().ends_with("-ord"))
        .map(|variant| variant.id.clone())
        .collect();
    assert_eq!(variants.len(), 38);
    for variant in &variants {
        let (plan, a) = msvc::build(
            &corpus,
            variant,
            &toolchain,
            &id,
            &first,
            BuildOptions::default(),
        )
        .unwrap_or_else(|error| panic!("{variant}: {error}"));
        let (_, b) = msvc::build(
            &corpus,
            variant,
            &toolchain,
            &id,
            &second,
            BuildOptions::default(),
        )
        .unwrap_or_else(|error| panic!("{variant}: {error}"));
        let (_, nodebug) = msvc::build(
            &corpus,
            variant,
            &toolchain,
            &id,
            &second,
            BuildOptions { debug_info: false },
        )
        .unwrap_or_else(|error| panic!("{variant}: {error}"));
        assert_ne!(a.directory, b.directory);
        assert!(a.pdb.is_some() && a.map.is_some(), "{variant}");
        assert!(nodebug.pdb.is_none(), "{variant}");
        assert_eq!(a.dll_sha256, b.dll_sha256, "{variant}: DLL bytes differ");
        assert_eq!(a.map_sha256, b.map_sha256, "{variant}: MAP differs");
        assert_eq!(a.exports, b.exports, "{variant}: exports differ");
        assert_eq!(a.imports, b.imports, "{variant}: imports differ");
        assert_eq!(
            a.text_sha256, nodebug.text_sha256,
            "{variant}: .text differs without /DEBUG"
        );
        assert_eq!(
            a.exports, nodebug.exports,
            "{variant}: export RVAs differ without /DEBUG"
        );
        report.push(json!({
            "variant": variant.to_string(),
            "dll_sha256": a.dll_sha256,
            "dll_sha256_second_build": b.dll_sha256,
            "map_sha256": a.map_sha256,
            "map_sha256_second_build": b.map_sha256,
            "text_sha256": a.text_sha256,
            "text_sha256_without_debug": nodebug.text_sha256,
            "dll_sha256_without_debug": nodebug.dll_sha256,
            "exports": a.exports.len(),
            "imports": a.imports,
        }));
        entries.push(a.lock_entry(&plan, &id));
    }
    let lock = Lock::new(id.clone(), entries);
    let write = |name: &str, value: &Value| {
        fs::write(cache.join(name), serde_json::to_vec_pretty(value).unwrap()).unwrap();
    };
    write("toolchain.json", &serde_json::to_value(&id).unwrap());
    write("manifest.lock.json", &serde_json::to_value(&lock).unwrap());
    write(
        "acceptance.json",
        &json!({"toolchain_id": id.digest(), "variants": report}),
    );
}
