//! Recipe flag allow-list tests for the MSVC corpus driver (RECIPE-HARDEN,
//! the WP4 review finding on `check_flag`): the allow-lists are exactly the
//! options of the four checked-in MSVC recipes; each allowed option is
//! accepted; every refused family (outputs, map, PDB, import library,
//! `.def`, include and library search paths, source-dependency and listing
//! files, response files, environment- or tool-changing options, non-option
//! inputs) is refused in every spelling (`/` and `-`, any case, joined,
//! `:`, `=`, and separated values); `{stem}` is accepted only in
//! `/PDB:{stem}.pdb`; and every `-ord` variant still plans the recipe's own
//! lines. No tool runs.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::build::msvc::{
    self, COMPILER_FLAG_ALLOWLIST, LINKER_FLAG_ALLOWLIST, MsvcToolchain, ORDINARY_LIBRARIES,
};
use aletheia_corpus::build::{BuildError, sha256_hex};
use aletheia_corpus::manifest::{Corpus, Filter, Recipe, VariantId};
use serde_json::json;

/// The compiler options of `msvc-od`, `msvc-o2`, `msvc-od-ord`, and
/// `msvc-o2-ord`, written out independently of the driver.
const COMPILER: &[&str] = &[
    "/nologo", "/c", "/Od", "/O2", "/GS-", "/Zl", "/Z7", "/std:c17", "/W3", "/DNDEBUG", "/Brepro",
];

/// The linker options and libraries of `msvc-od-ord` and `msvc-o2-ord`.
const LINKER: &[&str] = &[
    "/NOLOGO",
    "/DLL",
    "/NOENTRY",
    "/NODEFAULTLIB",
    "/MACHINE:X64",
    "/INCREMENTAL:NO",
    "/NOIMPLIB",
    "/Brepro",
    "/OPT:REF",
    "/OPT:NOICF",
    "/MAP",
    "/DEBUG:FULL",
    "/PDB:{stem}.pdb",
    "/PDBALTPATH:%_PDB%",
    "vcruntime.lib",
    "ucrt.lib",
];

/// A recipe with these compiler and linker lists, parsed and validated by
/// the manifest reader.
fn recipe(compiler: &[&str], linker: &[&str]) -> Recipe {
    let value = json!({
        "format": "aletheia.recipe", "version": 1, "id": "probe", "tier": "A",
        "target": {"format": "pe", "arch": "x64"},
        "toolchain": {"kind": "msvc", "min_version": "14.44", "flags": compiler},
        "link_flags": linker,
        "deterministic": true, "produces_pdb": true, "needs_network": false
    });
    Recipe::from_slice(
        &serde_json::to_vec(&value).unwrap(),
        Path::new("probe.json"),
    )
    .unwrap_or_else(|error| panic!("{compiler:?} {linker:?}: {error}"))
}

/// The refused flag and the reason, or a panic when the recipe passes.
fn refusal(compiler: &[&str], linker: &[&str]) -> (String, &'static str) {
    match msvc::check_recipe(&recipe(compiler, linker)) {
        Err(BuildError::InvalidFlag { flag, reason, .. }) => (flag, reason),
        Err(other) => panic!("{compiler:?} {linker:?}: wrong error {other}"),
        Ok(_) => panic!("{compiler:?} {linker:?}: accepted"),
    }
}

/// `flag` is refused in a compiler list and in a linker list, and the
/// refusal names `flag` itself. Spellings that are allowed for one tool
/// (by the independent [`COMPILER`] and [`LINKER`] lists) are checked for
/// the other tool only. Returns how many lists refused it.
fn assert_refused_everywhere(flag: &str) -> usize {
    let mut refused = 0;
    if !COMPILER.contains(&flag) {
        let (named, _) = refusal(&["/c", flag], &["/DLL"]);
        assert_eq!(named, flag, "compiler list: {flag:?}");
        refused += 1;
    }
    if !LINKER.contains(&flag) {
        let (named, _) = refusal(&["/c"], &["/DLL", flag]);
        assert_eq!(named, flag, "linker list: {flag:?}");
        refused += 1;
    }
    refused
}

/// Every spelling MSVC accepts for option `name` with `value`: `/` and `-`,
/// as written, upper case, and lower case, bare, joined, with `:`, with
/// `=`, and with the value after a space inside one element. A separated
/// value in its own element is covered by the bare spelling, which is the
/// element refused first.
fn spellings(name: &str, value: &str) -> Vec<String> {
    let bare = name.trim_end_matches(':');
    let mut out = BTreeSet::new();
    for prefix in ["/", "-"] {
        for case in [
            bare.to_owned(),
            bare.to_ascii_uppercase(),
            bare.to_ascii_lowercase(),
        ] {
            out.insert(format!("{prefix}{case}"));
            if !value.is_empty() {
                for joiner in ["", ":", "=", " "] {
                    out.insert(format!("{prefix}{case}{joiner}{value}"));
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Refused compiler option families, as (family, option, sample value).
const REFUSED_COMPILER: &[(&str, &str, &str)] = &[
    // Outputs, listings, maps, PDBs, precompiled headers.
    ("output", "Fo", "x.obj"),
    ("output", "Fe", "x.dll"),
    ("output", "Fd", "x.pdb"),
    ("output", "Fa", "x.asm"),
    ("output", "FA", "cs"),
    ("output", "Fm", "x.map"),
    ("output", "Fp", "x.pch"),
    ("output", "FR", "x.sbr"),
    ("output", "Fr", "x.sbr"),
    ("output", "Fi", "x.i"),
    ("output", "Fx", ""),
    ("output", "P", ""),
    ("output", "doc", "x.xdc"),
    ("output", "ifcOutput", "x.ifc"),
    ("output", "Yc", "x.h"),
    ("output", "Yu", "x.h"),
    ("output", "Zi", ""),
    ("output", "ZI", ""),
    ("output", "FS", ""),
    // Include and search paths, forced includes.
    ("search", "I", "dir"),
    ("search", "X", ""),
    ("search", "u", ""),
    ("search", "AI", "dir"),
    ("search", "FU", "x.dll"),
    ("search", "FI", "x.h"),
    ("search", "external:I", "dir"),
    ("search", "external:env:", "INCLUDE"),
    ("search", "external:anglebrackets", ""),
    ("search", "external:W", "0"),
    ("search", "imsvc", "dir"),
    ("search", "winsysroot", "dir"),
    // Source-dependency and listing files.
    ("dependency", "sourceDependencies", "x.json"),
    ("dependency", "sourceDependencies:directives", "x.json"),
    ("dependency", "showIncludes", ""),
    ("dependency", "FAs", ""),
    // Link stage, alternate passes, the environment, tool behaviour.
    ("tool", "link", "/OUT:x.dll"),
    ("tool", "B1", "c1x.dll"),
    ("tool", "B2", "c2x.dll"),
    ("tool", "Bx", "x.exe"),
    ("tool", "d1", "reportAllClassLayout"),
    ("tool", "d2", "Zi+"),
    ("tool", "MP", "4"),
    ("tool", "experimental:", "module"),
    ("tool", "errorReport:", "send"),
    ("tool", "analyze", ""),
    ("tool", "Tc", "x.c"),
    ("tool", "Tp", "x.cpp"),
    ("tool", "TP", ""),
    ("tool", "D", "_CRT_SECURE_NO_WARNINGS"),
    ("tool", "U", "NDEBUG"),
    ("tool", "GL", ""),
    ("tool", "MD", ""),
    ("tool", "LD", ""),
    ("tool", "O1", ""),
    ("tool", "Ox", ""),
    ("tool", "std:", "c11"),
    ("tool", "W", "4"),
    ("tool", "wd", "4996"),
    ("tool", "Brepro-", ""),
    ("tool", "GS", ""),
];

/// Refused linker option families.
const REFUSED_LINKER: &[(&str, &str, &str)] = &[
    // Outputs, maps, PDBs, import libraries, .def files.
    ("output", "OUT:", "x.dll"),
    ("output", "MAP:", "x.map"),
    ("output", "MAP:", "{stem}.map"),
    ("output", "PDB:", "x.pdb"),
    ("output", "PDB:", "..\\{stem}.pdb"),
    ("output", "PDBSTRIPPED:", "x.pdb"),
    ("output", "PDBALTPATH:", "x.pdb"),
    ("output", "IMPLIB:", "x.lib"),
    ("output", "DEF:", "x.def"),
    ("output", "ILK:", "x.ilk"),
    ("output", "PGD:", "x.pgd"),
    ("output", "MANIFEST", ""),
    ("output", "MANIFESTFILE:", "x.manifest"),
    ("output", "MANIFESTUAC", ""),
    ("output", "WINMD", ""),
    ("output", "WINMDFILE:", "x.winmd"),
    ("output", "TLBOUT:", "x.tlb"),
    ("output", "IDLOUT:", "x.idl"),
    ("output", "LTCGOUT:", "x.iobj"),
    ("output", "MAPINFO:", "EXPORTS"),
    ("output", "DEBUG", ""),
    ("output", "DEBUG:", "FASTLINK"),
    ("output", "DEBUG:", "NONE"),
    ("output", "IMPLIB", ""),
    // Library search paths and inputs chosen by option.
    ("search", "LIBPATH:", "dir"),
    ("search", "DEFAULTLIB:", "kernel32.lib"),
    ("search", "NODEFAULTLIB:", "ucrt.lib"),
    ("search", "WHOLEARCHIVE:", "x.lib"),
    ("search", "INCLUDE:", "sym"),
    ("search", "ALTERNATENAME:", "a=b"),
    ("search", "NATVIS:", "x.natvis"),
    ("search", "SOURCELINK:", "x.json"),
    ("search", "ORDER:", "@x.txt"),
    ("search", "DELAYLOAD:", "x.dll"),
    ("search", "KEYFILE:", "x.snk"),
    ("search", "STUB:", "x.exe"),
    // Tool and image behaviour.
    ("tool", "LTCG", ""),
    ("tool", "ENTRY:", "f"),
    ("tool", "EXPORT:", "f"),
    ("tool", "BASE:", "0x10000000"),
    ("tool", "FIXED", ""),
    ("tool", "DYNAMICBASE:", "NO"),
    ("tool", "OPT:", "ICF"),
    ("tool", "OPT:", "NOREF"),
    ("tool", "MACHINE:", "X86"),
    ("tool", "INCREMENTAL", ""),
    ("tool", "ERRORREPORT:", "SEND"),
    ("tool", "VERBOSE", ""),
    ("tool", "TIME", ""),
    ("tool", "GENPROFILE", ""),
    ("tool", "USEPROFILE", ""),
    ("tool", "MERGE:", ".rdata=.text"),
    ("tool", "SECTION:", ".text,RWE"),
    ("tool", "NOENTRY:", "f"),
];

/// Elements that are not options: inputs a recipe must never add, and
/// look-alikes of allowed elements.
const REFUSED_ELEMENTS: &[&str] = &[
    "kernel32.lib",
    "nosuch.lib",
    "UCRT.LIB",
    "Ucrt.lib",
    "ucrt.lib ",
    " ucrt.lib",
    "..\\ucrt.lib",
    "../ucrt.lib",
    "C:\\x\\ucrt.lib",
    "C:/x/vcruntime.lib",
    "\\\\host\\share\\ucrt.lib",
    "x.obj",
    "..\\..\\x.obj",
    "x.def",
    "x.res",
    "x.exp",
    "x.c",
    "\"/c\"",
    " ",
    "/",
    "-",
    "\u{ff0f}c",
    "/\u{ff24}LL",
    "/DLL\u{a0}",
    "%LIB%",
    "$(LIB)",
];

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

/// A directory under the cargo target's temporary directory, removed on
/// drop.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "aletheia-corpus-recipe-flags-{name}-{}",
            std::process::id()
        ));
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

/// A fake MSVC and Windows SDK layout (tools and libraries are short text
/// files); no tool is run.
fn fake_toolchain(temp: &Temp) -> MsvcToolchain {
    let msvc = "VC/Tools/MSVC/14.44.35207";
    for tool in ["cl.exe", "link.exe", "c1.dll", "c2.dll"] {
        temp.write(&format!("{msvc}/bin/Hostx64/x64/{tool}"), tool.as_bytes());
    }
    temp.dir(&format!("{msvc}/include"));
    temp.write(&format!("{msvc}/lib/x64/vcruntime.lib"), b"vcruntime");
    for dir in ["ucrt", "shared", "um"] {
        temp.dir(&format!("Kits/Include/10.0.26100.0/{dir}"));
    }
    temp.dir("Kits/Lib/10.0.26100.0/um/x64");
    temp.write("Kits/Lib/10.0.26100.0/ucrt/x64/ucrt.lib", b"ucrt");
    MsvcToolchain::from_layout(
        &temp.0.join(msvc).join("bin/Hostx64/x64/cl.exe"),
        &temp.0.join("Kits"),
    )
    .unwrap()
}

/// `path` relative to `base` with `/` separators, so the rendering is the
/// same on every machine and in every temporary directory.
fn relative(path: &Path, base: &Path) -> String {
    let base = msvc::plain_path(base);
    path.strip_prefix(&base)
        .unwrap_or_else(|_| panic!("{} is not under {}", path.display(), base.display()))
        .to_string_lossy()
        .replace('\\', "/")
}

/// Every `-ord` variant plans; the planned compiler and link lines are the
/// recipe's lists unchanged (plus `/I` per header directory, `{stem}`
/// expanded, libraries taken out and resolved). Prints the rendered lines
/// and their SHA-256 (run with `--nocapture` to compare two driver
/// versions).
#[test]
fn every_ordinary_variant_plans_the_recipe_lines() {
    let temp = Temp::new("plans");
    let toolchain = fake_toolchain(&temp);
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let mut rendered = String::new();
    let mut planned = 0;
    for variant in corpus.variants(&Filter::default()) {
        if !variant.id.recipe().ends_with("-ord") {
            continue;
        }
        let plan = msvc::plan(&corpus, &variant.id, &toolchain)
            .unwrap_or_else(|error| panic!("{}: {error}", variant.id));
        planned += 1;
        let recipe = corpus.recipe(variant.id.recipe()).unwrap();

        let mut expected_cl = recipe.toolchain.flags.clone();
        expected_cl.extend(
            plan.header_dirs
                .iter()
                .map(|d| format!("/I{}", d.display())),
        );
        assert_eq!(plan.compiler_flags, expected_cl, "{}", variant.id);
        let recipe_link = recipe.link_flags.as_ref().unwrap();
        let expected_link: Vec<String> = recipe_link
            .iter()
            .filter(|flag| !flag.ends_with(".lib"))
            .map(|flag| flag.replace("{stem}", &plan.stem))
            .collect();
        assert_eq!(plan.link_flags, expected_link, "{}", variant.id);
        assert_eq!(plan.library_names, ["vcruntime.lib", "ucrt.lib"]);

        let _ = writeln!(rendered, "# {}", variant.id);
        for (source, object) in plan.sources.iter().zip(&plan.objects) {
            let _ = write!(rendered, "cl");
            for flag in &plan.compiler_flags {
                match flag.strip_prefix("/I") {
                    Some(dir) => {
                        let _ = write!(rendered, " /I<repo>/{}", relative(Path::new(dir), &root));
                    }
                    None => {
                        let _ = write!(rendered, " {flag}");
                    }
                }
            }
            let _ = writeln!(rendered, " /Fo{object} <repo>/{}", relative(source, &root));
        }
        let _ = write!(rendered, "link");
        for flag in &plan.link_flags {
            let _ = write!(rendered, " {flag}");
        }
        let _ = write!(rendered, " /OUT:{}.dll", plan.stem);
        for object in &plan.objects {
            let _ = write!(rendered, " {object}");
        }
        for library in &plan.libraries {
            let _ = write!(rendered, " <tools>/{}", relative(library, &temp.0));
        }
        let _ = writeln!(rendered);
    }
    assert_eq!(planned, 38);
    println!("{rendered}");
    println!(
        "PLANNED {planned} variants, command lines sha256 {}",
        sha256_hex(rendered.as_bytes())
    );
}

/// The driver's allow-lists equal the independent lists above, and those
/// equal the options the four checked-in MSVC recipe files use (compiler
/// flags of all four; link flags of the `-ord` recipes, which contain the
/// link line the older recipes give in their notes). An extra entry in
/// either driver list fails here.
#[test]
fn the_allowlists_are_exactly_the_recipe_files_options() {
    assert_eq!(COMPILER_FLAG_ALLOWLIST, COMPILER);
    assert_eq!(LINKER_FLAG_ALLOWLIST, LINKER);
    for library in ORDINARY_LIBRARIES {
        assert!(LINKER.contains(&library), "{library}");
    }

    let corpus = Corpus::load(repo_root()).unwrap();
    let mut compiler = BTreeSet::new();
    let mut linker = BTreeSet::new();
    for id in ["msvc-od", "msvc-o2", "msvc-od-ord", "msvc-o2-ord"] {
        let recipe = corpus.recipe(id).unwrap();
        compiler.extend(recipe.toolchain.flags.iter().cloned());
        match &recipe.link_flags {
            Some(flags) => linker.extend(flags.iter().cloned()),
            None => {
                // "Link: /DLL ... /MAP," in the notes of the older recipes.
                let notes = recipe.notes.as_deref().unwrap();
                let line = &notes[notes.find("Link: ").unwrap() + "Link: ".len()..];
                let line = &line[..line.find(',').unwrap()];
                let described: Vec<&str> = line.split_whitespace().collect();
                assert!(described.len() >= 8, "{id}: {described:?}");
                for flag in described {
                    assert!(LINKER.contains(&flag), "{id}: {flag}");
                }
            }
        }
    }
    let sorted = |list: &[&str]| -> BTreeSet<String> {
        list.iter().map(|flag| (*flag).to_owned()).collect()
    };
    assert_eq!(compiler, sorted(COMPILER));
    assert_eq!(linker, sorted(LINKER));
    // Every checked-in MSVC recipe with link flags passes the check.
    for id in ["msvc-od-ord", "msvc-o2-ord"] {
        msvc::check_recipe(corpus.recipe(id).unwrap()).unwrap();
    }
}

#[test]
fn each_allowed_option_is_accepted_alone_and_all_together() {
    for flag in COMPILER {
        msvc::check_recipe(&recipe(&[*flag], &["/DLL"]))
            .unwrap_or_else(|error| panic!("{flag}: {error}"));
    }
    for flag in LINKER {
        msvc::check_recipe(&recipe(&["/c"], &[*flag]))
            .unwrap_or_else(|error| panic!("{flag}: {error}"));
    }
    let full = recipe(COMPILER, LINKER);
    assert_eq!(msvc::check_recipe(&full).unwrap(), LINKER);
    msvc::check_recipe(&recipe(&[], &[])).unwrap();
}

#[test]
fn every_refused_family_is_refused_in_every_spelling() {
    let mut checked = 0;
    let mut families = BTreeSet::new();
    for (tool, table) in [("cl", REFUSED_COMPILER), ("link", REFUSED_LINKER)] {
        for (family, name, value) in table {
            families.insert(format!("{tool} {family}"));
            let forms = spellings(name, value);
            assert!(forms.len() >= 4, "{name}");
            let mut refused_here = 0;
            for flag in &forms {
                refused_here += assert_refused_everywhere(flag);
            }
            // Each spelling is refused by at least one tool's list.
            assert!(refused_here >= forms.len(), "{name}: {refused_here}");
            checked += refused_here;
        }
    }
    for element in REFUSED_ELEMENTS {
        assert_eq!(assert_refused_everywhere(element), 2, "{element:?}");
        checked += 2;
    }
    assert_eq!(families.len(), 7, "{families:?}");
    assert!(checked > 1500, "{checked}");
}

/// A separated value is refused at its option, and a value element alone
/// is refused too.
#[test]
fn separated_values_are_refused_at_the_option() {
    for (compiler, linker, named) in [
        (&["/c", "/Fo", "x.obj"][..], &["/DLL"][..], "/Fo"),
        (&["/c", "-I", "dir"], &["/DLL"], "-I"),
        (&["/c", "/external:I", "dir"], &["/DLL"], "/external:I"),
        (
            &["/c", "/sourceDependencies", "x.json"],
            &["/DLL"],
            "/sourceDependencies",
        ),
        (&["/c", "/link", "/OUT:x.dll"], &["/DLL"], "/link"),
        (&["/c", "dir"], &["/DLL"], "dir"),
        (&["/c"], &["/DLL", "/OUT", "x.dll"], "/OUT"),
        (&["/c"], &["/DLL", "-LIBPATH", "dir"], "-LIBPATH"),
        (&["/c"], &["/DLL", "/DEF", "x.def"], "/DEF"),
        (&["/c"], &["/DLL", "x.def"], "x.def"),
    ] {
        assert_eq!(
            refusal(compiler, linker).0,
            named,
            "{compiler:?} {linker:?}"
        );
    }
}

/// Every other spelling of an allowed option is refused: `-`, other case,
/// surrounding space, quotes, an added value or suffix, and the option in
/// the other tool's list.
#[test]
fn only_the_exact_spelling_of_an_allowed_option_passes() {
    let mut checked = 0;
    for flag in COMPILER.iter().chain(LINKER) {
        let mut variants = vec![
            flag.to_ascii_uppercase(),
            flag.to_ascii_lowercase(),
            format!("{flag} "),
            format!(" {flag}"),
            format!("\"{flag}\""),
            format!("{flag}{flag}"),
            format!("{flag}=1"),
            format!("{flag}:x"),
            format!("{flag}-"),
            format!("{flag},"),
        ];
        if let Some(rest) = flag.strip_prefix('/') {
            variants.push(format!("-{rest}"));
            variants.push(format!("//{rest}"));
            variants.push(format!("\\{rest}"));
        } else {
            variants.push(format!("/{flag}"));
            variants.push(format!("-l{flag}"));
        }
        for variant in variants {
            if COMPILER.contains(&variant.as_str()) || LINKER.contains(&variant.as_str()) {
                continue;
            }
            assert_eq!(assert_refused_everywhere(&variant), 2, "{variant:?}");
            checked += 1;
        }
    }
    assert!(checked > 200, "{checked}");
    // An option of one tool is refused in the other tool's list.
    for flag in COMPILER.iter().filter(|flag| !LINKER.contains(flag)) {
        refusal(&["/c"], &[*flag]);
    }
    for flag in LINKER.iter().filter(|flag| !COMPILER.contains(flag)) {
        refusal(&[*flag], &["/DLL"]);
    }
    // /Brepro is the one option both tools take.
    let shared: Vec<&&str> = COMPILER.iter().filter(|f| LINKER.contains(f)).collect();
    assert_eq!(shared, [&"/Brepro"]);
}

#[test]
fn stem_is_the_only_placeholder_and_only_in_the_pdb_name() {
    msvc::check_recipe(&recipe(&["/c"], &["/PDB:{stem}.pdb"])).unwrap();
    for (compiler, linker) in [
        (&["/c", "/Fd{stem}.pdb"][..], &["/DLL"][..]),
        (&["/c", "{stem}"], &["/DLL"]),
        (&["/c", "/PDB:{stem}.pdb"], &["/DLL"]),
        (&["/c"], &["/MAP:{stem}.map"]),
        (&["/c"], &["/OUT:{stem}.dll"]),
        (&["/c"], &["/IMPLIB:{stem}.lib"]),
        (&["/c"], &["/PDB:{STEM}.pdb"]),
        (&["/c"], &["/PDB:{stem}{stem}.pdb"]),
        (&["/c"], &["/PDB:{stem}/../x.pdb"]),
        (&["/c"], &["/PDB:{program}.pdb"]),
        (&["/c"], &["/PDB:{stem}.pdb "]),
        (&["/c"], &["/pdb:{stem}.pdb"]),
        (&["/c"], &["{stem}.lib"]),
    ] {
        let (flag, reason) = refusal(compiler, linker);
        assert!(flag.contains('{'), "{flag}");
        assert_eq!(
            reason, "{stem} is allowed only in /PDB:{stem}.pdb",
            "{flag}"
        );
    }
}

#[test]
fn response_files_are_refused_with_their_own_reason() {
    for element in ["@x.rsp", "@", " @x.rsp", "@..\\x.rsp", "@C:\\x.rsp"] {
        for (compiler, linker) in [(&["/c", element][..], &["/DLL"][..]), (&["/c"], &[element])] {
            let (flag, reason) = refusal(compiler, linker);
            assert_eq!(flag, element);
            assert_eq!(reason, "response files are not allowed", "{element:?}");
        }
    }
    let (_, reason) = refusal(&["/Fo"], &["/DLL"]);
    assert_eq!(reason, "not on the compiler flag allow-list");
    let (_, reason) = refusal(&["/c"], &["/OUT:x.dll"]);
    assert_eq!(reason, "not on the linker flag allow-list");
}

/// An allowed library that the toolchain does not have is still a missing
/// library, not a flag refusal.
#[test]
fn an_allowed_library_missing_from_the_toolchain_is_not_found() {
    let temp = Temp::new("missing-lib");
    let toolchain = fake_toolchain(&temp);
    fs::remove_file(
        temp.0
            .join("VC/Tools/MSVC/14.44.35207/lib/x64/vcruntime.lib"),
    )
    .unwrap();
    let corpus = Corpus::load(repo_root()).unwrap();
    let variant = VariantId::parse("ord_gap_crt@msvc-o2-ord").unwrap();
    let error = msvc::plan(&corpus, &variant, &toolchain).unwrap_err();
    assert_eq!(error.code(), "library_not_found", "{error}");
}
