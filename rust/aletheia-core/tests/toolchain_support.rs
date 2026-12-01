//! Checks of the shared toolchain helpers (suite plan T17-P3 and T17-P6):
//! `test-support/msvc.rs` and the explicit-skip rule in `test-support/corpus.rs`.
//!
//! No test here is `#[ignore]`, so all of them run in a default `cargo test`.
//! Each MSVC build runs wherever the tools for its target (x64, x86, or
//! ARM64) are installed and prints `NOT RUN: <test> needs <tool>` elsewhere,
//! or fails when `ALETHEIA_REQUIRE_TOOLCHAIN` is set. The SDK version choice
//! and the per-target `link` argument lists are checked as pure functions. The `require_*_with` and `require_*_to`
//! tests pass `require` directly; no test sets an environment variable. The
//! `require_*_to` tests read the `NOT RUN` line back from their stream, on a
//! thread they name the way libtest names a test's thread.

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;

/// A tool name no machine has on `PATH`. The `NOT RUN` line the skip test
/// prints names it, so a log reader can tell the line is a self-test.
const MISSING_TOOL: &str = "aletheia-selftest-absent-tool";

#[test]
fn require_tool_with_skips_a_missing_tool_when_not_required() {
    assert_eq!(corpus::require_tool_with(MISSING_TOOL, false), None);
}

#[test]
#[should_panic(expected = "needs aletheia-selftest-absent-tool, and ALETHEIA_REQUIRE_TOOLCHAIN")]
fn require_tool_with_fails_a_missing_tool_when_required() {
    corpus::require_tool_with(MISSING_TOOL, true);
}

#[test]
fn require_found_with_passes_a_located_tool_through_in_both_modes() {
    let tool = PathBuf::from("located/by/another/finder.exe");
    for require in [false, true] {
        assert_eq!(
            corpus::require_found_with("a located tool", Some(tool.clone()), require),
            Some(tool.clone())
        );
    }
}

#[test]
#[should_panic(expected = "needs a located tool, and ALETHEIA_REQUIRE_TOOLCHAIN")]
fn require_found_with_fails_a_missing_located_tool_when_required() {
    corpus::require_found_with("a located tool", None, true);
}

/// Runs `call` on a new thread, named `name` the way libtest names a test's
/// thread, and returns its result with what it wrote to its stream.
fn on_thread(
    name: Option<&str>,
    call: impl FnOnce(&mut Vec<u8>) -> Option<PathBuf> + Send + 'static,
) -> (Option<PathBuf>, String) {
    let mut thread = std::thread::Builder::new();
    if let Some(name) = name {
        thread = thread.name(name.to_owned());
    }
    let (found, written) = thread
        .spawn(move || {
            let mut written = Vec::new();
            (call(&mut written), written)
        })
        .unwrap()
        .join()
        .unwrap();
    (found, String::from_utf8(written).unwrap())
}

#[test]
fn require_tool_to_and_require_found_to_write_the_not_run_line() {
    let (found, written) = on_thread(Some("suite::gated_case"), |out| {
        corpus::require_tool_to(MISSING_TOOL, false, out)
    });
    assert_eq!(found, None);
    assert_eq!(
        written,
        format!("\nNOT RUN: suite::gated_case needs {MISSING_TOOL}\n")
    );

    let (found, written) = on_thread(Some("suite::located_case"), |out| {
        corpus::require_found_to("a located tool", None, false, out)
    });
    assert_eq!(found, None);
    assert_eq!(
        written,
        "\nNOT RUN: suite::located_case needs a located tool\n"
    );

    // Off a named thread the caller's location, in this file, names the test.
    let (found, written) = on_thread(None, |out| {
        corpus::require_found_to("a located tool", None, false, out)
    });
    assert_eq!(found, None);
    let prefix = format!("\nNOT RUN: the test at {}:", file!());
    assert!(
        written.starts_with(&prefix) && written.ends_with(" needs a located tool\n"),
        "{written:?}"
    );
    assert_eq!(written.matches('\n').count(), 2, "{written:?}");
}

#[test]
fn require_found_to_is_silent_for_a_located_tool_in_both_modes() {
    let tool = PathBuf::from("located/by/another/finder.exe");
    for require in [false, true] {
        let mut out = Vec::new();
        assert_eq!(
            corpus::require_found_to("a located tool", Some(tool.clone()), require, &mut out),
            Some(tool.clone())
        );
        assert!(out.is_empty());
    }
}

#[test]
#[should_panic(expected = "needs aletheia-selftest-absent-tool, and ALETHEIA_REQUIRE_TOOLCHAIN")]
fn require_tool_to_fails_a_missing_tool_when_required() {
    corpus::require_tool_to(MISSING_TOOL, true, &mut Vec::new());
}

#[test]
fn report_missing_writes_exactly_one_not_run_line() {
    let mut out = Vec::new();
    let found = corpus::report_missing("suite::case", "demo-tool", None, false, &mut out);
    assert_eq!(found, None);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "NOT RUN: suite::case needs demo-tool\n"
    );
}

#[test]
fn report_missing_is_silent_for_a_found_tool_in_both_modes() {
    let tool = PathBuf::from("demo-tool.exe");
    for require in [false, true] {
        let mut out = Vec::new();
        let found = corpus::report_missing(
            "suite::case",
            "demo-tool",
            Some(tool.clone()),
            require,
            &mut out,
        );
        assert_eq!(found, Some(tool.clone()));
        assert!(out.is_empty());
    }
}

#[test]
fn not_run_lines_name_the_running_test() {
    // libtest names each test's thread after the test, unless it runs the
    // test on the main thread (then the caller location stands in).
    let name = corpus::current_test(std::panic::Location::caller());
    assert!(
        name.ends_with("not_run_lines_name_the_running_test") || name.starts_with("the test at "),
        "{name}"
    );
}

#[test]
fn require_toolchain_value_fails_closed() {
    for (value, required) in [
        (None, false),
        (Some(""), false),
        (Some(" "), false),
        (Some("0"), false),
        (Some("1"), true),
        (Some("true"), true),
        (Some("yes"), true),
    ] {
        assert_eq!(
            corpus::require_from_env(value.map(OsStr::new)),
            required,
            "{value:?}"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let unpaired = std::ffi::OsString::from_wide(&[0xD800]);
        assert!(corpus::require_from_env(Some(&unpaired)));
    }
}

#[test]
fn pathext_parsing_is_bounded_and_lower_case() {
    assert_eq!(
        corpus::parse_extensions(".COM;.EXE; .Bat ;;exe;.;.CMD"),
        [".com", ".exe", ".bat", ".cmd"]
    );
    let long = ".X;".repeat(corpus::MAX_EXTENSIONS * 2);
    assert_eq!(
        corpus::parse_extensions(&long).len(),
        corpus::MAX_EXTENSIONS
    );
}

#[test]
fn find_tool_in_searches_absolute_directories_in_order() {
    let scratch = msvc::new_scratch();
    let (first, second) = (scratch.join("first"), scratch.join("second"));
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let tool = second.join("demo-tool.exe");
    write_executable(&tool);
    let extensions = [".com".to_owned(), ".exe".to_owned()];

    let dirs = [first.clone(), second.clone()];
    assert_eq!(
        corpus::find_tool_in("demo-tool", &dirs, &extensions),
        Some(tool.clone())
    );
    // A name that already carries a listed extension is tried as is.
    assert_eq!(
        corpus::find_tool_in("demo-tool.exe", &dirs, &extensions),
        Some(tool.clone())
    );
    assert_eq!(corpus::find_tool_in("other-tool", &dirs, &extensions), None);
    // A relative entry is never searched, even when it would resolve.
    let relative = PathBuf::from(".");
    assert!(!relative.is_absolute());
    assert_eq!(
        corpus::find_tool_in("demo-tool", &[relative], &extensions),
        None
    );
    // Without extensions only the exact name is tried.
    assert_eq!(corpus::find_tool_in("demo-tool", &dirs, &[]), None);
    let exact = first.join("demo-tool.exe");
    write_executable(&exact);
    assert_eq!(
        corpus::find_tool_in("demo-tool.exe", &dirs, &[]),
        Some(exact)
    );
}

#[test]
#[should_panic(expected = "must be a bare file name")]
fn find_tool_in_rejects_a_path_as_a_tool_name() {
    corpus::find_tool_in("bin/demo-tool", &[], &[]);
}

#[test]
fn build_helpers_return_none_without_a_toolchain() {
    let scratch = msvc::new_scratch();
    let cl = scratch.join("cl.exe");
    let source = fixture("ir_integer.c");
    assert_eq!(
        msvc::build_fixture(&cl, &source, &scratch, "/Od", false, &[], &[]),
        None
    );
    assert_eq!(
        msvc::build_masm_fixture(
            &cl,
            &fixture("ir_short_circuit.asm"),
            &scratch,
            &["short_and"]
        ),
        None
    );
    // A linker beside a missing compiler is not enough.
    fs::write(scratch.join("link.exe"), b"").unwrap();
    assert_eq!(
        msvc::build_fixture(&cl, &source, &scratch, "/Od", false, &[], &[]),
        None
    );
    let left: Vec<_> = fs::read_dir(&*scratch)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["link.exe"]);
}

#[test]
fn msvc_target_mappings_and_masm_args_are_pure() {
    let cases = [
        (msvc::MsvcTarget::X64, "/MACHINE:X64", "x64", "ml64.exe"),
        (msvc::MsvcTarget::X86, "/MACHINE:X86", "x86", "ml.exe"),
        (
            msvc::MsvcTarget::Arm64,
            "/MACHINE:ARM64",
            "arm64",
            "armasm64.exe",
        ),
    ];
    for (target, machine, lib, assembler) in cases {
        assert_eq!(target.machine_arg(), machine);
        assert_eq!(target.lib_dir(), lib);
        assert_eq!(target.assembler_name(), assembler);
    }

    let object = std::ffi::OsStr::new("out.obj");
    let source = std::ffi::OsStr::new("in.asm");
    assert_eq!(
        msvc::MsvcTarget::X64.masm_assembler_args(object, source),
        ["/nologo", "/c", "/Foout.obj", "in.asm"]
    );
    assert_eq!(
        msvc::MsvcTarget::X86.masm_assembler_args(object, source),
        ["/nologo", "/c", "/Foout.obj", "in.asm"]
    );
    assert_eq!(
        msvc::MsvcTarget::Arm64.masm_assembler_args(object, source),
        ["in.asm", "out.obj"]
    );
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn sdk_version_names_must_be_dotted_numbers() {
    assert_eq!(
        msvc::parse_sdk_version("10.0.26100.0"),
        Some(vec![10, 0, 26100, 0])
    );
    assert_eq!(msvc::parse_sdk_version("10.0"), Some(vec![10, 0]));
    for rejected in [
        "wdf",
        "10",
        "",
        ".",
        "10..0.0",
        "10.0.26100.0.",
        "10.0.26100.0.1",
        "10.0.x.0",
        "10.0.+1.0",
        "10.0.-1.0",
        "10.0.26100 .0",
        "10.0.99999999999.0",
    ] {
        assert_eq!(msvc::parse_sdk_version(rejected), None, "{rejected:?}");
    }
}

#[test]
fn sdk_version_choice_is_numeric_and_skips_non_versions() {
    // String order would pick "wdf", and among the versions "10.0.9200.0".
    let installed = names(&["10.0.22621.0", "10.0.26100.0", "wdf", "10.0.9200.0"]);
    assert_eq!(
        msvc::select_windows_sdk_version(&installed, |_| true).as_deref(),
        Some("10.0.26100.0")
    );
    let mut asked = Vec::new();
    msvc::select_windows_sdk_version(&installed, |name| {
        asked.push(name.to_owned());
        false
    });
    assert_eq!(asked, ["10.0.26100.0", "10.0.22621.0", "10.0.9200.0"]);
    assert_eq!(
        msvc::select_windows_sdk_version(&names(&["wdf"]), |_| true),
        None
    );
    assert_eq!(msvc::select_windows_sdk_version(&[], |_| true), None);
}

#[test]
fn sdk_version_choice_skips_a_newest_version_without_the_target() {
    let installed = names(&["10.0.22621.0", "10.0.26100.0", "wdf"]);
    let choice = msvc::select_windows_sdk_version(&installed, |name| name != "10.0.26100.0");
    assert_eq!(choice.as_deref(), Some("10.0.22621.0"));
    assert_eq!(
        msvc::select_windows_sdk_version(&installed, |name| name == "wdf"),
        None
    );
}

#[test]
fn target_library_dirs_are_empty_for_x64_and_three_otherwise() {
    let msvc_root = PathBuf::from("VC/Tools/MSVC/14.0");
    let sdk = PathBuf::from("Kits/Lib/10.0.26100.0");
    assert!(
        msvc::target_library_dirs(msvc::MsvcTarget::X64, Some(&msvc_root), Some(&sdk)).is_empty()
    );
    for (target, dir) in [
        (msvc::MsvcTarget::X86, "x86"),
        (msvc::MsvcTarget::Arm64, "arm64"),
    ] {
        assert_eq!(
            msvc::target_library_dirs(target, Some(&msvc_root), Some(&sdk)),
            [
                msvc_root.join("lib").join(dir),
                sdk.join("um").join(dir),
                sdk.join("ucrt").join(dir),
            ]
        );
        assert_eq!(
            msvc::target_library_dirs(target, None, Some(&sdk)),
            [sdk.join("um").join(dir), sdk.join("ucrt").join(dir)]
        );
        assert_eq!(
            msvc::target_library_dirs(target, Some(&msvc_root), None),
            [msvc_root.join("lib").join(dir)]
        );
    }
}

#[test]
fn link_args_are_the_original_for_x64_and_add_libpaths_for_x86_and_arm64() {
    let dirs = [
        PathBuf::from("D:/vc/lib/t"),
        PathBuf::from("D:/sdk/um/t"),
        PathBuf::from("D:/sdk/ucrt/t"),
    ];
    let libraries = [
        PathBuf::from("C:/abs/extra.lib"),
        PathBuf::from("kernel32.lib"),
    ];
    // The 219b8b7 command lines, word for word.
    let x64_dll = [
        "/NOLOGO",
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        "/MACHINE:X64",
        "/INCREMENTAL:NO",
        "/NOIMPLIB",
        "/OUT:f.dll",
        "f.obj",
        "C:/abs/extra.lib",
        "kernel32.lib",
        "/DEBUG:FULL",
        "/PDB:f.pdb",
    ];
    // X64 ignores any directories it is handed.
    assert_eq!(
        msvc::dll_link_args(
            msvc::MsvcTarget::X64,
            "f.dll",
            "f.obj",
            &dirs,
            &libraries,
            Some("f.pdb")
        ),
        x64_dll
    );
    assert_eq!(
        msvc::dll_link_args(msvc::MsvcTarget::X64, "f.dll", "f.obj", &dirs, &[], None),
        x64_dll[..9]
    );
    assert_eq!(
        msvc::masm_link_args(msvc::MsvcTarget::X64, "m.dll", "m.obj", &dirs, &["a", "b"]),
        [
            "/NOLOGO",
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/MACHINE:X64",
            "/INCREMENTAL:NO",
            "/NOIMPLIB",
            "/OUT:m.dll",
            "/EXPORT:a",
            "/EXPORT:b",
            "m.obj",
        ]
    );

    for (target, machine) in [
        (msvc::MsvcTarget::X86, "/MACHINE:X86"),
        (msvc::MsvcTarget::Arm64, "/MACHINE:ARM64"),
    ] {
        assert_eq!(
            msvc::dll_link_args(target, "f.dll", "f.obj", &dirs, &libraries, Some("f.pdb")),
            [
                "/NOLOGO",
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                machine,
                "/INCREMENTAL:NO",
                "/NOIMPLIB",
                "/OUT:f.dll",
                "f.obj",
                "/LIBPATH:D:/vc/lib/t",
                "/LIBPATH:D:/sdk/um/t",
                "/LIBPATH:D:/sdk/ucrt/t",
                "C:/abs/extra.lib",
                "kernel32.lib",
                "/DEBUG:FULL",
                "/PDB:f.pdb",
            ]
        );
        assert_eq!(
            msvc::masm_link_args(target, "m.dll", "m.obj", &dirs, &["a"]),
            [
                "/NOLOGO",
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                machine,
                "/INCREMENTAL:NO",
                "/NOIMPLIB",
                "/OUT:m.dll",
                "/LIBPATH:D:/vc/lib/t",
                "/LIBPATH:D:/sdk/um/t",
                "/LIBPATH:D:/sdk/ucrt/t",
                "/EXPORT:a",
                "m.obj",
            ]
        );
    }
}

#[test]
fn target_aware_builders_return_none_without_a_toolchain_for_every_target() {
    let source = fixture("ir_integer.c");
    let asm = fixture("ir_short_circuit.asm");
    for target in [
        msvc::MsvcTarget::X64,
        msvc::MsvcTarget::X86,
        msvc::MsvcTarget::Arm64,
    ] {
        let scratch = msvc::new_scratch();
        let cl = scratch.join("cl.exe");
        assert_eq!(
            msvc::build_fixture_for(target, &cl, &source, &scratch, "/Od", false, &[], &[]),
            None
        );
        assert_eq!(
            msvc::build_masm_fixture_for(target, &cl, &asm, &scratch, &[]),
            None
        );
    }
}

#[test]
fn scratch_directories_are_removed_unless_kept() {
    let removed = msvc::new_scratch();
    let removed_path = removed.to_path_buf();
    fs::write(removed.join("artifact.obj"), b"object").unwrap();
    assert!(removed_path.is_dir());
    drop(removed);
    assert!(!removed_path.exists());

    let kept = msvc::new_scratch().keep();
    assert!(kept.is_dir());
    fs::remove_dir(&kept).unwrap();
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
fn msvc_x64_builds_ir_integer_at_od() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let source = fixture("ir_integer.c");
    let built = msvc::build_fixture(&cl, &source, &scratch, "/Od", false, &[], &[]);
    let Some(dll) = corpus::require_found(msvc::MSVC_X64_LINK, built) else {
        return;
    };
    assert_eq!(dll, scratch.join("ir_integer.dll"));
    assert!(scratch.join("ir_integer.obj").is_file());
    check_fixture_dll(&dll, 1);
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
fn msvc_x86_builds_ir_integer_at_od() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X86_CL, msvc::msvc_x86_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let source = fixture("ir_integer.c");
    let built = msvc::build_fixture_for(
        msvc::MsvcTarget::X86,
        &cl,
        &source,
        &scratch,
        "/Od",
        false,
        &[],
        &[],
    );
    let Some(dll) = corpus::require_found(msvc::MSVC_X86_LINK, built) else {
        return;
    };
    assert_eq!(dll, scratch.join("ir_integer.dll"));
    assert!(scratch.join("ir_integer.obj").is_file());
    check_fixture_dll_machine(&dll, 1, 0x14c);
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
fn msvc_x64_builds_a_masm_fixture() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let exports = ["short_and", "short_or", "short_memory"];
    let built = msvc::build_masm_fixture(&cl, &fixture("ir_short_circuit.asm"), &scratch, &exports);
    let Some(dll) = corpus::require_found(msvc::MSVC_X64_MASM, built) else {
        return;
    };
    assert_eq!(dll, scratch.join("ir_short_circuit.dll"));
    check_fixture_dll(&dll, exports.len());
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
fn msvc_x86_builds_a_masm_fixture() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X86_CL, msvc::msvc_x86_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let source = scratch.join("x86_tiny.asm");
    fs::write(
        &source,
        b".386\n.model flat\n.code\n_tiny proc\n    ret\n_tiny endp\nend\n",
    )
    .unwrap();
    // On x86, `link` adds the C leading underscore: `/EXPORT:tiny` names `_tiny`.
    let built =
        msvc::build_masm_fixture_for(msvc::MsvcTarget::X86, &cl, &source, &scratch, &["tiny"]);
    let Some(dll) = corpus::require_found(msvc::MSVC_X86_MASM, built) else {
        return;
    };
    assert_eq!(dll, scratch.join("x86_tiny.dll"));
    check_fixture_dll_machine(&dll, 1, 0x14c);
}

/// An x86 DLL that imports `GetTickCount` through `kernel32.lib` given by
/// name only, so `link` must find it on the Windows SDK `um/x86` path.
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
fn msvc_x86_links_kernel32_by_name_from_the_sdk() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X86_CL, msvc::msvc_x86_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let source = scratch.join("x86_ticks.c");
    fs::write(
        &source,
        b"__declspec(dllimport) unsigned long __stdcall GetTickCount(void);\n\
          __declspec(dllexport) unsigned long ticks(void) { return GetTickCount(); }\n",
    )
    .unwrap();
    let built = msvc::build_fixture_for(
        msvc::MsvcTarget::X86,
        &cl,
        &source,
        &scratch,
        "/O2",
        false,
        &[PathBuf::from("kernel32.lib")],
        &[],
    );
    let Some(dll) = corpus::require_found(msvc::MSVC_X86_LINK, built) else {
        return;
    };
    assert_eq!(dll, scratch.join("x86_ticks.dll"));
    let snapshot = aletheia_core::analysis::AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let pe = &snapshot.pe;
    assert!(pe.ok, "{:?}", pe.error);
    assert!(pe.is_dll);
    assert_eq!(pe.machine, 0x14c);
    assert_eq!(pe.entry_rva, 0);
    assert!(
        pe.import_dlls
            .iter()
            .any(|name| name.eq_ignore_ascii_case("kernel32.dll")),
        "{:?}",
        pe.import_dlls
    );
    assert_eq!(pe.import_dlls.len(), 1, "{:?}", pe.import_dlls);
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
fn msvc_arm64_builds_ir_integer_at_od() {
    let Some(cl) = corpus::require_found(msvc::MSVC_ARM64_CL, msvc::msvc_arm64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let built = msvc::build_fixture_for(
        msvc::MsvcTarget::Arm64,
        &cl,
        &fixture("ir_integer.c"),
        &scratch,
        "/Od",
        false,
        &[],
        &[],
    );
    let Some(dll) = corpus::require_found(msvc::MSVC_ARM64_LINK, built) else {
        return;
    };
    assert_eq!(dll, scratch.join("ir_integer.dll"));
    check_fixture_dll_machine(&dll, 1, 0xaa64);
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
fn msvc_arm64_builds_an_armasm64_fixture() {
    let Some(cl) = corpus::require_found(msvc::MSVC_ARM64_CL, msvc::msvc_arm64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let source = scratch.join("arm64_tiny.asm");
    fs::write(
        &source,
        b"    AREA |.text|, CODE, READONLY\n    EXPORT tiny\ntiny PROC\n    ret\n    ENDP\n    END\n",
    )
    .unwrap();
    let built =
        msvc::build_masm_fixture_for(msvc::MsvcTarget::Arm64, &cl, &source, &scratch, &["tiny"]);
    let Some(dll) = corpus::require_found(msvc::MSVC_ARM64_MASM, built) else {
        return;
    };
    assert_eq!(dll, scratch.join("arm64_tiny.dll"));
    check_fixture_dll_machine(&dll, 1, 0xaa64);
}

/// A `/NOENTRY`, `/NODEFAULTLIB` x64 DLL with no imports and `exports`
/// exported functions.
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
fn check_fixture_dll(dll: &std::path::Path, exports: usize) {
    check_fixture_dll_machine(dll, exports, 0x8664);
}

/// A `/NOENTRY`, `/NODEFAULTLIB` DLL with no imports, `exports` exported
/// functions, and PE `machine` (`0x8664` x64, `0x14c` x86-32, `0xaa64` ARM64).
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
fn check_fixture_dll_machine(dll: &std::path::Path, exports: usize, machine: u16) {
    use aletheia_core::analysis::AnalysisSnapshot;
    use aletheia_core::pe::function_catalog::FunctionSource;

    let bytes = fs::read(dll).unwrap();
    assert!(bytes.starts_with(b"MZ"));
    let snapshot = AnalysisSnapshot::from_bytes(bytes);
    let pe = &snapshot.pe;
    assert!(pe.ok, "{:?}", pe.error);
    assert!(pe.is_dll);
    assert_eq!(pe.machine, machine);
    assert_eq!(pe.entry_rva, 0);
    assert!(pe.import_dlls.is_empty(), "{:?}", pe.import_dlls);
    let exported = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .count();
    assert_eq!(exported, exports);
}

fn fixture(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    assert!(path.is_file(), "{}", path.display());
    path
}

fn write_executable(path: &std::path::Path) {
    fs::write(path, b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
