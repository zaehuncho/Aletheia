#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::{
    analysis::AnalysisSnapshot,
    boilerplate::{self, Role, ScaffoldingRole},
    cancellation::Cancellation,
    decompile::{Renderer, ast, render::Dialect},
    ir::{
        Gpr, Location, Operation, RegisterPart, Target, Value, frame::UnwindReport,
        simplify::Options,
    },
};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn sdk_libraries() -> Option<PathBuf> {
    let root = env::var_os("WindowsSdkDir")
        .map(PathBuf::from)
        .or_else(|| {
            let program_files = env::var_os("ProgramFiles(x86)")?;
            Some(PathBuf::from(program_files).join("Windows Kits/10"))
        })?;
    let libraries = root.join("Lib");
    fs::read_dir(libraries)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.join("um/x64/kernel32.lib").is_file() && path.join("ucrt/x64/ucrt.lib").is_file()
        })
        .max()
}

fn build(cl: &Path, sdk: &Path, out: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/boilerplate.c");
    let executable = out.join("boilerplate.exe");
    let toolset = cl
        .ancestors()
        .nth(4)
        .expect("MSVC toolset root")
        .join("lib/x64");
    let mut cmd = Command::new(cl);
    // This fixture needs the executable's real CRT entry and loader-set CFG metadata.
    cmd.current_dir(out)
        .env_remove("CL")
        .env_remove("_CL_")
        .env_remove("LINK")
        .env_remove("_LINK_")
        .args(["/nologo", "/O2", "/GS", "/guard:cf", "/MD", "/Z7"])
        .arg(source)
        .args([
            "/link",
            "/nologo",
            "/debug:full",
            "/incremental:no",
            "/guard:cf",
            "/subsystem:console",
            "/out:boilerplate.exe",
            "/pdb:boilerplate.pdb",
        ]);
    for path in [toolset, sdk.join("ucrt/x64"), sdk.join("um/x64")] {
        cmd.arg(format!("/LIBPATH:{}", path.display()));
    }
    let output = cmd.output().expect("start MSVC C compiler");
    assert!(
        output.status.success(),
        "MSVC fixture: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    executable
}

#[test]
#[ignore = "requires MSVC x64 and a Windows SDK with UCRT libraries"]
fn guarded_crt_roles_match_msvc_pdb_publics() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(sdk) = corpus::require_found(
        "Windows SDK x64 UCRT and kernel import libraries",
        sdk_libraries(),
    ) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let executable = build(&cl, &sdk, scratch.path());
    let raw = fs::read(&executable).unwrap();
    let pdb = fs::read(executable.with_extension("pdb")).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    let report = boilerplate::recognize(&snapshot, &raw, Cancellation::NEVER).unwrap();
    let publics = snapshot
        .pdb_public_symbols(&pdb, Cancellation::NEVER)
        .unwrap();
    let public_rvas = |name| {
        publics
            .functions
            .iter()
            .filter(|function| function.symbols.iter().any(|symbol| symbol.name == name))
            .map(|function| function.rva)
            .collect::<Vec<_>>()
    };
    let expected = [
        (Role::StackProbe, "__chkstk"),
        (Role::StackCookieCheck, "__security_check_cookie"),
        (Role::StackCookieInit, "__security_init_cookie"),
        (Role::CfgCheckNop, "_guard_check_icall_nop"),
        (Role::CfgDispatchNop, "_guard_dispatch_icall_nop"),
        (Role::CSpecificHandler, "__C_specific_handler"),
    ];
    for (role, name) in expected {
        let rvas = public_rvas(name);
        eprintln!("{role:?} {name} PDB {rvas:x?}");
        assert!(!rvas.is_empty(), "missing PDB public {name}");
        assert!(
            report.anchors.iter().any(|anchor| {
                anchor.role == role && rvas.contains(&anchor.rva) && !anchor.evidence.is_empty()
            }),
            "{name} anchors {:?}, warnings {:?}",
            report
                .anchors
                .iter()
                .map(|anchor| (anchor.role, anchor.rva))
                .collect::<Vec<_>>(),
            report.warnings,
        );
    }
    if cl.ancestors().nth(4).and_then(Path::file_name) == Some("14.44.35207".as_ref()) {
        let [probe_rva] = public_rvas("__chkstk")[..] else {
            panic!("expected one stack-probe helper");
        };
        let [cookie_rva] = public_rvas("__security_check_cookie")[..] else {
            panic!("expected one stack-cookie helper");
        };
        let target = snapshot.pe.image_base + u64::from(probe_rva);
        let cookie_target = snapshot.pe.image_base + u64::from(cookie_rva);
        for (name, size, buffer_size) in [("large_one", 8248, 8192), ("large_two", 12344, 12288)] {
            let [rva] = public_rvas(name)[..] else {
                panic!("expected one PDB location for {name}");
            };
            let recovered = snapshot.analyze_ir(u64::from(rva), 64).unwrap();
            let probe = recovered
                .frame
                .stack_probe
                .expect("confirmed file-backed stack probe");
            assert_eq!(probe.size, size, "{name}");
            assert_eq!(probe.target_va, target, "{name}");
            assert!(
                !recovered.frame.partial,
                "{name}: {:?}",
                recovered.frame.warnings
            );
            assert!(
                matches!(recovered.frame.unwind, UnwindReport::Matched { .. }),
                "{name}"
            );
            assert_eq!(probe.call, recovered.ir.instructions[1].source);
            assert_eq!(probe.adjustment, recovered.ir.instructions[2].source);
            assert!(matches!(
                recovered.ir.instructions[1].operation,
                Operation::Call { .. }
            ));
            assert!(matches!(
                recovered.ir.instructions[2].operation,
                Operation::Update {
                    source: Value::Read { location: Location::Register { register } },
                    ..
                } if register.parent == Gpr::Rax && register.part == RegisterPart::Full64
            ));
            let [site] = recovered.frame.call_sites.as_slice() else {
                panic!(
                    "expected the buffer consumer for {name}: {:?}",
                    recovered.frame.call_sites
                );
            };
            assert!(site.closed_integer_leaf, "{name}");
            assert!(site.arguments[0].relocatable_pointer, "{name}");
            assert!(site.arguments[0].writes_before_read, "{name}");
            assert_eq!(
                site.arguments[0].minimum_object_size,
                Some(buffer_size),
                "{name}"
            );
            assert!(
                site.pointer_memory
                    .is_some_and(|memory| memory.reads && memory.writes)
            );
            let ir = &recovered.ir;
            let instructions = &ir.instructions;
            let check = instructions.len() - 3;
            assert!(matches!(instructions[check].operation,
                Operation::Call { target: Target::Direct { va }, .. } if va == cookie_target));
            let present = |snapshot: &AnalysisSnapshot, renderer| {
                snapshot
                    .decompile_with_renderer(
                        u64::from(rva),
                        64,
                        Options::default(),
                        renderer,
                        Cancellation::NEVER,
                    )
                    .unwrap()
            };
            let preview = present(&snapshot, Renderer::C);
            assert_eq!(
                preview.dialect,
                Some(Dialect::C),
                "{name}: {}",
                preview.source
            );
            let c_ast = preview.ast.as_ref().unwrap();
            assert!(ast::check::validate(c_ast, Some(ir)).is_empty(), "{name}");
            assert!(
                preview.source.contains(&format!("[{buffer_size}]")),
                "{name}: {}",
                preview.source
            );
            assert!(
                preview.source.contains("return "),
                "{name}: {}",
                preview.source
            );
            for instruction in instructions[3..6]
                .iter()
                .chain(&instructions[check - 2..=check])
            {
                assert!(
                    c_ast.elided.iter().any(|elided| {
                        elided.va == instruction.source.va
                            && elided.reason == ast::ElisionReason::Scaffolding
                    }),
                    "{name}: {:?}",
                    instruction.source
                );
            }
            let evidence = present(&snapshot, Renderer::Ast);
            assert_eq!(evidence.dialect, Some(Dialect::Evidence));
            assert!(evidence.ast.as_ref().unwrap().exprs.iter().any(|expr| matches!(&expr.kind,
                ast::ExprKind::Intrinsic { native: Some(ast::NativeIntrinsic::Call { source, .. }), .. }
                if *source == instructions[check].source
            )));
            let section = snapshot
                .pe
                .sections
                .iter()
                .find(|section| {
                    section.vaddr <= cookie_rva && cookie_rva - section.vaddr < section.raw_size
                })
                .unwrap();
            let helper_file = (section.raw_ptr + cookie_rva - section.vaddr) as usize;
            let mut mismatched_cookie = raw.clone();
            // The comparison refers to a different image address in this static negative case.
            mismatched_cookie[helper_file + 3] ^= 1;
            let changed = AnalysisSnapshot::from_bytes(mismatched_cookie);
            assert_eq!(
                present(&changed, Renderer::C).dialect,
                Some(Dialect::Evidence),
                "{name}"
            );
            let mut without_unwind = AnalysisSnapshot::from_bytes(raw.clone());
            without_unwind.x64_function_table = Default::default();
            let declined = without_unwind.analyze_ir(u64::from(rva), 64).unwrap();
            assert!(declined.frame.stack_probe.is_none(), "{name}");
        }
        let [dynamic] = public_rvas("consume_variable")[..] else {
            panic!("expected one PDB location for consume_variable");
        };
        let dynamic = snapshot.analyze_ir(u64::from(dynamic), 64).unwrap();
        let [site] = dynamic.frame.call_sites.as_slice() else {
            panic!("expected a dynamic call to the same buffer consumer");
        };
        assert!(!site.closed_integer_leaf);
        assert!(site.pointer_memory.is_none());

        let [probe_only] = public_rvas("probe_only")[..] else {
            panic!("expected one PDB location for probe_only");
        };
        let rva = u64::from(probe_only);
        let ir = snapshot.lift_ir(rva, 64).unwrap();
        let view = |renderer| {
            snapshot
                .decompile_with_renderer(rva, 64, Options::default(), renderer, Cancellation::NEVER)
                .unwrap()
        };
        let preview = view(Renderer::C);
        assert_eq!(preview.dialect, Some(Dialect::C), "{}", preview.source);
        let c_ast = preview.ast.as_ref().unwrap();
        assert!(ast::check::validate(c_ast, Some(&ir)).is_empty());
        assert!(c_ast.elided.iter().any(|elided| {
            elided.va == ir.instructions[1].source.va
                && elided.reason == ast::ElisionReason::Scaffolding
        }));
        assert!(c_ast.exprs.iter().any(|expr| matches!(&expr.kind,
            ast::ExprKind::Intrinsic { native: Some(ast::NativeIntrinsic::Call { source, .. }), .. }
            if *source == ir.instructions[1].source
        )));
        assert!(preview.source.contains("return "));
        let evidence = view(Renderer::Ast);
        assert_eq!(evidence.dialect, Some(Dialect::Evidence));
        assert!(evidence.source.contains("call("));
        println!("Probed leaf C:\n{}", preview.source);

        let mut writable_image = AnalysisSnapshot::from_bytes(raw.clone());
        let section = writable_image
            .pe
            .sections
            .iter_mut()
            .find(|section| section.contains_rva(probe_rva))
            .unwrap();
        section.writable = true;
        let declined = writable_image
            .analyze_ir(u64::from(public_rvas("large_one")[0]), 64)
            .unwrap();
        assert!(declined.frame.stack_probe.is_none());
    }
    let gs_handler = public_rvas("__GSHandlerCheck");
    assert!(report.anchors.iter().any(|anchor| {
        matches!(anchor.role, Role::ExceptionHandler | Role::GsHandlerCheck)
            && gs_handler.contains(&anchor.rva)
            && anchor.evidence.len() >= 2
    }));
    for role in [
        ScaffoldingRole::CookieSetup,
        ScaffoldingRole::CookieCheck,
        ScaffoldingRole::CfgDispatchCall,
    ] {
        assert!(
            report.scaffolding.iter().any(|site| site.role == role),
            "missing {role:?}"
        );
    }
    let probes = report
        .scaffolding
        .iter()
        .filter(|site| site.role == ScaffoldingRole::StackProbe)
        .count();
    assert!(probes >= 2);
    let config = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .load_config
        .unwrap();
    for (role, slot) in [
        (Role::CfgCheckSlot, config.guard_check_function_pointer),
        (
            Role::CfgDispatchSlot,
            config.guard_dispatch_function_pointer,
        ),
    ] {
        assert!(report.anchors.iter().any(|anchor| {
            anchor.role == role
                && slot.is_some_and(|slot| slot.slot_rva == anchor.rva && slot.span == anchor.span)
        }));
    }
}
