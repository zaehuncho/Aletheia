use super::*;
use aletheia_core::cancellation::Cancellation;

#[test]
#[ignore = "requires the MSVC x64 compiler, linker, and Windows Python"]
fn win64_c_preview_recovers_ordered_selection_and_wrapping_absolute_value() {
    const CASES: &[(&str, Width, &str, &str)] = &[
        ("signed_min_32", Width::W32, "minimum", "signed_order"),
        ("signed_max_32", Width::W32, "maximum", "signed_order"),
        ("unsigned_min_64", Width::W64, "minimum", "unsigned_order"),
        ("unsigned_max_64", Width::W64, "maximum", "unsigned_order"),
        (
            "abs_32",
            Width::W32,
            "absolute_value",
            "twos_complement_abs",
        ),
        (
            "abs_64",
            Width::W64,
            "absolute_value",
            "twos_complement_abs",
        ),
    ];
    const REFERENCE: &str = r#"
import ctypes, json, sys
dll, name, width, arity, inputs = sys.argv[1:]
func = getattr(ctypes.WinDLL(dll), name)
integer = getattr(ctypes, 'c_uint' + width)
func.argtypes = (integer,) * int(arity)
func.restype = integer
print(json.dumps([func(*values[:int(arity)]) for values in json.loads(inputs)]))
"#;
    let cl = msvc_x64_cl();
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_ordered_selection.c");
    let native = build(&cl, &source, &new_scratch(), "/O2");
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());

    for &(name, width, rule, proof) in CASES {
        let absolute = rule == "absolute_value";
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap();
        let rva = u64::from(entry.target_rva);
        let ir = snapshot.lift_ir(rva, 32).unwrap();
        let view = render_native(&snapshot, rva, 32, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        let ast = view.ast.as_ref().unwrap();
        assert!(ast::check::validate(ast, Some(&ir)).is_empty(), "{name}");
        let matches = ast
            .exprs
            .iter()
            .filter(|expr| {
                matches!(&expr.kind,
                    ast::ExprKind::Idiom {
                        rule: idiom, proof: ast::Proof::ClosedForm { rule: proven }, ..
                    } if idiom == rule && proven == proof
                )
            })
            .count();
        assert_eq!(matches, 1, "{name}\n{}", view.source);

        let mask = width.mask();
        let sign = 1u64 << (width.bits() - 1);
        let boundary = [0, 1, 2, sign - 1, sign, sign + 1, mask - 1, mask];
        let mut inputs: Vec<_> = if absolute {
            boundary.into_iter().map(|x| [x, 0]).collect()
        } else {
            boundary
                .into_iter()
                .flat_map(|x| boundary.into_iter().map(move |y| [x, y]))
                .collect()
        };
        inputs.extend((0..80u64).map(|seed| {
            let a = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let b = seed.wrapping_mul(0xd6e8_feb8_6659_fd93);
            [a & mask, b & mask]
        }));
        let invoke = |path: &Path, function: &str| -> Vec<u64> {
            let output = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", REFERENCE])
                    .arg(path)
                    .arg(function)
                    .arg(width.bits().to_string())
                    .arg(if absolute { "1" } else { "2" })
                    .arg(serde_json::to_string(&inputs).unwrap()),
            );
            serde_json::from_slice(&output.stdout).unwrap()
        };
        let expected = invoke(&native, name);
        assert_eq!(expected.len(), inputs.len());
        for (&[a, b], &result) in inputs.iter().zip(&expected) {
            if absolute && a == sign {
                assert_eq!(result, sign);
            }
            let state = || {
                let mut machine = Machine::default();
                machine.set_register(Gpr::Rcx, a);
                machine.set_register(Gpr::Rdx, b);
                machine.set_register(Gpr::Rsp, 0x4000);
                machine
                    .map_memory(0x4000, 0x8000_u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
            };
            let evaluated = compare_leaf(&view, &ir, 32, state).unwrap();
            assert_eq!(
                evaluated.machine.register(Gpr::Rax) & mask,
                result,
                "{name} {a:#x} {b:#x}"
            );
        }
        let source = new_scratch().join("ordered_selection.c");
        fs::write(
            &source,
            format!("typedef unsigned int uint32_t;\ntypedef int int32_t;\ntypedef unsigned __int64 uint64_t;\ntypedef __int64 int64_t;\n__declspec(dllexport) {}", view.source),
        )
        .unwrap();
        for optimization in ["/Od", "/O2"] {
            let rebuilt = build(&cl, &source, &new_scratch(), optimization);
            assert_eq!(
                invoke(&rebuilt, &ast.signature.name),
                expected,
                "{name} at {optimization}"
            );
        }
        println!(
            "{name}: {} native, AST-to-IR, and recompiled comparisons at each level",
            inputs.len()
        );
    }
}
