#![cfg(all(target_os = "windows", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::decompile::ast::VarAnchor;
use aletheia_core::ir::types::{FactKind, Scalar, ScalarKind, Shape, Strength, Subject, facts};
use std::{fs, path::Path};

#[test]
#[ignore = "requires the x64 MSVC compiler and linker"]
fn compiled_sign_and_float_evidence_stays_with_its_parameter() {
    use ScalarKind::{Float, Signed, Unsigned};
    use Strength::{Observed, Weak};
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_types_scalars.c");
    for optimization in ["/Od", "/O2"] {
        let output = scratch.path().join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        let Some(dll) = corpus::require_found(
            "x64 MSVC link.exe",
            msvc::build_fixture(&compiler, &fixture, &output, optimization, false, &[], &[]),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
        let exports = snapshot
            .pe_metadata(Cancellation::NEVER)
            .unwrap()
            .exports
            .unwrap();
        let mixed = [
            (1, Signed, 32, Observed),
            (2, Unsigned, 32, Observed),
            (3, Float, 64, Observed),
            (4, Float, 32, Observed),
        ];
        for (name, expected) in [
            ("type_mix", mixed.as_slice()),
            ("type_signed_widen", &[(1, Signed, 8, Observed)]),
            ("type_unsigned_widen", &[(1, Unsigned, 16, Weak)]),
        ] {
            let export = exports
                .entries
                .iter()
                .find(|export| export.names.iter().any(|symbol| symbol.text == name))
                .unwrap();
            let analysis = snapshot
                .analyze_ir(u64::from(export.target_rva), 250)
                .unwrap();
            let report = facts(&analysis.ir, &analysis.frame, Cancellation::NEVER);
            assert!(
                !report.partial,
                "{optimization} {name}: {:?}",
                analysis.frame.warnings
            );
            for &(position, kind, bits, strength) in expected {
                let subject = VarAnchor::Argument { position }.into();
                let wanted = FactKind::Shape {
                    shape: Shape::Scalar {
                        value: Scalar { kind, bits },
                    },
                    strength,
                };
                assert!(
                    report
                        .facts
                        .iter()
                        .any(|fact| fact.subject == subject && fact.kind == wanted),
                    "{optimization} {name}: missing argument {position} {wanted:?}\n{:#?}",
                    report.facts
                );
            }
            if name == "type_mix" {
                assert!(
                    report
                        .facts
                        .iter()
                        .any(|fact| fact.subject == Subject::Return
                            && fact.kind
                                == FactKind::Shape {
                                    shape: Shape::Scalar {
                                        value: Scalar {
                                            kind: Float,
                                            bits: 64
                                        }
                                    },
                                    strength: Observed,
                                })
                );
            }
            eprintln!(
                "{optimization} {name}: {} parameters checked",
                expected.len()
            );
        }
    }
}
