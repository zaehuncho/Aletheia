//! Proven call outcomes recorded on `ir::Function::call_effects`.
//!
//! The first producer marks direct and indirect calls into named imports that
//! never return (`exit`, `abort`, `ExitProcess`, and peers).
//! `Function::successors` honors `NoReturn`, `Terminator`, and `TailCall` by ending the
//! path, which keeps fallthrough edges out of frame, SSA, and structuring
//! evidence. The seed list is deliberately narrow: an import is marked only
//! when both its library and symbol are recognized, and everything else keeps
//! the ordinary return edge.

use super::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm;
use crate::ir::{self, CallEffect, CallEffectKind, Location, Operation, Target};

/// Runtime and OS libraries whose named exports can carry the seed facts.
fn runtime_library(library: &str) -> bool {
    let library = library.to_ascii_lowercase();
    library.contains("crt")
        || library.contains("vcruntime")
        || matches!(library.as_str(), "kernel32.dll" | "kernelbase.dll")
}

/// Lowercase symbol names that never return to their caller. CRT spellings
/// keep their decoration (`_exit`, `__fastfail`); matching is exact after
/// lowercasing, so lookalike exports in other libraries stay unmarked.
/// `_cexit` and `_c_exit` run the exit-time cleanup and then return to the
/// caller without ending the process, so they are not listed.
const NORETURN_SYMBOLS: &[&str] = &[
    "abort",
    "_abort",
    "exit",
    "_exit",
    "quick_exit",
    "terminate",
    "__terminate",
    "__std_terminate",
    "__fastfail",
    "_purecall",
    "__report_gsfailure",
    "exitprocess",
    "fatalexit",
];

/// Trap instructions the lifter cannot model but whose control flow is
/// known: they never fall through. `int3` padding and `ud2`-class traps
/// end the path without an unresolved edge.
fn trap_terminator(instruction: &ir::Instruction) -> Option<&str> {
    let Operation::Unknown {
        mnemonic,
        direct_target,
    } = &instruction.operation
    else {
        return None;
    };
    let trap = matches!(mnemonic.as_str(), "ud2" | "ud1" | "int3")
        || (mnemonic == "int" && *direct_target == Some(0x29));
    trap.then_some(mnemonic.as_str())
}

fn noreturn_import(library: &str, symbol: &str) -> bool {
    runtime_library(library) && NORETURN_SYMBOLS.contains(&symbol.to_ascii_lowercase().as_str())
}

impl AnalysisSnapshot {
    /// Record `NoReturn` call effects for calls that resolve to named
    /// never-returning imports. Runs after import-thunk folding so thunk
    /// targets already carry their IAT slot evidence.
    pub(super) fn annotate_call_effects(
        &self,
        function: &mut ir::Function,
        instructions: &[disasm::Instruction],
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        if self.pe.machine != 0x8664 || !function.call_effects.is_empty() {
            return Ok(());
        }
        let mut effects: Vec<CallEffect> = function
            .instructions
            .iter()
            .filter_map(|instruction| {
                trap_terminator(instruction).map(|mnemonic| CallEffect {
                    va: instruction.source.va,
                    kind: CallEffectKind::Terminator,
                    evidence: Some(mnemonic.to_owned()),
                })
            })
            .collect();
        let imports = self.named_imports(instructions, cancel)?;
        // With no import slots every lookup below misses, so the loop is a
        // no-op; trap terminators collected above still land in `effects`.
        for instruction in &function.instructions {
            cancel.check()?;
            let slot_va = match instruction.operation {
                Operation::Call {
                    target: Target::Direct { va },
                    ..
                } => imports.thunks.get(&va).map(|&(_, slot_va)| slot_va),
                Operation::Call {
                    target:
                        Target::Indirect {
                            location:
                                Location::Memory {
                                    address,
                                    width: ir::Width::W64,
                                },
                        },
                    ..
                } if address.base.is_none() && address.index.is_none() => {
                    Some(address.displacement)
                }
                _ => None,
            };
            let Some(slot_va) = slot_va else {
                continue;
            };
            let Some(import) = imports.slots.get(&slot_va) else {
                continue;
            };
            if !noreturn_import(&import.library, &import.symbol) {
                continue;
            }
            effects.push(CallEffect {
                va: instruction.source.va,
                kind: CallEffectKind::NoReturn,
                evidence: Some(format!("{}!{}", import.library, import.symbol)),
            });
        }
        if effects.is_empty() {
            return Ok(());
        }
        effects.sort_by_key(|effect| effect.va);
        function.call_effects = effects;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{CallEffectKind, Operation, Target};
    use crate::test_pe_builder::{CODE, Format, Import, PeBuilder};

    #[test]
    fn noreturn_gate_requires_runtime_library_and_known_symbol() {
        assert!(noreturn_import(
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "_exit"
        ));
        assert!(noreturn_import("ucrtbase.dll", "abort"));
        assert!(noreturn_import("KERNEL32.DLL", "ExitProcess"));
        assert!(!noreturn_import("example.dll", "exit"));
        assert!(!noreturn_import("kernel32.dll", "ExitThread"));
        // Both clean up and return to the caller (CRT documentation).
        assert!(!noreturn_import(
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "_cexit"
        ));
        assert!(!noreturn_import("ucrtbase.dll", "_c_exit"));
        assert!(!noreturn_import(
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "malloc"
        ));
    }

    const THUNK_OFFSET: u32 = 16;

    /// `sub rsp,0x28; call <thunk>; mov [rsp+8],rbx; ret` plus an import tail
    /// thunk at `THUNK_OFFSET`. The call's rel32 is fixed at 7 because the
    /// thunk sits 7 bytes past the call's end.
    fn fixture(symbol: &str) -> (crate::analysis::AnalysisSnapshot, u32) {
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let mut code = [0x90; 22];
        code[..15].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0xe8, 0x07, 0x00, 0x00, 0x00, // call thunk (+7)
            0x48, 0x89, 0x5c, 0x24, 0x08, // mov [rsp+8],rbx
            0xc3, // ret
        ]);
        let section = builder.section(".text", &code, CODE);
        let entry = builder.section_rva(section);
        builder.entry(section, 0).import(
            "api-ms-win-crt-runtime-l1-1-0.dll",
            &[Import::Name {
                name: symbol.into(),
                hint: 0,
            }],
        );
        let mut built = builder.build();
        let slot = built.layout.imports[0].slots[0].slot_rva;
        let thunk = entry + THUNK_OFFSET;
        let image_base = built.layout.image_base;
        let displacement = i32::try_from(
            (image_base + u64::from(slot)) as i64 - (image_base + u64::from(thunk) + 6) as i64,
        )
        .unwrap();
        let mut bytes = vec![0xff, 0x25];
        bytes.extend_from_slice(&displacement.to_le_bytes());
        built.patch(thunk, &bytes);
        (
            crate::analysis::AnalysisSnapshot::from_bytes(built.bytes),
            entry,
        )
    }

    #[test]
    fn noreturn_import_call_ends_the_path() {
        let (image, entry) = fixture("_exit");
        let ir = image.lift_ir(u64::from(entry), 32).unwrap();
        let call = ir
            .instructions
            .iter()
            .find(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::Call {
                        target: Target::Direct { .. },
                        ..
                    }
                )
            })
            .expect("direct call to the import thunk");
        let effect = ir
            .call_effect(call.source.va)
            .expect("noreturn call effect recorded");
        assert_eq!(effect.kind, CallEffectKind::NoReturn);
        assert_eq!(
            effect.evidence.as_deref(),
            Some("api-ms-win-crt-runtime-l1-1-0.dll!_exit")
        );
        let successors = ir.successors(call);
        assert!(!successors.unresolved);
        assert_eq!(successors.addresses().count(), 0);
        // The store after the call stays in the listing but is unreachable.
        assert!(ir.instructions.iter().any(|instruction| {
            matches!(
                instruction.operation,
                Operation::Move {
                    destination: crate::ir::Location::Memory { .. },
                    ..
                }
            )
        }));
    }

    #[test]
    fn trap_instructions_end_the_path_without_unresolved_edges() {
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let code = [
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0x0f, 0x0b, // ud2
            0xcc, 0xcc, // int3 padding
            0xcc, // int3
            0xcd, 0x29, // int 29h (__fastfail)
            0xc3, // ret (unreachable)
        ];
        let section = builder.section(".text", &code, CODE);
        let entry = builder.section_rva(section);
        builder.entry(section, 0);
        let built = builder.build();
        let image = crate::analysis::AnalysisSnapshot::from_bytes(built.bytes);
        let ir = image.lift_ir(u64::from(entry), 32).unwrap();
        let base = built.layout.image_base + u64::from(entry);
        for (offset, mnemonic) in [
            (4, "ud2"),
            (6, "int3"),
            (7, "int3"),
            (8, "int3"),
            (9, "int"),
        ] {
            let va = base + offset as u64;
            let instruction = ir
                .instructions
                .iter()
                .find(|instruction| instruction.source.va == va)
                .unwrap_or_else(|| panic!("{mnemonic} at {va:#x}"));
            let effect = ir
                .call_effect(va)
                .unwrap_or_else(|| panic!("{mnemonic} terminator effect"));
            assert_eq!(effect.kind, CallEffectKind::Terminator);
            let successors = ir.successors(instruction);
            assert!(!successors.unresolved);
            assert_eq!(successors.addresses().count(), 0);
        }
    }

    #[test]
    fn returning_import_call_keeps_the_return_edge() {
        let (image, entry) = fixture("malloc");
        let ir = image.lift_ir(u64::from(entry), 32).unwrap();
        assert!(ir.call_effects.is_empty());
        let call = ir
            .instructions
            .iter()
            .find(|instruction| matches!(instruction.operation, Operation::Call { .. }))
            .expect("direct call to the import thunk");
        let Operation::Call { return_va, .. } = call.operation else {
            unreachable!()
        };
        assert!(
            ir.successors(call)
                .addresses()
                .any(|target| target == return_va)
        );
    }
}
