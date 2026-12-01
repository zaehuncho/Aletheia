//! Keep proved Win64 import thunks outside the caller's lifted body.

use super::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{self, Operation, Source, Target};
use std::collections::{BTreeMap, BTreeSet};

struct Thunk {
    source: Source,
    slot_rva: u32,
    target: Target,
}

impl AnalysisSnapshot {
    pub(super) fn lift_import_tails(
        &self,
        function: &mut ir::Function,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        if self.pe.machine != 0x8664 || function.seh.is_some() || function.cxx_eh.is_some() {
            return Ok(());
        }
        let mut thunks = BTreeMap::new();
        for inst in &function.instructions {
            cancel.check()?;
            let Operation::Jump {
                target: Target::Direct { va },
            } = inst.operation
            else {
                continue;
            };
            if va != function.entry_va
                && !thunks.contains_key(&va)
                && let Some(thunk) = self.tail_thunk(&function.instructions, va)
            {
                thunks.insert(va, thunk);
            }
        }
        if thunks.is_empty() {
            return Ok(());
        }

        let slots: BTreeSet<_> = thunks.values().map(|item| item.slot_rva).collect();
        let imports = crate::pe::resolve_import_slots(&self.raw, &self.pe, &slots);
        // An independent entry still needs the original thunk label.
        for proof in &function.indirect_targets {
            cancel.check()?;
            thunks.remove(&proof.target_va);
            thunks.remove(&proof.source_va);
        }
        for table in &function.jump_tables {
            cancel.check()?;
            thunks.remove(&table.dispatch_va);
            if let Some(default) = table.default_va {
                thunks.remove(&default);
            }
        }
        for inst in &function.instructions {
            cancel.check()?;
            if !matches!(
                inst.operation,
                Operation::Jump {
                    target: Target::Direct { .. }
                }
            ) {
                for target in function.successors(inst).addresses() {
                    cancel.check()?;
                    thunks.remove(&target);
                }
            }
        }
        thunks.retain(|_, thunk| imports.contains_key(&thunk.slot_rva));
        if thunks.is_empty() {
            return Ok(());
        }
        // A jump through an unknown target could enter a decoded thunk.
        // Finish entry checks first so this decision is independent of order.
        for inst in &function.instructions {
            cancel.check()?;
            if function.successors(inst).unresolved && !thunks.contains_key(&inst.source.va) {
                return Ok(());
            }
        }

        // The original direct jump and thunk bytes remain in disassembly.
        // In the IR, the caller's jump performs the thunk's one IAT read.
        for inst in &mut function.instructions {
            cancel.check()?;
            if let Operation::Jump {
                target: Target::Direct { va },
            } = inst.operation
                && let Some(thunk) = thunks.get(&va)
            {
                inst.operation = Operation::Jump {
                    target: thunk.target,
                };
            }
        }
        function
            .instructions
            .retain(|inst| !thunks.contains_key(&inst.source.va));
        for thunk in thunks.values() {
            cancel.check()?;
            function.warnings.push(format!(
                "Folded the Win64 import tail thunk at {:#x} into its incoming jumps.",
                thunk.source.va
            ));
        }
        Ok(())
    }

    fn tail_thunk(&self, instructions: &[ir::Instruction], va: u64) -> Option<Thunk> {
        let (source, slot_rva) = self.import_thunk(va)?;
        let slot_va = self.pe.image_base.checked_add(u64::from(slot_rva))?;
        let target = Target::Indirect {
            location: ir::Location::Memory {
                address: ir::Address {
                    width: ir::AddressWidth::W64,
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: slot_va,
                },
                width: ir::Width::W64,
            },
        };
        let first = instructions.partition_point(|inst| inst.source.va < va);
        let before = first
            .checked_sub(1)
            .and_then(|index| instructions.get(index));
        if before.is_some_and(|inst| inst.source.next_va().is_none_or(|end| end > va)) {
            return None;
        }
        let mut following = instructions[first..].iter();
        if let Some(inst) = following.next() {
            let next = if inst.source.va == va {
                if inst.source != source || inst.operation != (Operation::Jump { target }) {
                    return None;
                }
                following.next()
            } else {
                Some(inst)
            };
            if let Some(inst) = next
                && inst.source.va < source.next_va()?
            {
                return None;
            }
        }
        Some(Thunk {
            source,
            slot_rva,
            target,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::{Renderer, render::Dialect};
    use crate::test_pe_builder::{CODE, Format, Import, PeBuilder, SCN_MEM_WRITE};

    const THUNK_OFFSET: u32 = 16;
    const DIRECT: &[u8] = &[0xeb, THUNK_OFFSET as u8 - 2];
    const FREE: (&str, &str) = ("api-ms-win-crt-heap-l1-1-0.dll", "free");

    fn fixture(
        caller: &[u8],
        writable: bool,
        wrong_slot: bool,
        (library, symbol): (&str, &str),
    ) -> (AnalysisSnapshot, u32, u64) {
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let mut code = [0xcc; 22];
        code[..caller.len()].copy_from_slice(caller);
        let flags = CODE | if writable { SCN_MEM_WRITE } else { 0 };
        let section = builder.section(".text", &code, flags);
        let entry = builder.section_rva(section);
        builder.entry(section, 0).import(
            library,
            &[Import::Name {
                name: symbol.into(),
                hint: 0,
            }],
        );
        let mut built = builder.build();
        let slot = built.layout.imports[0].slots[0].slot_rva;
        let thunk = entry + THUNK_OFFSET;
        let load = slot + if wrong_slot { 8 } else { 0 };
        let displacement = i32::try_from(i64::from(load) - i64::from(thunk + 6)).unwrap();
        let mut bytes = vec![0xff, 0x25];
        bytes.extend_from_slice(&displacement.to_le_bytes());
        built.patch(thunk, &bytes);
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let slot = snapshot.pe.image_base + u64::from(slot);
        (snapshot, entry, slot)
    }

    #[test]
    fn direct_import_tail_is_lifted_at_the_caller() {
        let (image, entry, slot) = fixture(DIRECT, false, false, FREE);
        let raw = image.disassemble_function(entry.into(), 16).unwrap();
        assert_eq!(raw.instructions.len(), 2);
        assert_eq!(
            raw.instructions[0].target,
            Some(raw.instructions[1].address)
        );
        let scoped = image
            .disassemble_scoped(
                entry.into(),
                16,
                false,
                Some(crate::analysis::DisassemblyScope::Pdb(2)),
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(scoped.instructions.len(), 1);

        for view in [&raw, &scoped] {
            let ir = image.lift_view(view, Cancellation::NEVER).unwrap();
            let [instruction] = ir.instructions.as_slice() else {
                panic!("{:?}", ir.instructions);
            };
            assert_eq!(instruction.source.rva, Some(entry));
            assert_eq!(instruction.source.byte_len, 2);
            assert!(matches!(
                instruction.operation,
                Operation::Jump {
                    target: Target::Indirect { location: ir::Location::Memory { address, width: ir::Width::W64 } }
                } if address.displacement == slot && address.base.is_none() && address.index.is_none()
            ));
        }
        let c = image
            .decompile_with_renderer(
                entry.into(),
                16,
                ir::simplify::Options::default(),
                Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        assert!(c.source.contains("free("), "{}", c.source);
    }

    #[test]
    fn import_tail_keeps_unproved_thunks_and_alternate_entries() {
        let conditional = [0x85, 0xd2, 0x74, 12, 0xeb, 10]; // test edx; je thunk; jmp thunk
        let indirect = [0x85, 0xd2, 0x74, 2, 0xeb, 10, 0xff, 0xe0]; // je jmp rax; otherwise jmp thunk
        for (caller, writable, wrong_slot) in [
            (DIRECT, true, false),
            (DIRECT, false, true),
            (conditional.as_slice(), false, false),
            (indirect.as_slice(), false, false),
        ] {
            let (image, entry, _) = fixture(caller, writable, wrong_slot, FREE);
            let ir = image.lift_ir(entry.into(), 16).unwrap();
            let thunk = image.pe.image_base + u64::from(entry + THUNK_OFFSET);
            assert!(ir.instructions.iter().any(|inst| inst.source.va == thunk));
            assert!(ir.instructions.iter().any(|inst| {
                matches!(
                    inst.operation,
                    Operation::Jump { target: Target::Direct { va } } if va == thunk
                )
            }));
        }
    }

    #[test]
    fn import_tail_evidence_keeps_the_named_slot_without_a_c_call_contract() {
        use crate::decompile::{CRefusal, ast::StmtKind, eval};

        // There is no proved value on the ordinary return path.
        let mixed = [0x85, 0xc9, 0x74, 2, 0xeb, 10, 0xc3];
        let memset = ("VCRUNTIME140.dll", "memset");
        let unknown_signature = ("example.dll", "stateless_tail");
        for (caller, wrong_slot, (library, symbol), accepted) in [
            (mixed.as_slice(), false, memset, true),
            (mixed.as_slice(), false, unknown_signature, true),
            (mixed.as_slice(), true, unknown_signature, false),
            (
                &[0x48, 0x83, 0xec, 8, 0xeb, 10],
                false,
                unknown_signature,
                false,
            ),
            (
                &[0x48, 0x89, 0x14, 0x24, 0xeb, 10],
                false,
                unknown_signature,
                false,
            ),
        ] {
            let (image, entry, slot) = fixture(caller, false, wrong_slot, (library, symbol));
            let view = image.disassemble_function(u64::from(entry), 32).unwrap();
            let (result, prepared) = image
                .decompile_view(
                    &view,
                    ir::simplify::Options::default(),
                    Some(Renderer::C),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(result.dialect, Some(Dialect::Evidence));
            let ast = result.ast.unwrap();
            let import = ast.stmts.iter().find(|statement| {
                matches!(&statement.kind, StmtKind::ImportTailTransfer {
                    slot_va, library: represented_library, symbol: represented_symbol,
                } if *slot_va == slot && represented_library == library && represented_symbol == symbol)
            });
            if !accepted {
                assert!(import.is_none(), "{}", result.source);
                assert!(
                    result.source.contains("unresolved_jump("),
                    "{}",
                    result.source
                );
                continue;
            }
            let import = import.unwrap_or_else(|| panic!("{}", result.source));
            let address = image.pe.image_base + u64::from(entry + 4);
            assert!(import.origins.iter().any(|origin| origin.va == address));
            assert_eq!(
                prepared.unwrap().c_refusal,
                Some(CRefusal::UnprovenImportTailTransfer { address, slot })
            );
            assert!(ast.signature.unresolved_result);
            assert_eq!(result.control_flow.unwrap().unresolved_transfers, 0);
            let mut machine = ir::evaluate::Machine::strict();
            machine.set_register(ir::Gpr::Rcx, 1);
            assert!(matches!(
                eval::run(&ast, machine, 32, Cancellation::NEVER),
                Err(eval::Error::ImportTailTransfer { slot_va, .. }) if slot_va == slot
            ));
        }
    }
}
