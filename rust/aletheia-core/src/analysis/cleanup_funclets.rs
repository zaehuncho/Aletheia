//! Identify standalone bodies used as MSVC C++ unwind actions.

use super::{AnalysisSnapshot, DisasmView};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::{self, cxx_eh, function_catalog::FunctionSource, unwind};
use std::collections::{BTreeMap, btree_map::Entry};

#[derive(Clone, Copy)]
pub(crate) struct CleanupFunclet {
    pub(crate) parent_rva: u32,
    pub(crate) record_rva: u32,
}

pub(super) type CleanupFunclets = BTreeMap<u32, Option<CleanupFunclet>>;

impl AnalysisSnapshot {
    pub(super) fn cleanup_funclet(
        &self,
        view: &DisasmView,
        cancel: Cancellation<'_>,
    ) -> Result<Option<CleanupFunclet>, Cancelled> {
        let rva = view.base_rva;
        if !view.diagnostics.complete
            || view.diagnostics.invalid_instructions != 0
            || view.instructions.is_empty()
            || view.cxx_eh.is_some()
            || view.seh.is_some()
        {
            return Ok(None);
        }
        let Ok(Some(info)) = unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva)
        else {
            return Ok(None);
        };
        let Some(start) = self.pe.image_base.checked_add(u64::from(rva)) else {
            return Ok(None);
        };
        let Some(end) = self
            .pe
            .image_base
            .checked_add(u64::from(info.range.end_rva))
        else {
            return Ok(None);
        };
        let catalog = &self.function_catalog.candidates;
        if info.handler_flags != 0
            || pe::has_writable_image_page(&self.pe, u64::from(rva), u64::from(info.range.end_rva))
            || view
                .instructions
                .first()
                .is_none_or(|insn| insn.address != start)
            || view
                .instructions
                .last()
                .is_none_or(|insn| insn.end() != end)
            || catalog
                .binary_search_by_key(&rva, |candidate| candidate.rva)
                .is_ok_and(|index| {
                    catalog[index]
                        .sources
                        .iter()
                        .any(|source| *source != FunctionSource::ExceptionRange)
                })
        {
            return Ok(None);
        }
        if self.cleanup_funclets.get().is_none() {
            let collected = self.collect_cleanup_funclets(cancel)?;
            let _ = self.cleanup_funclets.set(collected);
        }
        Ok(self
            .cleanup_funclets
            .get()
            .and_then(|roles| roles.get(&rva).copied().flatten()))
    }

    fn collect_cleanup_funclets(
        &self,
        cancel: Cancellation<'_>,
    ) -> Result<CleanupFunclets, Cancelled> {
        let mut roles = CleanupFunclets::new();
        let mut handlers = BTreeMap::new();
        let records = &self.x64_function_table.records;
        let mut prior_end = 0;
        let has_entry = |rva| {
            records
                .binary_search_by_key(&rva, |record| record.range.start_rva)
                .is_ok()
        };
        for (index, &record) in records.iter().enumerate() {
            cancel.check()?;
            let range = record.range;
            let overlaps = range.start_rva < prior_end
                || records
                    .get(index + 1)
                    .is_some_and(|next| next.range.start_rva < range.end_rva);
            prior_end = prior_end.max(range.end_rva);
            if overlaps {
                continue;
            }
            let Ok(info) = unwind::for_record(&self.raw, &self.pe, record) else {
                continue;
            };
            let Some(handler) = info.handler_rva else {
                continue;
            };
            let handler = match handlers.entry(handler) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(self.cleanup_handler(handler, cancel)?),
            };
            let Some((import, format)) = handler else {
                continue;
            };
            // The reverse index uses metadata roles. Parent instruction
            // edges are still validated by the normal disassembly path.
            let table = match cxx_eh::recover(
                &self.raw,
                &self.pe,
                &info,
                import.clone(),
                *format,
                &[],
                cancel,
            ) {
                Ok(table) => table,
                Err(cxx_eh::Error::Cancelled(error)) => return Err(error),
                Err(_) => continue,
            };
            for catch in table.try_blocks.iter().flat_map(|block| &block.handlers) {
                if has_entry(catch.target_rva) {
                    roles.insert(catch.target_rva, None);
                }
            }
            let mut active = vec![false; table.unwind_map.len()];
            for ip in table.ip_states {
                cancel.check()?;
                if (range.start_rva..range.end_rva).contains(&ip.ip_rva) {
                    // State chains have already been validated and decrease.
                    let mut state = ip.state;
                    while state >= 0 && !std::mem::replace(&mut active[state as usize], true) {
                        state = table.unwind_map[state as usize].next_state;
                    }
                }
            }
            for (step, active) in table.unwind_map.into_iter().zip(active) {
                let Some(target) = step.action_rva.filter(|&target| {
                    (target < range.start_rva || target >= range.end_rva) && has_entry(target)
                }) else {
                    continue;
                };
                if step.object.is_some() {
                    roles.insert(target, None);
                } else if active {
                    roles.entry(target).or_insert(Some(CleanupFunclet {
                        parent_rva: range.start_rva,
                        record_rva: step.record_rva,
                    }));
                }
            }
        }
        Ok(roles)
    }

    fn cleanup_handler(
        &self,
        rva: u32,
        cancel: Cancellation<'_>,
    ) -> Result<Option<(pe::seh::HandlerImport, cxx_eh::Format)>, Cancelled> {
        let Some(import) = pe::seh::handler_import(&self.raw, &self.pe, rva) else {
            return Ok(None);
        };
        let format = match (pe::seh::c_runtime(&import.library), import.symbol.as_str()) {
            (true, "__CxxFrameHandler3") => cxx_eh::Format::FrameHandler3,
            (true, "__CxxFrameHandler4") => cxx_eh::Format::FrameHandler4,
            _ => return Ok(None),
        };
        Ok(
            pe::metadata::read_only_import_slot(&self.raw, &self.pe, import.slot_rva, cancel)?
                .then_some((import, format)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::{Renderer, render::Dialect};
    use crate::ir::simplify::Options;
    use crate::test_pe_builder::{CODE, DIR_EXCEPTION, Format, Import, PeBuilder, RDATA};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Role {
        Cleanup,
        Inactive,
        AlsoCatch,
        Exported,
        WritableHandlerSlot,
    }

    fn fixture(role: Role) -> (AnalysisSnapshot, u32) {
        let body = [
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0x83, 0x7a, 8, 0, // cmp dword ptr [rdx+8],0
            0x74, 9, // je done
            0x48, 0x8b, 0x0a, // mov rcx,[rdx]
            0xff, 0x15, 0, 0, 0, 0, // call [SetEvent]
            0x48, 0x83, 0xc4, 40,   // add rsp,40
            0xc3, // ret
        ];
        fixture_body(role, &body, 19, &[1, 4, 1, 0, 4, 0x42, 0, 0])
    }

    fn fixture_body(
        role: Role,
        body: &[u8],
        after_call: u32,
        child_unwind: &[u8],
    ) -> (AnalysisSnapshot, u32) {
        const CHILD: u32 = 32;
        const THUNK: u32 = 96;
        const CHILD_UNWIND: u32 = 124;
        let mut code = [0xcc; THUNK as usize + 6];
        code[..2].copy_from_slice(&[0x90, 0xc3]); // parent range
        code[CHILD as usize..CHILD as usize + body.len()].copy_from_slice(body);
        code[THUNK as usize..THUNK as usize + 2].copy_from_slice(&[0xff, 0x25]);
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let text = builder.section(".text", &code, CODE);
        let xdata = builder.section(".xdata", &[0; 136], RDATA);
        let entry = builder.section_rva(text);
        let child = entry + CHILD;
        let thunk = entry + THUNK;
        let unwind = builder.section_rva(xdata);
        let runtime: Vec<_> = [
            entry,
            entry + 2,
            unwind,
            child,
            child + body.len() as u32,
            unwind + CHILD_UNWIND,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let pdata = builder.section(".pdata", &runtime, RDATA);
        builder
            .entry(text, 0)
            .directory(DIR_EXCEPTION, pdata, 0, 24)
            .import("vcruntime140.dll", &[Import::named("__CxxFrameHandler3")])
            .import("kernel32.dll", &[Import::named("SetEvent")]);
        if role == Role::Exported {
            builder.export("ordinary_entry", text, CHILD);
        }
        let mut file = builder.build();
        let handler_slot = file.layout.imports[0].slots[0].slot_rva;
        let event_slot = file.layout.imports[1].slots[0].slot_rva;
        for (after, slot) in [(thunk + 6, handler_slot), (child + after_call, event_slot)] {
            let rel = i32::try_from(i64::from(slot) - i64::from(after)).unwrap();
            file.patch(after - 4, &rel.to_le_bytes());
        }
        file.patch(unwind, &[0x19, 0, 0, 0]);
        file.patch(unwind + CHILD_UNWIND, child_unwind);
        for (offset, words) in [
            (4, &[thunk, unwind + 20][..]),
            (
                20,
                &[
                    0x1993_0522,
                    2,
                    unwind + 60,
                    u32::from(role == Role::AlsoCatch),
                    unwind + 84,
                    u32::from(role != Role::Inactive),
                    unwind + 76,
                    0,
                    0,
                    0,
                ],
            ),
            (60, &[u32::MAX, child, 0, 0]),
            (76, &[entry, 0]),
            (84, &[0, 0, 1, 1, unwind + 104]),
            (104, &[0, 0, 0, child, 0]),
        ] {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            file.patch(unwind + offset, &bytes);
        }
        if role != Role::WritableHandlerSlot {
            let pe = crate::pe::parse_bytes(&file.bytes);
            let index = pe
                .sections
                .iter()
                .position(|section| section.contains_rva(handler_slot))
                .unwrap();
            let header = u32::from_le_bytes(file.bytes[0x3c..0x40].try_into().unwrap()) as usize;
            let optional = usize::from(u16::from_le_bytes(
                file.bytes[header + 20..header + 22].try_into().unwrap(),
            ));
            file.bytes[header + 24 + optional + 40 * index + 39] &= 0x7f;
        }
        (AnalysisSnapshot::from_bytes(file.bytes), child)
    }

    #[test]
    fn cleanup_c_preview_requires_private_balanced_vector_saves() {
        let body = [
            0x48, 0x83, 0xec, 0x58, // sub rsp,58h
            0x0f, 0x29, 0x74, 0x24, 0x40, // movaps [rsp+40h],xmm6
            0x83, 0x7a, 8, 0, // cmp dword ptr [rdx+8],0
            0x74, 9, // je to restore
            0x48, 0x8b, 0x0a, // mov rcx,[rdx]
            0xff, 0x15, 0, 0, 0, 0, // call [SetEvent]
            0x0f, 0x28, 0x74, 0x24, 0x40, // movaps xmm6,[rsp+40h]
            0x48, 0x83, 0xc4, 0x58, // add rsp,58h
            0xc3,
        ];
        let unwind = [1, 9, 3, 0, 9, 0x68, 4, 0, 4, 0xa2, 0, 0];
        for (description, code_bytes, unwind_bytes, expected) in [
            ("matched and restored", &[][..], &[][..], Dialect::C),
            (
                "only one path restores",
                &[(14, 14)][..],
                &[][..],
                Dialect::Evidence,
            ),
            (
                "different restore slot",
                &[(28, 0x30)][..],
                &[][..],
                Dialect::Evidence,
            ),
            (
                "save overlaps call home",
                &[(8, 0x10), (28, 0x10)][..],
                &[(6, 1)][..],
                Dialect::Evidence,
            ),
            (
                "metadata names wrong register",
                &[][..],
                &[(5, 0x78)][..],
                Dialect::Evidence,
            ),
        ] {
            let mut instructions = body;
            let mut metadata = unwind;
            for &(offset, byte) in code_bytes {
                instructions[offset] = byte;
            }
            for &(offset, byte) in unwind_bytes {
                metadata[offset] = byte;
            }
            let (image, child) = fixture_body(Role::Cleanup, &instructions, 24, &metadata);
            let view = image
                .decompile_with_renderer(
                    child.into(),
                    48,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(
                view.dialect,
                Some(expected),
                "{description}
{}",
                view.source
            );
            if expected == Dialect::C {
                assert!(view.source.starts_with("void "));
                assert!(view.source.contains("aletheia_import_kernel32__SetEvent"));
                assert!(!view.source.contains("packed_"));
            }
        }
    }

    #[test]
    fn cleanup_c_preview_preserves_parent_accesses_across_bound_calls() {
        let parent = [0x48, 0x89, 0xd3]; // mov rbx,rdx
        let capture = [0x48, 0x8b, 0x9a, 0x10, 0x10, 0, 0]; // mov rbx,[rdx+1010h]
        let store = [0xc6, 0x83, 0x20, 0x10, 0, 0, 0xa7]; // mov byte [rbx+1020h],0a7h
        let step = [0x48, 0xff, 0x43, 0x18]; // inc qword [rbx+18h]
        let event_from = |operand| [0x48, 0x8b, operand, 8, 0x10, 0, 0];
        let late_capture = [0x48, 0x8b, 0x9b, 0x10, 0x10, 0, 0]; // mov rbx,[rbx+1010h]
        let unwind = [1, 5, 2, 0, 5, 0x32, 1, 0x30];

        for (setup, event, after, expected) in [
            (&parent[..], event_from(0x8b), &store[..], Some("store_u8")),
            (&capture[..], event_from(0x8a), &step[..], Some("store_u64")),
            (
                &parent[..],
                event_from(0x8b),
                &[late_capture.as_slice(), &step].concat(),
                Some("store_u64"),
            ),
        ] {
            let mut body = vec![0x53, 0x48, 0x83, 0xec, 0x20]; // push rbx; sub rsp,20h
            body.extend_from_slice(setup);
            body.extend(event);
            body.extend([0xff, 0x15, 0, 0, 0, 0]); // call [SetEvent]
            let after_call = body.len() as u32;
            body.extend_from_slice(after);
            body.extend([0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3]); // add rsp,20h; pop rbx; ret
            let (image, child) = fixture_body(Role::Cleanup, &body, after_call, &unwind);
            let view = image
                .decompile_with_renderer(
                    child.into(),
                    48,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            if let Some(effect) = expected {
                assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
                // Degraded parent accesses can surface the bound call result
                // as a return value; the ordering below is the load-bearing
                // property this test protects.
                let call = view
                    .source
                    .rfind("aletheia_import_kernel32__SetEvent(")
                    .unwrap();
                let effect = view.source.rfind(&format!("{effect}(")).unwrap();
                assert!(call < effect, "{}", view.source);
            } else {
                assert_eq!(view.dialect, Some(Dialect::Evidence), "{}", view.source);
            }
        }
    }

    #[test]
    fn cleanup_c_preview_requires_an_active_unambiguous_unwind_role() {
        for role in [
            Role::Cleanup,
            Role::Inactive,
            Role::AlsoCatch,
            Role::Exported,
            Role::WritableHandlerSlot,
        ] {
            let (image, child) = fixture(role);
            let view = image
                .decompile_with_renderer(
                    child.into(),
                    48,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            if role == Role::Cleanup {
                assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
                assert!(view.source.starts_with("void "));
                assert!(
                    view.source
                        .contains("(void)aletheia_import_kernel32__SetEvent")
                );
                assert!(
                    view.warnings
                        .iter()
                        .any(|warning| warning.contains("C++ cleanup interface"))
                );
                let evidence = image
                    .decompile_with_renderer(
                        child.into(),
                        48,
                        Options::default(),
                        Renderer::Ast,
                        Cancellation::NEVER,
                    )
                    .unwrap();
                assert!(evidence.ast.unwrap().signature.unresolved_result);
            } else {
                assert_eq!(
                    view.dialect,
                    Some(Dialect::Evidence),
                    "{role:?}\n{}",
                    view.source
                );
                assert!(view.ast.unwrap().signature.unresolved_result);
            }
        }
    }
}
