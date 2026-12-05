//! Prove the interface of straight-line Win64 import wrappers.

use super::{AnalysisError, AnalysisSnapshot, local_tails};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::native::{self, ImportForwarder, ImportTailWrapper, NamedImport};
use crate::decompile::render::{Dialect, Image};
use crate::decompile::{Renderer, ast::VarAnchor};
use crate::ir::calls::graph::{Graph, LocalFunction};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{AccessKind, UnwindReport, WIN64_HOME_BYTES, fixed_rsp_adjustment};
use crate::ir::{
    AddressWidth, Extend, Function, Gpr, Location, Operation, Register, RegisterPart, Target,
    Value, Width,
};
use std::collections::{BTreeMap, BTreeSet};

const ARGUMENTS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];

impl AnalysisSnapshot {
    pub(super) fn import_tail_wrappers(
        &self,
        root: &Function,
        graph: &Graph,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeMap<u64, ImportTailWrapper>, AnalysisError> {
        let mut wrappers = BTreeMap::new();
        let targets = graph
            .sites
            .get(&root.entry_va)
            .into_iter()
            .flatten()
            .filter_map(|&(at, target)| {
                matches!(root.instructions.get(at)?.operation,
                    Operation::Call { target: Target::Direct { va }, .. } if va == target)
                .then_some(target)
            })
            .filter(|target| !graph.functions.contains_key(target) && *target != root.entry_va)
            .collect::<BTreeSet<_>>();
        for target in targets.into_iter().take(crate::ir::calls::MAX_CALLEES) {
            cancel.check()?;
            if let Some(wrapper) = self.import_tail_wrapper(root, target, cancel)? {
                wrappers.insert(target, wrapper);
            }
        }
        Ok(wrappers)
    }

    fn import_tail_wrapper(
        &self,
        root: &Function,
        target: u64,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ImportTailWrapper>, AnalysisError> {
        let Ok(rva) = self.normalize_rva(target) else {
            return Ok(None);
        };
        let Ok(Some(unwind)) =
            crate::pe::unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva)
        else {
            return Ok(None);
        };
        let Some(end) = self
            .pe
            .image_base
            .checked_add(u64::from(unwind.range.end_rva))
        else {
            return Ok(None);
        };
        if unwind.handler_flags != 0
            || unwind.range.start_rva != rva
            || crate::pe::has_writable_image_page(
                &self.pe,
                u64::from(rva),
                u64::from(unwind.range.end_rva),
            )
            || root.instructions.iter().any(|instruction| {
                instruction.source.va < end
                    && instruction
                        .source
                        .next_va()
                        .is_none_or(|next| next > target)
            })
        {
            return Ok(None);
        }
        let view = match self.disassemble_inner(
            target,
            crate::ir::calls::CALLEE_INSTRUCTIONS,
            false,
            cancel,
        ) {
            Ok(view) if view.diagnostics.complete && view.diagnostics.invalid_instructions == 0 => {
                view
            }
            Err(error @ AnalysisError::Cancelled(_)) => return Err(error),
            _ => return Ok(None),
        };
        let body = self.lift_view(&view, cancel)?;
        if body
            .instructions
            .iter()
            .any(|instruction| matches!(instruction.operation, Operation::Return { .. }))
        {
            return Ok(None);
        }
        let imports = self.named_imports(&view.instructions, cancel)?;
        let tails = native::import_tail_targets(&body, &imports, cancel)?;
        let Some(frame_view) = native::import_tail_frame_view(&body, &imports, &tails) else {
            return Ok(None);
        };
        for &slot in tails.values() {
            if !imports
                .slots
                .get(&slot)
                .and_then(|import| import.prototype.as_ref())
                .is_some_and(|prototype| prototype.parameters.len() <= ARGUMENTS.len())
                || !self.stable_slot(slot, cancel)?
            {
                return Ok(None);
            }
        }
        let (frame, states) = self.frame_for(&frame_view, cancel)?;
        if frame.partial
            || self
                .verified_runtime_procedure(rva, &body, &frame.unwind)
                .is_none()
        {
            return Ok(None);
        }
        let layout = Layout::new(&body, cancel)?;
        let reaches_tail = local_tails::tail_predecessors(&body, &tails, cancel)?;
        if reaches_tail.len() != body.instructions.len() {
            return Ok(None);
        }
        let mut checked_calls = BTreeSet::new();
        for (at, instruction) in body.instructions.iter().enumerate() {
            cancel.check()?;
            let Operation::Call { return_va, .. } = instruction.operation else {
                continue;
            };
            let Some((slot, _)) = native::ordinary_import_slot(&layout, at, &imports) else {
                return Ok(None);
            };
            // This no-argument system query can run before the tail without
            // writing the caller's return slot or changing the tail binding.
            if !imports.slots.get(&slot).is_some_and(process_heap_query)
                || !local_tails::return_slot_call_frame(&body, &states, at, return_va)
                || !self.stable_slot(slot, cancel)?
            {
                return Ok(None);
            }
            checked_calls.insert(at);
        }
        if !local_tails::intact_return_slot(&body, &reaches_tail, &frame, |at, _, _| {
            checked_calls.contains(&at)
        }) {
            return Ok(None);
        }
        let (projected, _) = native::render_with_imports(
            "wrapper",
            &body,
            (&frame, &states),
            &view.instructions,
            None,
            (&imports, Some(Renderer::C), None),
            cancel,
        )?;
        let confines_private_frame =
            tails.values().all(|slot| {
                imports.slots.get(slot).is_some_and(|import| {
                    import.prototype.as_ref().is_some_and(|prototype| {
                        crate::win32_api::confines_private_win64_frame(
                            &import.library,
                            &import.symbol,
                            prototype,
                        )
                    })
                })
            }) && !body.instructions.iter().any(|instruction| {
                crate::ir::evaluate::supports_vector_effect(&instruction.operation)
            }) && frame.stack_slots.iter().all(|slot| {
                slot.accesses.iter().all(|access| match access.kind {
                    AccessKind::Address => false,
                    AccessKind::Read => true,
                    AccessKind::Write | AccessKind::ReadWrite => slot
                        .bytes()
                        .and_then(|bytes| slot.entry_offset.checked_add(i64::from(bytes)))
                        .is_some_and(|end| {
                            end <= 0 || slot.entry_offset >= 8 && end <= WIN64_HOME_BYTES + 8
                        }),
                })
            });
        Ok(wrapper_interface(rva, &projected, confines_private_frame))
    }

    fn stable_slot(&self, slot: u64, cancel: Cancellation<'_>) -> Result<bool, Cancelled> {
        let Some(rva) = slot
            .checked_sub(self.pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
        else {
            return Ok(false);
        };
        crate::pe::metadata::read_only_import_slot(&self.raw, &self.pe, rva, cancel)
    }

    pub(super) fn import_forwarders(
        &self,
        root: &Function,
        graph: &Graph,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeMap<u64, ImportForwarder>, Cancelled> {
        let mut forwarders = BTreeMap::new();
        for (&target, callee) in &graph.functions {
            cancel.check()?;
            if let Some(forwarder) = self.import_forwarder(callee) {
                forwarders.insert(target, forwarder);
            }
        }
        // A call into the current body's own instruction stream requires
        // an independent scope proof.
        forwarders.retain(|target, _| {
            root.instructions
                .binary_search_by_key(target, |instruction| instruction.source.va)
                .is_err()
        });
        Ok(forwarders)
    }

    pub(super) fn prepare_scalar_reads(
        &self,
        graph: &mut Graph,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let mut targets = BTreeSet::new();
        for (&va, callee) in &graph.functions {
            cancel.check()?;
            let calls: Vec<_> = callee
                .function
                .instructions
                .iter()
                .filter_map(|instruction| match instruction.operation {
                    Operation::Call {
                        target: Target::Direct { va },
                        ..
                    } => Some(va),
                    _ => None,
                })
                .collect();
            if !calls.is_empty()
                && self
                    .verified_runtime_procedure(callee.rva, &callee.function, &callee.frame.unwind)
                    .is_some()
            {
                graph.linear_procedures.insert(va);
                targets.extend(calls);
            }
        }
        for target in targets {
            cancel.check()?;
            let import = self.thunk_import(target).or_else(|| {
                self.import_forwarder(graph.functions.get(&target)?)
                    .map(|wrapper| wrapper.import)
            });
            if let Some(import) = import
                && let Some(prototype) = &import.prototype
                && crate::win32_api::is_vcruntime_copy(&import.library, &import.symbol, prototype)
            {
                graph.copy_targets.insert(target);
            }
        }
        let image = Image(&self.raw, &self.pe);
        for &va in &graph.linear_procedures {
            cancel.check()?;
            let function = &graph.functions[&va].function;
            let mut candidates = function.instructions.iter().enumerate().filter_map(|(at, instruction)| {
                matches!(instruction.operation, Operation::Call { target: Target::Direct { va }, .. }
                    if graph.copy_targets.contains(&va)).then_some(at)
            }).peekable();
            if candidates.peek().is_none() {
                continue;
            }
            let layout = Layout::new(function, cancel)?;
            let ssa = Ssa::build_with_opaque_calls(&layout, cancel)?;
            let copies = image.mapped_copies(&layout, &ssa, candidates, cancel)?;
            if !copies.is_empty() {
                graph.mapped_copies.insert(va, copies);
            }
        }
        Ok(())
    }

    fn verified_runtime_procedure(
        &self,
        rva: u32,
        function: &Function,
        unwind: &UnwindReport,
    ) -> Option<()> {
        let UnwindReport::Matched { info } = unwind else {
            return None;
        };
        let first = function.instructions.first()?;
        let end = function.instructions.last()?;
        if info.handler_flags != 0
            || !function.call_effects.is_empty()
            || function.seh.is_some()
            || function.cxx_eh.is_some()
            || first.source.va != function.entry_va
            || info.range.start_rva != rva
            || end.source.rva?.checked_add(end.source.byte_len)? != info.range.end_rva
            || function
                .instructions
                .windows(2)
                .any(|pair| pair[0].source.next_va() != Some(pair[1].source.va))
        {
            return None;
        }
        let mut sections = self.pe.sections.iter().filter(|section| {
            let size = section.vsize.max(section.raw_size);
            size != 0
                && section.vaddr < info.range.end_rva
                && u64::from(section.vaddr) + u64::from(size) > u64::from(rva)
        });
        let section = sections.next()?;
        if !section.executable || section.writable || sections.next().is_some() {
            return None;
        }
        crate::pe::rva_range(
            std::slice::from_ref(section),
            0,
            rva,
            (info.range.end_rva - rva) as usize,
            self.raw.len(),
        )?;
        Some(())
    }

    pub(super) fn thunk_import(&self, target: u64) -> Option<NamedImport> {
        let (_, slot) = self.import_thunk(target)?;
        let (library, symbol) = crate::references::import_slots(
            &self.raw,
            &self.pe,
            std::iter::empty(),
            std::iter::once(slot),
        )
        .remove(&slot)?;
        let prototype = crate::win32_api::prototype(self.pe.machine, &library, &symbol)?;
        Some(NamedImport {
            library,
            symbol,
            prototype: Some(prototype),
        })
    }

    fn import_forwarder(&self, callee: &LocalFunction) -> Option<ImportForwarder> {
        let [body @ .., restore, end] = &callee.function.instructions[..] else {
            return None;
        };
        self.verified_runtime_procedure(callee.rva, &callee.function, &callee.frame.unwind)?;
        let call_index = body
            .iter()
            .rposition(|instruction| !matches!(instruction.operation, Operation::Nop))?;
        let (prefix, call_and_padding) = body.split_at(call_index);
        let [call, padding @ ..] = call_and_padding else {
            return None;
        };
        let Operation::Call {
            target: Target::Direct { va },
            return_va,
        } = call.operation
        else {
            return None;
        };
        if return_va != padding.first().unwrap_or(restore).source.va
            || !matches!(end.operation, Operation::Return { stack_adjust: 0 })
        {
            return None;
        }
        let import = self.thunk_import(va)?;
        let prototype = import.prototype.as_ref()?;
        let registers = ARGUMENTS.get(..prototype.parameters.len())?;
        let mut saved = [false; ARGUMENTS.len()];
        let mut rsp = 0;
        for instruction in prefix {
            if matches!(instruction.operation, Operation::Nop) {
                continue;
            }
            if let Some(delta) = fixed_rsp_adjustment(&instruction.operation) {
                if rsp != 0 || delta >= 0 {
                    return None;
                }
                rsp = delta;
                continue;
            }
            let (register, offset, store) = home_move(&instruction.operation, rsp)?;
            let position = registers
                .iter()
                .position(|&parent| register.parent == parent)?;
            if offset != 8 * (position as i64 + 1) || (!store && !saved[position]) {
                return None;
            }
            saved[position] = true;
        }
        if rsp.rem_euclid(16) != 8
            || rsp + WIN64_HOME_BYTES > 0
            || fixed_rsp_adjustment(&restore.operation) != Some(-rsp)
        {
            return None;
        }
        Some(ImportForwarder {
            rva: callee.rva,
            import,
        })
    }
}

fn process_heap_query(import: &NamedImport) -> bool {
    import.library.eq_ignore_ascii_case("kernel32.dll")
        && import.symbol == "GetProcessHeap"
        && import.prototype.as_ref().is_some_and(|prototype| {
            prototype.parameters.is_empty()
                && !prototype.variadic
                && prototype.return_type == "HANDLE"
        })
}

fn wrapper_interface(
    rva: u32,
    projected: &crate::decompile::DecompiledFunction,
    confines_private_frame: bool,
) -> Option<ImportTailWrapper> {
    if projected.dialect != Some(Dialect::C) {
        return None;
    }
    let ast = projected.ast.as_ref()?;
    let signature = &ast.signature;
    if signature.parameters.len() > ARGUMENTS.len()
        || signature.unresolved_result
        || signature.scalar_result.is_some()
    {
        return None;
    }
    let result = match signature.integer_result? {
        Width::W32 => RegisterPart::Low32,
        Width::W64 => RegisterPart::Full64,
        _ => return None,
    };
    let parameters = signature
        .parameters
        .iter()
        .enumerate()
        .map(|(index, id)| {
            let variable = ast.variables.get(id.0 as usize)?;
            if variable.anchor
                != Some(VarAnchor::Argument {
                    position: index as u8 + 1,
                })
            {
                return None;
            }
            let (part, carrier) = match variable.width? {
                Width::W8 => (RegisterPart::Low8, "uint8_t"),
                Width::W16 => (RegisterPart::Low16, "uint16_t"),
                Width::W32 => (RegisterPart::Low32, "uint32_t"),
                Width::W64 => (RegisterPart::Full64, "uint64_t"),
            };
            (variable.ty.as_ref()?.display.as_deref() == Some(carrier)).then_some(part)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(ImportTailWrapper {
        rva,
        confines_private_frame,
        result,
        parameters,
    })
}

fn home_move(operation: &Operation, rsp: i64) -> Option<(Register, i64, bool)> {
    let Operation::Move {
        destination,
        source: Value::Read { location },
        extend: Extend::None,
    } = *operation
    else {
        return None;
    };
    let (register, address, store) = match (destination, location) {
        (
            Location::Memory {
                address,
                width: Width::W64,
            },
            Location::Register { register },
        ) => (register, address, true),
        (
            Location::Register { register },
            Location::Memory {
                address,
                width: Width::W64,
            },
        ) => (register, address, false),
        _ => return None,
    };
    if register.part != RegisterPart::Full64
        || address.width != AddressWidth::W64
        || address.base != Some(Gpr::Rsp)
        || address.index.is_some()
    {
        return None;
    }
    Some((
        register,
        rsp.checked_add(address.displacement as i64)?,
        store,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::{Renderer, render::Dialect};
    use crate::ir::simplify::Options;
    use crate::test_pe_builder::{CODE, DIR_EXCEPTION, Format, Import, PeBuilder, RDATA};

    const CALLER: &[u8] = &[
        0x48, 0x83, 0xec, 0x28, // sub rsp, 40
        0xe8, 0x17, 0, 0, 0, // call wrapper
        0x48, 0x83, 0xc4, 0x28, // add rsp, 40
        0xc3, // ret
    ];

    fn tail_wrapper_fixture(
        caller: &[u8],
        query: &str,
        read_only: bool,
        rewrite_return: bool,
    ) -> (AnalysisSnapshot, u32) {
        let mut wrapper = vec![
            0x56, // push rsi
            0x48, 0x83, 0xec, 0x20, // sub rsp, 32
            0x48, 0x8b, 0xf1, // mov rsi, rcx
            0x48, 0x83, 0xfa, 0x11, // cmp rdx, 17
            0x72, 4, // jb lookup
            0x48, 0x8b, 0x76, 0xf8, // mov rsi, [rsi-8]
            0xff, 0x15, 0, 0, 0, 0, // call [query]
            0x48, 0x8b, 0xc8, // mov rcx, rax
            0x33, 0xd2, // xor edx, edx
            0x4c, 0x8b, 0xc6, // mov r8, rsi
            0x48, 0x83, 0xc4, 0x20, // add rsp, 32
            0x5e, // pop rsi
            0xff, 0x25, 0, 0, 0, 0, // jmp [HeapFree]
        ];
        if rewrite_return {
            wrapper.splice(32..32, [0x48, 0x89, 0x44, 0x24, 0x28]); // mov [rsp+40], rax
        }
        let mut code = vec![0xcc; 32];
        code[..caller.len()].copy_from_slice(caller);
        code.extend_from_slice(&wrapper);
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let text = builder.section(".text", &code, CODE);
        let xdata = builder.section(".xdata", &[1, 5, 2, 0, 5, 0x32, 1, 0x60], RDATA);
        let entry = builder.section_rva(text);
        let start = entry + 32;
        let end = start + wrapper.len() as u32;
        let pdata: Vec<_> = [start, end, builder.section_rva(xdata)]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let records = builder.section(".pdata", &pdata, RDATA);
        builder
            .entry(text, 0)
            .directory(DIR_EXCEPTION, records, 0, 12)
            .import(
                "kernel32.dll",
                &[Import::named(query), Import::named("HeapFree")],
            );
        let mut file = builder.build();
        let imports = &file.layout.imports[0].slots;
        let query_slot = imports[0].slot_rva;
        let tail_slot = imports[1].slot_rva;
        for (after, slot) in [(start + 24, query_slot), (end, tail_slot)] {
            let displacement = i32::try_from(i64::from(slot) - i64::from(after)).unwrap();
            file.patch(after - 4, &displacement.to_le_bytes());
        }
        let mut image = AnalysisSnapshot::from_bytes(file.bytes);
        if read_only {
            image = fixture_with_read_only_slot(&image, query_slot);
        }
        (image, entry)
    }

    #[test]
    fn c_binds_a_tail_wrapper_without_granting_a_closed_call_proof() {
        let mut high = CALLER.to_vec();
        high.splice(9..9, [0x48, 0xc1, 0xe8, 32]); // shr rax, 32
        for (caller, query, read_only, rewrite_return, expected) in [
            (CALLER, "GetProcessHeap", true, false, Dialect::C),
            (CALLER, "GetProcessHeap", false, false, Dialect::Evidence),
            (CALLER, "GetProcessHeap", true, true, Dialect::Evidence),
            (CALLER, "GetCurrentProcess", true, false, Dialect::Evidence),
            (
                high.as_slice(),
                "GetProcessHeap",
                true,
                false,
                Dialect::Evidence,
            ),
        ] {
            let (image, entry) = tail_wrapper_fixture(caller, query, read_only, rewrite_return);
            let c = image
                .decompile_with_renderer(
                    entry.into(),
                    96,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(
                c.dialect,
                Some(expected),
                "{query} {read_only} {rewrite_return}\n{}",
                c.source
            );
            if expected == Dialect::C {
                let hook = format!("aletheia_call_{:x}", entry + 32);
                assert!(
                    c.source
                        .contains(&format!("extern uint32_t {hook}(uint64_t, uint64_t);"))
                );
                assert!(c.import_calls.is_empty());
                let frame = image.analyze_ir(entry.into(), 96).unwrap().frame;
                assert!(
                    frame
                        .call_sites
                        .iter()
                        .all(|site| !site.has_closed_integer_proof())
                );
            }
        }
    }

    const WRAPPER: [u8; 24] = [
        0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8], rcx
        0x48, 0x83, 0xec, 0x28, // sub rsp, 40
        0x48, 0x8b, 0x4c, 0x24, 0x30, // mov rcx, [rsp+48]
        0xe8, 0x0d, 0, 0, 0, // call import thunk
        0x48, 0x83, 0xc4, 0x28, // add rsp, 40
        0xc3, // ret
    ];
    const SCALAR_READER: [u8; 32] = [
        0x48, 0x89, 0xca, // mov rdx, rcx
        0x48, 0x83, 0xec, 56, // sub rsp, 56
        0x48, 0x8d, 0x4c, 0x24, 32, // lea rcx, [rsp+32]
        0x41, 0xb8, 4, 0, 0, 0, // mov r8d, 4
        0xe8, 0x29, 0, 0, 0, // call thunk at +128 from fixture entry
        0x8b, 0x44, 0x24, 32, // mov eax, [rsp+32]
        0x48, 0x83, 0xc4, 56, // add rsp, 56
        0xc3,
    ];

    const SCALAR_CHOICE: [u8; 24] = [
        0x48, 0x83, 0xec, 40, // sub rsp, 40
        0x83, 0xfa, 1, // cmp edx, 1
        0x75, 7, // jne direct
        0xe8, 0x12, 0, 0, 0, // call scalar reader
        0xeb, 3, // jmp restore
        0x8b, 0x41, 1, // direct: mov eax, [rcx+1]
        0x48, 0x83, 0xc4, 40, // restore: add rsp, 40
        0xc3,
    ];

    fn read_chain(wrapper: &[u8], reader: &[u8], symbol: &str) -> (AnalysisSnapshot, u32) {
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let mut code = [0xcc; 134];
        code[..CALLER.len()].copy_from_slice(CALLER);
        code[32..32 + wrapper.len()].copy_from_slice(wrapper);
        code[64..64 + reader.len()].copy_from_slice(reader);
        let text = builder.section(".text", &code, CODE);
        let unwind = builder.section(
            ".xdata",
            &[1, 4, 1, 0, 4, 0x42, 0, 0, 1, 7, 1, 0, 7, 0x62, 0, 0],
            RDATA,
        );
        let entry = builder.section_rva(text);
        let metadata = builder.section_rva(unwind);
        let entries: Vec<_> = [
            entry + 32,
            entry + 32 + wrapper.len() as u32,
            metadata,
            entry + 64,
            entry + 64 + reader.len() as u32,
            metadata + 8,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let pdata = builder.section(".pdata", &entries, RDATA);
        builder
            .entry(text, 0)
            .directory(DIR_EXCEPTION, pdata, 0, 24)
            .import("vcruntime140.dll", &[Import::named(symbol)]);
        let mut file = builder.build();
        let slot = file.layout.imports[0].slots[0].slot_rva;
        let thunk = entry + 128;
        let relative = i32::try_from(i64::from(slot) - i64::from(thunk + 6)).unwrap();
        let mut jump = vec![0xff, 0x25];
        jump.extend_from_slice(&relative.to_le_bytes());
        file.patch(thunk, &jump);
        (AnalysisSnapshot::from_bytes(file.bytes), entry)
    }

    #[test]
    fn scalar_reader_footprint_reaches_the_callers_c_preview() {
        let (snapshot, entry) = read_chain(CALLER, &SCALAR_READER, "memcpy");
        let analysis = snapshot.analyze_ir(u64::from(entry), 64).unwrap();
        let site = &analysis.frame.call_sites[0];
        assert!(site.closed_integer_summary);
        assert!(!site.closed_integer_leaf);
        assert_eq!(site.target_rva, entry + 32);
        assert_eq!(site.observed_result.as_ref().unwrap().width, Width::W32);
        assert!(
            site.pointer_memory
                .is_some_and(|memory| memory.reads && !memory.writes)
        );
        let [argument] = site.arguments.as_slice() else {
            panic!("{:?}", site.arguments);
        };
        assert_eq!(argument.minimum_object_size, Some(4));
        assert!(argument.relocatable_pointer);
        let c = snapshot
            .decompile_with_renderer(
                entry.into(),
                64,
                Options::default(),
                Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        assert!(
            c.source
                .contains(&format!("aletheia_call_{:x}", entry + 32))
        );
    }

    #[test]
    fn wrong_copy_effect_and_mismatched_return_load_keep_evidence() {
        let mut wrong_load = SCALAR_READER;
        wrong_load[26] = 36;
        let mut partial_copy = SCALAR_READER;
        partial_copy[14] = 2;
        for (reader, symbol) in [
            (&wrong_load, "memcpy"),
            (&partial_copy, "memcpy"),
            (&SCALAR_READER, "memset"),
        ] {
            let (snapshot, entry) = read_chain(CALLER, reader, symbol);
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
        }
    }

    #[test]
    fn mixed_reader_carries_the_union_of_direct_and_nested_read_sizes() {
        let (snapshot, entry) = read_chain(&SCALAR_CHOICE, &SCALAR_READER, "memcpy");
        let analysis = snapshot.analyze_ir(u64::from(entry), 64).unwrap();
        let site = &analysis.frame.call_sites[0];
        assert!(site.closed_integer_summary && !site.closed_integer_leaf);
        assert!(
            site.pointer_memory
                .is_some_and(|memory| memory.reads && !memory.writes)
        );
        assert_eq!(site.arguments[0].minimum_object_size, Some(5));
        assert!(!site.arguments[0].relocatable_pointer);
        let c = snapshot
            .decompile_with_renderer(
                entry.into(),
                64,
                Options::default(),
                Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);

        let mut writes = SCALAR_CHOICE;
        writes[16] = 0x87; // xchg eax, [rcx+1]
        let (snapshot, entry) = read_chain(&writes, &SCALAR_READER, "memcpy");
        let c = snapshot
            .decompile_with_renderer(
                entry.into(),
                64,
                Options::default(),
                Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
    }

    fn fixture(
        wrapper: &[u8],
        record: bool,
        slot_delta: i64,
        import: (&str, &str),
    ) -> (AnalysisSnapshot, u32) {
        fixture_with_caller(CALLER, wrapper, record, slot_delta, import)
    }

    fn fixture_with_caller(
        caller: &[u8],
        wrapper: &[u8],
        record: bool,
        slot_delta: i64,
        (library, symbol): (&str, &str),
    ) -> (AnalysisSnapshot, u32) {
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        const WRAPPER_OFFSET: usize = 32;
        const THUNK_OFFSET: usize = 64;
        let mut code = [0xcc; THUNK_OFFSET + 6];
        code[..caller.len()].copy_from_slice(caller);
        code[WRAPPER_OFFSET..WRAPPER_OFFSET + wrapper.len()].copy_from_slice(wrapper);
        let text = builder.section(".text", &code, CODE);
        let entry = builder.section_rva(text);
        if record {
            let unwind = builder.section(".xdata", &[1, 9, 1, 0, 9, 0x42, 0, 0], RDATA);
            let start = entry + WRAPPER_OFFSET as u32;
            let end = start + wrapper.len() as u32;
            let unwind_rva = builder.section_rva(unwind);
            let pdata: Vec<_> = [start, end, unwind_rva]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect();
            let table = builder.section(".pdata", &pdata, RDATA);
            builder.directory(DIR_EXCEPTION, table, 0, 12);
        }
        builder
            .entry(text, 0)
            .import(library, &[Import::named(symbol)]);
        let mut file = builder.build();
        let slot = file.layout.imports[0].slots[0].slot_rva;
        let thunk = entry + THUNK_OFFSET as u32;
        let displacement =
            i32::try_from(i64::from(slot) + slot_delta - i64::from(thunk + 6)).unwrap();
        let mut jump = vec![0xff, 0x25];
        jump.extend_from_slice(&displacement.to_le_bytes());
        file.patch(thunk, &jump);
        (AnalysisSnapshot::from_bytes(file.bytes), entry)
    }

    #[test]
    fn renderer_keeps_a_proved_forwarders_local_target() {
        let (snapshot, entry) = fixture(&WRAPPER, true, 0, ("vcruntime140.dll", "memcpy"));
        let read_only = fixture_with_read_only_iat(&snapshot, entry);
        let analysis = read_only.analyze_ir(entry.into(), 64).unwrap();
        let site = &analysis.frame.call_sites[0];
        assert!(site.closed_integer_summary);
        assert_eq!(site.arguments[0].minimum_object_size, Some(0));
        assert_eq!(site.arguments[1].minimum_object_size, Some(0));
        assert!(
            analysis.frame.call_sites[0]
                .pointer_memory
                .is_some_and(|memory| memory.writes)
        );
        for snapshot in [snapshot, read_only] {
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
            let hook = format!("aletheia_call_{:x}", entry + 32);
            assert!(
                c.source.contains(&format!(
                    "extern uint64_t {hook}(uint64_t, uint64_t, uint64_t);"
                )),
                "{}",
                c.source
            );
            assert!(
                c.source.contains(&format!("{hook}((uint64_t)")),
                "{}",
                c.source
            );
            assert!(
                c.import_calls.is_empty(),
                "the original target is the local wrapper"
            );
        }
    }

    fn fixture_with_read_only_iat(image: &AnalysisSnapshot, entry: u32) -> AnalysisSnapshot {
        let (_, slot) = image
            .import_thunk(image.pe.image_base + u64::from(entry + 64))
            .unwrap();
        fixture_with_read_only_slot(image, slot)
    }

    fn fixture_with_read_only_slot(image: &AnalysisSnapshot, slot: u32) -> AnalysisSnapshot {
        let index = image
            .pe
            .sections
            .iter()
            .position(|section| section.contains_rva(slot))
            .unwrap();
        let mut bytes = image.raw.to_vec();
        let header = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
        let optional_size = u16::from_le_bytes(bytes[header + 20..header + 22].try_into().unwrap());
        let characteristics = header + 24 + usize::from(optional_size) + 40 * index + 36;
        bytes[characteristics + 3] &= 0x7f; // clear IMAGE_SCN_MEM_WRITE
        AnalysisSnapshot::from_bytes(bytes)
    }

    #[test]
    fn void_import_forwarder_preserves_opaque_effects_and_discards_rax() {
        const LIBRARY: &str = "api-ms-win-crt-heap-l1-1-0.dll";
        let padded = [&WRAPPER[..19], &[0x90], &WRAPPER[19..]].concat();
        let caller = [&CALLER[..9], &[0x31, 0xc0], &CALLER[9..]].concat();
        let (snapshot, entry) = fixture_with_caller(&caller, &padded, true, 0, (LIBRARY, "free"));
        let c = snapshot
            .decompile_with_renderer(
                entry.into(),
                64,
                Options::default(),
                Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        let hook = format!("aletheia_call_{:x}", entry + 32);
        assert!(c.source.contains(&format!("extern void {hook}(uint64_t);")));
        assert!(c.source.contains(&format!("    {hook}((uint64_t)")));
        assert!(c.import_calls.is_empty());

        let reads_rax = [&CALLER[..9], &[0x48, 0x83, 0xc0, 1], &CALLER[9..]].concat();
        let reads_private_slot = [
            0x48, 0x83, 0xec, 0x38, // sub rsp,56
            0x89, 0x54, 0x24, 0x28, // mov [rsp+40],edx
            0xe8, 0x13, 0, 0, 0, // call wrapper
            0x8b, 0x44, 0x24, 0x28, // mov eax,[rsp+40]
            0x48, 0x83, 0xc4, 0x38, // add rsp,56
            0xc3,
        ];
        let writes_after_call = [&WRAPPER[..19], &[0x48, 0x89, 0x08], &WRAPPER[19..]].concat();
        for (name, caller, wrapper, library, symbol) in [
            (
                "reads RAX",
                reads_rax.as_slice(),
                padded.as_slice(),
                LIBRARY,
                "free",
            ),
            (
                "reads opaque stack state",
                &reads_private_slot,
                &padded,
                LIBRARY,
                "free",
            ),
            (
                "writes after the call",
                &caller,
                &writes_after_call,
                LIBRARY,
                "free",
            ),
            (
                "uncatalogued library",
                &caller,
                &padded,
                "other.dll",
                "free",
            ),
        ] {
            let (snapshot, entry) =
                fixture_with_caller(caller, wrapper, true, 0, (library, symbol));
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect, Some(Dialect::Evidence), "{name}: {}", c.source);
        }
    }

    #[test]
    fn scalar_character_import_preserves_argument_spills_outside_call_home() {
        const LIBRARY: &str = "api-ms-win-crt-string-l1-1-0.dll";
        let caller = [
            0x48, 0x89, 0x4c, 0x24, 8, // mov [rsp+8],rcx
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0x0f, 0xb6, 0x09, // movzx ecx,byte ptr [rcx]
            0xe8, 0x2f, 0, 0, 0, // call import thunk
            0x48, 0x8b, 0x44, 0x24, 48, // mov rax,[rsp+48]
            0x0f, 0xb6, 0x40, 1, // movzx eax,byte ptr [rax+1]
            0x48, 0x83, 0xc4, 40, // add rsp,40
            0xc3,
        ];
        let mut outgoing_home = caller;
        outgoing_home[..9].copy_from_slice(&[0x48, 0x83, 0xec, 40, 0x48, 0x89, 0x4c, 0x24, 8]);
        outgoing_home[21] = 8;
        for (caller, library, symbol, expected) in [
            (&caller, LIBRARY, "isspace", Dialect::C),
            (&caller, LIBRARY, "isdigit", Dialect::C),
            (&caller, LIBRARY, "tolower", Dialect::C),
            (&caller, LIBRARY, "toupper", Dialect::C),
            (&caller, "UCRTBASE.dll", "toupper", Dialect::C),
            (&caller, LIBRARY, "strlen", Dialect::Evidence),
            (&caller, "other.dll", "toupper", Dialect::Evidence),
            (&outgoing_home, LIBRARY, "toupper", Dialect::Evidence),
        ] {
            let (snapshot, entry) =
                fixture_with_caller(caller, &WRAPPER, true, 0, (library, symbol));
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect, Some(expected), "{symbol}: {}", c.source);
            if expected == Dialect::C {
                assert_eq!(c.import_calls[0].symbol, symbol);
                assert!(c.source.contains("load_u8"));
            }
        }
    }

    /// The frame flow proves a call through a verified ctype binding (frame
    /// import contracts): the byte loaded after it is no possible frame
    /// address, so atoi's multiply (`lea eax, [rax+rax*4]`) stays resolved.
    /// A writable slot, an unknown library or a thunk that misses the slot
    /// leaves the call unproved and the frame partial.
    #[test]
    fn a_ctype_contract_keeps_the_frame_complete_across_the_call() {
        const LIBRARY: &str = "api-ms-win-crt-string-l1-1-0.dll";
        let caller = [
            0x53, // push rbx
            0x48, 0x83, 0xec, 0x20, // sub rsp,32
            0x48, 0x89, 0xcb, // mov rbx,rcx
            0x0f, 0xbe, 0x0b, // movsx ecx,byte ptr [rbx]
            0xe8, 0x30, 0, 0, 0, // call import thunk
            0x0f, 0xbe, 0x43, 1, // movsx eax,byte ptr [rbx+1]
            0x8d, 0x04, 0x80, // lea eax,[rax+rax*4]
            0x48, 0x83, 0xc4, 0x20, // add rsp,32
            0x5b, // pop rbx
            0xc3,
        ];
        for (library, symbol, slot_delta, read_only, partial) in [
            (LIBRARY, "isspace", 0, true, false),
            ("UCRTBASE.dll", "toupper", 0, true, false),
            (LIBRARY, "isspace", 0, false, true),
            ("other.dll", "toupper", 0, true, true),
            (LIBRARY, "isspace", 8, true, true),
        ] {
            let (snapshot, entry) =
                fixture_with_caller(&caller, &WRAPPER, false, slot_delta, (library, symbol));
            let snapshot = if read_only {
                fixture_with_read_only_iat(&snapshot, entry)
            } else {
                snapshot
            };
            let analysis = snapshot.analyze_ir(entry.into(), 64).unwrap();
            assert_eq!(
                analysis.frame.partial, partial,
                "{library}!{symbol} {slot_delta} {read_only}: {:?}",
                analysis.frame.warnings
            );
        }
    }

    #[test]
    fn read_only_crt_calls_preserve_home_saves_for_proven_input_objects() {
        const STRING: &str = "api-ms-win-crt-string-l1-1-0.dll";
        const VC: &str = "VCRUNTIME140.dll";
        for (library, symbol, low_result, second_pointer) in [
            (STRING, "strlen", false, false),
            (STRING, "strcmp", true, true),
            (VC, "strchr", false, false),
            (VC, "memcmp", true, true),
        ] {
            let mut caller = vec![
                0x48, 0x89, 0x5c, 0x24, 8, // mov [rsp+8],rbx
                0x48, 0x83, 0xec, 40, // sub rsp,40
                0x90, 0x90, 0x90, 0x90, 0x90, // room for negative controls
                0xe8, 45, 0, 0, 0, // call thunk at +64
                0x48, 0x8b, 0x5c, 0x24, 48, // mov rbx,[rsp+48]
            ];
            if low_result {
                caller.extend([0x8b, 0xc0]); // mov eax,eax
            }
            caller.extend([0x48, 0x83, 0xc4, 40, 0xc3]);
            let mut frame_argument = caller.clone();
            let modrm = if second_pointer { 0x54 } else { 0x4c };
            frame_argument[9..14].copy_from_slice(&[0x48, 0x8d, modrm, 0x24, 48]);
            for (body, read_only, expected) in [
                (&caller[..], true, Dialect::C),
                (&caller, false, Dialect::Evidence),
                (&frame_argument, true, Dialect::Evidence),
            ] {
                let (snapshot, entry) =
                    fixture_with_caller(body, &WRAPPER, true, 0, (library, symbol));
                let snapshot = if read_only {
                    fixture_with_read_only_iat(&snapshot, entry)
                } else {
                    snapshot
                };
                let c = snapshot
                    .decompile_with_renderer(
                        entry.into(),
                        64,
                        Options::default(),
                        Renderer::C,
                        Cancellation::NEVER,
                    )
                    .unwrap();
                assert_eq!(c.dialect, Some(expected), "{symbol}: {}", c.source);
                if expected == Dialect::C {
                    assert_eq!(c.import_calls[0].symbol, symbol);
                    assert!(c.source.contains(&format!("__{symbol}(")), "{}", c.source);
                }
            }
        }
    }

    #[test]
    fn scalar_rotate_thunks_preserve_only_the_catalogued_result_lanes() {
        const LIBRARY: &str = "api-ms-win-crt-utility-l1-1-0.dll";
        for (symbol, full_width, library, slot_delta, expected) in [
            ("_rotl", false, LIBRARY, 0, Some(Width::W32)),
            ("_rotl64", true, LIBRARY, 0, Some(Width::W64)),
            ("_rotl", true, LIBRARY, 0, None),
            ("_rotl", false, "sample.dll", 0, None),
            ("_rotl", false, LIBRARY, 8, None),
        ] {
            let mut body = WRAPPER[..19].to_vec();
            if full_width {
                body.push(0x48); // The arithmetic observes all 64 result bits.
            }
            body.extend_from_slice(&[0x83, 0xc0, 7]); // add eax or rax, 7
            body.extend_from_slice(&WRAPPER[19..]);
            let (snapshot, entry) = fixture(&body, true, slot_delta, (library, symbol));
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            if let Some(width) = expected {
                let analysis = snapshot.analyze_ir(u64::from(entry), 64).unwrap();
                let site = &analysis.frame.call_sites[0];
                assert!(site.closed_integer_summary);
                assert_eq!(site.observed_result.as_ref().unwrap().width, width);
                assert_eq!(site.arguments.len(), 2);
                assert_eq!(site.arguments[1].register.part, RegisterPart::Low32);
                assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
                let child = snapshot
                    .decompile_with_renderer(
                        (entry + 32).into(),
                        64,
                        Options::default(),
                        Renderer::C,
                        Cancellation::NEVER,
                    )
                    .unwrap();
                assert_eq!(child.dialect, Some(Dialect::C), "{}", child.source);
                assert_eq!(child.import_calls[0].symbol, symbol);
            } else {
                assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
            }
        }
    }

    #[test]
    fn dynamic_crt_copy_summary_needs_a_read_only_iat() {
        let wrapper = [
            0x53, // push rbx
            0x48, 0x83, 0xec, 32, // sub rsp,32
            0x48, 0x89, 0xcb, // mov rbx,rcx
            0x4d, 0x85, 0xc0, 0x74, 5, // test r8,r8; je done
            0xe8, 14, 0, 0, 0, // call the thunk at wrapper+32
            0x48, 0x89, 0xd8, // done: mov rax,rbx
            0x48, 0x83, 0xc4, 32, 0x5b, 0xc3, // add rsp,32; pop rbx; ret
        ];
        let (image, entry) = fixture(&wrapper, false, 0, ("vcruntime140.dll", "memcpy"));
        let read_only = fixture_with_read_only_iat(&image, entry);
        for (snapshot, read_only) in [(image, false), (read_only, true)] {
            let analysis = snapshot.analyze_ir(entry.into(), 64).unwrap();
            let site = &analysis.frame.call_sites[0];
            assert_eq!(site.closed_integer_summary, read_only);
            if read_only {
                assert_eq!(site.arguments.len(), 3);
                assert_eq!(site.arguments[0].minimum_object_size, Some(0));
                assert_eq!(site.arguments[1].minimum_object_size, Some(0));
                assert_eq!(site.arguments[2].register.parent, Gpr::R8);
                assert_eq!(site.arguments[2].register.part, RegisterPart::Full64);
            }
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect == Some(Dialect::C), read_only, "{}", c.source);
        }
    }

    #[test]
    fn aligned_crt_fill_requires_the_same_bounded_bias_and_a_read_only_iat() {
        let caller = [
            0x53, // push rbx
            0x48, 0x83, 0xec, 32, // sub rsp, 32
            0x48, 0x89, 0xcb, // mov rbx, rcx
            0x49, 0x83, 0xf8, 8, // cmp r8, 8
            0x76, 29, // jbe done
            0x42, 0x88, 0x54, 0x01, 0xff, // mov byte [rcx+r8-1], dl
            0x89, 0xc8, // mov eax, ecx
            0xf7, 0xd8, // neg eax
            0x83, 0xe0, 3, // and eax, 3
            0x48, 0x01, 0xc1, // add rcx, rax
            0x49, 0x29, 0xc0, // sub r8, rax
            0x49, 0x83, 0xe0, 0xfc, // and r8, -4
            0x74, 5, // je done
            0xe8, 21, 0, 0, 0, // call thunk at entry+64
            0x48, 0x89, 0xd8, // done: mov rax, rbx
            0x48, 0x83, 0xc4, 32, 0x5b, 0xc3, // add rsp, 32; pop rbx; ret
        ];
        let render = |caller: &[u8], read_only, symbol| {
            let (image, entry) =
                fixture_with_caller(caller, &[], false, 0, ("vcruntime140.dll", symbol));
            let image = if read_only {
                fixture_with_read_only_iat(&image, entry)
            } else {
                image
            };
            image
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap()
        };
        let positive = render(&caller, true, "memset");
        assert_eq!(positive.dialect, Some(Dialect::C), "{}", positive.source);
        assert!(
            positive
                .source
                .contains("aletheia_import_vcruntime140__memset(")
        );
        assert!(positive.source.contains("store_u8("));
        assert_eq!(positive.import_calls.len(), 1);
        // Proof failures no longer refuse: the fill writes degrade to
        // honest opaque stores and the import call keeps its static binding,
        // which is what an analyst-grade decompiler emits for these shapes.
        let writable = render(&caller, false, "memset");
        assert_eq!(writable.dialect, Some(Dialect::C), "{}", writable.source);
        let copy = render(&caller, true, "memcpy");
        assert_eq!(copy.dialect, Some(Dialect::C), "{}", copy.source);

        for (offset, byte) in [
            (8, 0x41),  // truncated length guard
            (11, 0),    // insufficient floor
            (12, 0x7e), // signed guard
            (23, 0x80), // mask only AL, leaving the upper bias unconstrained
            (31, 0xd0), // sub r8, rdx
            (35, 0xf8), // a different rounding mask
        ] {
            let mut changed = caller;
            changed[offset] = byte;
            let result = render(&changed, true, "memset");
            assert_eq!(
                result.dialect,
                Some(Dialect::C),
                "mutation at {offset}\n{}",
                result.source
            );
        }

        let earlier = [
            &caller[..8],
            &[0xe8, 51, 0, 0, 0], // returning call before the guarded span
            &caller[8..38],
            &[0xe8, 16, 0, 0, 0], // original fill moved five bytes later
            &caller[43..],
        ]
        .concat();
        // The interleaved unproven call shifts the fill body enough that the
        // byte writes no longer carry opaque provenance, so this shape stays
        // evidence for now.
        assert_eq!(
            render(&earlier, true, "memset").dialect,
            Some(Dialect::Evidence)
        );

        let later = [
            &caller[..43],
            &[0xe8, 16, 0, 0, 0], // a second import binding is needed after the fill
            &caller[43..],
        ]
        .concat();
        let (image, entry) =
            fixture_with_caller(&later, &[], false, 0, ("vcruntime140.dll", "memset"));
        let image = fixture_with_read_only_iat(&image, entry);
        let report = image
            .decompile_c_preview(entry.into(), 64, Options::default(), Cancellation::NEVER)
            .unwrap();
        // A second import binding after the fill is outside the degraded
        // shapes the renderer currently admits, so this stays evidence.
        assert_eq!(report.decompiled.dialect, Some(Dialect::Evidence));
    }

    #[test]
    fn affine_string_copy_summary_requires_the_original_cursor_and_nul_test() {
        let body = [
            0x0f, 0xb6, 0x02, // movzx eax,byte [rdx]
            0x88, 0x01, // mov [rcx],al
            0x84, 0xc0, // test al,al
            0x74, 18, // je done
            0x48, 0x29, 0xca, // sub rdx,rcx
            0x90, 0x0f, 0xb6, 0x44, 0x0a, 1, // loop: movzx eax,byte [rdx+rcx+1]
            0x48, 0xff, 0xc1, // inc rcx
            0x88, 0x01, // mov [rcx],al
            0x84, 0xc0, // test al,al
            0x75, 0xf2, // jne loop
            0x48, 0x89, 0xc8, 0xc3, // done: mov rax,rcx; ret
        ];
        for mutation in [
            None,
            Some((4, 0x02)),  // First store uses the wrong object.
            Some((7, 0x75)),  // Enter the loop on a leading NUL.
            Some((8, 12)),    // Alternate native entry reaches the store.
            Some((9, 0x40)),  // Truncate the pointer difference.
            Some((17, 2)),    // Advance the read relative to the write.
            Some((18, 0x40)), // Truncate the destination cursor.
            Some((24, 0xe4)), // Test AH rather than the copied AL.
            Some((25, 0x74)), // Repeat on NUL rather than a nonzero byte.
        ] {
            let mut candidate = body;
            if let Some((at, byte)) = mutation {
                candidate[at] = byte;
            }
            let (image, entry) = fixture(&candidate, false, 0, ("vcruntime140.dll", "memcpy"));
            let analysis = image.analyze_ir(entry.into(), 64).unwrap();
            let site = &analysis.frame.call_sites[0];
            assert_eq!(site.closed_integer_leaf, mutation.is_none(), "{mutation:?}");
            if mutation.is_none() {
                assert_eq!(site.arguments.len(), 2);
                for argument in &site.arguments {
                    assert_eq!(argument.minimum_object_size, Some(0));
                    assert!(!argument.relocatable_pointer);
                }
                assert!(
                    site.pointer_memory
                        .is_some_and(|memory| memory.reads && memory.writes)
                );
            }
            let c = image
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(
                c.dialect == Some(Dialect::C),
                mutation.is_none(),
                "{mutation:?}: {}",
                c.source
            );
        }
    }

    #[test]
    fn composed_append_requires_the_exact_scanned_base_and_full_length() {
        const APPEND: usize = 0x30;
        const LENGTH: usize = 0x70;
        const COPY: usize = 0xa0;
        let caller = [
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0xe8, 0x27, 0, 0, 0, // call append
            0x48, 0x83, 0xc4, 40, 0xc3,
        ];
        let append = [
            0x53, 0x56, // push rbx; push rsi
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0x48, 0x89, 0xcb, // mov rbx,rcx
            0x48, 0x89, 0xd6, // mov rsi,rdx
            0xe8, 0x2f, 0, 0, 0, // call length
            0x48, 0x8d, 0x0c, 0x03, // lea rcx,[rbx+rax]
            0x48, 0x89, 0xf2, // mov rdx,rsi
            0xe8, 0x53, 0, 0, 0, // call copy
            0x48, 0x89, 0xd8, // mov rax,rbx
            0x48, 0x83, 0xc4, 40, 0x5e, 0x5b, 0xc3,
        ];
        let length = [
            0x80, 0x39, 0, // cmp byte [rcx],0
            0x48, 0x89, 0xc8, // mov rax,rcx
            0x74, 8, // je done
            0x48, 0xff, 0xc1, // loop: inc rcx
            0x80, 0x39, 0, // cmp byte [rcx],0
            0x75, 0xf8, // jne loop
            0x48, 0x29, 0xc1, // done: sub rcx,rax
            0x48, 0x89, 0xc8, 0xc3,
        ];
        let copy = [
            0x48, 0x89, 0xc8, // mov rax,rcx
            0x44, 0x8a, 0x0a, // loop: mov r9b,[rdx]
            0x44, 0x88, 0x09, // mov [rcx],r9b
            0x45, 0x84, 0xc9, // test r9b,r9b
            0x74, 8, // je done
            0x48, 0xff, 0xc1, 0x48, 0xff, 0xc2, // inc rcx; inc rdx
            0xeb, 0xed, // jmp loop
            0xc3,
        ];
        for (mutation, writable) in [
            (None, false),
            (Some((APPEND + 20, 0x06)), false), // Different base.
            (Some((APPEND + 20, 0x43)), false), // Scaled offset.
            (Some((APPEND + 17, 0x40)), false), // Truncated pointer result.
            (Some((APPEND + 20, 0x13)), false), // Clobbered RDX as the offset.
            (Some((LENGTH + 17, 0x01)), false), // Add instead of subtract in the reader.
            (None, true),                       // Mutable code page.
        ] {
            let mut text = [0xcc; COPY + 23];
            for (at, body) in [
                (0, caller.as_slice()),
                (APPEND, &append),
                (LENGTH, &length),
                (COPY, &copy),
            ] {
                text[at..at + body.len()].copy_from_slice(body);
            }
            if let Some((at, byte)) = mutation {
                text[at] = byte;
            }
            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let section = builder.section(
                ".text",
                &text,
                CODE | if writable { 0x8000_0000 } else { 0 },
            );
            let entry = builder.section_rva(section);
            builder.entry(section, 0);
            let image = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let append_rva = entry + APPEND as u32;
            let accepted = mutation.is_none() && !writable;
            let frame = image.analyze_ir(entry.into(), 100).unwrap().frame;
            assert_eq!(
                frame.call_sites[0].closed_integer_summary, accepted,
                "{mutation:?}/{writable}"
            );
            let inner = image.analyze_ir(append_rva.into(), 100).unwrap();
            assert_eq!(
                inner.frame.call_sites[0].byte_length_argument,
                (mutation != Some((LENGTH + 17, 0x01))).then_some(1)
            );
            for rva in [entry, append_rva] {
                let rendered = image
                    .decompile_with_renderer(
                        rva.into(),
                        100,
                        Options::default(),
                        Renderer::C,
                        Cancellation::NEVER,
                    )
                    .unwrap();
                assert_eq!(
                    rendered.dialect == Some(Dialect::C),
                    accepted,
                    "{mutation:?}/{writable}: {}",
                    rendered.source
                );
            }
        }
    }

    #[test]
    fn tail_copy_uses_a_closed_local_summary_with_restored_stack() {
        for (caller, read_only, accepted) in [
            (&[0xeb, 30][..], true, true), // jmp wrapper
            (&[0xeb, 30][..], false, false),
            (&[0x48, 0x83, 0xec, 8, 0xeb, 26][..], true, false), // sub rsp,8; jmp wrapper
            (&[0x48, 0x89, 0x14, 0x24, 0xeb, 26][..], true, false), // mov [rsp],rdx; jmp wrapper
        ] {
            let (image, entry) =
                fixture_with_caller(caller, &WRAPPER, true, 0, ("vcruntime140.dll", "memcpy"));
            let image = if read_only {
                fixture_with_read_only_iat(&image, entry)
            } else {
                image
            };
            let view = image.disassemble_function(entry.into(), 64).unwrap();
            let (c, prepared) = image
                .decompile_view(
                    &view,
                    Options::default(),
                    Some(Renderer::C),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect == Some(Dialect::C), accepted, "{}", c.source);
            if accepted {
                let prepared = prepared.unwrap();
                assert_eq!(prepared.ir.instructions.len(), 1);
                let frame = prepared.frame.unwrap();
                let site = &frame.call_sites[0];
                assert_eq!(site.target_rva, entry + 32);
                assert!(site.tail && site.closed_integer_summary);
                assert_eq!(site.arguments[0].minimum_object_size, Some(0));
                assert!(site.pointer_memory.is_some_and(|memory| memory.writes));
                assert!(
                    c.source
                        .contains(&format!("return aletheia_call_{:x}", entry + 32))
                );
            }
        }
    }

    #[test]
    fn c_tail_conditionals_keep_the_wrapper_and_the_shared_return() {
        let caller = [
            0x48, 0x85, 0xc9, 0x74, 16, // test rcx,rcx; je shared
            0x4d, 0x85, 0xc0, 0x75, 2, // test r8,r8; jne inline
            0xeb, 20, // jmp wrapper at entry+32
            0x48, 0x39, 0xca, 0x75, 4, // inline: cmp rdx,rcx; jne shared
            0x48, 0x89, 0xd0, 0xc3, // return rdx
            0x48, 0x89, 0xc8, 0xc3, // shared: return rcx
        ];
        let (image, entry) =
            fixture_with_caller(&caller, &WRAPPER, true, 0, ("vcruntime140.dll", "memcpy"));
        let image = fixture_with_read_only_iat(&image, entry);
        let report = image
            .decompile_c_preview(entry.into(), 100, Options::default(), Cancellation::NEVER)
            .unwrap();
        let c = report.decompiled;
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        assert!(
            c.source
                .contains(&format!("return aletheia_call_{:x}", entry + 32)),
            "{}",
            c.source,
        );
        assert_eq!(c.ast.unwrap().metrics.gotos, 0, "{}", c.source);
    }

    #[test]
    fn cursor_writes_refuse_a_later_import_binding() {
        let body = [
            0x48, 0x89, 0xc8, // mov rax,rcx
            0x4d, 0x85, 0xc0, 0x74, 17, // test r8,r8; je done
            0x44, 0x8a, 0x0a, // loop: mov r9b,[rdx]
            0x44, 0x88, 0x09, // mov [rcx],r9b
            0x48, 0xff, 0xc2, // inc rdx
            0x48, 0xff, 0xc1, // inc rcx
            0x49, 0xff, 0xc8, 0x75, 0xef, // dec r8; jne loop
            0xc3,
        ];
        let caller = [
            &CALLER[..9],
            &[0x89, 0xc1, 0xba, 1, 0, 0, 0], // mov ecx,eax; mov edx,1
            &[0xe8, 43, 0, 0, 0],            // call the rotate thunk at entry+64
            &CALLER[9..],
        ]
        .concat();
        let (snapshot, entry) = fixture_with_caller(
            &caller,
            &body,
            false,
            0,
            ("api-ms-win-crt-utility-l1-1-0.dll", "_rotl"),
        );
        let analysis = snapshot.analyze_ir(entry.into(), 64).unwrap();
        let writer = &analysis.frame.call_sites[0];
        assert!(writer.has_closed_integer_proof());
        assert!(writer.pointer_memory.is_some_and(|effect| effect.writes));
        let report = snapshot
            .decompile_c_preview(entry.into(), 64, Options::default(), Cancellation::NEVER)
            .unwrap();
        assert_eq!(report.decompiled.dialect, Some(Dialect::Evidence));
        assert_eq!(
            report.engines[&crate::engines::EngineId::Decompiler]
                .value
                .as_ref()
                .unwrap()
                .refusal,
            Some(crate::decompile::CRefusal::UnsupportedInstruction {
                address: writer.source.va
            }),
        );
    }

    #[test]
    fn predicate_retry_keeps_the_original_rotate_call_binding() {
        const LIBRARY: &str = "api-ms-win-crt-utility-l1-1-0.dll";
        for (condition, branch, library, symbol, slot_delta, expected) in [
            ([0x31, 0xc0], 0x74, LIBRARY, "_rotl64", 0, Dialect::C),
            ([0x31, 0xc0], 0x75, LIBRARY, "_rotl64", 0, Dialect::Evidence),
            ([0x85, 0xd2], 0x74, LIBRARY, "_rotl64", 0, Dialect::Evidence),
            (
                [0x31, 0xc0],
                0x74,
                "sample.dll",
                "_rotl64",
                0,
                Dialect::Evidence,
            ),
            ([0x31, 0xc0], 0x74, LIBRARY, "_rotl64", 8, Dialect::Evidence),
            ([0x31, 0xc0], 0x74, LIBRARY, "_rotl", 0, Dialect::Evidence),
        ] {
            let mut body = WRAPPER[..9].to_vec();
            body.extend(condition);
            body.extend([branch, 4, 0x0f, 0xb6, 0x04, 0x11]); // branch past movzx eax,[rcx+rdx]
            let call_offset = body.len() as u32;
            let displacement = 32 - (body.len() as i32 + 5);
            body.push(0xe8);
            body.extend(displacement.to_le_bytes());
            body.extend([0x48, 0x83, 0xc0, 7]); // add rax,7 observes the full result
            body.extend(&WRAPPER[19..]);
            let (snapshot, entry) = fixture(&body, true, slot_delta, (library, symbol));
            let root = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(
                root.dialect,
                Some(expected),
                "{condition:x?} {branch:#x} {library} {symbol}: {}",
                root.source
            );
            if expected == Dialect::C {
                let report = snapshot.analyze_ir(entry.into(), 64).unwrap();
                let site = &report.frame.call_sites[0];
                assert!(site.closed_integer_summary);
                assert_eq!(site.observed_result.as_ref().unwrap().width, Width::W64);
                assert!(root.import_calls.is_empty());
                let wrapper = u64::from(entry + 32);
                let raw = snapshot.lift_ir(wrapper, 64).unwrap();
                let child = snapshot.analyze_ir(wrapper, 64).unwrap();
                assert_eq!(child.ir, raw);
                assert!(raw.instructions.iter().any(|instruction| matches!(
                    instruction.operation,
                    Operation::Move { source: Value::Read { location: Location::Memory { address, .. } }, .. }
                        if address.index == Some(Gpr::Rdx)
                )));
                let c = snapshot
                    .decompile_with_renderer(
                        wrapper,
                        64,
                        Options::default(),
                        Renderer::C,
                        Cancellation::NEVER,
                    )
                    .unwrap();
                assert_eq!(c.dialect, Some(Dialect::C));
                let [import] = c.import_calls.as_slice() else {
                    panic!("one retained rotate call")
                };
                let call = raw
                    .instructions
                    .iter()
                    .find(|instruction| instruction.source.rva == Some(entry + 32 + call_offset))
                    .unwrap();
                assert_eq!(import.source, call.source);
                assert_eq!(import.symbol, symbol);
                assert_eq!(import.library, library);
                let Operation::Call {
                    target: Target::Direct { va },
                    ..
                } = call.operation
                else {
                    panic!("direct rotate thunk")
                };
                let (thunk, slot) = snapshot.import_thunk(va).unwrap();
                assert_eq!(import.thunk, Some(thunk));
                assert_eq!(import.slot_va, snapshot.pe.image_base + u64::from(slot));
            }
        }
    }

    #[test]
    fn rotate_summaries_keep_only_spills_outside_the_outgoing_home_area() {
        const LIBRARY: &str = "api-ms-win-crt-utility-l1-1-0.dll";
        for (offset, library, slot_delta, expected) in [
            (32, LIBRARY, 0, Dialect::C),
            (24, LIBRARY, 0, Dialect::Evidence),
            (32, "sample.dll", 0, Dialect::Evidence),
            (32, LIBRARY, 8, Dialect::Evidence),
        ] {
            let mut body = WRAPPER[..9].to_vec();
            body.extend([0x89, 0x4c, 0x24, offset]); // mov dword [rsp+offset],ecx
            let displacement = 32 - (body.len() as i32 + 5);
            body.push(0xe8); // call import thunk, 32 bytes after wrapper start
            body.extend(displacement.to_le_bytes());
            body.extend([0x03, 0x44, 0x24, offset]); // add eax,[rsp+offset]
            body.extend(&WRAPPER[19..]);
            let (snapshot, entry) = fixture(&body, true, slot_delta, (library, "_rotl"));
            let analysis = snapshot.analyze_ir(u64::from(entry), 64).unwrap();
            assert_eq!(
                analysis.frame.call_sites[0].closed_integer_summary,
                expected == Dialect::C
            );
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(
                c.dialect,
                Some(expected),
                "{offset} {library}: {}",
                c.source
            );
        }
    }

    #[test]
    fn unproved_wrappers_keep_evidence() {
        let mut wrong_home = WRAPPER;
        wrong_home[13] = 0x38;
        let mut wrong_register = WRAPPER;
        wrong_register[11] = 0x54;
        let mut wrong_restore = WRAPPER;
        wrong_restore[22] = 0x20;
        for (wrapper, record, slot_delta) in [
            (wrong_home, true, 0),
            (wrong_register, true, 0),
            (wrong_restore, true, 0),
            (WRAPPER, false, 0),
            (WRAPPER, true, 8),
        ] {
            let (snapshot, entry) =
                fixture(&wrapper, record, slot_delta, ("vcruntime140.dll", "memcpy"));
            let c = snapshot
                .decompile_with_renderer(
                    entry.into(),
                    64,
                    Options::default(),
                    Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
        }
    }
}
