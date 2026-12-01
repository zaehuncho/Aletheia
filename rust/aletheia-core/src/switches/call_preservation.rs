//! File-backed evidence for table-base registers that survive a local call.

use super::{ProofInput, recover_with_calls};
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::{self, CodeRegion, DisassemblyLimits};
use crate::ir::flow::Layout;
use crate::ir::liveness::{self, RegSet};
use crate::ir::{self, Gpr, Operation};
use crate::pe::{self, PeInfo, X64FunctionTable, function_catalog::FunctionCatalog};
use std::collections::BTreeMap;

const MAX_CALLEES: usize = 8;
const MAX_CALLEE_BYTES: usize = 4096;
const MAX_CALLEE_INSTRUCTIONS: usize = 256;

const NONVOLATILE: RegSet =
    RegSet::WIN64_RETURN.difference(RegSet::gpr(Gpr::Rax).union(RegSet::gpr(Gpr::Rsp)));

pub(super) fn is_nonvolatile(register: Gpr) -> bool {
    NONVOLATILE.contains_gpr(register)
}

#[derive(Clone, Copy)]
pub(crate) struct CallImage<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pe: &'a PeInfo,
    pub(crate) catalog: &'a FunctionCatalog,
    pub(crate) runtime_functions: &'a X64FunctionTable,
}

pub(crate) struct CallPreservation<'a> {
    image: Option<CallImage<'a>>,
    pub(crate) checked: BTreeMap<u64, RegSet>,
}

impl<'a> CallPreservation<'a> {
    pub(crate) fn new(image: Option<CallImage<'a>>) -> Self {
        Self {
            image,
            checked: BTreeMap::new(),
        }
    }

    pub(crate) fn include(
        &mut self,
        targets: impl IntoIterator<Item = u64>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let Some(image) = self.image else {
            return Ok(());
        };
        for target in targets {
            cancel.check()?;
            if self.checked.len() >= MAX_CALLEES {
                break;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = self.checked.entry(target) {
                entry.insert(image.prove(target, cancel)?.unwrap_or(RegSet::EMPTY));
            }
        }
        Ok(())
    }
}

impl CallImage<'_> {
    fn region(&self, target: u64) -> Option<(u32, CodeRegion<'_>)> {
        let rva = u32::try_from(target.checked_sub(self.pe.image_base)?).ok()?;
        let unwind =
            pe::unwind::for_entry(self.bytes, self.pe, self.runtime_functions, rva).ok()??;
        if unwind.handler_flags != 0 {
            return None;
        }
        let end = unwind.range.end_rva;
        let size = usize::try_from(end.checked_sub(rva)?).ok()?;
        if size == 0 || size > MAX_CALLEE_BYTES {
            return None;
        }
        let mut sections = self.pe.sections.iter().filter(|section| {
            section.vaddr < end
                && u64::from(rva)
                    < u64::from(section.vaddr) + u64::from(section.raw_size.max(section.vsize))
        });
        let section = sections.next()?;
        if !section.executable || section.writable || sections.next().is_some() {
            return None;
        }
        let (start, _) = pe::rva_range(
            std::slice::from_ref(section),
            0,
            rva,
            size,
            self.bytes.len(),
        )?;
        Some((
            rva,
            CodeRegion {
                base: target,
                bytes: self.bytes.get(start..start + size)?,
            },
        ))
    }

    fn prove(&self, target: u64, cancel: Cancellation<'_>) -> Result<Option<RegSet>, Cancelled> {
        let Some((entry_rva, region)) = self.region(target) else {
            return Ok(None);
        };
        let Some(loader_slots) = pe::loader_owned_pointer_range(self.bytes, self.pe) else {
            return Ok(None);
        };
        let start = u64::from(entry_rva);
        if !loader_slots.is_empty()
            && loader_slots.start < start + region.bytes.len() as u64
            && start < loader_slots.end
        {
            return Ok(None);
        }
        let regions = [region];
        let limits = DisassemblyLimits {
            max_instructions: MAX_CALLEE_INSTRUCTIONS,
            max_decode_attempts: MAX_CALLEE_INSTRUCTIONS * 4,
            max_work_items: MAX_CALLEE_INSTRUCTIONS * 4 + 64,
            follow_calls: false,
        };
        let mut decoded =
            disasm::disassemble_regions_cancellable(&regions, &[target], 64, limits, cancel)?;
        if !closed_decode(&decoded) || decoded.instructions.iter().any(|i| i.is_call) {
            return Ok(None);
        }
        let input = ProofInput {
            bytes: self.bytes,
            pe: self.pe,
            catalog: self.catalog,
            runtime_functions: self.runtime_functions,
            entry_rva,
            regions: &regions,
            call_regions: &regions,
            loader_slots: Some(loader_slots),
        };
        // A callee may dispatch through a verified table. It cannot in turn
        // borrow a register guarantee from a deeper callee.
        let (tables, indirect) = recover_with_calls(
            &mut decoded,
            &input,
            limits,
            &mut Vec::new(),
            &mut CallPreservation::new(None),
            cancel,
        )?;
        if !closed_decode(&decoded)
            || !indirect.is_empty()
            || tables.iter().any(|table| !table.outside_loader_slots)
        {
            return Ok(None);
        }
        let mut function = ir::lift_function(
            Some(self.pe.image_base),
            target,
            &decoded.instructions,
            Vec::new(),
            cancel,
        )?;
        function.jump_tables = tables;
        let layout = Layout::new(&function, cancel)?;
        if layout.overlapping {
            return Ok(None);
        }
        let mut preserved = NONVOLATILE;
        let mut has_return = false;
        for instruction in &function.instructions {
            cancel.check()?;
            let operation = &instruction.operation;
            let flow = function.successors(instruction);
            if matches!(
                operation,
                Operation::Call { .. }
                    | Operation::Unknown { .. }
                    | Operation::Return { stack_adjust: 1.. }
            ) || flow.unresolved
                || flow.addresses().any(|va| layout.index(va).is_none())
            {
                return Ok(None);
            }
            has_return |= matches!(operation, Operation::Return { stack_adjust: 0 });
            let effects = liveness::effects(operation);
            if effects.untracked {
                return Ok(None);
            }
            for written in effects.defs.gprs() {
                preserved = preserved.difference(RegSet::gpr(written));
            }
        }
        Ok(has_return.then_some(preserved))
    }
}

fn closed_decode(decoded: &disasm::DisassemblyResult) -> bool {
    decoded.diagnostics.complete
        && decoded.diagnostics.invalid_instructions == 0
        && decoded.diagnostics.out_of_range_targets == 0
}
