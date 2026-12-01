//! Assign deterministic evaluator-only addresses to named PE imports.

use super::{MAX_PAGE_BYTES, PlanError, ValidationError};
use crate::cancellation::Cancellation;
use crate::decompile::native::import_targets;
use crate::ir::flow::Layout;
use crate::ir::{Function, Operation, Target};
use crate::win32_api::ImportCall;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct SyntheticImport {
    pub slot_va: u64,
    pub library: String,
    pub symbol: String,
    /// An identity in this replay plan. It is never a host API address.
    pub target: u64,
}

#[derive(Default)]
pub(super) struct Bindings {
    pub(super) slots: Vec<SyntheticImport>,
    pub(super) tails: BTreeMap<u64, u64>,
}

pub(super) fn bind(
    ir: &Function,
    imports: &[ImportCall],
    cancel: Cancellation<'_>,
) -> Result<Bindings, ValidationError> {
    if imports.is_empty() {
        return Ok(Bindings::default());
    }
    if imports.len() > MAX_PAGE_BYTES / size_of::<u64>() {
        return Err(PlanError::PageBudget.into());
    }
    let layout = Layout::new(ir, cancel)?;
    let mut reserved = BTreeSet::new();
    for instruction in &ir.instructions {
        cancel.check()?;
        reserved.insert(instruction.source.va);
        if let Operation::Call { target, return_va } = instruction.operation {
            reserved.insert(return_va);
            if let Target::Direct { va } = target {
                reserved.insert(va);
            }
        }
    }
    reserved.extend(ir.indirect_targets.iter().map(|target| target.target_va));

    let mut slots = BTreeMap::new();
    let mut tail_sites = BTreeMap::<u64, Vec<u64>>::new();
    for import in imports {
        cancel.check()?;
        let source = import.source;
        let Some(at) = layout.index(source.va) else {
            return Err(ValidationError::ImportSite(source.va));
        };
        if ir.instructions[at].source != source {
            return Err(ValidationError::ImportSite(source.va));
        }
        let direct = matches!(
            ir.instructions[at].operation,
            Operation::Call { target: Target::Direct { va }, .. }
                if layout.index(va).is_none()
                    && import.thunk.is_some_and(|thunk| thunk.va == va)
        );
        if import_targets::at_tail(&layout, at)
            .is_some_and(|target| target.slot_va == import.slot_va)
        {
            tail_sites
                .entry(import.slot_va)
                .or_default()
                .push(source.va);
        } else if !direct
            && import_targets::at_call(&layout, at)
                .is_none_or(|target| target.slot_va != import.slot_va)
        {
            return Err(ValidationError::ImportSite(source.va));
        }
        let library = import.library.to_ascii_lowercase();
        let library = library.strip_suffix(".dll").unwrap_or(&library);
        let identity = (library.to_owned(), import.symbol.as_str());
        if let Some(previous) = slots.insert(import.slot_va, identity.clone())
            && previous != identity
        {
            return Err(ValidationError::ImportMemory(import.slot_va));
        }
    }

    // Use values above typical image addresses and within JSON's exact
    // integer range. Skip any value that already identifies native code.
    let mut targets = 0x7fff_f000_0000..=0x7fff_ffff_ffff;
    let mut identities = BTreeMap::new();
    let mut bindings = Bindings {
        slots: Vec::with_capacity(slots.len()),
        tails: BTreeMap::new(),
    };
    for (slot_va, (library, symbol)) in slots {
        cancel.check()?;
        let target = match identities.entry((library.clone(), symbol)) {
            std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let target = targets
                    .find(|target| !reserved.contains(target))
                    .ok_or(ValidationError::ImportTargetBudget)?;
                *entry.insert(target)
            }
        };
        for source in tail_sites.remove(&slot_va).into_iter().flatten() {
            bindings.tails.insert(source, target);
        }
        bindings.slots.push(SyntheticImport {
            slot_va,
            library,
            symbol: symbol.to_owned(),
            target,
        });
    }
    Ok(bindings)
}
