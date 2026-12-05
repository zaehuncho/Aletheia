//! Separate a file-backed Win64 tail destination from the caller's decompilation.

use super::{AnalysisError, AnalysisSnapshot, DisassemblyScope};
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::{DisassemblyLimits, disassemble_regions_cancellable};
use crate::ir::{
    self, Function, Gpr, Operation, Target,
    calls::{
        CALLEE_INSTRUCTIONS, MAX_CALLEES, MAX_SITES,
        graph::{LocalFunction, SummaryOptions},
        tail::TailCallees,
    },
    frame::{self, AccessKind, Analysis, StackState, WIN64_HOME_BYTES},
    liveness,
};
use crate::pe::{X64FunctionRange, function_catalog::FunctionSource, unwind};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TAIL_RANGES: usize = 32;
pub(super) const VERIFIED_TAIL_INSTRUCTIONS: u32 = 512;
const WITNESS_RANGES_PER_SIDE: usize = 8;
const WITNESS_INSTRUCTIONS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TailBoundary {
    Unwind,
    Export,
    DirectCall,
    SharedTail,
}

#[derive(Clone, Copy)]
struct TailBounds {
    range: X64FunctionRange,
    boundary: TailBoundary,
}

impl TailBounds {
    fn instruction_limit(self) -> u32 {
        if self.boundary == TailBoundary::Unwind {
            VERIFIED_TAIL_INSTRUCTIONS
        } else {
            CALLEE_INSTRUCTIONS
        }
    }
}

pub(super) struct PeTailScope {
    pub(super) function: Function,
    pub(super) evidence: TailEvidence,
}

#[derive(Default)]
pub(super) struct TailEvidence {
    pub(super) transfers: BTreeMap<u64, u64>,
    pub(super) procedure_jumps: BTreeMap<u64, u64>,
    pub(super) callees: TailCallees,
}

#[derive(Default)]
struct TailBody {
    addresses: BTreeSet<u64>,
    transfers: BTreeMap<u64, u64>,
    ranges: BTreeMap<u32, X64FunctionRange>,
}

impl AnalysisSnapshot {
    pub(super) fn prove_pe_tail_scope(
        &self,
        original: &Function,
        cancel: Cancellation<'_>,
    ) -> Result<Option<PeTailScope>, AnalysisError> {
        if original.seh.is_some() || original.cxx_eh.is_some() {
            return Ok(None);
        }
        let Some(entry) = original
            .entry_va
            .checked_sub(self.pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
        else {
            return Ok(None);
        };
        if !unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, entry)
            .is_ok_and(|info| info.is_none_or(|info| info.handler_flags == 0))
            || original.instructions.windows(2).any(|pair| {
                pair[0]
                    .source
                    .next_va()
                    .is_none_or(|end| end > pair[1].source.va)
            })
        {
            return Ok(None);
        }

        let catalog = &self.function_catalog.candidates;
        let exported = catalog
            .binary_search_by_key(&entry, |candidate| candidate.rva)
            .is_ok_and(|index| catalog[index].sources.contains(&FunctionSource::Export));
        let mut ordinary_entries = BTreeSet::new();
        if exported {
            for instruction in &original.instructions {
                cancel.check()?;
                if !matches!(
                    instruction.operation,
                    Operation::Jump {
                        target: Target::Direct { .. }
                    }
                ) {
                    ordinary_entries.extend(original.successors(instruction).addresses());
                }
            }
        }
        let mut candidates = BTreeMap::new();
        let mut private = BTreeMap::new();
        for instruction in &original.instructions {
            cancel.check()?;
            let Operation::Jump {
                target: Target::Direct { va },
            } = instruction.operation
            else {
                continue;
            };
            if va == original.entry_va || candidates.contains_key(&va) || private.contains_key(&va)
            {
                continue;
            }
            let Some(rva) = va
                .checked_sub(self.pe.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
            else {
                continue;
            };
            if let Some(bounds) = self.tail_bounds(rva) {
                candidates.insert(va, bounds);
                if candidates.len() > MAX_CALLEES {
                    return Ok(None);
                }
            } else if private.len() < MAX_CALLEES
                && let Some(source_rva) = instruction.source.rva
            {
                let crossed_entry = catalog.partition_point(|entry| entry.rva <= source_rva)
                    != catalog.partition_point(|entry| entry.rva <= rva);
                let shared =
                    exported && entry < rva && source_rva < rva && !ordinary_entries.contains(&va);
                if (crossed_entry || shared)
                    && let Some(bounds) = self.file_tail_bounds(rva, TailBoundary::DirectCall)
                {
                    private.insert(va, (bounds, crossed_entry, shared));
                }
            }
        }
        if !private.is_empty() && candidates.len() < MAX_CALLEES {
            let mut witnessed = candidates.clone();
            for (va, (mut bounds, crossed_entry, shared)) in private {
                cancel.check()?;
                let rva = bounds.range.start_rva;
                if crossed_entry && self.has_independent_call(original, rva, va, cancel)? {
                    witnessed.insert(va, bounds);
                } else if shared && self.has_exported_tail(original, rva, va, bounds, cancel)? {
                    bounds.boundary = TailBoundary::SharedTail;
                    witnessed.insert(va, bounds);
                }
                if witnessed.len() == MAX_CALLEES {
                    break;
                }
            }
            if witnessed.len() > candidates.len()
                && let Some(scope) = self.scope_pe_tails(original, &witnessed, cancel)?
            {
                return Ok(Some(scope));
            }
        }
        self.scope_pe_tails(original, &candidates, cancel)
    }

    fn scope_pe_tails(
        &self,
        original: &Function,
        candidates: &BTreeMap<u64, TailBounds>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<PeTailScope>, AnalysisError> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let Some(root) = self.tail_body(original, original.entry_va, None, candidates, cancel)?
        else {
            return Ok(None);
        };
        if root.transfers.is_empty() {
            return Ok(None);
        }
        let mut scoped = original.clone();
        scoped
            .instructions
            .retain(|instruction| root.addresses.contains(&instruction.source.va));
        scoped
            .jump_tables
            .retain(|table| root.addresses.contains(&table.dispatch_va));
        scoped
            .indirect_targets
            .retain(|target| root.addresses.contains(&target.source_va));
        let proved_frame = self.prove_tail_frame(&scoped, &root.transfers, cancel)?;
        if !proved_frame && !self.has_independent_jump_ranges(&scoped, &root.transfers) {
            return Ok(None);
        }
        let direct_callees: BTreeSet<_> = root.transfers.values().copied().collect();
        if let Some(first_shared) = direct_callees
            .iter()
            .find(|va| candidates[va].boundary == TailBoundary::SharedTail)
            && scoped.instructions.iter().any(|instruction| {
                instruction
                    .source
                    .next_va()
                    .is_none_or(|end| end > *first_shared)
            })
        {
            return Ok(None);
        }
        let mut pending: Vec<_> = direct_callees.iter().copied().collect();
        let mut entries = BTreeSet::new();
        let mut site_count = root.transfers.len();
        let mut owned = root.addresses.clone();

        // Every callee has its own file-backed decode and stack proof.
        // The union of these bodies must account for the original lift.
        let mut callees = BTreeMap::new();
        while let Some(va) = pending.pop() {
            cancel.check()?;
            if !entries.insert(va) {
                continue;
            }
            let bounds = candidates[&va];
            let Some(body) = self.tail_body(original, va, Some(bounds), candidates, cancel)? else {
                return Ok(None);
            };
            site_count += body.transfers.len();
            if site_count > MAX_SITES || body.addresses.iter().any(|&addr| !owned.insert(addr)) {
                return Ok(None);
            }
            let ranges: Vec<_> = body.ranges.into_values().collect();
            let mut view = match self.disassemble_scoped(
                va,
                bounds.instruction_limit(),
                false,
                Some(DisassemblyScope::PeRanges(&ranges)),
                cancel,
            ) {
                Ok(view) => view,
                Err(error @ AnalysisError::Cancelled(_)) => return Err(error),
                Err(_) => return Ok(None),
            };
            self.attach_exception_data(&mut view, cancel)?;
            if !view.diagnostics.complete || view.diagnostics.invalid_instructions != 0 {
                return Ok(None);
            }
            let decoded = self.lift_view(&view, cancel)?;
            if decoded.instructions.len() != body.addresses.len()
                || decoded.instructions.iter().any(|instruction| {
                    let va = instruction.source.va;
                    !body.addresses.contains(&va)
                        || instruction_at(original, va) != Some(instruction)
                        || decoded.jump_table(va) != original.jump_table(va)
                        || decoded.indirect_target(va) != original.indirect_target(va)
                })
            {
                return Ok(None);
            }
            let boundary = bounds.boundary;
            if matches!(
                boundary,
                TailBoundary::DirectCall | TailBoundary::SharedTail
            ) && (!body.transfers.is_empty() || !unwind_free_leaf(&decoded))
                || boundary == TailBoundary::SharedTail && !direct_callees.contains(&va)
            {
                return Ok(None);
            }
            if body.transfers.is_empty() {
                if !decoded
                    .instructions
                    .iter()
                    .any(|instruction| matches!(instruction.operation, Operation::Return { .. }))
                {
                    return Ok(None);
                }
                if !proved_frame {
                    continue;
                }
                let callee = if decoded.instructions.len() <= CALLEE_INSTRUCTIONS as usize {
                    self.local_callee_ir(view.base_rva, decoded, cancel)?
                } else {
                    None
                };
                if let Some(callee) = callee {
                    if direct_callees.contains(&va) {
                        callees.insert(va, callee);
                    }
                } else if boundary != TailBoundary::Unwind {
                    // An exact independent unwind scope establishes structural
                    // ownership even if this body cannot serve as a C hook.
                    return Ok(None);
                }
            } else {
                if !self.prove_tail_frame(&decoded, &body.transfers, cancel)? {
                    return Ok(None);
                }
                pending.extend(body.transfers.values().copied());
            }
        }
        if owned.len() != original.instructions.len() {
            return Ok(None);
        }
        if !proved_frame {
            return Ok(Some(PeTailScope {
                function: scoped,
                evidence: TailEvidence {
                    procedure_jumps: root.transfers,
                    ..TailEvidence::default()
                },
            }));
        }

        let indexed_sites = scoped
            .instructions
            .iter()
            .enumerate()
            .filter_map(|(index, instruction)| {
                Some((index, *root.transfers.get(&instruction.source.va)?))
            })
            .collect::<Vec<_>>();
        let callees = self.prove_tail_callees(indexed_sites, callees, &root.transfers, cancel)?;
        if direct_callees.iter().any(|va| {
            candidates[va].boundary == TailBoundary::SharedTail && !callees.has_target(*va)
        }) {
            return Ok(None);
        }
        Ok(Some(PeTailScope {
            function: scoped,
            evidence: TailEvidence {
                transfers: root.transfers,
                callees,
                ..TailEvidence::default()
            },
        }))
    }

    pub(super) fn prove_pdb_tails(
        &self,
        function: &Function,
        pdb: &[u8],
        caller: &crate::debug_types::Procedure,
        cancel: Cancellation<'_>,
    ) -> Result<TailEvidence, AnalysisError> {
        if function.seh.is_some() || function.cxx_eh.is_some() {
            return Ok(TailEvidence::default());
        }
        let mut entries = BTreeSet::new();
        let mut sites = Vec::new();
        for (index, instruction) in function.instructions.iter().enumerate() {
            cancel.check()?;
            let Operation::Jump {
                target: Target::Direct { va },
            } = instruction.operation
            else {
                continue;
            };
            if function
                .instructions
                .binary_search_by_key(&va, |instruction| instruction.source.va)
                .is_ok()
            {
                continue;
            }
            let Some(rva) = va
                .checked_sub(self.pe.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
            else {
                continue;
            };
            if self.has_file_backed_code_at(rva) {
                sites.push((index, va));
                entries.insert(rva);
                if sites.len() > MAX_SITES || entries.len() > MAX_CALLEES {
                    return Ok(TailEvidence::default());
                }
            }
        }
        if entries.is_empty() {
            return Ok(TailEvidence::default());
        }
        let extents =
            match crate::debug_types::procedure_extents(&self.raw, &self.pe, pdb, &entries, cancel)
            {
                Ok(extents) => extents,
                Err(crate::debug_types::Error::Cancelled(error)) => return Err(error.into()),
                Err(_) => return Ok(TailEvidence::default()),
            };
        let caller_end = caller.rva.checked_add(caller.byte_size);
        let mut structural_entries = BTreeSet::new();
        let mut functions = BTreeMap::new();
        for (&rva, &size) in &extents {
            cancel.check()?;
            let va = self
                .pe
                .image_base
                .checked_add(u64::from(rva))
                .ok_or(AnalysisError::AddressOverflow)?;
            let Some(end) = va.checked_add(u64::from(size)) else {
                continue;
            };
            if function.instructions.iter().any(|instruction| {
                instruction.source.va < end
                    && instruction.source.next_va().is_some_and(|next| va < next)
            }) {
                continue;
            }
            let mut view = match self.disassemble_scoped(
                va,
                VERIFIED_TAIL_INSTRUCTIONS,
                false,
                Some(DisassemblyScope::Pdb(size)),
                cancel,
            ) {
                Ok(view) => view,
                Err(error @ AnalysisError::Cancelled(_)) => return Err(error),
                Err(_) => continue,
            };
            if !view.diagnostics.complete
                || view.diagnostics.invalid_instructions != 0
                || view.instructions.is_empty()
            {
                continue;
            }
            self.attach_exception_data(&mut view, cancel)?;
            let decoded = self.lift_view(&view, cancel)?;
            // A symbol can establish the destination's separate ownership
            // even when its effects cannot support a C call.
            let separate_extent = caller_end.is_some_and(|caller_end| {
                rva.checked_add(size).is_some_and(|end| {
                    (end <= caller.rva || rva >= caller_end)
                        && extents.iter().all(|(&other, &len)| {
                            other == rva
                                || other >= end
                                || other
                                    .checked_add(len)
                                    .is_some_and(|other_end| other_end <= rva)
                        })
                })
            });
            if separate_extent
                && decoded
                    .instructions
                    .first()
                    .is_some_and(|instruction| instruction.source.va == va)
                && decoded.instructions.windows(2).all(|pair| {
                    pair[0]
                        .source
                        .next_va()
                        .is_some_and(|next| next <= pair[1].source.va)
                })
            {
                structural_entries.insert(va);
            }
            if decoded.instructions.len() <= CALLEE_INSTRUCTIONS as usize
                && let Some(function) = self.local_callee_ir(view.base_rva, decoded, cancel)?
            {
                functions.insert(va, function);
            }
        }
        let mut transfers = sites
            .iter()
            .filter(|(_, va)| structural_entries.contains(va))
            .map(|&(index, va)| (function.instructions[index].source.va, va))
            .collect::<BTreeMap<_, _>>();
        if !transfers.is_empty() && !self.prove_tail_frame(function, &transfers, cancel)? {
            if self.has_independent_jump_ranges(function, &transfers) {
                return Ok(TailEvidence {
                    procedure_jumps: transfers,
                    ..TailEvidence::default()
                });
            }
            transfers.clear();
        }
        let callees = self.prove_tail_callees(sites, functions, &transfers, cancel)?;
        Ok(TailEvidence {
            transfers,
            callees,
            ..TailEvidence::default()
        })
    }

    fn prove_tail_callees(
        &self,
        sites: Vec<(usize, u64)>,
        functions: BTreeMap<u64, LocalFunction>,
        transfers: &BTreeMap<u64, u64>,
        cancel: Cancellation<'_>,
    ) -> Result<TailCallees, AnalysisError> {
        let owned: BTreeSet<_> = transfers.values().copied().collect();
        let (composed, leaves): (BTreeMap<_, _>, BTreeMap<_, _>) =
            functions.into_iter().partition(|(target, function)| {
                owned.contains(target)
                    && function
                        .function
                        .instructions
                        .iter()
                        .any(|instruction| matches!(instruction.operation, Operation::Call { .. }))
            });
        if composed.is_empty() {
            return Ok(TailCallees::prove(sites, leaves, cancel)?);
        }
        let mut callees = TailCallees::prove(sites.clone(), leaves, cancel)?;
        let (mut graph, limited) = self.local_call_graph_from_roots(
            composed.values().map(|callee| &callee.function),
            cancel,
        )?;
        if !limited {
            let targets = composed.keys().copied().collect();
            graph.functions.extend(composed);
            callees.extend_composed(
                &sites,
                &targets,
                graph,
                SummaryOptions {
                    limited,
                    reduce_callee: |callee: &LocalFunction| {
                        self.reduce_local_callee(callee, cancel)
                    },
                },
                cancel,
            )?;
        }
        Ok(callees)
    }

    /// With no tail-frame proof, a separate export establishes the
    /// destination's ownership in addition to the exact unwind ranges.
    fn has_independent_jump_ranges(
        &self,
        caller: &Function,
        transfers: &BTreeMap<u64, u64>,
    ) -> bool {
        let primary_range = |va: u64| {
            let rva = u32::try_from(va.checked_sub(self.pe.image_base)?).ok()?;
            let info =
                unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva).ok()??;
            (info.handler_flags == 0).then_some(info.range)
        };
        let Some(entry) = primary_range(caller.entry_va) else {
            return false;
        };
        let catalog = &self.function_catalog.candidates;
        caller.instructions.iter().all(|instruction| {
            instruction.source.rva.is_some_and(|rva| {
                rva >= entry.start_rva
                    && rva
                        .checked_add(instruction.source.byte_len)
                        .is_some_and(|end| end <= entry.end_rva)
            })
        }) && transfers.values().all(|&target| {
            primary_range(target).is_some_and(|range| {
                (range.end_rva <= entry.start_rva || range.start_rva >= entry.end_rva)
                    && catalog
                        .binary_search_by_key(&range.start_rva, |candidate| candidate.rva)
                        .is_ok_and(|index| catalog[index].sources.contains(&FunctionSource::Export))
            })
        })
    }

    pub(super) fn prove_stack_tail_dispatch(
        &self,
        function: &Function,
        cancel: Cancellation<'_>,
    ) -> Result<Option<crate::switches::stack::tail::Proof>, AnalysisError> {
        let Some(rva) = function
            .instructions
            .first()
            .and_then(|insn| insn.source.rva)
        else {
            return Ok(None);
        };
        let Ok(Some(unwind)) =
            unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva)
        else {
            return Ok(None);
        };
        let Some(proof) = crate::switches::stack::tail::prove(function, &unwind, cancel)? else {
            return Ok(None);
        };
        let targets: BTreeSet<_> = proof.targets.iter().copied().collect();
        if targets.len() > MAX_CALLEES {
            return Ok(None);
        }
        let mut graph = ir::calls::graph::Graph::default();
        let mut used: Vec<_> = function
            .instructions
            .iter()
            .map(|insn| insn.source)
            .collect();
        for &target in &targets {
            cancel.check()?;
            let Some(callee) = self.local_callee(target, cancel)? else {
                return Ok(None);
            };
            if !unwind_free_leaf(&callee.function) {
                return Ok(None);
            }
            used.extend(callee.function.instructions.iter().map(|insn| insn.source));
            graph.functions.insert(target, callee);
        }
        used.sort_unstable_by_key(|source| source.va);
        if used
            .windows(2)
            .any(|pair| pair[0].next_va().is_none_or(|end| end > pair[1].va))
            || graph
                .functions
                .values()
                .any(|callee| !self.has_independent_local_scope(callee, function, &graph))
        {
            return Ok(None);
        }
        let callees = TailCallees::prove(Vec::new(), graph.functions, cancel)?;
        Ok(targets
            .into_iter()
            .all(|target| callees.has_target(target))
            .then_some(proof))
    }

    pub(super) fn prove_tail_frame(
        &self,
        body: &Function,
        sites: &BTreeMap<u64, u64>,
        cancel: Cancellation<'_>,
    ) -> Result<bool, AnalysisError> {
        let mut frame_view = None;
        tail_frame_view(body, sites, &mut frame_view);
        let frame_input = frame_view.as_ref().unwrap_or(body);
        let reaches_tail = tail_predecessors(body, sites, cancel)?;
        let mut confined = BTreeSet::new();
        let (frame, states) = if body.instructions.iter().any(|instruction| {
            reaches_tail.contains(&instruction.source.va)
                && matches!(instruction.operation, Operation::Call { .. })
        }) {
            let (graph, limited) = self.local_call_graph(frame_input, cancel)?;
            if !limited {
                confined = graph.stack_confined(
                    |callee| self.has_independent_local_scope(callee, frame_input, &graph),
                    cancel,
                )?;
            }
            self.summarize_call_graph(frame_input, graph, limited, cancel)?
        } else {
            self.frame_for(frame_input, cancel)?
        };
        // A partial memory report can still have settled stack states.
        if (frame.partial && !frame::stack_flow_complete(frame_input, cancel)?)
            || body
                .instructions
                .iter()
                .zip(&states)
                .any(|(instruction, state)| {
                    sites.contains_key(&instruction.source.va) && state.rsp != Some(0)
                })
        {
            return Ok(false);
        }
        Ok(intact_return_slot(
            body,
            &reaches_tail,
            &frame,
            |at, target, return_va| {
                return_slot_call_frame(body, &states, at, return_va)
                    && call_preserves_return_slot(body, &frame, at, target, &confined)
            },
        ))
    }

    fn tail_bounds(&self, rva: u32) -> Option<TailBounds> {
        let table = &self.x64_function_table;
        if let Some(info) = unwind::for_entry(&self.raw, &self.pe, table, rva).ok()? {
            return (info.handler_flags == 0).then_some(TailBounds {
                range: info.range,
                boundary: TailBoundary::Unwind,
            });
        }
        let entries = &self.function_catalog.candidates;
        let entry = entries.binary_search_by_key(&rva, |entry| entry.rva).ok()?;
        if !entries[entry].sources.contains(&FunctionSource::Export) {
            return None;
        }
        self.file_tail_bounds(rva, TailBoundary::Export)
    }

    fn file_tail_bounds(&self, rva: u32, boundary: TailBoundary) -> Option<TailBounds> {
        let records = &self.x64_function_table.records;
        let at = records.partition_point(|record| record.range.start_rva <= rva);
        if records[..at]
            .iter()
            .any(|record| record.range.end_rva > rva)
        {
            return None;
        }
        // This is a decoding limit. Only reached, independently decoded
        // instructions can establish ownership within this interval.
        let mut end_rva =
            rva.checked_add(u32::try_from(self.file_backed_code_at(rva)?.len()).ok()?)?;
        let entries = &self.function_catalog.candidates;
        let next_entry = entries.partition_point(|entry| entry.rva <= rva);
        if let Some(entry) = entries.get(next_entry) {
            end_rva = end_rva.min(entry.rva);
        }
        if let Some(record) = records.get(at) {
            end_rva = end_rva.min(record.range.start_rva);
        }
        (end_rva > rva).then_some(TailBounds {
            range: X64FunctionRange {
                start_rva: rva,
                end_rva,
            },
            boundary,
        })
    }

    /// Look for a reached near call in a nearby disjoint primary unwind
    /// range. Searching only bounded, independently seeded traversals
    /// excludes byte patterns in padding and calls in the caller's own lift.
    fn has_independent_call(
        &self,
        original: &Function,
        rva: u32,
        target: u64,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let table = &self.x64_function_table;
        let at = table
            .records
            .partition_point(|record| record.range.start_rva < rva);
        let neighbors = table.records[at..]
            .iter()
            .take(WITNESS_RANGES_PER_SIDE)
            .chain(
                table.records[..at]
                    .iter()
                    .rev()
                    .take(WITNESS_RANGES_PER_SIDE),
            );
        for record in neighbors {
            cancel.check()?;
            let range = record.range;
            let Ok(region) =
                self.scoped_code_region(range.start_rva, range.end_rva - range.start_rva)
            else {
                continue;
            };
            let Some(end) = region.base.checked_add(region.bytes.len() as u64) else {
                continue;
            };
            let first = original.instructions.partition_point(|instruction| {
                instruction
                    .source
                    .next_va()
                    .is_some_and(|next| next <= region.base)
            });
            if original
                .instructions
                .get(first)
                .is_some_and(|instruction| instruction.source.va < end)
                || !unwind::for_entry(&self.raw, &self.pe, table, range.start_rva)
                    .is_ok_and(|info| info.is_some_and(|info| info.handler_flags == 0))
            {
                continue;
            }
            let result = disassemble_regions_cancellable(
                &[region],
                &[region.base],
                64,
                DisassemblyLimits {
                    max_instructions: WITNESS_INSTRUCTIONS,
                    max_decode_attempts: WITNESS_INSTRUCTIONS,
                    max_work_items: 4 * WITNESS_INSTRUCTIONS,
                    follow_calls: false,
                },
                cancel,
            )?;
            if result.diagnostics.complete
                && result.diagnostics.invalid_instructions == 0
                && result
                    .instructions
                    .windows(2)
                    .all(|pair| pair[0].end() <= pair[1].address)
                && result.instructions.iter().any(|instruction| {
                    instruction.is_direct_near_call && instruction.target == Some(target)
                })
            {
                let witness = ir::lift_function(
                    Some(self.pe.image_base),
                    region.base,
                    &result.instructions,
                    Vec::new(),
                    cancel,
                )?;
                if reached_direct_call(&witness, target, cancel)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn has_exported_tail(
        &self,
        original: &Function,
        rva: u32,
        target: u64,
        bounds: TailBounds,
        cancel: Cancellation<'_>,
    ) -> Result<bool, AnalysisError> {
        let catalog = &self.function_catalog.candidates;
        let before = catalog.partition_point(|entry| entry.rva < rva);
        for entry in catalog[..before].iter().rev().take(WITNESS_RANGES_PER_SIDE) {
            cancel.check()?;
            if !entry.sources.contains(&FunctionSource::Export) {
                continue;
            }
            let va = self.pe.image_base.saturating_add(u64::from(entry.rva));
            if va == original.entry_va || instruction_at(original, va).is_some() {
                continue;
            }
            let Some(ranges) = self.export_prefix(entry.rva, rva) else {
                continue;
            };
            let mut view = match self.disassemble_scoped(
                va,
                WITNESS_INSTRUCTIONS as u32,
                false,
                Some(DisassemblyScope::PeRanges(&ranges)),
                cancel,
            ) {
                Ok(view) => view,
                Err(error @ AnalysisError::Cancelled(_)) => return Err(error),
                Err(_) => continue,
            };
            self.attach_exception_data(&mut view, cancel)?;
            if !view.diagnostics.complete || view.diagnostics.invalid_instructions != 0 {
                continue;
            }
            let witness = self.lift_view(&view, cancel)?;
            if witness.seh.is_some()
                || witness.cxx_eh.is_some()
                || witness.instructions.windows(2).any(|pair| {
                    pair[0]
                        .source
                        .next_va()
                        .is_none_or(|end| end > pair[1].source.va)
                })
                || witness.instructions.iter().any(|instruction| {
                    let first = original.instructions.partition_point(|original| {
                        original
                            .source
                            .next_va()
                            .is_some_and(|end| end <= instruction.source.va)
                    });
                    original.instructions.get(first).is_some_and(|original| {
                        instruction
                            .source
                            .next_va()
                            .is_none_or(|end| original.source.va < end)
                    })
                })
            {
                continue;
            }
            let only_target = BTreeMap::from([(target, bounds)]);
            if let Some(body) = self.tail_body(&witness, va, None, &only_target, cancel)?
                && !body.transfers.is_empty()
                && body.addresses.len() == witness.instructions.len()
                && self.prove_tail_frame(&witness, &body.transfers, cancel)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // A witness can use contiguous unwind fragments owned by its primary.
    // Any other export and the proposed entry terminate its decoding window.
    fn export_prefix(&self, entry: u32, target: u32) -> Option<Vec<X64FunctionRange>> {
        let catalog = &self.function_catalog.candidates;
        let after = catalog.partition_point(|candidate| candidate.rva <= entry);
        let limit = catalog[after..]
            .iter()
            .take_while(|candidate| candidate.rva < target)
            .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .map_or(target, |candidate| candidate.rva);
        let bounds = self.tail_bounds(entry)?;
        let primary = bounds.range;
        if bounds.boundary == TailBoundary::Export {
            return Some(vec![X64FunctionRange {
                start_rva: entry,
                end_rva: primary.end_rva.min(limit),
            }]);
        }
        if primary.end_rva > limit {
            return None;
        }
        let mut ranges = vec![primary];
        let mut end = primary.end_rva;
        while end < limit
            && ranges.len() < MAX_TAIL_RANGES
            && let Some(next) = self.chained_tail_range(end, primary)
            && next.start_rva == end
            && next.end_rva <= limit
        {
            ranges.push(next);
            end = next.end_rva;
        }
        Some(ranges)
    }

    /// Cut only direct jumps to other verified primaries. Every ordinary
    /// successor still has to remain within the reached body.
    fn tail_body(
        &self,
        original: &Function,
        entry_va: u64,
        bounds: Option<TailBounds>,
        candidates: &BTreeMap<u64, TailBounds>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<TailBody>, Cancelled> {
        let mut body = TailBody::default();
        if let Some(TailBounds { range, .. }) = bounds {
            body.ranges.insert(range.start_rva, range);
        }
        let mut pending = vec![entry_va];
        while let Some(va) = pending.pop() {
            cancel.check()?;
            if !body.addresses.insert(va) {
                continue;
            }
            if bounds
                .is_some_and(|bounds| body.addresses.len() > bounds.instruction_limit() as usize)
            {
                return Ok(None);
            }
            let Some(instruction) = instruction_at(original, va) else {
                return Ok(None);
            };
            if let Some(TailBounds { range, boundary }) = bounds {
                let Some(rva) = instruction.source.rva else {
                    return Ok(None);
                };
                let extent = match body.ranges.range(..=rva).next_back() {
                    Some((_, range)) if rva < range.end_rva => *range,
                    _ => {
                        if boundary != TailBoundary::Unwind || body.ranges.len() == MAX_TAIL_RANGES
                        {
                            return Ok(None);
                        }
                        let Some(range) = self.chained_tail_range(rva, range) else {
                            return Ok(None);
                        };
                        body.ranges.insert(range.start_rva, range);
                        range
                    }
                };
                if rva
                    .checked_add(instruction.source.byte_len)
                    .is_none_or(|end| end > extent.end_rva)
                {
                    return Ok(None);
                }
            }
            if let Operation::Jump {
                target: Target::Direct { va: target },
            } = instruction.operation
                && target != entry_va
                && candidates.contains_key(&target)
            {
                body.transfers.insert(va, target);
                if body.transfers.len() > MAX_SITES {
                    return Ok(None);
                }
                continue;
            }
            let edges = original.successors(instruction);
            if edges.unresolved {
                return Ok(None);
            }
            pending.extend(edges.addresses());
        }
        Ok(Some(body))
    }

    fn chained_tail_range(&self, rva: u32, primary: X64FunctionRange) -> Option<X64FunctionRange> {
        let table = &self.x64_function_table;
        let index = table
            .records
            .partition_point(|record| record.range.start_rva <= rva);
        let record = table.records.get(index.checked_sub(1)?)?;
        if rva >= record.range.end_rva {
            return None;
        }
        let chain = unwind::for_entry_chained(&self.raw, &self.pe, table, record.range.start_rva)
            .ok()??;
        (chain.primary.range == primary && chain.links.first()?.range == record.range)
            .then_some(record.range)
    }
}

fn reached_direct_call(
    witness: &Function,
    target: u64,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    // Use lifted control flow so a trap or unlifted instruction never
    // contributes speculative fallthrough to the call site.
    let mut pending = vec![witness.entry_va];
    let mut reached = BTreeSet::new();
    while let Some(va) = pending.pop() {
        cancel.check()?;
        if !reached.insert(va) {
            continue;
        }
        let Some(instruction) = instruction_at(witness, va) else {
            continue;
        };
        if matches!(
            instruction.operation,
            Operation::Call { target: Target::Direct { va }, .. } if va == target
        ) {
            return Ok(true);
        }
        pending.extend(witness.successors(instruction).addresses());
    }
    Ok(false)
}

fn unwind_free_leaf(function: &Function) -> bool {
    let preserved = liveness::RegSet::WIN64_RETURN.difference(liveness::RegSet::gpr(Gpr::Rax));
    function
        .instructions
        .iter()
        .all(|instruction| match instruction.operation {
            Operation::Return { stack_adjust } => stack_adjust == 0,
            _ => {
                let effects = liveness::effects(&instruction.operation);
                !effects.untracked && !effects.defs.intersects(preserved)
            }
        })
}

pub(super) fn tail_frame_view(
    function: &Function,
    transfers: &BTreeMap<u64, u64>,
    view: &mut Option<Function>,
) {
    let view = view.get_or_insert_with(|| function.clone());
    for instruction in &mut view.instructions {
        if transfers.contains_key(&instruction.source.va) {
            instruction.operation = Operation::Return { stack_adjust: 0 };
        }
    }
}

pub(super) fn tail_predecessors(
    function: &Function,
    sites: &BTreeMap<u64, u64>,
    cancel: Cancellation<'_>,
) -> Result<BTreeSet<u64>, Cancelled> {
    let mut predecessors = BTreeMap::<_, Vec<_>>::new();
    for instruction in &function.instructions {
        cancel.check()?;
        let va = instruction.source.va;
        if !sites.contains_key(&va) {
            for next in function.successors(instruction).addresses() {
                predecessors.entry(next).or_default().push(va);
            }
        }
    }
    let mut pending: Vec<_> = sites.keys().copied().collect();
    let mut reaches_tail = BTreeSet::new();
    while let Some(va) = pending.pop() {
        cancel.check()?;
        if reaches_tail.insert(va)
            && let Some(prior) = predecessors.remove(&va)
        {
            pending.extend(prior);
        }
    }
    Ok(reaches_tail)
}

pub(super) fn intact_return_slot(
    function: &Function,
    reaches_tail: &BTreeSet<u64>,
    frame: &Analysis,
    call_intact: impl Fn(usize, Target, u64) -> bool,
) -> bool {
    // A callee return must consume the caller's original return address.
    // Stores on other return paths cannot change the slot at a tail jump.
    let mut stack_writes = BTreeSet::new();
    for slot in &frame.stack_slots {
        for access in &slot.accesses {
            if !matches!(access.kind, AccessKind::Write | AccessKind::ReadWrite) {
                continue;
            }
            let reaches_site = reaches_tail.contains(&access.source.va);
            let Some(end) = slot
                .bytes()
                .and_then(|bytes| slot.entry_offset.checked_add(i64::from(bytes)))
            else {
                if reaches_site {
                    return false;
                }
                continue;
            };
            // Explicit return-slot rewrites also invalidate ordinary returns.
            if slot.entry_offset < 8 && end > 0 {
                return false;
            }
            if reaches_site {
                stack_writes.insert(access.source.va);
            }
        }
    }
    function
        .instructions
        .iter()
        .enumerate()
        .filter(|(_, instruction)| reaches_tail.contains(&instruction.source.va))
        .all(|(at, instruction)| {
            if let Operation::Call { target, return_va } = instruction.operation {
                return call_intact(at, target, return_va);
            }
            let effects = liveness::effects(&instruction.operation);
            !effects.writes_memory
                || (!effects.untracked && stack_writes.contains(&instruction.source.va))
        })
}

pub(super) fn return_slot_call_frame(
    function: &Function,
    states: &[StackState],
    at: usize,
    return_va: u64,
) -> bool {
    let Some(rsp) = states[at].rsp else {
        return false;
    };
    if rsp.rem_euclid(16) != 8 || rsp.checked_add(WIN64_HOME_BYTES).is_none_or(|end| end > 0) {
        return false;
    }
    let Ok(next) = function
        .instructions
        .binary_search_by_key(&return_va, |insn| insn.source.va)
    else {
        return false;
    };
    states[next].rsp == Some(rsp)
}

fn call_preserves_return_slot(
    function: &Function,
    frame: &Analysis,
    at: usize,
    target: Target,
    confined: &BTreeSet<u64>,
) -> bool {
    if matches!(target, Target::Direct { va } if confined.contains(&va)) {
        return true;
    }
    let source = function.instructions[at].source;
    let target = match target {
        Target::Direct { va } => Some(va),
        Target::Indirect { .. } => function
            .indirect_target(source.va)
            .filter(|proof| proof.kind == crate::indirect::Kind::Call)
            .map(|proof| proof.target_va),
    };
    frame.call_sites.iter().any(|site| {
        site.source == source
            && Some(site.target_va) == target
            && !site.tail
            && site.has_closed_integer_proof()
            && site.pointer_memory.is_none_or(|memory| !memory.writes)
    })
}

fn instruction_at(function: &Function, va: u64) -> Option<&ir::Instruction> {
    let index = function
        .instructions
        .binary_search_by_key(&va, |instruction| instruction.source.va)
        .ok()?;
    function.instructions.get(index)
}
