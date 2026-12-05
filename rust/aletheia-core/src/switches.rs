//! Bounded recovery of Win64 table dispatches from a PE snapshot.

mod call_preservation;
pub(crate) mod stack;

pub(crate) use call_preservation::{CallImage, CallPreservation};

use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::{self, CodeRegion, DisassemblyLimits, DisassemblyResult, Instruction};
use crate::indirect::{self, IndirectTarget};
use crate::ir::liveness::RegSet;
use crate::ir::{
    self, Address, AddressWidth, Alu, Condition, Extend, Gpr, Location, Operation, Register,
    RegisterPart, Target, Value, Width,
};
use crate::pe;
use crate::pe::function_catalog::{FunctionCandidate, FunctionSource};
use iced_x86::{Decoder, DecoderOptions};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MAX_CASES: usize = 512;
pub(crate) const MAX_CASES_PER_REQUEST: usize = 2048;
pub(crate) const MAX_SETUP_INSTRUCTIONS: usize = 8;
const MAX_RECOVERY_ROUNDS: usize = 8;
const MAX_PREDECESSOR_INSTRUCTIONS: usize = 24;
const MAX_REACHING_PROOF_EDGES: usize = 128;
const MAX_TABLE_BASE_EDGES: usize = 512;
const MAX_SHARED_GUARD_PATH: usize = 8;
const MAX_SHARED_SETUP_ENTRIES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    pub dispatch_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compare_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_state: Option<StackSelector>,
    /// Capture the selector at the common setup when several guards reach it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_capture_va: Option<u64>,
    /// Register at the selector capture instruction.
    pub selector: Register,
    pub table_va: u64,
    pub encoding: Encoding,
    pub cases: Vec<Case>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outside_loader_slots: bool,
}

impl JumpTable {
    pub(crate) fn selector_va(&self) -> Option<u64> {
        self.stack_state
            .map(|state| state.capture_va)
            .or(self.setup_capture_va)
            .or(self.compare_va)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackSelector {
    pub load_va: u64,
    pub rsp_displacement: i64,
    pub capture_va: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Encoding {
    PreferredVa64,
    RelativeU32 { base_va: u64 },
    RelativeI32 { base_va: u64 },
}

impl Encoding {
    fn entry_bytes(self) -> usize {
        match self {
            Self::PreferredVa64 => 8,
            _ => 4,
        }
    }

    fn target(self, bytes: &[u8]) -> Option<u64> {
        match self {
            Self::PreferredVa64 => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
            Self::RelativeU32 { base_va } => {
                base_va.checked_add(u64::from(u32::from_le_bytes(bytes.try_into().ok()?)))
            }
            Self::RelativeI32 { base_va } => {
                base_va.checked_add_signed(i64::from(i32::from_le_bytes(bytes.try_into().ok()?)))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub index: u32,
    pub entry_va: u64,
    pub entry_rva: u32,
    pub file_offset: usize,
    pub bytes: Vec<u8>,
    pub target_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remap: Option<RemapEntry>,
}

/// First-stage selector data and the target-table slot it selects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemapEntry {
    pub slot: u32,
    pub entry_va: u64,
    pub entry_rva: u32,
    pub file_offset: usize,
    pub bytes: Vec<u8>,
}

impl RemapEntry {
    pub(crate) fn width(&self) -> Option<Width> {
        (decode_slot(&self.bytes)? == self.slot).then_some(match self.bytes.len() {
            1 => Width::W8,
            2 => Width::W16,
            _ => return None,
        })
    }
}

pub(crate) fn table_at(tables: &[JumpTable], dispatch_va: u64) -> Option<&JumpTable> {
    let index = tables
        .binary_search_by_key(&dispatch_va, |table| table.dispatch_va)
        .ok()?;
    tables.get(index)
}

pub(crate) struct ProofInput<'a> {
    pub bytes: &'a [u8],
    pub pe: &'a pe::PeInfo,
    pub catalog: &'a pe::function_catalog::FunctionCatalog,
    pub runtime_functions: &'a pe::X64FunctionTable,
    pub entry_rva: u32,
    pub regions: &'a [CodeRegion<'a>],
    /// Mapped regions that may hold independent callees outside the traversal.
    pub call_regions: &'a [CodeRegion<'a>],
    pub loader_slots: Option<std::ops::Range<u64>>,
}

/// Grow the direct graph through proven case edges. If a later discovery
/// undermines an earlier guard, roll back the entire speculative extension.
pub(crate) fn recover(
    result: &mut DisassemblyResult,
    input: &ProofInput<'_>,
    limits: DisassemblyLimits,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<(Vec<JumpTable>, Vec<IndirectTarget>), Cancelled> {
    let mut calls = CallPreservation::new(Some(CallImage {
        bytes: input.bytes,
        pe: input.pe,
        catalog: input.catalog,
        runtime_functions: input.runtime_functions,
    }));
    recover_with_calls(result, input, limits, warnings, &mut calls, cancel)
}

fn recover_with_calls(
    result: &mut DisassemblyResult,
    input: &ProofInput<'_>,
    limits: DisassemblyLimits,
    warnings: &mut Vec<String>,
    calls: &mut CallPreservation<'_>,
    cancel: Cancellation<'_>,
) -> Result<(Vec<JumpTable>, Vec<IndirectTarget>), Cancelled> {
    let mut expanded = None;
    let mut tables = Vec::new();
    let mut targets = Vec::new();
    for round in 1..=MAX_RECOVERY_ROUNDS {
        let current = expanded.as_ref().unwrap_or(result);
        if !current.diagnostics.complete {
            break;
        }
        let incoming = incoming_edges(current, &tables, &targets, cancel)?;
        let found = discover(
            current,
            input,
            &incoming,
            &tables,
            Discovery::New,
            calls,
            cancel,
        )?;
        let singles = indirect::discover(current, input, &incoming, &targets, false, cancel)?;
        if found.is_empty() && singles.is_empty() {
            break;
        }
        let seeds: Vec<_> = found
            .iter()
            .flat_map(|table| table.cases.iter().map(|case| case.target_va))
            .chain(singles.iter().filter_map(|proof| {
                (proof.kind == indirect::Kind::Jump || limits.follow_calls)
                    .then_some(proof.target_va)
            }))
            .filter(|target| {
                current
                    .instructions
                    .binary_search_by_key(target, |i| i.address)
                    .is_err()
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        tables.extend(found);
        tables.sort_unstable_by_key(|table| table.dispatch_va);
        let callees = singles
            .iter()
            .filter_map(|proof| (proof.kind == indirect::Kind::Call).then_some(proof.target_va))
            .collect::<Vec<_>>();
        targets.extend(singles);
        targets.sort_unstable_by_key(|proof| proof.source_va);
        let mut next = disasm::extend_regions_cancellable(
            input.regions,
            &seeds,
            64,
            limits,
            cancel,
            expanded.take().unwrap_or_else(|| result.clone()),
        )?;
        next.function_entries.extend(callees);
        next.function_entries.sort_unstable();
        next.function_entries.dedup();
        let incoming = incoming_edges(&next, &tables, &targets, cancel)?;
        let rechecked = discover(
            &next,
            input,
            &incoming,
            &tables,
            Discovery::Recheck,
            calls,
            cancel,
        )?;
        // A case may expose another guarded edge into setup. The address
        // where we capture the index may then move to their join. The case
        // evidence, original guard and every other field must still match.
        let same_tables = rechecked.len() == tables.len()
            && tables.iter_mut().zip(&rechecked).all(|(old, new)| {
                old.setup_capture_va = old.setup_capture_va.or(new.setup_capture_va);
                old == new
            });
        if !same_tables
            || indirect::discover(&next, input, &incoming, &targets, true, cancel)? != targets
        {
            if !tables.is_empty() {
                warnings.push("Recovered jump tables were discarded after traversal found conflicting entry or instruction evidence.".into());
            }
            if !targets.is_empty() {
                warnings.push("Recovered indirect targets were discarded after traversal found conflicting evidence.".into());
            }
            return Ok((Vec::new(), Vec::new()));
        }
        if round == MAX_RECOVERY_ROUNDS && next.diagnostics.complete {
            let more_tables = discover(
                &next,
                input,
                &incoming,
                &tables,
                Discovery::New,
                calls,
                cancel,
            )?;
            let more_targets =
                indirect::discover(&next, input, &incoming, &targets, false, cancel)?;
            if !more_tables.is_empty() || !more_targets.is_empty() {
                warnings.push(format!("Jump-table and indirect target recovery reached its {MAX_RECOVERY_ROUNDS}-round limit. Additional indirect branches remain unresolved."));
            }
        }
        expanded = Some(next);
    }
    if let Some(expanded) = expanded {
        *result = expanded;
    }
    if targets.len() == indirect::MAX_TARGETS {
        warnings.push(format!(
            "Indirect target recovery reached its {}-target limit.",
            indirect::MAX_TARGETS
        ));
    }
    Ok((tables, targets))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Discovery {
    New,
    Recheck,
}

fn incoming_edges(
    result: &DisassemblyResult,
    known: &[JumpTable],
    indirect: &[IndirectTarget],
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, Vec<u64>>, Cancelled> {
    let mut incoming = BTreeMap::<u64, Vec<u64>>::new();
    for i in &result.instructions {
        cancel.check()?;
        if let Some(target) = i.target {
            incoming.entry(target).or_default().push(i.address);
        }
        if !i.is_jmp
            && !i.is_ret
            && let Some(next) = i.checked_end()
            && Some(next) != i.target
        {
            incoming.entry(next).or_default().push(i.address);
        }
    }
    for table in known {
        for case in &table.cases {
            let sources = incoming.entry(case.target_va).or_default();
            if sources.last() != Some(&table.dispatch_va) {
                sources.push(table.dispatch_va);
            }
        }
    }
    for proof in indirect {
        let sources = incoming.entry(proof.target_va).or_default();
        if !sources.contains(&proof.source_va) {
            sources.push(proof.source_va);
        }
    }
    Ok(incoming)
}

pub(crate) fn independent_entry(
    result: &DisassemblyResult,
    input: &ProofInput<'_>,
    address: u64,
) -> bool {
    result.function_entries.binary_search(&address).is_ok()
        || catalog_entry(input, address).is_some()
}

fn catalog_entry<'a>(input: &ProofInput<'a>, address: u64) -> Option<&'a FunctionCandidate> {
    let rva = u32::try_from(address.checked_sub(input.pe.image_base)?).ok()?;
    let candidates = &input.catalog.candidates;
    let index = candidates
        .binary_search_by_key(&rva, |entry| entry.rva)
        .ok()?;
    Some(&candidates[index])
}

fn chained_switch_fragment(input: &ProofInput<'_>, candidate: &FunctionCandidate) -> bool {
    // An exception-only label can be a secondary range of this same
    // function. A seed, call target, or other catalog source still cuts
    // predecessor proofs even when unwind metadata describes a chain.
    candidate.sources == [FunctionSource::ExceptionRange]
        && pe::unwind::for_entry_chained(
            input.bytes,
            input.pe,
            input.runtime_functions,
            candidate.rva,
        )
        .is_ok_and(|chain| {
            chain.is_some_and(|chain| {
                !chain.links.is_empty() && chain.primary.range.start_rva == input.entry_rva
            })
        })
}

fn discover(
    result: &DisassemblyResult,
    input: &ProofInput<'_>,
    incoming: &BTreeMap<u64, Vec<u64>>,
    known: &[JumpTable],
    mode: Discovery,
    calls: &mut CallPreservation<'_>,
    cancel: Cancellation<'_>,
) -> Result<Vec<JumpTable>, Cancelled> {
    let instructions = &result.instructions;
    let known_guards: BTreeSet<_> = known.iter().filter_map(|table| table.guard_va).collect();
    let mut discovered_dispatches: BTreeSet<_> = if mode == Discovery::New {
        known.iter().map(|table| table.dispatch_va).collect()
    } else {
        BTreeSet::new()
    };
    let incoming_at = |address| {
        if result.function_entries.binary_search(&address).is_ok()
            || catalog_entry(input, address)
                .is_some_and(|entry| !chained_switch_fragment(input, entry))
        {
            return None;
        }
        incoming.get(&address).map(Vec::as_slice)
    };
    let instruction_at = |address| {
        instructions
            .binary_search_by_key(&address, |instruction| instruction.address)
            .ok()
            .map(|index| &instructions[index])
    };
    let operation_at = |address| ir::lift_decoded(instruction_at(address)?);
    let guard_path_instruction = |address| {
        let instruction = instruction_at(address)?;
        if begins_inside(instructions, address) {
            return None;
        }
        let next_va = instruction.checked_end()?;
        let index = instructions
            .binary_search_by_key(&address, |i| i.address)
            .ok()?;
        if instructions
            .get(index + 1)
            .is_some_and(|i| i.address < next_va)
        {
            return None;
        }
        Some((address, next_va, ir::lift_decoded(instruction)?))
    };
    let predecessor = |address| {
        let &[source] = incoming_at(address)? else {
            return None;
        };
        instruction_at(source)
    };
    let single_entry = |source: &Instruction, address| {
        predecessor(address).is_some_and(|prior| prior.address == source.address)
    };
    let mut tables = Vec::new();
    let mut checked_calls = false;
    let mut remaining = if mode == Discovery::Recheck {
        MAX_CASES_PER_REQUEST
    } else {
        MAX_CASES_PER_REQUEST - known.iter().map(|table| table.cases.len()).sum::<usize>()
    };
    for (index, pair) in instructions.windows(2).enumerate() {
        cancel.check()?;
        if remaining == 0 {
            break;
        }
        let [compare, guard] = pair else {
            unreachable!()
        };
        if !guard.is_direct_near_jump
            || !guard.is_cond_jmp
            || compare.checked_end() != Some(guard.address)
            || !single_entry(compare, guard.address)
        {
            continue;
        }
        if known_guards.contains(&guard.address) != (mode == Discovery::Recheck) {
            continue;
        }
        let Some(range) = guarded_index(compare, guard) else {
            continue;
        };
        let GuardedIndex {
            selector,
            count,
            setup_va,
            default_va,
            guard_end,
        } = range;
        if count > remaining {
            continue;
        }
        let compare_and_guard = compare.address..guard_end;
        if setup_va == default_va
            || compare_and_guard.contains(&setup_va)
            || compare_and_guard.contains(&default_va)
            || begins_inside(instructions, compare.address)
            || instructions
                .get(index + 2)
                .is_some_and(|next| next.address < guard_end)
            || begins_inside(instructions, setup_va)
            || begins_inside(instructions, default_va)
            || !executable_entry(input.regions, default_va)
        {
            continue;
        }
        let Some(shared_setup) = guarded_setup(
            setup_va,
            guard.address,
            &range,
            incoming_at,
            guard_path_instruction,
        ) else {
            continue;
        };
        let Ok(setup_index) = instructions.binary_search_by_key(&setup_va, |i| i.address) else {
            continue;
        };
        if !instructions[setup_index..]
            .iter()
            .take(MAX_SETUP_INSTRUCTIONS)
            .any(|instruction| instruction.is_jmp && instruction.target.is_none())
        {
            continue;
        }
        let (selector, stack_state) = match selector {
            Location::Register { register } => (register, None),
            Location::Memory { address, .. } => {
                let load = &instructions[setup_index];
                let Some(register) = ir::lift_decoded(load)
                    .and_then(|operation| guarded_selector_reload(selector, &operation))
                else {
                    continue;
                };
                let Some(capture_va) = load.checked_end() else {
                    continue;
                };
                (
                    register,
                    Some(StackSelector {
                        load_va: setup_va,
                        rsp_displacement: address.displacement as i64,
                        capture_va,
                    }),
                )
            }
        };
        let mut registers = if shared_setup {
            [Symbol::Unknown; 16]
        } else {
            predecessor_constants(compare.address, predecessor)
        };
        if stack_state.is_none() {
            let definition = predecessor(compare.address)
                .filter(|prior| prior.checked_end() == Some(compare.address))
                .and_then(ir::lift_decoded);
            let Some(zero_extended) = (if shared_setup {
                Some(selector.part == RegisterPart::Full64)
            } else {
                full_guarded_index(
                    selector,
                    definition.as_ref(),
                    compare.address,
                    incoming_at,
                    operation_at,
                )
            }) else {
                continue;
            };
            registers[selector.parent as usize] = Symbol::Index { zero_extended };
        }
        let mut prior = guard;
        let mut expected = setup_va;
        for (offset, instruction) in instructions[setup_index..]
            .iter()
            .take(MAX_SETUP_INSTRUCTIONS)
            .enumerate()
        {
            if instruction.address != expected
                || compare_and_guard.contains(&instruction.address)
                || offset != 0 && !single_entry(prior, instruction.address)
            {
                break;
            }
            let Some(next) = instruction.checked_end() else {
                break;
            };
            if instructions
                .get(setup_index + offset + 1)
                .is_some_and(|i| i.address < next)
            {
                break;
            }
            let Some(operation) = ir::lift_decoded(instruction) else {
                break;
            };
            for base in table_memory_bases(&operation).into_iter().flatten() {
                if base != selector.parent && matches!(registers[base as usize], Symbol::Unknown) {
                    let mut bits = reaching_table_base(
                        instruction.address,
                        base,
                        incoming_at,
                        operation_at,
                        &calls.checked,
                    );
                    if bits.is_none() && !checked_calls && call_preservation::is_nonvolatile(base) {
                        checked_calls = true;
                        calls.include(
                            instructions
                                .iter()
                                .filter_map(|i| i.target.filter(|_| i.is_call)),
                            cancel,
                        )?;
                        if !calls.checked.is_empty() {
                            bits = reaching_table_base(
                                instruction.address,
                                base,
                                incoming_at,
                                operation_at,
                                &calls.checked,
                            );
                        }
                    }
                    if let Some(bits) = bits {
                        registers[base as usize] = Symbol::Constant(bits);
                    }
                }
            }
            if let Operation::Jump {
                target: Target::Indirect { location },
            } = operation
            {
                if discovered_dispatches.contains(&instruction.address) {
                    break;
                }
                let target = read(&registers, Value::Read { location });
                if let Symbol::Target { table, encoding } = target {
                    let setup_and_dispatch = setup_va..next;
                    if !setup_and_dispatch.contains(&default_va)
                        && let Some(cases) = read_cases(
                            input,
                            instructions,
                            table,
                            encoding,
                            count,
                            [compare_and_guard, setup_and_dispatch],
                        )
                    {
                        remaining -= cases.len();
                        discovered_dispatches.insert(instruction.address);
                        tables.push(JumpTable {
                            dispatch_va: instruction.address,
                            compare_va: Some(compare.address),
                            guard_va: Some(guard.address),
                            default_va: Some(default_va),
                            stack_state,
                            setup_capture_va: shared_setup.then_some(setup_va),
                            selector,
                            table_va: table.va,
                            encoding,
                            outside_loader_slots: outside_loader_slots(
                                &cases,
                                input.loader_slots.as_ref(),
                            ),
                            cases,
                        });
                    }
                }
                break;
            }
            if offset == 0 && stack_state.is_some() {
                // The unsigned guard bounds the same dword reloaded here, so
                // both a 32-bit write and sign extension give the full index.
                registers[selector.parent as usize] = Symbol::Index {
                    zero_extended: true,
                };
            } else if !step_setup(&mut registers, operation) {
                break;
            }
            prior = instruction;
            expected = next;
        }
    }
    tables.sort_unstable_by_key(|table| table.dispatch_va);
    Ok(tables)
}

fn outside_loader_slots(cases: &[Case], loader: Option<&std::ops::Range<u64>>) -> bool {
    let Some(loader) = loader else { return false };
    let outside = |rva: u32, bytes: &[u8]| {
        let start = u64::from(rva);
        loader.is_empty() || loader.start >= start + bytes.len() as u64 || start >= loader.end
    };
    cases.iter().all(|case| {
        outside(case.entry_rva, &case.bytes)
            && case
                .remap
                .as_ref()
                .is_none_or(|entry| outside(entry.entry_rva, &entry.bytes))
    })
}

fn predecessor_constants<'a>(
    mut address: u64,
    predecessor: impl Fn(u64) -> Option<&'a Instruction>,
) -> [Symbol; 16] {
    // Replay only an unambiguous, admitted path. Starting from unknown also
    // makes the instruction cap and a call boundary conservative cut points.
    let mut path = Vec::new();
    for _ in 0..MAX_PREDECESSOR_INSTRUCTIONS {
        let Some(prior) = predecessor(address) else {
            break;
        };
        if prior.is_call {
            break;
        }
        let Some(operation) = ir::lift_decoded(prior) else {
            break;
        };
        path.push(operation);
        address = prior.address;
    }
    let mut registers = [Symbol::Unknown; 16];
    for operation in path.into_iter().rev() {
        if !matches!(
            operation,
            Operation::Compare { .. } | Operation::Branch { .. } | Operation::Jump { .. }
        ) && !step_setup(&mut registers, operation.clone())
        {
            // A predecessor may use instructions outside the dispatch
            // subset. Invalidate only the GPRs it can actually change.
            for parent in ir::liveness::effects(&operation).defs.gprs() {
                registers[parent as usize] = Symbol::Unknown;
            }
        }
    }
    registers
}

pub(crate) fn table_memory_bases(operation: &Operation) -> [Option<Gpr>; 2] {
    match *operation {
        Operation::Move {
            source:
                Value::Read {
                    location: Location::Memory { address, width },
                },
            ..
        }
        | Operation::Jump {
            target:
                Target::Indirect {
                    location: Location::Memory { address, width },
                },
        } if address.width == AddressWidth::W64 && address.index.is_some() => [
            address.base,
            if width == Width::W8 && address.scale == 1 {
                address.index
            } else {
                None
            },
        ],
        _ => [None, None],
    }
}

/// Follow every predecessor to its nearest possible write. An invariant can
/// cross a back-edge when every incoming path has the same exact base write.
pub(crate) fn reaching_table_base<'a, Node: Copy + Ord + 'a>(
    at: Node,
    base: Gpr,
    incoming: impl Fn(Node) -> Option<&'a [Node]>,
    operation: impl Fn(Node) -> Option<Operation>,
    calls: &BTreeMap<u64, RegSet>,
) -> Option<u64> {
    let operation = |node| {
        let op = operation(node)?;
        if let Operation::Call {
            target: Target::Direct { va },
            ..
        } = op
            && calls
                .get(&va)
                .is_some_and(|registers| registers.contains_gpr(base))
        {
            // Only the queried register is transparent across this call.
            return Some(Operation::Nop);
        }
        Some(op)
    };
    reaching_register_value(at, base, incoming, operation, MAX_TABLE_BASE_EDGES, |op| {
        let Operation::Address {
            destination,
            address:
                Address {
                    width: AddressWidth::W64,
                    base: None,
                    index: None,
                    displacement,
                    ..
                },
        } = op
        else {
            return None;
        };
        (destination.parent == base && destination.part == RegisterPart::Full64)
            .then_some(displacement)
    })
}

fn reaching_register_value<'a, Node: Copy + Ord + 'a, Fact: Copy + Eq>(
    at: Node,
    parent: Gpr,
    incoming: impl Fn(Node) -> Option<&'a [Node]>,
    operation: impl Fn(Node) -> Option<Operation>,
    max_edges: usize,
    classify: impl Fn(Operation) -> Option<Fact>,
) -> Option<Fact> {
    let mut pending = vec![at];
    let mut visited = BTreeSet::new();
    let mut remaining = max_edges;
    let mut proved = None;
    while let Some(node) = pending.pop() {
        if !visited.insert(node) {
            continue;
        }
        let sources = incoming(node).filter(|sources| !sources.is_empty())?;
        remaining = remaining.checked_sub(sources.len())?;
        for &source in sources {
            let op = operation(source)?;
            if !ir::liveness::effects(&op).defs.contains_gpr(parent) {
                pending.push(source);
                continue;
            }
            let fact = classify(op)?;
            if proved.is_some_and(|previous| previous != fact) {
                return None;
            }
            proved = Some(fact);
        }
    }
    proved
}

pub(crate) struct GuardedIndex {
    pub(crate) selector: Location,
    pub(crate) count: usize,
    pub(crate) setup_va: u64,
    pub(crate) default_va: u64,
    guard_end: u64,
}

impl GuardedIndex {
    pub(crate) fn matches_selector(&self, table: &JumpTable, setup: &ir::Instruction) -> bool {
        match (self.selector, table.stack_state) {
            (Location::Register { register }, None) => register == table.selector,
            (Location::Memory { address, .. }, Some(state)) => {
                state.load_va == self.setup_va
                    && state.load_va == setup.source.va
                    && setup.source.next_va() == Some(state.capture_va)
                    && state.rsp_displacement == address.displacement as i64
                    && guarded_selector_reload(self.selector, &setup.operation)
                        == Some(table.selector)
            }
            _ => false,
        }
    }
}

/// Returns whether the setup has several entries. Each additional edge must
/// have its own unsigned guard, with no selector write between that guard and
/// setup. The branch and any intervening effects remain in the native flow.
pub(crate) fn guarded_setup<'a, Node: Copy + Eq + 'a>(
    setup: Node,
    guard: Node,
    range: &GuardedIndex,
    incoming: impl Fn(Node) -> Option<&'a [Node]>,
    instruction: impl Fn(Node) -> Option<(u64, u64, Operation)>,
) -> Option<bool> {
    let sources = incoming(setup)?;
    if !sources.contains(&guard) || sources.len() > MAX_SHARED_SETUP_ENTRIES {
        return None;
    }
    if sources.len() == 1 {
        return Some(false);
    }
    let Location::Register { register } = range.selector else {
        return None;
    };
    if !matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64) {
        return None;
    }
    for &source in sources.iter().filter(|&&source| source != guard) {
        let mut node = source;
        let mut downstream = range.setup_va;
        let mut proved = false;
        for step in 0..=MAX_SHARED_GUARD_PATH {
            let (va, next_va, operation) = instruction(node)?;
            let &[prior] = incoming(node)? else {
                return None;
            };
            match operation {
                Operation::Branch { .. } => {
                    let (_, compare_end, compare) = instruction(prior)?;
                    let alternative = guarded_operations(&compare, &operation)?;
                    if compare_end != va
                        || alternative.guard_end != next_va
                        || alternative.setup_va != downstream
                        || alternative.default_va == downstream
                        || alternative.selector != range.selector
                        || alternative.count > range.count
                    {
                        return None;
                    }
                    proved = true;
                    break;
                }
                Operation::Jump {
                    target: Target::Direct { va },
                } if step == 0 && va == downstream => {}
                Operation::Jump { .. }
                | Operation::Call { .. }
                | Operation::Return { .. }
                | Operation::Unknown { .. } => return None,
                _ => {
                    let effects = ir::liveness::effects(&operation);
                    if next_va != downstream
                        || effects.untracked
                        || effects.defs.contains_gpr(register.parent)
                    {
                        return None;
                    }
                }
            }
            downstream = va;
            node = prior;
        }
        if !proved {
            return None;
        }
    }
    Some(true)
}

fn guarded_index(compare: &Instruction, guard: &Instruction) -> Option<GuardedIndex> {
    guarded_operations(&ir::lift_decoded(compare)?, &ir::lift_decoded(guard)?)
}

pub(crate) fn guarded_operations(compare: &Operation, guard: &Operation) -> Option<GuardedIndex> {
    let Operation::Compare {
        left: Value::Read { location: selector },
        operator: Alu::Subtract,
        right: Value::Immediate { width, bits },
        flags: ir::FlagEffects::Arithmetic,
    } = *compare
    else {
        return None;
    };
    let supported = matches!(
        selector,
        Location::Register {
            register: Register {
                part: RegisterPart::Low8
                    | RegisterPart::Low16
                    | RegisterPart::Low32
                    | RegisterPart::Full64,
                ..
            },
        } | Location::Memory {
            address: Address {
                width: AddressWidth::W64,
                base: Some(ir::Gpr::Rsp),
                index: None,
                ..
            },
            width: Width::W32,
        }
    );
    if !supported || width != selector.width() {
        return None;
    }
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = *guard
    else {
        return None;
    };
    let count = match condition {
        Condition::Above | Condition::BelowOrEqual => bits.checked_add(1)?,
        Condition::AboveOrEqual | Condition::Below => bits,
        _ => return None,
    };
    let count = usize::try_from(count).ok()?;
    let (setup_va, default_va) = match condition {
        Condition::Below | Condition::BelowOrEqual => (target_va, fallthrough_va),
        _ => (fallthrough_va, target_va),
    };
    (1..=MAX_CASES).contains(&count).then_some(GuardedIndex {
        selector,
        count,
        setup_va,
        default_va,
        guard_end: fallthrough_va,
    })
}

/// Determine whether the whole index already equals the guarded value.
/// An unknown dword can still be widened in the dispatch setup. Narrower
/// guards require a reaching zero-extension before any setup can be replayed.
pub(crate) fn full_guarded_index<'a, Node: Copy + Ord + 'a>(
    selector: Register,
    definition: Option<&Operation>,
    at: Node,
    incoming: impl Fn(Node) -> Option<&'a [Node]>,
    operation: impl Fn(Node) -> Option<Operation>,
) -> Option<bool> {
    match selector.part {
        RegisterPart::Full64 => Some(true),
        // On the in-range edge the dword is at most MAX_CASES - 1.
        // A reaching sign extension therefore has no high bits set.
        RegisterPart::Low32 => Some(matches!(
            definition,
            Some(Operation::Move {
                destination: Location::Register { register },
                source,
                extend: Extend::Sign,
            }) if register.parent == selector.parent && register.part == RegisterPart::Full64
                && source.width().bits() <= Width::W32.bits()
        )),
        RegisterPart::Low8 | RegisterPart::Low16 => {
            reaching_register_value(
                at,
                selector.parent,
                incoming,
                operation,
                MAX_REACHING_PROOF_EDGES,
                |op| {
                    matches!(
                        op,
                        Operation::Move {
                            destination: Location::Register { register },
                            source,
                            extend: Extend::Zero,
                        } if register.parent == selector.parent
                            && matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
                            && source.width().bits() <= selector.part.width().bits()
                    )
                    .then_some(())
                },
            )?;
            Some(true)
        }
        RegisterPart::High8 => None,
    }
}

fn guarded_selector_reload(slot: Location, operation: &Operation) -> Option<Register> {
    let Operation::Move {
        destination: Location::Register { register },
        source: Value::Read { location },
        extend,
    } = *operation
    else {
        return None;
    };
    (location == slot
        && register.parent != ir::Gpr::Rsp
        && matches!(
            (register.part, extend),
            (RegisterPart::Low32, Extend::None) | (RegisterPart::Full64, Extend::Sign)
        ))
    .then_some(register)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Symbol {
    Unknown,
    Index {
        zero_extended: bool,
    },
    Constant(u64),
    NarrowLookup(SelectorTable),
    RemappedIndex(SelectorTable),
    Dword {
        table: IndexedTable,
        signed: bool,
    },
    Target {
        table: IndexedTable,
        encoding: Encoding,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SelectorTable {
    va: u64,
    width_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IndexedTable {
    va: u64,
    remap: Option<SelectorTable>,
}

fn read(registers: &[Symbol; 16], value: Value) -> Symbol {
    match value {
        Value::Immediate { width, bits } => Symbol::Constant(bits & width.mask()),
        Value::Read {
            location: Location::Register { register },
        } => match (registers[register.parent as usize], register.part) {
            (
                Symbol::Index {
                    zero_extended: false,
                },
                RegisterPart::Full64,
            ) => Symbol::Unknown,
            (symbol, RegisterPart::Full64) => symbol,
            (Symbol::Index { .. }, RegisterPart::Low32) => Symbol::Index {
                zero_extended: true,
            },
            (symbol @ Symbol::RemappedIndex(_), RegisterPart::Low32) => symbol,
            (Symbol::Constant(bits), RegisterPart::Low32) => {
                Symbol::Constant(bits & Width::W32.mask())
            }
            _ => Symbol::Unknown,
        },
        Value::Read {
            location: Location::Memory { address, width },
        } => {
            let bytes = (width.bits() / 8) as usize;
            let Some(table) = indexed_table(registers, address, bytes) else {
                return Symbol::Unknown;
            };
            match width {
                Width::W8 | Width::W16 if table.remap.is_none() => {
                    Symbol::NarrowLookup(SelectorTable {
                        va: table.va,
                        width_bytes: bytes,
                    })
                }
                Width::W32 => Symbol::Dword {
                    table,
                    signed: false,
                },
                Width::W64 => Symbol::Target {
                    table,
                    encoding: Encoding::PreferredVa64,
                },
                _ => Symbol::Unknown,
            }
        }
    }
}

fn indexed_table(
    registers: &[Symbol; 16],
    mut address: Address,
    width_bytes: usize,
) -> Option<IndexedTable> {
    if usize::from(address.scale) != width_bytes {
        return None;
    }
    // Either SIB register can supply the table base for a byte lookup,
    // since the selector and constant both have unit weight.
    if width_bytes == 1 && matches!(registers[address.index? as usize], Symbol::Constant(_)) {
        std::mem::swap(&mut address.base, &mut address.index);
    }
    let remap = match registers[address.index? as usize] {
        Symbol::Index {
            zero_extended: true,
        } => None,
        Symbol::RemappedIndex(table) => Some(table),
        _ => return None,
    };
    Some(IndexedTable {
        va: address_base(registers, address)?,
        remap,
    })
}

fn address_base(registers: &[Symbol; 16], address: Address) -> Option<u64> {
    if address.width != AddressWidth::W64 {
        return None;
    }
    match address.base {
        None => Some(address.displacement),
        Some(base) => match registers[base as usize] {
            Symbol::Constant(base) => base.checked_add_signed(address.displacement as i64),
            _ => None,
        },
    }
}

fn step_setup(registers: &mut [Symbol; 16], operation: Operation) -> bool {
    let (destination, value) = match operation {
        Operation::Nop => return true,
        Operation::Address {
            destination,
            address,
        } if destination.part == RegisterPart::Full64 && address.index.is_none() => (
            destination,
            address_base(registers, address).map_or(Symbol::Unknown, Symbol::Constant),
        ),
        Operation::Move {
            destination: Location::Register { register },
            source,
            extend,
        } => {
            let value = match (extend, register.part, read(registers, source)) {
                (Extend::None, RegisterPart::Full64 | RegisterPart::Low32, value) => value,
                (
                    Extend::Zero,
                    RegisterPart::Full64 | RegisterPart::Low32,
                    Symbol::NarrowLookup(table),
                ) if matches!(source.width(), Width::W8 | Width::W16) => {
                    Symbol::RemappedIndex(table)
                }
                (Extend::Sign, RegisterPart::Full64, Symbol::Dword { table, .. })
                    if source.width() == Width::W32 =>
                {
                    Symbol::Dword {
                        table,
                        signed: true,
                    }
                }
                (Extend::Sign, RegisterPart::Full64, Symbol::Index { .. })
                    if source.width() == Width::W32 =>
                {
                    Symbol::Index {
                        zero_extended: true,
                    }
                }
                _ => Symbol::Unknown,
            };
            (register, value)
        }
        Operation::Update {
            destination: Location::Register { register },
            operator: Alu::Add,
            source,
            ..
        } if register.part == RegisterPart::Full64 => {
            let prior = registers[register.parent as usize];
            let right = read(registers, source);
            let sum = match (prior, right) {
                (Symbol::Dword { table, signed }, Symbol::Constant(base_va))
                | (Symbol::Constant(base_va), Symbol::Dword { table, signed }) => Symbol::Target {
                    table,
                    encoding: if signed {
                        Encoding::RelativeI32 { base_va }
                    } else {
                        Encoding::RelativeU32 { base_va }
                    },
                },
                _ => Symbol::Unknown,
            };
            (register, sum)
        }
        _ => return false,
    };
    registers[destination.parent as usize] = value;
    true
}

/// Recheck the dispatch expression against its recovered table. In addition to
/// the target, every intermediate memory read must belong to that immutable
/// table or its selector remap, including reads whose result is overwritten.
/// For a stack selector, `setup` starts after the separately proved reload.
pub(crate) fn projects_dispatch(
    table: &JumpTable,
    setup: &[ir::Instruction],
    destination: Location,
    full_index: bool,
    constant: impl Fn(ir::Gpr) -> Option<u64>,
) -> bool {
    if !table.outside_loader_slots
        || (!full_index && table.selector.part.width().bits() < Width::W32.bits())
    {
        return false;
    }
    let Some(first) = table.cases.first() else {
        return false;
    };
    let remap = match &first.remap {
        Some(entry) => {
            let Some(width) = entry.width() else {
                return false;
            };
            Some(SelectorTable {
                va: entry.entry_va,
                width_bytes: (width.bits() / 8) as usize,
            })
        }
        None => None,
    };
    let expected = IndexedTable {
        va: table.table_va,
        remap,
    };
    let entry_width = table.encoding.entry_bytes();
    for (index, case) in table.cases.iter().enumerate() {
        let slot = match (&case.remap, remap) {
            (Some(entry), Some(remap))
                if remap.va.checked_add((index * remap.width_bytes) as u64)
                    == Some(entry.entry_va)
                    && entry
                        .width()
                        .is_some_and(|width| width.bits() as usize == remap.width_bytes * 8) =>
            {
                entry.slot as usize
            }
            (None, None) => index,
            _ => return false,
        };
        if case.index as usize != index
            || slot >= MAX_CASES
            || table.table_va.checked_add((slot * entry_width) as u64) != Some(case.entry_va)
            || table.encoding.target(&case.bytes) != Some(case.target_va)
        {
            return false;
        }
    }
    let mut registers =
        ir::liveness::RegSet::ALL
            .gprs()
            .fold([Symbol::Unknown; 16], |mut values, register| {
                if let Some(bits) = constant(register) {
                    values[register as usize] = Symbol::Constant(bits);
                }
                values
            });
    registers[table.selector.parent as usize] = Symbol::Index {
        zero_extended: full_index,
    };
    let table_read = |registers: &[Symbol; 16], location: Location| {
        if let Location::Memory { address, width } = location {
            let bytes = (width.bits() / 8) as usize;
            let Some(actual) = indexed_table(registers, address, bytes) else {
                return false;
            };
            (actual == expected && bytes == entry_width)
                || remap.is_some_and(|remap| {
                    actual.va == remap.va && actual.remap.is_none() && bytes == remap.width_bytes
                })
        } else {
            true
        }
    };
    for instruction in setup {
        if matches!(
            instruction.operation,
            Operation::Move { source: Value::Read { location }, .. }
            | Operation::Update { source: Value::Read { location }, .. }
                if !table_read(&registers, location)
        ) || !step_setup(&mut registers, instruction.operation.clone())
        {
            return false;
        }
    }
    table_read(&registers, destination)
        && read(
            &registers,
            Value::Read {
                location: destination,
            },
        ) == (Symbol::Target {
            table: expected,
            encoding: table.encoding,
        })
}

fn read_cases(
    input: &ProofInput<'_>,
    instructions: &[Instruction],
    table: IndexedTable,
    encoding: Encoding,
    count: usize,
    protected: [std::ops::Range<u64>; 2],
) -> Option<Vec<Case>> {
    let selector = match table.remap {
        Some(remap) => Some((
            read_table(input, instructions, remap.va, count * remap.width_bytes)?,
            remap.width_bytes,
        )),
        None => None,
    };
    let slot_count = match &selector {
        Some((selector, width)) => {
            let last = selector
                .bytes
                .chunks_exact(*width)
                .filter_map(decode_slot)
                .max()?;
            let count = last as usize + 1;
            if count > MAX_CASES {
                return None;
            }
            count
        }
        None => count,
    };
    let width = encoding.entry_bytes();
    let targets = read_table(input, instructions, table.va, slot_count * width)?;
    if selector.as_ref().is_some_and(|(selector, _)| {
        targets.addresses.start < selector.addresses.end
            && selector.addresses.start < targets.addresses.end
    }) {
        return None;
    }

    (0..count)
        .map(|index| {
            let remap = if let Some((selector, width)) = &selector {
                let offset = index * width;
                let bytes = selector.bytes.get(offset..offset + width)?;
                Some(RemapEntry {
                    slot: decode_slot(bytes)?,
                    entry_va: selector.addresses.start + offset as u64,
                    entry_rva: selector.rva + offset as u32,
                    file_offset: selector.file_offset + offset,
                    bytes: bytes.to_vec(),
                })
            } else {
                None
            };
            let slot = remap.as_ref().map_or(index, |entry| entry.slot as usize);
            let offset = slot * width;
            let bytes = targets.bytes.get(offset..offset + width)?;
            let target_va = encoding.target(bytes)?;
            if protected.iter().any(|range| range.contains(&target_va))
                || targets.addresses.contains(&target_va)
                || selector
                    .as_ref()
                    .is_some_and(|(selector, _)| selector.addresses.contains(&target_va))
                || !executable_entry(input.regions, target_va)
                || begins_inside(instructions, target_va)
            {
                return None;
            }
            Some(Case {
                index: index as u32,
                entry_va: targets.addresses.start + offset as u64,
                entry_rva: targets.rva + offset as u32,
                file_offset: targets.file_offset + offset,
                bytes: bytes.to_vec(),
                target_va,
                remap,
            })
        })
        .collect()
}

fn decode_slot(bytes: &[u8]) -> Option<u32> {
    match *bytes {
        [low] => Some(u32::from(low)),
        [low, high] => Some(u32::from(u16::from_le_bytes([low, high]))),
        _ => None,
    }
}

pub(crate) struct TableBytes<'a> {
    addresses: std::ops::Range<u64>,
    pub rva: u32,
    pub file_offset: usize,
    pub bytes: &'a [u8],
}

pub(crate) fn read_table<'a>(
    input: &ProofInput<'a>,
    instructions: &[Instruction],
    table_va: u64,
    size: usize,
) -> Option<TableBytes<'a>> {
    let table_rva = u32::try_from(table_va.checked_sub(input.pe.image_base)?).ok()?;
    table_rva.checked_add(u32::try_from(size.checked_sub(1)?).ok()?)?;
    let rva_end = u64::from(table_rva).checked_add(size as u64)?;
    let mut sections = input.pe.sections.iter().filter(|section| {
        u64::from(section.vaddr) < rva_end
            && u64::from(table_rva)
                < u64::from(section.vaddr) + u64::from(section.raw_size.max(section.vsize))
    });
    let section = sections.next()?;
    if sections.next().is_some()
        || !section.readable
        || section.writable
        || table_rva < section.vaddr
        || rva_end > u64::from(section.vaddr) + u64::from(section.raw_size)
        || input.pe.machine == 0x8664
            && pe::has_writable_image_page(input.pe, u64::from(table_rva), rva_end)
    {
        return None;
    }
    let (start, _) = pe::rva_range(
        &input.pe.sections,
        input.pe.size_of_headers,
        table_rva,
        size,
        input.bytes.len(),
    )?;
    let end_va = table_va.checked_add(size as u64)?;
    if overlaps_instruction(instructions, table_va, end_va) {
        return None;
    }
    Some(TableBytes {
        addresses: table_va..end_va,
        rva: table_rva,
        file_offset: start,
        bytes: input.bytes.get(start..start.checked_add(size)?)?,
    })
}

fn overlaps_instruction(instructions: &[Instruction], start: u64, end: u64) -> bool {
    let first = instructions.partition_point(|i| i.address.saturating_add(15) <= start);
    instructions[first..]
        .iter()
        .take_while(|i| i.address < end)
        .any(|i| i.checked_end().is_some_and(|end| end > start))
}

pub(crate) fn begins_inside(instructions: &[Instruction], address: u64) -> bool {
    let first = instructions.partition_point(|i| i.address.saturating_add(15) <= address);
    instructions[first..]
        .iter()
        .take_while(|i| i.address < address)
        .any(|i| i.checked_end().is_some_and(|end| end > address))
}

pub(crate) fn executable_entry(regions: &[CodeRegion<'_>], address: u64) -> bool {
    regions
        .iter()
        .find_map(|region| {
            let offset = usize::try_from(address.checked_sub(region.base)?).ok()?;
            region.bytes.get(offset..).filter(|tail| !tail.is_empty())
        })
        .is_some_and(|bytes| {
            !Decoder::with_ip(64, bytes, address, DecoderOptions::NONE)
                .decode()
                .is_invalid()
        })
}
