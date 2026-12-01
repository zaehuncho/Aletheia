//! Register and stack evidence at local Win64 calls.

mod duplicate;
pub(crate) mod graph;
mod leaf;
mod recursive;
mod scalar;
pub(crate) mod stack;
mod summary;
pub(crate) mod tail;

use super::flow::{
    Definition, Layout, Ssa, constant_written, covers_register, register_projection,
    written_register,
};
use super::frame::{Analysis, IncomingBits, RegisterArgument, RegisterUse, StackState, arg_index};
use super::*;
use crate::cancellation::{Cancellation, Cancelled};
pub use duplicate::DuplicatedScalarArgument;
pub(crate) use leaf::sentinel_length_accesses;
pub use scalar::{ScalarArgument, ScalarValueOrigin};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MAX_SITES: usize = 128;
pub(crate) const MAX_CALLEES: usize = 16;
pub(crate) const CALLEE_INSTRUCTIONS: u32 = 160;
const MAX_DEFINITION_EDGES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSite {
    pub source: Source,
    pub target_va: u64,
    pub target_rva: u32,
    /// The transfer reuses the caller's return address and argument area.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tail: bool,
    pub arguments: Vec<Argument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scalar_arguments: Vec<ScalarArgument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_arguments: Vec<StackArgument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_result: Option<ObservedResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_scalar_result: Option<ScalarWidth>,
    /// The target's entry dependencies and stack accesses fit the integer Win64 ABI.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed_integer_leaf: bool,
    /// The target and every nested call fit the integer Win64 ABI, with
    /// memory writes limited to their respective frames and ABI stack slots.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed_integer_summary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_memory: Option<PointerMemory>,
}

impl CallSite {
    pub(crate) fn has_closed_integer_proof(&self) -> bool {
        self.closed_integer_leaf || self.closed_integer_summary
    }
}

pub(crate) const INTEGER_CALL_CLOBBERS: liveness::RegSet = liveness::RegSet::gpr(Gpr::Rcx)
    .union(liveness::RegSet::gpr(Gpr::Rdx))
    .union(liveness::RegSet::gpr(Gpr::R8))
    .union(liveness::RegSet::gpr(Gpr::R9))
    .union(liveness::RegSet::gpr(Gpr::R10))
    .union(liveness::RegSet::gpr(Gpr::R11))
    .union(liveness::RegSet::FLAGS);

/// Effects through entry pointer arguments of a proven local call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerMemory {
    pub reads: bool,
    pub writes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallFunction {
    pub entry_va: u64,
    pub entry_rva: u32,
    pub call_sites: Vec<CallSite>,
}

/// The width needed to preserve the modeled accumulator writes at reachable returns.
/// This evidence does not determine the callee's declared return type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedResult {
    pub width: Width,
    pub writes: Vec<Source>,
    pub returns: Vec<Source>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argument {
    pub position: u8,
    pub register: Register,
    pub value: ValueOrigin,
    pub callee_uses: Vec<RegisterUse>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub minimum_object_size: Option<u32>,
    /// All observed uses access fixed fields without observing pointer identity.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub relocatable_pointer: bool,
    /// Every read through this pointer is initialized by the callee on all paths.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub writes_before_read: bool,
    /// The callee advances by this width until it reads a zero element.
    /// The result is independent of the buffer address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nul_terminated_unit: Option<Width>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackArgument {
    pub position: u64,
    pub width: Width,
    pub callee_entry_offset: i64,
    pub callee_reads: Vec<Source>,
    /// The byte offset from caller RSP immediately before the call.
    pub caller_rsp_offset: i64,
    /// The same address relative to the caller's entry RSP, when proven.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_entry_offset: Option<i64>,
    pub value: ValueOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueOrigin {
    Forwarded,
    ForwardedRegister { input: Register, definition: Source },
    Constant { bits: u64, definition: Source },
    Computed { definition: Source },
    Merged,
    Unknown,
}

struct Callee {
    pub local: graph::LocalFunction,
    pub observed_result: Option<ObservedResult>,
    pub stack_inputs: Vec<stack::Incoming>,
    pub leaf_proof: Option<leaf::Proof>,
    pub closed_integer_summary: bool,
}

impl Callee {
    fn scalar_result(&self) -> Option<ScalarWidth> {
        self.observed_result
            .is_none()
            .then_some(self.local.frame.scalar_result)
            .flatten()
    }
}

pub(crate) enum ReturnObservation {
    Unwritten,
    Unresolved,
    Integer(ObservedResult),
}

impl ReturnObservation {
    pub(crate) fn integer(self) -> Option<ObservedResult> {
        match self {
            Self::Integer(result) => Some(result),
            _ => None,
        }
    }
}

pub(crate) enum CallResultWidth {
    Local(Width),
    Imported(Width),
    Void,
    // Only used while inferring the width of a recursive component.
    Pending,
}

pub(crate) fn observed_result(
    layout: &Layout<'_>,
    ssa: &Ssa,
    call_result_width: impl Fn(u64) -> Option<CallResultWidth>,
    cancel: Cancellation<'_>,
) -> Result<ReturnObservation, Cancelled> {
    let instructions = &layout.function.instructions;
    let mut definitions = Vec::new();
    let mut returns = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        cancel.check()?;
        if matches!(instruction.operation, Operation::Return { .. }) {
            let Some(definition) = ssa.register(index, Gpr::Rax) else {
                continue;
            };
            definitions.push(definition);
            returns.push(instruction.source);
        }
    }

    let mut joins = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut setup_writes = BTreeSet::new();
    let mut width = None;
    let mut reaches_no_value = false;
    let mut narrow_import = false;
    while let Some(definition) = definitions.pop() {
        cancel.check()?;
        match definition {
            Definition::Entry => reaches_no_value = true,
            Definition::Phi(join) => {
                if layout.va(join) == layout.function.entry_va {
                    return Ok(ReturnObservation::Unresolved);
                }
                if joins.insert(join) {
                    // A predecessor with no SSA state is unreachable from the entry.
                    definitions.extend(
                        layout.predecessors[join]
                            .iter()
                            .filter_map(|&predecessor| ssa.register_after(predecessor, Gpr::Rax)),
                    );
                }
            }
            Definition::Write(index) => {
                if !writes.insert(index) {
                    continue;
                }
                let instruction = &instructions[index];
                let observed = match instruction.operation {
                    Operation::Call { .. } => match call_result_width(instruction.source.va) {
                        Some(CallResultWidth::Local(width)) => Some(width),
                        Some(CallResultWidth::Imported(width)) => {
                            narrow_import |= width != Width::W64;
                            Some(width)
                        }
                        Some(CallResultWidth::Void) => {
                            reaches_no_value = true;
                            continue;
                        }
                        Some(CallResultWidth::Pending) => continue,
                        None => None,
                    },
                    Operation::SetCondition {
                        destination:
                            Location::Register {
                                register:
                                    Register {
                                        parent: Gpr::Rax,
                                        part: RegisterPart::Low8,
                                    },
                            },
                        ..
                    } => {
                        // Compilers can clear EAX and then materialize a zero-extended boolean in AL.
                        let low32 = Register {
                            parent: Gpr::Rax,
                            part: RegisterPart::Low32,
                        };
                        proven_constant(layout, ssa, index, low32).and_then(|(bits, source)| {
                            if bits > u64::from(u8::MAX) {
                                return None;
                            }
                            setup_writes.extend(layout.index(source.va));
                            Some(Width::W32)
                        })
                    }
                    _ => written_register(&instruction.operation, Gpr::Rax)
                        .filter(|register| {
                            matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
                        })
                        .map(|register| register.part.width()),
                };
                let Some(observed) = observed else {
                    return Ok(ReturnObservation::Unresolved);
                };
                // EAX writes clear the upper half. A narrow imported result
                // only promises the returned low bits.
                width = Some(if width == Some(Width::W64) {
                    Width::W64
                } else {
                    observed
                });
            }
        }
    }
    let Some(width) = width else {
        return Ok(ReturnObservation::Unwritten);
    };
    if reaches_no_value || width == Width::W64 && narrow_import {
        return Ok(ReturnObservation::Unresolved);
    }
    writes.extend(setup_writes);
    Ok(ReturnObservation::Integer(ObservedResult {
        width,
        writes: writes
            .into_iter()
            .map(|index| instructions[index].source)
            .collect(),
        returns,
    }))
}

fn recover(
    layout: &Layout<'_>,
    ssa: &Ssa,
    sites: &[(usize, u64)],
    callees: &BTreeMap<u64, Callee>,
    stack_states: &[StackState],
    caller_frame: &mut Analysis,
    cancel: Cancellation<'_>,
) -> Result<Vec<CallSite>, Cancelled> {
    if !sites.iter().any(|(_, va)| callees.contains_key(va)) {
        return Ok(Vec::new());
    }
    let caller_complete = !caller_frame.partial && !layout.overlapping;
    let scalar_results: BTreeMap<_, _> = sites
        .iter()
        .filter_map(|&(index, va)| Some((layout.va(index), callees.get(&va)?.scalar_result()?)))
        .collect();
    let stack_accesses = if caller_complete
        && callees
            .values()
            .any(|callee| !callee.stack_inputs.is_empty())
    {
        Some(stack::Accesses::new(
            layout,
            ssa,
            stack_states,
            &caller_frame.stack_slots,
            cancel,
        )?)
    } else {
        None
    };
    let mut result = Vec::new();
    for &(index, target_va) in sites {
        cancel.check()?;
        if ssa.register(index, Gpr::Rcx).is_none() {
            continue;
        }
        let Some(callee) = callees.get(&target_va) else {
            continue;
        };
        let source = layout.function.instructions[index].source;
        let tail = matches!(
            layout.function.instructions[index].operation,
            Operation::Jump { .. }
        );
        if tail
            && (!caller_complete || stack_states.get(index).and_then(|state| state.rsp) != Some(0))
        {
            continue;
        }
        let specialized = if caller_complete
            && callee.leaf_proof.is_none()
            && !callee.closed_integer_summary
            && callee.observed_result.is_some()
        {
            let constants = leaf::ARGUMENT_REGISTERS.map(|parent| {
                proven_constant(
                    layout,
                    ssa,
                    index,
                    Register {
                        parent,
                        part: RegisterPart::Full64,
                    },
                )
                .map(|(bits, _)| bits)
            });
            // A checked large allocation supplies a bound for per-call
            // pointer fields without increasing the generic layout limit.
            let maximum_object_bytes = caller_frame
                .stack_probe
                .filter(|_| matches!(caller_frame.unwind, frame::UnwindReport::Matched { .. }))
                .map(|probe| probe.size);
            leaf::specialize(
                &callee.local,
                &callee.stack_inputs,
                constants,
                maximum_object_bytes,
                cancel,
            )?
        } else {
            None
        };
        let leaf_proof = callee.leaf_proof.as_ref().or(specialized.as_ref());
        let closed = leaf_proof.is_some() || callee.closed_integer_summary;
        let mut arguments = Vec::new();
        for (slot, parent) in leaf::ARGUMENT_REGISTERS.into_iter().enumerate() {
            let position = slot as u8 + 1;
            let input = callee
                .local
                .frame
                .arguments
                .iter()
                .find(|input| input.position == position);
            let sentinel = leaf_proof.and_then(|proof| proof.sentinels[slot]);
            let mut parts = Vec::new();
            let uses = input.map_or(&[][..], |input| input.uses.as_slice());
            let selects_input = |usage: &RegisterUse| closed || usage.incoming == IncomingBits::All;
            for use_ in uses.iter().filter(|usage| selects_input(usage)) {
                if !parts.contains(&use_.part) {
                    parts.push(use_.part);
                }
            }
            if sentinel.is_some() && !parts.contains(&RegisterPart::Full64) {
                parts.push(RegisterPart::Full64);
            }
            for &part in &parts {
                if parts
                    .iter()
                    .any(|&other| other != part && contains_slice(other, part))
                {
                    continue;
                }
                let register = Register { parent, part };
                let value = if caller_complete {
                    value_origin(layout, ssa, index, register)
                } else {
                    ValueOrigin::Unknown
                };
                match value {
                    ValueOrigin::Forwarded => add_forwarded_use(caller_frame, register, source),
                    ValueOrigin::ForwardedRegister { input, .. } => {
                        add_forwarded_use(caller_frame, input, source);
                    }
                    ValueOrigin::Merged
                        if closed && merged_entry_reaches(layout, ssa, index, register.parent) =>
                    {
                        record_forwarded_use(
                            caller_frame,
                            register,
                            source,
                            IncomingBits::Possible,
                        );
                    }
                    _ => {}
                }
                let minimum_object_size = (part == RegisterPart::Full64)
                    .then(|| match leaf_proof {
                        Some(proof) => proof.pointer_sizes[slot],
                        None if callee.closed_integer_summary => None,
                        None => callee
                            .local
                            .frame
                            .argument_layouts
                            .iter()
                            .find(|layout| layout.position == position)
                            .map(|layout| layout.minimum_size),
                    })
                    .flatten();
                arguments.push(Argument {
                    position,
                    register,
                    value,
                    callee_uses: uses
                        .iter()
                        .copied()
                        .filter(|use_| selects_input(use_) && contains_slice(part, use_.part))
                        .collect(),
                    minimum_object_size,
                    relocatable_pointer: minimum_object_size.is_some()
                        && leaf_proof.is_some_and(|proof| proof.relocatable[slot]),
                    writes_before_read: minimum_object_size.is_some()
                        && leaf_proof.is_some_and(|proof| proof.writes_before_read),
                    // The reader proves that private caller storage can move without
                    // changing the result. Call-site liveness still checks clobbers.
                    nul_terminated_unit: sentinel.map(|reader| reader.access.width),
                });
            }
        }
        let mut stack_arguments = Vec::with_capacity(callee.stack_inputs.len());
        for input in &callee.stack_inputs {
            cancel.check()?;
            let argument = match &stack_accesses {
                Some(accesses) if tail => accesses.outgoing_tail(index, input, cancel)?,
                Some(accesses) => accesses.outgoing(index, input, cancel)?,
                None => input.at_call(),
            };
            stack_arguments.push(argument);
        }
        let scalar_arguments = scalar::arguments(
            layout,
            ssa,
            index,
            &callee.local.frame,
            caller_complete.then_some(&scalar_results),
            cancel,
        )?;
        scalar::add_forwarded_uses(caller_frame, source, &scalar_arguments);
        result.push(CallSite {
            source,
            target_va,
            target_rva: callee.local.rva,
            tail,
            arguments,
            scalar_arguments,
            stack_arguments,
            observed_result: callee.observed_result.clone(),
            observed_scalar_result: callee.scalar_result(),
            closed_integer_leaf: caller_complete && leaf_proof.is_some(),
            closed_integer_summary: caller_complete && callee.closed_integer_summary,
            pointer_memory: leaf_proof
                .map(|proof| proof.memory)
                .filter(|memory| caller_complete && (memory.reads || memory.writes)),
        });
    }
    caller_frame
        .arguments
        .sort_unstable_by_key(|argument| argument.position);
    for input in &mut caller_frame.arguments {
        input.uses.sort_by_key(|use_| use_.source.va);
    }
    caller_frame
        .scalar_arguments
        .sort_by_key(|argument| (argument.source.va, argument.position));
    if caller_complete
        && !scalar_results.is_empty()
        && let Some(width) =
            frame::scalar_result_through_calls(layout.function, &scalar_results, cancel)?
    {
        caller_frame.scalar_result = Some(width);
    }
    Ok(result)
}

fn contains_slice(container: RegisterPart, part: RegisterPart) -> bool {
    let offset = |part| if part == RegisterPart::High8 { 8 } else { 0 };
    offset(container) <= offset(part)
        && offset(part) + part.width().bits() <= offset(container) + container.width().bits()
}

pub(crate) fn value_origin(
    layout: &Layout<'_>,
    ssa: &Ssa,
    site: usize,
    register: Register,
) -> ValueOrigin {
    match ssa
        .register(site, register.parent)
        .map(|definition| definition_at_join(layout, ssa, register.parent, definition))
    {
        Some(Definition::Entry) => ValueOrigin::Forwarded,
        Some(Definition::Phi(_)) => ValueOrigin::Merged,
        Some(Definition::Write(index)) => {
            let instruction = &layout.function.instructions[index];
            let Some(written) = written_register(&instruction.operation, register.parent) else {
                return ValueOrigin::Unknown;
            };
            if !covers_register(written, register) {
                return ValueOrigin::Unknown;
            }
            if let Some(bits) = constant_written(&instruction.operation, register) {
                ValueOrigin::Constant {
                    bits,
                    definition: instruction.source,
                }
            } else if let Some(input) = copied_input(layout, ssa, index, register) {
                ValueOrigin::ForwardedRegister {
                    input,
                    definition: instruction.source,
                }
            } else {
                ValueOrigin::Computed {
                    definition: instruction.source,
                }
            }
        }
        None => ValueOrigin::Unknown,
    }
}

pub(crate) fn proven_constant(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    read: Register,
) -> Option<(u64, Source)> {
    const MAX_DEFINITIONS: usize = 16;
    constant_at(layout, ssa, at, read, MAX_DEFINITIONS)
}

fn constant_at(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    read: Register,
    remaining: usize,
) -> Option<(u64, Source)> {
    let remaining = remaining.checked_sub(1)?;
    let Definition::Write(index) =
        definition_at_join(layout, ssa, read.parent, ssa.register(at, read.parent)?)
    else {
        return None;
    };
    let instruction = &layout.function.instructions[index];
    if let Some(bits) = constant_written(&instruction.operation, read) {
        return Some((bits, instruction.source));
    }
    let written = written_register(&instruction.operation, read.parent)?;
    let width = written.part.width();
    let bits = match instruction.operation {
        Operation::Move {
            source:
                Value::Read {
                    location: Location::Register { register },
                },
            extend: Extend::None,
            ..
        } if register.part.width() == width => {
            constant_at(layout, ssa, index, register, remaining)?.0
        }
        Operation::Update {
            operator: operator @ (Alu::And | Alu::Or | Alu::Xor),
            source:
                Value::Immediate {
                    bits: mask,
                    width: immediate_width,
                },
            ..
        } if immediate_width == width => {
            let (prior, _) = constant_at(layout, ssa, index, written, remaining)?;
            match operator {
                Alu::And => prior & mask,
                Alu::Or => prior | mask,
                Alu::Xor => prior ^ mask,
                _ => return None,
            }
        }
        Operation::Multiply {
            left:
                Value::Read {
                    location: Location::Register { register },
                },
            right:
                Value::Immediate {
                    bits: factor,
                    width: immediate_width,
                },
            ..
        } if width != Width::W8 && register.part.width() == width && immediate_width == width => {
            let (input, _) = constant_at(layout, ssa, index, register, remaining)?;
            input.wrapping_mul(factor)
        }
        _ => return None,
    };
    Some((
        register_projection(bits, written, read)?,
        instruction.source,
    ))
}

fn copied_input(
    layout: &Layout<'_>,
    ssa: &Ssa,
    mut at: usize,
    mut read: Register,
) -> Option<Register> {
    // A width-changing or partially overlapping definition would require
    // tracking individual source bits. Preserve its existing computed origin.
    const MAX_COPIES: usize = 16;
    for _ in 0..MAX_COPIES {
        let Operation::Move {
            destination: Location::Register { register },
            source:
                Value::Read {
                    location: Location::Register { register: input },
                },
            extend: Extend::None,
        } = layout.function.instructions[at].operation
        else {
            return None;
        };
        if register != read || register.part.width() != input.part.width() {
            return None;
        }
        read = input;
        match definition_at_join(layout, ssa, read.parent, ssa.register(at, read.parent)?) {
            Definition::Entry => {
                arg_index(read.parent)?;
                return Some(read);
            }
            Definition::Write(write) => at = write,
            Definition::Phi(_) => return None,
        }
    }
    None
}

fn definition_at_join(
    layout: &Layout<'_>,
    ssa: &Ssa,
    register: Gpr,
    initial: Definition,
) -> Definition {
    joined_definition(layout, ssa, register, initial, false).0
}

fn merged_entry_reaches(layout: &Layout<'_>, ssa: &Ssa, site: usize, register: Gpr) -> bool {
    ssa.register(site, register)
        .is_some_and(|definition| joined_definition(layout, ssa, register, definition, true).1)
}

fn joined_definition(
    layout: &Layout<'_>,
    ssa: &Ssa,
    register: Gpr,
    initial: Definition,
    find_entry: bool,
) -> (Definition, bool) {
    if !matches!(initial, Definition::Phi(_)) {
        return (initial, initial == Definition::Entry);
    }
    let mut pending = vec![initial];
    let mut visited = Vec::new();
    let mut result = None;
    let mut mixed = false;
    let mut from_entry = false;
    let mut remaining = MAX_DEFINITION_EDGES;
    while let Some(definition) = pending.pop() {
        if let Definition::Phi(join) = definition {
            if visited.contains(&join) {
                continue;
            }
            let edges = &layout.predecessors[join];
            if edges.len() + 1 > remaining {
                return (initial, false);
            }
            remaining -= edges.len() + 1;
            visited.push(join);
            pending.extend(
                edges
                    .iter()
                    .filter_map(|&edge| ssa.register_after(edge, register)),
            );
            if layout.va(join) == layout.function.entry_va {
                pending.push(Definition::Entry);
            }
        } else {
            mixed |= result.is_some_and(|previous| previous != definition);
            from_entry |= definition == Definition::Entry;
            if mixed && (!find_entry || from_entry) {
                return (initial, from_entry);
            }
            result.get_or_insert(definition);
        }
    }
    (
        if mixed {
            initial
        } else {
            result.unwrap_or(initial)
        },
        from_entry,
    )
}

pub(crate) fn add_forwarded_use(frame: &mut Analysis, register: Register, source: Source) {
    record_forwarded_use(frame, register, source, IncomingBits::All);
}

fn record_forwarded_use(
    frame: &mut Analysis,
    register: Register,
    source: Source,
    incoming: IncomingBits,
) {
    let Some(index) = arg_index(register.parent) else {
        return;
    };
    let position = index as u8 + 1;
    let use_ = RegisterUse {
        source,
        part: register.part,
        incoming,
    };
    if let Some(input) = frame
        .arguments
        .iter_mut()
        .find(|input| input.position == position)
    {
        input.uses.push(use_);
    } else {
        frame.arguments.push(RegisterArgument {
            position,
            register: register.parent,
            uses: vec![use_],
        });
    }
}
