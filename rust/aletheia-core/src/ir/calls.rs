//! Register and stack evidence at local Win64 calls.

pub(crate) mod byte_results;
mod duplicate;
pub(crate) mod graph;
mod leaf;
mod recursive;
mod scalar;
mod scalar_read;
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
pub(super) use leaf::read_footprint::{
    State as CursorValues, Word as CursorWord, small_unknown_mask,
};
pub(crate) use leaf::sentinel_length_accesses;
use liveness::RegSet;
pub use scalar::{ScalarArgument, ScalarValueOrigin};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    /// Guaranteed low accumulator bits for a closed local call. Its callers
    /// must prove that they do not observe the other bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_result: Option<Width>,
    /// Entry argument whose first NUL offset is returned in full RAX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_length_argument: Option<u8>,
    /// A byte cursor or offset tied to the corresponding entry object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_result: Option<ByteResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_scalar_result: Option<ScalarWidth>,
    /// The target's entry dependencies and stack accesses fit the integer Win64 ABI.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed_integer_leaf: bool,
    /// Volatile registers outside the argument set (rax, r10, r11) or flags
    /// are live on entry to the target. The Win64 ABI gives them no defined
    /// call input, so a callee that observes them has a hidden dependency
    /// the call model cannot express.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_incoming_volatile: bool,
    /// The target and every nested call fit the integer Win64 ABI, including
    /// their proved stack, argument-object, and image-data effects.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed_integer_summary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_memory: Option<PointerMemory>,
    /// Bytes initialized by a write-only output, indexed by the returned tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tagged_output: Option<TaggedOutput>,
    /// Exact constant-byte initialization of the first argument's extent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_fill: Option<ByteFill>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_memory: Option<ImageMemory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaggedOutput {
    pub position: u8,
    pub tag_offset: u32,
    /// A bit in a mask represents one initialized byte of the output object.
    pub initialized: BTreeMap<u8, u64>,
}

/// A pointer to a byte in an argument object, or its offset from that argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ByteResult {
    Cursor { argument: u8 },
    Offset { argument: u8 },
}

impl ByteResult {
    fn argument(self) -> u8 {
        match self {
            Self::Cursor { argument } | Self::Offset { argument } => argument,
        }
    }
}

impl CallSite {
    pub(crate) fn byte_result_register(&self) -> Option<(ByteResult, Gpr)> {
        if let Some(register) = self.byte_length_register() {
            return Some((
                ByteResult::Offset {
                    argument: self.byte_length_argument?,
                },
                register,
            ));
        }
        let result = self.byte_result?;
        if self.tail
            || !self.has_closed_integer_proof()
            || self.observed_result.as_ref()?.width != Width::W64
            || self.pointer_memory
                != Some(PointerMemory {
                    reads: true,
                    writes: false,
                })
            || self.image_memory.is_some()
            || !self.stack_arguments.is_empty()
            || !self.scalar_arguments.is_empty()
        {
            return None;
        }
        let input = self
            .arguments
            .iter()
            .find(|input| input.position == result.argument())?;
        (input.register.part == RegisterPart::Full64 && input.minimum_object_size.is_some())
            .then_some((result, input.register.parent))
    }

    pub(crate) fn has_closed_integer_proof(&self) -> bool {
        self.closed_integer_leaf || self.closed_integer_summary
    }

    pub(crate) fn result_width(&self) -> Option<Width> {
        self.observed_result
            .as_ref()
            .map(|result| result.width)
            .or(self.projected_result)
    }

    pub(crate) fn byte_length_register(&self) -> Option<Gpr> {
        let position = self.byte_length_argument?;
        let [argument] = self.arguments.as_slice() else {
            return None;
        };
        (!self.tail
            && self.closed_integer_leaf
            && self.observed_result.as_ref()?.width == Width::W64
            && self.pointer_memory
                == Some(PointerMemory {
                    reads: true,
                    writes: false,
                })
            && self.image_memory.is_none()
            && self.stack_arguments.is_empty()
            && self.scalar_arguments.is_empty()
            && argument.position == position
            && argument.register.part == RegisterPart::Full64
            && argument.nul_terminated_unit == Some(Width::W8))
        .then_some(argument.register.parent)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteFill {
    pub count: u8,
    pub value: u8,
}

/// Loads and stores within the loaded image's proved data ranges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMemory {
    pub reads: bool,
    pub writes: bool,
}

/// The image operands of a confirmed CRT copy with a fixed byte count.
#[derive(Clone, Copy)]
pub(crate) struct MappedCopy {
    pub(crate) destination: u64,
    pub(crate) source: Option<u64>,
    pub(crate) bytes: u32,
}

impl ImageMemory {
    fn observed(self) -> bool {
        self.reads || self.writes
    }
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
    /// Zero identifies a proven pointer whose accesses have no finite bound.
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
    pub projected_result: Option<Width>,
    pub stack_inputs: Vec<stack::Incoming>,
    /// Pointer footprints are available for leaf and compositional proofs.
    pub leaf_proof: Option<leaf::Proof>,
    pub closed_integer_summary: bool,
    pub reads_incoming_volatile: bool,
    /// `ProvedCall::reads` for a closed callee whose calls all carry facts.
    pub entry_reads: Option<liveness::RegSet>,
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
            definitions.push((definition, false));
            returns.push(instruction.source);
        }
    }

    let mut joins = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut visited_writes = BTreeSet::new();
    let mut width = None;
    let mut reaches_no_value = false;
    let mut narrow_import = false;
    while let Some((definition, needs_wide_base)) = definitions.pop() {
        cancel.check()?;
        match definition {
            Definition::Entry => {
                if needs_wide_base {
                    return Ok(ReturnObservation::Unresolved);
                }
                reaches_no_value = true;
            }
            Definition::Phi(join) => {
                if layout.va(join) == layout.function.entry_va {
                    return Ok(ReturnObservation::Unresolved);
                }
                if joins.insert((join, needs_wide_base)) {
                    // A predecessor with no SSA state is unreachable from the entry.
                    definitions.extend(
                        layout.predecessors[join]
                            .iter()
                            .filter_map(|&predecessor| ssa.register_after(predecessor, Gpr::Rax))
                            .map(|definition| (definition, needs_wide_base)),
                    );
                }
            }
            Definition::Write(index) => {
                if !visited_writes.insert((index, needs_wide_base)) {
                    continue;
                }
                writes.insert(index);
                let instruction = &instructions[index];
                let observed = match instruction.operation {
                    Operation::Call { .. } => match call_result_width(instruction.source.va) {
                        Some(CallResultWidth::Local(width)) => Some(width),
                        Some(CallResultWidth::Imported(width)) => {
                            narrow_import |= width != Width::W64;
                            Some(width)
                        }
                        Some(CallResultWidth::Void) => {
                            if needs_wide_base {
                                return Ok(ReturnObservation::Unresolved);
                            }
                            reaches_no_value = true;
                            continue;
                        }
                        Some(CallResultWidth::Pending) if !needs_wide_base => continue,
                        Some(CallResultWidth::Pending) => return Ok(ReturnObservation::Unresolved),
                        None => None,
                    },
                    _ => written_register(&instruction.operation, Gpr::Rax)
                        .filter(|register| {
                            matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
                        })
                        .map(|register| register.part.width()),
                };
                let Some(observed) = observed else {
                    // An AL, AH or AX write keeps the rest of the accumulator.
                    // Follow its input on every path to determine the full
                    // return width, without treating entry bits as a result.
                    if written_register(&instruction.operation, Gpr::Rax).is_some_and(|register| {
                        matches!(
                            register.part,
                            RegisterPart::Low8 | RegisterPart::High8 | RegisterPart::Low16
                        )
                    }) && let Some(previous) = ssa.register(index, Gpr::Rax)
                    {
                        definitions.push((previous, true));
                        continue;
                    }
                    return Ok(ReturnObservation::Unresolved);
                };
                if needs_wide_base && !matches!(observed, Width::W32 | Width::W64) {
                    return Ok(ReturnObservation::Unresolved);
                }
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
    Ok(ReturnObservation::Integer(ObservedResult {
        width,
        writes: writes
            .into_iter()
            .map(|index| instructions[index].source)
            .collect(),
        returns,
    }))
}

/// Check the accumulator lanes required by a narrow result on every path.
/// Projection separately checks the operations and their other inputs.
pub(crate) fn narrow_integer_result_defined(
    layout: &Layout<'_>,
    width: Width,
    call_result_width: impl Fn(u64) -> Option<CallResultWidth>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(false);
    };
    let instructions = &layout.function.instructions;
    let accumulator = RegSet::gpr(Gpr::Rax);
    let required = RegSet::register(accumulator_halves(width).0);
    let mut before = vec![None; instructions.len()];
    before[entry] = Some(RegSet::EMPTY);
    let mut work = VecDeque::from([entry]);
    let mut saw_return = false;
    while let Some(at) = work.pop_front() {
        cancel.check()?;
        let known = before[at].expect("queued instruction has a reaching state");
        let instruction = &instructions[at];
        let after = match &instruction.operation {
            Operation::Return { .. } => {
                if !known.contains(required) {
                    return Ok(false);
                }
                saw_return = true;
                continue;
            }
            Operation::Call { .. } => match call_result_width(instruction.source.va) {
                Some(CallResultWidth::Local(width) | CallResultWidth::Imported(width)) => {
                    RegSet::register(accumulator_halves(width).0)
                }
                _ => RegSet::EMPTY,
            },
            Operation::Branch {
                target_va,
                fallthrough_va,
                ..
            } if layout.index(*target_va).is_none() || layout.index(*fallthrough_va).is_none() => {
                return Ok(false);
            }
            operation => {
                let effect = liveness::effects(operation);
                if effect.untracked || !known.contains(effect.uses.intersection(accumulator)) {
                    known.difference(effect.defs)
                } else {
                    known.union(effect.kills.intersection(accumulator))
                }
            }
        };
        let successors = layout.successors(at);
        if successors.is_empty() {
            return Ok(false);
        }
        for &successor in successors {
            let merged = before[successor].map_or(after, |prior| prior.intersection(after));
            if before[successor] != Some(merged) {
                before[successor] = Some(merged);
                work.push_back(successor);
            }
        }
    }
    Ok(saw_return)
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
            && callee
                .leaf_proof
                .as_ref()
                .is_none_or(|proof| proof.pointer_sizes.contains(&Some(0)))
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
        // Keep the more precise caller-specific extent when one can be proved.
        let projection_allowed = !tail || callee.projected_result.is_none();
        let leaf_proof = specialized
            .as_ref()
            .or(callee.leaf_proof.as_ref())
            .filter(|_| projection_allowed);
        let constant = |parent| {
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
        };
        let byte_fill = if caller_complete
            && matches!(
                layout.function.instructions[index].operation,
                Operation::Call { target: Target::Direct { va }, .. } if va == target_va
            )
            && (leaf_proof.is_some_and(|proof| {
                proof.memory.writes
                    && !proof.memory.reads
                    && !proof.image_memory.observed()
                    && proof.pointer_sizes == [Some(0), None, None, None]
            }) || !callee.local.image.fill_thunks.is_empty()
                && callee.stack_inputs.is_empty()
                && callee
                    .observed_result
                    .as_ref()
                    .is_some_and(|result| result.width == Width::W64))
            && let (Some(value), Some(count)) = (constant(Gpr::Rdx), constant(Gpr::R8))
        {
            leaf::prove_byte_fill(&callee.local, value, count, cancel)?
        } else {
            None
        };
        let fixed_fill_summary = leaf_proof.is_none() && byte_fill.is_some();
        let closed = leaf_proof.is_some() || callee.closed_integer_summary || fixed_fill_summary;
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
                    call_input(caller_frame, layout, ssa, index, register, closed)
                } else {
                    ValueOrigin::Unknown
                };
                let minimum_object_size = (part == RegisterPart::Full64)
                    .then(|| match (parent, byte_fill, leaf_proof) {
                        (Gpr::Rcx, Some(fill), _) => Some(u32::from(fill.count)),
                        (_, _, Some(proof)) => proof.pointer_sizes[slot],
                        (_, _, None) if callee.closed_integer_summary || fixed_fill_summary => None,
                        (_, _, None) => callee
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
                        && (parent == Gpr::Rcx && byte_fill.is_some()
                            || leaf_proof.is_some_and(|proof| proof.writes_before_read)),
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
            projected_result: (caller_complete && !tail)
                .then_some(callee.projected_result)
                .flatten(),
            byte_length_argument: leaf_proof
                .filter(|_| caller_complete && !callee.closed_integer_summary)
                .and_then(|proof| {
                    proof
                        .sentinels
                        .iter()
                        .position(|reader| reader.is_some_and(|reader| reader.returns_byte_length))
                })
                .map(|position| position as u8 + 1),
            byte_result: leaf_proof
                .filter(|_| caller_complete)
                .and_then(|proof| proof.byte_result),
            observed_scalar_result: callee.scalar_result(),
            closed_integer_leaf: caller_complete
                && leaf_proof.is_some()
                && !callee.closed_integer_summary,
            closed_integer_summary: caller_complete
                && projection_allowed
                && (callee.closed_integer_summary || fixed_fill_summary),
            reads_incoming_volatile: !fixed_fill_summary && callee.reads_incoming_volatile,
            pointer_memory: leaf_proof
                .map(|proof| proof.memory)
                .filter(|memory| caller_complete && (memory.reads || memory.writes))
                .or(fixed_fill_summary.then_some(PointerMemory {
                    reads: false,
                    writes: true,
                })),
            tagged_output: leaf_proof
                .filter(|_| caller_complete && !tail)
                .and_then(|proof| proof.tagged_output.clone()),
            byte_fill,
            image_memory: leaf_proof
                .map(|proof| proof.image_memory)
                .filter(|memory| caller_complete && memory.observed()),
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

pub(crate) fn constant_argument_index(
    layout: &Layout<'_>,
    ssa: &Ssa,
    index: frame::IndexEvidence,
) -> Option<u64> {
    let at = layout.index(index.source.va)?;
    if layout.function.instructions[at].source != index.source {
        return None;
    }
    proven_constant(
        layout,
        ssa,
        at,
        Register {
            parent: index.register,
            part: RegisterPart::Full64,
        },
    )
    .map(|(bits, _)| bits)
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

pub(super) fn definition_at_join(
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

fn call_input(
    frame: &mut Analysis,
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    register: Register,
    closed: bool,
) -> ValueOrigin {
    let value = value_origin(layout, ssa, at, register);
    let source = layout.function.instructions[at].source;
    match value {
        ValueOrigin::Forwarded => add_forwarded_use(frame, register, source),
        ValueOrigin::ForwardedRegister { input, .. } => add_forwarded_use(frame, input, source),
        ValueOrigin::Merged if closed && merged_entry_reaches(layout, ssa, at, register.parent) => {
            record_forwarded_use(frame, register, source, IncomingBits::Possible);
        }
        _ => {}
    }
    value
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
