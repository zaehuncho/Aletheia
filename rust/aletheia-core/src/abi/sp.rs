//! Bounded forward dataflow over x86 instruction-level stack effects.

use super::effects::{AbiEffect, DecodeError, EffectDecoder, Flow, SpEffect, StackRef};
use super::regs::X86;
use crate::arch::ArchId;
use crate::cancellation::{Cancellation, Cancelled};
use crate::{disasm, pe::unwind};
use iced_x86::{Code, Instruction, Register};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_INSTRUCTIONS: usize = 4_096;
const STEPS_PER_INSTRUCTION: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("ABI analysis is limited to {MAX_INSTRUCTIONS} instructions.")]
    InstructionLimit,
    #[error("Duplicate instruction at {0:#x}.")]
    Duplicate(u64),
    #[error("No decoded instruction at entry {0:#x}.")]
    MissingEntry(u64),
    #[error("Overlapping instructions at {0:#x}.")]
    Overlap(u64),
    #[error("Stack trace exceeded its propagation budget.")]
    WorkLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    JoinConflict,
    Pivot,
    ArithmeticOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpValue {
    /// Offset from SP upon entry, before the first instruction executes.
    Exact(i64),
    /// A runtime alignment operation. The origin identifies the instruction
    /// that aligned SP, and offset measures from its aligned result. The
    /// aligned base is at or below entry SP plus `below`.
    Aligned {
        origin: u64,
        below: i64,
        align: u32,
        offset: i64,
    },
    Unknown(UnknownReason),
}

impl SpValue {
    pub fn exact(self) -> Option<i64> {
        match self {
            Self::Exact(offset) => Some(offset),
            _ => None,
        }
    }

    fn shifted(self, displacement: i64) -> Self {
        let overflow = Self::Unknown(UnknownReason::ArithmeticOverflow);
        match self {
            Self::Exact(offset) => offset
                .checked_add(displacement)
                .map_or(overflow, Self::Exact),
            Self::Aligned {
                origin,
                below,
                align,
                offset,
            } => offset
                .checked_add(displacement)
                .map_or(overflow, |offset| Self::Aligned {
                    origin,
                    below,
                    align,
                    offset,
                }),
            Self::Unknown(_) => self,
        }
    }

    fn aligned(self, va: u64, alignment: u32) -> Self {
        if alignment == 1 {
            return self;
        }
        let below = match self {
            Self::Exact(offset) => Some(offset),
            Self::Aligned {
                align,
                offset,
                below,
                ..
            } => {
                if align >= alignment && offset.rem_euclid(i64::from(alignment)) == 0 {
                    return self;
                }
                below.checked_add(offset)
            }
            Self::Unknown(_) => return self,
        };
        below.map_or(Self::Unknown(UnknownReason::ArithmeticOverflow), |below| {
            Self::Aligned {
                origin: va,
                below,
                align: alignment,
                offset: 0,
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeBasis {
    IdentifiedCallee,
    UnwindAllocation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeAllocation {
    pub target: u64,
    pub bytes: u32,
    pub basis: ProbeBasis,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProbeEvidence<'a> {
    /// VAs identified as x64 stack probes by an earlier analysis pass. A
    /// stack probe preserves the input allocation size in RAX on return.
    pub targets: &'a [u64],
    pub unwind: Option<&'a unwind::Info>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackAccess {
    pub reference: StackRef,
    pub position: SpValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracePoint {
    pub before: SpValue,
    pub after: SpValue,
    pub accesses: Vec<StackAccess>,
    pub return_purge: Option<u16>,
    pub probe: Option<ProbeAllocation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub at: u64,
    pub predecessors: Option<[u64; 2]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpTrace {
    /// Reachable instructions only, ordered by VA.
    pub points: BTreeMap<u64, TracePoint>,
    pub diagnostics: Vec<Diagnostic>,
}

struct Node {
    instruction: Instruction,
    effect: AbiEffect,
    successors: [Option<u64>; 2],
}

impl Node {
    fn successors(&self) -> impl Iterator<Item = u64> + '_ {
        self.successors.iter().flatten().copied()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    sp: SpValue,
    bases: BTreeMap<Register, SpValue>,
}

impl State {
    fn entry() -> Self {
        Self {
            sp: SpValue::Exact(0),
            bases: BTreeMap::new(),
        }
    }

    fn join(&mut self, other: &Self) -> bool {
        let prior_sp = self.sp;
        let prior_bases = self.bases.len();
        if self.sp != other.sp {
            self.sp = SpValue::Unknown(UnknownReason::JoinConflict);
        }
        self.bases
            .retain(|reg, value| other.bases.get(reg) == Some(value));
        self.sp != prior_sp || self.bases.len() != prior_bases
    }

    fn base(&self, mode: X86, register: Register) -> Option<SpValue> {
        if register == mode.sp() {
            Some(self.sp)
        } else {
            self.bases.get(&register.full_register()).copied()
        }
    }

    fn transfer(
        &self,
        mode: X86,
        va: u64,
        effect: &AbiEffect,
        probe: Option<ProbeAllocation>,
    ) -> Self {
        let sp_effect = probe.map_or(effect.sp, |probe| SpEffect::Delta(-i64::from(probe.bytes)));
        let sp = match sp_effect {
            SpEffect::Preserve => self.sp,
            SpEffect::Delta(delta) | SpEffect::Return { delta, .. } => self.sp.shifted(delta),
            SpEffect::FromRegister { base, displacement } => self
                .base(mode, base)
                .map_or(SpValue::Unknown(UnknownReason::Pivot), |value| {
                    value.shifted(displacement)
                }),
            SpEffect::Align(alignment) => self.sp.aligned(va, alignment),
            SpEffect::Unknown => SpValue::Unknown(UnknownReason::Pivot),
        };
        let mut bases = self.bases.clone();
        bases.retain(|&register, _| {
            !effect.writes.contains(register)
                && !effect.may_writes.contains(register)
                && (!matches!(effect.flow, Flow::Call { .. })
                    || mode.preserves_frame_base(register))
        });
        if let Some((destination, base, displacement)) = effect.frame_base
            && destination != mode.sp()
            && let Some(position) = self
                .base(mode, base)
                .map(|value| value.shifted(displacement))
            && !matches!(position, SpValue::Unknown(_))
        {
            bases.insert(destination.full_register(), position);
        }
        Self { sp, bases }
    }
}

/// Trace the supplied function from its entry. Direct in-function branches
/// and contiguous fallthrough determine reachability. Calls model the
/// caller's SP after a normal return, with zero callee purge by default.
pub fn trace(
    arch: ArchId,
    entry: u64,
    instructions: &[disasm::Instruction],
    evidence: ProbeEvidence<'_>,
    cancel: Cancellation<'_>,
) -> Result<SpTrace, TraceError> {
    cancel.check()?;
    if instructions.len() > MAX_INSTRUCTIONS {
        return Err(TraceError::InstructionLimit);
    }
    let mut decoder = EffectDecoder::new(arch)?;
    let mode = decoder.mode;
    let mut nodes = BTreeMap::new();
    for view in instructions {
        cancel.check()?;
        let (instruction, effect) = decoder.decode(view)?;
        let next = if mode == X86::X32 {
            u64::from(instruction.next_ip32())
        } else {
            instruction.next_ip()
        };
        let successors = match effect.flow {
            Flow::Next | Flow::Call { .. } => [Some(next), None],
            Flow::Branch {
                target,
                conditional,
            } => [
                target,
                (conditional && target != Some(next)).then_some(next),
            ],
            Flow::Stop => [None, None],
        };
        if nodes
            .insert(
                view.address,
                Node {
                    instruction,
                    effect,
                    successors,
                },
            )
            .is_some()
        {
            return Err(TraceError::Duplicate(view.address));
        }
    }
    if !nodes.contains_key(&entry) {
        return Err(TraceError::MissingEntry(entry));
    }
    let mut previous_end = 0;
    let mut predecessors = BTreeMap::<u64, Vec<u64>>::new();
    for (&va, node) in &nodes {
        if va < previous_end {
            return Err(TraceError::Overlap(va));
        }
        previous_end = node.instruction.next_ip();
        for successor in node
            .successors()
            .filter(|target| nodes.contains_key(target))
        {
            predecessors.entry(successor).or_default().push(va);
        }
    }
    let probes = find_probes(mode, entry, &nodes, &predecessors, evidence);
    let mut incoming = BTreeMap::from([(entry, State::entry())]);
    let mut outgoing = BTreeMap::new();
    let mut queue = VecDeque::from([entry]);
    let mut queued = BTreeSet::from([entry]);
    let mut budget = STEPS_PER_INSTRUCTION * instructions.len();
    while let Some(va) = queue.pop_front() {
        cancel.check()?;
        budget = budget.checked_sub(1).ok_or(TraceError::WorkLimit)?;
        queued.remove(&va);
        let node = &nodes[&va];
        let after = incoming[&va].transfer(mode, va, &node.effect, probes.get(&va).copied());
        if outgoing.get(&va) == Some(&after) {
            continue;
        }
        for successor in node
            .successors()
            .filter(|target| nodes.contains_key(target))
        {
            let changed = match incoming.entry(successor) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(after.clone());
                    true
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    slot.get_mut().join(&after)
                }
            };
            if changed && queued.insert(successor) {
                queue.push_back(successor);
            }
        }
        outgoing.insert(va, after);
    }

    let mut points = BTreeMap::new();
    let mut diagnostics = Vec::new();
    for (va, state) in incoming {
        cancel.check()?;
        let node = &nodes[&va];
        let after = outgoing[&va].sp;
        if state.sp == SpValue::Unknown(UnknownReason::JoinConflict) {
            let entries = (va == entry).then_some((entry, SpValue::Exact(0)));
            let mut paths = entries.into_iter().chain(
                predecessors
                    .get(&va)
                    .into_iter()
                    .flatten()
                    .filter_map(|pred| outgoing.get(pred).map(|out| (*pred, out.sp))),
            );
            if let Some((first, value)) = paths.next()
                && let Some((second, _)) = paths.find(|&(_, other)| value != other)
            {
                diagnostics.push(Diagnostic {
                    code: "sp.join_conflict",
                    at: va,
                    predecessors: Some([first, second]),
                });
            }
        }
        if after == SpValue::Unknown(UnknownReason::Pivot)
            && matches!(
                node.effect.sp,
                SpEffect::Unknown | SpEffect::FromRegister { .. }
            )
            && (node.effect.sp == SpEffect::Unknown || state.sp != after)
        {
            diagnostics.push(Diagnostic {
                code: "sp.pivot",
                at: va,
                predecessors: None,
            });
        }
        let accesses = node
            .effect
            .stack
            .iter()
            .filter_map(|&reference| {
                let position = state
                    .base(mode, reference.base)?
                    .shifted(reference.displacement);
                Some(StackAccess {
                    reference,
                    position,
                })
            })
            .collect();
        points.insert(
            va,
            TracePoint {
                before: state.sp,
                after,
                accesses,
                return_purge: match node.effect.sp {
                    SpEffect::Return { purge, .. } => Some(purge),
                    _ => None,
                },
                probe: probes.get(&va).copied(),
            },
        );
    }
    Ok(SpTrace {
        points,
        diagnostics,
    })
}

fn find_probes(
    mode: X86,
    entry: u64,
    nodes: &BTreeMap<u64, Node>,
    predecessors: &BTreeMap<u64, Vec<u64>>,
    evidence: ProbeEvidence<'_>,
) -> BTreeMap<u64, ProbeAllocation> {
    let mut probes = BTreeMap::new();
    if mode != X86::X64 {
        return probes;
    }
    for (&va, start) in nodes {
        let mov = &start.instruction;
        if mov.code() != Code::Mov_r32_imm32
            || mov.op0_register() != Register::EAX
            || mov.immediate32() == 0
        {
            continue;
        }
        let call_va = mov.next_ip();
        let Some(call) = nodes.get(&call_va) else {
            continue;
        };
        let Flow::Call {
            target: Some(target),
        } = call.effect.flow
        else {
            continue;
        };
        let sub_va = call.instruction.next_ip();
        let Some(sub) = nodes.get(&sub_va).map(|node| &node.instruction) else {
            continue;
        };
        if !matches!(sub.code(), Code::Sub_rm64_r64 | Code::Sub_r64_rm64)
            || sub.op0_register() != Register::RSP
            || sub.op1_register() != Register::RAX
            || entry == call_va
            || entry == sub_va
            || !predecessors.get(&call_va).is_some_and(|from| from == &[va])
            || !predecessors
                .get(&sub_va)
                .is_some_and(|from| from == &[call_va])
        {
            continue;
        }
        let bytes = mov.immediate32();
        let basis = if evidence.targets.contains(&target) {
            ProbeBasis::IdentifiedCallee
        } else if evidence.unwind.is_some_and(|info| {
            let end = sub.next_ip();
            va >= entry
                && end.checked_sub(entry).is_some_and(|offset| {
                    offset <= u64::from(info.prologue_size)
                        && info.actions.iter().any(|action| {
                            u64::from(action.end_offset) == offset
                                && action.operation == unwind::Operation::Allocate { bytes }
                        })
                })
        }) {
            ProbeBasis::UnwindAllocation
        } else {
            continue;
        };
        probes.insert(
            sub_va,
            ProbeAllocation {
                target,
                bytes,
                basis,
            },
        );
    }
    probes
}
