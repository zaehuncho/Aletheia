//! Report-only discovery of code that checksums its own code bytes (T03 spec
//! section 4.12, static part).
//!
//! A *site* is a loop (a back edge in the flow graph) with a memory read whose
//! address is proved, through `flow::Ssa` constants and induction variables,
//! to start inside an executable section of the image. The read value must be
//! accumulated into a loop-carried register (the new value of the register
//! depends on both its previous value and the read), and the read value must
//! reach a compare, a branch condition, or a call argument. The checked range
//! is the proved start plus the loop's trip count when the exit test compares
//! an induction variable with a constant; otherwise the range is `open` and
//! runs to the end of its section (to its start for a descending read).
//!
//! What is not a site:
//! - Reads whose first address falls in a non-executable section, or outside
//!   every section, are ignored.
//! - An `Unknown` operation inside a loop, a read through an address that is
//!   not proved (an indirect address), and a proved code read whose value goes
//!   into XMM or vector state are recorded as [`Inconclusive`] entries, never
//!   as sites. An indirect read is recorded only when its value otherwise
//!   matches the pattern, so that ordinary pointer loops stay quiet.
//!
//! Every site carries the `heuristic` label of contract C4: the static pattern
//! alone proves nothing. T03-M15 adds the validator that upgrades a site to
//! `tested`, trace evidence from T08, and `trips`.
//!
//! The pass reads the function and never executes it. Values stored to memory
//! (a sum kept in a stack slot) are not followed. Loops are found over the
//! `Layout` edges plus the fall-through and direct target of each `Unknown`
//! operation, so that a loop through an undecoded instruction is still seen.
//! Each read is analyzed in its innermost loop.
//!
//! Limits: at most [`MAX_INSTRUCTIONS`] instructions, [`MAX_LOOPS`] loop
//! headers, [`MAX_LOOP_MEMBERS`] loop-body entries kept across all loops (the
//! bodies are held at once, so this bounds their memory), [`MAX_READS`]
//! analyzed reads, [`MAX_SITES`] sites (the T03 section 4.8 budget),
//! [`MAX_TRIPS`] simulated iterations per exit test, and a global work budget
//! that also meters constant proving. Reaching a limit returns the records
//! found so far with `budget_exhausted` set; a limit hit while finding loops
//! stops before any read is analyzed, so the report is empty. Cancellation is
//! checked at least every 256 units of work (T03 section 4.8).

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "T03-M15 (traces and trips), T15, T14, T08, and T01 consume this module"
    )
)]

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::stack::{Accesses, MAX_REACHING_EDGES};
use crate::ir::deobf::report::ClaimLabel;
use crate::ir::flow::{Definition, Layout, Ssa, constant_written, written_registers};
use crate::ir::frame::{StackSlot, StackState};
use crate::ir::hardware_divide;
use crate::ir::liveness::{Effects, effects};
use crate::ir::{
    Address, AddressWidth, Alu, CarryOp, Condition, Extend, Function, Gpr, Location, Operation,
    PackedLocation, Register, RegisterPart, ScalarLocation, Shift, ShiftCount, Source, Value,
    Width,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Functions with more instructions are not analyzed.
pub const MAX_INSTRUCTIONS: usize = 1 << 18;
/// Loop headers analyzed per function.
pub const MAX_LOOPS: usize = 256;
/// Loop-body entries (instruction indexes) kept across all loops of one
/// function: 2^20 entries, 8 MiB. Without it, [`MAX_LOOPS`] bodies of up to
/// [`MAX_INSTRUCTIONS`] entries each could hold 512 MiB at once.
pub const MAX_LOOP_MEMBERS: usize = 1 << 20;
/// Memory reads analyzed per function (each costs a dataflow run).
pub const MAX_READS: usize = 256;
/// Sites reported per function (T03 section 4.8).
pub const MAX_SITES: usize = 64;
/// Iterations simulated for one exit test before the range is left open.
pub const MAX_TRIPS: u64 = 1 << 22;
/// Work units (instruction visits, simulated iterations, and definitions
/// and predecessors visited while proving constants) per call.
const MAX_WORK: u64 = 1 << 28;
/// Work units between cancellation checks (T03 section 4.8).
const CANCEL_INTERVAL: u64 = 256;
/// Fixpoint rounds of one taint propagation.
const MAX_TAINT_ROUNDS: u32 = 64;
/// Definition hops when proving a register constant.
const MAX_RESOLVE_DEPTH: u32 = 8;
/// Definitions visited when proving one register constant, or the entry
/// value of one induction across all of its loop's entry edges.
const MAX_RESOLVE_STEPS: u32 = 256;

/// `?` for one step of a proof inside a function that returns
/// `Result<Option<_>, Stop>`: an unproved step ends the proof with `Ok(None)`.
macro_rules! proved {
    ($value:expr) => {
        match $value {
            Some(value) => value,
            None => return Ok(None),
        }
    };
}

const FLAGS: u8 = 16;

const GPRS: [Gpr; 16] = [
    Gpr::Rax,
    Gpr::Rcx,
    Gpr::Rdx,
    Gpr::Rbx,
    Gpr::Rsp,
    Gpr::Rbp,
    Gpr::Rsi,
    Gpr::Rdi,
    Gpr::R8,
    Gpr::R9,
    Gpr::R10,
    Gpr::R11,
    Gpr::R12,
    Gpr::R13,
    Gpr::R14,
    Gpr::R15,
];

const ARGUMENT_REGISTERS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];

/// One mapped section of the image, in virtual addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSection {
    pub name: String,
    pub start_va: u64,
    /// Mapped size in bytes.
    pub size: u64,
    pub executable: bool,
}

impl ImageSection {
    /// The section's virtual-or-raw extent, as `pe::Section::contains_rva`
    /// defines it, at `image_base`.
    pub fn from_pe(image_base: u64, section: &crate::pe::Section) -> Self {
        Self {
            name: section.name.clone(),
            start_va: image_base.saturating_add(u64::from(section.vaddr)),
            size: u64::from(section.vsize.max(section.raw_size)),
            executable: section.executable,
        }
    }

    /// The exclusive end, saturated at the top of the address space.
    pub fn end_va(&self) -> u64 {
        self.start_va.saturating_add(self.size)
    }

    pub fn contains(&self, va: u64) -> bool {
        va >= self.start_va && va < self.end_va()
    }
}

/// Self-checksum candidates in one function. Nothing is edited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckReport {
    /// Sites, ordered by the read's address.
    pub sites: Vec<SelfCheckSite>,
    /// Loops whose code reads could not be decided, ordered by address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inconclusive: Vec<Inconclusive>,
    /// A limit stopped the search; later loops were not examined.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub budget_exhausted: bool,
}

/// A loop that reads the image's own code bytes into a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckSite {
    /// The instruction that reads the code bytes. Static and dynamic evidence
    /// for one site merge on this address (T03-M15).
    pub read: Source,
    /// The first instruction of the innermost loop holding the read.
    pub loop_va: u64,
    pub section: String,
    pub range: CheckedRange,
    /// The loop-carried register the read value is accumulated into.
    pub accumulator: Gpr,
    /// The first instruction where the read value reaches a decision.
    pub decision: Decision,
    /// `heuristic` until a validator confirms that a one-byte change in the
    /// range changes the loop's result (T03-M15).
    pub label: ClaimLabel,
}

/// The code bytes a site reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedRange {
    pub start_va: u64,
    /// Exclusive.
    pub end_va: u64,
    /// The trip count is not proved, so the range runs from the proved start
    /// to the edge of its section in the direction the read moves.
    pub open: bool,
    /// Bytes the read address moves per iteration.
    pub stride: i64,
    /// Bytes per read.
    pub read_width: u8,
    /// Proved number of reads, when the range is not open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reads: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub va: u64,
    pub kind: DecisionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// A `cmp` or `test` reads the value.
    Compare,
    /// A branch, `setcc`, or `cmovcc` reads flags the value produced.
    Condition,
    /// The value is in a Win64 argument register at a call.
    CallArgument,
}

/// A loop where a code read may exist but the pattern could not be decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inconclusive {
    pub source: Source,
    pub loop_va: u64,
    pub reason: InconclusiveRead,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InconclusiveRead {
    /// An operation without IR effects runs in the loop and may read code.
    UnknownOperation { mnemonic: String },
    /// The read value is accumulated into a decision, but its address is not
    /// proved.
    IndirectAddress,
    /// A proved code read whose value goes into state the pass does not follow.
    UntrackedValue,
}

#[derive(Debug, thiserror::Error)]
pub enum SelfCheckError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("The flow layout was built for a different function.")]
    StaleLayout,
}

/// Find self-checksum loops in `function`. `layout` must be built from this
/// function and `ssa` from `layout` (either `Ssa` constructor works).
pub(crate) fn find_selfchecks(
    function: &Function,
    layout: &Layout<'_>,
    ssa: &Ssa,
    image_sections: &[ImageSection],
    cancel: Cancellation<'_>,
) -> Result<SelfCheckReport, SelfCheckError> {
    cancel.check()?;
    if !std::ptr::eq(layout.function, function) {
        return Err(SelfCheckError::StaleLayout);
    }
    let mut report = SelfCheckReport::default();
    if function.instructions.len() > MAX_INSTRUCTIONS {
        report.budget_exhausted = true;
        return Ok(report);
    }
    let mut meter = Meter { work: 0, cancel };
    let outcome = Finder::new(layout, ssa, image_sections, &mut meter)
        .and_then(|finder| finder.run(&mut report, &mut meter));
    match outcome {
        Ok(()) => {}
        Err(Stop::Budget) => report.budget_exhausted = true,
        Err(Stop::Cancelled) => return Err(Cancelled.into()),
    }
    report.sites.sort_by_key(|site| site.read.va);
    report.inconclusive.sort_by_key(|entry| entry.source.va);
    report
        .inconclusive
        .dedup_by_key(|entry| (entry.source.va, entry.reason.clone()));
    Ok(report)
}

/// Prove full register bounds at the requested instructions. Loop bounds
/// use the induction proof only for a single-entry cycle with one path
/// around the loop. The self-check report also accepts heuristic loops.
pub(crate) fn prove_index_ranges(
    function: &Function,
    requests: &[(usize, Gpr)],
    preserves_nonvolatiles: Option<&dyn Fn(u64) -> bool>,
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<(u64, u64)>>, Cancelled> {
    let mut opaque_calls = true;
    if let Some(preserves) = preserves_nonvolatiles {
        opaque_calls = false;
        for insn in &function.instructions {
            cancel.check()?;
            if matches!(insn.operation, Operation::Call { .. }) && !preserves(insn.source.va) {
                opaque_calls = true;
                break;
            }
        }
    }
    Ok(
        prove_indices(function, requests, false, opaque_calls, false, None, cancel)?
            .into_iter()
            .map(|proof| proof.map(|proof| (proof.min, proof.max)))
            .collect(),
    )
}

pub(crate) fn prove_stack_index_ranges(
    function: &Function,
    requests: &[(usize, Gpr)],
    states: &[StackState],
    slots: &BTreeMap<(i64, u32), StackSlot>,
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<(u64, u64)>>, Cancelled> {
    let spills = StackSpills { states, slots };
    Ok(
        prove_indices(function, requests, false, true, false, Some(spills), cancel)?
            .into_iter()
            .map(|proof| proof.map(|proof| (proof.min, proof.max)))
            .collect(),
    )
}

struct StackSpills<'a> {
    states: &'a [StackState],
    slots: &'a BTreeMap<(i64, u32), StackSlot>,
}

/// Bounds for an index added to a separately proved relocated image base.
/// A base-free LEA could have been RIP- or EIP-relative before lifting, so
/// its immediate representation is not a runtime constant.
pub(crate) fn prove_relocation_independent_ranges(
    function: &Function,
    requests: &[(usize, Gpr)],
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<(u64, u64)>>, Cancelled> {
    Ok(
        prove_indices(function, requests, false, true, true, None, cancel)?
            .into_iter()
            .map(|proof| proof.map(|proof| (proof.min, proof.max)))
            .collect(),
    )
}

pub(crate) struct IndexRange {
    pub min: u64,
    pub max: u64,
    pub sweep: Option<IndexSweep>,
}

pub(crate) struct IndexSweep {
    pub exit: usize,
    pub next: usize,
    pub stride: u64,
}

pub(crate) fn prove_index_sweeps(
    function: &Function,
    requests: &[(usize, Gpr)],
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<IndexRange>>, Cancelled> {
    prove_indices(function, requests, true, true, false, None, cancel)
}

fn prove_indices(
    function: &Function,
    requests: &[(usize, Gpr)],
    sweeps: bool,
    opaque_calls: bool,
    opaque_absolute_addresses: bool,
    spills: Option<StackSpills<'_>>,
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<IndexRange>>, Cancelled> {
    cancel.check()?;
    let unavailable = || {
        std::iter::repeat_with(|| None)
            .take(requests.len())
            .collect()
    };
    if function.instructions.len() > MAX_INSTRUCTIONS {
        return Ok(unavailable());
    }
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping {
        return Ok(unavailable());
    }
    let ssa = if opaque_calls {
        Ssa::build_with_opaque_calls(&layout, cancel)?
    } else {
        Ssa::build(&layout, cancel)?
    };
    let spill_accesses = spills
        .map(|spills| Accesses::new(&layout, &ssa, spills.states, spills.slots.values(), cancel))
        .transpose()?;
    let nonzero_scans = if hardware_divide::Nonzero::has_register_scan(function) {
        hardware_divide::Nonzero::collect(&layout, &ssa, cancel)?
    } else {
        hardware_divide::Nonzero::default()
    };
    let mut meter = Meter { work: 0, cancel };
    let outcome = Finder::new(&layout, &ssa, &[], &mut meter).and_then(|mut finder| {
        finder.nonzero_scans = nonzero_scans;
        finder.require_full_initial_value = true;
        finder.opaque_absolute_addresses = opaque_absolute_addresses;
        finder.spill_accesses = spill_accesses.as_ref();
        finder.index_ranges(requests, sweeps, &mut meter)
    });
    match outcome {
        Ok(ranges) => Ok(ranges),
        Err(Stop::Budget) => Ok(unavailable()),
        Err(Stop::Cancelled) => Err(Cancelled),
    }
}

enum Stop {
    Cancelled,
    Budget,
}

impl From<Cancelled> for Stop {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

struct Meter<'a> {
    work: u64,
    cancel: Cancellation<'a>,
}

impl Meter<'_> {
    fn charge(&mut self, units: u64) -> Result<(), Stop> {
        let before = self.work / CANCEL_INTERVAL;
        self.work = self.work.saturating_add(units);
        if self.work / CANCEL_INTERVAL != before {
            self.cancel.check()?;
        }
        if self.work > MAX_WORK {
            return Err(Stop::Budget);
        }
        Ok(())
    }
}

/// A tainted SSA value: a definition and the column (a GPR index or
/// [`FLAGS`]) it defines.
type Fact = (u8, usize, u8);

fn fact(definition: Definition, column: u8) -> Fact {
    match definition {
        Definition::Entry => (0, 0, column),
        Definition::Write(at) => (1, at, column),
        Definition::Phi(at) => (2, at, column),
    }
}

/// A value at iteration `i` of a loop: `start + i * step`, observed through
/// `mask` (the register part the induction writes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Linear {
    start: i128,
    step: i128,
    mask: u64,
}

impl Linear {
    const fn constant(value: u64) -> Self {
        Self {
            start: value as i128,
            step: 0,
            mask: u64::MAX,
        }
    }

    fn raw(self, iteration: u64) -> i128 {
        self.start + i128::from(iteration) * self.step
    }

    /// The register value, wrapped as the hardware wraps it.
    fn wrapped(self, iteration: u64) -> u64 {
        (self.raw(iteration).rem_euclid(1 << 64) as u64) & self.mask
    }

    /// Whether the value does not wrap between the first and the `reads`th
    /// iteration, so that it moves linearly.
    fn no_wrap(self, reads: u64) -> bool {
        let limit = i128::from(self.mask);
        let last = self.raw(reads.saturating_sub(1));
        (0..=limit).contains(&self.start) && (0..=limit).contains(&last)
    }
}

/// A register stepped once per iteration by a constant.
#[derive(Debug, Clone, Copy)]
struct Induction {
    init: u64,
    step: i128,
    mask: u64,
    step_at: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadKind {
    /// The value goes into a GPR or flags, which the pass follows.
    Value,
    Untracked,
}

struct MemoryRead {
    address: Address,
    width: u8,
    kind: ReadKind,
}

struct LoopInfo {
    header: usize,
    /// Sorted member indexes.
    body: Vec<usize>,
}

impl LoopInfo {
    fn contains(&self, index: usize) -> bool {
        self.body.binary_search(&index).is_ok()
    }
}

/// How the exit test's flags relate to an induction value.
#[derive(Debug, Clone, Copy)]
enum TestShape {
    /// `cmp left, right`; one side is the induction value.
    Compare {
        value: Linear,
        bound: u64,
        width: Width,
        value_on_left: bool,
    },
    /// `test r, r`.
    Test { value: Linear, width: Width },
    /// The induction step itself (`dec r` / `sub r, 1`); only ZF, SF, and PF
    /// of the result are modeled.
    Result { value: Linear, width: Width },
}

struct Finder<'f, 'l> {
    layout: &'f Layout<'l>,
    ssa: &'f Ssa,
    sections: &'f [ImageSection],
    effects: Vec<Effects>,
    successors: Vec<Vec<usize>>,
    predecessors: Vec<Vec<usize>>,
    /// Instructions whose `Ssa` state is a phi (more than one `Layout`
    /// predecessor, or the entry with any predecessor).
    joins: Vec<usize>,
    loop_headers: HashSet<usize>,
    entry: Option<usize>,
    require_full_initial_value: bool,
    opaque_absolute_addresses: bool,
    spill_accesses: Option<&'f Accesses<'f>>,
    nonzero_scans: hardware_divide::Nonzero,
}

impl<'f, 'l> Finder<'f, 'l> {
    fn new(
        layout: &'f Layout<'l>,
        ssa: &'f Ssa,
        sections: &'f [ImageSection],
        meter: &mut Meter<'_>,
    ) -> Result<Self, Stop> {
        let function = layout.function;
        let len = function.instructions.len();
        let entry = layout.index(function.entry_va);
        let mut effect_list = Vec::with_capacity(len);
        let mut successors = vec![Vec::new(); len];
        let mut predecessors = vec![Vec::new(); len];
        let mut joins = Vec::new();
        for (index, instruction) in function.instructions.iter().enumerate() {
            meter.charge(1)?;
            effect_list.push(effects(&instruction.operation));
            let mut next = layout.successors(index).to_vec();
            if let Operation::Unknown { direct_target, .. } = instruction.operation {
                // An undecoded instruction may fall through or jump; keep the
                // loop visible so that it is reported as inconclusive.
                for va in [instruction.source.next_va(), direct_target]
                    .into_iter()
                    .flatten()
                {
                    if let Some(target) = layout.index(va) {
                        next.push(target);
                    }
                }
                next.sort_unstable();
                next.dedup();
            }
            for &target in &next {
                predecessors[target].push(index);
            }
            successors[index] = next;
            let incoming = layout.predecessors[index].len();
            if incoming > 1 || (incoming == 1 && Some(index) == entry) {
                joins.push(index);
            }
        }
        Ok(Self {
            layout,
            ssa,
            sections,
            effects: effect_list,
            successors,
            predecessors,
            joins,
            loop_headers: HashSet::new(),
            entry,
            require_full_initial_value: false,
            opaque_absolute_addresses: false,
            spill_accesses: None,
            nonzero_scans: hardware_divide::Nonzero::default(),
        })
    }

    fn operation(&self, at: usize) -> &'f Operation {
        &self.layout.function.instructions[at].operation
    }

    fn source(&self, at: usize) -> Source {
        self.layout.function.instructions[at].source
    }

    fn index_ranges(
        &mut self,
        requests: &[(usize, Gpr)],
        sweeps: bool,
        meter: &mut Meter<'_>,
    ) -> Result<Vec<Option<IndexRange>>, Stop> {
        let loops = self.loops(meter)?;
        self.loop_headers = loops.iter().map(|info| info.header).collect();
        let mut cycles = Vec::new();
        for info in loops {
            if let Some(exit) = self.single_entry_cycle_exit(&info, meter)? {
                cycles.push((info, exit));
            }
        }
        requests
            .iter()
            .map(|&(at, register)| self.index_range(at, register, &cycles, sweeps, meter))
            .collect()
    }

    fn index_range(
        &self,
        at: usize,
        register: Gpr,
        cycles: &[(LoopInfo, usize)],
        sweeps: bool,
        meter: &mut Meter<'_>,
    ) -> Result<Option<IndexRange>, Stop> {
        let definition = proved!(self.ssa.register(at, register));
        let mut steps = MAX_RESOLVE_STEPS;
        if let Some(value) =
            self.definition_value(definition, register, &mut steps, MAX_RESOLVE_DEPTH, meter)?
        {
            return Ok(Some(IndexRange {
                min: value,
                max: value,
                sweep: None,
            }));
        }
        let cyclic = self.cyclic_range(at, register, cycles, sweeps, meter)?;
        let bounded = self.bounded_range(at, register, meter)?;
        Ok(match (cyclic, bounded) {
            (Some(cyclic), Some((min, max))) => {
                if max - min < cyclic.max - cyclic.min {
                    Some(IndexRange {
                        min,
                        max,
                        sweep: None,
                    })
                } else {
                    Some(cyclic)
                }
            }
            (Some(cyclic), None) => Some(cyclic),
            (None, Some((min, max))) => Some(IndexRange {
                min,
                max,
                sweep: None,
            }),
            (None, None) => None,
        })
    }

    fn cyclic_range(
        &self,
        at: usize,
        register: Gpr,
        cycles: &[(LoopInfo, usize)],
        sweeps: bool,
        meter: &mut Meter<'_>,
    ) -> Result<Option<IndexRange>, Stop> {
        const MAX_INDEX_TRIPS: u64 = 4096;
        let mut cycle = None;
        for (info, exit) in cycles {
            meter.charge(1)?;
            if info.contains(at) {
                cycle = Some((info, *exit));
                break;
            }
        }
        let (info, exit) = proved!(cycle);
        let linear = proved!(self.linear(at, register, info, meter)?);
        let trips = proved!(self.trips_from_exit(info, at, exit, MAX_INDEX_TRIPS, meter)?);
        if trips == 0 || !linear.no_wrap(trips) {
            return Ok(None);
        }
        let first = linear.wrapped(0);
        let last = linear.wrapped(trips - 1);
        let sweep = if sweeps && trips > 1 {
            self.index_sweep(info, at, exit, linear, meter)?
        } else {
            None
        };
        Ok(Some(IndexRange {
            min: first.min(last),
            max: first.max(last),
            sweep,
        }))
    }

    /// A backward walk over register definitions for a proven value bound.
    /// Only rules that are exact or trivially sound are used; anything else
    /// stays unproved. Bounds are on the full parent register: sub-32-bit
    /// writes merge with the old value, so only 32-bit (zero-extending) and
    /// 64-bit parts admit a bound below `u64::MAX`.
    fn bounded_range(
        &self,
        at: usize,
        register: Gpr,
        meter: &mut Meter<'_>,
    ) -> Result<Option<(u64, u64)>, Stop> {
        self.bounded_at(at, register, 0, meter)
    }

    fn bounded_at(
        &self,
        at: usize,
        register: Gpr,
        depth: usize,
        meter: &mut Meter<'_>,
    ) -> Result<Option<(u64, u64)>, Stop> {
        let definition = proved!(self.ssa.register(at, register));
        self.bounded_definition(definition, register, depth, meter)
    }

    fn bounded_definition(
        &self,
        definition: Definition,
        register: Gpr,
        depth: usize,
        meter: &mut Meter<'_>,
    ) -> Result<Option<(u64, u64)>, Stop> {
        const MAX_DEPTH: usize = 24;
        meter.charge(1)?;
        if depth >= MAX_DEPTH {
            return Ok(None);
        }
        let definition = match definition {
            Definition::Write(at) => at,
            // The separate induction analysis proves loop headers, including
            // entry width, call clobbers, and the back edge. A coarse join of
            // the inputs would bypass those checks.
            Definition::Phi(join)
                if Some(join) != self.entry && !self.loop_headers.contains(&join) =>
            {
                let mut range: Option<(u64, u64)> = None;
                for &previous in &self.layout.predecessors[join] {
                    meter.charge(1)?;
                    let incoming = proved!(self.ssa.register_after(previous, register));
                    if incoming == definition {
                        continue;
                    }
                    let (min, max) =
                        proved!(self.bounded_definition(incoming, register, depth + 1, meter)?);
                    range = Some(match range {
                        Some((low, high)) => (low.min(min), high.max(max)),
                        None => (min, max),
                    });
                }
                return Ok(range);
            }
            Definition::Entry | Definition::Phi(_) => return Ok(None),
        };
        let operation = self.operation(definition);
        if let Some(value) = constant_written(
            operation,
            Register {
                parent: register,
                part: RegisterPart::Full64,
            },
        ) {
            return Ok(Some((value, value)));
        }
        let before =
            |source, meter: &mut Meter<'_>| self.bounded_at(definition, source, depth + 1, meter);
        let full_operand =
            |source: Register, meter: &mut Meter<'_>| -> Result<Option<(u64, u64)>, Stop> {
                Ok(before(source.parent, meter)?.map(|(min, max)| {
                    modular_bounds(i128::from(min), i128::from(max), source.part.width().mask())
                }))
            };
        let zero_ext = |part: RegisterPart| match part {
            RegisterPart::Low32 => Some(u64::from(u32::MAX)),
            RegisterPart::Full64 => Some(u64::MAX),
            RegisterPart::Low16 | RegisterPart::Low8 | RegisterPart::High8 => None,
        };
        match operation {
            Operation::ConditionalMove {
                destination,
                source: Location::Register { register: selected },
                ..
            } if destination.parent == register && destination.part == selected.part => {
                if zero_ext(destination.part).is_none() {
                    return Ok(None);
                }
                let (old_min, old_max) = proved!(full_operand(*destination, meter)?);
                let (new_min, new_max) = proved!(full_operand(*selected, meter)?);
                Ok(Some((old_min.min(new_min), old_max.max(new_max))))
            }
            Operation::Address {
                destination,
                address,
            } if destination.parent == register
                && (address.base.is_some() || address.index.is_some()) =>
            {
                let cap = proved!(zero_ext(destination.part));
                let cap = if address.width == AddressWidth::W32 {
                    cap.min(u64::from(u32::MAX))
                } else {
                    cap
                };
                let displacement = i128::from(address.displacement as i64);
                let mut min = displacement;
                let mut max = displacement;
                for (source, scale) in [(address.base, 1), (address.index, address.scale)] {
                    if let Some(source) = source {
                        let (lo, hi) = proved!(before(source, meter)?);
                        let scale = i128::from(scale);
                        min += i128::from(lo) * scale;
                        max += i128::from(hi) * scale;
                    }
                }
                Ok(Some(modular_bounds(min, max, cap)))
            }
            Operation::SetCondition {
                destination:
                    Location::Register {
                        register: destination,
                    },
                ..
            } if destination.parent == register && destination.part == RegisterPart::Low8 => {
                let (min, max) = proved!(before(register, meter)?);
                Ok(Some((min & !0xff, (max & !0xff) | 1)))
            }
            Operation::CarryArithmetic {
                destination:
                    Location::Register {
                        register: destination,
                    },
                operator,
                source,
            } if destination.parent == register => {
                let cap = proved!(zero_ext(destination.part));
                if source.width() != destination.part.width() {
                    return Ok(None);
                }
                let (left_min, left_max) = proved!(full_operand(*destination, meter)?);
                let (right_min, right_max) = match source {
                    Value::Immediate { bits, .. } => (bits & cap, bits & cap),
                    Value::Read {
                        location: Location::Register { register: source },
                    } => proved!(full_operand(*source, meter)?),
                    _ => return Ok(None),
                };
                let (min, max) = match operator {
                    CarryOp::Add => (
                        i128::from(left_min) + i128::from(right_min),
                        i128::from(left_max) + i128::from(right_max) + 1,
                    ),
                    CarryOp::Subtract => (
                        i128::from(left_min) - i128::from(right_max) - 1,
                        i128::from(left_max) - i128::from(right_min),
                    ),
                };
                Ok(Some(modular_bounds(min, max, cap)))
            }
            Operation::Move {
                destination:
                    Location::Register {
                        register: destination,
                    },
                source,
                extend,
            } if destination.parent == register => {
                let Some(cap) = zero_ext(destination.part) else {
                    return Ok(None);
                };
                let range = match source {
                    Value::Immediate { width, bits } => {
                        let raw = bits & width.mask();
                        let value = if *extend == Extend::Sign && width.bits() < 64 {
                            let shift = 64 - width.bits();
                            (((raw << shift) as i64) >> shift) as u64
                        } else {
                            raw
                        };
                        let value = value & cap;
                        Some((value, value))
                    }
                    Value::Read {
                        location: Location::Register { register: source },
                    } => {
                        if *extend == Extend::Sign {
                            // A sign-extended read can reach the top of the
                            // destination width.
                            return Ok(Some((0, cap)));
                        }
                        let read_cap = source.part.width().mask().min(cap);
                        if source.part == RegisterPart::High8 {
                            return Ok(Some((0, read_cap)));
                        }
                        match self.bounded_at(definition, source.parent, depth + 1, meter)? {
                            Some((min, max)) if max <= read_cap => Some((min, max)),
                            _ => Some((0, read_cap)),
                        }
                    }
                    Value::Read {
                        location: Location::Memory { address, width },
                    } => {
                        if *extend == Extend::Sign {
                            return Ok(Some((0, cap)));
                        }
                        let read_cap = width.mask().min(cap);
                        let range = if *extend == Extend::None {
                            self.spilled_range(definition, *address, *width, depth, meter)?
                        } else {
                            None
                        };
                        match range {
                            Some((min, max)) if max <= read_cap => Some((min, max)),
                            _ => Some((0, read_cap)),
                        }
                    }
                };
                Ok(range)
            }
            Operation::Shift {
                destination:
                    Location::Register {
                        register: destination,
                    },
                operator: operator @ (Shift::Left | Shift::RightLogical),
                count,
            } if destination.parent == register => {
                let Some(cap) = zero_ext(destination.part) else {
                    return Ok(None);
                };
                let width = destination.part.width().bits();
                // The hardware masks the count to the operand width.
                let ShiftCount::Immediate(count) = count else {
                    return Ok(Some((0, cap)));
                };
                let effective = u32::from(*count) & (width - 1);
                let (min, max) = match self.bounded_at(definition, register, depth + 1, meter)? {
                    Some((min, max)) if max <= cap => (min, max),
                    // A 32-bit shift reads only the low half of its input.
                    _ => (0, cap),
                };
                let range = if *operator == Shift::Left {
                    modular_bounds(
                        i128::from(min) << effective,
                        i128::from(max) << effective,
                        cap,
                    )
                } else {
                    (min >> effective, max >> effective)
                };
                Ok(Some(range))
            }
            Operation::BitScanForward { destination, .. }
            | Operation::BitScanReverse { destination, .. }
                if destination.parent == register
                    && self.nonzero_scans.proves_scan(definition, operation) =>
            {
                let width = destination.part.width();
                let max = u64::from(width.bits() - 1);
                if width == Width::W16 {
                    let (low, high) = proved!(before(register, meter)?);
                    let preserved = !width.mask();
                    Ok(Some((low & preserved, (high & preserved) | max)))
                } else {
                    Ok(Some((0, max)))
                }
            }
            Operation::UnsignedDivide { .. } if register == Gpr::Rax => {
                let Some((low, divisor)) =
                    hardware_divide::unsigned_constant_divisor(self.layout, self.ssa, definition)
                else {
                    return Ok(None);
                };
                let cap = low.part.width().mask();
                let (min, max) = match self.bounded_at(definition, register, depth + 1, meter)? {
                    Some((min, max)) if max <= cap => (min, max),
                    _ => (0, cap),
                };
                Ok(Some((min / divisor, max / divisor)))
            }
            Operation::Update {
                destination:
                    Location::Register {
                        register: destination,
                    },
                operator,
                source,
                ..
            } if destination.parent == register => {
                let Some(cap) = zero_ext(destination.part) else {
                    return Ok(None);
                };
                let range = if *operator == Alu::And
                    && let Value::Immediate { bits, .. } = source
                {
                    (0, bits & cap)
                } else if *operator == Alu::Xor
                    && let Value::Immediate { bits, width } = source
                    && *width == destination.part.width()
                    && let Some((min, max)) = full_operand(*destination, meter)?
                {
                    // High bits common to the whole interval remain fixed.
                    let varying = u64::MAX
                        .checked_shr((min ^ max).leading_zeros())
                        .unwrap_or(0);
                    let common = (min ^ (bits & cap)) & !varying;
                    (common, common | varying)
                } else if matches!(operator, Alu::Add | Alu::Subtract)
                    && let Value::Immediate { bits, width } = source
                    && *width == destination.part.width()
                    && let Some((min, max)) = full_operand(*destination, meter)?
                {
                    let delta = i128::from(bits & cap);
                    let delta = if *operator == Alu::Subtract {
                        -delta
                    } else {
                        delta
                    };
                    modular_bounds(i128::from(min) + delta, i128::from(max) + delta, cap)
                } else {
                    (0, cap)
                };
                Ok(Some(range))
            }
            _ => Ok(None),
        }
    }

    fn spilled_range(
        &self,
        load: usize,
        address: Address,
        width: Width,
        depth: usize,
        meter: &mut Meter<'_>,
    ) -> Result<Option<(u64, u64)>, Stop> {
        let Some(accesses) = self.spill_accesses else {
            return Ok(None);
        };
        if address.base != Some(Gpr::Rsp) || address.index.is_some() {
            return Ok(None);
        }
        meter.charge(MAX_REACHING_EDGES as u64)?;
        let Some(store) = accesses.fixed_rsp_store(load, address, width, meter.cancel)? else {
            return Ok(None);
        };
        match self.operation(store) {
            Operation::Move {
                source:
                    Value::Read {
                        location: Location::Register { register },
                    },
                ..
            } if register.part.width() == width && register.part != RegisterPart::High8 => {
                self.bounded_at(store, register.parent, depth + 1, meter)
            }
            _ => Ok(None),
        }
    }

    /// A store is reached once per counted iteration and its bytes remain
    /// live until the unique exit. The other exit successor is the back edge
    /// or leads to it through the same cycle.
    fn index_sweep(
        &self,
        info: &LoopInfo,
        at: usize,
        exit: usize,
        linear: Linear,
        meter: &mut Meter<'_>,
    ) -> Result<Option<IndexSweep>, Stop> {
        let Ok(stride @ 1..) = u64::try_from(linear.step.unsigned_abs()) else {
            return Ok(None);
        };
        if !self.effects[at].writes_memory {
            return Ok(None);
        }
        for &member in &info.body {
            meter.charge(1)?;
            let effect = self.effects[member];
            if effect.untracked
                || effect.defs.contains_gpr(Gpr::Rsp)
                || effect.defs.contains_gpr(Gpr::Rbp)
                || member != at && effect.writes_memory
            {
                return Ok(None);
            }
        }
        let Some(next) = self
            .layout
            .successors(exit)
            .iter()
            .copied()
            .find(|&next| !info.contains(next))
        else {
            return Ok(None);
        };
        Ok(Some(IndexSweep { exit, next, stride }))
    }

    fn single_entry_cycle_exit(
        &self,
        info: &LoopInfo,
        meter: &mut Meter<'_>,
    ) -> Result<Option<usize>, Stop> {
        let mut at = info.header;
        let mut exit = None;
        for visited in 1..=info.body.len() {
            meter.charge(1)?;
            if matches!(self.operation(at), Operation::Unknown { .. }) {
                return Ok(None);
            }
            for &predecessor in &self.layout.predecessors[at] {
                meter.charge(1)?;
                if at != info.header && !info.contains(predecessor) {
                    return Ok(None);
                }
            }
            if at != info.header && self.entry == Some(at) {
                return Ok(None);
            }
            let mut inside = None;
            for &next in self.layout.successors(at) {
                meter.charge(1)?;
                if info.contains(next) {
                    if inside.replace(next).is_some() {
                        return Ok(None);
                    }
                } else if exit.replace(at).is_some() {
                    return Ok(None);
                }
            }
            let next = proved!(inside);
            if next == info.header {
                return Ok(exit.filter(|_| visited == info.body.len()));
            }
            at = next;
        }
        Ok(None)
    }

    fn run(&self, report: &mut SelfCheckReport, meter: &mut Meter<'_>) -> Result<(), Stop> {
        let loops = self.loops(meter)?;
        let len = self.successors.len();
        // The innermost loop of each instruction: (body size, loop index).
        let mut innermost: Vec<Option<(usize, usize)>> = vec![None; len];
        for (index, info) in loops.iter().enumerate() {
            for &member in &info.body {
                meter.charge(1)?;
                if innermost[member].is_none_or(|(size, _)| info.body.len() < size) {
                    innermost[member] = Some((info.body.len(), index));
                }
            }
        }
        let mut analyzed = 0usize;
        for (index, info) in loops.iter().enumerate() {
            let loop_va = self.layout.va(info.header);
            for &member in &info.body {
                meter.charge(1)?;
                if innermost[member].map(|(_, owner)| owner) != Some(index) {
                    continue;
                }
                if let Operation::Unknown { mnemonic, .. } = self.operation(member) {
                    report.inconclusive.push(Inconclusive {
                        source: self.source(member),
                        loop_va,
                        reason: InconclusiveRead::UnknownOperation {
                            mnemonic: mnemonic.clone(),
                        },
                    });
                    continue;
                }
                let Some(read) = memory_read(self.operation(member)) else {
                    continue;
                };
                if analyzed == MAX_READS {
                    return Err(Stop::Budget);
                }
                analyzed += 1;
                self.analyze_read(report, info, member, &read, meter)?;
            }
        }
        Ok(())
    }

    /// Natural loops of the back edges found by a depth-first walk from the
    /// entry, merged per header.
    fn loops(&self, meter: &mut Meter<'_>) -> Result<Vec<LoopInfo>, Stop> {
        let Some(entry) = self.entry else {
            return Ok(Vec::new());
        };
        let len = self.successors.len();
        // 0: unvisited, 1: on the walk's stack, 2: finished.
        let mut state = vec![0u8; len];
        let mut stack = vec![(entry, 0usize)];
        state[entry] = 1;
        let mut back_edges = Vec::new();
        while let Some(top) = stack.last_mut() {
            meter.charge(1)?;
            let node = top.0;
            if let Some(&next) = self.successors[node].get(top.1) {
                top.1 += 1;
                match state[next] {
                    0 => {
                        state[next] = 1;
                        stack.push((next, 0));
                    }
                    1 => back_edges.push((next, node)),
                    _ => {}
                }
            } else {
                state[node] = 2;
                stack.pop();
            }
        }
        back_edges.sort_unstable();
        let mut loops: Vec<LoopInfo> = Vec::new();
        let mut member = vec![false; len];
        // Body entries of every loop, kept and in progress.
        let mut members = 0usize;
        let mut admit = |body: &mut Vec<usize>, node: usize| {
            if members == MAX_LOOP_MEMBERS {
                return Err(Stop::Budget);
            }
            members += 1;
            body.push(node);
            Ok(())
        };
        let mut start = 0;
        while start < back_edges.len() {
            let header = back_edges[start].0;
            let end = start + back_edges[start..].partition_point(|edge| edge.0 == header);
            if loops.len() == MAX_LOOPS {
                return Err(Stop::Budget);
            }
            let mut body = Vec::new();
            admit(&mut body, header)?;
            member[header] = true;
            let mut work: Vec<usize> = Vec::new();
            for &(_, from) in &back_edges[start..end] {
                if !member[from] {
                    member[from] = true;
                    admit(&mut body, from)?;
                    work.push(from);
                }
            }
            while let Some(node) = work.pop() {
                for &previous in &self.predecessors[node] {
                    meter.charge(1)?;
                    if !member[previous] && state[previous] != 0 {
                        member[previous] = true;
                        admit(&mut body, previous)?;
                        work.push(previous);
                    }
                }
            }
            for &node in &body {
                member[node] = false;
            }
            body.sort_unstable();
            loops.push(LoopInfo { header, body });
            start = end;
        }
        Ok(loops)
    }

    fn analyze_read(
        &self,
        report: &mut SelfCheckReport,
        info: &LoopInfo,
        at: usize,
        read: &MemoryRead,
        meter: &mut Meter<'_>,
    ) -> Result<(), Stop> {
        // Instructions `Ssa` did not reach (behind an `Unknown`) have no
        // values to prove; the `Unknown` entry already covers the loop.
        if self.ssa.register(at, Gpr::Rax).is_none() {
            return Ok(());
        }
        let loop_va = self.layout.va(info.header);
        let Some(components) = self.address_components(at, read.address, info, meter)? else {
            if read.kind == ReadKind::Value && self.pattern(info, at, meter)?.is_some() {
                report.inconclusive.push(Inconclusive {
                    source: self.source(at),
                    loop_va,
                    reason: InconclusiveRead::IndirectAddress,
                });
            }
            return Ok(());
        };
        let address = combine(&components, read.address);
        let modulus = address_modulus(read.address.width);
        let first = address.start.rem_euclid(modulus);
        let Ok(first) = u64::try_from(first) else {
            return Ok(());
        };
        let Some(section) = self.sections.iter().find(|section| section.contains(first)) else {
            return Ok(());
        };
        if !section.executable {
            return Ok(());
        }
        if read.kind == ReadKind::Untracked {
            report.inconclusive.push(Inconclusive {
                source: self.source(at),
                loop_va,
                reason: InconclusiveRead::UntrackedValue,
            });
            return Ok(());
        }
        let Some((accumulator, decision)) = self.pattern(info, at, meter)? else {
            return Ok(());
        };
        let reads = if address.step == 0 {
            None
        } else {
            self.trip_count(info, at, meter)?
        };
        if reads == Some(0) {
            return Ok(());
        }
        let range = checked_range(first, address, &components, read.width, reads, modulus)
            .unwrap_or_else(|| open_range(first, address.step, read.width, section));
        if report.sites.len() == MAX_SITES {
            return Err(Stop::Budget);
        }
        report.sites.push(SelfCheckSite {
            read: self.source(at),
            loop_va,
            section: section.name.clone(),
            range,
            accumulator,
            decision,
            label: ClaimLabel::Heuristic,
        });
        Ok(())
    }

    /// The base and scaled index of `address` at `at` as values linear in the
    /// loop iteration, or `None` when either is not proved.
    fn address_components(
        &self,
        at: usize,
        address: Address,
        info: &LoopInfo,
        meter: &mut Meter<'_>,
    ) -> Result<Option<Vec<(Linear, i128)>>, Stop> {
        let mut components = Vec::with_capacity(2);
        for (register, scale) in [(address.base, 1), (address.index, address.scale)] {
            if let Some(register) = register {
                let component = proved!(self.linear(at, register, info, meter)?);
                components.push((component, i128::from(scale)));
            }
        }
        Ok(Some(components))
    }

    /// The value of `register` before `at`, linear in the iteration of `info`.
    fn linear(
        &self,
        at: usize,
        register: Gpr,
        info: &LoopInfo,
        meter: &mut Meter<'_>,
    ) -> Result<Option<Linear>, Stop> {
        let definition = proved!(self.ssa.register(at, register));
        if let Some(induction) = self.induction(info, register, meter)? {
            let offset = if definition == Definition::Phi(info.header) {
                0
            } else if definition == Definition::Write(induction.step_at) {
                1
            } else {
                return Ok(None);
            };
            return Ok(Some(Linear {
                start: i128::from(induction.init) + offset * induction.step,
                step: induction.step,
                mask: induction.mask,
            }));
        }
        let mut steps = MAX_RESOLVE_STEPS;
        Ok(self
            .definition_value(definition, register, &mut steps, MAX_RESOLVE_DEPTH, meter)?
            .map(Linear::constant))
    }

    /// `register` as an induction of the loop: every back edge carries the
    /// same constant step of the header's phi, and every entry edge carries
    /// the same proved constant. One [`MAX_RESOLVE_STEPS`] budget covers all
    /// entry edges, so a header with many predecessors cannot multiply it.
    fn induction(
        &self,
        info: &LoopInfo,
        register: Gpr,
        meter: &mut Meter<'_>,
    ) -> Result<Option<Induction>, Stop> {
        let header = info.header;
        if Some(header) == self.entry {
            return Ok(None);
        }
        let phi = Definition::Phi(header);
        if proved!(self.ssa.register(header, register)) != phi {
            return Ok(None);
        }
        let mut step_at = None;
        let mut init = None;
        let mut steps = MAX_RESOLVE_STEPS;
        for &previous in &self.layout.predecessors[header] {
            meter.charge(1)?;
            let carried = proved!(self.ssa.register_after(previous, register));
            if info.contains(previous) {
                let Definition::Write(at) = carried else {
                    return Ok(None);
                };
                if step_at.is_some_and(|known| known != at) {
                    return Ok(None);
                }
                step_at = Some(at);
            } else {
                let value = proved!(self.definition_value(
                    carried,
                    register,
                    &mut steps,
                    MAX_RESOLVE_DEPTH,
                    meter
                )?);
                if init.is_some_and(|known| known != value) {
                    return Ok(None);
                }
                init = Some(value);
            }
        }
        let step_at = proved!(step_at);
        if proved!(self.ssa.register(step_at, register)) != phi {
            return Ok(None);
        }
        let (step, mask) = proved!(step_of(self.operation(step_at), register));
        let init = proved!(init);
        if self.require_full_initial_value && init & !mask != 0 {
            return Ok(None);
        }
        Ok(Some(Induction {
            init: init & mask,
            step,
            mask,
            step_at,
        }))
    }

    /// The full 64-bit value of `register` given by `definition`, when
    /// proved constant. Each definition and phi predecessor visited costs
    /// one work unit.
    fn definition_value(
        &self,
        definition: Definition,
        register: Gpr,
        steps: &mut u32,
        depth: u32,
        meter: &mut Meter<'_>,
    ) -> Result<Option<u64>, Stop> {
        if depth == 0 || *steps == 0 {
            return Ok(None);
        }
        *steps -= 1;
        meter.charge(1)?;
        match definition {
            Definition::Entry => Ok(None),
            Definition::Write(at) => self.written_value(at, register, steps, depth - 1, meter),
            Definition::Phi(join) => {
                if Some(join) == self.entry {
                    return Ok(None);
                }
                let mut value = None;
                for &previous in &self.layout.predecessors[join] {
                    meter.charge(1)?;
                    let incoming = proved!(self.ssa.register_after(previous, register));
                    if incoming == definition {
                        continue;
                    }
                    let incoming = proved!(self.definition_value(
                        incoming,
                        register,
                        steps,
                        depth - 1,
                        meter
                    )?);
                    if value.is_some_and(|known| known != incoming) {
                        return Ok(None);
                    }
                    value = Some(incoming);
                }
                Ok(value)
            }
        }
    }

    /// The value of `register` before `at`, when proved constant.
    fn constant_before(
        &self,
        at: usize,
        register: Gpr,
        steps: &mut u32,
        depth: u32,
        meter: &mut Meter<'_>,
    ) -> Result<Option<u64>, Stop> {
        let definition = proved!(self.ssa.register(at, register));
        self.definition_value(definition, register, steps, depth, meter)
    }

    /// The value of `register` after the instruction at `at` writes it.
    fn written_value(
        &self,
        at: usize,
        register: Gpr,
        steps: &mut u32,
        depth: u32,
        meter: &mut Meter<'_>,
    ) -> Result<Option<u64>, Stop> {
        let operation = self.operation(at);
        let full = Register {
            parent: register,
            part: RegisterPart::Full64,
        };
        if let Some(value) = constant_written(operation, full) {
            return Ok(Some(value));
        }
        match *operation {
            Operation::Address {
                destination,
                address,
            } if destination.parent == register => {
                if self.opaque_absolute_addresses
                    && address.base.is_none()
                    && address.index.is_none()
                {
                    return Ok(None);
                }
                let mask = proved!(full_write_mask(destination.part));
                let mut value = address.displacement;
                for (source, scale) in [(address.base, 1), (address.index, address.scale)] {
                    if let Some(source) = source {
                        let part = proved!(self.constant_before(at, source, steps, depth, meter)?);
                        value = value.wrapping_add(part.wrapping_mul(u64::from(scale)));
                    }
                }
                if address.width == AddressWidth::W32 {
                    value &= u64::from(u32::MAX);
                }
                Ok(Some(value & mask))
            }
            Operation::Move {
                destination: Location::Register { register: written },
                source:
                    Value::Read {
                        location: Location::Register { register: read },
                    },
                extend: Extend::None,
            } if written.parent == register && written.part == read.part => {
                let mask = proved!(full_write_mask(written.part));
                let value = proved!(self.constant_before(at, read.parent, steps, depth, meter)?);
                Ok(Some(value & mask))
            }
            Operation::Update {
                destination: Location::Register { register: written },
                operator,
                source,
                ..
            } if written.parent == register => {
                let mask = proved!(full_write_mask(written.part));
                let left = proved!(self.constant_before(at, register, steps, depth, meter)?);
                let right = match source {
                    Value::Immediate { width, bits } => sign_extend(bits, width) as u64,
                    Value::Read {
                        location: Location::Register { register: read },
                    } if read.part == written.part => {
                        proved!(self.constant_before(at, read.parent, steps, depth, meter)?)
                    }
                    Value::Read { .. } => return Ok(None),
                };
                let value = match operator {
                    Alu::Add => left.wrapping_add(right),
                    Alu::Subtract => left.wrapping_sub(right),
                    Alu::And => left & right,
                    Alu::Or => left | right,
                    Alu::Xor => left ^ right,
                };
                Ok(Some(value & mask))
            }
            _ => Ok(None),
        }
    }

    /// The accumulator and the first decision when the value read at `at`
    /// is accumulated into a loop-carried register of `info` and reaches a
    /// compare, a branch condition, or a call argument.
    fn pattern(
        &self,
        info: &LoopInfo,
        at: usize,
        meter: &mut Meter<'_>,
    ) -> Result<Option<(Gpr, Decision)>, Stop> {
        let mut read_taint = HashSet::new();
        self.seed(&mut read_taint, at);
        self.propagate(&mut read_taint, meter)?;
        let Some(decision) = self.first_decision(&read_taint, meter)? else {
            return Ok(None);
        };
        let header = info.header;
        for (column, &register) in GPRS.iter().enumerate() {
            let column = column as u8;
            if !read_taint.contains(&fact(Definition::Phi(header), column)) {
                continue;
            }
            let carried: Vec<Definition> = self.layout.predecessors[header]
                .iter()
                .filter(|&&previous| info.contains(previous))
                .filter_map(|&previous| self.ssa.register_after(previous, register))
                .filter(|&definition| read_taint.contains(&fact(definition, column)))
                .collect();
            if carried.is_empty() {
                continue;
            }
            let mut phi_taint = HashSet::from([fact(Definition::Phi(header), column)]);
            self.propagate(&mut phi_taint, meter)?;
            if carried
                .iter()
                .any(|&definition| phi_taint.contains(&fact(definition, column)))
            {
                return Ok(Some((register, decision)));
            }
        }
        Ok(None)
    }

    fn seed(&self, taint: &mut HashSet<Fact>, at: usize) {
        let definition = Definition::Write(at);
        for register in written_registers(self.operation(at)).into_iter().flatten() {
            taint.insert(fact(definition, register.parent as u8));
        }
        if self.effects[at].defs.has_flags() {
            taint.insert(fact(definition, FLAGS));
        }
    }

    fn uses_taint(&self, at: usize, taint: &HashSet<Fact>) -> bool {
        let uses = self.effects[at].uses;
        uses.gprs()
            .any(|register| self.register_tainted(at, register, taint))
            || (uses.has_flags() && self.flags_tainted(at, taint))
    }

    fn register_tainted(&self, at: usize, register: Gpr, taint: &HashSet<Fact>) -> bool {
        self.ssa
            .register(at, register)
            .is_some_and(|definition| taint.contains(&fact(definition, register as u8)))
    }

    fn flags_tainted(&self, at: usize, taint: &HashSet<Fact>) -> bool {
        self.ssa
            .flags(at)
            .is_some_and(|definition| taint.contains(&fact(definition, FLAGS)))
    }

    /// Forward taint through register and flag def-use chains and register
    /// phis. Calls and `Unknown` operations stop it; memory is not followed.
    fn propagate(&self, taint: &mut HashSet<Fact>, meter: &mut Meter<'_>) -> Result<(), Stop> {
        for _ in 0..MAX_TAINT_ROUNDS {
            let mut changed = false;
            for at in 0..self.effects.len() {
                meter.charge(1)?;
                if matches!(
                    self.operation(at),
                    Operation::Call { .. } | Operation::Unknown { .. }
                ) || !self.uses_taint(at, taint)
                {
                    continue;
                }
                let definition = Definition::Write(at);
                for register in written_registers(self.operation(at)).into_iter().flatten() {
                    changed |= taint.insert(fact(definition, register.parent as u8));
                }
                if self.effects[at].defs.has_flags() {
                    changed |= taint.insert(fact(definition, FLAGS));
                }
            }
            for &join in &self.joins {
                for (column, &register) in GPRS.iter().enumerate() {
                    meter.charge(1)?;
                    let column = column as u8;
                    let phi = fact(Definition::Phi(join), column);
                    if taint.contains(&phi) {
                        continue;
                    }
                    let incoming = self.layout.predecessors[join].iter().any(|&previous| {
                        self.ssa
                            .register_after(previous, register)
                            .is_some_and(|definition| taint.contains(&fact(definition, column)))
                    });
                    if incoming {
                        taint.insert(phi);
                        changed = true;
                    }
                }
            }
            if !changed {
                return Ok(());
            }
        }
        Err(Stop::Budget)
    }

    fn first_decision(
        &self,
        taint: &HashSet<Fact>,
        meter: &mut Meter<'_>,
    ) -> Result<Option<Decision>, Stop> {
        for at in 0..self.effects.len() {
            meter.charge(1)?;
            let kind = match self.operation(at) {
                Operation::Compare { .. } if self.uses_taint(at, taint) => DecisionKind::Compare,
                Operation::Branch { .. }
                | Operation::SetCondition { .. }
                | Operation::ConditionalMove { .. }
                    if self.flags_tainted(at, taint) =>
                {
                    DecisionKind::Condition
                }
                Operation::Call { .. }
                    if ARGUMENT_REGISTERS
                        .iter()
                        .any(|&register| self.register_tainted(at, register, taint)) =>
                {
                    DecisionKind::CallArgument
                }
                _ => continue,
            };
            return Ok(Some(Decision {
                va: self.layout.va(at),
                kind,
            }));
        }
        Ok(None)
    }

    /// The number of times the read at `at` runs, when the loop has one exit
    /// test that compares an induction value with a constant.
    fn trip_count(
        &self,
        info: &LoopInfo,
        at: usize,
        meter: &mut Meter<'_>,
    ) -> Result<Option<u64>, Stop> {
        let mut exits = info.body.iter().copied().filter(|&member| {
            self.successors[member]
                .iter()
                .any(|&next| !info.contains(next))
        });
        let (Some(exit), None) = (exits.next(), exits.next()) else {
            return Ok(None);
        };
        self.trips_from_exit(info, at, exit, MAX_TRIPS, meter)
    }

    fn trips_from_exit(
        &self,
        info: &LoopInfo,
        at: usize,
        exit: usize,
        max_trips: u64,
        meter: &mut Meter<'_>,
    ) -> Result<Option<u64>, Stop> {
        let Operation::Branch {
            condition,
            target_va,
            fallthrough_va,
        } = *self.operation(exit)
        else {
            return Ok(None);
        };
        let inside = |va| {
            self.layout
                .index(va)
                .is_some_and(|next| info.contains(next))
        };
        let continue_when = match (inside(target_va), inside(fallthrough_va)) {
            (true, false) => true,
            (false, true) => false,
            _ => return Ok(None),
        };
        let Some(Definition::Write(test_at)) = self.ssa.flags(exit) else {
            return Ok(None);
        };
        if !info.contains(test_at) {
            return Ok(None);
        }
        let Some(shape) = self.test_shape(info, test_at, meter)? else {
            return Ok(None);
        };
        let read_first = self.reached_before(info, at, exit, meter)?;
        for iteration in 0..max_trips {
            meter.charge(1)?;
            let Some(holds) = shape.evaluate(condition, iteration) else {
                return Ok(None);
            };
            if holds != continue_when {
                return Ok(Some(iteration + u64::from(read_first)));
            }
        }
        Ok(None)
    }

    fn test_shape(
        &self,
        info: &LoopInfo,
        at: usize,
        meter: &mut Meter<'_>,
    ) -> Result<Option<TestShape>, Stop> {
        match *self.operation(at) {
            Operation::Compare {
                left,
                operator: Alu::Subtract,
                right,
                ..
            } => {
                let width = left.width();
                let left = proved!(self.operand(at, left, info, meter)?);
                let right = proved!(self.operand(at, right, info, meter)?);
                let (value, bound, value_on_left) = match (left.step != 0, right.step != 0) {
                    (true, false) => (left, right, true),
                    (false, true) => (right, left, false),
                    _ => return Ok(None),
                };
                Ok(Some(TestShape::Compare {
                    value,
                    bound: bound.wrapped(0),
                    width,
                    value_on_left,
                }))
            }
            Operation::Compare {
                left,
                operator: Alu::And,
                right,
                ..
            } if left == right => {
                let value = proved!(self.operand(at, left, info, meter)?);
                Ok((value.step != 0).then_some(TestShape::Test {
                    value,
                    width: left.width(),
                }))
            }
            Operation::Update {
                destination: Location::Register { register },
                operator: Alu::Add | Alu::Subtract,
                source: Value::Immediate { .. },
                ..
            } if register.part != RegisterPart::High8 => {
                let induction = proved!(self.induction(info, register.parent, meter)?);
                if induction.step_at != at {
                    return Ok(None);
                }
                Ok(Some(TestShape::Result {
                    value: Linear {
                        start: i128::from(induction.init) + induction.step,
                        step: induction.step,
                        mask: induction.mask,
                    },
                    width: register.part.width(),
                }))
            }
            _ => Ok(None),
        }
    }

    fn operand(
        &self,
        at: usize,
        value: Value,
        info: &LoopInfo,
        meter: &mut Meter<'_>,
    ) -> Result<Option<Linear>, Stop> {
        match value {
            Value::Immediate { width, bits } => {
                Ok(Some(Linear::constant(sign_extend(bits, width) as u64)))
            }
            Value::Read {
                location: Location::Register { register },
            } if register.part != RegisterPart::High8 => {
                self.linear(at, register.parent, info, meter)
            }
            Value::Read { .. } => Ok(None),
        }
    }

    /// Whether `target` can run in an iteration before the exit test at
    /// `exit`: it is reachable from the header inside the loop without
    /// passing `exit`.
    fn reached_before(
        &self,
        info: &LoopInfo,
        target: usize,
        exit: usize,
        meter: &mut Meter<'_>,
    ) -> Result<bool, Stop> {
        if target == info.header {
            return Ok(true);
        }
        if exit == info.header {
            return Ok(false);
        }
        let mut seen = HashSet::from([info.header]);
        let mut work = vec![info.header];
        while let Some(node) = work.pop() {
            for &next in &self.successors[node] {
                meter.charge(1)?;
                if next == target {
                    return Ok(true);
                }
                if next != exit && info.contains(next) && seen.insert(next) {
                    work.push(next);
                }
            }
        }
        Ok(false)
    }
}

impl TestShape {
    /// Whether the branch condition holds at `iteration`, or `None` when the
    /// flag it reads is not modeled for this shape.
    fn evaluate(self, condition: Condition, iteration: u64) -> Option<bool> {
        use Condition::*;
        match self {
            Self::Compare {
                value,
                bound,
                width,
                value_on_left,
            } => {
                let mask = width.mask();
                let current = value.wrapped(iteration) & mask;
                let bound = bound & mask;
                let (left, right) = if value_on_left {
                    (current, bound)
                } else {
                    (bound, current)
                };
                let difference = left.wrapping_sub(right) & mask;
                let signed_left = sign_extend(left, width);
                let signed_right = sign_extend(right, width);
                let exact = signed_left - signed_right;
                let overflow = exact != sign_extend(difference, width);
                Some(match condition {
                    Overflow => overflow,
                    NoOverflow => !overflow,
                    Below => left < right,
                    AboveOrEqual => left >= right,
                    Equal => left == right,
                    NotEqual => left != right,
                    BelowOrEqual => left <= right,
                    Above => left > right,
                    Sign => negative(difference, width),
                    NoSign => !negative(difference, width),
                    Parity => even_parity(difference),
                    NoParity => !even_parity(difference),
                    Less => signed_left < signed_right,
                    GreaterOrEqual => signed_left >= signed_right,
                    LessOrEqual => signed_left <= signed_right,
                    Greater => signed_left > signed_right,
                })
            }
            Self::Test { value, width } => {
                let result = value.wrapped(iteration) & width.mask();
                let zero = result == 0;
                let sign = negative(result, width);
                // `test` clears CF and OF.
                Some(match condition {
                    Overflow | Below => false,
                    NoOverflow | AboveOrEqual => true,
                    Equal | BelowOrEqual => zero,
                    NotEqual | Above => !zero,
                    Sign | Less => sign,
                    NoSign | GreaterOrEqual => !sign,
                    Parity => even_parity(result),
                    NoParity => !even_parity(result),
                    LessOrEqual => zero || sign,
                    Greater => !zero && !sign,
                })
            }
            Self::Result { value, width } => {
                let result = value.wrapped(iteration) & width.mask();
                match condition {
                    Equal => Some(result == 0),
                    NotEqual => Some(result != 0),
                    Sign => Some(negative(result, width)),
                    NoSign => Some(!negative(result, width)),
                    Parity => Some(even_parity(result)),
                    NoParity => Some(!even_parity(result)),
                    _ => None,
                }
            }
        }
    }
}

/// The memory read of an operation whose address the pass can examine.
fn memory_read(operation: &Operation) -> Option<MemoryRead> {
    let value = |address, width: Width| {
        Some(MemoryRead {
            address,
            width: (width.bits() / 8) as u8,
            kind: ReadKind::Value,
        })
    };
    let untracked = |address, width: u8| {
        Some(MemoryRead {
            address,
            width,
            kind: ReadKind::Untracked,
        })
    };
    let memory = |location: Location| match location {
        Location::Memory { address, width } => Some((address, width)),
        Location::Register { .. } => None,
    };
    let read = |value: Value| match value {
        Value::Read { location } => memory(location),
        Value::Immediate { .. } => None,
    };
    match *operation {
        Operation::Move { source, .. } => read(source).and_then(|(a, w)| value(a, w)),
        Operation::Update {
            destination,
            source,
            ..
        } => read(source)
            .or_else(|| memory(destination))
            .and_then(|(a, w)| value(a, w)),
        Operation::Compare { left, right, .. } | Operation::Multiply { left, right, .. } => {
            read(left)
                .or_else(|| read(right))
                .and_then(|(a, w)| value(a, w))
        }
        Operation::ConditionalMove { source, .. }
        | Operation::WideMultiply { factor: source, .. }
        | Operation::SignedDivide { divisor: source }
        | Operation::UnsignedDivide { divisor: source }
        | Operation::FlaglessShift { source, .. }
        | Operation::FlaglessRotateRight { source, .. }
        | Operation::Shift {
            destination: source,
            ..
        }
        | Operation::DoubleShift {
            destination: source,
            ..
        }
        | Operation::CarryRotate {
            destination: source,
            ..
        } => memory(source).and_then(|(a, w)| value(a, w)),
        Operation::BitScanForward { source, .. }
        | Operation::BitScanReverse { source, .. }
        | Operation::BitsToXmm { source, .. }
        | Operation::SignedToScalar { source, .. }
        | Operation::UnsignedToScalar { source, .. }
        | Operation::IntegerToHalf { source, .. } => {
            memory(source).and_then(|(a, w)| untracked(a, (w.bits() / 8) as u8))
        }
        Operation::LoadXmm { address, .. }
        | Operation::PackedDword {
            source: PackedLocation::Memory { address },
            ..
        } => untracked(address, 16),
        Operation::LoadVector { address, width, .. } => untracked(address, width.bytes()),
        Operation::LoadAvxScalar { address, width, .. } => untracked(address, width.bytes()),
        Operation::ScalarMove {
            source: ScalarLocation::Memory { address },
            width,
            ..
        }
        | Operation::ScalarArithmetic {
            source: ScalarLocation::Memory { address },
            width,
            ..
        }
        | Operation::AvxScalarArithmetic {
            source: ScalarLocation::Memory { address },
            width,
            ..
        } => untracked(address, width.bytes()),
        Operation::AvxPackedArithmetic {
            source: PackedLocation::Memory { address },
            width,
            ..
        } => untracked(address, width.bytes()),
        _ => None,
    }
}

/// The per-iteration step and value mask of an induction update of
/// `register`: `add`/`sub`/`inc`/`dec` by an immediate, or `lea r, [r+d]`.
fn step_of(operation: &Operation, register: Gpr) -> Option<(i128, u64)> {
    match *operation {
        Operation::Update {
            destination: Location::Register { register: written },
            operator,
            source: Value::Immediate { width, bits },
            ..
        } if written.parent == register => {
            let mask = full_write_mask(written.part)?;
            let step = sign_extend(bits, width);
            match operator {
                Alu::Add => Some((step, mask)),
                Alu::Subtract => Some((-step, mask)),
                _ => None,
            }
        }
        Operation::Address {
            destination,
            address:
                Address {
                    width: AddressWidth::W64,
                    base: Some(base),
                    index: None,
                    displacement,
                    ..
                },
        } if destination.parent == register && base == register => {
            let mask = full_write_mask(destination.part)?;
            Some((i128::from(displacement as i64), mask))
        }
        _ => None,
    }
}

/// The parent-register mask a write to `part` defines completely (Win64
/// zero-extends 32-bit writes). Narrower writes merge and are not modeled.
fn full_write_mask(part: RegisterPart) -> Option<u64> {
    match part {
        RegisterPart::Full64 => Some(u64::MAX),
        RegisterPart::Low32 => Some(u64::from(u32::MAX)),
        _ => None,
    }
}

fn sign_extend(bits: u64, width: Width) -> i128 {
    let shift = 64 - width.bits();
    i128::from(((bits << shift) as i64) >> shift)
}

fn negative(bits: u64, width: Width) -> bool {
    (bits >> (width.bits() - 1)) & 1 == 1
}

fn even_parity(bits: u64) -> bool {
    (bits as u8).count_ones().is_multiple_of(2)
}

fn address_modulus(width: AddressWidth) -> i128 {
    match width {
        AddressWidth::W32 => 1 << 32,
        AddressWidth::W64 => 1 << 64,
    }
}

/// The address as a linear value: `base + index * scale + displacement`.
fn combine(components: &[(Linear, i128)], address: Address) -> Linear {
    let mut start = i128::from(address.displacement);
    let mut step = 0;
    for &(component, scale) in components {
        start += component.start * scale;
        step += component.step * scale;
    }
    Linear {
        start,
        step,
        mask: u64::MAX,
    }
}

/// The exact range of `reads` reads starting at `first`, or `None` when the
/// trip count is unknown or a register or the address wraps on the way.
/// An unsigned lane contains both ends of an interval only when the interval
/// crosses no wrap boundary. Otherwise the full lane is the safe bound.
fn modular_bounds(min: i128, max: i128, cap: u64) -> (u64, u64) {
    let modulus = i128::from(cap) + 1;
    if min.div_euclid(modulus) != max.div_euclid(modulus) {
        return (0, cap);
    }
    (
        min.rem_euclid(modulus) as u64,
        max.rem_euclid(modulus) as u64,
    )
}

fn checked_range(
    first: u64,
    address: Linear,
    components: &[(Linear, i128)],
    width: u8,
    reads: Option<u64>,
    modulus: i128,
) -> Option<CheckedRange> {
    let stride = i64::try_from(address.step).ok()?;
    let reads = match reads {
        Some(reads) => reads,
        // Every iteration reads the same bytes.
        None if address.step == 0 => 1,
        None => return None,
    };
    if !components
        .iter()
        .all(|(component, _)| component.no_wrap(reads))
    {
        return None;
    }
    let first = i128::from(first);
    let last = first + i128::from(reads - 1) * address.step;
    let low = first.min(last);
    let high = first.max(last) + i128::from(width);
    if low < 0 || high > modulus {
        return None;
    }
    Some(CheckedRange {
        start_va: u64::try_from(low).ok()?,
        end_va: u64::try_from(high).ok()?,
        open: false,
        stride,
        read_width: width,
        reads: (address.step != 0).then_some(reads),
    })
}

fn open_range(first: u64, step: i128, width: u8, section: &ImageSection) -> CheckedRange {
    let (start_va, end_va) = if step < 0 {
        (
            section.start_va,
            first.saturating_add(u64::from(width)).max(section.start_va),
        )
    } else {
        (first, section.end_va().max(first))
    };
    CheckedRange {
        start_va,
        end_va,
        open: true,
        stride: i64::try_from(step).unwrap_or(if step < 0 { i64::MIN } else { i64::MAX }),
        read_width: width,
        reads: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::lift_function;

    const BASE: u64 = 0x1400_00000;
    const ENTRY: u64 = 0x1400_01000;
    const TEXT_END: u64 = 0x1400_02000;
    const DATA: u64 = 0x1400_03000;
    const NEVER: Cancellation<'static> = Cancellation::NEVER;

    fn lift(bytes: &[u8]) -> Function {
        let decoded = crate::disasm::disassemble_linear(bytes, ENTRY, 64);
        lift_function(Some(BASE), ENTRY, &decoded, Vec::new(), NEVER).unwrap()
    }

    fn sections() -> Vec<ImageSection> {
        vec![
            ImageSection {
                name: ".text".into(),
                start_va: ENTRY,
                size: TEXT_END - ENTRY,
                executable: true,
            },
            ImageSection {
                name: ".data".into(),
                start_va: DATA,
                size: 0x1000,
                executable: false,
            },
        ]
    }

    fn scan(bytes: &[u8]) -> SelfCheckReport {
        let function = lift(bytes);
        let layout = Layout::new(&function, NEVER).unwrap();
        let ssa = Ssa::build(&layout, NEVER).unwrap();
        find_selfchecks(&function, &layout, &ssa, &sections(), NEVER).unwrap()
    }

    /// `lea rcx, [rip + d]` at offset 0 with `rcx = target`.
    fn lea_rcx(target: u64) -> [u8; 7] {
        let displacement = (target.wrapping_sub(ENTRY + 7) as i64) as i32;
        let mut bytes = [0x48, 0x8d, 0x0d, 0, 0, 0, 0];
        bytes[3..].copy_from_slice(&displacement.to_le_bytes());
        bytes
    }

    /// Sums the bytes in [rcx, rcx + 0x23) and compares the sum. With
    /// `rcx = ENTRY` these are exactly the function's own 0x23 bytes.
    ///
    /// ```text
    /// 00 lea rcx, [rip + d]
    /// 07 lea rdi, [rcx + 0x23]
    /// 0b xor eax, eax
    /// 0d movzx edx, byte [rcx]      ; loop
    /// 10 add eax, edx
    /// 12 inc rcx
    /// 15 cmp rcx, rdi
    /// 18 jb 0d
    /// 1a cmp eax, 0x12345678
    /// 1f setne al
    /// 22 ret
    /// ```
    fn sum_loop(rcx: [u8; 7]) -> Vec<u8> {
        let mut bytes = rcx.to_vec();
        bytes.extend_from_slice(&[
            0x48, 0x8d, 0x79, 0x23, // lea rdi, [rcx + 0x23]
            0x31, 0xc0, // xor eax, eax
            0x0f, 0xb6, 0x11, // movzx edx, byte [rcx]
            0x01, 0xd0, // add eax, edx
            0x48, 0xff, 0xc1, // inc rcx
            0x48, 0x39, 0xf9, // cmp rcx, rdi
            0x72, 0xf3, // jb 0d
            0x3d, 0x78, 0x56, 0x34, 0x12, // cmp eax, 0x12345678
            0x0f, 0x95, 0xc0, // setne al
            0xc3, // ret
        ]);
        assert_eq!(bytes.len(), 0x23);
        bytes
    }

    fn only_site(report: &SelfCheckReport) -> &SelfCheckSite {
        assert_eq!(report.sites.len(), 1, "{report:#?}");
        assert!(report.inconclusive.is_empty(), "{report:#?}");
        assert!(!report.budget_exhausted);
        &report.sites[0]
    }

    #[test]
    fn loop_summing_its_own_bytes_into_a_compare_is_one_site_with_the_exact_range() {
        let report = scan(&sum_loop(lea_rcx(ENTRY)));
        let site = only_site(&report);
        assert_eq!(site.read.va, ENTRY + 0x0d);
        assert_eq!(site.loop_va, ENTRY + 0x0d);
        assert_eq!(site.section, ".text");
        assert_eq!(
            site.range,
            CheckedRange {
                start_va: ENTRY,
                end_va: ENTRY + 0x23,
                open: false,
                stride: 1,
                read_width: 1,
                reads: Some(0x23),
            }
        );
        assert_eq!(site.accumulator, Gpr::Rax);
        assert_eq!(
            site.decision,
            Decision {
                va: ENTRY + 0x1a,
                kind: DecisionKind::Compare,
            }
        );
        assert_eq!(site.label, ClaimLabel::Heuristic);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["sites"][0]["label"], "heuristic");
        assert_eq!(json["sites"][0]["decision"]["kind"], "compare");
        assert!(json.get("inconclusive").is_none());
    }

    #[test]
    fn full_initial_index_check_is_specific_to_frame_proofs() {
        let bytes = [
            0x48, 0x8d, 0x3d, 0xf9, 0xff, 0xff, 0xff, // lea rdi, [entry]
            0x48, 0xb9, 0, 0, 0, 0, 1, 0, 0, 0, // mov rcx, 0x100000000
            0x31, 0xc0, // xor eax, eax
            0x0f, 0xb6, 0x14, 0x0f, // loop: movzx edx, byte [rdi+rcx]
            0x01, 0xd0, // add eax, edx
            0xff, 0xc1, // inc ecx
            0x83, 0xf9, 4, // cmp ecx, 4
            0x72, 0xf3, // jb loop
            0x3d, 0x78, 0x56, 0x34, 0x12, // cmp eax, 0x12345678
            0x0f, 0x95, 0xc0, 0xc3, // setne al; ret
        ];
        let report = scan(&bytes);
        let site = only_site(&report);
        assert_eq!(site.label, ClaimLabel::Heuristic);
        assert_eq!((site.range.start_va, site.range.end_va), (ENTRY, ENTRY + 4));
        assert_eq!(
            prove_index_ranges(&lift(&bytes), &[(3, Gpr::Rcx)], None, NEVER).unwrap(),
            [None]
        );
    }

    #[test]
    fn relocated_image_addresses_are_opaque_to_index_proofs() {
        let function = lift(&[
            0x48, 0x8d, 0x0d, 0, 0, 0, 0, // lea rcx,[rip]
            0x48, 0x8b, 0xd1, // mov rdx,rcx
            0x83, 0xe2, 0x03, // and edx,3
            0xc3, // ret
        ]);
        let requests = [(3, Gpr::Rcx), (3, Gpr::Rdx)];
        assert_eq!(
            prove_relocation_independent_ranges(&function, &requests, NEVER).unwrap(),
            [None, Some((0, 3))]
        );
    }

    #[test]
    fn high_byte_index_bounds_do_not_reuse_the_low_byte_value() {
        let function = lift(&[
            0xb8, 0x01, 0, 0, 0, // mov eax,1
            0x0f, 0xb6, 0xcc, // movzx ecx,ah
            0xc3, // ret
        ]);
        assert_eq!(
            prove_relocation_independent_ranges(&function, &[(2, Gpr::Rcx)], NEVER).unwrap(),
            [Some((0, 255))]
        );
    }

    #[test]
    fn composed_table_selectors_bound_both_cmov_arms_and_incoming_carry() {
        let function = lift(&[
            0x31, 0xd2, // xor edx, edx
            0xb9, 3, 0, 0, 0, // mov ecx, 3
            0x85, 0xc0, // test eax, eax
            0x48, 0x0f, 0x44, 0xca, // cmovz rcx, rdx
            0x48, 0x8d, 0x49, 8, // lea rcx,[rcx+8]
            0x0f, 0x95, 0xc2, // setne dl
            0x48, 0x11, 0xca, // adc rdx, rcx
            0xc3, // ret
        ]);
        let requests = [(4, Gpr::Rcx), (5, Gpr::Rcx), (6, Gpr::Rdx), (7, Gpr::Rdx)];
        assert_eq!(
            prove_relocation_independent_ranges(&function, &requests, NEVER).unwrap(),
            [Some((0, 3)), Some((8, 11)), Some((0, 1)), Some((8, 13))]
        );
        assert_eq!(modular_bounds(-1, 0, u64::MAX), (0, u64::MAX));
        assert_eq!(
            modular_bounds(1 << 32, (1 << 32) + 2, u32::MAX.into()),
            (0, 2)
        );
    }

    #[test]
    fn the_same_loop_over_a_data_section_is_not_reported() {
        let report = scan(&sum_loop(lea_rcx(DATA)));
        assert_eq!(report, SelfCheckReport::default());
        // A start outside every section is not reported either.
        let report = scan(&sum_loop(lea_rcx(0x1400_09000)));
        assert_eq!(report, SelfCheckReport::default());
    }

    #[test]
    fn an_unknown_operation_in_the_loop_is_inconclusive_and_not_a_site() {
        let mut bytes = sum_loop(lea_rcx(ENTRY));
        // crc32 eax, byte [rcx] replaces movzx edx, byte [rcx]; add eax, edx.
        bytes[0x0d..0x12].copy_from_slice(&[0xf2, 0x0f, 0x38, 0xf0, 0x01]);
        let function = lift(&bytes);
        assert!(matches!(
            function.instructions[3].operation,
            Operation::Unknown { .. }
        ));
        let report = scan(&bytes);
        assert!(report.sites.is_empty(), "{report:#?}");
        assert_eq!(
            report.inconclusive,
            [Inconclusive {
                source: function.instructions[3].source,
                loop_va: ENTRY + 0x0d,
                reason: InconclusiveRead::UnknownOperation {
                    mnemonic: "crc32".into(),
                },
            }]
        );
    }

    #[test]
    fn a_bound_that_is_not_constant_gives_an_open_range_to_the_section_end() {
        let mut bytes = sum_loop(lea_rcx(ENTRY));
        // A four-byte nop replaces lea rdi, [rcx + 0x23]; RDI is the caller's.
        bytes[7..11].copy_from_slice(&[0x0f, 0x1f, 0x40, 0x00]);
        let report = scan(&bytes);
        let site = only_site(&report);
        assert_eq!(
            site.range,
            CheckedRange {
                start_va: ENTRY,
                end_va: TEXT_END,
                open: true,
                stride: 1,
                read_width: 1,
                reads: None,
            }
        );
    }

    #[test]
    fn an_unproved_start_address_is_inconclusive_when_the_value_is_accumulated() {
        let mut bytes = sum_loop(lea_rcx(ENTRY));
        // A seven-byte nop replaces the lea; RCX is the caller's pointer.
        bytes[..7].copy_from_slice(&[0x0f, 0x1f, 0x80, 0, 0, 0, 0]);
        let report = scan(&bytes);
        assert!(report.sites.is_empty(), "{report:#?}");
        assert_eq!(report.inconclusive.len(), 1);
        assert_eq!(report.inconclusive[0].source.va, ENTRY + 0x0d);
        assert_eq!(
            report.inconclusive[0].reason,
            InconclusiveRead::IndirectAddress
        );
    }

    #[test]
    fn a_copy_without_accumulation_or_a_sum_without_a_decision_is_not_reported() {
        let mut copy = sum_loop(lea_rcx(ENTRY));
        // mov eax, edx: the new value does not depend on the previous one.
        copy[0x10..0x12].copy_from_slice(&[0x89, 0xd0]);
        assert_eq!(scan(&copy), SelfCheckReport::default());
        let mut unused = sum_loop(lea_rcx(ENTRY));
        // Nops replace cmp eax, imm and setne al: the sum is only returned.
        unused[0x1a..0x22].fill(0x90);
        assert_eq!(scan(&unused), SelfCheckReport::default());
    }

    #[test]
    fn a_down_counted_index_loop_feeding_a_call_has_the_counted_range() {
        // 00 lea rsi, [rip - 7]          ; ENTRY
        // 07 xor eax, eax
        // 09 xor ecx, ecx
        // 0b mov r8d, 0x10
        // 11 movzx edx, byte [rsi + rcx] ; loop
        // 15 xor eax, edx
        // 17 inc rcx
        // 1a dec r8d
        // 1d jnz 11
        // 1f mov ecx, eax
        // 21 call <outside>
        // 26 ret
        let bytes = [
            0x48, 0x8d, 0x35, 0xf9, 0xff, 0xff, 0xff, 0x31, 0xc0, 0x31, 0xc9, 0x41, 0xb8, 0x10, 0,
            0, 0, 0x0f, 0xb6, 0x14, 0x0e, 0x31, 0xd0, 0x48, 0xff, 0xc1, 0x41, 0xff, 0xc8, 0x75,
            0xf2, 0x89, 0xc1, 0xe8, 0x00, 0x01, 0x00, 0x00, 0xc3,
        ];
        let report = scan(&bytes);
        let site = only_site(&report);
        assert_eq!(site.read.va, ENTRY + 0x11);
        assert_eq!(
            (site.range.start_va, site.range.end_va, site.range.open),
            (ENTRY, ENTRY + 0x10, false)
        );
        assert_eq!(site.range.reads, Some(0x10));
        assert_eq!(site.accumulator, Gpr::Rax);
        assert_eq!(
            site.decision,
            Decision {
                va: ENTRY + 0x21,
                kind: DecisionKind::CallArgument,
            }
        );
    }

    #[test]
    fn an_index_range_crosses_only_calls_proved_to_preserve_nonvolatiles() {
        let function = lift(&[
            0x31, 0xf6, // xor esi,esi
            0x48, 0x8d, 0x0c, 0xb3, // loop: lea rcx,[rbx+rsi*4]
            0xe8, 0, 1, 0, 0, // call outside the loop
            0xff, 0xc6, // inc esi
            0x83, 0xfe, 4, // cmp esi,4
            0x72, 0xf0, // jb loop
            0xc3,
        ]);
        let requests = &[(1, Gpr::Rsi)];
        let closed = |va| va == ENTRY + 6;
        assert_eq!(
            prove_index_ranges(&function, requests, Some(&closed), NEVER).unwrap(),
            [Some((0, 3))]
        );
        assert_eq!(
            prove_index_ranges(&function, requests, Some(&|_| false), NEVER).unwrap(),
            [None]
        );
    }

    #[test]
    fn a_right_shift_bounds_the_index_without_a_loop() {
        // B8 78 56 34 12    mov eax, 0x12345678
        // C1 E8 13          shr eax, 0x13
        // C3                ret
        let bytes = [0xB8, 0x78, 0x56, 0x34, 0x12, 0xC1, 0xE8, 0x13, 0xC3];
        let function = lift(&bytes);
        assert_eq!(function.instructions.len(), 3);
        assert_eq!(
            prove_index_ranges(&function, &[(2, Gpr::Rax)], None, NEVER).unwrap(),
            [Some((0x246, 0x246))]
        );
    }

    #[test]
    fn bounded_left_shift_and_additive_offsets_follow_register_width() {
        let prefix = [
            0x31, 0xc0, // xor eax,eax
            0x83, 0xf9, 121, // cmp ecx,121
            0x0f, 0x93, 0xc0, // setae al
        ];
        let shifts = [
            0xc1, 0xe0, 4, // shl eax,4
            0x83, 0xc0, 3, // add eax,3
            0x83, 0xe8, 3,    // sub eax,3
            0xc3, // ret
        ];
        let function = lift(&[prefix.as_slice(), &shifts].concat());
        let requests = [(4, Gpr::Rax), (5, Gpr::Rax), (6, Gpr::Rax)];
        assert_eq!(
            prove_index_ranges(&function, &requests, None, NEVER).unwrap(),
            [Some((0, 16)), Some((3, 19)), Some((0, 16))]
        );

        let wrap = [
            0x05, 0xff, 0xff, 0xff, 0x7f, // add eax,0x7fffffff
            0xd1, 0xe0, // shl eax,1
            0xc3, // ret
        ];
        let function = lift(&[prefix.as_slice(), &wrap].concat());
        assert_eq!(
            prove_index_ranges(&function, &[(5, Gpr::Rax)], None, NEVER).unwrap(),
            [Some((0, u64::from(u32::MAX)))]
        );
    }

    #[test]
    fn an_and_immediate_bounds_the_result() {
        // B8 FF FF FF FF    mov eax, -1
        // 83 E0 7F          and eax, 0x7f
        // C3                ret
        let bytes = [0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0xE0, 0x7F, 0xC3];
        let function = lift(&bytes);
        // and -1, 0x7f proves the exact value 127 through the move chain.
        assert_eq!(
            prove_index_ranges(&function, &[(2, Gpr::Rax)], None, NEVER).unwrap(),
            [Some((127, 127))]
        );
    }

    #[test]
    fn a_move_chain_keeps_the_inner_constant() {
        // B9 07 00 00 00    mov ecx, 7
        // 89 C8             mov eax, ecx
        // C1 E8 02          shr eax, 2
        // C3                ret
        let bytes = [
            0xB9, 0x07, 0x00, 0x00, 0x00, 0x89, 0xC8, 0xC1, 0xE8, 0x02, 0xC3,
        ];
        let function = lift(&bytes);
        // The shift retains the bound from the reaching move.
        assert_eq!(
            prove_index_ranges(&function, &[(3, Gpr::Rax)], None, NEVER).unwrap(),
            [Some((1, 1))]
        );
        assert_eq!(
            prove_index_ranges(&function, &[(2, Gpr::Rax)], None, NEVER).unwrap(),
            [Some((7, 7))]
        );
    }

    #[test]
    fn a_sub_32_bit_write_stays_unbounded_for_the_parent() {
        // 66 B8 FF FF       mov ax, 0xffff
        // C3                ret
        let bytes = [0x66, 0xB8, 0xFF, 0xFF, 0xC3];
        let function = lift(&bytes);
        // A 16-bit write merges with the old upper bits, so no bound below
        // u64::MAX is proved for the parent register.
        assert_eq!(
            prove_index_ranges(&function, &[(1, Gpr::Rax)], None, NEVER).unwrap(),
            [None]
        );
    }

    #[test]
    fn a_top_tested_loop_counts_only_the_iterations_that_pass_the_test() {
        // 00 lea rcx, [rip - 7]
        // 07 xor eax, eax
        // 09 xor edx, edx
        // 0b cmp edx, 0x10               ; loop
        // 0e jae 1a
        // 10 movzx edi, byte [rcx + rdx]
        // 14 add eax, edi
        // 16 inc edx
        // 18 jmp 0b
        // 1a cmp eax, 0x1234
        // 1f setne al
        // 22 ret
        let bytes = [
            0x48, 0x8d, 0x0d, 0xf9, 0xff, 0xff, 0xff, 0x31, 0xc0, 0x31, 0xd2, 0x83, 0xfa, 0x10,
            0x73, 0x0a, 0x0f, 0xb6, 0x3c, 0x11, 0x01, 0xf8, 0xff, 0xc2, 0xeb, 0xf1, 0x3d, 0x34,
            0x12, 0, 0, 0x0f, 0x95, 0xc0, 0xc3,
        ];
        let report = scan(&bytes);
        let site = only_site(&report);
        assert_eq!(site.loop_va, ENTRY + 0x0b);
        assert_eq!(
            (site.range.start_va, site.range.end_va),
            (ENTRY, ENTRY + 0x10)
        );
        assert_eq!(site.range.reads, Some(0x10));
    }

    #[test]
    fn a_layout_of_another_function_is_refused_and_cancellation_stops() {
        let function = lift(&sum_loop(lea_rcx(ENTRY)));
        let other = function.clone();
        let layout = Layout::new(&other, NEVER).unwrap();
        let ssa = Ssa::build(&layout, NEVER).unwrap();
        assert!(matches!(
            find_selfchecks(&function, &layout, &ssa, &sections(), NEVER),
            Err(SelfCheckError::StaleLayout)
        ));
        let cancelled = || true;
        assert!(matches!(
            find_selfchecks(
                &other,
                &layout,
                &ssa,
                &sections(),
                Cancellation::new(&cancelled)
            ),
            Err(SelfCheckError::Cancelled(_))
        ));
    }

    #[test]
    fn pe_sections_map_to_virtual_ranges() {
        let section = crate::pe::Section {
            name: ".text".into(),
            vaddr: 0x1000,
            vsize: 0x800,
            raw_ptr: 0x400,
            raw_size: 0xa00,
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: true,
        };
        let mapped = ImageSection::from_pe(BASE, &section);
        assert_eq!((mapped.start_va, mapped.end_va()), (ENTRY, ENTRY + 0xa00));
        assert!(mapped.executable && mapped.contains(ENTRY) && !mapped.contains(ENTRY + 0xa00));
    }

    /// `count` copies of the [`sum_loop`] body (without its `ret`), each
    /// summing [ENTRY, ENTRY + 0x23), then one `ret`.
    fn repeated_sum_loops(count: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for _ in 0..count {
            let at = bytes.len() as u64;
            let displacement = (ENTRY.wrapping_sub(ENTRY + at + 7) as i64) as i32;
            let mut lea = [0x48, 0x8d, 0x0d, 0, 0, 0, 0];
            lea[3..].copy_from_slice(&displacement.to_le_bytes());
            let block = sum_loop(lea);
            bytes.extend_from_slice(&block[..block.len() - 1]);
        }
        bytes.push(0xc3);
        bytes
    }

    #[test]
    fn sites_stop_at_the_per_function_budget() {
        let report = scan(&repeated_sum_loops(MAX_SITES));
        assert_eq!(report.sites.len(), MAX_SITES);
        assert!(!report.budget_exhausted);
        for (index, site) in report.sites.iter().enumerate() {
            let block = ENTRY + 0x22 * index as u64;
            assert_eq!(site.read.va, block + 0x0d);
            assert_eq!(site.decision.va, block + 0x1a);
            assert_eq!(
                (site.range.start_va, site.range.end_va),
                (ENTRY, ENTRY + 0x23)
            );
        }

        // One more site than the budget: the first MAX_SITES are kept, in
        // address order, and the report says the budget stopped it.
        let report = scan(&repeated_sum_loops(MAX_SITES + 1));
        assert!(report.budget_exhausted);
        assert_eq!(report.sites.len(), MAX_SITES);
        let last = ENTRY + 0x22 * (MAX_SITES as u64 - 1);
        assert_eq!(report.sites.last().unwrap().read.va, last + 0x0d);
    }

    /// `headers` one-byte `nop` loop headers, `filler` `nop`s, then one
    /// `jnz` back to each header (innermost first) and a `ret`, so every
    /// loop body holds the filler.
    fn nested_loops(headers: usize, filler: usize) -> Vec<u8> {
        let mut bytes = vec![0x90; headers + filler];
        for header in (0..headers).rev() {
            let next = bytes.len() as i64 + 6;
            let displacement = (header as i64 - next) as i32;
            bytes.extend_from_slice(&[0x0f, 0x85]);
            bytes.extend_from_slice(&displacement.to_le_bytes());
        }
        bytes.push(0xc3);
        bytes
    }

    #[test]
    fn loop_bodies_stop_at_the_member_budget() {
        // 128 loops of more than 9,000 members each hold over 1.15M entries.
        let report = scan(&nested_loops(128, 9_000));
        assert!(report.budget_exhausted, "{report:#?}");
        assert!(report.sites.is_empty() && report.inconclusive.is_empty());
        // 128 loops of about 7,100 members (about 910K entries) fit.
        let report = scan(&nested_loops(128, 7_000));
        assert_eq!(report, SelfCheckReport::default());
    }

    #[test]
    fn cancellation_is_checked_every_256_units_of_work() {
        let checks = std::cell::Cell::new(0u32);
        let count = || {
            checks.set(checks.get() + 1);
            false
        };
        let mut meter = Meter {
            work: 0,
            cancel: Cancellation::new(&count),
        };
        for _ in 0..255 {
            assert!(meter.charge(1).is_ok());
        }
        assert_eq!(checks.get(), 0);
        assert!(meter.charge(1).is_ok());
        assert_eq!(checks.get(), 1);
        assert!(meter.charge(256).is_ok());
        assert_eq!(checks.get(), 2);

        // A whole analysis checks once per 256 units it is charged.
        let function = lift(&repeated_sum_loops(8));
        let layout = Layout::new(&function, NEVER).unwrap();
        let ssa = Ssa::build(&layout, NEVER).unwrap();
        let sections = sections();
        checks.set(0);
        let mut meter = Meter {
            work: 0,
            cancel: Cancellation::new(&count),
        };
        let mut report = SelfCheckReport::default();
        let Ok(()) = Finder::new(&layout, &ssa, &sections, &mut meter)
            .and_then(|finder| finder.run(&mut report, &mut meter))
        else {
            panic!("run");
        };
        assert_eq!(report.sites.len(), 8);
        assert!(meter.work >= 512, "{}", meter.work);
        assert_eq!(u64::from(checks.get()), meter.work / 256);

        // So a request made after the entry check stops the analysis.
        let calls = std::cell::Cell::new(0u32);
        let second = || {
            calls.set(calls.get() + 1);
            calls.get() > 1
        };
        let result = find_selfchecks(
            &function,
            &layout,
            &ssa,
            &sections,
            Cancellation::new(&second),
        );
        assert!(
            matches!(result, Err(SelfCheckError::Cancelled(_))),
            "{result:?}"
        );
    }

    #[test]
    fn constant_proving_is_metered_and_shares_one_budget_per_induction() {
        // 00 mov ecx, 0
        // 05 lea rcx, [rcx + 0]           ; six times: seven definitions deep
        // 1d jz H                         ; ENTRY_EDGES times
        // H  inc rcx
        //    cmp rcx, 0x10
        //    jb H
        //    ret
        const ENTRY_EDGES: usize = 300;
        let mut bytes = vec![0xb9, 0, 0, 0, 0];
        for _ in 0..6 {
            bytes.extend_from_slice(&[0x48, 0x8d, 0x49, 0x00]);
        }
        let header = bytes.len() + 6 * ENTRY_EDGES;
        for _ in 0..ENTRY_EDGES {
            let displacement = (header as i64 - (bytes.len() as i64 + 6)) as i32;
            bytes.extend_from_slice(&[0x0f, 0x84]);
            bytes.extend_from_slice(&displacement.to_le_bytes());
        }
        assert_eq!(bytes.len(), header);
        bytes.extend_from_slice(&[0x48, 0xff, 0xc1, 0x48, 0x83, 0xf9, 0x10, 0x72, 0xf7, 0xc3]);
        let function = lift(&bytes);
        let layout = Layout::new(&function, NEVER).unwrap();
        let ssa = Ssa::build(&layout, NEVER).unwrap();
        let sections = sections();
        let mut meter = Meter {
            work: 0,
            cancel: NEVER,
        };
        let Ok(finder) = Finder::new(&layout, &ssa, &sections, &mut meter) else {
            panic!("finder");
        };
        let Ok(loops) = finder.loops(&mut meter) else {
            panic!("loops");
        };
        let header = layout.index(ENTRY + header as u64).unwrap();
        let info = loops.iter().find(|info| info.header == header).unwrap();
        assert!(layout.predecessors[header].len() > ENTRY_EDGES);

        // Each entry edge needs seven definitions; one shared budget of
        // MAX_RESOLVE_STEPS runs out after 36 of the 300 edges, and every
        // definition visited is charged.
        let mut meter = Meter {
            work: 0,
            cancel: NEVER,
        };
        let Ok(induction) = finder.induction(info, Gpr::Rcx, &mut meter) else {
            panic!("induction");
        };
        assert!(induction.is_none());
        let steps = u64::from(MAX_RESOLVE_STEPS);
        assert!(
            (steps..=steps + ENTRY_EDGES as u64).contains(&meter.work),
            "{}",
            meter.work
        );

        // A loop with one entry edge still proves its induction, and pays
        // for the definitions it visits.
        let function = lift(&sum_loop(lea_rcx(ENTRY)));
        let layout = Layout::new(&function, NEVER).unwrap();
        let ssa = Ssa::build(&layout, NEVER).unwrap();
        let Ok(finder) = Finder::new(&layout, &ssa, &sections, &mut meter) else {
            panic!("finder");
        };
        let Ok(loops) = finder.loops(&mut meter) else {
            panic!("loops");
        };
        let mut meter = Meter {
            work: 0,
            cancel: NEVER,
        };
        let Ok(Some(induction)) = finder.induction(&loops[0], Gpr::Rcx, &mut meter) else {
            panic!("induction");
        };
        assert_eq!((induction.init, induction.step), (ENTRY, 1));
        assert!(meter.work >= 3, "{}", meter.work);
    }

    #[test]
    fn mutated_fixtures_never_panic() {
        let fixtures = [sum_loop(lea_rcx(ENTRY)), sum_loop(lea_rcx(DATA)), {
            let mut bytes = sum_loop(lea_rcx(ENTRY));
            bytes[0x0d..0x12].copy_from_slice(&[0xf2, 0x0f, 0x38, 0xf0, 0x01]);
            bytes
        }];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..768 {
            let mut bytes = fixtures[round % fixtures.len()].clone();
            for _ in 0..1 + next() % 4 {
                let at = (next() % bytes.len() as u64) as usize;
                bytes[at] = next() as u8;
            }
            let report = scan(&bytes);
            for site in &report.sites {
                assert!(site.range.start_va < site.range.end_va, "{bytes:02x?}");
            }
        }
    }
}
