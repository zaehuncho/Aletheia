//! Structural VM location (T12 section 4.5 "Locate", package T12-P4).
//!
//! [`locate`] finds bytecode-interpreter candidates in lifted Win64 IR with
//! no symbolic layer. It reads `ir::Function`s and the decoded instructions
//! they were lifted from, and uses the register SSA of `ir::flow`.
//!
//! - **Dispatch sites** are indirect transfers: `jmp reg`, `jmp [mem]`, and a
//!   `push reg` that falls through into `ret`. The last is recognized from the
//!   IR `Push` + `Return` pair, because the evaluator cannot follow it. A site
//!   with a proved single target is not a dispatcher. Indirect calls are not
//!   dispatch sites.
//! - **The fetch-advance-dispatch cycle.** The transfer target must derive,
//!   through copies, arithmetic, and at most [`MAX_TABLE_DEPTH`] table loads,
//!   from a *fetch*: a load through a register that is advanced in place by a
//!   nonzero constant (`inc`, `add`/`sub` of an immediate, `lea r, [r+c]`) on
//!   every path back to the transfer. Either the advance is on the
//!   straight-line definition chain that leads from the fetched pointer to the
//!   transfer, or the fetch reads a loop-head phi and every back edge from the
//!   transfer to that head advances the pointer. When the fetched value is
//!   itself the target (no table load follows), a jump-table switch on a loop
//!   counter, `jmp table[i]`, is not a fetch. It is told by the switch itself,
//!   not by the operand's scale: the table beside the register is fixed (an
//!   absolute or RIP-relative address), the register is a counter that no
//!   load feeds (a constant or entry value advanced only by constants), and a
//!   compare of the counter feeds a conditional branch (the loop exit or a
//!   bounds check). Direct-threaded code read as `code[vip]` lacks one of the
//!   three: its program is data, its VIP is loaded, or nothing compares it.
//! - **Fan-out** comes from a recovered jump table, a bounds check guarding
//!   the transfer, or the width of the fetched value, in that order. A site
//!   with fewer than two targets is not a dispatcher.
//! - **Context saves** at the function entry: a straight-line run of pushes or
//!   stores of at least [`CONTEXT_SAVE_MIN_REGISTERS`] distinct GPRs, or saved
//!   flags (`pushfq`). Stores into the caller's home space before RSP first
//!   moves are prologue spills and do not count.
//! - **Form.** With no table load the fetched value is the next handler
//!   ([`DispatchForm::Chained`]). Replicated dispatch tails, or a lone
//!   unguarded table of 8-byte entries, are [`DispatchForm::Threaded`]. A
//!   bounds check, a recovered jump table, 4-byte relative entries, or a loop
//!   back to the fetch are [`DispatchForm::CentralSwitch`].
//!
//! Every candidate is an *interpreter candidate* ([`CandidateKind`]). A
//! protector's VM and a legitimate interpreter (a `switch (*p++)` tokenizer,
//! a regex engine, an emulator) share this structure, so locate never reports
//! protection. Handing script runtimes to T19 is not part of this module.
//!
//! An unresolved dispatch has no IR successors, so handler bodies or switch
//! cases decoded from extra traversal roots would be unreachable in the SSA.
//! The private flow copy therefore routes every unresolved dispatch through a
//! synthetic hub to every orphan block (at most [`MAX_HUB_ROOTS`]), and enters
//! through a synthetic pre-entry that reaches both the real entry and the hub.
//! Synthetic instructions never appear in evidence. `Unknown` operations that
//! do not change control flow are replaced in the same copy by a
//! flow-equivalent operation (`pushfq` defines RSP; a rotate defines its
//! register from itself), or by an opaque operation that defines every
//! register, so one unlifted instruction does not cut the flow.
//!
//! Inputs are attacker-controlled. A function needs strictly increasing,
//! non-overlapping instruction addresses or it is skipped with a diagnostic.
//! IR instructions examined across all functions are capped by
//! [`DisassemblyLimits::max_instructions`]. Definition walks, phi expansion,
//! pointer chains, counter walks, bounds-check walks, reachability, and
//! context scans have fixed caps, the compares that feed branches are
//! collected in one pass per function, and the only recursion is bounded by
//! [`MAX_TABLE_DEPTH`].
//! Every stop is a typed [`Diagnostic`] and a [`StopReason`], and whatever was
//! found before it is kept.
//!
//! Not recognized yet: a virtual instruction pointer held in memory, an
//! advance by a register amount, dispatch through `call`, a fetch that only an
//! earlier handler performed, direct-threaded code over a program at a fixed
//! address whose VIP starts from a constant or the entry and is compared with
//! a bound (it has every property of a counter switch), and library-code
//! demotion (T05, C24). A counter switch with no bounds check whose loop is
//! tested only through another register (a separate down-counter) is still
//! reported as a chained candidate.

use crate::analysis::DisasmView;
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::{
    self, CodeRegion, DisassemblyDiagnostics, DisassemblyLimits, DisassemblyStopReason,
};
use crate::ir::flow::{Definition, Layout, Ssa, written_register};
use crate::ir::{
    self, Address, AddressWidth, Alu, Condition, FlagEffects, Function, Gpr, Location, Operation,
    Register, RegisterPart, ShiftCount, Source, Target, Value, Width,
};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register as Reg};
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Candidates kept by default (T12 section 4.8).
pub const DEFAULT_MAX_CANDIDATES: u32 = 16;
/// Hard candidate cap; larger requested limits are clamped to it.
pub const HARD_MAX_CANDIDATES: u32 = 64;
/// Table loads followed between the fetch and the transfer: an opcode remap
/// table and the handler table, with one to spare.
pub const MAX_TABLE_DEPTH: usize = 3;
/// Distinct GPRs a context save covers when no flags are saved. Win64 has
/// eight nonvolatile GPRs besides RSP, and stores into the caller's home space
/// (argument spills and nonvolatile saves) are not counted, so a prologue
/// alone stays below it.
pub const CONTEXT_SAVE_MIN_REGISTERS: usize = 9;
/// Orphan blocks the synthetic hub reaches in one function.
pub const MAX_HUB_ROOTS: usize = 4_096;
/// Largest fan-out reported.
pub const MAX_FAN_OUT: u32 = 65_536;
/// Definitions visited while tracing one dispatch site.
pub const MAX_SLICE_NODES: usize = 256;
/// Successor visits spent on back-edge reachability in one function.
pub const MAX_REACH_WORK: usize = 1 << 20;

/// Phis with more operands are not expanded.
const MAX_PHI_OPERANDS: usize = 64;
/// Register versions one counter or fixed-table walk visits.
const MAX_COUNTER_VERSIONS: usize = 64;
const MAX_CHAIN_STEPS: usize = 16;
const MAX_BOUND_STEPS: usize = 32;
const MAX_CONTEXT_SCAN: usize = 64;
const CANCEL_INTERVAL: usize = 1024;

const CYCLE_POINTS: u32 = 100;
const MAX_FAN_OUT_POINTS: u32 = 80;
const MAX_CONTEXT_POINTS: u32 = 100;
const MAX_REPLICATION_POINTS: u32 = 60;

const RSP64: Register = Register {
    parent: Gpr::Rsp,
    part: RegisterPart::Full64,
};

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

/// Caps on one [`locate`] request.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct LocateLimits {
    /// Bounds the traversal of [`locate_code`]. `max_instructions` also caps
    /// the IR instructions [`locate`] examines across all functions.
    pub disassembly: DisassemblyLimits,
    /// Candidates kept, best first; clamped to [`HARD_MAX_CANDIDATES`].
    pub max_candidates: u32,
}

impl Default for LocateLimits {
    fn default() -> Self {
        Self {
            disassembly: DisassemblyLimits::default(),
            max_candidates: DEFAULT_MAX_CANDIDATES,
        }
    }
}

impl LocateLimits {
    fn candidates(&self) -> usize {
        self.max_candidates.min(HARD_MAX_CANDIDATES) as usize
    }
}

/// How a candidate reaches its next handler (T12 section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchForm {
    /// One dispatcher that every handler returns to.
    CentralSwitch,
    /// Each handler ends in its own table dispatch.
    Threaded,
    /// The fetched value is the next handler; no table is read.
    Chained,
}

impl fmt::Display for DispatchForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CentralSwitch => "central switch",
            Self::Threaded => "threaded",
            Self::Chained => "chained",
        })
    }
}

/// What a candidate is claimed to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    /// A fetch-advance-dispatch interpreter. Protector VMs and legitimate
    /// interpreters share this structure; locate does not tell them apart.
    Interpreter,
}

/// The instruction shape that transfers control to the next handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transfer {
    JumpRegister,
    JumpMemory,
    /// `push reg` falling through into `ret`.
    PushReturn,
}

/// The load whose value selects the next handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fetch {
    pub source: Source,
    /// The advancing register the load reads through.
    pub pointer: Gpr,
    pub width: Width,
}

/// An in-place update of a pointer register by a constant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advance {
    pub source: Source,
    pub register: Gpr,
    pub delta: i64,
}

/// A load between the fetch and the transfer that the fetched value indexes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableLoad {
    pub source: Source,
    pub base: Option<Gpr>,
    pub index: Option<Gpr>,
    pub scale: u8,
    pub width: Width,
    /// Entries narrower than a pointer are offsets added to a base.
    pub relative: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FanOutBasis {
    /// Distinct case targets of the function's recovered jump table.
    JumpTable,
    /// A compare and unsigned branch that guard the transfer.
    BoundsCheck,
    /// Values the fetched field can hold, capped at [`MAX_FAN_OUT`].
    IndexWidth,
}

/// How many handlers a dispatch site can reach, and on what evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanOut {
    /// At least 2 and at most [`MAX_FAN_OUT`].
    pub targets: u32,
    pub basis: FanOutBasis,
    /// The compare and branch of a bounds check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Source>,
}

/// Registers and flags saved on the straight-line path from the entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSave {
    /// In `Gpr` order.
    pub registers: Vec<Gpr>,
    pub flags: bool,
    pub sources: Vec<Source>,
}

/// Integer score components, so reports round-trip exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Score {
    /// A verified fetch-advance-dispatch cycle; every candidate has it.
    pub cycle: u32,
    /// Ten per bit of fan-out, rounded up, capped at 80.
    pub fan_out: u32,
    /// Forty plus four per saved GPR plus twenty for flags, capped at 100.
    pub context_save: u32,
    /// Fifteen per dispatch site beyond the first, capped at 60.
    pub replication: u32,
}

impl Score {
    pub fn total(&self) -> u32 {
        self.cycle + self.fan_out + self.context_save + self.replication
    }
}

/// One interpreter candidate: a dispatcher, the fetch and advances that
/// drive it, and the evidence behind its score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCandidate {
    pub kind: CandidateKind,
    pub entry_va: u64,
    /// The transfer reached from the entry; for `push reg; ret`, the push.
    pub dispatcher_va: u64,
    pub form: DispatchForm,
    pub score: u32,
    pub score_parts: Score,
    pub transfer: Transfer,
    pub fetch: Fetch,
    pub advances: Vec<Advance>,
    /// Table loads, the one nearest the transfer first.
    pub tables: Vec<TableLoad>,
    /// Arithmetic between the fetch and the transfer.
    pub transforms: Vec<Source>,
    pub fan_out: FanOut,
    /// Every dispatch site of the same shape in the function, by address.
    pub sites: Vec<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_save: Option<ContextSave>,
    /// Every instruction cited above, by address.
    pub evidence: Vec<Source>,
}

impl fmt::Display for VmCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "interpreter candidate: {} dispatch at {:#x}, entry {:#x}, score {}",
            self.form, self.dispatcher_va, self.entry_va, self.score
        )
    }
}

/// A budget that limited the search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Budget {
    /// IR instructions across all functions.
    Instructions,
    /// Orphan blocks routed through the hub of one function.
    Roots,
    /// Definitions traced for one dispatch site.
    Slice,
    /// Successor visits for back-edge reachability in one function.
    Reach,
    /// Candidates kept.
    Candidates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Budget(Budget),
    Disassembly(DisassemblyStopReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Instruction addresses are not strictly increasing and non-overlapping.
    UnorderedInstructions,
}

/// A typed note on how the search went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    /// No function held an interpreter candidate.
    NoCandidate,
    /// A budget limited the search; what was found before it is kept.
    BudgetExhausted {
        budget: Budget,
        limit: u64,
        /// The function entry or dispatch site where it ran out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<u64>,
    },
    /// A function was not searched.
    FunctionSkipped { entry_va: u64, reason: SkipReason },
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCandidate => f.write_str("No interpreter candidate was found."),
            Self::BudgetExhausted { budget, limit, at } => {
                write!(f, "The {budget:?} budget of {limit} ran out")?;
                match at {
                    Some(va) => write!(f, " at {va:#x}."),
                    None => f.write_str("."),
                }
            }
            Self::FunctionSkipped { entry_va, reason } => {
                write!(f, "Function {entry_va:#x} was skipped: {reason:?}.")
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocateReport {
    /// Best first: score, then entry, then dispatcher address.
    pub candidates: Vec<VmCandidate>,
    pub diagnostics: Vec<Diagnostic>,
    /// The first budget or traversal limit that left the search incomplete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,
    pub functions: u32,
    pub instructions: u32,
    pub dispatch_sites: u32,
    /// The traversal of [`locate_code`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disassembly: Option<DisassemblyDiagnostics>,
}

impl LocateReport {
    fn exhaust(&mut self, budget: Budget, limit: usize, at: Option<u64>) {
        self.diagnostics.push(Diagnostic::BudgetExhausted {
            budget,
            limit: limit as u64,
            at,
        });
        self.stop_reason.get_or_insert(StopReason::Budget(budget));
    }
}

/// Finds interpreter candidates in `functions`. `instructions` are the decoded
/// instructions the functions were lifted from, in any order; their bytes let
/// `Unknown` operations keep the flow (see the module documentation).
pub fn locate(
    instructions: &[disasm::Instruction],
    functions: &[Function],
    limits: &LocateLimits,
    cancel: Cancellation<'_>,
) -> Result<LocateReport, Cancelled> {
    cancel.check()?;
    let decoded = DecodedIndex::new(instructions);
    let mut report = LocateReport::default();
    let mut candidates = Vec::new();
    let mut remaining = limits.disassembly.max_instructions;
    for function in functions {
        cancel.check()?;
        let count = function.instructions.len();
        if count > remaining {
            report.exhaust(
                Budget::Instructions,
                limits.disassembly.max_instructions,
                Some(function.entry_va),
            );
            break;
        }
        remaining -= count;
        report.functions = report.functions.saturating_add(1);
        report.instructions = report
            .instructions
            .saturating_add(u32::try_from(count).unwrap_or(u32::MAX));
        if !ordered(&function.instructions) {
            report.diagnostics.push(Diagnostic::FunctionSkipped {
                entry_va: function.entry_va,
                reason: SkipReason::UnorderedInstructions,
            });
            continue;
        }
        search_function(function, &decoded, &mut report, &mut candidates, cancel)?;
    }
    rank(candidates, limits.candidates(), &mut report);
    Ok(report)
}

/// Disassembles `code` mapped at `base` from `entry` plus extra traversal
/// `roots` (handler seeds or recovered case targets), lifts the result as one
/// function at `entry`, and locates candidates in it.
pub fn locate_code(
    code: &[u8],
    base: u64,
    entry: u64,
    roots: &[u64],
    limits: &LocateLimits,
    cancel: Cancellation<'_>,
) -> Result<LocateReport, Cancelled> {
    let mut entries = Vec::with_capacity(roots.len().saturating_add(1));
    entries.push(entry);
    entries.extend_from_slice(roots);
    let decoded = disasm::disassemble_regions_cancellable(
        &[CodeRegion { base, bytes: code }],
        &entries,
        64,
        limits.disassembly,
        cancel,
    )?;
    let function = ir::lift_function(None, entry, &decoded.instructions, Vec::new(), cancel)?;
    let mut report = locate(
        &decoded.instructions,
        std::slice::from_ref(&function),
        limits,
        cancel,
    )?;
    if let Some(reason) = decoded.diagnostics.stop_reason {
        report
            .stop_reason
            .get_or_insert(StopReason::Disassembly(reason));
    }
    report.disassembly = Some(decoded.diagnostics);
    Ok(report)
}

/// [`locate`] over one function lifted from an analysis traversal.
pub fn locate_view(
    view: &DisasmView,
    function: &Function,
    limits: &LocateLimits,
    cancel: Cancellation<'_>,
) -> Result<LocateReport, Cancelled> {
    locate(
        &view.instructions,
        std::slice::from_ref(function),
        limits,
        cancel,
    )
}

fn ordered(instructions: &[ir::Instruction]) -> bool {
    instructions.windows(2).all(|pair| {
        pair[0].source.va < pair[1].source.va
            && pair[0]
                .source
                .next_va()
                .is_some_and(|end| end <= pair[1].source.va)
    })
}

fn rank(mut candidates: Vec<VmCandidate>, limit: usize, report: &mut LocateReport) {
    candidates.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.entry_va.cmp(&b.entry_va))
            .then(a.dispatcher_va.cmp(&b.dispatcher_va))
    });
    let mut seen = BTreeSet::new();
    candidates.retain(|candidate| seen.insert((candidate.entry_va, candidate.dispatcher_va)));
    if candidates.is_empty() {
        report.diagnostics.push(Diagnostic::NoCandidate);
    } else if candidates.len() > limit {
        candidates.truncate(limit);
        report.exhaust(Budget::Candidates, limit, None);
    }
    report.candidates = candidates;
}

/// Decoded instructions by address, for the bytes of `Unknown` operations.
struct DecodedIndex<'a> {
    sorted: Vec<&'a disasm::Instruction>,
}

impl<'a> DecodedIndex<'a> {
    fn new(instructions: &'a [disasm::Instruction]) -> Self {
        let mut sorted: Vec<_> = instructions.iter().collect();
        sorted.sort_by_key(|instruction| instruction.address);
        sorted.dedup_by_key(|instruction| instruction.address);
        Self { sorted }
    }

    fn get(&self, va: u64) -> Option<&'a disasm::Instruction> {
        let index = self
            .sorted
            .binary_search_by_key(&va, |instruction| instruction.address)
            .ok()?;
        Some(self.sorted[index])
    }
}

#[derive(Clone, Copy)]
struct Site {
    /// Where the dispatch target is read: the jump, or the push.
    at: usize,
    /// The instruction that leaves: the jump, or the return.
    transfer_at: usize,
    transfer: Transfer,
    target: SiteTarget,
}

#[derive(Clone, Copy)]
enum SiteTarget {
    Register(Gpr),
    Memory(Address),
}

fn search_function(
    original: &Function,
    decoded: &DecodedIndex<'_>,
    report: &mut LocateReport,
    out: &mut Vec<VmCandidate>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let len = original.instructions.len();
    let (mut flow, substituted) = flow_copy(original, decoded, cancel)?;
    let (sites, roots) = {
        let layout = Layout::new(&flow, cancel)?;
        (
            find_sites(original, &substituted, &layout),
            orphan_roots(&layout, len),
        )
    };
    report.dispatch_sites = report
        .dispatch_sites
        .saturating_add(u32::try_from(sites.len()).unwrap_or(u32::MAX));
    if sites.is_empty() {
        return Ok(());
    }
    let roots = if roots.len() > MAX_HUB_ROOTS {
        report.exhaust(Budget::Roots, MAX_HUB_ROOTS, Some(original.entry_va));
        &roots[..MAX_HUB_ROOTS]
    } else {
        &roots[..]
    };
    let hub = add_hub(&mut flow, &sites, roots);
    let layout = Layout::new(&flow, cancel)?;
    let ssa = Ssa::build_with_opaque_calls(&layout, cancel)?;
    let graph = Graph {
        original,
        flow: &flow,
        layout: &layout,
        ssa: &ssa,
        len,
        hub,
        compared: OnceCell::new(),
    };
    let mut reach = Reach::default();
    let mut results = Vec::new();
    for site in &sites {
        cancel.check()?;
        match graph.classify(site, &mut reach) {
            Outcome::Found(result) => results.push(*result),
            Outcome::Exhausted => report.exhaust(
                Budget::Slice,
                MAX_SLICE_NODES,
                Some(original.instructions[site.at].source.va),
            ),
            Outcome::Rejected => {}
        }
    }
    if reach.exhausted {
        report.exhaust(Budget::Reach, MAX_REACH_WORK, Some(original.entry_va));
    }
    if results.is_empty() {
        return Ok(());
    }
    let context = graph.context_save();
    let primary = graph.reached_from_entry(cancel)?;
    out.extend(group(original, results, context, &primary));
    Ok(())
}

/// Clones the function, replacing `Unknown` operations that do not change
/// control flow by flow-equivalent ones. The flags mark the replacements.
fn flow_copy(
    original: &Function,
    decoded: &DecodedIndex<'_>,
    cancel: Cancellation<'_>,
) -> Result<(Function, Vec<bool>), Cancelled> {
    let mut flow = original.clone();
    let mut substituted = vec![false; flow.instructions.len()];
    for (index, instruction) in flow.instructions.iter_mut().enumerate() {
        if index.is_multiple_of(CANCEL_INTERVAL) {
            cancel.check()?;
        }
        if let Operation::Unknown {
            mnemonic,
            direct_target: None,
        } = &instruction.operation
            && let Some(operation) = substitute(
                instruction.source,
                mnemonic,
                decoded.get(instruction.source.va),
            )
        {
            instruction.operation = operation;
            substituted[index] = true;
        }
    }
    Ok((flow, substituted))
}

fn substitute(
    source: Source,
    mnemonic: &str,
    decoded: Option<&disasm::Instruction>,
) -> Option<Operation> {
    let Some(instruction) = decoded.filter(|instruction| instruction.size == source.byte_len)
    else {
        // Without bytes only the flag saves are known not to branch.
        return match mnemonic {
            "pushfq" | "pushf" | "pushfd" => Some(push_like()),
            "popfq" | "popf" | "popfd" => Some(pop_like()),
            _ => None,
        };
    };
    let native = Decoder::with_ip(
        64,
        &instruction.bytes,
        instruction.address,
        DecoderOptions::NONE,
    )
    .decode();
    if native.is_invalid()
        || native.len() != instruction.bytes.len()
        || native.flow_control() != FlowControl::Next
    {
        return None;
    }
    let register_operand = native.op0_kind() == OpKind::Register;
    match native.mnemonic() {
        Mnemonic::Pushfq | Mnemonic::Pushf | Mnemonic::Pushfd => Some(push_like()),
        Mnemonic::Push if !register_operand => Some(push_like()),
        Mnemonic::Popfq | Mnemonic::Popf | Mnemonic::Popfd => Some(pop_like()),
        Mnemonic::Pop if !register_operand => Some(pop_like()),
        _ => register_update(&native).or_else(|| opaque(source)),
    }
}

/// Defines RSP only, as a push does.
fn push_like() -> Operation {
    Operation::Push { source: RSP64 }
}

/// Defines RSP and the flags, as `popfq` does.
fn pop_like() -> Operation {
    Operation::Update {
        destination: Location::Register { register: RSP64 },
        operator: Alu::Add,
        source: Value::Immediate {
            width: Width::W64,
            bits: 8,
        },
        flags: FlagEffects::Arithmetic,
    }
}

/// A register operation whose result derives from the register itself and
/// possibly a second register. `Or` keeps it from reading as a zeroing idiom
/// or as an advance.
fn register_update(native: &iced_x86::Instruction) -> Option<Operation> {
    if !matches!(
        native.mnemonic(),
        Mnemonic::Rol
            | Mnemonic::Ror
            | Mnemonic::Rcl
            | Mnemonic::Rcr
            | Mnemonic::Shl
            | Mnemonic::Sal
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Neg
            | Mnemonic::Not
            | Mnemonic::Bswap
            | Mnemonic::Adc
            | Mnemonic::Sbb
    ) || native.op0_kind() != OpKind::Register
    {
        return None;
    }
    let destination = gpr_register(native.op0_register())?;
    let source = if native.op_count() > 1 && native.op1_kind() == OpKind::Register {
        Value::Read {
            location: Location::Register {
                register: gpr_register(native.op1_register())?,
            },
        }
    } else {
        Value::Immediate {
            width: destination.part.width(),
            bits: 0,
        }
    };
    Some(Operation::Update {
        destination: Location::Register {
            register: destination,
        },
        operator: Alu::Or,
        source,
        flags: FlagEffects::Arithmetic,
    })
}

/// Falls through and, with opaque calls, defines every register.
fn opaque(source: Source) -> Option<Operation> {
    let next = source.next_va()?;
    Some(Operation::Call {
        target: Target::Direct { va: next },
        return_va: next,
    })
}

fn gpr_register(register: Reg) -> Option<Register> {
    let parent = match register.full_register() {
        Reg::RAX => Gpr::Rax,
        Reg::RCX => Gpr::Rcx,
        Reg::RDX => Gpr::Rdx,
        Reg::RBX => Gpr::Rbx,
        Reg::RSP => Gpr::Rsp,
        Reg::RBP => Gpr::Rbp,
        Reg::RSI => Gpr::Rsi,
        Reg::RDI => Gpr::Rdi,
        Reg::R8 => Gpr::R8,
        Reg::R9 => Gpr::R9,
        Reg::R10 => Gpr::R10,
        Reg::R11 => Gpr::R11,
        Reg::R12 => Gpr::R12,
        Reg::R13 => Gpr::R13,
        Reg::R14 => Gpr::R14,
        Reg::R15 => Gpr::R15,
        _ => return None,
    };
    let part = match register.size() {
        1 if matches!(register, Reg::AH | Reg::BH | Reg::CH | Reg::DH) => RegisterPart::High8,
        1 => RegisterPart::Low8,
        2 => RegisterPart::Low16,
        4 => RegisterPart::Low32,
        8 => RegisterPart::Full64,
        _ => return None,
    };
    Some(Register { parent, part })
}

fn find_sites(original: &Function, substituted: &[bool], layout: &Layout<'_>) -> Vec<Site> {
    let instructions = &original.instructions;
    let mut sites = Vec::new();
    for (at, instruction) in instructions.iter().enumerate() {
        let site = match instruction.operation {
            Operation::Jump {
                target: Target::Indirect { location },
            } => {
                if original.indirect_target(instruction.source.va).is_some() {
                    continue;
                }
                let (transfer, target) = match location {
                    Location::Register { register } if register.part == RegisterPart::Full64 => (
                        Transfer::JumpRegister,
                        SiteTarget::Register(register.parent),
                    ),
                    Location::Memory {
                        address,
                        width: Width::W64,
                    } => (Transfer::JumpMemory, SiteTarget::Memory(address)),
                    _ => continue,
                };
                Site {
                    at,
                    transfer_at: at,
                    transfer,
                    target,
                }
            }
            Operation::Push { source }
                if !substituted[at]
                    && source.part == RegisterPart::Full64
                    && source.parent != Gpr::Rsp =>
            {
                let next = at + 1;
                let Some(following) = instructions.get(next) else {
                    continue;
                };
                // The return must be reached only by falling out of the push.
                if !matches!(following.operation, Operation::Return { .. })
                    || instruction.source.next_va() != Some(following.source.va)
                    || following.source.va == original.entry_va
                    || layout.predecessors[next].as_slice() != [at]
                {
                    continue;
                }
                Site {
                    at,
                    transfer_at: next,
                    transfer: Transfer::PushReturn,
                    target: SiteTarget::Register(source.parent),
                }
            }
            _ => continue,
        };
        sites.push(site);
    }
    sites
}

/// Original instructions nothing reaches: handler seeds, case targets, and
/// dead code.
fn orphan_roots(layout: &Layout<'_>, len: usize) -> Vec<usize> {
    (0..len)
        .filter(|&index| {
            layout.predecessors[index].is_empty() && layout.va(index) != layout.function.entry_va
        })
        .collect()
}

/// Appends the hub chain (one node per root) and the pre-entry after a
/// one-byte gap past the last instruction, so nothing falls into them, and
/// sends every unresolved transfer to the hub. Returns the first hub index.
fn add_hub(flow: &mut Function, sites: &[Site], roots: &[usize]) -> Option<usize> {
    let routed: Vec<usize> = sites
        .iter()
        .map(|site| site.transfer_at)
        .filter(|&at| flow.jump_table(flow.instructions[at].source.va).is_none())
        .collect();
    if roots.is_empty() || routed.is_empty() {
        return None;
    }
    let base = flow.instructions.last()?.source.next_va()?.checked_add(1)?;
    let pre_entry = base.checked_add(roots.len() as u64)?;
    let first = flow.instructions.len();
    let targets: Vec<u64> = roots
        .iter()
        .map(|&index| flow.instructions[index].source.va)
        .collect();
    let synthetic = |va| Source {
        va,
        rva: None,
        byte_len: 1,
    };
    for (offset, &target_va) in (0u64..).zip(&targets) {
        let va = base + offset;
        let operation = if offset + 1 < targets.len() as u64 {
            Operation::Branch {
                condition: Condition::Equal,
                target_va,
                fallthrough_va: va + 1,
            }
        } else {
            Operation::Jump {
                target: Target::Direct { va: target_va },
            }
        };
        flow.instructions.push(ir::Instruction {
            source: synthetic(va),
            operation,
        });
    }
    flow.instructions.push(ir::Instruction {
        source: synthetic(pre_entry),
        operation: Operation::Branch {
            condition: Condition::Equal,
            target_va: base,
            fallthrough_va: flow.entry_va,
        },
    });
    for at in routed {
        flow.instructions[at].operation = Operation::Jump {
            target: Target::Direct { va: base },
        };
    }
    flow.entry_va = pre_entry;
    Some(first)
}

fn key(definition: Definition, register: Gpr) -> u64 {
    let (tag, index) = match definition {
        Definition::Entry => (0u64, 0u64),
        Definition::Write(index) => (1, index as u64),
        Definition::Phi(index) => (2, index as u64),
    };
    (index << 6) | (tag << 4) | register as u64
}

fn signed(bits: u64, width_bits: u32) -> i64 {
    let shift = 64 - width_bits;
    ((bits << shift) as i64) >> shift
}

fn keeps_upper(part: RegisterPart) -> bool {
    matches!(
        part,
        RegisterPart::Low8 | RegisterPart::High8 | RegisterPart::Low16
    )
}

fn pointer_part(part: RegisterPart) -> bool {
    matches!(part, RegisterPart::Low32 | RegisterPart::Full64)
}

/// One step of a pointer chain: the register the value came from and the
/// constant added on the way.
fn pointer_step(operation: &Operation, register: Gpr) -> Option<(Gpr, i64)> {
    match *operation {
        Operation::Update {
            destination: Location::Register { register: written },
            operator: operator @ (Alu::Add | Alu::Subtract),
            source: Value::Immediate { width, bits },
            ..
        } if written.parent == register && pointer_part(written.part) => {
            let delta = signed(bits, width.bits());
            Some((
                register,
                if operator == Alu::Add {
                    delta
                } else {
                    delta.wrapping_neg()
                },
            ))
        }
        Operation::Address {
            destination,
            address:
                Address {
                    width,
                    base: Some(base),
                    index: None,
                    displacement,
                    ..
                },
        } if destination.parent == register && pointer_part(destination.part) => {
            let bits = match width {
                AddressWidth::W32 => 32,
                AddressWidth::W64 => 64,
            };
            Some((base, signed(displacement, bits)))
        }
        Operation::Move {
            destination: Location::Register { register: written },
            source:
                Value::Read {
                    location: Location::Register { register: read },
                },
            extend: ir::Extend::None,
        } if written.parent == register
            && pointer_part(written.part)
            && read.part == written.part =>
        {
            Some((read.parent, 0))
        }
        _ => None,
    }
}

/// Whether `operation` sets all of `register` to a constant: an immediate, a
/// zeroing idiom, or an absolute or RIP-relative address.
fn constant_write(operation: &Operation, register: Gpr) -> bool {
    match *operation {
        Operation::Move {
            destination: Location::Register { register: written },
            source: Value::Immediate { .. },
            ..
        } => written.parent == register && pointer_part(written.part),
        Operation::Update {
            destination: Location::Register { register: written },
            operator: Alu::Xor | Alu::Subtract,
            source:
                Value::Read {
                    location: Location::Register { register: read },
                },
            ..
        } => written.parent == register && read == written && pointer_part(written.part),
        Operation::Address {
            destination,
            address:
                Address {
                    base: None,
                    index: None,
                    ..
                },
        } => destination.parent == register && pointer_part(destination.part),
        _ => false,
    }
}

/// How a traced register at one definition derives from other registers.
#[derive(Default)]
struct Step {
    follow: [Option<Gpr>; 3],
    load: Option<(Address, Width)>,
    transform: bool,
}

impl Step {
    fn of(operation: &Operation, register: Gpr) -> Self {
        let mut step = Self::default();
        match *operation {
            Operation::Move {
                destination: Location::Register { register: written },
                source,
                ..
            } if written.parent == register => {
                if keeps_upper(written.part) {
                    step.follow[0] = Some(register);
                }
                step.read(source, 1);
            }
            Operation::Update {
                destination: Location::Register { register: written },
                operator,
                source,
                ..
            } if written.parent == register => {
                step.transform = true;
                let clears = matches!(operator, Alu::Xor | Alu::Subtract)
                    && source
                        == Value::Read {
                            location: Location::Register { register: written },
                        };
                if !clears {
                    step.follow[0] = Some(register);
                    step.read(source, 1);
                }
            }
            Operation::Address {
                destination,
                address,
            } if destination.parent == register => {
                step.transform = true;
                if keeps_upper(destination.part) {
                    step.follow[0] = Some(register);
                }
                step.follow[1] = address.base;
                step.follow[2] = address.index;
            }
            Operation::Shift {
                destination: Location::Register { register: written },
                count,
                ..
            } if written.parent == register => {
                step.transform = true;
                step.follow[0] = Some(register);
                if count == ShiftCount::Cl {
                    step.follow[1] = Some(ShiftCount::REGISTER.parent);
                }
            }
            Operation::BitNot {
                destination: written,
                ..
            }
            | Operation::BitComplement {
                destination: written,
                ..
            } if written.parent == register => {
                step.transform = true;
                step.follow[0] = Some(register);
            }
            Operation::Multiply {
                destination,
                left,
                right,
            } if destination.parent == register => {
                step.transform = true;
                if keeps_upper(destination.part) {
                    step.follow[0] = Some(register);
                }
                step.read(left, 1);
                step.read(right, 2);
            }
            Operation::ConditionalMove {
                destination,
                source,
                ..
            } if destination.parent == register => {
                step.follow[0] = Some(register);
                step.read(Value::Read { location: source }, 1);
            }
            _ => {}
        }
        step
    }

    fn read(&mut self, value: Value, slot: usize) {
        match value {
            Value::Read {
                location: Location::Register { register },
            } => self.follow[slot] = Some(register.parent),
            Value::Read {
                location: Location::Memory { address, width },
            } => self.load = Some((address, width)),
            Value::Immediate { .. } => {}
        }
    }
}

#[derive(Clone, Copy)]
struct Load {
    at: usize,
    address: Address,
    width: Width,
}

struct Position {
    key: u64,
    register: Gpr,
    /// Constants added between this position and the start of the chain.
    offset: i64,
}

/// Versions of a pointer, walked back from a use through copies and constant
/// updates.
struct Chain {
    positions: Vec<Position>,
    /// The advance taken from position `k` to `k + 1`, when nonzero.
    steps: Vec<Option<(usize, Gpr, i64)>>,
    end: (Definition, Gpr),
}

impl Chain {
    fn contains(&self, key: u64) -> bool {
        self.positions.iter().any(|position| position.key == key)
    }

    /// The advances between the first two versions of one register whose
    /// values differ: the register is advanced in place along the chain.
    fn in_place_advances(&self) -> Option<Vec<(usize, Gpr, i64)>> {
        for later in 1..self.positions.len() {
            for earlier in 0..later {
                let (a, b) = (&self.positions[earlier], &self.positions[later]);
                if a.register == b.register && a.offset != b.offset {
                    return Some(
                        self.steps[earlier..later]
                            .iter()
                            .flatten()
                            .copied()
                            .collect(),
                    );
                }
            }
        }
        None
    }
}

struct Cycle {
    advances: Vec<(usize, Gpr, i64)>,
    loop_head: Option<usize>,
}

struct Dispatch {
    fetch: Load,
    pointer: Gpr,
    cycle: Cycle,
    /// Innermost first while building.
    tables: Vec<Load>,
}

struct SiteResult {
    at: usize,
    transfer_at: usize,
    transfer: Transfer,
    fetch: Fetch,
    advances: Vec<Advance>,
    tables: Vec<TableLoad>,
    transforms: Vec<Source>,
    fan_out: FanOut,
    /// A loop-carried advance or a fetch at a loop head.
    looped: bool,
}

impl SiteResult {
    fn signature(&self) -> (u8, u8, u8, u32) {
        let table = self.tables.first();
        (
            self.fetch.pointer as u8,
            table
                .and_then(|table| table.base)
                .map_or(u8::MAX, |base| base as u8),
            table.map_or(0, |table| table.scale),
            table.map_or(0, |table| table.width.bits()),
        )
    }

    fn central_evidence(&self) -> bool {
        self.looped
            || matches!(
                self.fan_out.basis,
                FanOutBasis::JumpTable | FanOutBasis::BoundsCheck
            )
            || self.tables.first().is_some_and(|table| table.relative)
    }
}

enum Outcome {
    Found(Box<SiteResult>),
    Rejected,
    Exhausted,
}

struct Bound {
    targets: u64,
    compare: usize,
    branch: usize,
}

/// Back-edge reachability for one function. Each search stamps what it
/// reaches with a fresh epoch in a buffer allocated once, so a search costs
/// the instructions it visits, not the function's length.
#[derive(Default)]
struct Reach {
    /// Reached from the synthetic hub, stamped [`HUB_EPOCH`]; shared by
    /// every site that leaves through the hub.
    hub_marks: Vec<u32>,
    hub_searched: bool,
    /// Reached from the successors of `last`, stamped `epoch`.
    marks: Vec<u32>,
    epoch: u32,
    last: Option<usize>,
    queue: VecDeque<usize>,
    work: usize,
    exhausted: bool,
}

const HUB_EPOCH: u32 = 1;

/// The instructions one search reached.
struct Reached<'r> {
    marks: &'r [u32],
    epoch: u32,
}

impl Reached<'_> {
    fn contains(&self, index: usize) -> bool {
        self.marks.get(index) == Some(&self.epoch)
    }
}

impl Reach {
    /// Instructions reachable from the successors of `at`.
    fn after(&mut self, graph: &Graph<'_>, at: usize) -> Option<Reached<'_>> {
        let successors = graph.layout.successors(at);
        let through_hub = graph.hub.is_some_and(|hub| successors == [hub].as_slice());
        if through_hub {
            if !self.hub_searched {
                self.search(graph, successors, true)?;
                self.hub_searched = true;
            }
            return Some(Reached {
                marks: &self.hub_marks,
                epoch: HUB_EPOCH,
            });
        }
        if self.last != Some(at) {
            self.last = None;
            if self.epoch == u32::MAX {
                self.marks.fill(0);
                self.epoch = 0;
            }
            self.epoch += 1;
            self.search(graph, successors, false)?;
            self.last = Some(at);
        }
        Some(Reached {
            marks: &self.marks,
            epoch: self.epoch,
        })
    }

    /// Stamps everything reachable from `starts`; `None` once the function's
    /// [`MAX_REACH_WORK`] is spent.
    fn search(&mut self, graph: &Graph<'_>, starts: &[usize], hub: bool) -> Option<()> {
        if self.exhausted {
            return None;
        }
        let len = graph.flow.instructions.len();
        let (marks, epoch) = if hub {
            (&mut self.hub_marks, HUB_EPOCH)
        } else {
            (&mut self.marks, self.epoch)
        };
        if marks.len() != len {
            marks.clear();
            marks.resize(len, 0);
        }
        self.queue.clear();
        for &start in starts {
            if marks[start] != epoch {
                marks[start] = epoch;
                self.queue.push_back(start);
            }
        }
        while let Some(at) = self.queue.pop_front() {
            self.work += 1;
            if self.work > MAX_REACH_WORK {
                self.exhausted = true;
                return None;
            }
            for &next in graph.layout.successors(at) {
                if marks[next] != epoch {
                    marks[next] = epoch;
                    self.queue.push_back(next);
                }
            }
        }
        Some(())
    }
}

struct Graph<'a> {
    original: &'a Function,
    flow: &'a Function,
    layout: &'a Layout<'a>,
    ssa: &'a Ssa,
    /// Original instruction count; later indices are synthetic.
    len: usize,
    hub: Option<usize>,
    /// Register versions a compare feeding a conditional branch reads, found
    /// in one pass over the function the first time a site needs them.
    compared: OnceCell<BTreeSet<u64>>,
}

impl Graph<'_> {
    fn source(&self, index: usize) -> Source {
        self.original.instructions[index].source
    }

    fn classify(&self, site: &Site, reach: &mut Reach) -> Outcome {
        let mut slice = Slice {
            graph: self,
            site: *site,
            reach,
            visited: BTreeSet::new(),
            transforms: BTreeSet::new(),
            remaining: MAX_SLICE_NODES,
            exhausted: false,
        };
        let found = match site.target {
            SiteTarget::Register(register) => slice.trace_register(site.at, register, 0),
            SiteTarget::Memory(address) => slice.trace_load(
                Load {
                    at: site.at,
                    address,
                    width: Width::W64,
                },
                0,
            ),
        };
        let Some(mut dispatch) = found else {
            return if slice.exhausted {
                Outcome::Exhausted
            } else {
                Outcome::Rejected
            };
        };
        dispatch.tables.reverse();
        let bound = self.bound(site.at, &slice.visited);
        let fan_out = self.fan_out(site, dispatch.fetch.width, bound.as_ref());
        if fan_out.targets < 2 {
            return Outcome::Rejected;
        }
        let looped = dispatch.cycle.loop_head.is_some()
            || matches!(
                self.ssa.register(dispatch.fetch.at, dispatch.pointer),
                Some(Definition::Phi(head)) if head < self.len
                    && self.layout.predecessors[head]
                        .iter()
                        .any(|&predecessor| predecessor < self.len && predecessor >= head)
            );
        let mut advances: Vec<Advance> = dispatch
            .cycle
            .advances
            .iter()
            .map(|&(at, register, delta)| Advance {
                source: self.source(at),
                register,
                delta,
            })
            .collect();
        advances.sort_by_key(|advance| advance.source.va);
        advances.dedup();
        Outcome::Found(Box::new(SiteResult {
            at: site.at,
            transfer_at: site.transfer_at,
            transfer: site.transfer,
            fetch: Fetch {
                source: self.source(dispatch.fetch.at),
                pointer: dispatch.pointer,
                width: dispatch.fetch.width,
            },
            advances,
            tables: dispatch
                .tables
                .iter()
                .map(|load| TableLoad {
                    source: self.source(load.at),
                    base: load.address.base,
                    index: load.address.index,
                    scale: load.address.scale,
                    width: load.width,
                    relative: load.width != Width::W64,
                })
                .collect(),
            transforms: slice
                .transforms
                .iter()
                .map(|&index| self.source(index))
                .collect(),
            fan_out,
            looped,
        }))
    }

    /// A version chain of `register` back from `start`. With `substitute`,
    /// reaching that hub phi continues with the given definition instead.
    fn chain(
        &self,
        start: Definition,
        register: Gpr,
        mut substitute: Option<(usize, Definition)>,
    ) -> Chain {
        let mut chain = Chain {
            positions: Vec::new(),
            steps: Vec::new(),
            end: (start, register),
        };
        let (mut definition, mut register) = (start, register);
        let mut offset = 0i64;
        for _ in 0..MAX_CHAIN_STEPS {
            let version = key(definition, register);
            if chain.contains(version) {
                break;
            }
            chain.positions.push(Position {
                key: version,
                register,
                offset,
            });
            chain.end = (definition, register);
            let next = match definition {
                Definition::Entry => None,
                Definition::Write(at) => {
                    match pointer_step(&self.flow.instructions[at].operation, register) {
                        Some((from, delta)) => {
                            offset = offset.wrapping_add(delta);
                            chain
                                .steps
                                .push((delta != 0).then_some((at, register, delta)));
                            self.ssa
                                .register(at, from)
                                .map(|definition| (definition, from))
                        }
                        None => None,
                    }
                }
                Definition::Phi(join) => match substitute {
                    Some((hub, value)) if hub == join => {
                        substitute = None;
                        chain.steps.push(None);
                        Some((value, register))
                    }
                    _ => match self.trivial_phi(join, register, substitute) {
                        Some((value, substituted)) => {
                            if substituted {
                                substitute = None;
                            }
                            chain.steps.push(None);
                            Some((value, register))
                        }
                        None => None,
                    },
                },
            };
            let Some(next) = next else {
                break;
            };
            (definition, register) = next;
        }
        chain
            .steps
            .truncate(chain.positions.len().saturating_sub(1));
        chain
    }

    /// The single definition a phi merges, ignoring itself. With
    /// `substitute`, an operand that is that hub phi counts as the given
    /// definition, as it does in [`Graph::chain`], so a join of case bodies
    /// (which leave the hub) and a default edge (which bypasses it) can still
    /// be trivial. The flag says whether the substitution was used.
    fn trivial_phi(
        &self,
        join: usize,
        register: Gpr,
        substitute: Option<(usize, Definition)>,
    ) -> Option<(Definition, bool)> {
        let predecessors = &self.layout.predecessors[join];
        if predecessors.len() > MAX_PHI_OPERANDS {
            return None;
        }
        let mut value = (self.flow.instructions[join].source.va == self.flow.entry_va)
            .then_some(Definition::Entry);
        let mut substituted = false;
        for &predecessor in predecessors {
            let Some(mut operand) = self.ssa.register_after(predecessor, register) else {
                continue;
            };
            if let Some((hub, definition)) = substitute
                && operand == Definition::Phi(hub)
            {
                operand = definition;
                substituted = true;
            }
            if operand == Definition::Phi(join) {
                continue;
            }
            match value {
                None => value = Some(operand),
                Some(seen) if seen == operand => {}
                Some(_) => return None,
            }
        }
        value.map(|value| (value, substituted))
    }

    /// Whether `load` reads a jump table indexed by a loop counter rather
    /// than fetching through `pointer`, as `for (i = 0; i < n; i++)
    /// switch (i)` compiles. All three properties of such a switch must hold:
    /// - **A fixed table.** The address part beside `pointer` is a constant: a
    ///   register holding an absolute or RIP-relative address, or the
    ///   displacement of a base-less scaled index.
    /// - **A counter.** Every value `pointer` can hold derives from a constant
    ///   or the entry state through copies and constant advances, so no load
    ///   (a VIP read from a context or the stack) feeds it.
    /// - **A bound.** A compare of one of the counter's versions feeds a
    ///   conditional branch: the loop exit or a bounds check.
    ///
    /// Direct-threaded code lacks at least one: its program is data reached
    /// through a pointer, or its VIP is loaded, and nothing compares the VIP,
    /// because the bytecode decides when to leave. A pointer that is the
    /// whole address (`[rsi]`, `[rsi+8]`) indexes no table.
    fn counter_switch(&self, load: Load, pointer: Gpr) -> bool {
        let address = load.address;
        // `pointer` is the load's base or its index.
        let table = match (address.base, address.index) {
            (Some(base), Some(index)) if base == index => return false,
            (Some(base), Some(index)) => Some(if index == pointer { base } else { index }),
            (None, Some(_)) => None,
            _ => return false,
        };
        if table.is_some_and(|table| self.versions(load.at, table, false).is_none()) {
            return false;
        }
        let Some(counter) = self.versions(load.at, pointer, true) else {
            return false;
        };
        let compared = self.compared();
        counter.iter().any(|version| compared.contains(version))
    }

    /// The register versions behind `register` as read at `at`, when each is
    /// a constant write, a copy or constant advance of another, or a phi of
    /// them; with `entry`, the entry state also counts as an input. `None`
    /// when anything else feeds it (a load, arithmetic on another register,
    /// an opaque call) or past [`MAX_COUNTER_VERSIONS`].
    fn versions(&self, at: usize, register: Gpr, entry: bool) -> Option<BTreeSet<u64>> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![(self.ssa.register(at, register)?, register)];
        while let Some((definition, register)) = stack.pop() {
            if !seen.insert(key(definition, register)) {
                continue;
            }
            if seen.len() > MAX_COUNTER_VERSIONS {
                return None;
            }
            match definition {
                Definition::Entry if entry => {}
                Definition::Entry => return None,
                Definition::Phi(join) => {
                    let predecessors = &self.layout.predecessors[join];
                    if predecessors.len() > MAX_PHI_OPERANDS {
                        return None;
                    }
                    if self.flow.instructions[join].source.va == self.flow.entry_va {
                        stack.push((Definition::Entry, register));
                    }
                    for &predecessor in predecessors {
                        // The pre-entry's edge into the hub only makes orphan
                        // blocks reachable; it carries no value of its own.
                        if join >= self.len && predecessor >= self.len {
                            continue;
                        }
                        if let Some(operand) = self.ssa.register_after(predecessor, register) {
                            stack.push((operand, register));
                        }
                    }
                }
                Definition::Write(write) => {
                    let operation = &self.flow.instructions[write].operation;
                    if constant_write(operation, register) {
                        continue;
                    }
                    let (from, _) = pointer_step(operation, register)?;
                    stack.push((self.ssa.register(write, from)?, from));
                }
            }
        }
        Some(seen)
    }

    /// Register versions that a compare (`cmp`) feeding a conditional branch
    /// reads, from one pass over the function's original instructions.
    fn compared(&self) -> &BTreeSet<u64> {
        self.compared.get_or_init(|| {
            let mut compared = BTreeSet::new();
            for branch in 0..self.len {
                if !matches!(
                    self.flow.instructions[branch].operation,
                    Operation::Branch { .. }
                ) {
                    continue;
                }
                let Some(Definition::Write(compare)) = self.ssa.flags(branch) else {
                    continue;
                };
                let Operation::Compare {
                    left,
                    operator: Alu::Subtract,
                    right,
                    ..
                } = self.flow.instructions[compare].operation
                else {
                    continue;
                };
                for value in [left, right] {
                    if let Value::Read {
                        location: Location::Register { register },
                    } = value
                        && let Some(version) = self.ssa.register(compare, register.parent)
                    {
                        compared.insert(key(version, register.parent));
                    }
                }
            }
            compared
        })
    }

    /// A compare and unsigned branch on a traced selector version that guard
    /// the transfer along its unique-predecessor path.
    fn bound(&self, at: usize, visited: &BTreeSet<u64>) -> Option<Bound> {
        let mut here = at;
        for _ in 0..MAX_BOUND_STEPS {
            let &[branch] = self.layout.predecessors[here].as_slice() else {
                return None;
            };
            if branch >= self.len {
                return None;
            }
            if let Operation::Branch {
                condition,
                target_va,
                fallthrough_va,
            } = self.flow.instructions[branch].operation
            {
                let va = self.flow.instructions[here].source.va;
                let guarded = match condition {
                    Condition::Above | Condition::AboveOrEqual => {
                        fallthrough_va == va && target_va != va
                    }
                    Condition::BelowOrEqual | Condition::Below => {
                        target_va == va && fallthrough_va != va
                    }
                    _ => false,
                };
                if guarded && let Some(bound) = self.compare(branch, condition, visited) {
                    return Some(bound);
                }
            }
            here = branch;
        }
        None
    }

    fn compare(
        &self,
        branch: usize,
        condition: Condition,
        visited: &BTreeSet<u64>,
    ) -> Option<Bound> {
        let Some(Definition::Write(compare)) = self.ssa.flags(branch) else {
            return None;
        };
        let Operation::Compare {
            left:
                Value::Read {
                    location: Location::Register { register },
                },
            operator: Alu::Subtract,
            right: Value::Immediate { bits, .. },
            ..
        } = self.flow.instructions[compare].operation
        else {
            return None;
        };
        let selector = self.ssa.register(compare, register.parent)?;
        if !visited.contains(&key(selector, register.parent)) {
            return None;
        }
        let limit = bits & register.part.width().mask();
        let targets = match condition {
            Condition::Above | Condition::BelowOrEqual => limit.saturating_add(1),
            _ => limit,
        };
        Some(Bound {
            targets,
            compare,
            branch,
        })
    }

    fn fan_out(&self, site: &Site, width: Width, bound: Option<&Bound>) -> FanOut {
        let clamp = |targets: u64| u32::try_from(targets.min(u64::from(MAX_FAN_OUT))).unwrap_or(0);
        if let Some(table) = self.original.jump_table(self.source(site.transfer_at).va) {
            let targets: BTreeSet<u64> = table.cases.iter().map(|case| case.target_va).collect();
            return FanOut {
                targets: clamp(targets.len() as u64),
                basis: FanOutBasis::JumpTable,
                sources: Vec::new(),
            };
        }
        let values = match width {
            Width::W8 => 1 << 8,
            Width::W16 => 1 << 16,
            Width::W32 | Width::W64 => u64::from(MAX_FAN_OUT),
        };
        match bound {
            Some(bound) => FanOut {
                targets: clamp(bound.targets.min(values)),
                basis: FanOutBasis::BoundsCheck,
                sources: vec![self.source(bound.compare), self.source(bound.branch)],
            },
            None => FanOut {
                targets: clamp(values),
                basis: FanOutBasis::IndexWidth,
                sources: Vec::new(),
            },
        }
    }

    fn context_save(&self) -> Option<ContextSave> {
        let mut index = self
            .layout
            .index(self.original.entry_va)
            .filter(|&index| index < self.len)?;
        let mut pushed = [false; 16];
        let mut stores: BTreeMap<u8, ([bool; 16], Vec<Source>)> = BTreeMap::new();
        let mut flags = false;
        let mut sources = Vec::new();
        let mut seen = BTreeSet::new();
        // Until RSP first moves, [rsp+8, rsp+40) is the caller's home space,
        // where prologues spill arguments and save nonvolatile registers.
        let mut entry_rsp = true;
        for _ in 0..MAX_CONTEXT_SCAN {
            if !seen.insert(index) {
                break;
            }
            let instruction = &self.original.instructions[index];
            let home_space = |base: Gpr, displacement: u64| {
                entry_rsp && base == Gpr::Rsp && (8..=32).contains(&displacement)
            };
            match &instruction.operation {
                Operation::Push { source } if source.parent != Gpr::Rsp => {
                    pushed[source.parent as usize] = true;
                    sources.push(instruction.source);
                }
                Operation::Unknown { mnemonic, .. }
                    if matches!(mnemonic.as_str(), "pushfq" | "pushf" | "pushfd") =>
                {
                    flags = true;
                    sources.push(instruction.source);
                }
                Operation::Move {
                    destination:
                        Location::Memory {
                            address:
                                Address {
                                    base: Some(base),
                                    displacement,
                                    ..
                                },
                            ..
                        },
                    source:
                        Value::Read {
                            location: Location::Register { register },
                        },
                    ..
                } if register.part == RegisterPart::Full64
                    && register.parent != Gpr::Rsp
                    && !home_space(*base, *displacement) =>
                {
                    let (saved, cited) = stores.entry(*base as u8).or_default();
                    saved[register.parent as usize] = true;
                    cited.push(instruction.source);
                }
                _ => {}
            }
            entry_rsp &= !match &instruction.operation {
                Operation::Push { .. } | Operation::Pop { .. } | Operation::Unknown { .. } => true,
                operation => written_register(operation, Gpr::Rsp).is_some(),
            };
            let next = match self.flow.instructions[index].operation {
                Operation::Jump {
                    target: Target::Direct { va },
                } => self.layout.index(va),
                _ if self.layout.falls_through(index) => Some(index + 1),
                _ => None,
            };
            match next {
                Some(next) if next < self.len => index = next,
                _ => break,
            }
        }
        let mut saved = pushed;
        if let Some((stored, cited)) = stores
            .into_values()
            .max_by_key(|(stored, _)| stored.iter().filter(|&&bit| bit).count())
        {
            for (bit, stored) in saved.iter_mut().zip(stored) {
                *bit |= stored;
            }
            sources.extend(cited);
        }
        let registers: Vec<Gpr> = GPRS
            .into_iter()
            .filter(|&register| saved[register as usize])
            .collect();
        sources.sort_by_key(|source| source.va);
        sources.dedup();
        (registers.len() >= CONTEXT_SAVE_MIN_REGISTERS || flags).then_some(ContextSave {
            registers,
            flags,
            sources,
        })
    }

    /// Original instructions reached from the entry without the hub.
    fn reached_from_entry(&self, cancel: Cancellation<'_>) -> Result<Vec<bool>, Cancelled> {
        let mut seen = vec![false; self.len];
        let Some(entry) = self
            .layout
            .index(self.original.entry_va)
            .filter(|&index| index < self.len)
        else {
            return Ok(seen);
        };
        seen[entry] = true;
        let mut queue = VecDeque::from([entry]);
        let mut visits = 0usize;
        while let Some(at) = queue.pop_front() {
            visits += 1;
            if visits.is_multiple_of(CANCEL_INTERVAL) {
                cancel.check()?;
            }
            for &next in self.layout.successors(at) {
                if next < self.len && !seen[next] {
                    seen[next] = true;
                    queue.push_back(next);
                }
            }
        }
        Ok(seen)
    }
}

/// The bounded backward trace for one dispatch site.
struct Slice<'g, 'a> {
    graph: &'g Graph<'a>,
    site: Site,
    reach: &'g mut Reach,
    /// Register versions visited, for the bounds check.
    visited: BTreeSet<u64>,
    transforms: BTreeSet<usize>,
    remaining: usize,
    exhausted: bool,
}

impl Slice<'_, '_> {
    /// Loads the value of `register` before `at` derives from, through copies
    /// and arithmetic, in discovery order.
    fn loads(&mut self, at: usize, register: Gpr) -> Vec<Load> {
        let graph = self.graph;
        let mut found = Vec::new();
        let Some(start) = graph.ssa.register(at, register) else {
            return found;
        };
        let mut stack = vec![(start, register)];
        while let Some((definition, register)) = stack.pop() {
            if !self.visited.insert(key(definition, register)) {
                continue;
            }
            if self.remaining == 0 {
                self.exhausted = true;
                break;
            }
            self.remaining -= 1;
            match definition {
                Definition::Entry => {}
                // The hub's merged state is an input, like the entry.
                Definition::Phi(join) if join >= graph.len => {}
                Definition::Phi(join) => {
                    let predecessors = &graph.layout.predecessors[join];
                    if predecessors.len() > MAX_PHI_OPERANDS {
                        self.exhausted = true;
                        continue;
                    }
                    for &predecessor in predecessors.iter().rev() {
                        if let Some(operand) = graph.ssa.register_after(predecessor, register) {
                            stack.push((operand, register));
                        }
                    }
                }
                Definition::Write(at) => {
                    let step = Step::of(&graph.flow.instructions[at].operation, register);
                    if step.transform {
                        self.transforms.insert(at);
                    }
                    if let Some((address, width)) = step.load {
                        found.push(Load { at, address, width });
                    }
                    for read in step.follow.into_iter().flatten().rev() {
                        if let Some(operand) = graph.ssa.register(at, read) {
                            stack.push((operand, read));
                        }
                    }
                }
            }
        }
        found
    }

    fn trace_register(&mut self, at: usize, register: Gpr, depth: usize) -> Option<Dispatch> {
        for load in self.loads(at, register) {
            if let Some(found) = self.trace_load(load, depth) {
                return Some(found);
            }
        }
        None
    }

    /// The load is the fetch, or a table indexed by a value that leads to one.
    fn trace_load(&mut self, load: Load, depth: usize) -> Option<Dispatch> {
        if let Some((pointer, cycle)) = self.fetch(load, depth == 0) {
            return Some(Dispatch {
                fetch: load,
                pointer,
                cycle,
                tables: Vec::new(),
            });
        }
        if depth >= MAX_TABLE_DEPTH {
            return None;
        }
        for selector in [load.address.index, load.address.base]
            .into_iter()
            .flatten()
            .filter(|&register| register != Gpr::Rsp)
        {
            if let Some(mut found) = self.trace_register(load.at, selector, depth + 1) {
                found.tables.push(load);
                return Some(found);
            }
        }
        None
    }

    /// The register `load` reads through that is advanced on every path back
    /// to the transfer. When the loaded value is itself the next target
    /// (`chained`, no table load follows), a load that is a jump-table switch
    /// on a loop counter ([`Graph::counter_switch`]) is no fetch.
    fn fetch(&mut self, load: Load, chained: bool) -> Option<(Gpr, Cycle)> {
        let address = load.address;
        for pointer in [address.base, address.index]
            .into_iter()
            .flatten()
            .filter(|&register| register != Gpr::Rsp)
        {
            let Some(cycle) = self.cycle(load.at, pointer) else {
                continue;
            };
            if chained && self.graph.counter_switch(load, pointer) {
                continue;
            }
            return Some((pointer, cycle));
        }
        None
    }

    /// Whether `pointer`, as read at `fetch_at`, is advanced on every path back
    /// to the transfer.
    fn cycle(&mut self, fetch_at: usize, pointer: Gpr) -> Option<Cycle> {
        let graph = self.graph;
        let fetched = key(graph.ssa.register(fetch_at, pointer)?, pointer);
        let at_transfer = graph.ssa.register(self.site.at, pointer)?;
        let chain = graph.chain(at_transfer, pointer, None);
        if !chain.contains(fetched) {
            return None;
        }
        if let Some(advances) = chain.in_place_advances() {
            return Some(Cycle {
                advances,
                loop_head: None,
            });
        }
        // The fetch reads a loop-head version: every back edge from the
        // transfer to that head must advance it.
        let (Definition::Phi(head), register) = chain.end else {
            return None;
        };
        let predecessors = &graph.layout.predecessors[head];
        if head >= graph.len || predecessors.len() > MAX_PHI_OPERANDS {
            return None;
        }
        let substitute = match graph.hub {
            Some(hub) => graph
                .ssa
                .register_after(self.site.transfer_at, register)
                .map(|definition| (hub, definition)),
            None => None,
        };
        let reachable = self.reach.after(graph, self.site.transfer_at)?;
        let mut advances = Vec::new();
        let mut edges = 0usize;
        for &predecessor in predecessors {
            if predecessor >= graph.len || !reachable.contains(predecessor) {
                continue;
            }
            edges += 1;
            let operand = graph.ssa.register_after(predecessor, register)?;
            let back = graph.chain(operand, register, substitute);
            if back.end != chain.end {
                return None;
            }
            advances.extend(back.in_place_advances()?);
        }
        (edges > 0).then_some(Cycle {
            advances,
            loop_head: Some(head),
        })
    }
}

fn fan_out_points(targets: u32) -> u32 {
    let bits = u32::BITS - targets.saturating_sub(1).leading_zeros();
    (bits * 10).min(MAX_FAN_OUT_POINTS)
}

fn context_points(save: &ContextSave) -> u32 {
    let registers = u32::try_from(save.registers.len()).unwrap_or(u32::MAX);
    40u32
        .saturating_add(registers.saturating_mul(4))
        .saturating_add(if save.flags { 20 } else { 0 })
        .min(MAX_CONTEXT_POINTS)
}

fn group(
    original: &Function,
    results: Vec<SiteResult>,
    context: Option<ContextSave>,
    primary: &[bool],
) -> Vec<VmCandidate> {
    let mut groups: BTreeMap<(u8, u8, u8, u32), Vec<SiteResult>> = BTreeMap::new();
    for result in results {
        groups.entry(result.signature()).or_default().push(result);
    }
    groups
        .into_values()
        .map(|mut sites| {
            sites.sort_by_key(|site| site.at);
            let lead = sites
                .iter()
                .position(|site| primary.get(site.at).copied().unwrap_or(false))
                .unwrap_or(0);
            candidate(original, &sites, lead, context.as_ref())
        })
        .collect()
}

fn candidate(
    original: &Function,
    sites: &[SiteResult],
    lead: usize,
    context: Option<&ContextSave>,
) -> VmCandidate {
    let site = &sites[lead];
    let form = if site.tables.is_empty() {
        DispatchForm::Chained
    } else if sites.len() >= 2 || !site.central_evidence() {
        DispatchForm::Threaded
    } else {
        DispatchForm::CentralSwitch
    };
    let extra_sites = u32::try_from(sites.len() - 1).unwrap_or(u32::MAX);
    let score_parts = Score {
        cycle: CYCLE_POINTS,
        fan_out: fan_out_points(site.fan_out.targets),
        context_save: context.map_or(0, context_points),
        replication: extra_sites.saturating_mul(15).min(MAX_REPLICATION_POINTS),
    };
    let source = |index: usize| original.instructions[index].source;
    let mut site_sources: Vec<Source> = sites.iter().map(|site| source(site.at)).collect();
    site_sources.dedup();
    let mut evidence: Vec<Source> = Vec::new();
    for site in sites {
        evidence.push(source(site.at));
        evidence.push(source(site.transfer_at));
        evidence.push(site.fetch.source);
        evidence.extend(site.advances.iter().map(|advance| advance.source));
        evidence.extend(site.tables.iter().map(|table| table.source));
        evidence.extend(site.transforms.iter().copied());
        evidence.extend(site.fan_out.sources.iter().copied());
    }
    if let Some(context) = context {
        evidence.extend(context.sources.iter().copied());
    }
    evidence.sort_by_key(|source| source.va);
    evidence.dedup();
    VmCandidate {
        kind: CandidateKind::Interpreter,
        entry_va: original.entry_va,
        dispatcher_va: source(site.at).va,
        form,
        score: score_parts.total(),
        score_parts,
        transfer: site.transfer,
        fetch: site.fetch.clone(),
        advances: site.advances.clone(),
        tables: site.tables.clone(),
        transforms: site.transforms.clone(),
        fan_out: site.fan_out.clone(),
        sites: site_sources,
        context_save: context.cloned(),
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switches::{Case, Encoding, JumpTable};
    use crate::test_mutations as mutations;

    const NEVER: Cancellation<'static> = Cancellation::NEVER;
    const BASE: u64 = 0x1_4000_1000;

    /// Pushes of every GPR but RSP.
    const PUSH_ALL: [&[u8]; 15] = [
        &[0x50],
        &[0x51],
        &[0x52],
        &[0x53],
        &[0x55],
        &[0x56],
        &[0x57],
        &[0x41, 0x50],
        &[0x41, 0x51],
        &[0x41, 0x52],
        &[0x41, 0x53],
        &[0x41, 0x54],
        &[0x41, 0x55],
        &[0x41, 0x56],
        &[0x41, 0x57],
    ];
    const POP_ALL_BUT_RAX: [&[u8]; 14] = [
        &[0x41, 0x5f],
        &[0x41, 0x5e],
        &[0x41, 0x5d],
        &[0x41, 0x5c],
        &[0x41, 0x5b],
        &[0x41, 0x5a],
        &[0x41, 0x59],
        &[0x41, 0x58],
        &[0x5f],
        &[0x5e],
        &[0x5d],
        &[0x5b],
        &[0x5a],
        &[0x59],
    ];
    const PUSHFQ: &[u8] = &[0x9c];
    const POPFQ: &[u8] = &[0x9d];
    const RET: &[u8] = &[0xc3];
    const JMP_REL8: &[u8] = &[0xeb];
    const MOV_RSI_RCX: &[u8] = &[0x48, 0x89, 0xce];
    const MOVZX_EAX_BYTE_RSI: &[u8] = &[0x0f, 0xb6, 0x06];
    const MOVZX_ECX_BYTE_RSI: &[u8] = &[0x0f, 0xb6, 0x0e];
    const INC_RSI: &[u8] = &[0x48, 0xff, 0xc6];
    const LEA_RBX_RIP: &[u8] = &[0x48, 0x8d, 0x1d];
    const LEA_R8_RIP: &[u8] = &[0x4c, 0x8d, 0x05];
    const JMP_RBX_RAX_8: &[u8] = &[0xff, 0x24, 0xc3];

    #[derive(Clone, Copy)]
    enum Fix {
        Rel8,
        Rel32,
        Abs64,
        /// `target - table`, as an MSVC relative jump-table entry.
        Offset32(&'static str),
    }

    /// Hand encodings with label fixups. Every rel8/rel32 field is the last
    /// field of its instruction.
    #[derive(Default)]
    struct Asm {
        bytes: Vec<u8>,
        labels: BTreeMap<&'static str, usize>,
        fixups: Vec<(usize, Fix, &'static str)>,
    }

    impl Asm {
        fn label(&mut self, name: &'static str) -> &mut Self {
            assert!(
                self.labels.insert(name, self.bytes.len()).is_none(),
                "duplicate label {name}"
            );
            self
        }

        fn raw(&mut self, bytes: &[u8]) -> &mut Self {
            self.bytes.extend_from_slice(bytes);
            self
        }

        fn fix(
            &mut self,
            opcode: &[u8],
            kind: Fix,
            target: &'static str,
            size: usize,
        ) -> &mut Self {
            self.raw(opcode);
            self.fixups.push((self.bytes.len(), kind, target));
            self.bytes.resize(self.bytes.len() + size, 0);
            self
        }

        fn rel8(&mut self, opcode: &[u8], target: &'static str) -> &mut Self {
            self.fix(opcode, Fix::Rel8, target, 1)
        }

        fn rel32(&mut self, opcode: &[u8], target: &'static str) -> &mut Self {
            self.fix(opcode, Fix::Rel32, target, 4)
        }

        fn abs64(&mut self, target: &'static str) -> &mut Self {
            self.fix(&[], Fix::Abs64, target, 8)
        }

        fn offset32(&mut self, table: &'static str, target: &'static str) -> &mut Self {
            self.fix(&[], Fix::Offset32(table), target, 4)
        }

        fn align(&mut self, alignment: usize) -> &mut Self {
            while !self.bytes.len().is_multiple_of(alignment) {
                self.bytes.push(0xcc);
            }
            self
        }

        fn finish(&self) -> Program {
            let mut bytes = self.bytes.clone();
            for &(at, kind, target) in &self.fixups {
                let target = self.labels[target] as i64;
                let field = at as i64;
                match kind {
                    Fix::Rel8 => {
                        bytes[at] = i8::try_from(target - field - 1).expect("rel8 range") as u8
                    }
                    Fix::Rel32 => bytes[at..at + 4]
                        .copy_from_slice(&i32::try_from(target - field - 4).unwrap().to_le_bytes()),
                    Fix::Abs64 => {
                        bytes[at..at + 8].copy_from_slice(&(BASE + target as u64).to_le_bytes())
                    }
                    Fix::Offset32(table) => bytes[at..at + 4].copy_from_slice(
                        &i32::try_from(target - self.labels[table] as i64)
                            .unwrap()
                            .to_le_bytes(),
                    ),
                }
            }
            Program {
                bytes,
                labels: self.labels.clone(),
            }
        }
    }

    struct Program {
        bytes: Vec<u8>,
        labels: BTreeMap<&'static str, usize>,
    }

    impl Program {
        fn va(&self, label: &str) -> u64 {
            BASE + self.labels[label] as u64
        }

        fn vas(&self, labels: &[&str]) -> Vec<u64> {
            labels.iter().map(|label| self.va(label)).collect()
        }
    }

    /// Opcode fetch, advance, and `jmp [rbx+rax*8]`.
    fn threaded_tail(asm: &mut Asm, fetch: &'static str, jump: &'static str) {
        asm.label(fetch)
            .raw(MOVZX_EAX_BYTE_RSI)
            .raw(INC_RSI)
            .label(jump)
            .raw(JMP_RBX_RAX_8);
    }

    /// A threaded stack VM: context save, VIP = RCX, VSP = RDX, a table of
    /// three handlers, each ending in its own dispatch.
    fn threaded_vm() -> Program {
        let mut asm = Asm::default();
        asm.label("entry").raw(PUSHFQ);
        for push in PUSH_ALL {
            asm.raw(push);
        }
        asm.raw(MOV_RSI_RCX)
            .raw(&[0x48, 0x89, 0xd5]) // mov rbp, rdx
            .rel32(LEA_RBX_RIP, "table");
        threaded_tail(&mut asm, "fetch", "jump");
        asm.label("h_push")
            .raw(MOVZX_ECX_BYTE_RSI)
            .raw(INC_RSI)
            .raw(&[0x48, 0x83, 0xed, 0x08]) // sub rbp, 8
            .raw(&[0x48, 0x89, 0x4d, 0x00]); // mov [rbp], rcx
        threaded_tail(&mut asm, "h_push_fetch", "h_push_jump");
        asm.label("h_add")
            .raw(&[0x48, 0x8b, 0x45, 0x00]) // mov rax, [rbp]
            .raw(&[0x48, 0x01, 0x45, 0x08]) // add [rbp+8], rax
            .raw(&[0x48, 0x83, 0xc5, 0x08]); // add rbp, 8
        threaded_tail(&mut asm, "h_add_fetch", "h_add_jump");
        asm.label("h_exit").raw(&[0x48, 0x8b, 0x45, 0x00]);
        for pop in POP_ALL_BUT_RAX {
            asm.raw(pop);
        }
        asm.raw(&[0x48, 0x83, 0xc4, 0x08]) // add rsp, 8
            .raw(POPFQ)
            .raw(RET)
            .align(8)
            .label("table")
            .abs64("h_push")
            .abs64("h_add")
            .abs64("h_exit");
        asm.finish()
    }

    const THREADED_HANDLERS: [&str; 3] = ["h_push", "h_add", "h_exit"];

    /// `switch (code[pc++])` over a register file, as MSVC emits it: a
    /// bounds check, a relative jump table, and cases that loop back.
    fn central_vm() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x53]) // push rbx
            .raw(&[0x56]) // push rsi
            .raw(MOV_RSI_RCX)
            .raw(&[0x31, 0xc0]) // xor eax, eax
            .label("head")
            .raw(MOVZX_ECX_BYTE_RSI)
            .label("advance")
            .raw(INC_RSI)
            .label("compare")
            .raw(&[0x83, 0xf9, 0x03]) // cmp ecx, 3
            .label("guard")
            .rel32(&[0x0f, 0x87], "halt") // ja halt
            .rel32(LEA_R8_RIP, "table")
            .label("load")
            .raw(&[0x49, 0x63, 0x0c, 0x88]) // movsxd rcx, dword [r8+rcx*4]
            .raw(&[0x4c, 0x01, 0xc1]) // add rcx, r8
            .label("jump")
            .raw(&[0xff, 0xe1]); // jmp rcx
        for (label, operation) in [
            ("op_add", [0x48, 0x03, 0x04, 0xca]),  // add rax, [rdx+rcx*8]
            ("op_sub", [0x48, 0x2b, 0x04, 0xca]),  // sub rax, [rdx+rcx*8]
            ("op_load", [0x48, 0x8b, 0x04, 0xca]), // mov rax, [rdx+rcx*8]
        ] {
            asm.label(label)
                .raw(MOVZX_ECX_BYTE_RSI)
                .raw(INC_RSI)
                .raw(&operation)
                .rel8(JMP_REL8, "head");
        }
        asm.label("halt")
            .raw(&[0x5e, 0x5b]) // pop rsi; pop rbx
            .raw(RET)
            .align(4)
            .label("table");
        for target in ["op_add", "op_sub", "op_load", "halt"] {
            asm.offset32("table", target);
        }
        asm.finish()
    }

    const CENTRAL_CASES: [&str; 3] = ["op_add", "op_sub", "op_load"];

    /// `switch (code[pc])` with the advance inside each case. Without
    /// `advance_nop`, the `nop` case loops back without advancing.
    fn latch_vm(advance_nop: bool) -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x56]) // push rsi
            .raw(MOV_RSI_RCX)
            .raw(&[0x31, 0xc0]) // xor eax, eax
            .label("head")
            .raw(MOVZX_ECX_BYTE_RSI)
            .raw(&[0x83, 0xf9, 0x02]) // cmp ecx, 2
            .rel8(&[0x77], "done") // ja done
            .rel32(LEA_R8_RIP, "table")
            .raw(&[0x49, 0x63, 0x0c, 0x88]) // movsxd rcx, dword [r8+rcx*4]
            .raw(&[0x4c, 0x01, 0xc1]) // add rcx, r8
            .label("jump")
            .raw(&[0xff, 0xe1]); // jmp rcx
        for (label, operation) in [
            ("op_add", [0x4a, 0x03, 0x04, 0xca]), // add rax, [rdx+r9*8]
            ("op_sub", [0x4a, 0x2b, 0x04, 0xca]), // sub rax, [rdx+r9*8]
        ] {
            asm.label(label)
                .raw(&[0x44, 0x0f, 0xb6, 0x4e, 0x01]) // movzx r9d, byte [rsi+1]
                .raw(&operation)
                .label(if label == "op_add" {
                    "op_add_advance"
                } else {
                    "op_sub_advance"
                })
                .raw(&[0x48, 0x83, 0xc6, 0x02]) // add rsi, 2
                .rel8(JMP_REL8, "head");
        }
        asm.label("op_nop")
            .label("op_nop_advance")
            .raw(if advance_nop {
                INC_RSI
            } else {
                &[0x0f, 0x1f, 0x00] // nop dword [rax]
            })
            .rel8(JMP_REL8, "head")
            .label("done")
            .raw(&[0x5e]) // pop rsi
            .raw(RET)
            .align(4)
            .label("table");
        for target in ["op_add", "op_sub", "op_nop"] {
            asm.offset32("table", target);
        }
        asm.finish()
    }

    const LATCH_CASES: [&str; 3] = ["op_add", "op_sub", "op_nop"];

    /// A 16-bit keyed opcode, a handler-table load, and `push rax; ret`.
    fn push_ret_vm(advance: bool) -> Program {
        let mut asm = Asm::default();
        asm.label("entry").raw(PUSHFQ);
        for push in PUSH_ALL {
            asm.raw(push);
        }
        asm.raw(MOV_RSI_RCX)
            .raw(&[0x48, 0x89, 0xd7]) // mov rdi, rdx
            .label("fetch")
            .raw(&[0x0f, 0xb7, 0x06]); // movzx eax, word [rsi]
        if advance {
            asm.label("advance").raw(&[0x48, 0x83, 0xc6, 0x02]); // add rsi, 2
        }
        asm.label("key")
            .raw(&[0x35, 0x5a, 0x5a, 0x00, 0x00]) // xor eax, 5a5ah
            .label("load")
            .raw(&[0x48, 0x8b, 0x04, 0xc7]) // mov rax, [rdi+rax*8]
            .label("push")
            .raw(&[0x50]) // push rax
            .label("ret")
            .raw(RET);
        asm.finish()
    }

    /// The fetched dword is the next handler's offset from RBX.
    fn chained_vm() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x53, 0x56]) // push rbx; push rsi
            .raw(MOV_RSI_RCX)
            .raw(&[0x48, 0x89, 0xd3]) // mov rbx, rdx
            .label("fetch")
            .raw(&[0x8b, 0x06]) // mov eax, [rsi]
            .label("advance")
            .raw(&[0x48, 0x83, 0xc6, 0x04]) // add rsi, 4
            .raw(&[0x48, 0x01, 0xd8]) // add rax, rbx
            .label("jump")
            .raw(&[0xff, 0xe0]); // jmp rax
        asm.finish()
    }

    /// A `switch (*p++)` character-class counter: a legitimate interpreter.
    fn tokenizer() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x0f, 0xb6, 0x01]) // movzx eax, byte [rcx]
            .raw(&[0x48, 0xff, 0xc1]) // inc rcx
            .raw(&[0x83, 0xf8, 0x03]) // cmp eax, 3
            .rel8(&[0x77], "other") // ja other
            .rel32(LEA_R8_RIP, "table")
            .raw(&[0x49, 0x63, 0x04, 0x80]) // movsxd rax, dword [r8+rax*4]
            .raw(&[0x4c, 0x01, 0xc0]) // add rax, r8
            .label("jump")
            .raw(&[0xff, 0xe0]) // jmp rax
            .label("t_end")
            .raw(RET);
        for (label, counter) in [
            ("t_space", &[0x48, 0xff, 0x02][..]),   // inc qword [rdx]
            ("t_digit", &[0x48, 0xff, 0x42, 0x08]), // inc qword [rdx+8]
            ("t_alpha", &[0x48, 0xff, 0x42, 0x10]), // inc qword [rdx+16]
            ("other", &[0x48, 0xff, 0x42, 0x18]),   // inc qword [rdx+24]
        ] {
            asm.label(label).raw(counter).rel8(JMP_REL8, "entry");
        }
        asm.align(4).label("table");
        for target in ["t_end", "t_space", "t_digit", "t_alpha"] {
            asm.offset32("table", target);
        }
        asm.finish()
    }

    const TOKENIZER_CASES: [&str; 4] = ["t_end", "t_space", "t_digit", "t_alpha"];

    /// `ir_loop_switch.asm`: a jump-table switch on a loop counter.
    fn loop_switch() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x31, 0xc0]) // xor eax, eax
            .label("head")
            .raw(&[0x85, 0xc9]) // test ecx, ecx
            .rel8(&[0x74], "done") // jz done
            .raw(&[0x41, 0x89, 0xd0]) // mov r8d, edx
            .raw(&[0x41, 0x01, 0xc8]) // add r8d, ecx
            .raw(&[0x49, 0x83, 0xf8, 0x02]) // cmp r8, 2
            .rel8(&[0x77], "default") // ja default
            .rel32(&[0x4c, 0x8d, 0x1d], "table") // lea r11, [rip+table]
            .raw(&[0x4f, 0x63, 0x14, 0x83]) // movsxd r10, dword [r11+r8*4]
            .raw(&[0x4d, 0x01, 0xda]) // add r10, r11
            .raw(&[0x41, 0xff, 0xe2]) // jmp r10
            .label("case0")
            .raw(&[0x83, 0xc0, 0x03]) // add eax, 3
            .rel8(JMP_REL8, "join")
            .label("case1")
            .raw(&[0x83, 0xf0, 0x17]) // xor eax, 17h
            .rel8(JMP_REL8, "join")
            .label("case2")
            .raw(&[0x8d, 0x44, 0x00, 0x05]) // lea eax, [rax+rax+5]
            .rel8(JMP_REL8, "join")
            .label("default")
            .raw(&[0x83, 0xe8, 0x07]) // sub eax, 7
            .label("join")
            .raw(&[0x01, 0xc8]) // add eax, ecx
            .raw(&[0xff, 0xc9]) // dec ecx
            .rel8(JMP_REL8, "head")
            .label("done")
            .raw(RET)
            .align(4)
            .label("table");
        for target in ["case0", "case1", "case2"] {
            asm.offset32("table", target);
        }
        asm.finish()
    }

    fn memcpy() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x4d, 0x85, 0xc0]) // test r8, r8
            .rel8(&[0x74], "done") // jz done
            .label("loop")
            .raw(&[0x0f, 0xb6, 0x02]) // movzx eax, byte [rdx]
            .raw(&[0x88, 0x01]) // mov [rcx], al
            .raw(&[0x48, 0xff, 0xc2]) // inc rdx
            .raw(&[0x48, 0xff, 0xc1]) // inc rcx
            .raw(&[0x49, 0xff, 0xc8]) // dec r8
            .rel8(&[0x75], "loop") // jnz loop
            .label("done")
            .raw(RET);
        asm.finish()
    }

    /// A byte-fetch loop that branches on the byte with no indirect transfer.
    fn byte_scan() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x31, 0xc0]) // xor eax, eax
            .label("loop")
            .raw(&[0x0f, 0xb6, 0x11]) // movzx edx, byte [rcx]
            .raw(&[0x48, 0xff, 0xc1]) // inc rcx
            .raw(&[0x85, 0xd2]) // test edx, edx
            .rel8(&[0x74], "done") // jz done
            .raw(&[0x83, 0xfa, 0x20]) // cmp edx, 20h
            .rel8(&[0x75], "loop") // jne loop
            .raw(&[0xff, 0xc0]) // inc eax
            .rel8(JMP_REL8, "loop")
            .label("done")
            .raw(RET);
        asm.finish()
    }

    /// `switch (*p)` once: a fetched selector, but the pointer never advances.
    fn switch_once() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x0f, 0xb6, 0x01]) // movzx eax, byte [rcx]
            .raw(&[0x83, 0xf8, 0x02]) // cmp eax, 2
            .rel8(&[0x77], "default") // ja default
            .rel32(LEA_R8_RIP, "table")
            .raw(&[0x49, 0x63, 0x04, 0x80]) // movsxd rax, dword [r8+rax*4]
            .raw(&[0x4c, 0x01, 0xc0]) // add rax, r8
            .raw(&[0xff, 0xe0]); // jmp rax
        for (label, value) in [("c0", 1), ("c1", 2), ("c2", 3)] {
            asm.label(label).raw(&[0xb8, value, 0, 0, 0]).raw(RET); // mov eax, imm32; ret
        }
        asm.label("default")
            .raw(&[0x31, 0xc0]) // xor eax, eax
            .raw(RET)
            .align(4)
            .label("table");
        for target in ["c0", "c1", "c2"] {
            asm.offset32("table", target);
        }
        asm.finish()
    }

    /// `indexed_jump` from `ir_indirect.asm`: a loaded table root and a
    /// constant index.
    fn indexed_jump() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .rel32(&[0x4c, 0x8d, 0x15], "root") // lea r10, [rip+root]
            .raw(&[0x4d, 0x8b, 0x12]) // mov r10, [r10]
            .raw(&[0xba, 0x01, 0x00, 0x00, 0x00]) // mov edx, 1
            .raw(&[0x4d, 0x8d, 0x1c, 0xd2]) // lea r11, [r10+rdx*8]
            .raw(&[0x41, 0xff, 0x23]) // jmp qword [r11]
            .label("leaf")
            .raw(&[0x89, 0xc8]) // mov eax, ecx
            .raw(RET)
            .align(8)
            .label("root")
            .abs64("targets")
            .label("targets")
            .abs64("leaf")
            .abs64("leaf");
        asm.finish()
    }

    /// `push rax; ret` to a constant: a direct transfer in disguise.
    fn constant_push_ret() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .rel32(&[0x48, 0x8d, 0x05], "leaf") // lea rax, [rip+leaf]
            .raw(&[0x50]) // push rax
            .raw(RET)
            .label("leaf")
            .raw(&[0x89, 0xc8]) // mov eax, ecx
            .raw(RET);
        asm.finish()
    }

    const XOR_R8D_R8D: &[u8] = &[0x45, 0x31, 0xc0];
    const INC_R8: &[u8] = &[0x49, 0xff, 0xc0];
    const INC_RCX: &[u8] = &[0x48, 0xff, 0xc1];
    const MOV_RAX_RBX_RCX_8: &[u8] = &[0x48, 0x8b, 0x04, 0xcb];

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Counter {
        /// The default case falls into the latch that increments the counter.
        Latch,
        /// The default case leaves the loop.
        DefaultExits,
        /// The counter is incremented at the loop head, before the switch.
        Preincrement,
        /// No bounds check, as for `default: __assume(0)`.
        Unguarded,
        /// `jmp [table + i*8]` over absolute entries.
        Memory,
        /// `Latch` strength-reduced to a byte offset: the entry is read as
        /// `[table + o]` with no scale, and the latch adds 4 to `o`.
        ByteOffset,
    }

    const COUNTERS: [Counter; 6] = [
        Counter::Latch,
        Counter::DefaultExits,
        Counter::Preincrement,
        Counter::Unguarded,
        Counter::Memory,
        Counter::ByteOffset,
    ];
    const COUNTER_CASES: [&str; 3] = ["case0", "case1", "case2"];

    /// `for (i = 0; i < n; i++) switch (i)`: `ir_loop_switch.asm` with the
    /// loop counter R8 itself as the jump-table index, so the table load reads
    /// through a register that is advanced by a constant on the back edge.
    fn counter_switch(shape: Counter) -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x31, 0xc0]) // xor eax, eax
            .raw(XOR_R8D_R8D)
            .label("head");
        if shape == Counter::Preincrement {
            asm.raw(INC_R8);
        }
        asm.raw(&[0x49, 0x39, 0xd0]) // cmp r8, rdx
            .rel8(&[0x73], "done"); // jae done
        let has_default = matches!(
            shape,
            Counter::Latch | Counter::Preincrement | Counter::Memory | Counter::ByteOffset
        );
        match shape {
            Counter::Unguarded => {}
            Counter::DefaultExits => {
                asm.raw(&[0x49, 0x83, 0xf8, 0x02]) // cmp r8, 2
                    .rel8(&[0x77], "done"); // ja done
            }
            Counter::ByteOffset => {
                asm.raw(&[0x49, 0x83, 0xf8, 0x08]) // cmp r8, 8
                    .rel8(&[0x77], "default"); // ja default
            }
            _ => {
                asm.raw(&[0x49, 0x83, 0xf8, 0x02]) // cmp r8, 2
                    .rel8(&[0x77], "default"); // ja default
            }
        }
        asm.rel32(&[0x4c, 0x8d, 0x1d], "table"); // lea r11, [rip+table]
        if shape == Counter::Memory {
            asm.label("jump").raw(&[0x43, 0xff, 0x24, 0xc3]); // jmp qword [r11+r8*8]
        } else {
            asm.raw(if shape == Counter::ByteOffset {
                &[0x4f, 0x63, 0x14, 0x03] // movsxd r10, dword [r11+r8]
            } else {
                &[0x4f, 0x63, 0x14, 0x83] // movsxd r10, dword [r11+r8*4]
            })
            .raw(&[0x4d, 0x01, 0xda]) // add r10, r11
            .label("jump")
            .raw(&[0x41, 0xff, 0xe2]); // jmp r10
        }
        let next = if shape == Counter::Preincrement {
            "head"
        } else {
            "join"
        };
        asm.label("case0")
            .raw(&[0x83, 0xc0, 0x03]) // add eax, 3
            .rel8(JMP_REL8, next)
            .label("case1")
            .raw(&[0x83, 0xf0, 0x17]) // xor eax, 17h
            .rel8(JMP_REL8, next)
            .label("case2")
            .raw(&[0x8d, 0x44, 0x00, 0x05]) // lea eax, [rax+rax+5]
            .rel8(JMP_REL8, next);
        if has_default {
            asm.label("default").raw(&[0x83, 0xe8, 0x07]); // sub eax, 7
            if shape == Counter::Preincrement {
                asm.rel8(JMP_REL8, "head");
            }
        }
        if shape != Counter::Preincrement {
            asm.label("join")
                .raw(if shape == Counter::ByteOffset {
                    &[0x49, 0x83, 0xc0, 0x04] // add r8, 4
                } else {
                    INC_R8
                })
                .rel8(JMP_REL8, "head");
        }
        asm.label("done").raw(RET);
        if shape == Counter::Memory {
            asm.align(8).label("table");
            for target in COUNTER_CASES {
                asm.abs64(target);
            }
        } else {
            asm.align(4).label("table");
            for target in COUNTER_CASES {
                asm.offset32("table", target);
            }
        }
        asm.finish()
    }

    /// Direct-threaded code addressed by a byte offset: RBX holds the code,
    /// RCX the VIP, and each record is the next handler's address.
    fn offset_chained_vm() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x53]) // push rbx
            .raw(&[0x48, 0x89, 0xd3]) // mov rbx, rdx
            .label("fetch")
            .raw(&[0x48, 0x8b, 0x04, 0x0b]) // mov rax, [rbx+rcx]
            .label("advance")
            .raw(&[0x48, 0x83, 0xc1, 0x08]) // add rcx, 8
            .label("jump")
            .raw(&[0xff, 0xe0]); // jmp rax
        asm.finish()
    }

    /// The same code addressed by an element index: `mov rax, [rbx+rcx*8]`.
    fn index_chained_vm() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x53]) // push rbx
            .raw(&[0x48, 0x89, 0xd3]) // mov rbx, rdx
            .label("fetch")
            .raw(MOV_RAX_RBX_RCX_8)
            .label("advance")
            .raw(INC_RCX)
            .label("jump")
            .raw(&[0xff, 0xe0]); // jmp rax
        asm.finish()
    }

    /// Where the element-index VIP of [`static_code_vm`] comes from.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Vip {
        /// RCX at the entry, never compared.
        Entry,
        /// Loaded from a context (`mov rcx, [rdx]`), then compared with the
        /// program length.
        Loaded,
    }

    /// Direct-threaded code over a static program: `code[vip++]` read through
    /// a RIP-relative base, the shape of `jmp table[i]`.
    fn static_code_vm(vip: Vip) -> Program {
        let mut asm = Asm::default();
        asm.label("entry").raw(&[0x53]); // push rbx
        if vip == Vip::Loaded {
            asm.raw(&[0x48, 0x8b, 0x0a]); // mov rcx, [rdx]
        }
        asm.rel32(LEA_RBX_RIP, "table");
        if vip == Vip::Loaded {
            asm.raw(&[0x48, 0x83, 0xf9, 0x40]) // cmp rcx, 64
                .rel8(&[0x73], "exit"); // jae exit
        }
        asm.label("fetch")
            .raw(MOV_RAX_RBX_RCX_8)
            .label("advance")
            .raw(INC_RCX)
            .label("jump")
            .raw(&[0xff, 0xe0]); // jmp rax
        if vip == Vip::Loaded {
            asm.label("exit")
                .raw(&[0x5b]) // pop rbx
                .raw(RET);
        }
        asm.align(8).label("table").abs64("fetch").abs64("entry");
        asm.finish()
    }

    /// `for (vip = 0; vip < n; ) goto *code[vip++]` over a program passed in
    /// RDX: a bounded counter that no load feeds, indexing data.
    fn counted_code_vm() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x53]) // push rbx
            .raw(&[0x48, 0x89, 0xd3]) // mov rbx, rdx
            .raw(&[0x31, 0xc9]) // xor ecx, ecx
            .raw(&[0x4c, 0x39, 0xc1]) // cmp rcx, r8
            .rel8(&[0x73], "exit") // jae exit
            .label("fetch")
            .raw(MOV_RAX_RBX_RCX_8)
            .label("advance")
            .raw(INC_RCX)
            .label("jump")
            .raw(&[0xff, 0xe0]) // jmp rax
            .label("exit")
            .raw(&[0x5b]) // pop rbx
            .raw(RET);
        asm.finish()
    }

    /// The element-index chained VMs that must be found, with the property
    /// of a counter switch each one lacks.
    fn element_index_vms() -> [(&'static str, Program); 4] {
        [
            // Data base, VIP from the entry, never compared.
            ("index_chained", index_chained_vm()),
            // Fixed base, but nothing compares the VIP.
            ("static_entry_vip", static_code_vm(Vip::Entry)),
            // Fixed base and a bound, but the VIP is loaded.
            ("static_loaded_vip", static_code_vm(Vip::Loaded)),
            // A bounded counter from zero, but the base is data.
            ("counted_code", counted_code_vm()),
        ]
    }

    /// A central VM whose bounds-check default and every case reach one latch
    /// that advances the VIP: `switch (code[pc]) {...} pc++;`.
    fn latch_default_vm() -> Program {
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(&[0x56]) // push rsi
            .raw(MOV_RSI_RCX)
            .raw(&[0x31, 0xc0]) // xor eax, eax
            .label("head")
            .raw(MOVZX_ECX_BYTE_RSI)
            .label("compare")
            .raw(&[0x83, 0xf9, 0x02]) // cmp ecx, 2
            .label("guard")
            .rel8(&[0x77], "latch") // ja latch
            .rel32(LEA_R8_RIP, "table")
            .label("load")
            .raw(&[0x49, 0x63, 0x0c, 0x88]) // movsxd rcx, dword [r8+rcx*4]
            .raw(&[0x4c, 0x01, 0xc1]) // add rcx, r8
            .label("jump")
            .raw(&[0xff, 0xe1]) // jmp rcx
            .label("op_add")
            .raw(&[0x48, 0x03, 0x02]) // add rax, [rdx]
            .rel8(JMP_REL8, "latch")
            .label("op_sub")
            .raw(&[0x48, 0x2b, 0x02]) // sub rax, [rdx]
            .rel8(JMP_REL8, "latch")
            .label("op_halt")
            .raw(&[0x5e]) // pop rsi
            .raw(RET)
            .label("latch")
            .raw(INC_RSI)
            .rel8(JMP_REL8, "head")
            .align(4)
            .label("table");
        for target in LATCH_DEFAULT_CASES {
            asm.offset32("table", target);
        }
        asm.finish()
    }

    const LATCH_DEFAULT_CASES: [&str; 3] = ["op_add", "op_sub", "op_halt"];

    /// The chained VM behind an unoptimized Win64 prologue: the four argument
    /// registers spilled to the caller's home space, then the eight
    /// nonvolatile GPRs pushed. With `frame`, a frame is allocated first, so
    /// the same stores land in the callee's own frame.
    fn spilling_chained_vm(frame: bool) -> Program {
        let mut asm = Asm::default();
        asm.label("entry");
        if frame {
            asm.raw(&[0x48, 0x83, 0xec, 0x28]); // sub rsp, 28h
        }
        asm.raw(&[0x48, 0x89, 0x4c, 0x24, 0x08]) // mov [rsp+8], rcx
            .raw(&[0x48, 0x89, 0x54, 0x24, 0x10]) // mov [rsp+16], rdx
            .raw(&[0x4c, 0x89, 0x44, 0x24, 0x18]) // mov [rsp+24], r8
            .raw(&[0x4c, 0x89, 0x4c, 0x24, 0x20]); // mov [rsp+32], r9
        for push in [
            &[0x53][..],
            &[0x55],
            &[0x56],
            &[0x57],
            &[0x41, 0x54],
            &[0x41, 0x55],
            &[0x41, 0x56],
            &[0x41, 0x57],
        ] {
            asm.raw(push);
        }
        asm.raw(MOV_RSI_RCX)
            .raw(&[0x48, 0x89, 0xd3]) // mov rbx, rdx
            .label("fetch")
            .raw(&[0x8b, 0x06]) // mov eax, [rsi]
            .label("advance")
            .raw(&[0x48, 0x83, 0xc6, 0x04]) // add rsi, 4
            .raw(&[0x48, 0x01, 0xd8]) // add rax, rbx
            .label("jump")
            .raw(&[0xff, 0xe0]); // jmp rax
        asm.finish()
    }

    fn lift(program: &Program, roots: &[&str]) -> (Vec<disasm::Instruction>, Function) {
        let mut entries = vec![BASE];
        entries.extend(program.vas(roots));
        let instructions = disasm::disassemble_recursive(&program.bytes, BASE, &entries, 64);
        let function = ir::lift_function(None, BASE, &instructions, Vec::new(), NEVER).unwrap();
        (instructions, function)
    }

    fn locate_program(program: &Program, roots: &[&str]) -> LocateReport {
        let (instructions, function) = lift(program, roots);
        locate(&instructions, &[function], &LocateLimits::default(), NEVER).unwrap()
    }

    fn only(report: &LocateReport) -> &VmCandidate {
        assert_eq!(report.candidates.len(), 1, "{:#?}", report.candidates);
        assert!(report.stop_reason.is_none(), "{:?}", report.diagnostics);
        &report.candidates[0]
    }

    fn vas(sources: &[Source]) -> Vec<u64> {
        sources.iter().map(|source| source.va).collect()
    }

    fn advances(candidate: &VmCandidate) -> Vec<(u64, Gpr, i64)> {
        candidate
            .advances
            .iter()
            .map(|advance| (advance.source.va, advance.register, advance.delta))
            .collect()
    }

    fn table(candidate: &VmCandidate, index: usize) -> (u64, Option<Gpr>, Option<Gpr>, u8, Width) {
        let table = &candidate.tables[index];
        (
            table.source.va,
            table.base,
            table.index,
            table.scale,
            table.width,
        )
    }

    #[test]
    fn fixtures_decode_and_lift_as_written() {
        let mut fixtures: Vec<(&str, Program, &[&str])> = vec![
            ("threaded", threaded_vm(), &THREADED_HANDLERS),
            ("central", central_vm(), &CENTRAL_CASES),
            ("latch", latch_vm(true), &LATCH_CASES),
            ("push_ret", push_ret_vm(true), &[]),
            ("chained", chained_vm(), &[]),
            ("tokenizer", tokenizer(), &TOKENIZER_CASES),
            ("loop_switch", loop_switch(), &["case0", "case1", "case2"]),
            ("memcpy", memcpy(), &[]),
            ("byte_scan", byte_scan(), &[]),
            ("switch_once", switch_once(), &["c0", "c1", "c2"]),
            ("indexed_jump", indexed_jump(), &["leaf"]),
            ("constant_push_ret", constant_push_ret(), &["leaf"]),
            ("offset_chained", offset_chained_vm(), &[]),
            ("index_chained", index_chained_vm(), &[]),
            ("latch_default", latch_default_vm(), &LATCH_DEFAULT_CASES),
            ("spilling_chained", spilling_chained_vm(false), &[]),
            ("framed_chained", spilling_chained_vm(true), &[]),
        ];
        for shape in COUNTERS {
            fixtures.push(("counter_switch", counter_switch(shape), &COUNTER_CASES));
        }
        for (name, program) in element_index_vms() {
            fixtures.push((name, program, &[]));
        }
        for (name, program, roots) in fixtures {
            let mut entries = vec![BASE];
            entries.extend(program.vas(roots));
            let result = disasm::disassemble_recursive_bounded(
                &program.bytes,
                BASE,
                &entries,
                64,
                DisassemblyLimits::default(),
            );
            assert!(result.diagnostics.complete, "{name}");
            assert_eq!(result.diagnostics.invalid_instructions, 0, "{name}");
            // Every labeled code byte starts a decoded instruction.
            for (label, &offset) in &program.labels {
                if !label.starts_with("table") && !["root", "targets"].contains(label) {
                    assert!(
                        result
                            .instructions
                            .iter()
                            .any(|i| i.address == BASE + offset as u64),
                        "{name}: {label}"
                    );
                }
            }
            let function =
                ir::lift_function(None, BASE, &result.instructions, Vec::new(), NEVER).unwrap();
            for instruction in &function.instructions {
                if let Operation::Unknown { mnemonic, .. } = &instruction.operation {
                    assert!(
                        ["pushfq", "popfq"].contains(&mnemonic.as_str()),
                        "{name}: {mnemonic} at {:#x}",
                        instruction.source.va
                    );
                }
            }
        }
    }

    #[test]
    fn threaded_dispatch_with_replicated_handler_tails() {
        let program = threaded_vm();
        let report = locate_program(&program, &THREADED_HANDLERS);
        let candidate = only(&report);
        assert_eq!(candidate.kind, CandidateKind::Interpreter);
        assert_eq!(candidate.entry_va, BASE);
        assert_eq!(candidate.dispatcher_va, program.va("jump"));
        assert_eq!(candidate.form, DispatchForm::Threaded);
        assert_eq!(candidate.transfer, Transfer::JumpMemory);
        assert_eq!(
            (
                candidate.fetch.source.va,
                candidate.fetch.pointer,
                candidate.fetch.width
            ),
            (program.va("fetch"), Gpr::Rsi, Width::W8)
        );
        assert_eq!(
            advances(candidate),
            [(program.va("fetch") + 3, Gpr::Rsi, 1)]
        );
        assert_eq!(candidate.tables.len(), 1);
        assert_eq!(
            table(candidate, 0),
            (
                program.va("jump"),
                Some(Gpr::Rbx),
                Some(Gpr::Rax),
                8,
                Width::W64
            )
        );
        assert!(!candidate.tables[0].relative);
        assert_eq!(
            vas(&candidate.sites),
            program.vas(&["jump", "h_push_jump", "h_add_jump"])
        );
        assert_eq!(
            candidate.fan_out,
            FanOut {
                targets: 256,
                basis: FanOutBasis::IndexWidth,
                sources: Vec::new(),
            }
        );
        let save = candidate.context_save.as_ref().expect("context save");
        assert!(save.flags);
        assert_eq!(
            save.registers,
            GPRS.into_iter()
                .filter(|&register| register != Gpr::Rsp)
                .collect::<Vec<_>>()
        );
        assert_eq!(save.sources.len(), 16);
        assert_eq!(save.sources[0].va, BASE);
        assert_eq!(
            candidate.score_parts,
            Score {
                cycle: 100,
                fan_out: 80,
                context_save: 100,
                replication: 30,
            }
        );
        assert_eq!(candidate.score, 310);
        assert!(
            candidate
                .evidence
                .windows(2)
                .all(|pair| pair[0].va < pair[1].va)
        );
        for va in program.vas(&["fetch", "jump", "h_push_fetch", "h_add_jump"]) {
            assert!(candidate.evidence.iter().any(|source| source.va == va));
        }
        assert_eq!(report.dispatch_sites, 3);
    }

    #[test]
    fn threaded_dispatch_from_the_entry_alone() {
        let program = threaded_vm();
        let report = locate_program(&program, &[]);
        let candidate = only(&report);
        assert_eq!(candidate.dispatcher_va, program.va("jump"));
        assert_eq!(candidate.form, DispatchForm::Threaded);
        assert_eq!(vas(&candidate.sites), [program.va("jump")]);
        assert_eq!(candidate.score_parts.replication, 0);
        assert_eq!(candidate.score, 280);
    }

    #[test]
    fn central_jump_table_dispatch() {
        let program = central_vm();
        // With the case bodies decoded, as switch recovery provides them, and
        // without them, as a plain recursive traversal stops at `jmp rcx`.
        for roots in [&CENTRAL_CASES[..], &[]] {
            let report = locate_program(&program, roots);
            let candidate = only(&report);
            assert_eq!(candidate.entry_va, BASE);
            assert_eq!(candidate.dispatcher_va, program.va("jump"));
            assert_eq!(candidate.form, DispatchForm::CentralSwitch);
            assert_eq!(candidate.transfer, Transfer::JumpRegister);
            assert_eq!(
                (
                    candidate.fetch.source.va,
                    candidate.fetch.pointer,
                    candidate.fetch.width
                ),
                (program.va("head"), Gpr::Rsi, Width::W8)
            );
            assert_eq!(advances(candidate), [(program.va("advance"), Gpr::Rsi, 1)]);
            assert_eq!(
                table(candidate, 0),
                (
                    program.va("load"),
                    Some(Gpr::R8),
                    Some(Gpr::Rcx),
                    4,
                    Width::W32
                )
            );
            assert!(candidate.tables[0].relative);
            assert_eq!(candidate.fan_out.targets, 4);
            assert_eq!(candidate.fan_out.basis, FanOutBasis::BoundsCheck);
            assert_eq!(
                vas(&candidate.fan_out.sources),
                program.vas(&["compare", "guard"])
            );
            assert!(candidate.context_save.is_none());
            assert_eq!(candidate.score, 120);
        }
    }

    #[test]
    fn loop_carried_advance_must_cover_every_back_edge() {
        let program = latch_vm(true);
        let report = locate_program(&program, &LATCH_CASES);
        let candidate = only(&report);
        assert_eq!(candidate.dispatcher_va, program.va("jump"));
        assert_eq!(candidate.form, DispatchForm::CentralSwitch);
        assert_eq!(
            (candidate.fetch.source.va, candidate.fetch.pointer),
            (program.va("head"), Gpr::Rsi)
        );
        assert_eq!(
            advances(candidate),
            [
                (program.va("op_add_advance"), Gpr::Rsi, 2),
                (program.va("op_sub_advance"), Gpr::Rsi, 2),
                (program.va("op_nop_advance"), Gpr::Rsi, 1),
            ]
        );
        assert_eq!(candidate.fan_out.targets, 3);

        // One case loops back without advancing: not every path advances.
        let program = latch_vm(false);
        let report = locate_program(&program, &LATCH_CASES);
        assert!(report.candidates.is_empty(), "{:#?}", report.candidates);
        assert_eq!(report.diagnostics, [Diagnostic::NoCandidate]);
    }

    #[test]
    fn recovered_jump_table_supplies_successors_and_fan_out() {
        let program = latch_vm(true);
        let (instructions, mut function) = lift(&program, &LATCH_CASES);
        let table_va = program.va("table");
        let cases = LATCH_CASES
            .iter()
            .zip(0u32..)
            .map(|(label, index)| Case {
                index,
                entry_va: table_va + 4 * u64::from(index),
                entry_rva: 0,
                file_offset: 0,
                bytes: vec![0; 4],
                target_va: program.va(label),
                remap: None,
            })
            .collect();
        function.jump_tables = vec![JumpTable {
            dispatch_va: program.va("jump"),
            compare_va: None,
            guard_va: None,
            default_va: None,
            stack_state: None,
            setup_capture_va: None,
            selector: Register {
                parent: Gpr::Rcx,
                part: RegisterPart::Low32,
            },
            table_va,
            encoding: Encoding::RelativeI32 { base_va: table_va },
            cases,
            outside_loader_slots: false,
        }];
        let report = locate(&instructions, &[function], &LocateLimits::default(), NEVER).unwrap();
        let candidate = only(&report);
        assert_eq!(candidate.form, DispatchForm::CentralSwitch);
        assert_eq!(
            candidate.fan_out,
            FanOut {
                targets: 3,
                basis: FanOutBasis::JumpTable,
                sources: Vec::new(),
            }
        );
        assert_eq!(candidate.advances.len(), 3);
    }

    #[test]
    fn push_ret_dispatch_is_recognized_from_the_pair() {
        let program = push_ret_vm(true);
        let (_, function) = lift(&program, &[]);
        let push = function
            .instructions
            .iter()
            .position(|instruction| instruction.source.va == program.va("push"))
            .unwrap();
        assert_eq!(
            function.instructions[push].operation,
            Operation::Push {
                source: Register {
                    parent: Gpr::Rax,
                    part: RegisterPart::Full64
                }
            }
        );
        assert_eq!(
            function.instructions[push + 1].operation,
            Operation::Return { stack_adjust: 0 }
        );
        assert!(!function.instructions.iter().any(|instruction| matches!(
            instruction.operation,
            Operation::Jump {
                target: Target::Indirect { .. }
            }
        )));

        let report = locate_program(&program, &[]);
        let candidate = only(&report);
        assert_eq!(candidate.transfer, Transfer::PushReturn);
        assert_eq!(candidate.dispatcher_va, program.va("push"));
        assert_eq!(candidate.form, DispatchForm::Threaded);
        assert_eq!(
            (
                candidate.fetch.source.va,
                candidate.fetch.pointer,
                candidate.fetch.width
            ),
            (program.va("fetch"), Gpr::Rsi, Width::W16)
        );
        assert_eq!(advances(candidate), [(program.va("advance"), Gpr::Rsi, 2)]);
        assert_eq!(
            table(candidate, 0),
            (
                program.va("load"),
                Some(Gpr::Rdi),
                Some(Gpr::Rax),
                8,
                Width::W64
            )
        );
        assert_eq!(vas(&candidate.transforms), [program.va("key")]);
        assert_eq!(candidate.fan_out.targets, MAX_FAN_OUT);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|source| source.va == program.va("ret"))
        );
        assert!(
            candidate
                .context_save
                .as_ref()
                .is_some_and(|save| save.flags)
        );
    }

    #[test]
    fn chained_dispatch_reads_the_next_handler_from_the_bytecode() {
        let program = chained_vm();
        let report = locate_program(&program, &[]);
        let candidate = only(&report);
        assert_eq!(candidate.form, DispatchForm::Chained);
        assert_eq!(candidate.dispatcher_va, program.va("jump"));
        assert!(candidate.tables.is_empty());
        assert_eq!(
            (candidate.fetch.pointer, candidate.fetch.width),
            (Gpr::Rsi, Width::W32)
        );
        assert_eq!(advances(candidate), [(program.va("advance"), Gpr::Rsi, 4)]);
        assert_eq!(candidate.score, 180);
    }

    #[test]
    fn tokenizer_is_an_interpreter_candidate() {
        let program = tokenizer();
        let report = locate_program(&program, &TOKENIZER_CASES);
        let candidate = only(&report);
        assert_eq!(candidate.kind, CandidateKind::Interpreter);
        assert_eq!(candidate.form, DispatchForm::CentralSwitch);
        assert_eq!(candidate.dispatcher_va, program.va("jump"));
        assert_eq!(
            (candidate.fetch.pointer, candidate.fetch.width),
            (Gpr::Rcx, Width::W8)
        );
        assert_eq!(candidate.fan_out.targets, 4);
        assert!(candidate.context_save.is_none());
        assert!(
            candidate
                .to_string()
                .starts_with("interpreter candidate: central switch dispatch at ")
        );
        let threaded = locate_program(&threaded_vm(), &THREADED_HANDLERS);
        assert!(candidate.score < threaded.candidates[0].score);
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains(r#""kind":"interpreter""#));
        assert!(!json.to_ascii_lowercase().contains("protect"));
    }

    #[test]
    fn structures_without_a_fetch_advance_dispatch_cycle_are_rejected() {
        let negatives: [(&str, Program, &[&str]); 7] = [
            ("loop_switch", loop_switch(), &["case0", "case1", "case2"]),
            ("memcpy", memcpy(), &[]),
            ("byte_scan", byte_scan(), &[]),
            ("switch_once", switch_once(), &["c0", "c1", "c2"]),
            ("indexed_jump", indexed_jump(), &[]),
            ("constant_push_ret", constant_push_ret(), &["leaf"]),
            ("push_ret_without_advance", push_ret_vm(false), &[]),
        ];
        for (name, program, roots) in negatives {
            let report = locate_program(&program, roots);
            assert!(
                report.candidates.is_empty(),
                "{name}: {:#?}",
                report.candidates
            );
            assert_eq!(report.diagnostics, [Diagnostic::NoCandidate], "{name}");
            assert!(report.stop_reason.is_none(), "{name}");
        }
        assert_eq!(locate_program(&memcpy(), &[]).dispatch_sites, 0);
        assert_eq!(locate_program(&loop_switch(), &[]).dispatch_sites, 1);
    }

    #[test]
    fn a_jump_table_indexed_by_the_loop_counter_is_not_a_fetch() {
        for shape in COUNTERS {
            let program = counter_switch(shape);
            for roots in [&COUNTER_CASES[..], &[]] {
                let report = locate_program(&program, roots);
                let context = format!("{shape:?} with {} roots", roots.len());
                assert!(
                    report.candidates.is_empty(),
                    "{context}: {:#?}",
                    report.candidates
                );
                assert_eq!(report.diagnostics, [Diagnostic::NoCandidate], "{context}");
                assert_eq!(report.dispatch_sites, 1, "{context}");
            }
        }

        // A VIP that is a byte offset into data still reads the bytecode.
        let program = offset_chained_vm();
        let report = locate_program(&program, &[]);
        let candidate = only(&report);
        assert_eq!(candidate.form, DispatchForm::Chained);
        assert_eq!(
            (
                candidate.fetch.source.va,
                candidate.fetch.pointer,
                candidate.fetch.width
            ),
            (program.va("fetch"), Gpr::Rcx, Width::W64)
        );
        assert_eq!(advances(candidate), [(program.va("advance"), Gpr::Rcx, 8)]);
    }

    #[test]
    fn direct_threaded_code_read_through_a_scaled_index_is_a_fetch() {
        // `mov rax, [rbx+rcx*8]; inc rcx; jmp rax` has the scale of a
        // jump-table lookup. Each VM lacks one property of a counter switch,
        // so its VIP is a fetch pointer.
        for (name, program) in element_index_vms() {
            let report = locate_program(&program, &[]);
            assert_eq!(report.candidates.len(), 1, "{name}: {report:#?}");
            assert!(report.stop_reason.is_none(), "{name}");
            let candidate = &report.candidates[0];
            assert_eq!(candidate.form, DispatchForm::Chained, "{name}");
            assert_eq!(candidate.transfer, Transfer::JumpRegister, "{name}");
            assert_eq!(candidate.dispatcher_va, program.va("jump"), "{name}");
            assert!(candidate.tables.is_empty(), "{name}");
            assert_eq!(
                (
                    candidate.fetch.source.va,
                    candidate.fetch.pointer,
                    candidate.fetch.width
                ),
                (program.va("fetch"), Gpr::Rcx, Width::W64),
                "{name}"
            );
            assert_eq!(
                advances(candidate),
                [(program.va("advance"), Gpr::Rcx, 1)],
                "{name}"
            );
            assert_eq!(
                (candidate.fan_out.targets, candidate.fan_out.basis),
                (MAX_FAN_OUT, FanOutBasis::IndexWidth),
                "{name}"
            );
            assert_eq!(candidate.score, 180, "{name}");
        }
    }

    #[test]
    fn a_default_that_joins_the_advancing_latch_keeps_the_cycle() {
        let program = latch_default_vm();
        let report = locate_program(&program, &LATCH_DEFAULT_CASES);
        let candidate = only(&report);
        assert_eq!(candidate.dispatcher_va, program.va("jump"));
        assert_eq!(candidate.form, DispatchForm::CentralSwitch);
        assert_eq!(
            (
                candidate.fetch.source.va,
                candidate.fetch.pointer,
                candidate.fetch.width
            ),
            (program.va("head"), Gpr::Rsi, Width::W8)
        );
        assert_eq!(advances(candidate), [(program.va("latch"), Gpr::Rsi, 1)]);
        assert_eq!(
            table(candidate, 0),
            (
                program.va("load"),
                Some(Gpr::R8),
                Some(Gpr::Rcx),
                4,
                Width::W32
            )
        );
        assert_eq!(
            (candidate.fan_out.targets, candidate.fan_out.basis),
            (3, FanOutBasis::BoundsCheck)
        );
        assert_eq!(
            vas(&candidate.fan_out.sources),
            program.vas(&["compare", "guard"])
        );
    }

    #[test]
    fn home_space_spills_are_not_a_context_save() {
        // Four argument spills and eight nonvolatile pushes: a prologue.
        let report = locate_program(&spilling_chained_vm(false), &[]);
        let candidate = only(&report);
        assert_eq!(candidate.form, DispatchForm::Chained);
        assert_eq!(candidate.context_save, None, "{:?}", candidate.context_save);
        assert_eq!(candidate.score, 180);

        // The same stores into the function's own frame do count.
        let report = locate_program(&spilling_chained_vm(true), &[]);
        let save = only(&report).context_save.as_ref().expect("context save");
        assert!(!save.flags);
        assert_eq!(
            save.registers,
            [
                Gpr::Rcx,
                Gpr::Rdx,
                Gpr::Rbx,
                Gpr::Rbp,
                Gpr::Rsi,
                Gpr::Rdi,
                Gpr::R8,
                Gpr::R9,
                Gpr::R12,
                Gpr::R13,
                Gpr::R14,
                Gpr::R15,
            ]
        );
        assert_eq!(save.sources.len(), 12);
    }

    fn positives() -> Vec<(&'static str, Program, &'static [&'static str])> {
        vec![
            ("threaded", threaded_vm(), &THREADED_HANDLERS),
            ("central", central_vm(), &CENTRAL_CASES),
            ("push_ret", push_ret_vm(true), &[]),
            ("chained", chained_vm(), &[]),
            ("latch", latch_vm(true), &LATCH_CASES),
            ("tokenizer", tokenizer(), &TOKENIZER_CASES),
            ("static_loaded_vip", static_code_vm(Vip::Loaded), &[]),
            ("counted_code", counted_code_vm(), &[]),
        ]
    }

    #[test]
    fn mutated_positives_finish_within_limits() {
        let tight = LocateLimits {
            disassembly: DisassemblyLimits {
                max_instructions: 24,
                max_decode_attempts: 40,
                max_work_items: 6,
                follow_calls: true,
            },
            max_candidates: 1,
        };
        for (offset, (name, program, roots)) in (1u64..).zip(positives()) {
            let roots = program.vas(roots);
            let unmutated = locate_code(
                &program.bytes,
                BASE,
                BASE,
                &roots,
                &LocateLimits::default(),
                NEVER,
            )
            .unwrap();
            assert_eq!(unmutated.candidates.len(), 1, "{name}");
            for limits in [LocateLimits::default(), tight] {
                let seed = 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(offset);
                for (case, bytes) in
                    mutations::byte_mutations(&program.bytes, 512, seed).enumerate()
                {
                    let report = locate_code(&bytes, BASE, BASE, &roots, &limits, NEVER)
                        .unwrap_or_else(|_| panic!("{name} case {case}"));
                    let traversal = report.disassembly.as_ref().unwrap();
                    let context = format!("{name} case {case}");
                    assert!(
                        traversal.decode_attempts <= limits.disassembly.max_decode_attempts,
                        "{context}"
                    );
                    assert!(
                        traversal.work_items <= limits.disassembly.max_work_items,
                        "{context}"
                    );
                    assert!(
                        report.instructions as usize <= limits.disassembly.max_instructions,
                        "{context}"
                    );
                    assert!(report.candidates.len() <= limits.candidates(), "{context}");
                    if !traversal.complete {
                        assert!(report.stop_reason.is_some(), "{context}");
                    }
                    let end = BASE + bytes.len() as u64;
                    for candidate in &report.candidates {
                        assert_eq!(candidate.score, candidate.score_parts.total(), "{context}");
                        assert!(
                            (2..=MAX_FAN_OUT).contains(&candidate.fan_out.targets),
                            "{context}"
                        );
                        assert!(
                            candidate
                                .evidence
                                .iter()
                                .all(|source| (BASE..end).contains(&source.va)
                                    && (1..=15).contains(&source.byte_len)),
                            "{context}"
                        );
                        assert!(
                            candidate
                                .evidence
                                .iter()
                                .any(|source| source.va == candidate.dispatcher_va),
                            "{context}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn instruction_and_candidate_budgets_are_reported() {
        let program = threaded_vm();
        let (instructions, function) = lift(&program, &[]);
        let limits = LocateLimits {
            disassembly: DisassemblyLimits {
                max_instructions: function.instructions.len() - 1,
                ..DisassemblyLimits::default()
            },
            ..LocateLimits::default()
        };
        let report = locate(
            &instructions,
            std::slice::from_ref(&function),
            &limits,
            NEVER,
        )
        .unwrap();
        assert!(report.candidates.is_empty());
        assert_eq!(report.functions, 0);
        assert_eq!(
            report.stop_reason,
            Some(StopReason::Budget(Budget::Instructions))
        );
        assert!(report.diagnostics.contains(&Diagnostic::BudgetExhausted {
            budget: Budget::Instructions,
            limit: limits.disassembly.max_instructions as u64,
            at: Some(BASE),
        }));

        // The tokenizer is position independent; map it in a second region.
        let other = tokenizer();
        let other_base = BASE + 0x1_0000;
        let mut entries = vec![other_base];
        entries.extend(
            TOKENIZER_CASES
                .iter()
                .map(|label| other.va(label) - BASE + other_base),
        );
        let mut decoded = disasm::disassemble_recursive(&other.bytes, other_base, &entries, 64);
        let second = ir::lift_function(None, other_base, &decoded, Vec::new(), NEVER).unwrap();
        decoded.extend(instructions);
        let both = [second, function];
        let all = locate(&decoded, &both, &LocateLimits::default(), NEVER).unwrap();
        assert_eq!(
            all.candidates
                .iter()
                .map(|candidate| candidate.entry_va)
                .collect::<Vec<_>>(),
            [BASE, other_base]
        );
        let limits = LocateLimits {
            max_candidates: 1,
            ..LocateLimits::default()
        };
        let report = locate(&decoded, &both, &limits, NEVER).unwrap();
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].entry_va, BASE);
        assert_eq!(
            report.stop_reason,
            Some(StopReason::Budget(Budget::Candidates))
        );
    }

    #[test]
    fn slice_and_root_budgets_are_reported() {
        // 300 chained additions between the fetch and the dispatch.
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(MOV_RSI_RCX)
            .rel32(LEA_RBX_RIP, "table")
            .raw(MOVZX_EAX_BYTE_RSI)
            .raw(INC_RSI);
        for _ in 0..300 {
            asm.raw(&[0x01, 0xc8]); // add eax, ecx
        }
        asm.label("jump")
            .raw(JMP_RBX_RAX_8)
            .align(8)
            .label("table")
            .abs64("entry");
        let program = asm.finish();
        let report = locate_program(&program, &[]);
        assert!(report.candidates.is_empty());
        assert_eq!(report.stop_reason, Some(StopReason::Budget(Budget::Slice)));
        assert!(report.diagnostics.contains(&Diagnostic::BudgetExhausted {
            budget: Budget::Slice,
            limit: MAX_SLICE_NODES as u64,
            at: Some(program.va("jump")),
        }));

        // More orphan blocks than the hub reaches; the entry dispatch is kept.
        let mut asm = Asm::default();
        asm.label("entry")
            .raw(MOV_RSI_RCX)
            .rel32(LEA_RBX_RIP, "table");
        threaded_tail(&mut asm, "fetch", "jump");
        let first_orphan = asm.bytes.len();
        asm.raw(&[0xc3; MAX_HUB_ROOTS + 4])
            .align(8)
            .label("table")
            .abs64("entry");
        let program = asm.finish();
        let roots: Vec<u64> = (0..MAX_HUB_ROOTS as u64 + 4)
            .map(|offset| BASE + first_orphan as u64 + offset)
            .collect();
        let report = locate_code(
            &program.bytes,
            BASE,
            BASE,
            &roots,
            &LocateLimits::default(),
            NEVER,
        )
        .unwrap();
        assert_eq!(report.stop_reason, Some(StopReason::Budget(Budget::Roots)));
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].dispatcher_va, program.va("jump"));
    }

    #[test]
    fn unordered_functions_are_skipped() {
        let program = central_vm();
        let (instructions, function) = lift(&program, &CENTRAL_CASES);
        let mut unordered = function.clone();
        unordered.instructions.swap(0, 1);
        let report = locate(
            &instructions,
            &[unordered, function],
            &LocateLimits::default(),
            NEVER,
        )
        .unwrap();
        assert_eq!(report.functions, 2);
        assert!(report.diagnostics.contains(&Diagnostic::FunctionSkipped {
            entry_va: BASE,
            reason: SkipReason::UnorderedInstructions,
        }));
        assert_eq!(report.candidates.len(), 1);
    }

    #[test]
    fn cancellation_stops_the_search() {
        let program = threaded_vm();
        let (instructions, function) = lift(&program, &THREADED_HANDLERS);
        let cancelled = || true;
        assert!(
            locate(
                &instructions,
                &[function],
                &LocateLimits::default(),
                Cancellation::new(&cancelled),
            )
            .is_err()
        );
    }

    #[test]
    fn reports_round_trip_through_json() {
        let report = locate_program(&threaded_vm(), &THREADED_HANDLERS);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["candidates"][0]["form"], "threaded");
        assert_eq!(json["candidates"][0]["transfer"], "jump_memory");
        assert_eq!(json["candidates"][0]["fan_out"]["basis"], "index_width");
        let back: LocateReport = serde_json::from_value(json).unwrap();
        assert_eq!(back.candidates, report.candidates);

        let empty = locate_program(&memcpy(), &[]);
        assert_eq!(
            serde_json::to_value(&empty).unwrap()["diagnostics"],
            serde_json::json!([{ "kind": "no_candidate" }])
        );
    }
}
