//! Translation validator (T03-P2a and T03-P2b, master-plan contracts C2 and
//! C6).
//!
//! [`compare`] runs a function before and after a rewrite from identical
//! initial states, one per input of an [`InputPlan`], and returns the C4
//! claim ([`Validation`]) that `ir::deobf` defines. It never proves anything:
//! agreement on every comparable input is `Tested`, an observable difference
//! on any input is `Rejected` with that input as the counterexample, and any
//! stop the model cannot judge is `Inconclusive`, never `Tested`.
//!
//! Model. Each run starts from `Machine::strict()` and goes through the C2
//! hook surface (`Machine::run_with_hooks` with call events on), so a value
//! no input defines is tracked as unknown, and using one stops the run and
//! names the missing live-in instead of reading zero. The initial state is a
//! Win64 callee entry:
//! - RCX, RDX, R8, R9 and XMM0 to XMM3 hold the input's values. Argument
//!   registers an input does not list stay uninitialized.
//! - The non-volatile GPRs and XMM6 to XMM15 hold fixed caller values
//!   ([`callee_saved_default`], [`xmm_default`]) unless the input lists them.
//!   RAX, R10, R11 and the other XMM registers stay uninitialized.
//! - RSP points at [`RETURN_ADDRESS`] in a writable, origin-tracked stack
//!   that ends at [`ARGUMENT_AREA`]. Above it lie the 32-byte home space
//!   (a fixed byte pattern) and the plan's stack arguments, which inputs set.
//! - The plan's read-only pages (file bytes the caller supplies) are mapped.
//!
//! Calls (T03-P2b). A call to a target outside the function is a call event.
//! The evaluator records the call's target, RCX, RDX, R8 and R9, and XMM0 to
//! XMM3 with the bits each one defines, all before the call changes any
//! volatile state. It then
//! resumes after the call with seeded results: RAX and the other volatile
//! registers, the volatile vector and mask registers, and undefined flags.
//! The results depend only on the event's position and the input's call
//! seed: the plan's seed mixed with the input's values, never its index. So
//! both sides see the same results, an equivalent call may move to another
//! address, and a counterexample replayed through [`InputPlan::from_inputs`]
//! sees the same results again. A step observer reads the call's stack
//! window byte by byte: the plan's `stack_arguments` slots above the callee's
//! home space (`[rsp+0x20]` and up at the call). The evaluator records a
//! stack slot only when all 8 of its bytes are known, and compilers pass a
//! 32-bit argument with a 32-bit store that leaves the upper half of its slot
//! unwritten, so slot granularity would miss it.
//!
//! Two runs agree on their calls when they make the same number of calls and,
//! at each position, the same target, the same value for every argument
//! byte the original defined: RCX, RDX, R8 and R9 (each known in full or not
//! at all), then each byte of the stack window, and the same value for every
//! bit of XMM0, XMM1, XMM2 and XMM3 the original defined. For each of the
//! four vector registers the candidate must define every bit the original
//! defined (its known mask covers the original's) and hold the same value on
//! those bits; bits the original left undefined are not compared, so a
//! candidate that defines more is accepted. Win64 passes the first four
//! floating-point and vector arguments in XMM0 to XMM3 only, so a changed
//! `double` argument shows nowhere else. A byte or bit the original left
//! undefined is skipped, not a stopping point, so a narrow or missing value
//! does not hide the arguments after it; it carries nothing the original
//! passed, and a callee that read it would read garbage in the original too.
//! The call's own VA is reported but never compared, because moving an
//! equivalent call does not change its meaning.
//!
//! How many stack slots. A call event carries no callee prototype (that is
//! T07's call-site ABI, contract C20), so the validator compares a bounded
//! window: the plan's `stack_arguments`, the same number of slots the plan
//! gives the function's own stack arguments. The default of 4 covers callees
//! with up to eight arguments, and a plan may raise it to
//! [`MAX_STACK_ARGUMENTS`] for wider ones. Without a prototype the validator
//! cannot tell an argument from the other frame contents the window may
//! cover (alignment padding, a saved register, a local, the caller's return
//! slot and home space), so it compares every byte the original defined
//! there. A pass that changes such a byte before a call, or moves RSP at a
//! call, is rejected; it can validate with `stack_arguments: 0`, which
//! compares register arguments only.
//!
//! A call divergence names both events (`Observable::CallEvent` with
//! `ObservedValue::Call` values) when it shows in their targets or leading
//! arguments. `arguments` lists RCX, RDX, R8, R9, then the stack slots, up
//! to the first value not known in full, so no value is ever made up. A
//! difference past that point, such as in a 32-bit stack argument, is
//! reported as `Observable::CallArgumentBytes { index, offset }` with the
//! differing bytes: offsets 0, 8, 16 and 24 are RCX, RDX, R8 and R9, and
//! offset 32 is the low byte of argument five.
//!
//! A difference in XMM0 to XMM3 alone, once the target and every integer
//! and stack byte agree, is reported as
//! `Observable::CallXmmArgument { index, register }` (serialized kind
//! `call_xmm_argument`), with the register's 128 bits as
//! `ObservedValue::Vector` masked to the bits the original defined, and
//! `Absent` on the rewritten side when it leaves one of them undefined.
//! The validator names the register instead of giving XMM bytes offsets
//! after the stack window, for three reasons. The window's length is the
//! plan's `stack_arguments`, so an appended offset for the same register
//! would change with the plan. Vector definedness is per bit, which the
//! byte list (one known-or-undefined flag per byte) cannot hold without
//! rounding. And the shape matches how a final XMM register is reported
//! (`Observable::Xmm` with `Vector` values). The integer and stack offsets
//! above are unchanged.
//!
//! Observables, compared in this order: termination (return or fault), the
//! call events, RSP, RAX, RBX, RBP, RSI, RDI, R12 to R15, XMM0, XMM6 to
//! XMM15, then memory at or above the final RSP. Writes below the final RSP
//! are dead on Win64 and are ignored, which push/pop and push/ret removal
//! need. A register is compared on the bits the original defined. Flags are
//! not compared, because they are dead across a Win64 return.
//!
//! Stops. A stop on the original side, or on both sides, is `Inconclusive`:
//! intra-function calls (a call to the next instruction such as `call $+5`,
//! or into the function's decoded instruction bytes, until T03-M4 adds the
//! anti-disassembly mode), non-frame returns (push/ret, a return-slot
//! overwrite), overlapping spans, `Unknown` operations, undefined-flag reads,
//! unresolved indirect transfers, missing live-ins, writes outside the
//! model, budget stops, and cancellation. A stop on the rewritten side only
//! is `Rejected` with a termination divergence when it shows that the
//! candidate itself is broken:
//! - Structure, on an input where the original returned or faulted: the
//!   candidate reached a VA with no instruction (a wrongly pruned block), or
//!   ran a branch or call whose fallthrough is not the next instruction.
//! - State, on an input where the original returned: the candidate used a
//!   register or memory the original did not need, wrote memory the model
//!   does not map or maps read-only, or returned through something other
//!   than its caller's frame (an unbalanced push or pop, an overwritten
//!   return slot). Where the original faulted first, the candidate may only
//!   have moved an access above the fault, so that input stays
//!   inconclusive. A write in the range just below the modeled stack also
//!   stays inconclusive: the candidate's frame outgrew `stack_bytes`.
//!
//! Every other stop on the rewritten side only is a model limit and stays
//! `Inconclusive`: undefined flags, `Unknown` operations, budgets,
//! intra-function calls, overlapping spans, and unresolved transfers. Every
//! input runs until one is rejected, so a counterexample on a later input
//! outranks an inconclusive earlier one, because only a rejection blocks a
//! rewrite.
//!
//! A fault (division error, alignment fault inside modeled memory, unmasked
//! SIMD exception, failed shortcut read) is behavior: both sides must fault
//! the same way, and such an input does not count as tested. The evaluator
//! returns no trace with a fault, so the call events before a fault are not
//! compared.
//!
//! Limits: at most [`MAX_VALIDATOR_INPUTS`] inputs and [`MAX_STEPS`] steps per
//! run, a stack of at most [`MAX_STACK_BYTES`], at most [`MAX_STACK_ARGUMENTS`]
//! stack arguments, at most [`MAX_PAGES`] read-only pages totalling
//! [`MAX_PAGE_BYTES`], functions of at most `MAX_INSTRUCTION_COUNT`
//! instructions, and the evaluator's budget of 32 call events per run.
//! Plans are validated when built, so [`compare`] never allocates more than
//! the plan and the two functions describe.

#![allow(
    dead_code,
    reason = "T03-M1 adopts compare through the pass manager; T09-M11, T12 and T17 replay through it"
)]

use super::{
    BranchOutcome, CallEvent, EvalError, ExternalCalls, MAX_MEMORY_BYTES, MAX_MEMORY_REGIONS,
    MAX_STEPS, Machine, RunOptions, RunOutcome, StepEvent, StopKind, XmmArgument,
};
use crate::analysis::MAX_INSTRUCTION_COUNT;
use crate::cancellation::Cancellation;
use crate::ir::deobf::{
    BudgetKind, Budgets, Coverage, Divergence, FlagName, InconclusiveReason, Input, InputOrigin,
    MAX_STEPS_PER_INPUT, MAX_VALIDATOR_INPUTS, MemoryInput, Observable, ObservedValue,
    RegisterInput, Scope, Validation, Validator, XmmInput,
};
use crate::ir::{
    Function, Gpr, Location, Operation, Register, RegisterPart, Source, Target, Value, Width, Xmm,
};
use std::collections::BTreeSet;
use std::ops::ControlFlow;

/// Inputs a default plan holds.
pub const DEFAULT_INPUTS: u32 = 64;
/// Seed of the default plan's seeded inputs. Every `Tested` result records it.
pub const DEFAULT_SEED: u64 = 0x7e57_ed00_0000_0c06;
/// Modeled stack below the return slot, in bytes.
pub const DEFAULT_STACK_BYTES: u32 = 16 * 1024;
pub const MIN_STACK_BYTES: u32 = 256;
pub const MAX_STACK_BYTES: u32 = 64 * 1024;
/// Stack argument slots above the home space (arguments five and up).
pub const DEFAULT_STACK_ARGUMENTS: u8 = 4;
pub const MAX_STACK_ARGUMENTS: u8 = 16;
/// Read-only file pages a plan may map.
pub const MAX_PAGES: usize = 32;
pub const MAX_PAGE_BYTES: usize = 256 * 1024;
/// Per-input entry limits.
pub const MAX_INPUT_REGISTERS: usize = 16;
pub const MAX_INPUT_XMM: usize = 32;
pub const MAX_INPUT_MEMORY: usize = 64;

/// The first byte above the caller's return slot, which is the final RSP of
/// a plain `ret`. The home space and the stack arguments start here.
pub const ARGUMENT_AREA: u64 = 0x0000_7ff0_0010_0000;
/// The return address the modeled caller pushed.
pub const RETURN_ADDRESS: u64 = 0x0000_7ff0_c0de_0000;

const HOME_BYTES: u64 = 32;
const MAX_DIVERGENT_BYTES: usize = 16;
/// Bytes per argument in a call's argument list.
const ARGUMENT_BYTES: usize = 8;
/// Call steps one run records: the evaluator's budget of call events per
/// run. A run with more calls stops on that budget first; if the budget ever
/// grows, the extra events find no stack window and the input is
/// inconclusive, never wrongly compared.
const MAX_CALL_STEPS: usize = 32;
const ARGUMENT_REGISTERS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];
const ARGUMENT_XMM: [Xmm; 4] = [Xmm::Xmm0, Xmm::Xmm1, Xmm::Xmm2, Xmm::Xmm3];
const NONVOLATILE: [Gpr; 8] = [
    Gpr::Rbx,
    Gpr::Rbp,
    Gpr::Rsi,
    Gpr::Rdi,
    Gpr::R12,
    Gpr::R13,
    Gpr::R14,
    Gpr::R15,
];
const NONVOLATILE_XMM: [Xmm; 10] = [
    Xmm::Xmm6,
    Xmm::Xmm7,
    Xmm::Xmm8,
    Xmm::Xmm9,
    Xmm::Xmm10,
    Xmm::Xmm11,
    Xmm::Xmm12,
    Xmm::Xmm13,
    Xmm::Xmm14,
    Xmm::Xmm15,
];
/// Boundary values, each given to every argument at once.
const BOUNDARY: [u64; 12] = [
    0,
    1,
    2,
    0x7f,
    0x80,
    0xff,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    u64::MAX,
];
const REGION_SCOPE: &str = "region scope is not modeled yet (it needs fresh region live-ins and \
     flag liveness); only function scope is checked";

// One stack, one argument area, and the pages must fit the evaluator's
// mapping budgets.
const _: () = assert!(MAX_PAGES + 2 <= MAX_MEMORY_REGIONS);
const _: () = assert!(
    MAX_STACK_BYTES as usize
        + HOME_BYTES as usize
        + 8 * MAX_STACK_ARGUMENTS as usize
        + MAX_PAGE_BYTES
        <= MAX_MEMORY_BYTES
);
const _: () = assert!(MAX_STEPS_PER_INPUT <= MAX_STEPS);

/// The value a non-volatile GPR holds on entry unless an input lists it.
pub const fn callee_saved_default(register: Gpr) -> u64 {
    0xc0de_0000_5afe_0000 | ((register as u64) << 8)
}

/// The value XMM6 to XMM15 hold on entry unless an input lists them.
pub const fn xmm_default(register: Xmm) -> u128 {
    let lane = 0x3ff0_0000_0000_0000 | register as u64;
    ((lane as u128) << 64) | lane as u128
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("a plan holds 1..={MAX_VALIDATOR_INPUTS} inputs, not {0}")]
    InputCount(usize),
    #[error("the step budget {0} is outside 1..={MAX_STEPS}")]
    Steps(u32),
    #[error("the stack size {0} is not a multiple of 16 in {MIN_STACK_BYTES}..={MAX_STACK_BYTES}")]
    StackSize(u32),
    #[error("a plan maps at most {MAX_STACK_ARGUMENTS} stack arguments, not {0}")]
    StackArguments(u8),
    #[error("at most {MAX_PAGES} read-only pages totalling {MAX_PAGE_BYTES} bytes")]
    PageBudget,
    #[error("the read-only page at {0:#x} is empty, wraps, or overlaps another mapping")]
    Page(u64),
    #[error("input {index} is invalid: {reason}")]
    Input { index: usize, reason: &'static str },
}

/// How [`InputPlan::generate`] builds a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanConfig {
    /// Seed of the xorshift stream; recorded in every `Tested` result.
    pub seed: u64,
    /// Number of inputs, in `1..=MAX_VALIDATOR_INPUTS`.
    pub inputs: u32,
    /// Step budget per run, in `1..=MAX_STEPS`.
    pub max_steps: u32,
    /// Stack below the return slot: a multiple of 16 in
    /// `MIN_STACK_BYTES..=MAX_STACK_BYTES`.
    pub stack_bytes: u32,
    /// Stack argument slots above the home space.
    pub stack_arguments: u8,
    /// Add inputs from the immediates of the functions' comparisons (±1).
    pub harvest: bool,
    /// Read-only file pages, mapped for every input.
    pub pages: Vec<MemoryInput>,
}

impl Default for PlanConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_SEED,
            inputs: DEFAULT_INPUTS,
            max_steps: MAX_STEPS_PER_INPUT,
            stack_bytes: DEFAULT_STACK_BYTES,
            stack_arguments: DEFAULT_STACK_ARGUMENTS,
            harvest: true,
            pages: Vec::new(),
        }
    }
}

impl PlanConfig {
    /// The default plan within a pipeline's validator budgets.
    pub fn from_budgets(budgets: &Budgets) -> Self {
        Self {
            inputs: DEFAULT_INPUTS.min(budgets.max_validator_inputs).max(1),
            max_steps: budgets.max_steps_per_input.clamp(1, MAX_STEPS),
            ..Self::default()
        }
    }

    fn layout(&self) -> Result<Layout, PlanError> {
        let count = self.inputs as usize;
        if !(1..=MAX_VALIDATOR_INPUTS as usize).contains(&count) {
            return Err(PlanError::InputCount(count));
        }
        if !(1..=MAX_STEPS).contains(&self.max_steps) {
            return Err(PlanError::Steps(self.max_steps));
        }
        if !(MIN_STACK_BYTES..=MAX_STACK_BYTES).contains(&self.stack_bytes)
            || !self.stack_bytes.is_multiple_of(16)
        {
            return Err(PlanError::StackSize(self.stack_bytes));
        }
        if self.stack_arguments > MAX_STACK_ARGUMENTS {
            return Err(PlanError::StackArguments(self.stack_arguments));
        }
        if self.pages.len() > MAX_PAGES {
            return Err(PlanError::PageBudget);
        }
        let mut total = 0usize;
        for page in &self.pages {
            total = total.saturating_add(page.bytes.len());
            if total > MAX_PAGE_BYTES {
                return Err(PlanError::PageBudget);
            }
        }
        let mut layout = Layout {
            stack_bytes: self.stack_bytes,
            stack_arguments: self.stack_arguments,
            pages: self.pages.clone(),
        };
        layout.pages.sort_by_key(|page| page.va);
        let mut previous_end = 0;
        for page in &layout.pages {
            let end = page
                .va
                .checked_add(page.bytes.len() as u64)
                .filter(|_| !page.bytes.is_empty())
                .ok_or(PlanError::Page(page.va))?;
            if page.va < previous_end
                || (page.va < layout.argument_end() && layout.stack_base() < end)
            {
                return Err(PlanError::Page(page.va));
            }
            previous_end = end;
        }
        Ok(layout)
    }
}

/// The memory every input of a plan shares.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Layout {
    stack_bytes: u32,
    stack_arguments: u8,
    /// Sorted by VA and non-overlapping.
    pages: Vec<MemoryInput>,
}

#[derive(Clone, Copy)]
enum Mapped {
    Arguments { offset: usize },
    Page { index: usize, offset: usize },
}

impl Layout {
    fn stack_base(&self) -> u64 {
        ARGUMENT_AREA - u64::from(self.stack_bytes)
    }

    fn initial_rsp(&self) -> u64 {
        ARGUMENT_AREA - 8
    }

    fn argument_bytes(&self) -> u64 {
        HOME_BYTES + 8 * u64::from(self.stack_arguments)
    }

    fn argument_end(&self) -> u64 {
        ARGUMENT_AREA + self.argument_bytes()
    }

    fn stack_argument_va(&self, slot: u8) -> u64 {
        ARGUMENT_AREA + HOME_BYTES + 8 * u64::from(slot)
    }

    /// The mapping that holds all of `[va, va + len)`, if one does.
    fn locate(&self, va: u64, len: usize) -> Option<Mapped> {
        let end = va.checked_add(len as u64)?;
        if ARGUMENT_AREA <= va && end <= self.argument_end() {
            return Some(Mapped::Arguments {
                offset: (va - ARGUMENT_AREA) as usize,
            });
        }
        let index = self
            .pages
            .partition_point(|page| page.va <= va)
            .checked_sub(1)?;
        let page = &self.pages[index];
        (end <= page.va + page.bytes.len() as u64).then_some(Mapped::Page {
            index,
            offset: (va - page.va) as usize,
        })
    }

    /// Whether the model maps `va` at all.
    fn models(&self, va: u64) -> bool {
        (self.stack_base()..self.argument_end()).contains(&va) || self.locate(va, 1).is_some()
    }

    /// Whether `va` lies where a deeper stack would be: below the modeled
    /// stack, within the largest stack a plan may model. A run writes there
    /// only when its frame outgrows the plan's `stack_bytes`.
    fn below_stack(&self, va: u64) -> bool {
        let base = self.stack_base();
        (base.saturating_sub(u64::from(MAX_STACK_BYTES))..base).contains(&va)
    }
}

/// The ordered inputs of one check, with the memory layout they share
/// (contract C6). Built only through [`InputPlan::generate`] or
/// [`InputPlan::from_inputs`], which validate every limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputPlan {
    seed: u64,
    max_steps: u32,
    layout: Layout,
    inputs: Vec<Input>,
}

impl InputPlan {
    /// Boundary values first, then immediates harvested from the comparisons
    /// of `functions` and one off each (at most half the plan), then values
    /// from the seeded xorshift stream.
    pub fn generate(functions: &[&Function], config: &PlanConfig) -> Result<Self, PlanError> {
        let layout = config.layout()?;
        let count = config.inputs as usize;
        let mut builder = Builder {
            layout: &layout,
            rng: XorShift::new(config.seed),
            inputs: Vec::with_capacity(count),
        };
        for &value in BOUNDARY.iter().take(count) {
            let xmm = [(value, 0); 4];
            builder.push(InputOrigin::Boundary, [value; 4], Some(value), xmm);
        }
        if config.harvest {
            let limit = (count / 2).min(count - builder.inputs.len());
            for (target, value) in harvest(functions, limit) {
                let mut arguments = builder.values();
                let stack = match target {
                    Some(position) => {
                        arguments[position] = value;
                        None
                    }
                    None => {
                        arguments = [value; 4];
                        Some(value)
                    }
                };
                let xmm = builder.vectors();
                builder.push(InputOrigin::Harvested, arguments, stack, xmm);
            }
        }
        while builder.inputs.len() < count {
            let (arguments, xmm) = (builder.values(), builder.vectors());
            builder.push(InputOrigin::Seeded, arguments, None, xmm);
        }
        let inputs = builder.inputs;
        Ok(Self {
            seed: config.seed,
            max_steps: config.max_steps,
            layout,
            inputs,
        })
    }

    /// A plan of given inputs, such as a counterexample to replay or trace
    /// states. Inputs are renumbered by position and keep their origins; the
    /// layout, step budget, and recorded seed come from `config`.
    pub fn from_inputs(mut inputs: Vec<Input>, config: &PlanConfig) -> Result<Self, PlanError> {
        let layout = PlanConfig {
            inputs: inputs.len().try_into().unwrap_or(u32::MAX),
            ..config.clone()
        }
        .layout()?;
        for (index, input) in inputs.iter_mut().enumerate() {
            validate_input(&layout, input).map_err(|reason| PlanError::Input { index, reason })?;
            input.index = index as u32;
        }
        Ok(Self {
            seed: config.seed,
            max_steps: config.max_steps,
            layout,
            inputs,
        })
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// The strict initial machine for `input` under this plan's layout: the
    /// Win64 callee entry state that [`compare`] runs both sides from, with
    /// the plan's stack, argument area, and read-only pages mapped.
    pub(crate) fn machine(&self, input: &Input) -> Result<Machine, EvalError> {
        prepare(&self.layout, input)
    }

    /// The external-call model for `input`: the per-input result seed and the
    /// plan's stack-argument count, exactly as [`compare`] configures it.
    /// Replaying the same input under the same plan gives the same results.
    pub(crate) fn external_calls(&self, input: &Input) -> ExternalCalls {
        ExternalCalls {
            seed: call_seed(self.seed, input),
            stack_arguments: self.layout.stack_arguments,
        }
    }

    pub fn max_steps(&self) -> u32 {
        self.max_steps
    }

    pub fn inputs(&self) -> &[Input] {
        &self.inputs
    }

    /// The VA of stack argument `slot` (argument five is slot 0).
    pub fn stack_argument_va(&self, slot: u8) -> Option<u64> {
        (slot < self.layout.stack_arguments).then(|| self.layout.stack_argument_va(slot))
    }
}

fn validate_input(layout: &Layout, input: &Input) -> Result<(), &'static str> {
    if input.registers.len() > MAX_INPUT_REGISTERS
        || input.xmm.len() > MAX_INPUT_XMM
        || input.memory.len() > MAX_INPUT_MEMORY
    {
        return Err("too many registers, vectors, or memory entries");
    }
    let mut registers = BTreeSet::new();
    for entry in &input.registers {
        if entry.register == Gpr::Rsp {
            return Err("RSP belongs to the plan's stack");
        }
        if !registers.insert(entry.register as u8) {
            return Err("a register is listed twice");
        }
    }
    let mut vectors = BTreeSet::new();
    if !input
        .xmm
        .iter()
        .all(|entry| vectors.insert(entry.register as u8))
    {
        return Err("a vector register is listed twice");
    }
    for entry in &input.memory {
        if entry.bytes.is_empty() || layout.locate(entry.va, entry.bytes.len()).is_none() {
            return Err("memory must lie inside the argument area or one read-only page");
        }
    }
    Ok(())
}

struct Builder<'a> {
    layout: &'a Layout,
    rng: XorShift,
    inputs: Vec<Input>,
}

impl Builder<'_> {
    /// One seeded value with a random magnitude, so narrow comparisons see
    /// both small and full-width operands.
    fn value(&mut self) -> u64 {
        let bits = self.rng.next_u64();
        match self.rng.next_u64() % 4 {
            0 => bits & 0xff,
            1 => bits & 0xffff,
            2 => bits & 0xffff_ffff,
            _ => bits,
        }
    }

    fn values(&mut self) -> [u64; 4] {
        std::array::from_fn(|_| self.value())
    }

    fn vectors(&mut self) -> [(u64, u64); 4] {
        std::array::from_fn(|_| (self.rng.next_u64(), self.rng.next_u64()))
    }

    /// Adds an input. Stack arguments take `stack` when given and seeded
    /// values otherwise.
    fn push(
        &mut self,
        origin: InputOrigin,
        arguments: [u64; 4],
        stack: Option<u64>,
        xmm: [(u64, u64); 4],
    ) {
        let memory = (0..self.layout.stack_arguments)
            .map(|slot| MemoryInput {
                va: self.layout.stack_argument_va(slot),
                bytes: stack.unwrap_or_else(|| self.value()).to_le_bytes().to_vec(),
            })
            .collect();
        self.inputs.push(Input {
            index: self.inputs.len() as u32,
            origin,
            registers: ARGUMENT_REGISTERS
                .into_iter()
                .zip(arguments)
                .map(|(register, value)| RegisterInput { register, value })
                .collect(),
            xmm: ARGUMENT_XMM
                .into_iter()
                .zip(xmm)
                .map(|(register, (low, high))| XmmInput {
                    register,
                    low,
                    high,
                })
                .collect(),
            memory,
        });
    }
}

/// Immediates compared against a value, with one above and one below, in
/// instruction order. A comparison of an argument register targets that
/// argument (its position in RCX, RDX, R8, R9); any other operand gives the
/// value to every argument (`None`).
fn harvest(functions: &[&Function], limit: usize) -> Vec<(Option<usize>, u64)> {
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for function in functions {
        for instruction in &function.instructions {
            let Operation::Compare { left, right, .. } = &instruction.operation else {
                continue;
            };
            let (operand, width, bits) = match (*left, *right) {
                (operand, Value::Immediate { width, bits })
                | (Value::Immediate { width, bits }, operand) => (operand, width, bits),
                _ => continue,
            };
            let (target, shift) = match operand {
                Value::Read {
                    location: Location::Register { register },
                } => match ARGUMENT_REGISTERS
                    .iter()
                    .position(|&r| r == register.parent)
                {
                    Some(position) => {
                        let shift = if register.part == RegisterPart::High8 {
                            8
                        } else {
                            0
                        };
                        (Some(position), shift)
                    }
                    None => (None, 0),
                },
                _ => (None, 0),
            };
            for candidate in [bits, bits.wrapping_add(1), bits.wrapping_sub(1)] {
                if found.len() >= limit {
                    return found;
                }
                let value = (candidate & width.mask()) << shift;
                if seen.insert((target, value)) {
                    found.push((target, value));
                }
            }
        }
    }
    found
}

/// xorshift64* with a splitmix64-scrambled, never-zero initial state.
struct XorShift(u64);

impl XorShift {
    fn new(seed: u64) -> Self {
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        state ^= state >> 31;
        Self(if state == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            state
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut state = self.0;
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        self.0 = state;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// Runs `before` and `after` on every input of `plan` and compares their
/// observable state (see the module documentation).
pub fn compare(
    before: &Function,
    after: &Function,
    plan: &InputPlan,
    cancel: Cancellation<'_>,
) -> Validation {
    // The evaluator refuses larger functions on every input; checking first
    // bounds the call-VA sets below.
    if [before, after]
        .iter()
        .any(|function| function.instructions.len() > MAX_INSTRUCTION_COUNT as usize)
    {
        return inconclusive(InconclusiveReason::Budget {
            budget: BudgetKind::Instructions,
        });
    }
    let (original, candidate) = (Code::new(before), Code::new(after));
    let mut compared = 0u32;
    let mut directions = BTreeSet::new();
    // The first stop the model could not judge. Later inputs still run,
    // because only a rejection blocks a rewrite.
    let mut stopped = None;
    for input in &plan.inputs {
        if cancel.check().is_err() {
            return inconclusive(InconclusiveReason::Cancelled);
        }
        let expected = match run(&original, plan, input, cancel) {
            Ok(completed) => completed,
            Err(stop) => match record(&mut stopped, stop) {
                Some(cancelled) => return cancelled,
                None => continue,
            },
        };
        let actual = match run(&candidate, plan, input, cancel) {
            Ok(completed) => completed,
            // The original ran to an end on this input. A defect that counts
            // against that end means the candidate broke on its own.
            Err(Stop {
                defect: Some((defect, actual)),
                ..
            }) if defect.diverges(&expected) => {
                return Validation::Rejected {
                    counterexample: input.clone(),
                    divergence: divergence(Observable::Termination, expected.termination(), actual),
                };
            }
            Err(stop) => match record(&mut stopped, stop) {
                Some(cancelled) => return cancelled,
                None => continue,
            },
        };
        let divergence = match (&expected, &actual) {
            (Completed::Returned(original), Completed::Returned(rewritten)) => {
                let divergence = diverge(original, rewritten, &plan.layout);
                if divergence.is_none() {
                    directions.extend(
                        original
                            .branches
                            .iter()
                            .map(|branch| (branch.source_va, branch.taken)),
                    );
                    compared += 1;
                }
                divergence
            }
            (Completed::Fault(original), Completed::Fault(rewritten))
                if original.key == rewritten.key =>
            {
                None
            }
            _ => Some(Divergence {
                observable: Observable::Termination,
                expected: expected.termination(),
                actual: actual.termination(),
                first_va: None,
            }),
        };
        if let Some(divergence) = divergence {
            return Validation::Rejected {
                counterexample: input.clone(),
                divergence,
            };
        }
    }
    if let Some(reason) = stopped {
        return inconclusive(reason);
    }
    if compared == 0 {
        return inconclusive(InconclusiveReason::NoComparableInputs);
    }
    Validation::Tested {
        inputs: compared,
        seed: plan.seed,
        coverage: coverage(before, &directions),
    }
}

/// [`compare`] as the pass manager's validator for `ir::Function`. Each check
/// generates its plan from `config`, harvesting from both sides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Differential {
    pub config: PlanConfig,
}

impl Validator<Function> for Differential {
    fn check(
        &self,
        before: &Function,
        after: &Function,
        scope: Scope,
        cancel: Cancellation<'_>,
    ) -> Validation {
        if let Scope::Region { .. } = scope {
            return inconclusive(InconclusiveReason::Evaluator {
                message: REGION_SCOPE.into(),
            });
        }
        match InputPlan::generate(&[before, after], &self.config) {
            Ok(plan) => compare(before, after, &plan, cancel),
            Err(error) => inconclusive(InconclusiveReason::Evaluator {
                message: error.to_string(),
            }),
        }
    }
}

fn inconclusive(reason: InconclusiveReason) -> Validation {
    Validation::Inconclusive { reason }
}

/// Keeps the first inconclusive input's reason. Cancellation ends the check.
fn record(stopped: &mut Option<InconclusiveReason>, stop: Stop) -> Option<Validation> {
    if stop.reason == InconclusiveReason::Cancelled {
        return Some(inconclusive(stop.reason));
    }
    stopped.get_or_insert(stop.reason);
    None
}

/// A run the model could judge.
enum Completed {
    Returned(Box<Returned>),
    Fault(Fault),
}

/// A run that returned to the modeled caller.
struct Returned {
    machine: Machine,
    branches: Vec<BranchOutcome>,
    calls: Vec<Call>,
    return_address: u64,
}

/// A run the model could not judge.
struct Stop {
    reason: InconclusiveReason,
    /// What the stop shows about the code and how the run ended, when it
    /// shows that the code itself is broken rather than beyond the model (see
    /// [`stop`]). `compare` rejects such a stop on the rewritten side only.
    defect: Option<(Defect, ObservedValue)>,
}

impl Stop {
    fn limit(reason: InconclusiveReason) -> Self {
        Self {
            reason,
            defect: None,
        }
    }
}

/// How a stop shows that the code that stopped is broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Defect {
    /// The code is malformed on this path whatever its state: it reached a
    /// VA with no instruction, or ran a branch or call whose fallthrough is
    /// not the next instruction.
    Structure,
    /// The code used or changed state outside the model: it read a register
    /// or memory no input defines, wrote memory the model does not map or
    /// maps read-only, or returned through something other than its caller's
    /// frame.
    State,
}

impl Defect {
    /// Whether this stop on the rewritten side alone is a divergence, given
    /// how the original ended on the same input. A structural defect is one
    /// wherever the original ran to an end. A state defect is one only where
    /// the original returned: where it faulted, the candidate may only have
    /// moved an access above the fault, and the model cannot tell.
    fn diverges(self, original: &Completed) -> bool {
        match self {
            Self::Structure => true,
            Self::State => matches!(original, Completed::Returned(_)),
        }
    }
}

/// A function and the VAs of its call instructions. The step observer uses
/// them to recognize the steps that made a call event.
struct Code<'a> {
    function: &'a Function,
    calls: BTreeSet<u64>,
}

impl<'a> Code<'a> {
    /// `function` has at most `MAX_INSTRUCTION_COUNT` instructions
    /// ([`compare`] checks), so the set is bounded.
    fn new(function: &'a Function) -> Self {
        let calls = function
            .instructions
            .iter()
            .filter(|instruction| matches!(instruction.operation, Operation::Call { .. }))
            .map(|instruction| instruction.source.va)
            .collect();
        Self { function, calls }
    }
}

/// A call event with its argument list as bytes, laid out as the callee
/// sees it: RCX, RDX, R8 and R9 in 8 little-endian bytes each, then the stack
/// window. `None` is a byte no input defines.
#[derive(Debug)]
struct Call {
    event: CallEvent,
    bytes: Vec<Option<u8>>,
}

impl Call {
    /// Merges the event with the stack window the observer read at its call
    /// step. The event knows a stack slot only when all 8 of its bytes are
    /// known; its value is kept, and the window gives the known bytes of the
    /// slots it does not know.
    fn new(event: CallEvent, window: &[Option<u8>]) -> Self {
        let whole = |value: Option<u64>| {
            value.map_or([None; ARGUMENT_BYTES], |bits| bits.to_le_bytes().map(Some))
        };
        let mut bytes: Vec<Option<u8>> = event.arguments.into_iter().flat_map(whole).collect();
        for (slot, observed) in event
            .stack_arguments
            .iter()
            .zip(window.chunks(ARGUMENT_BYTES))
        {
            match slot {
                Some(bits) => bytes.extend(bits.to_le_bytes().map(Some)),
                None => bytes.extend_from_slice(observed),
            }
        }
        Self { event, bytes }
    }

    fn byte(&self, offset: usize) -> Option<u8> {
        self.bytes.get(offset).copied().flatten()
    }

    /// The leading arguments known in full, as reported: the list ends
    /// before the first argument with an undefined byte, so a reported value
    /// is never invented.
    fn leading(&self) -> Vec<u64> {
        self.bytes
            .chunks(ARGUMENT_BYTES)
            .map_while(|chunk| {
                let mut word = [0; ARGUMENT_BYTES];
                for (byte, known) in word.iter_mut().zip(chunk) {
                    *byte = (*known)?;
                }
                (chunk.len() == ARGUMENT_BYTES).then(|| u64::from_le_bytes(word))
            })
            .collect()
    }

    fn observed(&self) -> ObservedValue {
        ObservedValue::Call {
            va: self.event.source.va,
            target: self.event.target,
            arguments: self.leading(),
        }
    }
}

impl Completed {
    fn termination(&self) -> ObservedValue {
        match self {
            Self::Returned(returned) => ObservedValue::Returned {
                return_address: returned.return_address,
            },
            Self::Fault(fault) => ObservedValue::Stopped {
                va: fault.va,
                message: fault.message.clone(),
            },
        }
    }
}

/// Program behavior the evaluator models faithfully. The key leaves out the
/// faulting instruction's VA, so an equivalent rewrite may move it.
struct Fault {
    key: FaultKey,
    va: Option<u64>,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultKey {
    DivideByZero,
    DivideOverflow,
    Misaligned { address: u64, alignment: u8 },
    SimdFloatingPoint { exceptions: u16 },
    InvalidMxcsr { value: u32 },
    ChangedShortcutRead { va: u64, actual: u64 },
}

fn run(
    code: &Code<'_>,
    plan: &InputPlan,
    input: &Input,
    cancel: Cancellation<'_>,
) -> Result<Completed, Stop> {
    let machine = plan.machine(input).map_err(|error| {
        Stop::limit(InconclusiveReason::Evaluator {
            message: format!("cannot build the initial state: {error}"),
        })
    })?;
    let slots = plan.layout.stack_arguments;
    let options = RunOptions {
        external_calls: Some(plan.external_calls(input)),
        ..RunOptions::default()
    };
    // The observer sees the state after each step. An external call changes
    // neither RSP nor memory, so after a call step the stack window holds
    // the bytes the callee would read.
    let mut windows = Vec::new();
    let mut observe = |step: StepEvent<'_>| {
        if code.calls.contains(&step.source.va) && windows.len() < MAX_CALL_STEPS {
            windows.push((step.source, stack_window(step.machine, slots)));
        }
        ControlFlow::Continue(())
    };
    let result = machine.run_with_hooks(
        code.function,
        plan.max_steps,
        options,
        Some(&mut observe),
        cancel,
    );
    match result {
        Ok(outcome) => returned(outcome, &windows),
        Err(error) => classify(code.function, &plan.layout, error),
    }
}

/// The stack window of a call: `8 * slots` bytes from `[rsp+0x20]`, the
/// first stack argument above the callee's home space. A byte is known when
/// the run wrote it or the plan maps it with a value.
fn stack_window(machine: &Machine, slots: u8) -> Vec<Option<u8>> {
    let start = machine
        .known_register(Gpr::Rsp)
        .ok()
        .and_then(|rsp| rsp.checked_add(HOME_BYTES));
    (0..ARGUMENT_BYTES as u64 * u64::from(slots))
        .map(|offset| {
            let va = start?.checked_add(offset)?;
            machine
                .read_memory(va, Width::W8)
                .ok()
                .map(|bits| bits as u8)
        })
        .collect()
}

/// A finished run. Without stop VAs or stops on indirect transfers, with an
/// observer that never interrupts, and with call events on, the evaluator
/// ends a run normally only by returning through the modeled caller's frame.
fn returned(outcome: RunOutcome, windows: &[(Source, Vec<Option<u8>>)]) -> Result<Completed, Stop> {
    match (outcome.stop, outcome.return_address) {
        (StopKind::Returned, Some(return_address)) => {
            let calls = pair_calls(outcome.calls, windows).ok_or_else(|| {
                Stop::limit(InconclusiveReason::Evaluator {
                    message: "the step observer saw other call steps than the run's call events"
                        .into(),
                })
            })?;
            Ok(Completed::Returned(Box::new(Returned {
                machine: outcome.machine,
                branches: outcome.branches,
                calls,
                return_address,
            })))
        }
        (StopKind::UnmodeledCall(source), _) => {
            Err(Stop::limit(InconclusiveReason::ExternalCall {
                va: source.va,
            }))
        }
        (stop, _) => Err(Stop::limit(InconclusiveReason::Evaluator {
            message: format!(
                "unexpected evaluator stop {stop:?} at {:#x}",
                outcome.stop_va
            ),
        })),
    }
}

/// Pairs each call event with the stack window of its call step. With no
/// helpers and call events on, every completed call step made exactly one
/// event, in order; `None` if the two lists disagree anyway.
fn pair_calls(events: Vec<CallEvent>, windows: &[(Source, Vec<Option<u8>>)]) -> Option<Vec<Call>> {
    if events.len() != windows.len() {
        return None;
    }
    events
        .into_iter()
        .zip(windows)
        .map(|(event, (source, window))| {
            (event.source == *source).then(|| Call::new(event, window))
        })
        .collect()
}

/// The seed of the results one input's call events receive: the plan's seed
/// mixed with the input's registers, vectors, and memory, but not its index
/// or origin. Different inputs see different results, and an input replayed
/// under the same plan seed sees the same ones.
fn call_seed(seed: u64, input: &Input) -> u64 {
    fn mix(state: u64, word: u64) -> u64 {
        let mut bits = (state ^ word).wrapping_add(0x9e37_79b9_7f4a_7c15);
        bits = (bits ^ (bits >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        bits = (bits ^ (bits >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        bits ^ (bits >> 31)
    }
    let mut state = seed;
    for entry in &input.registers {
        state = mix(mix(state, entry.register as u64), entry.value);
    }
    for entry in &input.xmm {
        state = mix(state, 0x100 | entry.register as u64);
        state = mix(mix(state, entry.low), entry.high);
    }
    // Plans bound the bytes: every entry lies inside one mapping.
    for entry in &input.memory {
        state = mix(mix(state, entry.va), entry.bytes.len() as u64);
        for chunk in entry.bytes.chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            state = mix(state, u64::from_le_bytes(word));
        }
    }
    state
}

fn prepare(layout: &Layout, input: &Input) -> Result<Machine, EvalError> {
    let mut machine = Machine::strict();
    for register in NONVOLATILE {
        machine.set_register(register, callee_saved_default(register));
    }
    for register in NONVOLATILE_XMM {
        machine.set_xmm(register, xmm_default(register));
    }
    machine.map_stack(
        layout.stack_base(),
        layout.stack_bytes as usize,
        layout.initial_rsp(),
        RETURN_ADDRESS,
    )?;
    let mut arguments: Vec<u8> = (0..layout.argument_bytes())
        .map(|offset| 0x5a ^ offset as u8)
        .collect();
    let mut pages: Vec<Vec<u8>> = layout.pages.iter().map(|page| page.bytes.clone()).collect();
    for entry in &input.memory {
        let (bytes, offset) = match layout.locate(entry.va, entry.bytes.len()) {
            Some(Mapped::Arguments { offset }) => (&mut arguments, offset),
            Some(Mapped::Page { index, offset }) => (&mut pages[index], offset),
            None => return Err(EvalError::InvalidMapping),
        };
        bytes[offset..offset + entry.bytes.len()].copy_from_slice(&entry.bytes);
    }
    machine.map_memory(ARGUMENT_AREA, arguments, true)?;
    for (page, bytes) in layout.pages.iter().zip(pages) {
        machine.map_memory(page.va, bytes, false)?;
    }
    for entry in &input.registers {
        machine.set_register(entry.register, entry.value);
    }
    for entry in &input.xmm {
        machine.set_xmm(
            entry.register,
            u128::from(entry.low) | (u128::from(entry.high) << 64),
        );
    }
    Ok(machine)
}

fn operation_at(function: &Function, va: u64) -> Option<&Operation> {
    function
        .instructions
        .iter()
        .find(|instruction| instruction.source.va == va)
        .map(|instruction| &instruction.operation)
}

/// Whether the instruction at `va` is a branch or call whose fallthrough is
/// not the next instruction, which the evaluator reports as a span error.
fn malformed_transfer(function: &Function, va: u64) -> bool {
    function
        .instructions
        .iter()
        .find(|instruction| instruction.source.va == va)
        .is_some_and(|instruction| {
            let next = instruction.source.next_va();
            match instruction.operation {
                Operation::Branch { fallthrough_va, .. } => Some(fallthrough_va) != next,
                Operation::Call { return_va, .. } => Some(return_va) != next,
                _ => false,
            }
        })
}

fn classify(function: &Function, layout: &Layout, error: EvalError) -> Result<Completed, Stop> {
    let key = match error {
        EvalError::DivideByZero(_) => FaultKey::DivideByZero,
        EvalError::DivideOverflow(_) => FaultKey::DivideOverflow,
        EvalError::MisalignedMemory {
            address, alignment, ..
        } if layout.models(address) => FaultKey::Misaligned { address, alignment },
        EvalError::SimdFloatingPoint { exceptions, .. } => {
            FaultKey::SimdFloatingPoint { exceptions }
        }
        EvalError::InvalidMxcsr { value, .. } => FaultKey::InvalidMxcsr { value },
        EvalError::ChangedShortcutRead { va, actual, .. } => {
            FaultKey::ChangedShortcutRead { va, actual }
        }
        error => return Err(stop(function, layout, error)),
    };
    let va = match error {
        EvalError::DivideByZero(va) | EvalError::DivideOverflow(va) => Some(va),
        EvalError::MisalignedMemory { va, .. }
        | EvalError::SimdFloatingPoint { va, .. }
        | EvalError::InvalidMxcsr { va, .. } => Some(va),
        EvalError::ChangedShortcutRead { jump_va, .. } => Some(jump_va),
        _ => None,
    };
    Ok(Completed::Fault(Fault {
        key,
        va,
        message: error.to_string(),
    }))
}

/// A stop that is not a modeled fault. It is a defect when it shows that the
/// code itself is broken rather than beyond the model (see [`Defect`]). The
/// original never breaks this way on an input where it runs to an end, so
/// such a stop on the rewritten side alone is a divergence wherever
/// [`Defect::diverges`] says so.
fn stop(function: &Function, layout: &Layout, error: EvalError) -> Stop {
    let defect = match error {
        EvalError::MissingInstruction(va) => Some((Defect::Structure, Some(va))),
        EvalError::InstructionSpan(va) if malformed_transfer(function, va) => {
            Some((Defect::Structure, Some(va)))
        }
        // A `ret` with RSP off the caller's frame (an unbalanced push or pop)
        // or a changed return slot.
        EvalError::ReturnFrame(va) => Some((Defect::State, Some(va))),
        // `classify` keeps alignment faults inside modeled memory, so this
        // one lies outside the plan's mappings: a missing live-in.
        EvalError::MisalignedMemory { va, .. } => Some((Defect::State, Some(va))),
        EvalError::Memory {
            access: "write",
            address,
            ..
        } if !layout.below_stack(address) => Some((Defect::State, None)),
        EvalError::UninitializedRegister(_)
        | EvalError::UninitializedScalar(_)
        | EvalError::UninitializedVector { .. }
        | EvalError::UninitializedVectorLane { .. }
        | EvalError::UninitializedMask(_)
        | EvalError::UninitializedMemory(_)
        | EvalError::Memory { access: "read", .. } => Some((Defect::State, None)),
        _ => None,
    };
    let message = error.to_string();
    Stop {
        reason: limit(function, error),
        defect: defect.map(|(defect, va)| (defect, ObservedValue::Stopped { va, message })),
    }
}

/// Why a stop leaves the check inconclusive.
fn limit(function: &Function, error: EvalError) -> InconclusiveReason {
    match error {
        EvalError::Cancelled => InconclusiveReason::Cancelled,
        EvalError::InstructionSpan(va) if malformed_transfer(function, va) => {
            InconclusiveReason::Evaluator {
                message: format!(
                    "{error}: the branch or call there does not fall through to the next instruction"
                ),
            }
        }
        EvalError::InstructionSpan(va) => InconclusiveReason::OverlappingSpans { va },
        EvalError::InstructionBudget => InconclusiveReason::Budget {
            budget: BudgetKind::Instructions,
        },
        EvalError::StepBudget(_) => InconclusiveReason::Budget {
            budget: BudgetKind::Steps,
        },
        EvalError::RepeatBudget(_) => InconclusiveReason::Budget {
            budget: BudgetKind::RepeatedBytes,
        },
        EvalError::UnknownDirection(_) => InconclusiveReason::UndefinedFlag {
            flag: FlagName::Direction,
        },
        EvalError::CallBudget(_) | EvalError::CallArgumentsBudget => InconclusiveReason::Budget {
            budget: BudgetKind::Calls,
        },
        EvalError::Unsupported(va) => match operation_at(function, va) {
            Some(Operation::Jump {
                target: Target::Indirect { .. },
            }) => InconclusiveReason::UnresolvedTransfer { va },
            // With call events on, the evaluator refuses a call only when its
            // target, direct or computed, is the next instruction (`call $+5`)
            // or lies in the function's decoded instruction bytes.
            Some(Operation::Call { .. }) => InconclusiveReason::IntraFunctionCall { va },
            _ => InconclusiveReason::UnsupportedOperation { va },
        },
        EvalError::UnverifiedSwitchTarget { source_va, .. }
        | EvalError::UnverifiedIndirectTarget { source_va, .. }
        | EvalError::UnverifiedSwitchRemap { source_va, .. } => {
            InconclusiveReason::UnresolvedTransfer { va: source_va }
        }
        EvalError::UndefinedFlag(name) => match FlagName::from_mnemonic(name) {
            Some(flag) => InconclusiveReason::UndefinedFlag { flag },
            None => InconclusiveReason::Evaluator {
                message: error.to_string(),
            },
        },
        EvalError::UninitializedRegister(register) => {
            InconclusiveReason::UninitializedRegister { register }
        }
        EvalError::UninitializedMemory(va)
        | EvalError::Memory {
            access: "read",
            address: va,
            ..
        }
        | EvalError::MisalignedMemory { address: va, .. } => {
            InconclusiveReason::UninitializedMemory { va }
        }
        EvalError::ReturnFrame(va) => InconclusiveReason::NonFrameReturn { va },
        error => InconclusiveReason::Evaluator {
            message: error.to_string(),
        },
    }
}

/// The first observable difference between two returned runs.
fn diverge(original: &Returned, rewritten: &Returned, layout: &Layout) -> Option<Divergence> {
    if original.return_address != rewritten.return_address {
        return Some(divergence(
            Observable::Termination,
            ObservedValue::Returned {
                return_address: original.return_address,
            },
            ObservedValue::Returned {
                return_address: rewritten.return_address,
            },
        ));
    }
    let (before, after) = (&original.machine, &rewritten.machine);
    call_divergence(&original.calls, &rewritten.calls)
        .or_else(|| {
            direction_divergence(
                Observable::Flag {
                    flag: FlagName::Direction,
                },
                before.direction_flag(),
                after.direction_flag(),
            )
        })
        .or_else(|| {
            [Gpr::Rsp, Gpr::Rax]
                .into_iter()
                .chain(NONVOLATILE)
                .find_map(|register| register_divergence(before, after, register))
        })
        .or_else(|| {
            std::iter::once(Xmm::Xmm0)
                .chain(NONVOLATILE_XMM)
                .find_map(|register| xmm_divergence(before, after, register))
        })
        .or_else(|| memory_divergence(before, after, layout))
}

/// The rewritten call matches the original one: the same target, the same
/// value for every argument byte the original defined, and the same value for
/// every XMM0 to XMM3 bit the original defined. Bytes and bits the original
/// left undefined are skipped. The source VA is not compared.
fn same_call(original: &Call, rewritten: &Call) -> bool {
    original.event.target == rewritten.event.target
        && original.event.direction_flag == rewritten.event.direction_flag
        && (0..original.bytes.len()).all(|offset| {
            original
                .byte(offset)
                .is_none_or(|byte| rewritten.byte(offset) == Some(byte))
        })
        && original
            .event
            .xmm_arguments
            .iter()
            .zip(&rewritten.event.xmm_arguments)
            .all(|(original, rewritten)| xmm_argument_agrees(*original, *rewritten))
}

/// The evaluator owner's rule for one vector argument register: the
/// rewritten side defines every bit the original defined, with the same
/// value on those bits. Bits only the rewritten side defines are ignored.
fn xmm_argument_agrees(original: XmmArgument, rewritten: XmmArgument) -> bool {
    let known = original.known;
    rewritten.known & known == known && rewritten.bits & known == original.bits & known
}

/// The first of XMM0 to XMM3 on which the two calls disagree, named by
/// register: the original's defined bits, against the rewritten side's
/// value on those bits or `Absent` when it leaves any of them undefined.
fn xmm_argument_divergence(index: u32, original: &Call, rewritten: &Call) -> Option<Divergence> {
    let vector = |bits: u128| ObservedValue::Vector {
        low: bits as u64,
        high: (bits >> 64) as u64,
    };
    ARGUMENT_XMM
        .into_iter()
        .zip(
            original
                .event
                .xmm_arguments
                .iter()
                .zip(&rewritten.event.xmm_arguments),
        )
        .find(|(_, (expected, actual))| !xmm_argument_agrees(**expected, **actual))
        .map(|(register, (expected, actual))| {
            let known = expected.known;
            let defined = actual.known & known == known;
            divergence(
                Observable::CallXmmArgument { index, register },
                vector(expected.bits & known),
                if defined {
                    vector(actual.bits & known)
                } else {
                    ObservedValue::Absent
                },
            )
        })
}

/// The first position at which the two ordered call lists differ. The
/// divergence names both events when their targets or leading arguments
/// show the difference, the differing argument bytes when another integer
/// or stack byte does, and the vector register otherwise.
fn call_divergence(original: &[Call], rewritten: &[Call]) -> Option<Divergence> {
    (0..original.len().max(rewritten.len())).find_map(|index| {
        let position = u32::try_from(index).unwrap_or(u32::MAX);
        let (expected, actual) = (original.get(index), rewritten.get(index));
        if let (Some(expected), Some(actual)) = (expected, actual) {
            if same_call(expected, actual) {
                return None;
            }
            if expected.event.target == actual.event.target
                && let Some(difference) = direction_divergence(
                    Observable::CallDirection { index: position },
                    expected.event.direction_flag,
                    actual.event.direction_flag,
                )
            {
                return Some(difference);
            }
            if expected.event.target == actual.event.target
                && actual.leading().starts_with(&expected.leading())
                && let Some(divergence) = argument_divergence(position, expected, actual)
                    .or_else(|| xmm_argument_divergence(position, expected, actual))
            {
                return Some(divergence);
            }
        }
        let observed = |call: Option<&Call>| call.map_or(ObservedValue::Absent, Call::observed);
        Some(divergence(
            Observable::CallEvent { index: position },
            observed(expected),
            observed(actual),
        ))
    })
}

fn direction_divergence(
    observable: Observable,
    expected: Option<bool>,
    actual: Option<bool>,
) -> Option<Divergence> {
    let value = |direction: Option<bool>| {
        direction.map_or(ObservedValue::Absent, |set| ObservedValue::Bits {
            bits: u64::from(set),
        })
    };
    (expected != actual).then(|| divergence(observable, value(expected), value(actual)))
}

/// The first argument bytes the original defined and the rewrite changed or
/// left undefined, reported like [`memory_divergence`]: a run of up to
/// [`MAX_DIVERGENT_BYTES`] differing bytes, or one byte against `Absent`.
fn argument_divergence(index: u32, original: &Call, rewritten: &Call) -> Option<Divergence> {
    let end = original.bytes.len();
    let first = (0..end).find(|&offset| {
        original
            .byte(offset)
            .is_some_and(|byte| rewritten.byte(offset) != Some(byte))
    })?;
    let (expected, actual) = match rewritten.byte(first) {
        Some(_) => {
            let (expected, actual) = (first..end)
                .map_while(
                    |offset| match (original.byte(offset), rewritten.byte(offset)) {
                        (Some(expected), Some(actual)) if expected != actual => {
                            Some((expected, actual))
                        }
                        _ => None,
                    },
                )
                .take(MAX_DIVERGENT_BYTES)
                .unzip();
            (
                ObservedValue::Bytes { bytes: expected },
                ObservedValue::Bytes { bytes: actual },
            )
        }
        None => (
            ObservedValue::Bytes {
                bytes: vec![original.byte(first)?],
            },
            ObservedValue::Absent,
        ),
    };
    Some(divergence(
        Observable::CallArgumentBytes {
            index,
            offset: u32::try_from(first).unwrap_or(u32::MAX),
        },
        expected,
        actual,
    ))
}

fn divergence(
    observable: Observable,
    expected: ObservedValue,
    actual: ObservedValue,
) -> Divergence {
    Divergence {
        observable,
        expected,
        actual,
        first_va: None,
    }
}

/// The widest slice of `register` the run defined, and its value.
fn defined_slice(machine: &Machine, register: Gpr) -> Option<(Location, u64)> {
    [
        RegisterPart::Full64,
        RegisterPart::Low32,
        RegisterPart::Low16,
        RegisterPart::Low8,
    ]
    .into_iter()
    .find_map(|part| {
        let location = Location::Register {
            register: Register {
                parent: register,
                part,
            },
        };
        machine.read(location).ok().map(|bits| (location, bits))
    })
}

/// Compares the bits the original defined. The rewrite leaving any of them
/// undefined is a difference.
fn register_divergence(before: &Machine, after: &Machine, register: Gpr) -> Option<Divergence> {
    let (location, expected) = defined_slice(before, register)?;
    let actual = after.read(location).ok();
    (actual != Some(expected)).then(|| {
        divergence(
            Observable::Register { register },
            ObservedValue::Bits { bits: expected },
            actual.map_or(ObservedValue::Absent, |bits| ObservedValue::Bits { bits }),
        )
    })
}

fn xmm_divergence(before: &Machine, after: &Machine, register: Xmm) -> Option<Divergence> {
    let known = before.xmm_known(register);
    if known == 0 {
        return None;
    }
    let expected = before.xmm(register) & known;
    let actual = (after.xmm_known(register) & known == known).then(|| after.xmm(register) & known);
    let vector = |bits: u128| ObservedValue::Vector {
        low: bits as u64,
        high: (bits >> 64) as u64,
    };
    (actual != Some(expected)).then(|| {
        divergence(
            Observable::Xmm { register },
            vector(expected),
            actual.map_or(ObservedValue::Absent, vector),
        )
    })
}

/// Memory at or above the final RSP (equal on both sides by now): bytes the
/// run wrote in the stack, and the whole argument area. Pages are read-only.
fn memory_divergence(before: &Machine, after: &Machine, layout: &Layout) -> Option<Divergence> {
    let byte = |machine: &Machine, va: u64| {
        if va < ARGUMENT_AREA {
            machine.written_byte(va).map(|(byte, _)| byte)
        } else {
            machine
                .read_memory(va, Width::W8)
                .ok()
                .map(|bits| bits as u8)
        }
    };
    let start = before.register(Gpr::Rsp).max(layout.stack_base());
    let end = layout.argument_end();
    let first = (start..end).find(|&va| byte(before, va) != byte(after, va))?;
    let (expected, actual) = match (byte(before, first), byte(after, first)) {
        (Some(_), Some(_)) => {
            let (expected, actual) = (first..end)
                .map_while(|va| match (byte(before, va), byte(after, va)) {
                    (Some(expected), Some(actual)) if expected != actual => {
                        Some((expected, actual))
                    }
                    _ => None,
                })
                .take(MAX_DIVERGENT_BYTES)
                .unzip();
            (
                ObservedValue::Bytes { bytes: expected },
                ObservedValue::Bytes { bytes: actual },
            )
        }
        (Some(expected), None) => (
            ObservedValue::Bytes {
                bytes: vec![expected],
            },
            ObservedValue::Absent,
        ),
        (None, Some(actual)) => (
            ObservedValue::Absent,
            ObservedValue::Bytes {
                bytes: vec![actual],
            },
        ),
        (None, None) => return None,
    };
    Some(divergence(
        Observable::Memory { va: first },
        expected,
        actual,
    ))
}

fn coverage(function: &Function, directions: &BTreeSet<(u64, bool)>) -> Coverage {
    let branches = function
        .instructions
        .iter()
        .filter(|instruction| matches!(instruction.operation, Operation::Branch { .. }))
        .count();
    let count = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
    Coverage {
        branch_directions: count(directions.len()),
        total_branch_directions: count(branches.saturating_mul(2)),
        instructions: None,
        total_instructions: count(function.instructions.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Alu, Condition, Extend, FlagEffects, Instruction, Source};

    const ENTRY: u64 = 0x1400_01000;
    const GLOBAL: u64 = 0x1400_03000;

    /// Returns 0 when ecx is 0 and 1 otherwise.
    const SIGN: [u8; 13] = [
        0x85, 0xc9, // +0  test ecx, ecx
        0x74, 0x06, // +2  je zero
        0xb8, 1, 0, 0, 0,    // +4  mov eax, 1
        0xc3, // +9  ret
        0x31, 0xc0, // +10 zero: xor eax, eax
        0xc3, // +12 ret
    ];

    /// Returns 7 only when ecx is 0x1234abcd.
    const GUARD: [u8; 17] = [
        0x81, 0xf9, 0xcd, 0xab, 0x34, 0x12, // +0  cmp ecx, 0x1234abcd
        0x75, 0x06, // +6  jne skip
        0xb8, 7, 0, 0, 0,    // +8  mov eax, 7
        0xc3, // +13 ret
        0x31, 0xc0, // +14 skip: xor eax, eax
        0xc3, // +16 ret
    ];

    const PUSH_POP: [u8; 5] = [
        0x53, // +0 push rbx
        0x5b, // +1 pop rbx
        0x89, 0xc8, // +2 mov eax, ecx
        0xc3, // +4 ret
    ];

    const HOME_STORE: [u8; 8] = [
        0x48, 0x89, 0x4c, 0x24, 0x08, // +0 mov [rsp+8], rcx
        0x89, 0xc8, // +5 mov eax, ecx
        0xc3, // +7 ret
    ];

    const SPARE: [u8; 4] = [
        0x89, 0xc8, // +0 mov eax, ecx
        0x90, // +2 nop
        0xc3, // +3 ret
    ];

    const CALL_POP: [u8; 7] = [
        0xe8, 0, 0, 0, 0,    // +0 call $+5
        0x58, // +5 pop rax
        0xc3, // +6 ret
    ];

    const EXTERNAL_CALL: [u8; 14] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0xe8, 0xf7, 0x0f, 0, 0, // +4  call ENTRY+0x1000
        0x48, 0x83, 0xc4, 0x28, // +9  add rsp, 0x28
        0xc3, // +13 ret
    ];

    const DIVIDE: [u8; 10] = [
        0xb8, 100, 0, 0, 0, // +0 mov eax, 100
        0x31, 0xd2, // +5 xor edx, edx
        0xf7, 0xf1, // +7 div ecx
        0xc3, // +9 ret
    ];

    const LOAD_GLOBAL: [u8; 9] = [
        0x8b, 0x05, 0xfa, 0x1f, 0, 0, // +0 mov eax, [rip+0x1ffa] (GLOBAL)
        0x01, 0xc8, // +6 add eax, ecx
        0xc3, // +8 ret
    ];

    /// External call targets: outside every fixture.
    const ALPHA: u64 = ENTRY + 0x1000;
    const BETA: u64 = ENTRY + 0x2000;

    const TWO_CALLS: [u8; 19] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0xe8, 0xf7, 0x0f, 0, 0, // +4  call ALPHA
        0xe8, 0xf2, 0x1f, 0, 0, // +9  call BETA
        0x48, 0x83, 0xc4, 0x28, // +14 add rsp, 0x28
        0xc3, // +18 ret
    ];

    const ARGUMENT_CALLS: [u8; 29] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0xb9, 1, 0, 0, 0, // +4  mov ecx, 1
        0xe8, 0xf2, 0x0f, 0, 0, // +9  call ALPHA
        0xb9, 2, 0, 0, 0, // +14 mov ecx, 2
        0xe8, 0xe8, 0x0f, 0, 0, // +19 call ALPHA
        0x48, 0x83, 0xc4, 0x28, // +24 add rsp, 0x28
        0xc3, // +28 ret
    ];

    const STACK_ARGUMENT: [u8; 23] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0x48, 0xc7, 0x44, 0x24, 0x20, 5, 0, 0, 0, // +4  mov qword [rsp+0x20], 5
        0xe8, 0xee, 0x0f, 0, 0, // +13 call ALPHA
        0x48, 0x83, 0xc4, 0x28, // +18 add rsp, 0x28
        0xc3, // +22 ret
    ];

    const CALL_RESULT: [u8; 17] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0xe8, 0xf7, 0x0f, 0, 0, // +4  call ALPHA
        0x83, 0xc0, 0x01, // +9  add eax, 1
        0x48, 0x83, 0xc4, 0x28, // +12 add rsp, 0x28
        0xc3, // +16 ret
    ];

    const PUSH_RET: [u8; 2] = [
        0x51, // +0 push rcx
        0xc3, // +1 ret
    ];

    const PUSH_CONSTANT_RET: [u8; 7] = [
        0xb8, 0, 0x10, 0, 0,    // +0 mov eax, 0x1000
        0x50, // +5 push rax
        0xc3, // +6 ret
    ];

    const SLOT_OVERWRITE: [u8; 5] = [
        0x48, 0x89, 0x0c, 0x24, // +0 mov [rsp], rcx
        0xc3, // +4 ret
    ];

    const JUMP_REGISTER: [u8; 2] = [0xff, 0xe1]; // +0 jmp rcx

    const CALL_INSTRUCTION: [u8; 8] = [
        0xe8, 2, 0, 0, 0, // +0 call ENTRY+7 (the ret)
        0x89, 0xc8, // +5 mov eax, ecx
        0xc3, // +7 ret
    ];

    const CALL_MIDDLE: [u8; 8] = [
        0xe8, 1, 0, 0, 0, // +0 call ENTRY+6 (inside mov eax, ecx)
        0x89, 0xc8, // +5 mov eax, ecx
        0xc3, // +7 ret
    ];

    const CALL_SELF: [u8; 10] = [
        0x48, 0x8d, 0x05, 0xf9, 0xff, 0xff, 0xff, // +0 lea rax, [rip-7] (ENTRY)
        0xff, 0xd0, // +7 call rax
        0xc3, // +9 ret
    ];

    /// A 32-bit fifth argument: the upper half of its slot stays unwritten.
    const DWORD_ARGUMENT: [u8; 22] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0xc7, 0x44, 0x24, 0x20, 5, 0, 0, 0, // +4  mov dword [rsp+0x20], 5
        0xe8, 0xef, 0x0f, 0, 0, // +12 call ALPHA
        0x48, 0x83, 0xc4, 0x28, // +17 add rsp, 0x28
        0xc3, // +21 ret
    ];

    /// A 32-bit fifth argument, then a 64-bit sixth one.
    const MIXED_ARGUMENTS: [u8; 31] = [
        0x48, 0x83, 0xec, 0x38, // +0  sub rsp, 0x38
        0xc7, 0x44, 0x24, 0x20, 3, 0, 0, 0, // +4  mov dword [rsp+0x20], 3
        0x48, 0xc7, 0x44, 0x24, 0x28, 7, 0, 0, 0, // +12 mov qword [rsp+0x28], 7
        0xe8, 0xe6, 0x0f, 0, 0, // +21 call ALPHA
        0x48, 0x83, 0xc4, 0x38, // +26 add rsp, 0x38
        0xc3, // +30 ret
    ];

    /// RDX, R8 and R9 set before a call; RCX comes from the input.
    const REGISTER_ARGUMENTS: [u8; 31] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0xba, 2, 0, 0, 0, // +4  mov edx, 2
        0x41, 0xb8, 3, 0, 0, 0, // +9  mov r8d, 3
        0x41, 0xb9, 4, 0, 0, 0, // +15 mov r9d, 4
        0xe8, 0xe6, 0x0f, 0, 0, // +21 call ALPHA
        0x48, 0x83, 0xc4, 0x28, // +26 add rsp, 0x28
        0xc3, // +30 ret
    ];

    /// XMM0 and XMM3 set from RCX before a call, every bit defined (`movq`
    /// zeroes the upper half). RCX is also stored at `[rsp]`, which
    /// `XMM_LOW_ONLY` loads.
    const XMM_ARGUMENTS: [u8; 28] = [
        0x48, 0x83, 0xec, 0x28, // +0  sub rsp, 0x28
        0x48, 0x89, 0x0c, 0x24, // +4  mov [rsp], rcx
        0x66, 0x48, 0x0f, 0x6e, 0xc1, // +8  movq xmm0, rcx
        0x66, 0x48, 0x0f, 0x6e, 0xd9, // +13 movq xmm3, rcx
        0xe8, 0xe9, 0x0f, 0, 0, // +18 call ALPHA
        0x48, 0x83, 0xc4, 0x28, // +23 add rsp, 0x28
        0xc3, // +27 ret
    ];

    /// `XMM_ARGUMENTS` with XMM0 loaded from `[rsp]`: its low 64 bits are
    /// RCX and its upper 64 bits come from stack bytes no input defines.
    fn xmm_low_only() -> [u8; 28] {
        let mut bytes = XMM_ARGUMENTS;
        bytes[8..13].copy_from_slice(&[0x0f, 0x10, 0x04, 0x24, 0x90]); // movups xmm0, [rsp]; nop
        bytes
    }

    const STORE_GLOBAL: [u8; 9] = [
        0x89, 0x0d, 0xfa, 0x1f, 0, 0, // +0 mov [rip+0x1ffa], ecx (GLOBAL)
        0x89, 0xc8, // +6 mov eax, ecx
        0xc3, // +8 ret
    ];

    /// A store 20 KiB below RSP: below the default 16 KiB stack.
    const STORE_DEEP: [u8; 10] = [
        0x89, 0x8c, 0x24, 0x00, 0xb0, 0xff, 0xff, // +0 mov [rsp-0x5000], ecx
        0x89, 0xc8, // +7 mov eax, ecx
        0xc3, // +9 ret
    ];

    /// Faults on ecx = 0 before it reads GLOBAL.
    const DIVIDE_LOAD: [u8; 16] = [
        0xb8, 100, 0, 0, 0, // +0  mov eax, 100
        0x31, 0xd2, // +5  xor edx, edx
        0xf7, 0xf1, // +7  div ecx
        0x8b, 0x05, 0xf1, 0x1f, 0, 0,    // +9  mov eax, [rip+0x1ff1] (GLOBAL)
        0xc3, // +15 ret
    ];

    /// `DIVIDE_LOAD` with the load hoisted above the division.
    const HOISTED_LOAD: [u8; 20] = [
        0x44, 0x8b, 0x1d, 0xf9, 0x1f, 0, 0, // +0  mov r11d, [rip+0x1ff9] (GLOBAL)
        0xb8, 100, 0, 0, 0, // +7  mov eax, 100
        0x31, 0xd2, // +12 xor edx, edx
        0xf7, 0xf1, // +14 div ecx
        0x44, 0x89, 0xd8, // +16 mov eax, r11d
        0xc3, // +19 ret
    ];

    fn lift(bytes: &[u8]) -> Function {
        let decoded = crate::disasm::disassemble_linear(bytes, ENTRY, 64);
        crate::ir::lift_function(
            Some(0x1400_00000),
            ENTRY,
            &decoded,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap()
    }

    /// The function with one operation replaced, as a `ReplaceOp` edit does.
    fn replace(function: &Function, offset: u64, operation: Operation) -> Function {
        let mut edited = function.clone();
        let instruction = edited
            .instructions
            .iter_mut()
            .find(|instruction| instruction.source.va == ENTRY + offset)
            .expect("the fixture has an instruction at this offset");
        instruction.operation = operation;
        edited
    }

    fn check(before: &Function, after: &Function, config: &PlanConfig) -> Validation {
        let plan = InputPlan::generate(&[before, after], config).unwrap();
        compare(before, after, &plan, Cancellation::NEVER)
    }

    fn defaults(before: &Function, after: &Function) -> Validation {
        check(before, after, &PlanConfig::default())
    }

    fn register(parent: Gpr, part: RegisterPart) -> Register {
        Register { parent, part }
    }

    fn read(parent: Gpr, part: RegisterPart) -> Value {
        Value::Read {
            location: Location::Register {
                register: register(parent, part),
            },
        }
    }

    fn move_immediate(parent: Gpr, part: RegisterPart, bits: u64) -> Operation {
        Operation::Move {
            destination: Location::Register {
                register: register(parent, part),
            },
            source: Value::Immediate {
                width: part.width(),
                bits,
            },
            extend: Extend::None,
        }
    }

    fn rcx(input: &Input) -> Option<u64> {
        input
            .registers
            .iter()
            .find(|entry| entry.register == Gpr::Rcx)
            .map(|entry| entry.value)
    }

    /// Runs one input of `plan` and expects a return.
    fn run_input(function: &Function, plan: &InputPlan, index: usize) -> Box<Returned> {
        let code = Code::new(function);
        match run(&code, plan, &plan.inputs()[index], Cancellation::NEVER) {
            Ok(Completed::Returned(returned)) => returned,
            Ok(Completed::Fault(fault)) => panic!("unexpected fault: {}", fault.message),
            Err(stop) => panic!("unexpected stop: {:?}", stop.reason),
        }
    }

    /// The fixed pattern of home-space slot `slot` (no input sets it).
    fn home(slot: u64) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|byte| {
            0x5a ^ (slot * 8 + byte as u64) as u8
        }))
    }

    fn rejection(validation: Validation) -> (Input, Divergence) {
        match validation {
            Validation::Rejected {
                counterexample,
                divergence,
            } => (counterexample, divergence),
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn equal_and_equivalent_pairs_pass_sixty_four_inputs() {
        let before = lift(&SIGN);
        let expected_coverage = Coverage {
            branch_directions: 2,
            total_branch_directions: 2,
            instructions: None,
            total_instructions: 6,
        };
        assert_eq!(
            defaults(&before, &before.clone()),
            Validation::Tested {
                inputs: 64,
                seed: DEFAULT_SEED,
                coverage: expected_coverage,
            }
        );
        // `cmp ecx, 0` sets ZF exactly as `test ecx, ecx` does.
        let compare_zero = Operation::Compare {
            left: read(Gpr::Rcx, RegisterPart::Low32),
            operator: Alu::Subtract,
            right: Value::Immediate {
                width: Width::W32,
                bits: 0,
            },
            flags: FlagEffects::Arithmetic,
        };
        assert_eq!(
            defaults(&before, &replace(&before, 0, compare_zero)),
            Validation::Tested {
                inputs: 64,
                seed: DEFAULT_SEED,
                coverage: expected_coverage,
            }
        );
    }

    #[test]
    fn direction_changes_are_observed_at_return_and_at_call_entry() {
        for (code, observable) in [
            (
                &[0xfd, 0xc3][..],
                Observable::Flag {
                    flag: FlagName::Direction,
                },
            ),
            (
                &[0xfd, 0xe8, 0xfa, 0, 0, 0, 0xfc, 0xc3],
                Observable::CallDirection { index: 0 },
            ),
        ] {
            let before = lift(code);
            let after = replace(&before, 0, Operation::SetDirection { backwards: false });
            let (_, difference) = rejection(defaults(&before, &after));
            assert_eq!(difference.observable, observable);
            assert_eq!(difference.expected, ObservedValue::Bits { bits: 1 });
            assert_eq!(difference.actual, ObservedValue::Bits { bits: 0 });
        }
    }

    #[test]
    fn branch_flip_is_rejected_with_a_replayable_counterexample() {
        let before = lift(&SIGN);
        let flipped = replace(
            &before,
            2,
            Operation::Branch {
                condition: Condition::NotEqual,
                target_va: ENTRY + 10,
                fallthrough_va: ENTRY + 4,
            },
        );
        let (counterexample, divergence) = rejection(defaults(&before, &flipped));
        assert_eq!(counterexample.index, 0);
        assert_eq!(counterexample.origin, InputOrigin::Boundary);
        assert_eq!(rcx(&counterexample), Some(0));
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::Register { register: Gpr::Rax },
                expected: ObservedValue::Bits { bits: 0 },
                actual: ObservedValue::Bits { bits: 1 },
                first_va: None,
            }
        );

        let replay =
            InputPlan::from_inputs(vec![counterexample.clone()], &PlanConfig::default()).unwrap();
        let (replayed, again) = rejection(compare(&before, &flipped, &replay, Cancellation::NEVER));
        assert_eq!((replayed, again), (counterexample, divergence));
        assert!(matches!(
            compare(&before, &before, &replay, Cancellation::NEVER),
            Validation::Tested { inputs: 1, .. }
        ));
    }

    #[test]
    fn a_candidate_that_reads_an_undefined_flag_is_inconclusive() {
        let before = lift(&SIGN);
        // imul leaves ZF undefined, and the je after it reads ZF.
        let multiply = Operation::Multiply {
            destination: register(Gpr::Rcx, RegisterPart::Low32),
            left: read(Gpr::Rcx, RegisterPart::Low32),
            right: read(Gpr::Rcx, RegisterPart::Low32),
        };
        assert_eq!(
            defaults(&before, &replace(&before, 0, multiply)),
            Validation::Inconclusive {
                reason: InconclusiveReason::UndefinedFlag {
                    flag: FlagName::Zero
                }
            }
        );
    }

    #[test]
    fn a_harvested_constant_reaches_a_block_random_inputs_miss() {
        let before = lift(&GUARD);
        let wrong = replace(&before, 8, move_immediate(Gpr::Rax, RegisterPart::Low32, 8));

        let unharvested = PlanConfig {
            harvest: false,
            ..PlanConfig::default()
        };
        let Validation::Tested {
            inputs, coverage, ..
        } = check(&before, &wrong, &unharvested)
        else {
            panic!("boundary and seeded inputs must miss the guarded block");
        };
        assert_eq!(inputs, 64);
        assert_eq!(
            (coverage.branch_directions, coverage.total_branch_directions),
            (1, 2)
        );

        let (counterexample, divergence) = rejection(defaults(&before, &wrong));
        assert_eq!(counterexample.origin, InputOrigin::Harvested);
        assert_eq!(rcx(&counterexample), Some(0x1234_abcd));
        assert_eq!(
            (divergence.expected, divergence.actual),
            (
                ObservedValue::Bits { bits: 7 },
                ObservedValue::Bits { bits: 8 }
            )
        );
        let plan = InputPlan::generate(&[&before], &PlanConfig::default()).unwrap();
        let harvested: Vec<_> = plan
            .inputs()
            .iter()
            .filter(|input| input.origin == InputOrigin::Harvested)
            .map(|input| rcx(input).unwrap())
            .collect();
        assert_eq!(harvested, [0x1234_abcd, 0x1234_abce, 0x1234_abcc]);
    }

    #[test]
    fn removing_a_balanced_push_pop_ignores_the_dead_write_below_rsp() {
        let before = lift(&PUSH_POP);
        let after = replace(&replace(&before, 0, Operation::Nop), 1, Operation::Nop);
        assert!(matches!(
            defaults(&before, &after),
            Validation::Tested { inputs: 64, .. }
        ));
    }

    #[test]
    fn writes_at_or_above_the_final_rsp_are_compared() {
        let before = lift(&HOME_STORE);
        let (counterexample, divergence) =
            rejection(defaults(&before, &replace(&before, 0, Operation::Nop)));
        assert_eq!(rcx(&counterexample), Some(0));
        let pattern: Vec<u8> = (0..8).map(|offset| 0x5a ^ offset).collect();
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::Memory { va: ARGUMENT_AREA },
                expected: ObservedValue::Bytes { bytes: vec![0; 8] },
                actual: ObservedValue::Bytes { bytes: pattern },
                first_va: None,
            }
        );
    }

    #[test]
    fn a_clobbered_nonvolatile_register_is_rejected() {
        let before = lift(&SPARE);
        let clobber = Operation::Move {
            destination: Location::Register {
                register: register(Gpr::Rbx, RegisterPart::Full64),
            },
            source: read(Gpr::Rcx, RegisterPart::Full64),
            extend: Extend::None,
        };
        let (_, divergence) = rejection(defaults(&before, &replace(&before, 2, clobber)));
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::Register { register: Gpr::Rbx },
                expected: ObservedValue::Bits {
                    bits: callee_saved_default(Gpr::Rbx)
                },
                actual: ObservedValue::Bits { bits: 0 },
                first_va: None,
            }
        );
    }

    #[test]
    fn call_pop_on_the_before_side_is_inconclusive_not_tested() {
        let before = lift(&CALL_POP);
        assert!(matches!(
            before.instructions[0].operation,
            Operation::Call {
                target: Target::Direct { va },
                return_va,
            } if va == ENTRY + 5 && return_va == ENTRY + 5
        ));
        let after = replace(
            &replace(&before, 0, Operation::Nop),
            5,
            move_immediate(Gpr::Rax, RegisterPart::Full64, ENTRY + 5),
        );
        assert!(matches!(
            defaults(&after, &after),
            Validation::Tested { inputs: 64, .. }
        ));
        assert_eq!(
            defaults(&before, &after),
            Validation::Inconclusive {
                reason: InconclusiveReason::IntraFunctionCall { va: ENTRY }
            }
        );
    }

    /// T03-P2a's `an_unmodeled_external_call_is_inconclusive`, inverted by
    /// T03-P2b: an unmodeled external call is now a call event.
    #[test]
    fn an_unmodeled_external_call_is_a_call_event_not_inconclusive() {
        let before = lift(&EXTERNAL_CALL);
        assert_eq!(
            defaults(&before, &before.clone()),
            Validation::Tested {
                inputs: 64,
                seed: DEFAULT_SEED,
                coverage: Coverage {
                    branch_directions: 0,
                    total_branch_directions: 0,
                    instructions: None,
                    total_instructions: 4,
                },
            }
        );
        let plan = InputPlan::generate(&[&before], &PlanConfig::default()).unwrap();
        let returned = run_input(&before, &plan, 0);
        let events: Vec<_> = returned.calls.iter().map(|call| &call.event).collect();
        assert_eq!(
            events,
            [&CallEvent {
                source: before.instructions[1].source,
                target: ALPHA,
                direction_flag: None,
                arguments: [Some(0); 4],
                xmm_arguments: [super::super::XmmArgument {
                    bits: 0,
                    known: u128::MAX,
                }; 4],
                stack_arguments: vec![None, Some(RETURN_ADDRESS), Some(home(0)), Some(home(1))],
            }]
        );
    }

    #[test]
    fn model_stops_are_inconclusive() {
        let mut overlapping = lift(&SIGN);
        overlapping.instructions.insert(
            1,
            Instruction {
                source: Source {
                    va: ENTRY + 1,
                    rva: None,
                    byte_len: 1,
                },
                operation: Operation::Nop,
            },
        );
        let cases = [
            (
                overlapping,
                InconclusiveReason::OverlappingSpans { va: ENTRY + 1 },
            ),
            (
                lift(&[0xeb, 0xfe]),
                InconclusiveReason::Budget {
                    budget: BudgetKind::Steps,
                },
            ),
            (
                lift(&[0xcc]),
                InconclusiveReason::UnsupportedOperation { va: ENTRY },
            ),
            (
                // lea eax, [r10+1]: R10 is no Win64 input.
                lift(&[0x41, 0x8d, 0x42, 0x01, 0xc3]),
                InconclusiveReason::UninitializedRegister {
                    register: register(Gpr::R10, RegisterPart::Full64),
                },
            ),
            (
                lift(&LOAD_GLOBAL),
                InconclusiveReason::UninitializedMemory { va: GLOBAL },
            ),
            (
                // More instructions than the evaluator indexes.
                Function {
                    instructions: (0..=u64::from(MAX_INSTRUCTION_COUNT))
                        .map(|offset| Instruction {
                            source: Source {
                                va: ENTRY + offset,
                                rva: None,
                                byte_len: 1,
                            },
                            operation: Operation::Nop,
                        })
                        .collect(),
                    ..lift(&SPARE)
                },
                InconclusiveReason::Budget {
                    budget: BudgetKind::Instructions,
                },
            ),
        ];
        for (function, reason) in cases {
            assert_eq!(
                defaults(&function, &function),
                Validation::Inconclusive { reason }
            );
        }
        let cancelled = || true;
        let plan = InputPlan::generate(&[], &PlanConfig::default()).unwrap();
        let function = lift(&SIGN);
        assert_eq!(
            compare(&function, &function, &plan, Cancellation::new(&cancelled)),
            Validation::Inconclusive {
                reason: InconclusiveReason::Cancelled
            }
        );
    }

    #[test]
    fn plan_accessors_reproduce_the_state_and_call_model_compare_uses() {
        let config = PlanConfig {
            stack_arguments: 3,
            ..PlanConfig::default()
        };
        let plan = InputPlan::generate(&[], &config).unwrap();
        let [first, second, ..] = plan.inputs() else {
            panic!("a default plan has at least two inputs");
        };
        // The call model is per input, replayable, and carries the layout.
        let calls = plan.external_calls(first);
        assert_eq!(calls.stack_arguments, 3);
        assert_eq!(calls.seed, plan.external_calls(first).seed);
        assert_eq!(calls.seed, call_seed(plan.seed(), first));
        assert_ne!(calls.seed, plan.external_calls(second).seed);
        // Another plan seed gives the same input other call results.
        let reseeded = InputPlan::from_inputs(
            vec![first.clone()],
            &PlanConfig {
                seed: config.seed ^ 1,
                ..config.clone()
            },
        )
        .unwrap();
        assert_ne!(
            reseeded.external_calls(&reseeded.inputs()[0]).seed,
            calls.seed
        );
        // The machine is the callee entry state compare runs from.
        let machine = plan.machine(first).unwrap();
        let rsp = machine.known_register(Gpr::Rsp).unwrap();
        assert_eq!(rsp, plan.layout.initial_rsp());
        for entry in &first.registers {
            assert_eq!(
                machine.known_register(entry.register).unwrap(),
                entry.value,
                "{:?}",
                entry.register
            );
        }
        assert_eq!(
            plan.machine(first)
                .unwrap()
                .known_register(Gpr::Rbx)
                .unwrap(),
            callee_saved_default(Gpr::Rbx)
        );
    }

    #[test]
    fn agreed_faults_are_not_counted_and_a_removed_fault_is_rejected() {
        let before = lift(&DIVIDE);
        let plan = InputPlan::generate(&[&before], &PlanConfig::default()).unwrap();
        let zero_divisors = plan
            .inputs()
            .iter()
            .filter(|input| rcx(input).unwrap() as u32 == 0)
            .count();
        assert!(zero_divisors >= 1);
        assert_eq!(
            compare(&before, &before, &plan, Cancellation::NEVER),
            Validation::Tested {
                inputs: (64 - zero_divisors) as u32,
                seed: DEFAULT_SEED,
                coverage: Coverage {
                    branch_directions: 0,
                    total_branch_directions: 0,
                    instructions: None,
                    total_instructions: 4,
                },
            }
        );

        let (counterexample, divergence) =
            rejection(defaults(&before, &replace(&before, 7, Operation::Nop)));
        assert_eq!(counterexample.index, 0);
        assert_eq!(divergence.observable, Observable::Termination);
        assert_eq!(
            divergence.expected,
            ObservedValue::Stopped {
                va: Some(ENTRY + 7),
                message: EvalError::DivideByZero(ENTRY + 7).to_string(),
            }
        );
        assert_eq!(
            divergence.actual,
            ObservedValue::Returned {
                return_address: RETURN_ADDRESS
            }
        );

        let all_zero = PlanConfig {
            inputs: 1,
            ..PlanConfig::default()
        };
        assert_eq!(
            check(&before, &before, &all_zero),
            Validation::Inconclusive {
                reason: InconclusiveReason::NoComparableInputs
            }
        );
    }

    #[test]
    fn read_only_pages_back_global_reads() {
        let before = lift(&LOAD_GLOBAL);
        let mut bytes = 0x1122_3344u32.to_le_bytes().to_vec();
        bytes.resize(64, 0);
        let config = PlanConfig {
            pages: vec![MemoryInput { va: GLOBAL, bytes }],
            ..PlanConfig::default()
        };
        let folded = replace(
            &before,
            0,
            move_immediate(Gpr::Rax, RegisterPart::Low32, 0x1122_3344),
        );
        assert!(matches!(
            check(&before, &folded, &config),
            Validation::Tested { inputs: 64, .. }
        ));
        let wrong = replace(
            &before,
            0,
            move_immediate(Gpr::Rax, RegisterPart::Low32, 0x1122_3345),
        );
        assert!(check(&before, &wrong, &config).is_rejected());
    }

    #[test]
    fn plans_are_deterministic_ordered_and_bounded() {
        let function = lift(&GUARD);
        let config = PlanConfig::default();
        let plan = InputPlan::generate(&[&function], &config).unwrap();
        assert_eq!(plan, InputPlan::generate(&[&function], &config).unwrap());
        assert_eq!(plan.inputs().len(), 64);
        assert!(
            plan.inputs()
                .iter()
                .enumerate()
                .all(|(index, input)| input.index == index as u32)
        );
        let origins: Vec<_> = plan.inputs().iter().map(|input| input.origin).collect();
        assert!(origins[..12].iter().all(|&o| o == InputOrigin::Boundary));
        assert!(origins[12..15].iter().all(|&o| o == InputOrigin::Harvested));
        assert!(origins[15..].iter().all(|&o| o == InputOrigin::Seeded));
        assert_eq!(
            plan.inputs()[0].memory[0],
            MemoryInput {
                va: ARGUMENT_AREA + 32,
                bytes: vec![0; 8],
            }
        );
        let reseeded = InputPlan::generate(
            &[&function],
            &PlanConfig {
                seed: 1,
                ..config.clone()
            },
        )
        .unwrap();
        assert_ne!(plan.inputs()[20..], reseeded.inputs()[20..]);
        assert_eq!(plan.inputs()[..12], reseeded.inputs()[..12]);

        let flipped = replace(
            &function,
            8,
            move_immediate(Gpr::Rax, RegisterPart::Low32, 8),
        );
        let first = serde_json::to_vec(&defaults(&function, &flipped)).unwrap();
        assert_eq!(
            first,
            serde_json::to_vec(&defaults(&function, &flipped)).unwrap()
        );

        let invalid = |config: PlanConfig| InputPlan::generate(&[], &config).unwrap_err();
        assert_eq!(
            invalid(PlanConfig {
                inputs: 0,
                ..config.clone()
            }),
            PlanError::InputCount(0)
        );
        assert_eq!(
            invalid(PlanConfig {
                inputs: MAX_VALIDATOR_INPUTS + 1,
                ..config.clone()
            }),
            PlanError::InputCount(MAX_VALIDATOR_INPUTS as usize + 1)
        );
        assert_eq!(
            invalid(PlanConfig {
                stack_bytes: 100,
                ..config.clone()
            }),
            PlanError::StackSize(100)
        );
        assert_eq!(
            invalid(PlanConfig {
                max_steps: 0,
                ..config.clone()
            }),
            PlanError::Steps(0)
        );
        let page = |va: u64, len: usize| MemoryInput {
            va,
            bytes: vec![0; len],
        };
        assert_eq!(
            invalid(PlanConfig {
                pages: vec![page(GLOBAL, 32), page(GLOBAL + 16, 32)],
                ..config.clone()
            }),
            PlanError::Page(GLOBAL + 16)
        );
        assert_eq!(
            invalid(PlanConfig {
                pages: vec![page(ARGUMENT_AREA, 8)],
                ..config.clone()
            }),
            PlanError::Page(ARGUMENT_AREA)
        );
        assert_eq!(
            invalid(PlanConfig {
                pages: vec![page(GLOBAL, MAX_PAGE_BYTES + 1)],
                ..config.clone()
            }),
            PlanError::PageBudget
        );

        let supplied = |registers: Vec<RegisterInput>, memory: Vec<MemoryInput>| Input {
            index: 9,
            origin: InputOrigin::Supplied,
            registers,
            xmm: Vec::new(),
            memory,
        };
        let entry = |register, value| RegisterInput { register, value };
        let rsp = supplied(vec![entry(Gpr::Rsp, 0)], Vec::new());
        let twice = supplied(vec![entry(Gpr::Rcx, 0), entry(Gpr::Rcx, 1)], Vec::new());
        let outside = supplied(Vec::new(), vec![page(GLOBAL, 8)]);
        for input in [rsp, twice, outside] {
            assert!(matches!(
                InputPlan::from_inputs(vec![input], &config),
                Err(PlanError::Input { index: 0, .. })
            ));
        }
        let replay = InputPlan::from_inputs(
            vec![supplied(vec![entry(Gpr::Rcx, 5)], Vec::new())],
            &config,
        )
        .unwrap();
        assert_eq!(replay.inputs()[0].index, 0);
        assert_eq!(replay.inputs()[0].origin, InputOrigin::Supplied);
    }

    #[test]
    fn the_validator_adapter_checks_function_scope_only() {
        let validator: Box<dyn Validator<Function>> = Box::new(Differential::default());
        let function = lift(&SIGN);
        assert!(matches!(
            validator.check(&function, &function, Scope::Function, Cancellation::NEVER),
            Validation::Tested { inputs: 64, .. }
        ));
        // The adapter really compares: a flipped branch is rejected.
        let flipped = replace(
            &function,
            2,
            Operation::Branch {
                condition: Condition::NotEqual,
                target_va: ENTRY + 10,
                fallthrough_va: ENTRY + 4,
            },
        );
        assert!(
            validator
                .check(&function, &flipped, Scope::Function, Cancellation::NEVER)
                .is_rejected()
        );
        assert!(matches!(
            validator.check(
                &function,
                &function,
                Scope::Region {
                    start_va: ENTRY,
                    end_va: ENTRY + 4
                },
                Cancellation::NEVER
            ),
            Validation::Inconclusive {
                reason: InconclusiveReason::Evaluator { .. }
            }
        ));
        let budgets = Budgets {
            max_validator_inputs: 8,
            max_steps_per_input: 500,
            ..Budgets::default()
        };
        let config = PlanConfig::from_budgets(&budgets);
        assert_eq!((config.inputs, config.max_steps), (8, 500));
    }

    fn direct_call(offset: u64, target: u64) -> Operation {
        Operation::Call {
            target: Target::Direct { va: target },
            return_va: ENTRY + offset + 5,
        }
    }

    /// `add rcx, r10` at `part` width: consumes R10, which no input defines.
    fn add_r10(part: RegisterPart) -> Operation {
        Operation::Update {
            destination: Location::Register {
                register: register(Gpr::Rcx, part),
            },
            operator: Alu::Add,
            source: read(Gpr::R10, part),
            flags: FlagEffects::Arithmetic,
        }
    }

    fn call(va: u64, target: u64, arguments: Vec<u64>) -> ObservedValue {
        ObservedValue::Call {
            va,
            target,
            arguments,
        }
    }

    #[test]
    fn swapped_external_calls_are_rejected_at_the_first_differing_event() {
        // Two calls to different targets, swapped.
        let before = lift(&TWO_CALLS);
        let swapped = replace(
            &replace(&before, 4, direct_call(4, BETA)),
            9,
            direct_call(9, ALPHA),
        );
        let (counterexample, divergence) = rejection(defaults(&before, &swapped));
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallEvent { index: 0 },
                expected: call(ENTRY + 4, ALPHA, vec![0; 4]),
                actual: call(ENTRY + 4, BETA, vec![0; 4]),
                first_va: None,
            }
        );

        // Two calls to the same target with swapped arguments.
        let mut bytes = ARGUMENT_CALLS;
        (bytes[5], bytes[15]) = (2, 1);
        let (counterexample, divergence) =
            rejection(defaults(&lift(&ARGUMENT_CALLS), &lift(&bytes)));
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallEvent { index: 0 },
                expected: call(ENTRY + 9, ALPHA, vec![1, 0, 0, 0]),
                actual: call(ENTRY + 9, ALPHA, vec![2, 0, 0, 0]),
                first_va: None,
            }
        );

        // A dropped call is missing at its position.
        let (_, divergence) = rejection(defaults(&before, &replace(&before, 9, Operation::Nop)));
        assert_eq!(divergence.observable, Observable::CallEvent { index: 1 });
        assert!(matches!(
            divergence.expected,
            ObservedValue::Call { va, target: BETA, .. } if va == ENTRY + 9
        ));
        assert_eq!(divergence.actual, ObservedValue::Absent);
    }

    #[test]
    fn an_equivalent_call_moved_to_another_address_is_accepted() {
        let calls = lift(&TWO_CALLS);
        let early = replace(&calls, 9, Operation::Nop);
        let late = replace(
            &replace(&calls, 4, Operation::Nop),
            9,
            direct_call(9, ALPHA),
        );
        assert!(matches!(
            defaults(&early, &late),
            Validation::Tested { inputs: 64, .. }
        ));
        // The two sides really made one call each, from different VAs.
        let plan = InputPlan::generate(&[&early, &late], &PlanConfig::default()).unwrap();
        for index in [0, 20] {
            let (moved_from, moved_to) = (
                run_input(&early, &plan, index).calls,
                run_input(&late, &plan, index).calls,
            );
            let [from] = moved_from.as_slice() else {
                panic!("one call expected: {moved_from:?}");
            };
            let [to] = moved_to.as_slice() else {
                panic!("one call expected: {moved_to:?}");
            };
            assert_eq!(
                (from.event.source.va, to.event.source.va),
                (ENTRY + 4, ENTRY + 9)
            );
            assert_eq!(
                (from.event.target, &from.bytes),
                (to.event.target, &to.bytes)
            );
        }
    }

    #[test]
    fn stack_arguments_in_the_plan_window_are_compared() {
        let five = lift(&STACK_ARGUMENT);
        let mut bytes = STACK_ARGUMENT;
        bytes[9] = 6;
        let six = lift(&bytes);
        // At the call: argument five, then the frame's return slot and the
        // caller's home space, which the original also defined.
        let window = |fifth| vec![0, 0, 0, 0, fifth, RETURN_ADDRESS, home(0), home(1)];
        let (counterexample, divergence) = rejection(defaults(&five, &six));
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallEvent { index: 0 },
                expected: call(ENTRY + 13, ALPHA, window(5)),
                actual: call(ENTRY + 13, ALPHA, window(6)),
                first_va: None,
            }
        );

        // A plan without stack arguments compares register arguments only.
        let narrow = PlanConfig {
            stack_arguments: 0,
            ..PlanConfig::default()
        };
        assert!(matches!(
            check(&five, &six, &narrow),
            Validation::Tested { inputs: 64, .. }
        ));

        // A slot the original left undefined is not compared; one it defined
        // must stay defined.
        let unset = replace(&five, 4, Operation::Nop);
        assert!(matches!(
            defaults(&unset, &five),
            Validation::Tested { inputs: 64, .. }
        ));
        let (_, divergence) = rejection(defaults(&five, &unset));
        assert_eq!(divergence.observable, Observable::CallEvent { index: 0 });
        assert_eq!(divergence.actual, call(ENTRY + 13, ALPHA, vec![0; 4]));
    }

    #[test]
    fn the_state_after_a_call_uses_the_same_seeded_results_on_both_sides() {
        let external = lift(&EXTERNAL_CALL);
        assert!(matches!(
            defaults(&external, &external.clone()),
            Validation::Tested { inputs: 64, .. }
        ));
        let plus_one = lift(&CALL_RESULT);
        let mut bytes = CALL_RESULT;
        bytes[11] = 2;
        let plus_two = lift(&bytes);
        let (counterexample, divergence) = rejection(defaults(&plus_one, &plus_two));
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            divergence.observable,
            Observable::Register { register: Gpr::Rax }
        );
        let (ObservedValue::Bits { bits: expected }, ObservedValue::Bits { bits: actual }) =
            (&divergence.expected, &divergence.actual)
        else {
            panic!("RAX differs as bits: {divergence:?}");
        };
        // Both sides resumed with the same RAX, so only the added constant differs.
        assert_eq!(*actual, u64::from((*expected as u32).wrapping_add(1)));

        let replay =
            InputPlan::from_inputs(vec![counterexample.clone()], &PlanConfig::default()).unwrap();
        assert_eq!(
            rejection(compare(&plus_one, &plus_two, &replay, Cancellation::NEVER)),
            (counterexample, divergence)
        );

        // Call results follow the input's values, not its position.
        let plan = InputPlan::generate(&[&external], &PlanConfig::default()).unwrap();
        let result =
            |plan: &InputPlan, index| run_input(&external, plan, index).machine.register(Gpr::Rax);
        assert_ne!(result(&plan, 0), result(&plan, 1));
        let renumbered =
            InputPlan::from_inputs(vec![plan.inputs()[1].clone()], &PlanConfig::default()).unwrap();
        assert_eq!(result(&renumbered, 0), result(&plan, 1));
    }

    #[test]
    fn a_stop_on_the_rewritten_side_only_is_rejected() {
        let sign = lift(&SIGN);
        // A wrong prune drops the reachable `zero:` block (review T03-P2a).
        let mut pruned = sign.clone();
        pruned
            .instructions
            .retain(|instruction| instruction.source.va < ENTRY + 10);
        let (counterexample, divergence) = rejection(defaults(&sign, &pruned));
        assert_eq!((counterexample.index, rcx(&counterexample)), (0, Some(0)));
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::Termination,
                expected: ObservedValue::Returned {
                    return_address: RETURN_ADDRESS
                },
                actual: ObservedValue::Stopped {
                    va: Some(ENTRY + 10),
                    message: EvalError::MissingInstruction(ENTRY + 10).to_string(),
                },
                first_va: None,
            }
        );

        // A branch whose fallthrough is not the next instruction.
        let malformed = replace(
            &sign,
            2,
            Operation::Branch {
                condition: Condition::Equal,
                target_va: ENTRY + 10,
                fallthrough_va: ENTRY + 9,
            },
        );
        let (_, divergence) = rejection(defaults(&sign, &malformed));
        assert_eq!(
            divergence.actual,
            ObservedValue::Stopped {
                va: Some(ENTRY + 2),
                message: EvalError::InstructionSpan(ENTRY + 2).to_string(),
            }
        );

        // Reads of a register or memory the original never needed. A move of
        // an undefined register only propagates it, so the read is an add.
        let spare = lift(&SPARE);
        let r10 = register(Gpr::R10, RegisterPart::Full64);
        let reads_r10 = replace(&spare, 2, add_r10(RegisterPart::Full64));
        let (_, divergence) = rejection(defaults(&spare, &reads_r10));
        assert_eq!(divergence.observable, Observable::Termination);
        assert_eq!(
            divergence.actual,
            ObservedValue::Stopped {
                va: None,
                message: EvalError::UninitializedRegister(r10).to_string(),
            }
        );
        let global = lift(&LOAD_GLOBAL);
        let folded = replace(
            &global,
            0,
            move_immediate(Gpr::Rax, RegisterPart::Low32, 0x1122_3344),
        );
        let (_, divergence) = rejection(defaults(&folded, &global));
        assert_eq!(
            divergence.actual,
            ObservedValue::Stopped {
                va: None,
                message: EvalError::Memory {
                    access: "read",
                    address: GLOBAL,
                    bytes: 4
                }
                .to_string(),
            }
        );

        // A structural defect is one even where the original faults: here a
        // jump to a VA with no instruction runs before the division.
        let divide = lift(&DIVIDE);
        let nowhere = Operation::Jump {
            target: Target::Direct { va: ENTRY + 0x40 },
        };
        let (counterexample, divergence) =
            rejection(defaults(&divide, &replace(&divide, 5, nowhere)));
        assert_eq!((counterexample.index, rcx(&counterexample)), (0, Some(0)));
        assert_eq!(
            (divergence.expected, divergence.actual),
            (
                ObservedValue::Stopped {
                    va: Some(ENTRY + 7),
                    message: EvalError::DivideByZero(ENTRY + 7).to_string(),
                },
                ObservedValue::Stopped {
                    va: Some(ENTRY + 0x40),
                    message: EvalError::MissingInstruction(ENTRY + 0x40).to_string(),
                }
            )
        );
        // A state defect is one only where the original returns: on ecx = 0
        // the original faults first, so the next input rejects it.
        let (counterexample, divergence) = rejection(defaults(
            &divide,
            &replace(&divide, 7, add_r10(RegisterPart::Full64)),
        ));
        assert_eq!((counterexample.index, rcx(&counterexample)), (1, Some(1)));
        assert_eq!(
            (divergence.expected, divergence.actual),
            (
                ObservedValue::Returned {
                    return_address: RETURN_ADDRESS
                },
                ObservedValue::Stopped {
                    va: None,
                    message: EvalError::UninitializedRegister(r10).to_string(),
                }
            )
        );

        // The same stops on the original side, or on both, stay inconclusive.
        assert!(matches!(
            defaults(&malformed, &sign),
            Validation::Inconclusive {
                reason: InconclusiveReason::Evaluator { .. }
            }
        ));
        let missing = InconclusiveReason::Evaluator {
            message: EvalError::MissingInstruction(ENTRY + 10).to_string(),
        };
        let cases = [
            (&pruned, &sign, missing.clone()),
            (&pruned, &pruned, missing),
            (
                &reads_r10,
                &spare,
                InconclusiveReason::UninitializedRegister { register: r10 },
            ),
            (
                &global,
                &folded,
                InconclusiveReason::UninitializedMemory { va: GLOBAL },
            ),
        ];
        for (before, after, reason) in cases {
            assert_eq!(defaults(before, after), Validation::Inconclusive { reason });
        }
    }

    #[test]
    fn a_later_rejection_outranks_an_earlier_inconclusive_input() {
        // On ecx = 0 the original reads R10, which no input defines.
        let before = replace(&lift(&SIGN), 10, add_r10(RegisterPart::Low32));
        assert_eq!(
            defaults(&before, &before),
            Validation::Inconclusive {
                reason: InconclusiveReason::UninitializedRegister {
                    register: register(Gpr::R10, RegisterPart::Low32)
                }
            }
        );
        let after = replace(&before, 4, move_immediate(Gpr::Rax, RegisterPart::Low32, 2));
        let (counterexample, divergence) = rejection(defaults(&before, &after));
        assert_eq!((counterexample.index, rcx(&counterexample)), (1, Some(1)));
        assert_eq!(
            (divergence.expected, divergence.actual),
            (
                ObservedValue::Bits { bits: 1 },
                ObservedValue::Bits { bits: 2 }
            )
        );
    }

    #[test]
    fn non_frame_returns_and_unresolved_transfers_are_inconclusive() {
        let cases: [(&[u8], InconclusiveReason); 4] = [
            (
                &PUSH_RET,
                InconclusiveReason::NonFrameReturn { va: ENTRY + 1 },
            ),
            (
                &PUSH_CONSTANT_RET,
                InconclusiveReason::NonFrameReturn { va: ENTRY + 6 },
            ),
            (
                &SLOT_OVERWRITE,
                InconclusiveReason::NonFrameReturn { va: ENTRY + 4 },
            ),
            (
                &JUMP_REGISTER,
                InconclusiveReason::UnresolvedTransfer { va: ENTRY },
            ),
        ];
        let spare = lift(&SPARE);
        for (bytes, reason) in cases {
            let function = lift(bytes);
            assert_eq!(
                defaults(&function, &function),
                Validation::Inconclusive {
                    reason: reason.clone()
                },
                "{bytes:02x?}"
            );
            // The same stop on the original side alone.
            assert_eq!(
                defaults(&function, &spare),
                Validation::Inconclusive { reason },
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn a_broken_frame_on_the_rewritten_side_only_is_rejected() {
        let returned = || ObservedValue::Returned {
            return_address: RETURN_ADDRESS,
        };
        let broken = |va: u64| ObservedValue::Stopped {
            va: Some(va),
            message: EvalError::ReturnFrame(va).to_string(),
        };
        // Review T03-P2b PROBE2: a junk pass removes one half of a balanced
        // push/pop, so the `ret` finds RSP off the caller's frame.
        let push_pop = lift(&PUSH_POP);
        let spare = lift(&SPARE);
        let cases = [
            (&push_pop, replace(&push_pop, 1, Operation::Nop), ENTRY + 4),
            (&push_pop, replace(&push_pop, 0, Operation::Nop), ENTRY + 4),
            // A return through something other than the caller's frame where
            // the original returned normally.
            (&spare, lift(&PUSH_RET), ENTRY + 1),
            (&spare, lift(&PUSH_CONSTANT_RET), ENTRY + 6),
            (&spare, lift(&SLOT_OVERWRITE), ENTRY + 4),
        ];
        for (before, after, va) in cases {
            let (counterexample, divergence) = rejection(defaults(before, &after));
            assert_eq!(counterexample.index, 0);
            assert_eq!(
                divergence,
                Divergence {
                    observable: Observable::Termination,
                    expected: returned(),
                    actual: broken(va),
                    first_va: None,
                }
            );
        }
        // An unresolved transfer is a model limit even on the rewritten side
        // alone.
        assert_eq!(
            defaults(&spare, &lift(&JUMP_REGISTER)),
            Validation::Inconclusive {
                reason: InconclusiveReason::UnresolvedTransfer { va: ENTRY }
            }
        );
    }

    #[test]
    fn a_write_outside_the_model_on_the_rewritten_side_only_is_rejected() {
        // Review T03-P2b PROBE3: the candidate stores to a global the
        // original never writes.
        let store = lift(&STORE_GLOBAL);
        let plain = replace(&store, 0, Operation::Nop);
        let write = EvalError::Memory {
            access: "write",
            address: GLOBAL,
            bytes: 4,
        };
        let expected = Divergence {
            observable: Observable::Termination,
            expected: ObservedValue::Returned {
                return_address: RETURN_ADDRESS,
            },
            actual: ObservedValue::Stopped {
                va: None,
                message: write.to_string(),
            },
            first_va: None,
        };
        assert_eq!(rejection(defaults(&plain, &store)).1, expected);
        // The same where the plan maps the global read-only.
        let mapped = PlanConfig {
            pages: vec![MemoryInput {
                va: GLOBAL,
                bytes: vec![0; 64],
            }],
            ..PlanConfig::default()
        };
        assert_eq!(rejection(check(&plain, &store, &mapped)).1, expected);
        // On the original side the write is a model limit.
        assert_eq!(
            defaults(&store, &plain),
            Validation::Inconclusive {
                reason: InconclusiveReason::Evaluator {
                    message: write.to_string()
                }
            }
        );

        // A write just below the modeled stack only shows that the frame
        // outgrew the plan's stack: it stays inconclusive, and a larger
        // stack, where the dead write below RSP is ignored, accepts it.
        let deep = lift(&STORE_DEEP);
        let shallow = replace(&deep, 0, Operation::Nop);
        let address = ARGUMENT_AREA - 8 - 0x5000;
        assert_eq!(
            defaults(&shallow, &deep),
            Validation::Inconclusive {
                reason: InconclusiveReason::Evaluator {
                    message: EvalError::Memory {
                        access: "write",
                        address,
                        bytes: 4
                    }
                    .to_string()
                }
            }
        );
        let larger = PlanConfig {
            stack_bytes: 0x8000,
            ..PlanConfig::default()
        };
        assert!(matches!(
            check(&shallow, &deep, &larger),
            Validation::Tested { inputs: 64, .. }
        ));
    }

    #[test]
    fn a_read_moved_above_a_fault_is_inconclusive_where_the_original_faults() {
        // Review T03-P2b PROBE4: with GLOBAL unmapped, the original faults on
        // ecx = 0 before its load and stops at the load everywhere else.
        let original = lift(&DIVIDE_LOAD);
        let hoisted = lift(&HOISTED_LOAD);
        assert_eq!(
            defaults(&original, &hoisted),
            Validation::Inconclusive {
                reason: InconclusiveReason::UninitializedMemory { va: GLOBAL }
            }
        );
        // With GLOBAL mapped the pair agrees on every input that does not
        // fault, and both sides fault the same way on the others.
        let mut bytes = 0x1122_3344u32.to_le_bytes().to_vec();
        bytes.resize(64, 0);
        let mapped = PlanConfig {
            pages: vec![MemoryInput { va: GLOBAL, bytes }],
            ..PlanConfig::default()
        };
        let plan = InputPlan::generate(&[&original, &hoisted], &mapped).unwrap();
        let zero_divisors = plan
            .inputs()
            .iter()
            .filter(|input| rcx(input).unwrap() as u32 == 0)
            .count();
        assert!(zero_divisors >= 1);
        assert!(matches!(
            compare(&original, &hoisted, &plan, Cancellation::NEVER),
            Validation::Tested { inputs, .. } if inputs as usize == 64 - zero_divisors
        ));
    }

    #[test]
    fn a_narrow_stack_argument_is_compared_on_the_bytes_the_original_defined() {
        // Review T03-P2b PROBE1: a 32-bit store leaves the upper half of the
        // slot unwritten, so the evaluator records the whole slot as unknown.
        let five = lift(&DWORD_ARGUMENT);
        let plan = InputPlan::generate(&[&five], &PlanConfig::default()).unwrap();
        let calls = run_input(&five, &plan, 0).calls;
        let [recorded] = calls.as_slice() else {
            panic!("one call expected");
        };
        assert_eq!(recorded.event.stack_arguments[0], None);
        assert_eq!(
            recorded.bytes[32..40],
            [Some(5), Some(0), Some(0), Some(0), None, None, None, None]
        );

        let mut bytes = DWORD_ARGUMENT;
        bytes[8] = 6;
        let (counterexample, divergence) = rejection(defaults(&five, &lift(&bytes)));
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallArgumentBytes {
                    index: 0,
                    offset: 32
                },
                expected: ObservedValue::Bytes { bytes: vec![5] },
                actual: ObservedValue::Bytes { bytes: vec![6] },
                first_va: None,
            }
        );
        assert_eq!(
            serde_json::to_value(divergence.observable).unwrap(),
            serde_json::json!({"kind": "call_argument_bytes", "index": 0, "offset": 32})
        );

        // Bytes the original left undefined are not compared: a 64-bit store
        // of the same value is accepted, although the call moved.
        let qword = lift(&STACK_ARGUMENT);
        assert!(matches!(
            defaults(&five, &qword),
            Validation::Tested { inputs: 64, .. }
        ));
        // Leaving defined bytes undefined shows in the leading arguments.
        let (_, divergence) = rejection(defaults(&qword, &five));
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallEvent { index: 0 },
                expected: call(
                    ENTRY + 13,
                    ALPHA,
                    vec![0, 0, 0, 0, 5, RETURN_ADDRESS, home(0), home(1)]
                ),
                actual: call(ENTRY + 12, ALPHA, vec![0; 4]),
                first_va: None,
            }
        );

        // A narrow argument hides neither itself nor the full ones after it.
        let mixed = lift(&MIXED_ARGUMENTS);
        for (byte, offset, (from, to)) in [(17, 40, (7, 8)), (8, 32, (3, 4))] {
            let mut bytes = MIXED_ARGUMENTS;
            bytes[byte] = to;
            let (_, divergence) = rejection(defaults(&mixed, &lift(&bytes)));
            assert_eq!(
                divergence,
                Divergence {
                    observable: Observable::CallArgumentBytes { index: 0, offset },
                    expected: ObservedValue::Bytes { bytes: vec![from] },
                    actual: ObservedValue::Bytes { bytes: vec![to] },
                    first_va: None,
                }
            );
        }
    }

    #[test]
    fn register_arguments_are_compared_past_an_undefined_one() {
        // RDX, R8 and R9 each changed alone, named in both events.
        let base = lift(&REGISTER_ARGUMENTS);
        for (byte, position) in [(5, 1), (11, 2), (17, 3)] {
            let mut bytes = REGISTER_ARGUMENTS;
            bytes[byte] = 9;
            let mut changed = vec![0, 2, 3, 4];
            changed[position] = 9;
            let (counterexample, divergence) = rejection(defaults(&base, &lift(&bytes)));
            assert_eq!(counterexample.index, 0);
            assert_eq!(
                divergence,
                Divergence {
                    observable: Observable::CallEvent { index: 0 },
                    expected: call(ENTRY + 21, ALPHA, vec![0, 2, 3, 4]),
                    actual: call(ENTRY + 21, ALPHA, changed),
                    first_va: None,
                }
            );
        }
        // With RCX undefined at the call (it copies R10, which no input
        // defines), the leading arguments are empty, and a change to R8 is
        // still compared and reported by byte.
        let undefined_rcx = |function: &Function| {
            let copy = Operation::Move {
                destination: Location::Register {
                    register: register(Gpr::Rcx, RegisterPart::Full64),
                },
                source: read(Gpr::R10, RegisterPart::Full64),
                extend: Extend::None,
            };
            replace(function, 4, copy)
        };
        let mut bytes = REGISTER_ARGUMENTS;
        bytes[11] = 9;
        let (counterexample, divergence) = rejection(defaults(
            &undefined_rcx(&base),
            &undefined_rcx(&lift(&bytes)),
        ));
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallArgumentBytes {
                    index: 0,
                    offset: 16
                },
                expected: ObservedValue::Bytes { bytes: vec![3] },
                actual: ObservedValue::Bytes { bytes: vec![9] },
                first_va: None,
            }
        );
    }

    /// The value `input` gives `register`.
    fn input_register(input: &Input, register: Gpr) -> u64 {
        input
            .registers
            .iter()
            .find(|entry| entry.register == register)
            .map(|entry| entry.value)
            .expect("every plan input sets the argument registers")
    }

    fn vector(bits: u128) -> ObservedValue {
        ObservedValue::Vector {
            low: bits as u64,
            high: (bits >> 64) as u64,
        }
    }

    #[test]
    fn a_changed_float_argument_in_xmm0_is_rejected() {
        // Review T03-P2b R2-P1: a double argument travels only in XMM0, and
        // the call overwrites XMM0 with seeded results before the end state.
        let before = lift(&XMM_ARGUMENTS);
        assert!(matches!(
            defaults(&before, &before.clone()),
            Validation::Tested { inputs: 64, .. }
        ));
        let plan = InputPlan::generate(&[&before], &PlanConfig::default()).unwrap();
        let calls = run_input(&before, &plan, 20).calls;
        let [recorded] = calls.as_slice() else {
            panic!("one call expected");
        };
        let rcx = u128::from(input_register(&plan.inputs()[20], Gpr::Rcx));
        assert_ne!(rcx, 0);
        let [xmm0, xmm1, xmm2, xmm3] = recorded.event.xmm_arguments;
        assert_eq!((xmm0.bits, xmm3.bits), (rcx, rcx));
        assert!(
            [xmm0, xmm1, xmm2, xmm3]
                .iter()
                .all(|xmm| xmm.known == u128::MAX)
        );

        let mut bytes = XMM_ARGUMENTS;
        bytes[12] = 0xc2; // movq xmm0, rdx
        let (counterexample, divergence) = rejection(defaults(&before, &lift(&bytes)));
        let (rcx, rdx) = (
            input_register(&counterexample, Gpr::Rcx),
            input_register(&counterexample, Gpr::Rdx),
        );
        assert_ne!(rcx, rdx);
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallXmmArgument {
                    index: 0,
                    register: Xmm::Xmm0,
                },
                expected: vector(u128::from(rcx)),
                actual: vector(u128::from(rdx)),
                first_va: None,
            }
        );
        assert_eq!(
            serde_json::to_value(divergence.observable).unwrap(),
            serde_json::json!({"kind": "call_xmm_argument", "index": 0, "register": "xmm0"})
        );
        assert_eq!(divergence.observable.name(), "call event 0 xmm0");
    }

    #[test]
    fn a_change_in_xmm3_alone_is_rejected() {
        let before = lift(&XMM_ARGUMENTS);
        let mut bytes = XMM_ARGUMENTS;
        bytes[17] = 0xda; // movq xmm3, rdx
        let (counterexample, divergence) = rejection(defaults(&before, &lift(&bytes)));
        let (rcx, rdx) = (
            input_register(&counterexample, Gpr::Rcx),
            input_register(&counterexample, Gpr::Rdx),
        );
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallXmmArgument {
                    index: 0,
                    register: Xmm::Xmm3,
                },
                expected: vector(u128::from(rcx)),
                actual: vector(u128::from(rdx)),
                first_va: None,
            }
        );
    }

    #[test]
    fn an_xmm_bit_the_original_defined_must_stay_defined() {
        let full = lift(&XMM_ARGUMENTS);
        let low = lift(&xmm_low_only());
        // The candidate's XMM0 holds the same value on every bit it defines
        // (the original's upper half is zero, and unknown bits read as zero),
        // so only the known-bit rule rejects it.
        let plan = InputPlan::generate(&[&full, &low], &PlanConfig::default()).unwrap();
        let calls = run_input(&low, &plan, 0).calls;
        let [recorded] = calls.as_slice() else {
            panic!("one call expected");
        };
        let rcx = input_register(&plan.inputs()[0], Gpr::Rcx);
        assert_eq!(
            recorded.event.xmm_arguments[0],
            super::super::XmmArgument {
                bits: u128::from(rcx),
                known: u128::from(u64::MAX),
            }
        );
        let (counterexample, divergence) = rejection(defaults(&full, &low));
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            divergence,
            Divergence {
                observable: Observable::CallXmmArgument {
                    index: 0,
                    register: Xmm::Xmm0,
                },
                expected: vector(u128::from(rcx)),
                actual: ObservedValue::Absent,
                first_va: None,
            }
        );
    }

    #[test]
    fn xmm_bits_the_original_left_undefined_are_not_compared() {
        // The candidate defines the upper half of XMM0 that the original
        // left undefined, and agrees on the low half.
        assert!(matches!(
            defaults(&lift(&xmm_low_only()), &lift(&XMM_ARGUMENTS)),
            Validation::Tested { inputs: 64, .. }
        ));
    }

    #[test]
    fn calls_into_the_function_are_inconclusive() {
        for (bytes, target) in [(&CALL_INSTRUCTION, ENTRY + 7), (&CALL_MIDDLE, ENTRY + 6)] {
            let function = lift(bytes);
            assert_eq!(
                function.instructions[0].operation,
                direct_call(0, target),
                "the fixture calls into its own decoded bytes"
            );
        }
        let cases: [(&[u8], u64); 4] = [
            (&CALL_POP, ENTRY),
            (&CALL_INSTRUCTION, ENTRY),
            (&CALL_MIDDLE, ENTRY),
            (&CALL_SELF, ENTRY + 7),
        ];
        for (bytes, va) in cases {
            let function = lift(bytes);
            assert_eq!(
                defaults(&function, &function),
                Validation::Inconclusive {
                    reason: InconclusiveReason::IntraFunctionCall { va }
                },
                "{bytes:02x?}"
            );
        }
    }
}
