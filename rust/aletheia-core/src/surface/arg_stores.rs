//! Stores of constant code pointers through a forwarded entry argument
//! (suite plan T20 §4.7 "Dispatch stores"; shared with the UEFI work of §4.8).
//!
//! [`recover`] starts at one function and one entry register (RCX for
//! `DriverEntry`'s `DriverObject`) and finds every 64-bit store
//! `[base + off] = value` where:
//! - `base` holds the register's entry value on every path, directly, through
//!   register copies (`mov rbx, rcx`), or displaced by a constant
//!   (`lea rax, [rcx + 0x70]`, `add rax, 8`), so `off` is exact; and
//! - `value` is a constant: an immediate, a proven constant
//!   (`ir::calls::proven_constant`), or the result of an `Operation::Address`
//!   with no base or index, which is how IR v1 records a RIP-relative `lea`
//!   (its `value_origin` is `Computed`, so the address is read from that
//!   defining instruction, §4.4).
//!
//! A constant that points into executable code is a [`ArgStore`]; any other
//! constant is a [`RejectedStore`]. Direct calls and tail jumps that pass the
//! tracked value (or a constant displacement of it) in RCX, RDX, R8, or R9 are
//! followed into the callee, to depth [`DEFAULT_DEPTH`] (cap [`MAX_DEPTH`]).
//!
//! The claim is "this function stores this value at this offset on some
//! path", proved by dataflow over IR v1 `flow::Ssa`, never "this is the final
//! value". A slot written more than once lists every store, and a store that
//! does not dominate every exit of its function (and of each caller up the
//! chain) is [`Condition::Conditional`]. A write through the tracked base
//! that this module cannot resolve to one offset and one constant (an
//! indexed or loop-carried address, a non-constant value, a narrow or vector
//! write) and every analysis stop become [`Diagnostic`]s, so a caller can say
//! "partial" instead of presenting the stores as complete.
//!
//! Memory is not followed: a base reloaded from a stack slot or a global is
//! not the tracked value. So every 64-bit write of the tracked value (or of a
//! value derived from it) to memory, by `mov` or `push`, is a
//! [`Diagnostic::BaseStored`]: the MSVC `/Od` home-space spill
//! `mov [rsp + 8], rcx` makes the result partial rather than complete with
//! the stores made through the reloaded copy missing.

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::{ValueOrigin, proven_constant, value_origin};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Function, Gpr, Location, MaskLocation, Operation, Register,
    RegisterPart, ScalarLocation, Source, Target, Value, Width,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Default call depth followed from the entry function.
pub const DEFAULT_DEPTH: u8 = 4;
/// Largest accepted call depth.
pub const MAX_DEPTH: u8 = 8;
/// Default number of IR instructions analyzed per request.
pub const DEFAULT_INSTRUCTIONS: u32 = 20_000;
/// Largest accepted instruction budget.
pub const MAX_INSTRUCTIONS: u32 = 200_000;
/// Stores, rejections, and diagnostics recorded per request.
pub const MAX_RECORDS: usize = 16_384;
/// Definitions visited while tracing one base or value.
const MAX_TRACE_STEPS: usize = 64;
/// Condition checks visit at most this many instructions per analyzed
/// instruction; past it a store is reported conditional, which is sound.
const CONDITION_WORK_FACTOR: u64 = 16;
/// Argument registers a forwarded value can be passed in.
const ARGUMENT_REGISTERS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];

/// The image the recovery reads functions from.
pub trait Program {
    /// The lifted local function that starts at `entry_va`, or `None` when
    /// `entry_va` is not a local function (an import thunk, data, or a VA
    /// outside the image).
    fn function(&mut self, entry_va: u64) -> Option<Function>;
    /// Whether `va` lies inside executable image code.
    fn is_code(&self, va: u64) -> bool;
}

/// Budgets for one request; [`recover`] clamps them to the caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub depth: u8,
    pub instructions: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            depth: DEFAULT_DEPTH,
            instructions: DEFAULT_INSTRUCTIONS,
        }
    }
}

impl Limits {
    pub fn clamped(self) -> Self {
        Self {
            depth: self.depth.min(MAX_DEPTH),
            instructions: self.instructions.min(MAX_INSTRUCTIONS),
        }
    }
}

/// What to recover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub entry_va: u64,
    /// The entry register whose incoming value is the base (RCX for
    /// `DriverEntry`, RDX for a UEFI image entry's `SystemTable`).
    pub register: Gpr,
    pub limits: Limits,
}

/// One followed call: the site, its target, and the register that carries
/// the tracked value into the callee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallStep {
    pub site: Source,
    pub target_va: u64,
    pub register: Gpr,
    /// The callee receives `entry value + displacement`.
    pub displacement: i64,
    /// A direct `jmp` out of the function (a tail call).
    pub tail: bool,
}

/// Whether a store happens on every path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// The store dominates every exit of its function, and each call on its
    /// path dominates every exit of the caller.
    Unconditional,
    /// Not proved to execute on every path.
    Conditional,
}

/// How the stored constant was proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoredValue {
    /// An immediate operand of the store itself.
    Immediate,
    /// A register proved constant at the store; `definition` writes it.
    Constant { definition: Source },
    /// A register written by a base- and index-free address computation (the
    /// RIP-relative `lea` form) at `definition`, possibly through copies.
    Address { definition: Source },
}

/// A constant code pointer stored through the tracked base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgStore {
    pub function_va: u64,
    pub store: Source,
    /// Byte offset from the entry register's value.
    pub offset: i64,
    pub value: u64,
    pub origin: StoredValue,
    pub condition: Condition,
    /// Calls from the entry function to `function_va`; empty at depth 0.
    pub path: Vec<CallStep>,
}

/// Why a constant store does not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    /// The constant does not point into executable code.
    NotCode,
}

/// A constant stored through the tracked base that is not a code pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedStore {
    pub function_va: u64,
    pub store: Source,
    pub offset: i64,
    pub value: u64,
    pub reason: Rejection,
    pub path: Vec<CallStep>,
}

/// Why a write through the tracked base was not resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unresolved {
    /// The address has an index register (an indexed loop fill).
    IndexedAddress,
    /// The base changes around a loop (a pointer-increment fill).
    LoopCarriedBase,
    /// The base is the tracked value on some paths only, or at different
    /// displacements.
    MergedBase,
    /// The base trace exceeded its step limit.
    TraceLimit,
    /// The stored value is not a proved constant.
    ValueNotConstant,
    /// A scalar write narrower than a pointer.
    PartialWidth,
    /// A write IR v1 models without a scalar value: a vector, XMM, or
    /// read-modify-write store.
    UnmodeledWrite,
}

/// A budget that stopped the recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Budget {
    Instructions,
    Records,
    /// Condition checks; affected stores are reported conditional, so this
    /// one does not make the result partial.
    ConditionChecks,
}

/// Module-local diagnostics; M5 and M7 map them into report diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    /// A write through the tracked base without one offset and one constant.
    StoreUnresolved {
        function_va: u64,
        store: Source,
        /// The exact offset, when the base resolved.
        offset: Option<i64>,
        /// Bytes written.
        bytes: u32,
        reason: Unresolved,
        path: Vec<CallStep>,
    },
    /// The tracked value, or a value derived from it, is written to memory
    /// (a stack spill, a stack argument, a global). Memory is not followed,
    /// so stores through a copy loaded back from it are not seen.
    BaseStored {
        function_va: u64,
        store: Source,
        path: Vec<CallStep>,
    },
    /// The function has reachable instructions IR v1 does not lift (such as
    /// `rep stos`) or unresolved indirect jumps; stores past them are not seen.
    FunctionIncomplete {
        function_va: u64,
        unlifted: u32,
        unresolved_jumps: u32,
    },
    /// Overlapping instructions; the function is not analyzed.
    FunctionOverlapping {
        function_va: u64,
    },
    /// A call passes the tracked value to a target that is not a local function.
    FunctionUnavailable {
        target_va: u64,
        site: Option<Source>,
    },
    /// A call passes the tracked value past the depth limit.
    DepthLimit {
        site: Source,
        target_va: u64,
    },
    BudgetHit {
        which: Budget,
    },
}

/// A function analyzed with the tracked value in `register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisitedFunction {
    pub entry_va: u64,
    pub register: Gpr,
    pub displacement: i64,
    pub depth: u8,
    pub path: Vec<CallStep>,
    /// Later call sites that reached the same function and register; the
    /// function was analyzed once, under `path`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_reached_from: Vec<Source>,
}

/// The result of one request, in deterministic order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recovery {
    pub entry_va: u64,
    pub register: Gpr,
    pub limits: Limits,
    pub functions: Vec<VisitedFunction>,
    pub stores: Vec<ArgStore>,
    pub rejected: Vec<RejectedStore>,
    pub diagnostics: Vec<Diagnostic>,
    /// False when any diagnostic other than a condition-check budget was
    /// recorded.
    pub complete: bool,
}

struct Visit {
    entry_va: u64,
    register: Gpr,
    displacement: i64,
    depth: u8,
    path: Vec<CallStep>,
    /// Every call on the path dominates its caller's exits.
    path_unconditional: bool,
}

struct State<'a> {
    program: &'a mut dyn Program,
    limits: Limits,
    instructions_left: u32,
    condition_work_left: u64,
    condition_budget_reported: bool,
    records: usize,
    records_full: bool,
    recovery: Recovery,
}

impl State<'_> {
    fn has_room(&mut self) -> bool {
        if self.records < MAX_RECORDS {
            self.records += 1;
            return true;
        }
        if !self.records_full {
            self.records_full = true;
            self.recovery.diagnostics.push(Diagnostic::BudgetHit {
                which: Budget::Records,
            });
        }
        false
    }

    fn diagnostic(&mut self, diagnostic: Diagnostic) {
        if self.has_room() {
            self.recovery.diagnostics.push(diagnostic);
        }
    }
}

/// Recover the stores for `request`. Only cancellation is an error; every
/// analysis stop is a diagnostic in the result.
pub fn recover(
    program: &mut dyn Program,
    request: &Request,
    cancel: Cancellation<'_>,
) -> Result<Recovery, Cancelled> {
    let limits = request.limits.clamped();
    let mut state = State {
        program,
        limits,
        instructions_left: limits.instructions,
        condition_work_left: u64::from(limits.instructions) * CONDITION_WORK_FACTOR,
        condition_budget_reported: false,
        records: 0,
        records_full: false,
        recovery: Recovery {
            entry_va: request.entry_va,
            register: request.register,
            limits,
            functions: Vec::new(),
            stores: Vec::new(),
            rejected: Vec::new(),
            diagnostics: Vec::new(),
            complete: true,
        },
    };
    let mut queue = VecDeque::from([Visit {
        entry_va: request.entry_va,
        register: request.register,
        displacement: 0,
        depth: 0,
        path: Vec::new(),
        path_unconditional: true,
    }]);
    let mut seen: BTreeMap<(u64, u8, i64), usize> = BTreeMap::new();
    while let Some(visit) = queue.pop_front() {
        cancel.check()?;
        let key = (visit.entry_va, visit.register as u8, visit.displacement);
        if let Some(&index) = seen.get(&key) {
            if let Some(step) = visit.path.last() {
                state.recovery.functions[index]
                    .also_reached_from
                    .push(step.site);
            }
            continue;
        }
        let Some(function) = state.program.function(visit.entry_va) else {
            state.diagnostic(Diagnostic::FunctionUnavailable {
                target_va: visit.entry_va,
                site: visit.path.last().map(|step| step.site),
            });
            continue;
        };
        let cost = u32::try_from(function.instructions.len())
            .unwrap_or(u32::MAX)
            .max(1);
        if cost > state.instructions_left {
            state.diagnostic(Diagnostic::BudgetHit {
                which: Budget::Instructions,
            });
            break;
        }
        state.instructions_left -= cost;
        seen.insert(key, state.recovery.functions.len());
        state.recovery.functions.push(VisitedFunction {
            entry_va: visit.entry_va,
            register: visit.register,
            displacement: visit.displacement,
            depth: visit.depth,
            path: visit.path.clone(),
            also_reached_from: Vec::new(),
        });
        analyze(&mut state, &function, &visit, &mut queue, cancel)?;
    }
    let recovery = &mut state.recovery;
    recovery.complete = recovery.diagnostics.iter().all(|diagnostic| {
        matches!(
            diagnostic,
            Diagnostic::BudgetHit {
                which: Budget::ConditionChecks
            }
        )
    });
    Ok(state.recovery)
}

fn analyze(
    state: &mut State<'_>,
    function: &Function,
    visit: &Visit,
    queue: &mut VecDeque<Visit>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping {
        state.diagnostic(Diagnostic::FunctionOverlapping {
            function_va: function.entry_va,
        });
        return Ok(());
    }
    let ssa = Ssa::build(&layout, cancel)?;
    let tracked = Tracked {
        register: visit.register,
        displacement: visit.displacement,
    };
    let mut unlifted = 0u32;
    let mut unresolved_jumps = 0u32;
    let mut conditions = Conditions::default();
    for (index, instruction) in function.instructions.iter().enumerate() {
        cancel.check()?;
        if ssa.register(index, Gpr::Rax).is_none() {
            continue; // Unreachable from the entry.
        }
        match &instruction.operation {
            operation if is_trap(operation) => {}
            Operation::Unknown { .. } | Operation::RepeatByte { .. } => {
                unlifted = unlifted.saturating_add(1);
            }
            Operation::Jump {
                target: Target::Indirect { location },
            } if function.successors(instruction).unresolved && !is_pointer_tail_jump(location) => {
                unresolved_jumps = unresolved_jumps.saturating_add(1);
            }
            _ => {}
        }
        if let Some((address, write)) = memory_write(&instruction.operation) {
            let site = Site {
                layout: &layout,
                ssa: &ssa,
                index,
                visit,
            };
            store(
                state,
                &site,
                tracked,
                address,
                write,
                &mut conditions,
                cancel,
            )?;
            continue;
        }
        if let Operation::Push { source } = instruction.operation {
            if source.part == RegisterPart::Full64
                && derived(&layout, &ssa, index, source.parent, tracked, cancel)?
            {
                state.diagnostic(Diagnostic::BaseStored {
                    function_va: function.entry_va,
                    store: instruction.source,
                    path: visit.path.clone(),
                });
            }
            continue;
        }
        let (target_va, tail) = match instruction.operation {
            Operation::Call {
                target: Target::Direct { va },
                ..
            } => (va, false),
            Operation::Jump {
                target: Target::Direct { va },
            } if layout.index(va).is_none() => (va, true),
            _ => continue,
        };
        for register in ARGUMENT_REGISTERS {
            let Base::Tracked(displacement) =
                trace_base(&layout, &ssa, index, register, tracked, cancel)?
            else {
                continue;
            };
            let step = CallStep {
                site: instruction.source,
                target_va,
                register,
                displacement,
                tail,
            };
            if visit.depth >= state.limits.depth {
                state.diagnostic(Diagnostic::DepthLimit {
                    site: instruction.source,
                    target_va,
                });
                continue;
            }
            let unconditional = visit.path_unconditional
                && conditions.unconditional(state, &layout, index, cancel)?;
            let mut path = visit.path.clone();
            path.push(step);
            queue.push_back(Visit {
                entry_va: target_va,
                register,
                displacement,
                depth: visit.depth + 1,
                path,
                path_unconditional: unconditional,
            });
        }
    }
    if unlifted > 0 || unresolved_jumps > 0 {
        state.diagnostic(Diagnostic::FunctionIncomplete {
            function_va: function.entry_va,
            unlifted,
            unresolved_jumps,
        });
    }
    Ok(())
}

struct Site<'a, 'f> {
    layout: &'a Layout<'f>,
    ssa: &'a Ssa,
    index: usize,
    visit: &'a Visit,
}

/// What a memory-writing operation stores.
enum Write {
    /// A scalar `mov` of `width` from `value`.
    Scalar { width: Width, value: Value },
    /// Any other write of `bytes` bytes.
    Other { bytes: u32 },
}

fn memory_write(operation: &Operation) -> Option<(Address, Write)> {
    let memory = |location: &Location| match *location {
        Location::Memory { address, width } => Some((address, width)),
        Location::Register { .. } => None,
    };
    let other = |address: Address, bytes: u32| Some((address, Write::Other { bytes }));
    let width_bytes = |width: Width| width.bits() / 8;
    match operation {
        Operation::Move {
            destination,
            source,
            ..
        } => {
            let (address, width) = memory(destination)?;
            Some((
                address,
                Write::Scalar {
                    width,
                    value: *source,
                },
            ))
        }
        Operation::Update { destination, .. }
        | Operation::Shift { destination, .. }
        | Operation::DoubleShift { destination, .. }
        | Operation::CarryRotate { destination, .. }
        | Operation::SetCondition { destination, .. }
        | Operation::XmmToBits { destination, .. } => {
            let (address, width) = memory(destination)?;
            other(address, width_bytes(width))
        }
        Operation::ScalarMove {
            destination: ScalarLocation::Memory { address },
            width,
            ..
        } => other(*address, u32::from(width.bytes())),
        Operation::StoreXmm { address, .. } => other(*address, 16),
        Operation::StoreVector { address, width, .. } => other(*address, u32::from(width.bytes())),
        Operation::MoveMask {
            destination: MaskLocation::Memory { address },
            width,
            ..
        } => other(*address, width_bytes(*width)),
        Operation::StoreMxcsr { address } => other(*address, 4),
        _ => None,
    }
}

fn store(
    state: &mut State<'_>,
    site: &Site<'_, '_>,
    tracked: Tracked,
    address: Address,
    write: Write,
    conditions: &mut Conditions,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let Site {
        layout,
        ssa,
        index,
        visit,
    } = *site;
    let instruction = &layout.function.instructions[index];
    let bytes = match write {
        Write::Scalar { width, .. } => width.bits() / 8,
        Write::Other { bytes } => bytes,
    };
    let unresolved = |offset, reason| Diagnostic::StoreUnresolved {
        function_va: layout.function.entry_va,
        store: instruction.source,
        offset,
        bytes,
        reason,
        path: visit.path.clone(),
    };
    if address.width != AddressWidth::W64 {
        return Ok(());
    }
    let base = match address.base {
        Some(base) => trace_base(layout, ssa, index, base, tracked, cancel)?,
        None => Base::Other,
    };
    let index_tracked = match address.index {
        Some(register) => !matches!(
            trace_base(layout, ssa, index, register, tracked, cancel)?,
            Base::Other
        ),
        None => false,
    };
    let displacement = match base {
        Base::Other if index_tracked => {
            state.diagnostic(unresolved(None, Unresolved::IndexedAddress));
            return Ok(());
        }
        Base::Other => {
            // A write elsewhere of the tracked value itself: a copy that
            // later code may reload and store through.
            if let Write::Scalar {
                width: Width::W64,
                value:
                    Value::Read {
                        location: Location::Register { register },
                    },
            } = write
                && register.part == RegisterPart::Full64
                && derived(layout, ssa, index, register.parent, tracked, cancel)?
            {
                state.diagnostic(Diagnostic::BaseStored {
                    function_va: layout.function.entry_va,
                    store: instruction.source,
                    path: visit.path.clone(),
                });
            }
            return Ok(());
        }
        Base::Unresolved(reason) => {
            state.diagnostic(unresolved(None, reason));
            return Ok(());
        }
        Base::Tracked(_) if address.index.is_some() => {
            state.diagnostic(unresolved(None, Unresolved::IndexedAddress));
            return Ok(());
        }
        Base::Tracked(displacement) => displacement,
    };
    let offset = displacement.wrapping_add(address.displacement as i64);
    let (width, value) = match write {
        Write::Scalar { width, value } => (width, value),
        Write::Other { .. } => {
            state.diagnostic(unresolved(Some(offset), Unresolved::UnmodeledWrite));
            return Ok(());
        }
    };
    if width != Width::W64 {
        state.diagnostic(unresolved(Some(offset), Unresolved::PartialWidth));
        return Ok(());
    }
    let constant = match value {
        Value::Immediate { bits, .. } => Some((bits, StoredValue::Immediate)),
        Value::Read {
            location: Location::Register { register },
        } if register.part == RegisterPart::Full64 => {
            constant_value(layout, ssa, index, register.parent)
        }
        Value::Read { .. } => None,
    };
    let Some((value, origin)) = constant else {
        state.diagnostic(unresolved(Some(offset), Unresolved::ValueNotConstant));
        return Ok(());
    };
    if !state.program.is_code(value) {
        if state.has_room() {
            state.recovery.rejected.push(RejectedStore {
                function_va: layout.function.entry_va,
                store: instruction.source,
                offset,
                value,
                reason: Rejection::NotCode,
                path: visit.path.clone(),
            });
        }
        return Ok(());
    }
    let unconditional =
        visit.path_unconditional && conditions.unconditional(state, layout, index, cancel)?;
    if state.has_room() {
        state.recovery.stores.push(ArgStore {
            function_va: layout.function.entry_va,
            store: instruction.source,
            offset,
            value,
            origin,
            condition: if unconditional {
                Condition::Unconditional
            } else {
                Condition::Conditional
            },
            path: visit.path.clone(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct Tracked {
    register: Gpr,
    /// The tracked register's entry value is the request's base plus this.
    displacement: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    /// Exactly the base plus this displacement on every path.
    Tracked(i64),
    /// Derived from the base, but not at one exact displacement.
    Unresolved(Unresolved),
    /// Not derived from the base.
    Other,
}

/// Trace `register` as read at instruction `at` back to the tracked entry
/// register. Follows full-width copies, base-only `lea`, `add`/`sub` of an
/// immediate, and phis; a register-indexed step makes the result indexed.
fn trace_base(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    register: Gpr,
    tracked: Tracked,
    cancel: Cancellation<'_>,
) -> Result<Base, Cancelled> {
    let Some(initial) = ssa.register(at, register) else {
        return Ok(Base::Other);
    };
    let entry = layout.index(layout.function.entry_va);
    let mut pending = vec![(initial, register, 0i64, false)];
    let mut joins: BTreeMap<(usize, u8), i64> = BTreeMap::new();
    let mut exact: BTreeSet<i64> = BTreeSet::new();
    let mut reached = false;
    let mut indexed = false;
    let mut loop_carried = false;
    let mut other = false;
    let mut steps = 0;
    while let Some((definition, register, bias, step_indexed)) = pending.pop() {
        cancel.check()?;
        steps += 1;
        if steps > MAX_TRACE_STEPS {
            return Ok(if reached {
                Base::Unresolved(Unresolved::TraceLimit)
            } else {
                Base::Other
            });
        }
        match definition {
            Definition::Entry => {
                if register == tracked.register {
                    reached = true;
                    indexed |= step_indexed;
                    exact.insert(bias.wrapping_add(tracked.displacement));
                } else {
                    other = true;
                }
            }
            Definition::Phi(join) => {
                if let Some(&first) = joins.get(&(join, register as u8)) {
                    // Revisiting a join through a back edge: an unchanged
                    // displacement is the same value; any change is a
                    // pointer that moves each iteration.
                    if first != bias || step_indexed {
                        loop_carried = true;
                    }
                    continue;
                }
                joins.insert((join, register as u8), bias);
                if Some(join) == entry {
                    pending.push((Definition::Entry, register, bias, step_indexed));
                }
                for &predecessor in &layout.predecessors[join] {
                    if let Some(definition) = ssa.register_after(predecessor, register) {
                        pending.push((definition, register, bias, step_indexed));
                    }
                }
            }
            Definition::Write(write) => match step(layout, ssa, write, register) {
                Some((next, next_register, delta, next_indexed)) => pending.push((
                    next,
                    next_register,
                    bias.wrapping_add(delta),
                    step_indexed || next_indexed,
                )),
                None => other = true,
            },
        }
    }
    Ok(if !reached {
        Base::Other
    } else if indexed {
        Base::Unresolved(Unresolved::IndexedAddress)
    } else if loop_carried {
        Base::Unresolved(Unresolved::LoopCarriedBase)
    } else if other || exact.len() != 1 {
        Base::Unresolved(Unresolved::MergedBase)
    } else {
        Base::Tracked(exact.into_iter().next().unwrap_or_default())
    })
}

/// Whether `register` as read at `at` derives from the tracked base on any
/// path (a trace that reaches it, resolved or not).
fn derived(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    register: Gpr,
    tracked: Tracked,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    Ok(!matches!(
        trace_base(layout, ssa, at, register, tracked, cancel)?,
        Base::Other
    ))
}

/// One step back from the instruction at `write`, which defines `register`.
fn step(
    layout: &Layout<'_>,
    ssa: &Ssa,
    write: usize,
    register: Gpr,
) -> Option<(Definition, Gpr, i64, bool)> {
    let full = |candidate: Register| {
        candidate.parent == register && candidate.part == RegisterPart::Full64
    };
    let before = |source: Gpr| {
        ssa.register(write, source)
            .map(|definition| (definition, source))
    };
    match layout.function.instructions[write].operation {
        Operation::Move {
            destination: Location::Register {
                register: destination,
            },
            source:
                Value::Read {
                    location: Location::Register { register: source },
                },
            extend: Extend::None,
        } if full(destination) && source.part == RegisterPart::Full64 => {
            let (definition, source) = before(source.parent)?;
            Some((definition, source, 0, false))
        }
        Operation::Address {
            destination,
            address:
                Address {
                    width: AddressWidth::W64,
                    base: Some(base),
                    index,
                    displacement,
                    ..
                },
        } if full(destination) => {
            let (definition, base) = before(base)?;
            Some((definition, base, displacement as i64, index.is_some()))
        }
        Operation::Update {
            destination: Location::Register {
                register: destination,
            },
            operator: operator @ (Alu::Add | Alu::Subtract),
            source,
            ..
        } if full(destination) => {
            let (definition, _) = before(register)?;
            match source {
                Value::Immediate { bits, width } => {
                    let delta = sign_extend(bits, width);
                    let delta = if operator == Alu::Add {
                        delta
                    } else {
                        delta.wrapping_neg()
                    };
                    Some((definition, register, delta, false))
                }
                // A pointer plus a register is an indexed address.
                Value::Read { .. } if operator == Alu::Add => Some((definition, register, 0, true)),
                Value::Read { .. } => None,
            }
        }
        _ => None,
    }
}

fn sign_extend(bits: u64, width: Width) -> i64 {
    let shift = 64 - width.bits();
    ((bits << shift) as i64) >> shift
}

/// The constant in `register` as read at instruction `at`.
fn constant_value(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    register: Gpr,
) -> Option<(u64, StoredValue)> {
    let mut read = Register {
        parent: register,
        part: RegisterPart::Full64,
    };
    let mut at = at;
    for _ in 0..MAX_TRACE_STEPS {
        if let Some((bits, definition)) = proven_constant(layout, ssa, at, read) {
            return Some((bits, StoredValue::Constant { definition }));
        }
        let ValueOrigin::Computed { definition } = value_origin(layout, ssa, at, read) else {
            return None;
        };
        let write = layout.index(definition.va)?;
        match layout.function.instructions[write].operation {
            Operation::Address {
                destination,
                address:
                    Address {
                        width,
                        base: None,
                        index: None,
                        displacement,
                        ..
                    },
            } if destination.part == RegisterPart::Full64 => {
                let value = match width {
                    AddressWidth::W64 => displacement,
                    AddressWidth::W32 => displacement & u64::from(u32::MAX),
                };
                return Some((value, StoredValue::Address { definition }));
            }
            Operation::Move {
                destination:
                    Location::Register {
                        register: destination,
                    },
                source:
                    Value::Read {
                        location: Location::Register { register: source },
                    },
                extend: Extend::None,
            } if destination == read && source.part == RegisterPart::Full64 => {
                read = source;
                at = write;
            }
            _ => return None,
        }
    }
    None
}

/// Dominance of function exits, cached per instruction.
#[derive(Default)]
struct Conditions {
    cache: BTreeMap<usize, bool>,
}

impl Conditions {
    /// Whether every path from the entry to an exit passes `at`.
    fn unconditional(
        &mut self,
        state: &mut State<'_>,
        layout: &Layout<'_>,
        at: usize,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        if let Some(&known) = self.cache.get(&at) {
            return Ok(known);
        }
        let len = layout.function.instructions.len() as u64;
        if len > state.condition_work_left {
            if !state.condition_budget_reported {
                state.condition_budget_reported = true;
                state.diagnostic(Diagnostic::BudgetHit {
                    which: Budget::ConditionChecks,
                });
            }
            return Ok(false);
        }
        state.condition_work_left -= len;
        let result = dominates_exits(layout, at, cancel)?;
        self.cache.insert(at, result);
        Ok(result)
    }
}

/// `int3`, `ud2`, and `hlt` end a path (MSVC places `int3` after calls that
/// do not return); they are not missing effects.
fn is_trap(operation: &Operation) -> bool {
    matches!(
        operation,
        Operation::Unknown { mnemonic, .. } if matches!(mnemonic.as_str(), "int3" | "ud2" | "hlt")
    )
}

/// `jmp [mem]` without an index register is a tail transfer through a
/// pointer (an import thunk's `jmp [__imp_X]`), not a lost switch: it leaves
/// the function and hides no edge inside it.
fn is_pointer_tail_jump(location: &Location) -> bool {
    matches!(
        location,
        Location::Memory {
            address: Address { index: None, .. },
            width: Width::W64,
        }
    )
}

fn dominates_exits(
    layout: &Layout<'_>,
    at: usize,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(false);
    };
    if entry == at {
        return Ok(true);
    }
    let instructions = &layout.function.instructions;
    let mut visited = vec![false; instructions.len()];
    visited[entry] = true;
    visited[at] = true;
    let mut pending = vec![entry];
    while let Some(index) = pending.pop() {
        cancel.check()?;
        let instruction = &instructions[index];
        let successors = layout.function.successors(instruction);
        // A trap ends its path without leaving the function normally.
        let leaves = !is_trap(&instruction.operation)
            && (matches!(instruction.operation, Operation::Return { .. })
                || successors.unresolved
                || successors.addresses().any(|va| layout.index(va).is_none()));
        if leaves {
            return Ok(false);
        }
        for &next in layout.successors(index) {
            if !visited[next] {
                visited[next] = true;
                pending.push(next);
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::disasm::disassemble_linear;
    use crate::ir::lift_function;

    pub(crate) const IMAGE_BASE: u64 = 0x40_0000;
    pub(crate) const ENTRY: u64 = 0x40_1000;
    pub(crate) const CODE_END: u64 = 0x40_4000;

    /// Functions assembled at fixed VAs inside one code range.
    pub(crate) struct TestProgram {
        pub functions: BTreeMap<u64, Vec<u8>>,
    }

    impl TestProgram {
        pub(crate) fn new(functions: &[(u64, &[u8])]) -> Self {
            Self {
                functions: functions
                    .iter()
                    .map(|(va, code)| (*va, code.to_vec()))
                    .collect(),
            }
        }
    }

    impl Program for TestProgram {
        fn function(&mut self, entry_va: u64) -> Option<Function> {
            let code = self.functions.get(&entry_va)?;
            Some(function_at(code, entry_va))
        }

        fn is_code(&self, va: u64) -> bool {
            (ENTRY..CODE_END).contains(&va)
        }
    }

    /// The `ir/evaluate.rs` tests' `function(code)` pattern, at any VA.
    pub(crate) fn function_at(code: &[u8], entry_va: u64) -> Function {
        let disassembly = disassemble_linear(code, entry_va, 64);
        lift_function(
            Some(IMAGE_BASE),
            entry_va,
            &disassembly,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap()
    }

    /// `lea reg, [rip + target]` for an instruction at `va`; `reg` is the
    /// ModRM reg field (0 = RAX, 2 = RDX).
    pub(crate) fn lea_rip(va: u64, reg: u8, target: u64) -> Vec<u8> {
        let displacement = (target as i64 - (va as i64 + 7)) as i32;
        let mut bytes = vec![0x48, 0x8D, 0x05 | (reg << 3)];
        bytes.extend_from_slice(&displacement.to_le_bytes());
        bytes
    }

    /// `call rel32` at `va`.
    pub(crate) fn call(va: u64, target: u64) -> Vec<u8> {
        let displacement = (target as i64 - (va as i64 + 5)) as i32;
        let mut bytes = vec![0xE8];
        bytes.extend_from_slice(&displacement.to_le_bytes());
        bytes
    }

    /// Concatenate instruction byte strings.
    pub(crate) fn code(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    pub(crate) fn run(program: &mut TestProgram, register: Gpr) -> Recovery {
        recover(
            program,
            &Request {
                entry_va: ENTRY,
                register,
                limits: Limits::default(),
            },
            Cancellation::NEVER,
        )
        .unwrap()
    }

    const HANDLER: u64 = 0x40_2000;
    const OTHER_HANDLER: u64 = 0x40_2100;
    /// `mov [rcx + 0xE0], rax`.
    const STORE_RAX_E0: [u8; 7] = [0x48, 0x89, 0x81, 0xE0, 0x00, 0x00, 0x00];
    const RET: [u8; 1] = [0xC3];

    fn offsets(recovery: &Recovery) -> Vec<(i64, u64)> {
        recovery
            .stores
            .iter()
            .map(|store| (store.offset, store.value))
            .collect()
    }

    #[test]
    fn direct_store_of_an_immediate() {
        // mov qword [rcx + 0x68], imm32 (sign-extended); ret
        let entry = code(&[&[0x48, 0xC7, 0x41, 0x68], &0x40_2000u32.to_le_bytes(), &RET]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
        let store = &recovery.stores[0];
        assert_eq!(store.origin, StoredValue::Immediate);
        assert_eq!(store.condition, Condition::Unconditional);
        assert_eq!(store.store.va, ENTRY);
        assert!(store.path.is_empty());
        assert!(recovery.complete, "{:?}", recovery.diagnostics);
    }

    #[test]
    fn direct_store_of_a_movabs_constant() {
        // mov rax, imm64; mov [rcx + 0xE0], rax; ret
        let entry = code(&[&[0x48, 0xB8], &HANDLER.to_le_bytes(), &STORE_RAX_E0, &RET]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0xE0, HANDLER)]);
        assert!(matches!(
            recovery.stores[0].origin,
            StoredValue::Constant { definition } if definition.va == ENTRY
        ));
    }

    #[test]
    fn direct_store_of_a_rip_relative_lea() {
        // lea rax, [rip + HANDLER]; mov [rcx + 0xE0], rax; ret
        let entry = code(&[&lea_rip(ENTRY, 0, HANDLER), &STORE_RAX_E0, &RET]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0xE0, HANDLER)]);
        assert!(matches!(
            recovery.stores[0].origin,
            StoredValue::Address { definition } if definition.va == ENTRY
        ));
        assert_eq!(recovery.stores[0].store.va, ENTRY + 7);
        assert_eq!(recovery.stores[0].store.rva, Some(0x1007));
        assert!(recovery.complete);
    }

    #[test]
    fn lea_result_copied_to_another_register_still_counts() {
        // lea rax, [rip + HANDLER]; mov rdx, rax; mov [rcx + 0x68], rdx; ret
        let entry = code(&[
            &lea_rip(ENTRY, 0, HANDLER),
            &[0x48, 0x8B, 0xD0],
            &[0x48, 0x89, 0x51, 0x68],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
    }

    #[test]
    fn base_copied_by_mov_rbx_rcx() {
        // mov rbx, rcx; xor ecx, ecx; lea rax, [rip + HANDLER];
        // mov [rbx + 0x70], rax; mov [rcx + 0x68], rax; ret
        let lea_va = ENTRY + 5;
        let entry = code(&[
            &[0x48, 0x8B, 0xD9],
            &[0x33, 0xC9],
            &lea_rip(lea_va, 0, HANDLER),
            &[0x48, 0x89, 0x43, 0x70],
            &[0x48, 0x89, 0x41, 0x68],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        // The store through the cleared RCX is not through DriverObject.
        assert_eq!(offsets(&recovery), [(0x70, HANDLER)]);
        assert!(
            recovery.diagnostics.is_empty(),
            "{:?}",
            recovery.diagnostics
        );
    }

    #[test]
    fn displaced_base_from_lea_gives_the_exact_offset() {
        // lea rbx, [rcx + 0x70]; lea rax, [rip + HANDLER]; mov [rbx + 0x70], rax; ret
        let entry = code(&[
            &[0x48, 0x8D, 0x59, 0x70],
            &lea_rip(ENTRY + 4, 0, HANDLER),
            &[0x48, 0x89, 0x43, 0x70],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0xE0, HANDLER)]);
    }

    #[test]
    fn helper_that_forwards_rcx() {
        // entry: sub rsp, 0x28; call helper; add rsp, 0x28; ret
        // helper: lea rax, [rip + HANDLER]; mov [rcx + 0xE0], rax; ret
        let helper_va = 0x40_1800;
        let entry = code(&[
            &[0x48, 0x83, 0xEC, 0x28],
            &call(ENTRY + 4, helper_va),
            &[0x48, 0x83, 0xC4, 0x28],
            &RET,
        ]);
        let helper = code(&[&lea_rip(helper_va, 0, HANDLER), &STORE_RAX_E0, &RET]);
        let mut program = TestProgram::new(&[(ENTRY, &entry), (helper_va, &helper)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0xE0, HANDLER)]);
        let store = &recovery.stores[0];
        assert_eq!(store.function_va, helper_va);
        assert_eq!(store.condition, Condition::Unconditional);
        assert_eq!(store.path.len(), 1);
        assert_eq!(store.path[0].site.va, ENTRY + 4);
        assert_eq!(store.path[0].target_va, helper_va);
        assert_eq!(store.path[0].register, Gpr::Rcx);
        assert!(!store.path[0].tail);
        assert_eq!(recovery.functions.len(), 2);
        assert_eq!(recovery.functions[1].depth, 1);
    }

    #[test]
    fn helper_receiving_the_base_in_rdx_and_by_tail_jump() {
        // entry: mov rdx, rcx; xor ecx, ecx; jmp helper
        // helper: lea rax, [rip + HANDLER]; mov [rdx + 0x68], rax; ret
        let helper_va = 0x40_1800;
        let jump_va = ENTRY + 5;
        let displacement = (helper_va as i64 - (jump_va as i64 + 5)) as i32;
        let entry = code(&[
            &[0x48, 0x8B, 0xD1],
            &[0x33, 0xC9],
            &[0xE9],
            &displacement.to_le_bytes(),
        ]);
        let helper = code(&[
            &lea_rip(helper_va, 0, HANDLER),
            &[0x48, 0x89, 0x42, 0x68],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry), (helper_va, &helper)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
        let step = recovery.stores[0].path[0];
        assert_eq!(step.register, Gpr::Rdx);
        assert!(step.tail);
    }

    #[test]
    fn helper_receiving_a_displaced_base_adds_the_displacement() {
        // entry: lea rcx, [rcx + 0x70]; call helper; ret
        // helper: lea rax, [rip + HANDLER]; mov [rcx + 0x70], rax; ret
        let helper_va = 0x40_1800;
        let entry = code(&[&[0x48, 0x8D, 0x49, 0x70], &call(ENTRY + 4, helper_va), &RET]);
        let helper = code(&[
            &lea_rip(helper_va, 0, HANDLER),
            &[0x48, 0x89, 0x41, 0x70],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry), (helper_va, &helper)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0xE0, HANDLER)]);
        assert_eq!(recovery.stores[0].path[0].displacement, 0x70);
    }

    /// A chain entry -> h1 -> ... -> h`levels`, each `call` forwarding RCX;
    /// the last stores a handler at 0x68.
    fn chain(levels: usize) -> TestProgram {
        let va = |level: usize| ENTRY + 0x100 * level as u64;
        let mut functions = Vec::new();
        for level in 0..levels {
            functions.push((va(level), code(&[&call(va(level), va(level + 1)), &RET])));
        }
        functions.push((
            va(levels),
            code(&[
                &lea_rip(va(levels), 0, HANDLER),
                &[0x48, 0x89, 0x41, 0x68],
                &RET,
            ]),
        ));
        TestProgram {
            functions: functions.into_iter().collect(),
        }
    }

    #[test]
    fn depth_four_resolves_and_depth_five_stops_with_a_diagnostic() {
        let recovery = run(&mut chain(4), Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
        assert_eq!(recovery.stores[0].path.len(), 4);
        assert!(recovery.complete);

        let recovery = run(&mut chain(5), Gpr::Rcx);
        assert!(recovery.stores.is_empty());
        assert!(!recovery.complete);
        assert!(matches!(
            recovery.diagnostics.as_slice(),
            [Diagnostic::DepthLimit { target_va, .. }] if *target_va == ENTRY + 0x500
        ));

        let mut program = chain(5);
        let recovery = recover(
            &mut program,
            &Request {
                entry_va: ENTRY,
                register: Gpr::Rcx,
                limits: Limits {
                    depth: 200,
                    instructions: u32::MAX,
                },
            },
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(
            recovery.limits,
            Limits {
                depth: MAX_DEPTH,
                instructions: MAX_INSTRUCTIONS
            }
        );
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
    }

    #[test]
    fn two_stores_to_one_slot_are_both_listed() {
        // lea rax, [rip + HANDLER]; mov [rcx + 0xE0], rax;
        // test edx, edx; je done;
        // lea rax, [rip + OTHER_HANDLER]; mov [rcx + 0xE0], rax;
        // done: ret
        let second_lea = ENTRY + 7 + 7 + 2 + 2;
        let entry = code(&[
            &lea_rip(ENTRY, 0, HANDLER),
            &STORE_RAX_E0,
            &[0x85, 0xD2],
            &[0x74, 14],
            &lea_rip(second_lea, 0, OTHER_HANDLER),
            &STORE_RAX_E0,
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0xE0, HANDLER), (0xE0, OTHER_HANDLER)]);
        assert_eq!(recovery.stores[0].condition, Condition::Unconditional);
        assert_eq!(recovery.stores[1].condition, Condition::Conditional);
        assert!(recovery.complete);
    }

    #[test]
    fn a_non_code_constant_is_rejected() {
        // mov qword [rcx + 0x68], 0x1234; mov qword [rcx + 0x70], 0; ret
        let entry = code(&[
            &[0x48, 0xC7, 0x41, 0x68, 0x34, 0x12, 0x00, 0x00],
            &[0x48, 0xC7, 0x41, 0x70, 0, 0, 0, 0],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert!(recovery.stores.is_empty());
        let rejected: Vec<_> = recovery
            .rejected
            .iter()
            .map(|store| (store.offset, store.value, store.reason))
            .collect();
        assert_eq!(
            rejected,
            [
                (0x68, 0x1234, Rejection::NotCode),
                (0x70, 0, Rejection::NotCode)
            ]
        );
    }

    #[test]
    fn an_indexed_loop_store_is_unresolved() {
        // lea rdx, [rip + HANDLER]; xor eax, eax;
        // loop: mov [rcx + rax*8 + 0x70], rdx; add eax, 1; cmp eax, 0x1c; jb loop; ret
        let entry = code(&[
            &lea_rip(ENTRY, 2, HANDLER),
            &[0x33, 0xC0],
            &[0x48, 0x89, 0x54, 0xC1, 0x70],
            &[0x83, 0xC0, 0x01],
            &[0x83, 0xF8, 0x1C],
            &[0x72, 0xF3],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert!(recovery.stores.is_empty());
        assert!(!recovery.complete);
        assert!(
            matches!(
                recovery.diagnostics.as_slice(),
                [Diagnostic::StoreUnresolved {
                    offset: None,
                    reason: Unresolved::IndexedAddress,
                    store,
                    ..
                }] if store.va == ENTRY + 9
            ),
            "{:?}",
            recovery.diagnostics
        );
    }

    #[test]
    fn a_pointer_increment_loop_is_loop_carried() {
        // lea rax, [rcx + 0x70]; lea rdx, [rip + HANDLER]; mov r8d, 0x1c;
        // loop: mov [rax], rdx; add rax, 8; sub r8d, 1; jne loop; ret
        let entry = code(&[
            &[0x48, 0x8D, 0x41, 0x70],
            &lea_rip(ENTRY + 4, 2, HANDLER),
            &[0x41, 0xB8, 0x1C, 0, 0, 0],
            &[0x48, 0x89, 0x10],
            &[0x48, 0x83, 0xC0, 0x08],
            &[0x41, 0x83, 0xE8, 0x01],
            &[0x75, 0xF3],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert!(recovery.stores.is_empty());
        assert!(
            matches!(
                recovery.diagnostics.as_slice(),
                [Diagnostic::StoreUnresolved {
                    reason: Unresolved::LoopCarriedBase,
                    ..
                }]
            ),
            "{:?}",
            recovery.diagnostics
        );
    }

    #[test]
    fn a_loop_that_keeps_the_base_still_resolves() {
        // lea rdx, [rip + HANDLER]; mov eax, 3;
        // loop: mov [rcx + 0x68], rdx; sub eax, 1; jne loop; ret
        let entry = code(&[
            &lea_rip(ENTRY, 2, HANDLER),
            &[0xB8, 3, 0, 0, 0],
            &[0x48, 0x89, 0x51, 0x68],
            &[0x83, 0xE8, 0x01],
            &[0x75, 0xF7],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
        assert!(recovery.complete, "{:?}", recovery.diagnostics);
    }

    #[test]
    fn non_constant_narrow_and_vector_writes_are_unresolved() {
        // mov rax, [rdx]; mov [rcx + 0x68], rax;        value not constant
        // mov dword [rcx + 0x70], 0x402000;             narrow
        // movups [rcx + 0x80], xmm0;                    vector
        // ret
        let entry = code(&[
            &[0x48, 0x8B, 0x02],
            &[0x48, 0x89, 0x41, 0x68],
            &[0xC7, 0x41, 0x70, 0x00, 0x20, 0x40, 0x00],
            &[0x0F, 0x11, 0x81, 0x80, 0x00, 0x00, 0x00],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        let unresolved: Vec<_> = recovery
            .diagnostics
            .iter()
            .filter_map(|diagnostic| match diagnostic {
                Diagnostic::StoreUnresolved {
                    offset,
                    bytes,
                    reason,
                    ..
                } => Some((*offset, *bytes, *reason)),
                _ => None,
            })
            .collect();
        assert_eq!(
            unresolved,
            [
                (Some(0x68), 8, Unresolved::ValueNotConstant),
                (Some(0x70), 4, Unresolved::PartialWidth),
                (Some(0x80), 16, Unresolved::UnmodeledWrite),
            ]
        );
    }

    /// Sites that write the tracked value to memory.
    fn base_stored_sites(recovery: &Recovery) -> Vec<u64> {
        recovery
            .diagnostics
            .iter()
            .filter_map(|diagnostic| match diagnostic {
                Diagnostic::BaseStored { store, .. } => Some(store.va),
                _ => None,
            })
            .collect()
    }

    /// The MSVC `/Od` `DriverEntry` shape: spill RCX to its home slot,
    /// reload it, and store a handler through the reloaded copy.
    pub(crate) fn spilled_entry() -> Vec<u8> {
        // mov [rsp + 8], rcx; sub rsp, 0x28; mov rax, [rsp + 0x30];
        // lea rcx, [rip + HANDLER]; mov [rax + 0x70], rcx; add rsp, 0x28; ret
        code(&[
            &[0x48, 0x89, 0x4C, 0x24, 0x08],
            &[0x48, 0x83, 0xEC, 0x28],
            &[0x48, 0x8B, 0x44, 0x24, 0x30],
            &lea_rip(ENTRY + 14, 1, HANDLER),
            &[0x48, 0x89, 0x48, 0x70],
            &[0x48, 0x83, 0xC4, 0x28],
            &RET,
        ])
    }

    #[test]
    fn a_spilled_base_makes_the_recovery_partial() {
        let entry = spilled_entry();
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        // The store through the reloaded copy is not seen, so the result
        // must not claim to be complete.
        assert!(recovery.stores.is_empty());
        assert_eq!(base_stored_sites(&recovery), [ENTRY]);
        assert!(!recovery.complete);
    }

    #[test]
    fn copies_displacements_and_pushes_of_the_base_written_to_memory_are_reported() {
        // ENTRY+0:  mov rbx, rcx
        // ENTRY+3:  mov [rip + 0x100], rbx        a copy, to a global
        // ENTRY+10: lea rax, [rcx + 0x70]
        // ENTRY+14: mov [rsp + 0x10], rax         a displaced copy, to the stack
        // ENTRY+19: push rcx                      a push
        // ENTRY+20: pop rcx
        // ENTRY+21: mov [rsp + 8], rdx            not the base
        // ENTRY+26: mov [rsp + 0x18], ecx         half a pointer
        // ENTRY+30: ret
        let entry = code(&[
            &[0x48, 0x8B, 0xD9],
            &[0x48, 0x89, 0x1D, 0x00, 0x01, 0x00, 0x00],
            &[0x48, 0x8D, 0x41, 0x70],
            &[0x48, 0x89, 0x44, 0x24, 0x10],
            &[0x51],
            &[0x59],
            &[0x48, 0x89, 0x54, 0x24, 0x08],
            &[0x89, 0x4C, 0x24, 0x18],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(
            base_stored_sites(&recovery),
            [ENTRY + 3, ENTRY + 14, ENTRY + 19]
        );
        assert_eq!(recovery.diagnostics.len(), 3, "{:?}", recovery.diagnostics);
        assert!(!recovery.complete);

        // Tracking RDX instead, only its spill is reported.
        let recovery = run(&mut program, Gpr::Rdx);
        assert_eq!(base_stored_sites(&recovery), [ENTRY + 21]);
    }

    #[test]
    fn rep_stos_makes_the_function_incomplete() {
        // lea rdi, [rcx + 0x70]; lea rax, [rip + HANDLER]; mov ecx, 0x1c; rep stosq; ret
        let entry = code(&[
            &[0x48, 0x8D, 0x79, 0x70],
            &lea_rip(ENTRY + 4, 0, HANDLER),
            &[0xB9, 0x1C, 0, 0, 0],
            &[0xF3, 0x48, 0xAB],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert!(recovery.stores.is_empty());
        assert!(!recovery.complete);
        assert!(
            recovery.diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                Diagnostic::FunctionIncomplete { unlifted: 1.., .. }
            )),
            "{:?}",
            recovery.diagnostics
        );
    }

    #[test]
    fn traps_and_import_thunks_do_not_make_the_function_incomplete() {
        // entry: lea rax, [rip + HANDLER]; mov [rcx + 0x68], rax; call thunk; int3
        // thunk: jmp [rip + 0x1000]
        let thunk = 0x40_1800;
        let entry = code(&[
            &lea_rip(ENTRY, 0, HANDLER),
            &[0x48, 0x89, 0x41, 0x68],
            &call(ENTRY + 11, thunk),
            &[0xCC],
        ]);
        let thunk_code = [0xFF, 0x25, 0x00, 0x10, 0x00, 0x00];
        let mut program = TestProgram::new(&[(ENTRY, &entry), (thunk, &thunk_code)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
        assert_eq!(recovery.stores[0].condition, Condition::Unconditional);
        assert!(recovery.complete, "{:?}", recovery.diagnostics);
        assert_eq!(recovery.functions.len(), 2);

        // A register jump is a lost edge.
        let entry = code(&[&[0xFF, 0xE0]]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert!(matches!(
            recovery.diagnostics.as_slice(),
            [Diagnostic::FunctionIncomplete {
                unlifted: 0,
                unresolved_jumps: 1,
                ..
            }]
        ));
    }

    #[test]
    fn missing_callee_and_instruction_budget_are_reported() {
        let missing = 0x40_3F00;
        let entry = code(&[&call(ENTRY, missing), &RET]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert!(matches!(
            recovery.diagnostics.as_slice(),
            [Diagnostic::FunctionUnavailable { target_va, site: Some(site) }]
                if *target_va == missing && site.va == ENTRY
        ));
        assert!(!recovery.complete);

        let mut program = chain(3);
        let recovery = recover(
            &mut program,
            &Request {
                entry_va: ENTRY,
                register: Gpr::Rcx,
                limits: Limits {
                    depth: 4,
                    instructions: 4,
                },
            },
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(recovery.stores.is_empty());
        assert!(recovery.diagnostics.contains(&Diagnostic::BudgetHit {
            which: Budget::Instructions
        }));
    }

    #[test]
    fn a_helper_called_twice_is_analyzed_once() {
        // entry: mov rbx, rcx; call helper; mov rcx, rbx; call helper; ret
        let helper_va = 0x40_1800;
        let entry = code(&[
            &[0x48, 0x8B, 0xD9],
            &call(ENTRY + 3, helper_va),
            &[0x48, 0x8B, 0xCB],
            &call(ENTRY + 11, helper_va),
            &RET,
        ]);
        let helper = code(&[
            &lea_rip(helper_va, 0, HANDLER),
            &[0x48, 0x89, 0x41, 0x68],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry), (helper_va, &helper)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
        assert_eq!(recovery.functions.len(), 2);
        assert_eq!(recovery.functions[1].also_reached_from.len(), 1);
        assert_eq!(recovery.functions[1].also_reached_from[0].va, ENTRY + 11);
    }

    #[test]
    fn self_recursion_terminates() {
        // entry: lea rax, [rip + HANDLER]; mov [rcx + 0x68], rax; call entry; ret
        let entry = code(&[
            &lea_rip(ENTRY, 0, HANDLER),
            &[0x48, 0x89, 0x41, 0x68],
            &call(ENTRY + 11, ENTRY),
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let recovery = run(&mut program, Gpr::Rcx);
        assert_eq!(offsets(&recovery), [(0x68, HANDLER)]);
        assert_eq!(recovery.functions.len(), 1);
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // Deterministic xorshift byte streams.
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..256 {
            let mut bytes = Vec::with_capacity(96);
            for _ in 0..96 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                bytes.push(seed as u8);
            }
            let mut program = TestProgram::new(&[(ENTRY, &bytes)]);
            let recovery = run(&mut program, Gpr::Rcx);
            assert!(recovery.stores.len() + recovery.rejected.len() <= MAX_RECORDS);
        }
    }
}
