//! Pointer provenance for memory accesses outside the promoted frame
//! (decompiler completion map P1.1).
//!
//! A based access outside the frame renders as an opaque load or store of
//! its computed address. It is admitted when one address register, unscaled,
//! carries pointer provenance and every other part of the address is clean.
//!
//! - A *clean* value has no component that is an address this function
//!   forms: no image address (a RIP-relative or absolute `lea`, or a constant
//!   inside the image) and nothing computed from the entry stack pointer.
//!   Its leaves are entry registers other than RSP, the values calls leave
//!   (C refuses a call when a register it clobbers stays live), loads
//!   outside the frame, and constants outside the image. Its steps are
//!   integer operations whose inputs, flags included, are all clean, joins
//!   (phis), and spills to frame locals that are reloaded whole, at any
//!   width.
//! - A *pointer* is a clean value rooted at a Win64 argument register's entry
//!   value, a call's value, or a 64-bit load outside the frame. Full-width
//!   copies, additions of a clean value, subtractions of one, joins, and
//!   full-width spills and reloads keep the provenance. Truncations,
//!   partial-register writes, and every other operation drop it. No
//!   constant is a pointer: neither an immediate nor `xor r, r` or
//!   `sub r, r`.
//!
//! The rule is syntactic. A pointer minus an equal value (`mov rax, rcx;
//! sub rax, rcx`) keeps the provenance, and `p + (k - p)` is `k`. Such an
//! address is still the same number in C and in machine code, and holds no
//! address this function forms.
//!
//! The frame stays out through frame recovery and the plan, not this walk.
//! An explicit operand whose address registers may alias the frame leaves
//! the frame partial, and C refuses partial frames ([`crate::ir::frame`]).
//! The plan refuses raw uses of RSP and the frame pointer other than frame
//! operations, confines captured frame addresses to address-only uses, and
//! proves argument-object addresses separately.
//!
//! The walk keeps image data out, which C reads only through the image
//! proofs (read-only, file-backed bytes). Absolute operands inside the image
//! are globals the plan handles before the walk; absolute operands outside
//! it keep their legacy admission.
//!
//! Two residuals remain:
//! - Constants are taken at their preferred-base values, as everywhere in
//!   the renderer, which reads no base relocations. A constant the loader
//!   relocates is caught only inside the image. MSVC x64 code forms image
//!   addresses RIP-relatively.
//! - Joins do not check the branch conditions that choose among their
//!   inputs. A value rebuilt by branching on the bits of an image or frame
//!   address passes (A7 in [`crate::ir::frame`]).
//!
//! Joins and the values frame writes store are proved coinductively: a query
//! already on the current proof stack counts as proved. Every runtime value
//! is produced on a finite path, and each rule derives a property of a value
//! from properties of values produced earlier on that path, so by induction
//! on the path's length every value has the property the proof assigns it.
//!
//! Results are kept, so a local that several writes reach is proved once per
//! write rather than once per order of them. Assumptions only add proofs, so
//! a failure stands under any stack. A success stands once it rests on no
//! assumption below its own query. Until then it is provisional: it is
//! reused only while the queries it rests on stay on the stack, and dropped
//! if one of them fails. For `A = phi(B, 0)` and `B = phi(A, A + 1)`, the
//! proof that `B` is a pointer under the assumption `A` falls with `A`.

use super::{Stack, memory_operand};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::render::c::calls;
use crate::decompile::render::c::image::Image;
use crate::ir::calls::{CallSite, stack::Accesses};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::{StackSlot, StackState};
use crate::ir::{
    Address, AddressWidth, Alu, Gpr, Location, Operation, Register, RegisterPart, ShiftCount,
    Value, Width,
};
use std::collections::BTreeMap;
use std::ops::Range;

/// Definitions and stores visited per access, across all of its queries.
const BUDGET: u32 = 64;

/// The stack depth a result rests on when it rests on no assumption.
const OUTRIGHT: usize = usize::MAX;

#[cfg(test)]
thread_local! {
    /// Based accesses the walk admitted on this thread. Tests read it to
    /// tell an access the walk admitted from one an argument proof admitted.
    static ADMITTED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The based accesses the walk has admitted on this thread.
#[cfg(test)]
pub(in crate::decompile) fn provenance_admissions() -> u32 {
    ADMITTED.with(std::cell::Cell::get)
}

/// True when the explicit memory operand of the instruction at `at` is an
/// absolute address (legacy admission) or a pointer with clean offsets. The
/// reaching-store index is built on first use and kept in `accesses`.
pub(super) fn opaque_access<'l>(
    stack: &Stack,
    accesses: &mut Option<Accesses<'l>>,
    (layout, ssa, states, slots, sites): (
        &'l Layout<'l>,
        &'l Ssa,
        &'l [StackState],
        &'l [StackSlot],
        &[CallSite],
    ),
    discarded: &BTreeMap<u64, (i64, Width)>,
    image: Option<Image<'_>>,
    (operation, at): (&Operation, usize),
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some((address, _width)) = memory_operand(operation, stack.frame_pointer) else {
        return Ok(false);
    };
    // An absolute access carries no registers and keeps its legacy
    // admission.
    if address.base.is_none() && address.index.is_none() {
        return Ok(true);
    }
    if accesses.is_none() {
        *accesses = Some(Accesses::new(layout, ssa, states, slots, cancel)?);
    }
    let mut walk = Walk {
        layout,
        ssa,
        stack,
        accesses: accesses.as_ref().unwrap(),
        sites,
        states,
        discarded,
        image: image.map(|Image(_, pe)| {
            pe.image_base..pe.image_base.saturating_add(u64::from(pe.size_of_image))
        }),
        budget: BUDGET,
        proving: Vec::new(),
        lowest: OUTRIGHT,
        proved: Vec::new(),
        failed: Vec::new(),
        cancel,
    };
    let admitted = walk.address(at, address)?;
    #[cfg(test)]
    if admitted {
        ADMITTED.with(|count| count.set(count.get() + 1));
    }
    Ok(admitted)
}

/// What the walk proves about a value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    /// No component of the value is an address this function forms.
    Clean,
    /// A clean value with pointer provenance.
    Pointer,
}

/// A query on the current proof stack.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Query {
    /// The phi of `register` at the join instruction.
    Phi(usize, Gpr, Level),
    /// The value a frame write leaves in the local at an entry offset.
    Stored(usize, i64, Level),
}

struct Walk<'a> {
    layout: &'a Layout<'a>,
    ssa: &'a Ssa,
    stack: &'a Stack,
    accesses: &'a Accesses<'a>,
    sites: &'a [CallSite],
    states: &'a [StackState],
    /// Stores the plan discarded as unobserved, by address: their exact
    /// frame slot.
    discarded: &'a BTreeMap<u64, (i64, Width)>,
    /// The image's preferred-base address range, when known.
    image: Option<Range<u64>>,
    budget: u32,
    /// The proof stack: queries in progress, each assumed to hold.
    proving: Vec<Query>,
    /// The lowest stack depth the query in progress has rested on so far.
    lowest: usize,
    /// Proved queries and the stack depth each rests on.
    proved: Vec<(Query, usize)>,
    failed: Vec<Query>,
    cancel: Cancellation<'a>,
}

impl Walk<'_> {
    /// One address register, unscaled, carries the pointer; the other
    /// register and the displacement are clean.
    fn address(&mut self, at: usize, address: Address) -> Result<bool, Cancelled> {
        if address.width != AddressWidth::W64 || !self.clean_constant(address.displacement) {
            return Ok(false);
        }
        let unscaled_index = address.index.filter(|_| address.scale == 1);
        for (pointer, other) in [
            (address.base, address.index),
            (unscaled_index, address.base),
        ] {
            let Some(pointer) = pointer else {
                continue;
            };
            if self.register(at, pointer, Level::Pointer)?
                && match other {
                    Some(other) => self.register(at, other, Level::Clean)?,
                    None => true,
                }
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Spends one step; false once the budget is gone.
    fn step(&mut self) -> Result<bool, Cancelled> {
        self.cancel.check()?;
        if self.budget == 0 {
            return Ok(false);
        }
        self.budget -= 1;
        Ok(true)
    }

    /// Runs `prove` with `query` on the proof stack; a query already there
    /// is assumed to hold. A kept result answers a repeated query.
    fn assume(
        &mut self,
        query: Query,
        prove: impl FnOnce(&mut Self) -> Result<bool, Cancelled>,
    ) -> Result<bool, Cancelled> {
        if let Some(depth) = self.proving.iter().position(|open| *open == query) {
            self.lowest = self.lowest.min(depth);
            return Ok(true);
        }
        if self.failed.contains(&query) {
            return Ok(false);
        }
        if let Some(&(_, rests)) = self.proved.iter().find(|(proved, _)| *proved == query) {
            self.lowest = self.lowest.min(rests);
            return Ok(true);
        }
        let depth = self.proving.len();
        let mark = self.proved.len();
        let outer = std::mem::replace(&mut self.lowest, OUTRIGHT);
        self.proving.push(query);
        let holds = prove(self)?;
        self.proving.pop();
        let lowest = std::mem::replace(&mut self.lowest, outer);
        if !holds {
            // Provisional results proved since this query began may rest on
            // it.
            let mut since = self.proved.split_off(mark);
            since.retain(|&(_, rests)| rests == OUTRIGHT);
            self.proved.append(&mut since);
            self.failed.push(query);
            return Ok(false);
        }
        // Results resting on this query now rest on what it rests on.
        let rests = if lowest < depth { lowest } else { OUTRIGHT };
        for (_, on) in &mut self.proved[mark..] {
            if (depth..OUTRIGHT).contains(on) {
                *on = rests;
            }
        }
        self.lowest = self.lowest.min(rests);
        self.proved.push((query, rests));
        Ok(true)
    }

    /// The full value of `register` before the instruction at `at`.
    fn register(&mut self, at: usize, register: Gpr, level: Level) -> Result<bool, Cancelled> {
        match self.ssa.register(at, register) {
            Some(definition) => self.definition(definition, register, level),
            None => Ok(false),
        }
    }

    fn definition(
        &mut self,
        definition: Definition,
        register: Gpr,
        level: Level,
    ) -> Result<bool, Cancelled> {
        if !self.step()? {
            return Ok(false);
        }
        match definition {
            // The caller's values. An argument register may carry a
            // pointer. No entry register holds an address this function
            // forms, except the stack pointer, which addresses this frame.
            Definition::Entry => Ok(match level {
                Level::Pointer => calls::ARGUMENT_REGISTERS.contains(&register),
                Level::Clean => register != Gpr::Rsp,
            }),
            Definition::Phi(join) => self.phi(join, register, level),
            Definition::Write(write) => self.write(write, register, level),
        }
    }

    /// Every input of the join must have the property. A predecessor the
    /// SSA never reached has no input; it never runs. A phi at the entry
    /// block also merges the value the caller passed in. A reached join
    /// always has a reached predecessor, so the empty case is defensive.
    fn phi(&mut self, join: usize, register: Gpr, level: Level) -> Result<bool, Cancelled> {
        let mut inputs: Vec<_> = self.layout.predecessors[join]
            .iter()
            .filter_map(|&edge| self.ssa.register_after(edge, register))
            .collect();
        if self.layout.va(join) == self.layout.function.entry_va {
            inputs.push(Definition::Entry);
        }
        if inputs.is_empty() {
            return Ok(false);
        }
        self.assume(Query::Phi(join, register, level), |walk| {
            for input in inputs {
                if !walk.definition(input, register, level)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    /// The full value of `register` after the instruction at `write`,
    /// which defines it.
    fn write(&mut self, write: usize, register: Gpr, level: Level) -> Result<bool, Cancelled> {
        let pointer = level == Level::Pointer;
        match self.layout.function.instructions[write].operation {
            // Memory the callee owns or was given. C refuses a call when a
            // register it clobbers other than its declared result stays live.
            Operation::Call { .. } => Ok(true),
            // A pointer fills the whole register: a full-width copy, or a
            // load of opaque memory.
            Operation::Move {
                destination: Location::Register { register: target },
                source,
                ..
            } if target.parent == register => {
                if pointer && target.part != RegisterPart::Full64 {
                    return Ok(false);
                }
                Ok(self.kept(write, target)? && self.operand(write, source, level)?)
            }
            Operation::Update {
                destination: Location::Register { register: target },
                operator,
                source,
                ..
            } if target.parent == register => {
                // `xor r, r` and `sub r, r` write zero: clean, and no pointer.
                if matches!(operator, Alu::Xor | Alu::Subtract)
                    && matches!(target.part, RegisterPart::Full64 | RegisterPart::Low32)
                    && source
                        == (Value::Read {
                            location: Location::Register { register: target },
                        })
                {
                    return Ok(!pointer);
                }
                if pointer {
                    if target.part != RegisterPart::Full64 {
                        return Ok(false);
                    }
                    return self.pointer_update(write, operator, source, |walk, level| {
                        walk.register(write, register, level)
                    });
                }
                Ok(self.register(write, register, Level::Clean)?
                    && self.operand(write, source, Level::Clean)?)
            }
            // The remaining arms prove clean integers, never pointers. An
            // address without registers is RIP-relative or absolute: image
            // data or a constant this function forms.
            Operation::Address {
                destination,
                address,
            } if destination.parent == register => Ok(!pointer
                && address.base.or(address.index).is_some()
                && self.clean_constant(address.displacement)
                && self.kept(write, destination)?
                && self.clean_registers(write, address)?),
            Operation::Shift {
                destination: Location::Register { register: target },
                count,
                ..
            } if target.parent == register => Ok(!pointer
                && self.register(write, register, Level::Clean)?
                && match count {
                    ShiftCount::Immediate(_) => true,
                    ShiftCount::Cl => self.register(write, Gpr::Rcx, Level::Clean)?,
                }),
            Operation::FlaglessShift {
                destination,
                source,
                count,
                ..
            } if destination.parent == register => Ok(!pointer
                && self.kept(write, destination)?
                && self.location(write, source, Level::Clean)?
                && self.register(write, count.parent, Level::Clean)?),
            Operation::Multiply {
                destination,
                left,
                right,
            } if destination.parent == register => Ok(!pointer
                && self.kept(write, destination)?
                && self.operand(write, left, Level::Clean)?
                && self.operand(write, right, Level::Clean)?),
            Operation::Negate {
                destination: Location::Register { register: target },
            } if target.parent == register => {
                Ok(!pointer && self.register(write, register, Level::Clean)?)
            }
            Operation::BitNot { destination, .. } if destination.parent == register => {
                Ok(!pointer && self.register(write, register, Level::Clean)?)
            }
            Operation::ConditionalMove {
                destination,
                source,
                ..
            } if destination.parent == register => Ok(!pointer
                && self.register(write, register, Level::Clean)?
                && self.location(write, source, Level::Clean)?
                && self.clean_flags(write)?),
            Operation::SetCondition {
                destination: Location::Register { register: target },
                ..
            } if target.parent == register => {
                Ok(!pointer && self.kept(write, target)? && self.clean_flags(write)?)
            }
            _ => Ok(false),
        }
    }

    /// The flags before the instruction at `at` come from a comparison of
    /// clean values, the only flags C renders a condition from. Flags from
    /// anything else, or from a join, may carry bits of an address this
    /// function forms.
    fn clean_flags(&mut self, at: usize) -> Result<bool, Cancelled> {
        let Some(Definition::Write(write)) = self.ssa.flags(at) else {
            return Ok(false);
        };
        if !self.step()? {
            return Ok(false);
        }
        match self.layout.function.instructions[write].operation {
            Operation::Compare { left, right, .. } => {
                Ok(self.operand(write, left, Level::Clean)?
                    && self.operand(write, right, Level::Clean)?)
            }
            _ => Ok(false),
        }
    }

    /// `accumulator op source` keeps pointer provenance. An addition takes
    /// it from either input when the other is clean; a subtraction keeps
    /// the accumulator's, since a difference of pointers is an integer.
    fn pointer_update(
        &mut self,
        at: usize,
        operator: Alu,
        source: Value,
        accumulator: impl Fn(&mut Self, Level) -> Result<bool, Cancelled>,
    ) -> Result<bool, Cancelled> {
        if !matches!(operator, Alu::Add | Alu::Subtract) {
            return Ok(false);
        }
        if accumulator(self, Level::Pointer)? && self.operand(at, source, Level::Clean)? {
            return Ok(true);
        }
        Ok(operator == Alu::Add
            && self.operand(at, source, Level::Pointer)?
            && accumulator(self, Level::Clean)?)
    }

    /// A write of a low byte or word keeps the rest of the register, which
    /// must then be clean too.
    fn kept(&mut self, write: usize, target: Register) -> Result<bool, Cancelled> {
        match target.part {
            RegisterPart::Full64 | RegisterPart::Low32 => Ok(true),
            RegisterPart::Low8 | RegisterPart::High8 | RegisterPart::Low16 => {
                self.register(write, target.parent, Level::Clean)
            }
        }
    }

    fn clean_registers(&mut self, at: usize, address: Address) -> Result<bool, Cancelled> {
        for register in address.base.into_iter().chain(address.index) {
            if !self.register(at, register, Level::Clean)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The value an operand of the instruction at `at` reads.
    fn operand(&mut self, at: usize, value: Value, level: Level) -> Result<bool, Cancelled> {
        match value {
            Value::Immediate { width, bits } => {
                Ok(level == Level::Clean && self.clean_immediate(width, bits))
            }
            Value::Read { location } => self.location(at, location, level),
        }
    }

    /// Part of a register is no pointer, but part of a clean value is clean.
    fn location(&mut self, at: usize, location: Location, level: Level) -> Result<bool, Cancelled> {
        match location {
            Location::Register { register } => {
                if level == Level::Pointer && register.part != RegisterPart::Full64 {
                    return Ok(false);
                }
                self.register(at, register.parent, level)
            }
            Location::Memory { address, width } => self.load(at, address, width, level),
        }
    }

    /// Memory outside the frame belongs to the caller, a callee or the
    /// image, so a load from it is a root. The plan classifies frame loads,
    /// including those through captured frame addresses; one carries a value
    /// only as a reload of a whole local. A pointer is a whole 64-bit load.
    fn load(
        &mut self,
        at: usize,
        address: Address,
        width: Width,
        level: Level,
    ) -> Result<bool, Cancelled> {
        if level == Level::Pointer && width != Width::W64 {
            return Ok(false);
        }
        let stack = self.stack;
        let frame = address
            .base
            .into_iter()
            .chain(address.index)
            .any(|base| base == Gpr::Rsp || Some(base) == stack.frame_pointer)
            || stack.accesses.get(at).is_some_and(Option::is_some)
            || stack.buffers.has_access(at);
        if !frame {
            return Ok(true);
        }
        match stack.private_read_index(at, width) {
            Some(index) => self.slot(at, stack.locals[index].offset, width, level),
            None => Ok(false),
        }
    }

    /// The local of `width` bytes at `offset` before the instruction at
    /// `at`: every write reaching it must leave a value with the property.
    fn slot(
        &mut self,
        at: usize,
        offset: i64,
        width: Width,
        level: Level,
    ) -> Result<bool, Cancelled> {
        let (stack, layout, states, discarded) =
            (self.stack, self.layout, self.states, self.discarded);
        let checked_write = |write| stack.checked_write(layout, states, discarded, write);
        let Some(writes) = self.accesses.reaching_writes(
            at,
            offset,
            width,
            self.sites,
            &checked_write,
            self.cancel,
        )?
        else {
            return Ok(false);
        };
        for write in writes {
            if !self.stored(write, offset, width, level)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// What the write at `write`, of exactly the local of `width` bytes at
    /// `offset`, leaves there. Every reload of the local asks this of the
    /// same writes, so a cycle through the local closes here.
    fn stored(
        &mut self,
        write: usize,
        offset: i64,
        width: Width,
        level: Level,
    ) -> Result<bool, Cancelled> {
        self.assume(Query::Stored(write, offset, level), |walk| {
            if !walk.step()? {
                return Ok(false);
            }
            match walk.layout.function.instructions[write].operation {
                Operation::Move {
                    destination: Location::Memory { width: stored, .. },
                    source,
                    ..
                } if stored == width => walk.operand(write, source, level),
                Operation::Update {
                    destination: Location::Memory { width: stored, .. },
                    operator,
                    source,
                    ..
                } if stored == width => match level {
                    Level::Pointer => {
                        walk.pointer_update(write, operator, source, |walk, level| {
                            walk.slot(write, offset, width, level)
                        })
                    }
                    Level::Clean => Ok(walk.slot(write, offset, width, Level::Clean)?
                        && walk.operand(write, source, Level::Clean)?),
                },
                _ => Ok(false),
            }
        })
    }

    /// A constant is clean unless it lies in the image.
    fn clean_constant(&self, value: u64) -> bool {
        self.image
            .as_ref()
            .is_none_or(|image| !image.contains(&value))
    }

    /// An immediate is clean under both the zero and the sign extension of
    /// its width.
    fn clean_immediate(&self, width: Width, bits: u64) -> bool {
        let shift = 64 - width.bits();
        let signed = (((bits << shift) as i64) >> shift) as u64;
        self.clean_constant(bits & width.mask()) && self.clean_constant(signed)
    }
}
