//! Track byte cursors observed in entry objects and offsets relative to them.

use super::ByteResult;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, constant_written};
use crate::ir::frame::{StackState, VOLATILE_REGS, WIN64_HOME_BYTES};
use crate::ir::liveness;
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Gpr, Location, Operation, Register, RegisterPart, Value,
    Width,
};
use std::collections::{BTreeSet, VecDeque};
use std::ops::Range;

const MAX_SLOTS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Root {
    Argument(u8),
    Loaded(usize),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Unknown,
    Base(Root),
    Cursor(Root),
    Offset(Root),
    Zero,
}

impl Kind {
    fn root(self) -> Option<Root> {
        match self {
            Self::Base(root) | Self::Cursor(root) | Self::Offset(root) => Some(root),
            Self::Unknown | Self::Zero => None,
        }
    }

    fn join(self, other: Self) -> Self {
        match (self, other) {
            (a, b) if a == b => a,
            (Self::Base(a), Self::Cursor(b)) | (Self::Cursor(b), Self::Base(a)) if a == b => {
                Self::Cursor(a)
            }
            (Self::Offset(argument), Self::Zero) | (Self::Zero, Self::Offset(argument)) => {
                Self::Offset(argument)
            }
            _ => Self::Unknown,
        }
    }

    fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Base(a), Self::Offset(b)) | (Self::Offset(b), Self::Base(a)) if a == b => {
                Self::Cursor(a)
            }
            (a, Self::Zero) | (Self::Zero, a) => a,
            _ => Self::Unknown,
        }
    }

    fn subtract(self, other: Self) -> Self {
        match (self, other) {
            (Self::Cursor(a), Self::Base(b)) if a == b => Self::Offset(a),
            (Self::Base(a), Self::Base(b)) if a == b => Self::Zero,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct RegisterFact {
    kind: Kind,
    slot: Option<usize>,
    observed_displacement: Option<(u8, u64)>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct State {
    registers: [RegisterFact; 16],
    slots: [Kind; MAX_SLOTS],
}

impl State {
    fn address_kind(&self, address: Address) -> Kind {
        let Some(base) = address.base else {
            return Kind::Unknown;
        };
        if address.width != AddressWidth::W64 || address.displacement != 0 {
            return Kind::Unknown;
        }
        let base = self.registers[base as usize].kind;
        match address.index {
            None => base,
            Some(index) if address.scale == 1 => base.add(self.registers[index as usize].kind),
            Some(_) => Kind::Unknown,
        }
    }

    fn forget_loaded_root(&mut self, root: Root) {
        // A loop can reach the load again with a different pointer. A
        // result from the previous load must never pair with the new value.
        for register in &mut self.registers {
            if register.kind.root() == Some(root) {
                *register = RegisterFact::default();
            }
        }
        for kind in &mut self.slots {
            if kind.root() == Some(root) {
                *kind = Kind::Unknown;
            }
        }
    }

    fn join(&mut self, incoming: Self) -> bool {
        let earlier = *self;
        for (left, right) in self.registers.iter_mut().zip(incoming.registers) {
            left.kind = left.kind.join(right.kind);
            if left.slot != right.slot {
                left.slot = None;
            }
            if left.observed_displacement != right.observed_displacement {
                left.observed_displacement = None;
            }
        }
        for (left, right) in self.slots.iter_mut().zip(incoming.slots) {
            *left = left.join(right);
        }
        *self != earlier
    }

    fn observe(&mut self, register: Gpr, argument: u8, displacement: u64) {
        let root = Root::Argument(argument);
        let fact = &mut self.registers[register as usize];
        if displacement != 0 {
            // An optimized loop can read the next byte before its matching
            // cursor increment. The current register still names the old byte.
            fact.observed_displacement = Some((argument, displacement));
            return;
        }
        if fact.kind != Kind::Base(root) {
            fact.kind = Kind::Cursor(root);
        }
        // The full-width value came from this slot without an intervening
        // write. Other live copies of the same load name the same byte.
        if let Some(slot) = fact.slot {
            for copy in &mut self.registers {
                if copy.slot == Some(slot) && copy.kind != Kind::Base(root) {
                    copy.kind = Kind::Cursor(root);
                }
            }
            if self.slots[slot] != Kind::Base(root) {
                self.slots[slot] = Kind::Cursor(root);
            }
        }
    }

    fn invalidate(&mut self, offsets: &[i64], range: Range<i64>) {
        for (index, &offset) in offsets.iter().enumerate() {
            if offset < range.end && range.start < offset + 8 {
                self.slots[index] = Kind::Unknown;
                for register in &mut self.registers {
                    if register.slot == Some(index) {
                        register.slot = None;
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Call {
    pub(crate) home_end: i64,
    pub(crate) result: Option<(ByteResult, Gpr)>,
}

pub(crate) struct Evidence<'a> {
    pub(crate) stack: &'a [StackState],
    /// Exact fixed writes or a checked envelope for an indexed private write.
    pub(crate) private_write: &'a dyn Fn(usize) -> Option<Range<i64>>,
    /// An approved direct byte read and its full-width base and displacement.
    pub(crate) byte_read: &'a dyn Fn(usize) -> Option<(u8, Gpr, u64)>,
    /// A verified full-width field load in a frame disjoint from the loaded
    /// object's bytes. The caller must also prove its callees read-only.
    pub(crate) pointer_load: &'a dyn Fn(usize) -> bool,
    pub(crate) call: &'a dyn Fn(usize) -> Option<Call>,
}

pub(crate) struct Facts {
    before: Vec<Option<State>>,
}

impl Facts {
    pub(crate) fn collect(
        layout: &Layout<'_>,
        evidence: Evidence<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        let instructions = &layout.function.instructions;
        if layout.overlapping
            || instructions.len() != evidence.stack.len()
            || instructions.len() > 4096
        {
            return Ok(None);
        }
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(None);
        };
        let mut offsets = BTreeSet::new();
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            let Operation::Move {
                destination,
                source: Value::Read { location },
                extend: Extend::None,
            } = instruction.operation
            else {
                continue;
            };
            for operand in [destination, location] {
                if let Some(offset) = private_offset(operand, evidence.stack[at]) {
                    offsets.insert(offset);
                }
            }
        }
        if offsets.len() > MAX_SLOTS {
            return Ok(None);
        }
        let offsets: Vec<_> = offsets.into_iter().collect();
        let mut initial = State::default();
        for (index, reg) in super::leaf::ARGUMENT_REGISTERS.into_iter().enumerate() {
            initial.registers[reg as usize].kind = Kind::Base(Root::Argument(index as u8 + 1));
        }
        let mut before = vec![None; instructions.len()];
        before[entry] = Some(initial);
        let mut pending = VecDeque::from([entry]);
        let mut queued = vec![false; instructions.len()];
        queued[entry] = true;
        let mut budget = instructions.len() * 48;
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            queued[at] = false;
            let successors = layout.successors(at);
            if successors.len() + 1 > budget {
                return Ok(None);
            }
            budget -= successors.len() + 1;
            let outgoing = step(
                layout,
                at,
                before[at].expect("queued state"),
                &offsets,
                &evidence,
            );
            for &next in successors {
                let (Some(rsp), Some(after)) = (evidence.stack[at].rsp, evidence.stack[next].rsp)
                else {
                    return Ok(None);
                };
                let mut incoming = outgoing;
                if rsp != after {
                    incoming.invalidate(&offsets, rsp.min(after)..rsp.max(after));
                }
                let changed = match &mut before[next] {
                    Some(prior) => prior.join(incoming),
                    empty @ None => {
                        *empty = Some(incoming);
                        true
                    }
                };
                if changed && !queued[next] {
                    pending.push_back(next);
                    queued[next] = true;
                }
            }
        }
        Ok(Some(Self { before }))
    }

    pub(crate) fn cursor(&self, at: usize, address: Address) -> Option<Root> {
        match self.before.get(at)?.as_ref()?.address_kind(address) {
            Kind::Cursor(root) => Some(root),
            _ => None,
        }
    }

    pub(crate) fn entry_field(&self, at: usize, address: Address) -> Option<(u8, u32)> {
        if address.width != AddressWidth::W64 || address.index.is_some() {
            return None;
        }
        let before = self.before.get(at)?.as_ref()?;
        let Kind::Base(Root::Argument(argument)) = before.registers[address.base? as usize].kind
        else {
            return None;
        };
        Some((argument, u32::try_from(address.displacement).ok()?))
    }

    pub(super) fn returned(
        &self,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ByteResult>, Cancelled> {
        let mut result = None;
        for (instruction, state) in layout.function.instructions.iter().zip(&self.before) {
            cancel.check()?;
            if let (Operation::Return { stack_adjust: 0 }, Some(state)) =
                (&instruction.operation, state)
            {
                let kind = state.registers[Gpr::Rax as usize].kind;
                result = Some(result.map_or(kind, |earlier: Kind| earlier.join(kind)));
            }
        }
        Ok(match result {
            Some(Kind::Cursor(Root::Argument(argument))) => Some(ByteResult::Cursor { argument }),
            Some(Kind::Offset(Root::Argument(argument))) => Some(ByteResult::Offset { argument }),
            _ => None,
        })
    }
}

fn step(
    layout: &Layout<'_>,
    at: usize,
    mut state: State,
    offsets: &[i64],
    evidence: &Evidence<'_>,
) -> State {
    let operation = &layout.function.instructions[at].operation;
    let stack = evidence.stack[at];
    if let Some((argument, register, displacement)) = (evidence.byte_read)(at) {
        state.observe(register, argument, displacement);
    }
    let write = (evidence.private_write)(at);
    if matches!(operation, Operation::Call { .. }) {
        let (Some(call), Some(rsp)) = ((evidence.call)(at), stack.rsp) else {
            return State::default();
        };
        if rsp
            .checked_add(WIN64_HOME_BYTES)
            .is_none_or(|end| call.home_end < end)
            || call.home_end > 0
        {
            return State::default();
        }
        let result = call.result.and_then(|(result, register)| {
            let Kind::Base(argument) = state.registers[register as usize].kind else {
                return None;
            };
            Some(match result {
                ByteResult::Cursor { .. } => Kind::Cursor(argument),
                ByteResult::Offset { .. } => Kind::Offset(argument),
            })
        });
        state.invalidate(offsets, i64::MIN..call.home_end);
        if let Some(write) = write {
            state.invalidate(offsets, write);
        }
        for reg in VOLATILE_REGS {
            state.registers[reg as usize] = RegisterFact::default();
        }
        state.registers[Gpr::Rax as usize].kind = result.unwrap_or_default();
        return state;
    }
    let effects = liveness::effects(operation);
    if effects.untracked && !crate::ir::hardware_divide::is_division(operation) {
        return State::default();
    }
    let captured = (evidence.pointer_load)(at).then_some(Root::Loaded(at));
    if let Some(root) = captured {
        state.forget_loaded_root(root);
    }

    let slot_of = |location| {
        offsets
            .binary_search(&private_offset(location, stack)?)
            .ok()
    };
    let read = |location| match location {
        Location::Register { register } if register.part == RegisterPart::Full64 => {
            state.registers[register.parent as usize]
        }
        _ => slot_of(location).map_or(RegisterFact::default(), |slot| RegisterFact {
            kind: state.slots[slot],
            slot: Some(slot),
            ..RegisterFact::default()
        }),
    };
    let mut store = None;
    let mut update = None;
    match *operation {
        Operation::Move {
            destination,
            source: Value::Read { location },
            extend: Extend::None,
        } => {
            if let Some(register) = full_register(destination) {
                let fact = match (captured, location) {
                    (
                        Some(root),
                        Location::Memory {
                            address:
                                Address {
                                    width: AddressWidth::W64,
                                    base: Some(base),
                                    index: None,
                                    ..
                                },
                            width: Width::W64,
                        },
                    ) if matches!(
                        state.registers[base as usize].kind,
                        Kind::Base(Root::Argument(_))
                    ) =>
                    {
                        RegisterFact {
                            kind: Kind::Base(root),
                            ..RegisterFact::default()
                        }
                    }
                    _ => read(location),
                };
                update = Some((register, fact));
            } else if let Some(slot) = slot_of(destination)
                && write.as_ref().is_some_and(|range| {
                    range.start == offsets[slot] && range.end == offsets[slot] + 8
                })
            {
                store = Some((slot, read(location).kind));
            }
        }
        Operation::Update {
            destination,
            operator: operator @ (Alu::Add | Alu::Subtract),
            source: Value::Read { location },
            ..
        } => {
            if let Some(register) = full_register(destination) {
                let left = read(destination).kind;
                let right = read(location).kind;
                let kind = if operator == Alu::Add {
                    left.add(right)
                } else {
                    left.subtract(right)
                };
                update = Some((
                    register,
                    RegisterFact {
                        kind,
                        ..RegisterFact::default()
                    },
                ));
            }
        }
        Operation::Update {
            destination,
            operator: Alu::Add,
            source:
                Value::Immediate {
                    width: Width::W64,
                    bits,
                },
            ..
        } => {
            if let Some(register) = full_register(destination)
                && let Some((argument, displacement)) = read(destination).observed_displacement
                && bits == displacement
            {
                update = Some((
                    register,
                    RegisterFact {
                        kind: Kind::Cursor(Root::Argument(argument)),
                        ..RegisterFact::default()
                    },
                ));
            }
        }
        Operation::Address {
            destination:
                Register {
                    parent,
                    part: RegisterPart::Full64,
                },
            address,
        } => {
            let kind = state.address_kind(address);
            update = Some((
                parent,
                RegisterFact {
                    kind,
                    ..RegisterFact::default()
                },
            ));
        }
        _ => {}
    }
    for register in effects.defs.gprs() {
        let fact = &mut state.registers[register as usize];
        *fact = RegisterFact::default();
        if constant_written(
            operation,
            Register {
                parent: register,
                part: RegisterPart::Full64,
            },
        ) == Some(0)
        {
            fact.kind = Kind::Zero;
        }
    }
    if let Some((register, fact)) = update {
        // A full-width subtract of the same register is already known zero.
        if state.registers[register as usize].kind != Kind::Zero {
            state.registers[register as usize] = fact;
        }
    }
    let captured_write = plain_store(operation, Width::W8).is_some_and(|address| {
        matches!(state.address_kind(address), Kind::Cursor(Root::Loaded(_)))
    });
    if effects.writes_memory && !captured_write {
        let fixed_push = matches!(operation, Operation::Push { .. })
            .then(|| {
                let rsp = stack.rsp?;
                Some(rsp.checked_sub(8)?..rsp)
            })
            .flatten();
        state.invalidate(offsets, write.or(fixed_push).unwrap_or(i64::MIN..i64::MAX));
    }
    if let Some((slot, kind)) = store {
        state.slots[slot] = kind;
    }
    state
}

pub(crate) fn plain_store(operation: &Operation, width: Width) -> Option<Address> {
    let Operation::Move {
        destination:
            Location::Memory {
                address,
                width: destination_width,
            },
        source,
        extend: Extend::None,
    } = *operation
    else {
        return None;
    };
    (destination_width == width
        && source.width() == width
        && matches!(
            source,
            Value::Immediate { .. }
                | Value::Read {
                    location: Location::Register { .. }
                }
        ))
    .then_some(address)
}

fn full_register(location: Location) -> Option<Gpr> {
    match location {
        Location::Register {
            register:
                Register {
                    parent,
                    part: RegisterPart::Full64,
                },
        } => Some(parent),
        _ => None,
    }
}

fn private_offset(location: Location, stack: StackState) -> Option<i64> {
    let Location::Memory {
        address:
            Address {
                width: AddressWidth::W64,
                base: Some(Gpr::Rsp),
                index: None,
                displacement,
                ..
            },
        width: Width::W64,
    } = location
    else {
        return None;
    };
    let rsp = stack.rsp?;
    let offset = rsp.checked_add(displacement as i64)?;
    let end = offset.checked_add(8)?;
    (rsp <= offset && (end <= 0 || offset >= 8 && end <= 8 + WIN64_HOME_BYTES)).then_some(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offset_only_rebases_onto_the_pointer_value_passed_to_the_call() {
        let entry = 0x1400_01000;
        let cancel = Cancellation::NEVER;
        for (after_call, scale, expected) in [
            ([0x4c, 0x8b, 0xc6], 0x00, true),  // mov r8, rsi
            ([0x4c, 0x8b, 0x03], 0x00, false), // mov r8, [rbx]
            ([0x4c, 0x8b, 0xc6], 0x40, false), // scaled offset
        ] {
            let mut bytes = vec![
                0x48, 0x8b, 0xd9, // mov rbx, rcx
                0x48, 0x83, 0xec, 40, // sub rsp, 40
                0x48, 0x8b, 0x33, // mov rsi, [rbx]
                0x48, 0x8b, 0xce, // mov rcx, rsi
                0xe8, 0xee, 0x0f, 0, 0, // call entry + 0x1000
            ];
            bytes.extend(after_call);
            bytes.extend([
                0x41, 0x0f, 0xb6, 0x04, scale, // movzx eax, byte [r8+rax*scale]
                0x48, 0x83, 0xc4, 40, 0xc3, // add rsp, 40; ret
            ]);
            let decoded = crate::disasm::disassemble_linear(&bytes, entry, 64);
            let function =
                crate::ir::lift_function(None, entry, &decoded, Vec::new(), cancel).unwrap();
            let (_, stack) = crate::ir::frame::recover(&function, Ok(None), cancel).unwrap();
            let layout = Layout::new(&function, cancel).unwrap();
            let evidence = Evidence {
                stack: &stack,
                private_write: &|_| None,
                byte_read: &|_| None,
                pointer_load: &|at| at == 2 || at == 5,
                call: &|at| {
                    (at == 4).then_some(Call {
                        home_end: -8,
                        result: Some((ByteResult::Offset { argument: 1 }, Gpr::Rcx)),
                    })
                },
            };
            let facts = Facts::collect(&layout, evidence, cancel).unwrap().unwrap();
            let Operation::Move {
                source:
                    Value::Read {
                        location: Location::Memory { address, .. },
                    },
                ..
            } = function.instructions[6].operation
            else {
                panic!("expected the byte load");
            };
            assert_eq!(
                matches!(facts.cursor(6, address), Some(Root::Loaded(2))),
                expected
            );
        }
    }

    #[test]
    fn a_read_ahead_proves_only_the_matching_full_width_advance() {
        let entry = 0x1400_01000;
        let cancel = Cancellation::NEVER;
        for (prefix, increment, expected) in [
            (0x48, 1, Some(ByteResult::Cursor { argument: 1 })),
            (0x48, 2, None),
            (0x40, 1, None),
        ] {
            let decoded = crate::disasm::disassemble_linear(
                &[
                    0x0f, 0xb6, 0x41, 1, // movzx eax, byte [rcx+1]
                    prefix, 0x83, 0xc1, increment, // add rcx/ecx, n
                    0x48, 0x89, 0xc8, 0xc3, // mov rax, rcx; ret
                ],
                entry,
                64,
            );
            let function =
                crate::ir::lift_function(None, entry, &decoded, Vec::new(), cancel).unwrap();
            let (_, stack) = crate::ir::frame::recover(&function, Ok(None), cancel).unwrap();
            let layout = Layout::new(&function, cancel).unwrap();
            let evidence = Evidence {
                stack: &stack,
                private_write: &|_| None,
                byte_read: &|at| (at == 0).then_some((1, Gpr::Rcx, 1)),
                pointer_load: &|_| false,
                call: &|_| None,
            };
            let facts = Facts::collect(&layout, evidence, cancel).unwrap().unwrap();
            assert_eq!(facts.returned(&layout, cancel).unwrap(), expected);
        }
    }

    #[test]
    fn observing_a_spilled_cursor_only_proves_the_unchanged_slot_and_root() {
        for (overwrite, subtract, expected) in [
            (
                [0x0f, 0x1f, 0x44, 0x00, 0x00], // nop
                0xc8,                           // sub rax, rcx
                Some(ByteResult::Offset { argument: 1 }),
            ),
            (
                [0xc6, 0x44, 0x24, 0x09, 0x00], // mov byte ptr [rsp+9], 0
                0xc8,
                None,
            ),
            (
                [0x0f, 0x1f, 0x44, 0x00, 0x00],
                0xd0, // sub rax, rdx
                None,
            ),
        ] {
            let mut bytes = vec![
                0x48, 0x8d, 0x41, 1, // lea rax, [rcx+1]
                0x48, 0x89, 0x44, 0x24, 8, // mov [rsp+8], rax
                0x4c, 0x8b, 0x44, 0x24, 8, // mov r8, [rsp+8]
            ];
            bytes.extend(overwrite);
            bytes.extend([
                0x41, 0x0f, 0xb6, 0x00, // movzx eax, byte ptr [r8]
                0x48, 0x8b, 0x44, 0x24, 8, // mov rax, [rsp+8]
                0x48, 0x29, subtract, 0xc3, // sub rax, reg; ret
            ]);
            let entry = 0x1400_01000;
            let cancel = Cancellation::NEVER;
            let decoded = crate::disasm::disassemble_linear(&bytes, entry, 64);
            let function =
                crate::ir::lift_function(None, entry, &decoded, Vec::new(), cancel).unwrap();
            let (_, stack) = crate::ir::frame::recover(&function, Ok(None), cancel).unwrap();
            let layout = Layout::new(&function, cancel).unwrap();
            let evidence = Evidence {
                stack: &stack,
                private_write: &|at| match at {
                    1 => Some(8..16),
                    3 => Some(9..10),
                    _ => None,
                },
                byte_read: &|at| (at == 4).then_some((1, Gpr::R8, 0)),
                pointer_load: &|_| false,
                call: &|_| None,
            };
            let facts = Facts::collect(&layout, evidence, cancel).unwrap().unwrap();
            assert_eq!(facts.returned(&layout, cancel).unwrap(), expected);
        }
    }
}
