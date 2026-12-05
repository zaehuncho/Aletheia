//! Prove a byte store over an entry buffer when the loop spills its state.

use super::{AccessKind, ArgumentMemoryAccess, ENCODED_REGS, State, private_slot};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Gpr, Location, Operation, Register,
    RegisterPart, Source, Target, Value, Width,
};

pub(super) fn accesses(
    layout: &Layout<'_>,
    before: &[Option<State>],
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentMemoryAccess>, Cancelled> {
    let proof = Proof { layout, before };
    let mut accesses = Vec::new();
    for (at, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        if matches!(
            instruction.operation,
            Operation::Branch {
                condition: Condition::Equal | Condition::NotEqual,
                ..
            }
        ) && let Some(access) = proof.access(at)
        {
            accesses.push(access);
        }
    }
    Ok(accesses)
}

struct Proof<'a, 'f> {
    layout: &'a Layout<'f>,
    before: &'a [Option<State>],
}

impl Proof<'_, '_> {
    fn access(&self, branch: usize) -> Option<ArgumentMemoryAccess> {
        let header = branch.checked_sub(1)?;
        let (field, 0) = self.compare(header)? else {
            return None;
        };
        let count = self.slot(header, field)?;
        let ((taken, fallthrough), condition) = self.branch(branch, header)?;
        let body = self.layout.index(match condition {
            Condition::Equal => fallthrough,
            Condition::NotEqual => taken,
            _ => return None,
        })?;
        if !self.layout.has_incoming(body, &[branch]) {
            return None;
        }
        let (cursor, register) = self.load(body)?;
        let update = header.checked_sub(6)?;
        if cursor.abs_diff(count) < 8 || !self.layout.straight(update, header) {
            return None;
        }
        let steps = [self.step(update)?, self.step(update + 3)?];
        if !steps.contains(&(cursor, Alu::Add)) || !steps.contains(&(count, Alu::Subtract)) {
            return None;
        }
        let mut store = body + 1;
        if self.loads_fill_byte(store, register) {
            store += 1;
        }
        let address = self.byte_store(store, register)?;
        let back = store + 1;
        if !self.layout.straight(body, back)
            || !self.layout.has_incoming(back, &[store])
            || !self.jumps(back, update)
            || !self.layout.has_incoming(update, &[back])
        {
            return None;
        }

        let preheader = *self.layout.predecessors[header]
            .iter()
            .find(|&&at| at != header - 1)?;
        if !self.layout.has_incoming(header, &[header - 1, preheader])
            || !self.jumps(preheader, header)
        {
            return None;
        }
        let (start, entry, size, floor) = self.guarded_setup(preheader)?;
        let mut setup = Setup::new(entry, self.instruction(start)?.source, size, floor);
        for at in start..preheader {
            setup.apply(at, self.instruction(at)?)?;
        }
        let Some(Formula::Cursor { base, bias }) = setup.reaching_write(cursor)? else {
            return None;
        };
        let Some(Formula::Count(remaining_bias)) = setup.reaching_write(count)? else {
            return None;
        };
        if base == size || bias != remaining_bias {
            return None;
        }
        // The setup proves M <= size - bias. For remaining count R > 0,
        // the cursor offset is bias + M - R < size. The closed back edge advances
        // that cursor once and decrements R once after each byte store.
        Some(ArgumentMemoryAccess::cursor(
            self.instruction(store)?.source,
            address,
            Width::W8,
            AccessKind::Write,
            Some(base),
        ))
    }

    fn instruction(&self, at: usize) -> Option<&super::Instruction> {
        self.layout.function.instructions.get(at)
    }

    fn slot(&self, at: usize, value: Value) -> Option<i64> {
        slot(self.before.get(at).copied().flatten()?, value)
    }

    fn load(&self, at: usize) -> Option<(i64, Register)> {
        let Operation::Move {
            destination: Location::Register { register },
            source,
            extend: Extend::None,
        } = self.instruction(at)?.operation
        else {
            return None;
        };
        full_general(register).then_some((self.slot(at, source)?, register))
    }

    fn step(&self, at: usize) -> Option<(i64, Alu)> {
        let (offset, register) = self.load(at)?;
        let Operation::Update {
            destination: Location::Register { register: updated },
            operator,
            source:
                Value::Immediate {
                    width: Width::W64,
                    bits: 1,
                },
            ..
        } = self.instruction(at + 1)?.operation
        else {
            return None;
        };
        let Operation::Move {
            destination,
            source:
                Value::Read {
                    location: Location::Register { register: written },
                },
            extend: Extend::None,
        } = self.instruction(at + 2)?.operation
        else {
            return None;
        };
        (register == updated
            && register == written
            && self.slot(
                at + 2,
                Value::Read {
                    location: destination,
                },
            )? == offset)
            .then_some((offset, operator))
    }

    fn loads_fill_byte(&self, at: usize, cursor: Register) -> bool {
        let Some(super::Instruction {
            operation:
                Operation::Move {
                    destination: Location::Register { register },
                    source:
                        Value::Read {
                            location:
                                Location::Memory {
                                    address,
                                    width: Width::W8,
                                },
                        },
                    ..
                },
            ..
        }) = self.instruction(at)
        else {
            return false;
        };
        register.parent != cursor.parent
            && register.parent != Gpr::Rsp
            && self
                .before
                .get(at)
                .copied()
                .flatten()
                .and_then(|state| private_slot(state, *address, Width::W8))
                .is_some()
    }

    fn byte_store(&self, at: usize, cursor: Register) -> Option<Address> {
        let Operation::Move {
            destination:
                Location::Memory {
                    address,
                    width: Width::W8,
                },
            source,
            extend: Extend::None,
        } = self.instruction(at)?.operation
        else {
            return None;
        };
        (address.width == AddressWidth::W64
            && address.base == Some(cursor.parent)
            && address.index.is_none()
            && address.displacement == 0
            && source.width() == Width::W8
            && !matches!(
                source,
                Value::Read {
                    location: Location::Memory { .. }
                }
            ))
        .then_some(address)
    }

    fn jumps(&self, at: usize, to: usize) -> bool {
        self.instruction(at).is_some_and(|instruction| {
            instruction.operation
                == Operation::Jump {
                    target: Target::Direct {
                        va: self.layout.va(to),
                    },
                }
        })
    }

    fn compare(&self, at: usize) -> Option<(Value, u64)> {
        let Operation::Compare {
            left,
            operator: Alu::Subtract,
            right:
                Value::Immediate {
                    width: Width::W64,
                    bits,
                },
            flags: FlagEffects::Arithmetic,
        } = self.instruction(at)?.operation
        else {
            return None;
        };
        (left.width() == Width::W64).then_some((left, bits))
    }

    fn branch(&self, at: usize, compare: usize) -> Option<((u64, u64), Condition)> {
        let Operation::Branch {
            condition,
            target_va,
            fallthrough_va,
        } = self.instruction(at)?.operation
        else {
            return None;
        };
        (self.layout.falls_through(compare)
            && self.layout.has_incoming(at, &[compare])
            && target_va != fallthrough_va)
            .then_some(((target_va, fallthrough_va), condition))
    }

    fn guarded_setup(&self, mut start: usize) -> Option<(usize, State, u8, u64)> {
        // Single-entry straight-line setup between the unsigned guard and
        // the jump to the loop. No instruction in it changes RSP.
        for _ in 0..32 {
            let &[previous] = self.layout.predecessors[start].as_slice() else {
                return None;
            };
            if previous >= start || !self.layout.has_incoming(start, &[previous]) {
                return None;
            }
            if matches!(
                self.instruction(previous)?.operation,
                Operation::Branch { .. }
            ) {
                let compare = previous.checked_sub(1)?;
                let ((taken, other), condition) = self.branch(previous, compare)?;
                let destination = self.layout.va(start);
                let strict = match (condition, destination) {
                    (Condition::Above, va) if va == taken => true,
                    (Condition::BelowOrEqual, va) if va == other => true,
                    (Condition::AboveOrEqual, va) if va == taken => false,
                    (Condition::Below, va) if va == other => false,
                    _ => return None,
                };
                let (size, limit) = self.compare(compare)?;
                let state = self.before[compare]?;
                let size = state.origins.entry_argument(
                    size,
                    self.instruction(compare)?.source,
                    |address| private_slot(state, address, Width::W64),
                )?;
                return Some((
                    start,
                    self.before[start]?,
                    size,
                    limit.checked_add(u64::from(strict))?,
                ));
            }
            if !self.layout.falls_through(previous) {
                return None;
            }
            start = previous;
        }
        None
    }
}

fn full_general(register: Register) -> bool {
    register.part == RegisterPart::Full64 && register.parent != Gpr::Rsp
}

fn slot(state: State, value: Value) -> Option<i64> {
    let Value::Read {
        location: Location::Memory {
            address,
            width: Width::W64,
        },
    } = value
    else {
        return None;
    };
    private_slot(state, address, Width::W64)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Bias {
    site: usize,
    mask: u64,
}

#[derive(Clone, Copy)]
enum Formula {
    Entry(u8),
    Bias(Bias),
    Cursor { base: u8, bias: Bias },
    Count(Bias),
}

struct Setup {
    entry: State,
    registers: [Option<Formula>; 16],
    spills: Vec<(i64, Option<Formula>)>,
    size: u8,
    floor: u64,
}

impl Setup {
    fn new(entry: State, source: Source, size: u8, floor: u64) -> Self {
        let registers = ENCODED_REGS.map(|parent| {
            entry
                .origins
                .entry_argument(
                    Value::Read {
                        location: Location::Register {
                            register: Register {
                                parent,
                                part: RegisterPart::Full64,
                            },
                        },
                    },
                    source,
                    |_| None,
                )
                .map(Formula::Entry)
        });
        Self {
            entry,
            registers,
            spills: Vec::new(),
            size,
            floor,
        }
    }

    // A partial overlap invalidates the value but still prevents falling
    // back to the pre-setup spill.
    fn reaching_write(&self, offset: i64) -> Option<Option<Formula>> {
        self.spills
            .iter()
            .rev()
            .copied()
            .find(|(start, _)| start.abs_diff(offset) < 8)
            .map(|(start, value)| if start == offset { value } else { None })
    }

    fn value(&self, value: Value, source: Source) -> Option<Formula> {
        if let Value::Read {
            location: Location::Register { register },
        } = value
        {
            return if full_general(register) {
                self.registers[register.parent as usize]
            } else {
                None
            };
        }
        let offset = slot(self.entry, value)?;
        if let Some(formula) = self.reaching_write(offset) {
            return formula;
        }
        self.entry
            .origins
            .entry_argument(value, source, |address| {
                private_slot(self.entry, address, Width::W64)
            })
            .map(Formula::Entry)
    }

    fn apply(&mut self, at: usize, instruction: &super::Instruction) -> Option<()> {
        let (destination, formula) = match instruction.operation {
            Operation::Nop => return Some(()),
            Operation::Move {
                destination,
                source,
                extend: Extend::None,
            } if destination.width() == source.width() => {
                (destination, self.value(source, instruction.source))
            }
            Operation::Negate {
                destination: Location::Register { register },
            } => (Location::Register { register }, None),
            Operation::Update {
                destination: Location::Register { register },
                operator,
                source,
                ..
            } => (
                Location::Register { register },
                self.update(at, register, operator, source, instruction.source),
            ),
            _ => return None,
        };
        match destination {
            Location::Register { register } if register.parent != Gpr::Rsp => {
                self.registers[register.parent as usize] = if register.part == RegisterPart::Low32
                    && matches!(formula, Some(Formula::Bias(_)))
                    || full_general(register)
                {
                    formula
                } else {
                    None
                };
            }
            Location::Memory { .. } => {
                let offset = slot(
                    self.entry,
                    Value::Read {
                        location: destination,
                    },
                )?;
                self.spills.push((offset, formula));
            }
            _ => return None,
        }
        Some(())
    }

    fn update(
        &self,
        at: usize,
        register: Register,
        operator: Alu,
        source: Value,
        location: Source,
    ) -> Option<Formula> {
        let old = self.registers[register.parent as usize];
        if let (Alu::And, Value::Immediate { bits, width }) = (operator, source)
            && register.part.width() == width
        {
            // An AND of the remaining count can only shrink the span.
            if width == Width::W64 && matches!(old, Some(Formula::Count(_))) {
                return old;
            }
            if matches!(width, Width::W32 | Width::W64)
                && bits > 0
                && bits <= width.mask()
                && bits.checked_add(1).is_some_and(u64::is_power_of_two)
            {
                return Some(Formula::Bias(Bias {
                    site: at,
                    mask: bits,
                }));
            }
        }
        let (Some(Formula::Entry(input)), Some(Formula::Bias(bias))) =
            (old, self.value(source, location))
        else {
            return None;
        };
        if !full_general(register) {
            return None;
        }
        match operator {
            Alu::Add => Some(Formula::Cursor { base: input, bias }),
            Alu::Subtract if input == self.size && self.floor >= bias.mask => {
                Some(Formula::Count(bias))
            }
            _ => None,
        }
    }
}
