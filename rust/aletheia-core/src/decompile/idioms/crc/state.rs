//! Track exact data dependencies through the reflected CRC bit recurrence.

use super::{CrcKind, bits, register};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Gpr, Instruction, Location, Operation, Register,
    RegisterPart, Shift, ShiftCount, Value, Width,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Cell {
    #[default]
    Unknown,
    Data,
    Length,
    Index,
    NextIndex,
    Constant {
        bits: u64,
        va: u64,
    },
    Byte,
    PriorCrc,
    Crc(u8),
    Shifted(u8),
    LowBit(u8),
    Mask(u8),
    Tap(u8),
}

#[derive(Clone, Copy, Default)]
pub(super) struct State([Cell; 16]);

impl State {
    pub fn input() -> Self {
        let mut state = Self::default();
        state.put(Gpr::Rcx, Cell::Data);
        state.put(Gpr::Rdx, Cell::Length);
        state
    }

    pub fn cell(&self, parent: Gpr) -> Cell {
        self.0[parent as usize]
    }

    pub fn put(&mut self, parent: Gpr, cell: Cell) {
        self.0[parent as usize] = cell;
    }

    pub fn read(&self, reg: Register) -> Option<Cell> {
        let cell = self.cell(reg.parent);
        match (reg.part, cell) {
            (_, Cell::Unknown) => None,
            (RegisterPart::Low32, Cell::Constant { bits, va }) => Some(Cell::Constant {
                bits: bits & Width::W32.mask(),
                va,
            }),
            (
                RegisterPart::Full64,
                Cell::Data | Cell::Length | Cell::Index | Cell::NextIndex | Cell::Constant { .. },
            ) => Some(cell),
            (
                RegisterPart::Low32,
                Cell::Byte
                | Cell::PriorCrc
                | Cell::Crc(_)
                | Cell::Shifted(_)
                | Cell::LowBit(_)
                | Cell::Mask(_)
                | Cell::Tap(_),
            ) => Some(cell),
            _ => None,
        }
    }

    fn write(&mut self, reg: Register, cell: Cell) -> Option<()> {
        if !matches!(reg.part, RegisterPart::Low32 | RegisterPart::Full64)
            || !matches!(
                reg.parent,
                Gpr::Rax | Gpr::Rcx | Gpr::Rdx | Gpr::R8 | Gpr::R9 | Gpr::R10 | Gpr::R11
            )
        {
            return None;
        }
        self.put(reg.parent, cell);
        Some(())
    }

    fn move_value(&mut self, dest: Register, from: Value, va: u64) -> Option<()> {
        let value = if let Some(src) = register(from) {
            (src.part == dest.part).then_some(())?;
            self.read(src)?
        } else {
            Cell::Constant {
                bits: bits(from, dest.part.width())?,
                va,
            }
        };
        self.write(dest, value)
    }

    pub fn initialize(&mut self, row: &Instruction) -> Option<()> {
        let va = row.source.va;
        match row.operation {
            Operation::Nop => Some(()),
            Operation::Move {
                destination: Location::Register { register },
                source,
                extend: Extend::None,
            } => self.move_value(register, source, va),
            Operation::Update {
                destination: Location::Register { register: dest },
                operator,
                source,
                ..
            } => {
                let width = dest.part.width();
                let constant = match operator {
                    Alu::Xor if register(source) == Some(dest) => 0,
                    Alu::Or if bits(source, width) == Some(width.mask()) => width.mask(),
                    _ => return None,
                };
                self.write(dest, Cell::Constant { bits: constant, va })
            }
            _ => None,
        }
    }

    pub fn run(&mut self, code: &[Instruction], proof: &mut Recurrence) -> Option<()> {
        for row in code {
            let va = row.source.va;
            match row.operation {
                Operation::Nop => {}
                Operation::Move {
                    destination: Location::Register { register: dest },
                    source,
                    extend: Extend::None,
                } => self.move_value(dest, source, va)?,
                Operation::Move {
                    destination: Location::Register { register: dest },
                    ..
                } => {
                    let (base, index) = byte_address(row)?;
                    if dest.part != RegisterPart::Low32
                        || !matches!(
                            (self.cell(base), self.cell(index)),
                            (Cell::Data, Cell::Index) | (Cell::Index, Cell::Data)
                        )
                        || proof.load.replace(va).is_some()
                    {
                        return None;
                    }
                    self.write(dest, Cell::Byte)?;
                }
                Operation::Update {
                    destination: Location::Register { register: dest },
                    operator,
                    source,
                    ..
                } => self.update(dest, operator, source, va, proof)?,
                Operation::Shift {
                    destination: Location::Register { register: dest },
                    operator: Shift::RightLogical,
                    count: ShiftCount::Immediate(1),
                } => {
                    let Cell::Crc(step) = self.read32(dest)? else {
                        return None;
                    };
                    self.write(dest, Cell::Shifted(step))?;
                }
                Operation::Negate {
                    destination: Location::Register { register: dest },
                } => {
                    let Cell::LowBit(step) = self.read32(dest)? else {
                        return None;
                    };
                    self.write(dest, Cell::Mask(step))?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn update(
        &mut self,
        dest: Register,
        operator: Alu,
        source: Value,
        va: u64,
        proof: &mut Recurrence,
    ) -> Option<()> {
        if dest.part == RegisterPart::Full64 {
            if operator != Alu::Add
                || bits(source, Width::W64) != Some(1)
                || self.read(dest) != Some(Cell::Index)
            {
                return None;
            }
            return self.write(dest, Cell::NextIndex);
        }
        let left = self.read32(dest)?;
        let updated = match operator {
            Alu::And => match (left, bits(source, Width::W32)?) {
                (Cell::Crc(step), 1) => Cell::LowBit(step),
                (Cell::Mask(step), polynomial) => {
                    proof.polynomial(polynomial, va)?;
                    Cell::Tap(step)
                }
                _ => return None,
            },
            Alu::Xor => {
                let right = self.read32(register(source)?)?;
                match (left, right) {
                    (Cell::Byte, Cell::PriorCrc) | (Cell::PriorCrc, Cell::Byte) => {
                        if proof.mix.replace(va).is_some() {
                            return None;
                        }
                        Cell::Crc(0)
                    }
                    (Cell::Tap(tap), Cell::Shifted(shift))
                    | (Cell::Shifted(shift), Cell::Tap(tap))
                        if tap == shift && shift < 8 =>
                    {
                        Cell::Crc(shift + 1)
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        self.write(dest, updated)
    }

    fn read32(&self, reg: Register) -> Option<Cell> {
        if reg.part != RegisterPart::Low32 {
            return None;
        }
        self.read(reg)
    }
}

#[derive(Default)]
pub(super) struct Recurrence {
    pub load: Option<u64>,
    pub mix: Option<u64>,
    pub polynomial: Option<CrcKind>,
    pub taps: Vec<u64>,
}

impl Recurrence {
    fn polynomial(&mut self, polynomial: u64, va: u64) -> Option<()> {
        let kind = CrcKind::from_reflected(polynomial)?;
        if self.polynomial.is_some_and(|previous| previous != kind) || self.taps.len() >= 8 {
            return None;
        }
        self.polynomial = Some(kind);
        self.taps.push(va);
        Some(())
    }
}

pub(super) fn byte_address(row: &Instruction) -> Option<(Gpr, Gpr)> {
    let Operation::Move {
        destination: Location::Register { .. },
        source:
            Value::Read {
                location:
                    Location::Memory {
                        address:
                            Address {
                                width: AddressWidth::W64,
                                base: Some(base),
                                index: Some(index),
                                scale: 1,
                                displacement: 0,
                            },
                        width: Width::W8,
                    },
            },
        extend: Extend::Zero,
    } = row.operation
    else {
        return None;
    };
    Some((base, index))
}
