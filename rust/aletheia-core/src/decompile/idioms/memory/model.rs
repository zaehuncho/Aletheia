//! Bounded affine execution over Win64 scalar byte loops.

use crate::ir::{
    Address, AddressWidth, Alu, Extend, FlagEffects, Gpr, Instruction, Location, Operation,
    Register, RegisterPart, Value, Width,
};

/// Coefficients of the three register arguments, the loop index, and a constant.
/// Effective addresses and register arithmetic both wrap modulo 2^64.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Affine([u64; 5]);

pub(super) const ARG1: Affine = Affine([1, 0, 0, 0, 0]);
pub(super) const ARG2: Affine = Affine([0, 1, 0, 0, 0]);
pub(super) const ARG3: Affine = Affine([0, 0, 1, 0, 0]);
pub(super) const INDEX: Affine = Affine([0, 0, 0, 1, 0]);
pub(super) const ZERO: Affine = Affine::constant(0);
pub(super) const ONE: Affine = Affine::constant(1);

impl Affine {
    const fn constant(value: u64) -> Self {
        Self([0, 0, 0, 0, value])
    }

    fn literal(self) -> Option<u64> {
        (self.0[..4] == [0; 4]).then_some(self.0[4])
    }

    pub fn plus(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i].wrapping_add(other.0[i])))
    }

    pub fn minus(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i].wrapping_sub(other.0[i])))
    }

    fn scale(self, scale: u64) -> Self {
        Self(self.0.map(|term| term.wrapping_mul(scale)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Byte {
    Memory(Affine),
    FillValue,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Cell {
    #[default]
    Unknown,
    Linear(Affine),
    Byte {
        origin: Byte,
        width: Width,
    },
    Difference(Byte, Byte),
}

pub(super) fn byte(origin: Byte, width: Width) -> Cell {
    Cell::Byte { origin, width }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Effect {
    Read,
    Write(Byte),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Access {
    pub va: u64,
    pub address: Affine,
    pub effect: Effect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Flags {
    Zero {
        value: Cell,
        width: Width,
    },
    Compared {
        left: Cell,
        right: Cell,
        width: Width,
    },
}

#[derive(Clone, Copy, Default)]
pub(super) struct State([Cell; 16]);

impl State {
    pub fn entry() -> Self {
        let mut state = Self::default();
        state.0[Gpr::Rcx as usize] = Cell::Linear(ARG1);
        state.0[Gpr::Rdx as usize] = Cell::Linear(ARG2);
        state.0[Gpr::R8 as usize] = Cell::Linear(ARG3);
        state
    }

    /// Derive a candidate invariant at iteration i from the first back edge.
    /// A second, symbolic iteration must establish the invariant again at i+1.
    /// Registers with unproved evolution become Unknown before that check.
    pub fn induction(self, after_first: Self) -> (Self, Self) {
        let mut current = Self::default();
        let mut expected = Self::default();
        for (index, (before, after)) in self.0.into_iter().zip(after_first.0).enumerate() {
            if let (Cell::Linear(before), Cell::Linear(after)) = (before, after)
                && let Some(delta) = after.minus(before).literal()
            {
                let offset = INDEX.scale(delta);
                current.0[index] = Cell::Linear(before.plus(offset));
                expected.0[index] = Cell::Linear(after.plus(offset));
            }
        }
        (current, expected)
    }

    pub fn implies(self, required: Self) -> bool {
        self.0
            .into_iter()
            .zip(required.0)
            .all(|(actual, proof)| proof == Cell::Unknown || actual == proof)
    }

    pub fn result(&self, width: Width) -> Option<Cell> {
        let part = match width {
            Width::W32 => RegisterPart::Low32,
            Width::W64 => RegisterPart::Full64,
            _ => return None,
        };
        self.read(Register {
            parent: Gpr::Rax,
            part,
        })
    }

    fn read(&self, register: Register) -> Option<Cell> {
        let cell = self.0[register.parent as usize];
        match (register.part, cell) {
            (RegisterPart::Full64, Cell::Linear(_)) => Some(cell),
            (RegisterPart::Low32, Cell::Linear(value)) => Some(Cell::Linear(Affine::constant(
                value.literal()? & Width::W32.mask(),
            ))),
            (RegisterPart::Low8, Cell::Linear(ARG2)) => Some(byte(Byte::FillValue, Width::W8)),
            (RegisterPart::Low8, Cell::Byte { origin, .. }) => Some(byte(origin, Width::W8)),
            (
                RegisterPart::Low32,
                Cell::Byte {
                    width: Width::W32, ..
                }
                | Cell::Difference(..),
            ) => Some(cell),
            _ => None,
        }
    }

    fn write(&mut self, register: Register, cell: Cell) -> Option<()> {
        let supported = matches!(
            register.parent,
            Gpr::Rax | Gpr::Rcx | Gpr::Rdx | Gpr::R8 | Gpr::R9 | Gpr::R10 | Gpr::R11
        ) && matches!(
            register.part,
            RegisterPart::Low8 | RegisterPart::Low32 | RegisterPart::Full64
        );
        if !supported {
            return None;
        }
        self.0[register.parent as usize] = cell;
        Some(())
    }

    fn address(&self, address: Address) -> Option<Affine> {
        if address.width != AddressWidth::W64 || address.scale != 1 {
            return None;
        }
        let get = |register: Option<Gpr>| {
            if let Some(parent) = register {
                let Cell::Linear(value) = self.read(Register {
                    parent,
                    part: RegisterPart::Full64,
                })?
                else {
                    return None;
                };
                Some(value)
            } else {
                Some(ZERO)
            }
        };
        Some(
            get(address.base)?
                .plus(get(address.index)?)
                .plus(Affine::constant(address.displacement)),
        )
    }
}

pub(super) struct Run {
    pub state: State,
    pub flags: Option<Flags>,
    pub accesses: Vec<Access>,
}

impl Run {
    pub fn new(state: State) -> Self {
        Self {
            state,
            flags: None,
            accesses: Vec::new(),
        }
    }

    pub fn execute(&mut self, code: &[Instruction]) -> Option<()> {
        for row in code {
            let va = row.source.va;
            match row.operation {
                Operation::Nop => {}
                Operation::Move {
                    destination,
                    source,
                    extend,
                } => self.transfer(destination, source, extend, va)?,
                Operation::Address {
                    destination,
                    address,
                } if destination.part == RegisterPart::Full64 => {
                    let address = self.state.address(address)?;
                    self.state.write(destination, Cell::Linear(address))?;
                }
                Operation::Update {
                    destination: Location::Register { register },
                    operator,
                    source,
                    flags,
                } => self.update(register, operator, source, flags, va)?,
                Operation::Compare {
                    left,
                    right,
                    operator,
                    flags,
                } if left.width() == right.width() => {
                    let width = left.width();
                    let left = self.operand(left, va)?;
                    let right = self.operand(right, va)?;
                    self.flags = match (operator, flags) {
                        (Alu::And, FlagEffects::Logical) if left == right => {
                            Some(Flags::Zero { value: left, width })
                        }
                        (Alu::Subtract, FlagEffects::Arithmetic) => {
                            Some(Flags::Compared { left, right, width })
                        }
                        _ => return None,
                    };
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn transfer(
        &mut self,
        destination: Location,
        source: Value,
        extend: Extend,
        va: u64,
    ) -> Option<()> {
        let value = self.operand(source, va)?;
        match destination {
            Location::Register { register } => {
                let width = register.part.width();
                let assigned = match (value, extend, width, source.width()) {
                    (Cell::Linear(_), Extend::None, Width::W64, Width::W64)
                    | (Cell::Linear(ZERO), Extend::None, Width::W32, Width::W32)
                    | (Cell::Difference(..), Extend::None, Width::W32, Width::W32) => value,
                    (Cell::Byte { origin, .. }, Extend::None, dest, src)
                        if dest == src && matches!(dest, Width::W8 | Width::W32) =>
                    {
                        byte(origin, dest)
                    }
                    (Cell::Byte { origin, .. }, Extend::Zero, Width::W32, Width::W8) => {
                        byte(origin, Width::W32)
                    }
                    _ => return None,
                };
                self.state.write(register, assigned)
            }
            Location::Memory {
                address,
                width: Width::W8,
            } if extend == Extend::None && source.width() == Width::W8 => {
                let Cell::Byte { origin, .. } = value else {
                    return None;
                };
                self.access(va, address, Effect::Write(origin))?;
                Some(())
            }
            _ => None,
        }
    }

    fn operand(&mut self, value: Value, va: u64) -> Option<Cell> {
        match value {
            Value::Immediate { bits, width } if bits <= width.mask() => {
                Some(Cell::Linear(Affine::constant(bits)))
            }
            Value::Read {
                location: Location::Register { register },
            } => self.state.read(register),
            Value::Read {
                location:
                    Location::Memory {
                        address,
                        width: Width::W8,
                    },
            } => Some(byte(
                Byte::Memory(self.access(va, address, Effect::Read)?),
                Width::W8,
            )),
            _ => None,
        }
    }

    fn access(&mut self, va: u64, address: Address, effect: Effect) -> Option<Affine> {
        let address = self.state.address(address)?;
        if self.accesses.len() == 2 {
            return None;
        }
        self.accesses.push(Access {
            va,
            address,
            effect,
        });
        Some(address)
    }

    fn update(
        &mut self,
        destination: Register,
        operator: Alu,
        source: Value,
        flags: FlagEffects,
        va: u64,
    ) -> Option<()> {
        let width = destination.part.width();
        if source.width() != width {
            return None;
        }
        let value = if operator == Alu::Xor
            && flags == FlagEffects::Logical
            && matches!(destination.part, RegisterPart::Low32 | RegisterPart::Full64)
            && source
                == (Value::Read {
                    location: Location::Register {
                        register: destination,
                    },
                }) {
            Cell::Linear(ZERO)
        } else {
            let left = self.state.read(destination)?;
            let right = self.operand(source, va)?;
            match (operator, left, right, width, flags) {
                (
                    Alu::Add,
                    Cell::Linear(a),
                    Cell::Linear(b),
                    Width::W64,
                    FlagEffects::Arithmetic | FlagEffects::PreserveCarry,
                ) => Cell::Linear(a.plus(b)),
                (
                    Alu::Subtract,
                    Cell::Linear(a),
                    Cell::Linear(b),
                    Width::W64,
                    FlagEffects::Arithmetic,
                ) => Cell::Linear(a.minus(b)),
                (
                    Alu::Subtract,
                    Cell::Byte { origin: a, .. },
                    Cell::Byte { origin: b, .. },
                    Width::W32,
                    FlagEffects::Arithmetic,
                ) => Cell::Difference(a, b),
                _ => return None,
            }
        };
        self.state.write(destination, value)?;
        self.flags = Some(Flags::Zero { value, width });
        Some(())
    }
}
