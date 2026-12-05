//! Annotate reflected bytewise CRC-32 and CRC-32C over Win64 input buffers.

mod control;
mod state;

use super::hash::HashConstant;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{Gpr, Instruction, Location, Register, RegisterPart, Value, Width};
use serde::{Deserialize, Serialize};
use state::{Cell, Recurrence, State};

const EAX: Register = Register {
    parent: Gpr::Rax,
    part: RegisterPart::Low32,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrcKind {
    Ieee,
    Castagnoli,
}

impl CrcKind {
    fn from_reflected(polynomial: u64) -> Option<Self> {
        match polynomial {
            0xedb88320 => Some(Self::Ieee),
            0x82f63b78 => Some(Self::Castagnoli),
            _ => None,
        }
    }

    fn polynomial_hex(self) -> &'static str {
        match self {
            Self::Ieee => "0xedb88320",
            Self::Castagnoli => "0x82f63b78",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrcBitLoop {
    pub iterations: HashConstant,
    pub back_edge_va: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrcLoop {
    pub kind: CrcKind,
    pub seed: HashConstant,
    pub polynomial_hex: String,
    pub polynomial_sites: Vec<u64>,
    pub byte_load_va: u64,
    pub byte_mix_va: u64,
    /// The compiler may implement the eight bit steps as a counted loop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_loop: Option<CrcBitLoop>,
    pub back_edge_va: u64,
    pub final_invert_va: u64,
}

pub(crate) fn recognize(
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<CrcLoop>, Cancelled> {
    let code = &layout.function.instructions;
    Ok(control::Loop::find(layout, cancel)?.and_then(|shape| prove(code, &shape)))
}

struct Invariants {
    base: Gpr,
    length: Gpr,
    cursor: Gpr,
    accumulator: Gpr,
}

impl Invariants {
    fn project(&self, index: Cell, crc: Cell) -> State {
        let mut state = State::default();
        state.put(self.base, Cell::Data);
        state.put(self.length, Cell::Length);
        state.put(self.cursor, index);
        state.put(self.accumulator, crc);
        state
    }

    fn preserved(&self, state: &State, index: Cell, crc: Cell) -> bool {
        state.cell(self.base) == Cell::Data
            && state.cell(self.length) == Cell::Length
            && state.cell(self.cursor) == index
            && state.cell(self.accumulator) == crc
    }
}

fn prove(code: &[Instruction], shape: &control::Loop) -> Option<CrcLoop> {
    let mut state = State::input();
    for row in &code[..shape.guard - 1] {
        state.initialize(row)?;
    }
    let guard_length = register(control::zero_guard(&code[shape.guard - 1].operation)?)?;
    let Cell::Constant {
        bits: 0xffffffff,
        va: seed_va,
    } = state.read(shape.accumulator)?
    else {
        return None;
    };
    if state.read(guard_length) != Some(Cell::Length)
        || state.read(shape.length) != Some(Cell::Length)
        || !matches!(state.read(shape.cursor)?, Cell::Constant { bits: 0, .. })
    {
        return None;
    }
    let (base, index) = code[shape.head..shape.latch - 1]
        .iter()
        .find_map(state::byte_address)?;
    let cursor = shape.cursor.parent;
    let base = if index == cursor {
        base
    } else if base == cursor {
        index
    } else {
        return None;
    };
    if state.cell(base) != Cell::Data {
        return None;
    }
    let invariants = Invariants {
        base,
        length: shape.length.parent,
        cursor,
        accumulator: shape.accumulator.parent,
    };
    let mut state = invariants.project(Cell::Index, Cell::PriorCrc);
    let mut proof = Recurrence::default();
    let bit_loop = match shape.inner {
        Some(inner) => {
            state.run(&code[shape.head..inner.head], &mut proof)?;
            let counted = prove_inner(code, inner, &invariants, &mut state, &mut proof)?;
            state.run(&code[inner.latch + 1..shape.latch - 1], &mut proof)?;
            Some(counted)
        }
        None => {
            state.run(&code[shape.head..shape.latch - 1], &mut proof)?;
            None
        }
    };
    let expected_sites = if bit_loop.is_some() { 1 } else { 8 };
    if !invariants.preserved(&state, Cell::NextIndex, Cell::Crc(8))
        || proof.taps.len() != expected_sites
    {
        return None;
    }
    let kind = proof.polynomial?;
    Some(CrcLoop {
        kind,
        seed: HashConstant {
            value_hex: "0xffffffff".into(),
            va: seed_va,
        },
        polynomial_hex: kind.polynomial_hex().into(),
        polynomial_sites: proof.taps,
        byte_load_va: proof.load?,
        byte_mix_va: proof.mix?,
        bit_loop,
        back_edge_va: code[shape.latch].source.va,
        final_invert_va: shape.final_invert_va,
    })
}

fn prove_inner(
    code: &[Instruction],
    inner: control::Inner,
    invariants: &Invariants,
    state: &mut State,
    proof: &mut Recurrence,
) -> Option<CrcBitLoop> {
    let Cell::Constant { bits: 8, va } = state.read(inner.counter)? else {
        return None;
    };
    let index = state.cell(invariants.cursor);
    if !matches!(index, Cell::Index | Cell::NextIndex)
        || !invariants.preserved(state, index, Cell::Crc(0))
        || !matches!(
            inner.counter.parent,
            Gpr::Rax | Gpr::Rcx | Gpr::Rdx | Gpr::R8 | Gpr::R9 | Gpr::R10 | Gpr::R11
        )
    {
        return None;
    }
    // Establish one recurrence step with fresh temporaries. A real execution
    // repeats it eight times because the counter is initialized on the only
    // entry, is untouched by the bit step, and decrements before the latch.
    let mut step = invariants.project(index, Cell::Crc(0));
    step.run(&code[inner.head..inner.latch - 1], proof)?;
    if !invariants.preserved(&step, index, Cell::Crc(1))
        || step.cell(inner.counter.parent) != Cell::Unknown
    {
        return None;
    }
    *state = invariants.project(index, Cell::Crc(8));
    Some(CrcBitLoop {
        iterations: HashConstant {
            value_hex: "0x8".into(),
            va,
        },
        back_edge_va: code[inner.latch].source.va,
    })
}

fn register(value: Value) -> Option<Register> {
    if let Value::Read {
        location: Location::Register { register },
    } = value
    {
        Some(register)
    } else {
        None
    }
}

fn bits(value: Value, expected: Width) -> Option<u64> {
    let Value::Immediate { bits, width } = value else {
        return None;
    };
    (width == expected && bits <= width.mask()).then_some(bits)
}
