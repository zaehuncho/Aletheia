//! Recognize the Win64 leaf implementation of the zero-seeded 32-bit MurmurHash3.

mod control;
mod recurrence;

use super::hash::HashConstant;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{Gpr, Location, Register, RegisterPart, Value, Width};
use serde::{Deserialize, Serialize};

const FIRST_KEY_FACTOR: u64 = 0xcc9e2d51;
const SECOND_KEY_FACTOR: u64 = 0x1b873593;
const FIRST_FINAL_FACTOR: u64 = 0x85ebca6b;
const SECOND_FINAL_FACTOR: u64 = 0xc2b2ae35;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MurmurLoop {
    pub seed: HashConstant,
    /// Encoded constants, normalized rotations, and the effective LEA scale.
    pub constants: Vec<HashConstant>,
    pub block_load_sites: Vec<u64>,
    pub block_back_edge_va: u64,
    pub tail_selector_va: u64,
    pub tail_load_sites: Vec<u64>,
    pub finalizer_va: u64,
}

#[derive(Default)]
struct Evidence {
    constants: Vec<HashConstant>,
    block_loads: Vec<u64>,
    tail_loads: Vec<u64>,
}

impl Evidence {
    fn constant(&mut self, bits: u64, va: u64) {
        let item = constant(bits, va);
        if !self.constants.contains(&item) {
            self.constants.push(item);
        }
    }

    fn load(&mut self, va: u64, tail: bool) {
        let sites = if tail {
            &mut self.tail_loads
        } else {
            &mut self.block_loads
        };
        if !sites.contains(&va) {
            sites.push(va);
        }
    }
}

fn constant(bits: u64, va: u64) -> HashConstant {
    HashConstant {
        value_hex: format!("{bits:#x}"),
        va,
    }
}

pub(crate) fn recognize(
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<MurmurLoop>, Cancelled> {
    let Some(shape) = control::Shape::find(layout, cancel)? else {
        return Ok(None);
    };
    Ok(control::prove(layout, &shape))
}

fn reg(value: Value) -> Option<Register> {
    match value {
        Value::Read {
            location: Location::Register { register },
        } => Some(register),
        _ => None,
    }
}

fn bits(value: Value, expected: Width) -> Option<u64> {
    let Value::Immediate { width, bits } = value else {
        return None;
    };
    (width == expected && bits <= expected.mask()).then_some(bits)
}

const fn low(parent: Gpr) -> Register {
    Register {
        parent,
        part: RegisterPart::Low32,
    }
}

const fn full(parent: Gpr) -> Register {
    Register {
        parent,
        part: RegisterPart::Full64,
    }
}
