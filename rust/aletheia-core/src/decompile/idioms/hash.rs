//! Report byte-at-a-time hashes when the loop, recurrence, and returned state agree.

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Gpr, Instruction, Location,
    Operation, Register, RegisterPart, Value, Width,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    Fnv1,
    Fnv1a,
    Djb2,
}

/// The exact value and native instruction that supplies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashConstant {
    /// Hex preserves the complete value in JSON clients with 53-bit numbers.
    pub value_hex: String,
    pub va: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashLoop {
    pub algorithm: HashAlgorithm,
    pub width: Width,
    pub seed: HashConstant,
    pub multiplier: HashConstant,
    pub byte_load_va: u64,
    pub mix_va: u64,
    pub multiply_va: u64,
    pub back_edge_va: u64,
}

#[derive(Clone, Copy)]
struct Immediate {
    bits: u64,
    va: u64,
}

impl Immediate {
    fn evidence(self) -> HashConstant {
        HashConstant {
            value_hex: format!("{:#x}", self.bits),
            va: self.va,
        }
    }
}

const LENGTH: Register = Register {
    parent: Gpr::Rdx,
    part: RegisterPart::Full64,
};

struct Loop<'a> {
    entry: &'a [Instruction],
    setup: &'a [Instruction],
    body: &'a [Instruction],
    back_edge_va: u64,
    check_cursor: Register,
    returned: Option<Register>,
}

/// A bounded, closed conventional Win64 leaf. A straight-line loop body and
/// exact guard, back edge and shared exit let the operand proof below ignore
/// unreachable paths without accepting incoming edges that bypass setup.
impl<'a> Loop<'a> {
    fn find(layout: &Layout<'a>, cancel: Cancellation<'_>) -> Result<Option<Self>, Cancelled> {
        let ir = layout.function;
        if layout.overlapping
            || !ir.jump_tables.is_empty()
            || !ir.indirect_targets.is_empty()
            || !ir.call_effects.is_empty()
            || !ir.shortcut_reads.is_empty()
            || ir.seh.is_some()
            || ir.cxx_eh.is_some()
            || ir.instructions.first().map(|row| row.source.va) != Some(ir.entry_va)
        {
            return Ok(None);
        }
        let code = &ir.instructions;
        let mut branches = [None; 2];
        for (index, row) in code.iter().enumerate() {
            cancel.check()?;
            if matches!(row.operation, Operation::Branch { .. }) {
                let Some(slot) = branches.iter_mut().find(|slot| slot.is_none()) else {
                    return Ok(None);
                };
                *slot = Some(index);
            }
        }
        let [Some(guard), Some(back_edge)] = branches else {
            return Ok(None);
        };
        let Some((head, exit, cursor)) = edges(layout, guard, back_edge) else {
            return Ok(None);
        };
        let last = code.len() - 1;
        if !matches!(code[last].operation, Operation::Return { stack_adjust: 0 }) {
            return Ok(None);
        }
        for at in 0..=last {
            cancel.check()?;
            let valid_entry = if at == 0 {
                layout.predecessors[at].is_empty()
            } else if at == exit {
                layout.has_incoming(at, &[guard, back_edge])
            } else if at == head {
                layout.has_incoming(at, &[at - 1, back_edge])
            } else {
                layout.has_incoming(at, &[at - 1])
            };
            if !valid_entry
                || (at != guard && at != back_edge && at != last && !layout.falls_through(at))
            {
                return Ok(None);
            }
        }
        let mut tail = operations(&code[exit..last]);
        let returned = match tail.next().map(|row| &row.operation) {
            None => None,
            Some(Operation::Move {
                destination: Location::Register { register },
                source:
                    Value::Read {
                        location: Location::Register { register: from },
                    },
                extend: Extend::None,
            }) if register.parent == Gpr::Rax && register.part == from.part => Some(*from),
            _ => return Ok(None),
        };
        if tail.next().is_some() {
            return Ok(None);
        }
        Ok(Some(Self {
            entry: &code[..guard - 1],
            setup: &code[guard + 1..head],
            body: &code[head..back_edge - 1],
            back_edge_va: code[back_edge].source.va,
            check_cursor: cursor,
            returned,
        }))
    }
}

fn edges(layout: &Layout<'_>, guard: usize, back_edge: usize) -> Option<(usize, usize, Register)> {
    let code = &layout.function.instructions;
    let Operation::Branch {
        condition: Condition::Equal,
        target_va: exit,
        fallthrough_va: nonempty,
    } = code[guard].operation
    else {
        return None;
    };
    let Operation::Branch {
        condition: Condition::Below,
        target_va: head,
        fallthrough_va: end,
    } = code[back_edge].operation
    else {
        return None;
    };
    let head = layout.index(head)?;
    let exit_index = layout.index(exit)?;
    if guard == 0
        || guard + 1 > head
        || head >= back_edge - 1
        || exit_index != back_edge + 1
        || end != exit
        || layout.index(nonempty) != Some(guard + 1)
    {
        return None;
    }
    let length = read(LENGTH);
    match code[guard - 1].operation {
        Operation::Compare {
            left,
            operator: Alu::And,
            right,
            flags: FlagEffects::Logical,
        } if left == length && right == length => {}
        Operation::Compare {
            left,
            operator: Alu::Subtract,
            right,
            flags: FlagEffects::Arithmetic,
        } if left == length && literal(right, Width::W64) == Some(0) => {}
        _ => return None,
    }
    let Operation::Compare {
        left: Value::Read {
            location: Location::Register { register: cursor },
        },
        operator: Alu::Subtract,
        right,
        flags: FlagEffects::Arithmetic,
    } = code[back_edge - 1].operation
    else {
        return None;
    };
    (cursor.part == RegisterPart::Full64 && scratch(cursor.parent) && right == length)
        .then_some((head, exit_index, cursor))
}

struct Body<'a> {
    load: &'a Instruction,
    step: &'a Instruction,
    mix: &'a Instruction,
    multiply: &'a Instruction,
    factor: Option<&'a Instruction>,
}

impl<'a> Body<'a> {
    fn parse(code: &'a [Instruction]) -> Option<Self> {
        let (mut load, mut step, mut mix, mut multiply, mut factor) =
            (None, None, None, None, None);
        for row in operations(code) {
            let slot = match row.operation {
                Operation::Move {
                    extend: Extend::Zero,
                    ..
                } => &mut load,
                Operation::Move {
                    source: Value::Immediate { .. },
                    ..
                } => &mut factor,
                Operation::Multiply { .. } => &mut multiply,
                Operation::Update {
                    operator: Alu::Add,
                    source: Value::Immediate { .. },
                    ..
                } => &mut step,
                Operation::Update {
                    operator: Alu::Xor | Alu::Add,
                    ..
                } => &mut mix,
                _ => return None,
            };
            if slot.replace(row).is_some() {
                return None;
            }
        }
        Some(Self {
            load: load?,
            step: step?,
            mix: mix?,
            multiply: multiply?,
            factor,
        })
    }
}

pub(crate) fn recognize(
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<HashLoop>, Cancelled> {
    Ok(Loop::find(layout, cancel)?.and_then(prove))
}

fn prove(region: Loop<'_>) -> Option<HashLoop> {
    let body = Body::parse(region.body)?;
    let cursor = region.check_cursor;
    let byte = byte_load(body.load, cursor.parent)?;
    let Operation::Update {
        destination: Location::Register { register: step },
        operator: Alu::Add,
        source: increment,
        ..
    } = body.step.operation
    else {
        return None;
    };
    let Operation::Update {
        destination: Location::Register { register: mixed },
        operator,
        source: mix_value,
        ..
    } = body.mix.operation
    else {
        return None;
    };
    let Operation::Multiply {
        destination: product,
        left,
        right,
    } = body.multiply.operation
    else {
        return None;
    };
    let width = product.part.width();
    if !matches!(width, Width::W32 | Width::W64)
        || mixed.part != product.part
        || step != cursor
        || literal(increment, Width::W64) != Some(1)
        || body.step.source.va <= body.load.source.va
        || body.mix.source.va <= body.load.source.va
        || [product.parent, mixed.parent, byte]
            .iter()
            .any(|&reg| !scratch(reg) || reg == cursor.parent)
    {
        return None;
    }
    let byte = Register {
        parent: byte,
        part: product.part,
    };
    let (hash, multiplied, variant, combined) = if body.mix.source.va < body.multiply.source.va {
        (product, mixed, HashAlgorithm::Fnv1a, product)
    } else {
        let variant = match operator {
            Alu::Xor => HashAlgorithm::Fnv1,
            Alu::Add => HashAlgorithm::Djb2,
            _ => return None,
        };
        (mixed, mixed, variant, product)
    };
    if byte.parent == hash.parent
        || (variant != HashAlgorithm::Fnv1a && byte.parent == product.parent)
        || (variant == HashAlgorithm::Fnv1a && operator != Alu::Xor)
    {
        return None;
    }
    let prior = if variant == HashAlgorithm::Fnv1a {
        hash
    } else {
        combined
    };
    let operands = [read(mixed), mix_value];
    if operands != [read(prior), read(byte)] && operands != [read(byte), read(prior)] {
        return None;
    }
    if region.returned.unwrap_or(Register {
        parent: Gpr::Rax,
        part: hash.part,
    }) != hash
    {
        return None;
    }
    let constants = constants(&region, body.factor, hash, cursor)?;
    let factor_value = if left == read(multiplied) {
        right
    } else if right == read(multiplied) {
        left
    } else {
        return None;
    };
    let factor = match (factor_value, constants.factor) {
        (value, None) => Immediate {
            bits: literal(value, width)?,
            va: body.multiply.source.va,
        },
        (value, Some((reg, immediate)))
            if value == read(reg)
                && reg.part == hash.part
                && ![
                    hash.parent,
                    mixed.parent,
                    product.parent,
                    byte.parent,
                    cursor.parent,
                ]
                .contains(&reg.parent)
                && immediate.va < body.multiply.source.va =>
        {
            immediate
        }
        _ => return None,
    };
    let expected = match (variant, width) {
        (HashAlgorithm::Fnv1 | HashAlgorithm::Fnv1a, Width::W32) => (0x811c9dc5, 0x01000193),
        (HashAlgorithm::Fnv1 | HashAlgorithm::Fnv1a, Width::W64) => {
            (0xcbf29ce484222325, 0x00000100000001b3)
        }
        (HashAlgorithm::Djb2, _) => (5381, 33),
        _ => return None,
    };
    ((constants.seed.bits, factor.bits) == expected).then(|| HashLoop {
        algorithm: variant,
        width,
        seed: constants.seed.evidence(),
        multiplier: factor.evidence(),
        byte_load_va: body.load.source.va,
        mix_va: body.mix.source.va,
        multiply_va: body.multiply.source.va,
        back_edge_va: region.back_edge_va,
    })
}

struct Constants {
    seed: Immediate,
    factor: Option<(Register, Immediate)>,
}

fn constants(
    region: &Loop<'_>,
    body_factor: Option<&Instruction>,
    hash: Register,
    cursor: Register,
) -> Option<Constants> {
    let (mut seed, mut index, mut factor) = (None, None, None);
    for row in operations(region.entry) {
        let (reg, value) = initialization(row)?;
        if reg == hash {
            if seed.replace(value).is_some() {
                return None;
            }
        } else if reg.parent == cursor.parent && value.bits == 0 {
            if index.replace(()).is_some() {
                return None;
            }
        } else if factor.replace((reg, value)).is_some() {
            return None;
        }
    }
    for row in operations(region.setup).chain(body_factor) {
        if factor.replace(initialization(row)?).is_some() {
            return None;
        }
    }
    index?;
    Some(Constants {
        seed: seed?,
        factor,
    })
}

fn initialization(row: &Instruction) -> Option<(Register, Immediate)> {
    let (reg, bits) = match row.operation {
        Operation::Move {
            destination: Location::Register { register },
            source,
            extend: Extend::None,
        } => (register, literal(source, register.part.width())?),
        Operation::Update {
            destination: Location::Register { register },
            operator: Alu::Xor,
            source,
            ..
        } if source == read(register) => (register, 0),
        _ => return None,
    };
    (scratch(reg.parent) && matches!(reg.part, RegisterPart::Low32 | RegisterPart::Full64))
        .then_some((
            reg,
            Immediate {
                bits,
                va: row.source.va,
            },
        ))
}

fn byte_load(row: &Instruction, cursor: Gpr) -> Option<Gpr> {
    let Operation::Move {
        destination: Location::Register { register },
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
    (matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
        && ([base, index] == [Gpr::Rcx, cursor] || [base, index] == [cursor, Gpr::Rcx]))
    .then_some(register.parent)
}

fn literal(value: Value, width: Width) -> Option<u64> {
    let Value::Immediate {
        bits,
        width: actual,
    } = value
    else {
        return None;
    };
    (width == actual && bits <= width.mask()).then_some(bits)
}

fn read(register: Register) -> Value {
    Value::Read {
        location: Location::Register { register },
    }
}

fn operations(code: &[Instruction]) -> impl Iterator<Item = &Instruction> {
    code.iter()
        .filter(|row| !matches!(row.operation, Operation::Nop))
}

fn scratch(register: Gpr) -> bool {
    matches!(register, Gpr::Rax | Gpr::R8 | Gpr::R9 | Gpr::R10 | Gpr::R11)
}
