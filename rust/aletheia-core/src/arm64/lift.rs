use crate::ir::{Extend, Width};
use exarmo_aarch64::{
    Cond, DynRegSp, DynRegZr, Instruction, Mem, Mnemonic, Modifier, ModifierKind, Offset, Operand,
    Reg, RegOperand,
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "index")]
pub enum RegisterName {
    General(u8),
    StackPointer,
    Zero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Register {
    pub name: RegisterName,
    pub width: Width,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "bits", rename_all = "snake_case")]
pub enum Shift {
    Left(u8),
    LogicalRight(u8),
    ArithmeticRight(u8),
    RotateRight(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Value {
    Immediate {
        bits: u64,
    },
    Register {
        register: Register,
        shift: Option<Shift>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Writeback {
    None,
    Before,
    After,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Address {
    Literal {
        va: u64,
    },
    Base {
        register: Register,
        offset: Value,
        writeback: Writeback,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Memory {
    pub address: Address,
    /// Width of each transfer. A pair transfers adjacent elements.
    pub width: Width,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryOp {
    Add,
    Subtract,
    And,
    Or,
    Xor,
    AndNot,
    OrNot,
    XorNot,
    Multiply,
    Left,
    LogicalRight,
    ArithmeticRight,
    RotateRight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    Eq,
    Ne,
    Cs,
    Cc,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Predicate {
    Flags {
        condition: Condition,
    },
    CompareZero {
        register: Register,
        nonzero: bool,
    },
    TestBit {
        register: Register,
        bit: u8,
        set: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Direct { va: u64 },
    Indirect { register: Register },
}

/// One A64 instruction effect. All integer writes are width-truncated. W
/// writes clear the upper bits of their X or SP storage, and ZR writes vanish.
/// Flags updated by arithmetic are NZCV. Logic sets N and Z and clears C/V.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Effect {
    Nop,
    Move {
        destination: Register,
        source: Value,
    },
    Insert {
        destination: Register,
        bits: u64,
        mask: u64,
    },
    Binary {
        op: BinaryOp,
        width: Width,
        destination: Option<Register>,
        left: Value,
        right: Value,
        set_flags: bool,
    },
    Select {
        destination: Register,
        if_true: Value,
        if_false: Value,
        condition: Condition,
    },
    Load {
        destination: Register,
        second: Option<Register>,
        memory: Memory,
        extend: Extend,
    },
    Store {
        source: Register,
        second: Option<Register>,
        memory: Memory,
    },
    Jump {
        target: Target,
    },
    Branch {
        target_va: u64,
        fallthrough_va: u64,
        test: Predicate,
    },
    /// A call writes return_va to the link register X30.
    Call {
        target: Target,
        return_va: u64,
    },
    Return {
        register: Register,
    },
    Unsupported {
        encoding: String,
    },
}

pub(super) fn lift(instruction: &Instruction, address: u64) -> Option<Effect> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    let operands = instruction.operands();
    let operands = operands.as_slice();
    match (mnemonic, operands) {
        (M::Nop, []) => Some(Effect::Nop),
        (M::Mov | M::Movz | M::Movn, [destination, source]) => {
            let mut source = value(*source)?;
            if mnemonic == M::Movn {
                let Value::Immediate { bits } = source else {
                    return None;
                };
                source = Value::Immediate { bits: !bits };
            }
            Some(Effect::Move {
                destination: plain(*destination)?,
                source,
            })
        }
        (M::Movk, [destination, Operand::Imm { value, modifier }]) => {
            let destination = plain(*destination)?;
            let shift = immediate_shift(*modifier)?;
            Some(Effect::Insert {
                destination,
                bits: (*value as u64) << shift,
                mask: 0xffffu64 << shift,
            })
        }
        (M::Adr | M::Adrp, [destination, Operand::Label { .. }]) => Some(Effect::Move {
            destination: plain(*destination)?,
            source: Value::Immediate {
                bits: super::label(instruction, address)?,
            },
        }),
        (M::Csel, [destination, yes, no, Operand::Cond(cond)]) => Some(Effect::Select {
            destination: plain(*destination)?,
            if_true: value(*yes)?,
            if_false: value(*no)?,
            condition: condition(*cond),
        }),
        (M::Cset, [destination, Operand::Cond(cond)]) => Some(Effect::Select {
            destination: plain(*destination)?,
            if_true: Value::Immediate { bits: 1 },
            if_false: Value::Immediate { bits: 0 },
            condition: condition(*cond),
        }),
        (M::B, [Operand::Label { .. }]) => Some(Effect::Jump {
            target: Target::Direct {
                va: super::label(instruction, address)?,
            },
        }),
        (
            M::B | M::Bc,
            [Operand::Cond(cond), Operand::Label { .. }]
            | [Operand::Label { .. }, Operand::Cond(cond)],
        ) => {
            let target_va = super::label(instruction, address)?;
            let condition = condition(*cond);
            if condition == Condition::Always {
                Some(Effect::Jump {
                    target: Target::Direct { va: target_va },
                })
            } else {
                Some(Effect::Branch {
                    target_va,
                    fallthrough_va: address.checked_add(4)?,
                    test: Predicate::Flags { condition },
                })
            }
        }
        (M::Cbz | M::Cbnz, [register, Operand::Label { .. }]) => Some(Effect::Branch {
            test: Predicate::CompareZero {
                register: plain(*register)?,
                nonzero: mnemonic == M::Cbnz,
            },
            target_va: super::label(instruction, address)?,
            fallthrough_va: address.checked_add(4)?,
        }),
        (
            M::Tbz | M::Tbnz,
            [
                register,
                Operand::Imm {
                    value,
                    modifier: None,
                },
                Operand::Label { .. },
            ],
        ) => {
            let register = plain(*register)?;
            let bit = u8::try_from(*value)
                .ok()
                .filter(|&bit| u32::from(bit) < register.width.bits())?;
            Some(Effect::Branch {
                test: Predicate::TestBit {
                    register,
                    bit,
                    set: mnemonic == M::Tbnz,
                },
                target_va: super::label(instruction, address)?,
                fallthrough_va: address.checked_add(4)?,
            })
        }
        (M::Br, [register]) => Some(Effect::Jump {
            target: Target::Indirect {
                register: plain(*register)?,
            },
        }),
        (M::Bl, [Operand::Label { .. }]) => Some(Effect::Call {
            target: Target::Direct {
                va: super::label(instruction, address)?,
            },
            return_va: address.checked_add(4)?,
        }),
        (M::Blr, [register]) => Some(Effect::Call {
            target: Target::Indirect {
                register: plain(*register)?,
            },
            return_va: address.checked_add(4)?,
        }),
        (M::Ret, []) => Some(Effect::Return {
            register: Register {
                name: RegisterName::General(30),
                width: Width::W64,
            },
        }),
        (M::Ret, [register]) => Some(Effect::Return {
            register: plain(*register)?,
        }),
        _ => arithmetic(mnemonic, operands).or_else(|| transfer(instruction, address, operands)),
    }
}

fn arithmetic(mnemonic: Mnemonic, operands: &[Operand]) -> Option<Effect> {
    use Mnemonic as M;
    let (op, set_flags) = match mnemonic {
        M::Add | M::Adds | M::Cmn => (BinaryOp::Add, mnemonic != M::Add),
        M::Sub | M::Subs | M::Cmp | M::Neg | M::Negs => (
            BinaryOp::Subtract,
            matches!(mnemonic, M::Subs | M::Cmp | M::Negs),
        ),
        M::And | M::Ands | M::Tst => (BinaryOp::And, mnemonic != M::And),
        M::Orr => (BinaryOp::Or, false),
        M::Eor => (BinaryOp::Xor, false),
        M::Bic | M::Bics => (BinaryOp::AndNot, mnemonic == M::Bics),
        M::Orn | M::Mvn => (BinaryOp::OrNot, false),
        M::Eon => (BinaryOp::XorNot, false),
        M::Mul => (BinaryOp::Multiply, false),
        M::Lsl | M::Lslv => (BinaryOp::Left, false),
        M::Lsr | M::Lsrv => (BinaryOp::LogicalRight, false),
        M::Asr | M::Asrv => (BinaryOp::ArithmeticRight, false),
        M::Ror | M::Rorv => (BinaryOp::RotateRight, false),
        _ => return None,
    };
    let (width, destination, left, right) = match operands {
        [left, right] if matches!(mnemonic, M::Cmp | M::Cmn | M::Tst) => {
            let register = plain(*left)?;
            (register.width, None, value(*left)?, value(*right)?)
        }
        [dest, right] if matches!(mnemonic, M::Neg | M::Negs | M::Mvn) => {
            let dest = plain(*dest)?;
            (
                dest.width,
                Some(dest),
                Value::Immediate { bits: 0 },
                value(*right)?,
            )
        }
        [dest, left, right] => {
            let dest = plain(*dest)?;
            (dest.width, Some(dest), value(*left)?, value(*right)?)
        }
        _ => return None,
    };
    Some(Effect::Binary {
        op,
        width,
        destination,
        left,
        right,
        set_flags,
    })
}

fn transfer(instruction: &Instruction, va: u64, operands: &[Operand]) -> Option<Effect> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    let (first, second, at) = match operands {
        [first, second, at] if matches!(mnemonic, M::Ldp | M::Ldpsw | M::Stp) => {
            (plain(*first)?, Some(plain(*second)?), *at)
        }
        [first, at] => (plain(*first)?, None, *at),
        _ => return None,
    };
    let (load, width, extend) = match mnemonic {
        M::Ldr | M::Ldur | M::Ldp => (true, first.width, Extend::None),
        M::Ldrb | M::Ldurb => (true, Width::W8, Extend::Zero),
        M::Ldrh | M::Ldurh => (true, Width::W16, Extend::Zero),
        M::Ldrsb | M::Ldursb => (true, Width::W8, Extend::Sign),
        M::Ldrsh | M::Ldursh => (true, Width::W16, Extend::Sign),
        M::Ldrsw | M::Ldursw | M::Ldpsw => (true, Width::W32, Extend::Sign),
        M::Str | M::Stur | M::Stp => (false, first.width, Extend::None),
        M::Strb | M::Sturb => (false, Width::W8, Extend::None),
        M::Strh | M::Sturh => (false, Width::W16, Extend::None),
        _ => return None,
    };
    let address = match at {
        Operand::Mem(Mem {
            base,
            offset,
            writeback,
            base_arrangement: None,
        }) => {
            let register = register(base)?;
            let offset = match offset {
                Offset::None => Value::Immediate { bits: 0 },
                Offset::Imm {
                    value,
                    mul_vl: false,
                } => Value::Immediate { bits: value as u64 },
                Offset::Reg { reg, modifier } if register.width == Width::W64 => {
                    let index = register_operand(reg, modifier)?;
                    let Value::Register { register, .. } = index else {
                        return None;
                    };
                    if register.width != Width::W64 {
                        return None;
                    }
                    index
                }
                _ => return None,
            };
            let writeback = match writeback {
                exarmo_aarch64::Writeback::None => Writeback::None,
                exarmo_aarch64::Writeback::Pre => Writeback::Before,
                exarmo_aarch64::Writeback::Post => Writeback::After,
            };
            Address::Base {
                register,
                offset,
                writeback,
            }
        }
        Operand::Label { .. } if load && second.is_none() => Address::Literal {
            va: super::label(instruction, va)?,
        },
        _ => return None,
    };
    let memory = Memory { address, width };
    Some(if load {
        Effect::Load {
            destination: first,
            second,
            memory,
            extend,
        }
    } else {
        Effect::Store {
            source: first,
            second,
            memory,
        }
    })
}

fn immediate_shift(modifier: Option<Modifier>) -> Option<u32> {
    match modifier {
        None => Some(0),
        Some(Modifier {
            kind: ModifierKind::Lsl,
            amount: Some(shift),
        }) if shift < 64 => Some(shift),
        _ => None,
    }
}

fn plain(operand: Operand) -> Option<Register> {
    let Operand::Reg(operand) = operand else {
        return None;
    };
    (operand == RegOperand::plain(operand.reg))
        .then(|| register(operand.reg))
        .flatten()
}

fn value(operand: Operand) -> Option<Value> {
    match operand {
        Operand::Reg(operand)
            if RegOperand {
                modifier: None,
                ..operand
            } == RegOperand::plain(operand.reg) =>
        {
            register_operand(operand.reg, operand.modifier)
        }
        Operand::Imm { value, modifier } => Some(Value::Immediate {
            bits: (value as u64) << immediate_shift(modifier)?,
        }),
        _ => None,
    }
}

fn register_operand(reg: Reg, modifier: Option<Modifier>) -> Option<Value> {
    let register = register(reg)?;
    let shift = if let Some(modifier) = modifier {
        let bits = modifier.amount.unwrap_or(0);
        if bits >= register.width.bits() {
            return None;
        }
        let bits = bits as u8;
        Some(match modifier.kind {
            ModifierKind::Lsl => Shift::Left(bits),
            ModifierKind::Lsr => Shift::LogicalRight(bits),
            ModifierKind::Asr => Shift::ArithmeticRight(bits),
            ModifierKind::Ror => Shift::RotateRight(bits),
            _ => return None,
        })
    } else {
        None
    };
    Some(Value::Register { register, shift })
}

fn register(reg: Reg) -> Option<Register> {
    let (index, width, is_sp) = match reg {
        Reg::W(r) | Reg::WX(DynRegZr::W(r)) => (r.num(), Width::W32, false),
        Reg::X(r) | Reg::WX(DynRegZr::X(r)) => (r.num(), Width::W64, false),
        Reg::WSp(r) | Reg::WXSp(DynRegSp::W(r)) => (r.num(), Width::W32, true),
        Reg::XSp(r) | Reg::WXSp(DynRegSp::X(r)) => (r.num(), Width::W64, true),
        _ => return None,
    };
    let name = match (index, is_sp) {
        (31, false) => RegisterName::Zero,
        (31, true) => RegisterName::StackPointer,
        _ => RegisterName::General(index),
    };
    Some(Register { name, width })
}

fn condition(value: Cond) -> Condition {
    match value {
        Cond::Eq => Condition::Eq,
        Cond::Ne => Condition::Ne,
        Cond::Cs => Condition::Cs,
        Cond::Cc => Condition::Cc,
        Cond::Mi => Condition::Mi,
        Cond::Pl => Condition::Pl,
        Cond::Vs => Condition::Vs,
        Cond::Vc => Condition::Vc,
        Cond::Hi => Condition::Hi,
        Cond::Ls => Condition::Ls,
        Cond::Ge => Condition::Ge,
        Cond::Lt => Condition::Lt,
        Cond::Gt => Condition::Gt,
        Cond::Le => Condition::Le,
        Cond::Al | Cond::Nv => Condition::Always,
    }
}
