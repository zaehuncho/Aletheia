//! Bound reads through moving copies of incoming pointer registers.

use super::{ARGUMENT_REGISTERS, preservation::Action};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::evaluate::{Flags, Machine, constant_alu, supports_integer_effect};
use crate::ir::flow::Layout;
use crate::ir::liveness::{Effects, RegSet, effects};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, FlagEffects, Gpr, Instruction, Location, Operation,
    Register, RegisterPart, Target, Value, Width,
};
use std::collections::{HashSet, VecDeque};

const MAX_STATES: usize = 4096;
const MAX_MASK: u64 = 31;
const MAX_OBJECT_BYTES: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Read {
    pub(super) position: usize,
    pub(super) address: Address,
    pub(super) width: Width,
    pub(super) end: u32,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash)]
pub(in crate::ir) enum Word {
    #[default]
    Unknown,
    Scalar(u64),
    Argument {
        position: usize,
        offset: i64,
    },
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(in crate::ir) struct State {
    words: [Word; 16],
    pub(in crate::ir) flags: Flags,
}

impl State {
    pub(in crate::ir) fn entry() -> Self {
        let mut state = Self::default();
        for (position, register) in ARGUMENT_REGISTERS.into_iter().enumerate() {
            // The numeric bits of an entry argument are unknown. Full-width
            // copies also retain its identity as a possible memory base.
            state.words[register as usize] = Word::Argument {
                position,
                offset: 0,
            };
        }
        state
    }

    fn read(&self, register: Register) -> Word {
        match self.words[register.parent as usize] {
            word if register.part == RegisterPart::Full64 => word,
            Word::Scalar(bits) => {
                let shift = if register.part == RegisterPart::High8 {
                    8
                } else {
                    0
                };
                Word::Scalar((bits >> shift) & register.part.width().mask())
            }
            _ => Word::Unknown,
        }
    }

    pub(in crate::ir) fn value(&self, operand: Value) -> Word {
        match operand {
            Value::Immediate { bits, width } => Word::Scalar(bits & width.mask()),
            Value::Read {
                location: Location::Register { register },
            } => self.read(register),
            Value::Read { .. } => Word::Unknown,
        }
    }

    pub(in crate::ir) fn argument_address(&self, address: Address) -> Option<(usize, i64)> {
        let Address {
            width: AddressWidth::W64,
            base: Some(base),
            index,
            scale,
            displacement,
            ..
        } = address
        else {
            return None;
        };
        let Word::Argument { position, offset } = self.words[base as usize] else {
            return None;
        };
        let offset = offset.checked_add(displacement as i64)?;
        let offset = if let Some(index) = index {
            let Word::Scalar(bits) = self.words[index as usize] else {
                return None;
            };
            if !matches!(scale, 1 | 2 | 4 | 8) {
                return None;
            }
            offset.checked_add((bits as i64).checked_mul(i64::from(scale))?)?
        } else {
            offset
        };
        Some((position, offset))
    }

    pub(in crate::ir) fn write(&mut self, register: Register, value: Word) {
        self.words[register.parent as usize] = match (register.part, value) {
            (RegisterPart::Full64, value) => value,
            (RegisterPart::Low32, Word::Scalar(bits)) => Word::Scalar(bits & Width::W32.mask()),
            _ => Word::Unknown,
        };
    }

    pub(in crate::ir) fn forget(&mut self, registers: RegSet) {
        for register in registers.gprs() {
            self.words[register as usize] = Word::Unknown;
        }
        if registers.has_flags() {
            self.flags = Flags::default();
        }
    }

    fn argument_result(&self, operation: &Operation) -> Option<(Gpr, Word)> {
        let (register, position, offset) = match *operation {
            Operation::Move {
                destination: Location::Register { register },
                source,
                extend: Extend::None,
            } => {
                let Word::Argument { position, offset } = self.value(source) else {
                    return None;
                };
                (register, position, offset)
            }
            Operation::Address {
                destination,
                address,
            } => {
                let (position, offset) = self.argument_address(address)?;
                (destination, position, offset)
            }
            Operation::Update {
                destination: Location::Register { register },
                operator: operator @ (Alu::Add | Alu::Subtract),
                source,
                ..
            } => {
                let Word::Argument { position, offset } = self.read(register) else {
                    return None;
                };
                let Word::Scalar(delta) = self.value(source) else {
                    return None;
                };
                let next = match operator {
                    Alu::Add => offset.checked_add(delta as i64),
                    Alu::Subtract => offset.checked_sub(delta as i64),
                    _ => unreachable!(),
                }?;
                (register, position, next)
            }
            _ => return None,
        };
        (register.part == RegisterPart::Full64)
            .then_some((register.parent, Word::Argument { position, offset }))
    }

    pub(in crate::ir) fn apply_scalar(&mut self, instruction: &Instruction, effect: Effects) {
        let operation = &instruction.operation;
        if let Some((register, word)) = self.argument_result(operation) {
            self.words[register as usize] = word;
            if effect.defs.has_flags() {
                self.flags = Flags::default();
            }
            return;
        }
        // Use the architectural evaluator for scalar constants. Unknown
        // numeric bits stay uninitialized, including the bits of pointers.
        let mut machine = Machine::strict();
        machine.flags = self.flags;
        for register in RegSet::ALL.gprs() {
            if let Word::Scalar(bits) = self.words[register as usize] {
                machine.set_register(register, bits);
            }
        }
        if machine
            .apply_ast_effect(instruction.source, operation, Cancellation::NEVER)
            .is_ok()
        {
            for register in effect.defs.gprs() {
                self.words[register as usize] = machine
                    .known_register(register)
                    .map_or(Word::Unknown, Word::Scalar);
            }
            self.flags = machine.flags;
        } else {
            self.forget(effect.defs);
        }
    }

    fn record_read(
        &mut self,
        operation: &Operation,
        maximum: u32,
        observed: &mut Option<Read>,
    ) -> Option<()> {
        let Operation::Move {
            destination: Location::Register { register },
            source:
                Value::Read {
                    location: Location::Memory { address, width },
                },
            ..
        } = *operation
        else {
            return None;
        };
        let (position, offset) = self.argument_address(address)?;
        let end = u32::try_from(offset).ok()?.checked_add(width.bits() / 8)?;
        if end > maximum || observed.is_some_and(|read| read.position != position) {
            return None;
        }
        *observed = Some(Read {
            position,
            address,
            width,
            end: end.max(observed.map_or(0, |read| read.end)),
        });
        self.words[register.parent as usize] = Word::Unknown;
        Some(())
    }
}

/// Prove a read-only argument footprint on every feasible path. The caller
/// verifies each save action separately. Any other frame access, untracked
/// address, open edge, or exhausted budget refuses the footprint.
pub(super) fn prove(
    layout: &Layout<'_>,
    maximum_object_bytes: Option<u32>,
    saves: &[Option<Action>],
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<Option<Read>>>, Cancelled> {
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(None);
    };
    let maximum = maximum_object_bytes
        .unwrap_or(MAX_OBJECT_BYTES)
        .min(MAX_OBJECT_BYTES);
    let mut reads = vec![None; layout.function.instructions.len()];
    let mut visited = HashSet::new();
    let mut pending = VecDeque::from([(entry, State::entry())]);
    let mut returned = false;
    while let Some((at, mut state)) = pending.pop_front() {
        cancel.check()?;
        if !visited.insert((at, state)) {
            continue;
        }
        if visited.len() > MAX_STATES {
            return Ok(None);
        }
        let instruction = &layout.function.instructions[at];
        let operation = &instruction.operation;
        match *operation {
            Operation::Return { stack_adjust: 0 } => {
                returned = true;
                continue;
            }
            Operation::Branch {
                condition,
                target_va,
                fallthrough_va,
            } => {
                let (Some(target), Some(fallthrough)) =
                    (layout.index(target_va), layout.index(fallthrough_va))
                else {
                    return Ok(None);
                };
                match state.flags.test(condition) {
                    Ok(true) => pending.push_back((target, state)),
                    Ok(false) => pending.push_back((fallthrough, state)),
                    Err(_) => {
                        pending.push_back((target, state));
                        pending.push_back((fallthrough, state));
                    }
                }
                continue;
            }
            Operation::Jump {
                target: Target::Direct { va },
            } => {
                let Some(next) = layout.index(va) else {
                    return Ok(None);
                };
                pending.push_back((next, state));
                continue;
            }
            _ => {}
        }
        let [next] = layout.successors(at) else {
            return Ok(None);
        };
        let effect = effects(operation);
        if saves.get(at).is_some_and(Option::is_some) {
            // Save/restore accesses stay in private frame storage. Forget
            // restored registers rather than assigning an argument origin.
            state.forget(effect.defs);
            pending.push_back((*next, state));
            continue;
        }
        if !supports_integer_effect(operation)
            || effect.untracked
            || effect.writes_memory
            || effect.uses.union(effect.defs).contains_gpr(Gpr::Rsp)
        {
            return Ok(None);
        }
        if effect.reads_memory {
            if state
                .record_read(operation, maximum, &mut reads[at])
                .is_none()
            {
                return Ok(None);
            }
        } else if let Some((register, bits)) = small_unknown_mask(&state, operation) {
            // Flags for AND depend on the masked result, so each submask
            // represents all inputs producing those bits.
            for result in 0..=bits {
                if result & !bits != 0 {
                    continue;
                }
                let Ok((value, flags)) = constant_alu(
                    Alu::And,
                    FlagEffects::Logical,
                    register.part.width(),
                    result,
                    bits,
                ) else {
                    return Ok(None);
                };
                let mut next_state = state;
                next_state.words[register.parent as usize] = Word::Scalar(value);
                next_state.flags = flags;
                pending.push_back((*next, next_state));
            }
            continue;
        } else {
            state.apply_scalar(instruction, effect);
        }
        pending.push_back((*next, state));
    }
    Ok(returned.then_some(reads))
}

pub(in crate::ir) fn small_unknown_mask(
    state: &State,
    operation: &Operation,
) -> Option<(Register, u64)> {
    let Operation::Update {
        destination: Location::Register { register },
        operator: Alu::And,
        source: Value::Immediate { bits, width },
        flags: FlagEffects::Logical,
    } = *operation
    else {
        return None;
    };
    (matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
        && width == register.part.width()
        && bits <= MAX_MASK
        && !matches!(state.read(register), Word::Scalar(_)))
    .then_some((register, bits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble_linear;
    use crate::ir::lift_function;

    const ENTRY: u64 = 0x1400_01000;
    const NEVER: Cancellation<'static> = Cancellation::NEVER;
    const BYTE_SUM: &[u8] = &[
        0x8b, 0xc2, // mov eax,edx
        0x83, 0xe0, 0x0f, // and eax,15
        0x31, 0xd2, // xor edx,edx
        0x85, 0xc0, // test eax,eax
        0x74, 0x10, // je done
        0x44, 0x0f, 0xb6, 0x01, // loop: movzx r8d,byte ptr [rcx]
        0x44, 0x01, 0xc2, // add edx,r8d
        0x48, 0x83, 0xc1, 0x01, // add rcx,1
        0x83, 0xe8, 0x01, // sub eax,1
        0x75, 0xf0, // jne loop
        0x8b, 0xc2, // done: mov eax,edx
        0xc3, // ret
    ];

    fn bounds(bytes: &[u8], limit: Option<u32>) -> Option<Vec<Read>> {
        let decoded = disassemble_linear(bytes, ENTRY, 64);
        let function =
            lift_function(Some(0x1400_00000), ENTRY, &decoded, Vec::new(), NEVER).unwrap();
        let layout = Layout::new(&function, NEVER).unwrap();
        prove(&layout, limit, &[], NEVER)
            .unwrap()
            .map(|reads| reads.into_iter().flatten().collect())
    }

    #[test]
    fn masked_runtime_count_bounds_a_moving_read() {
        let reads = bounds(BYTE_SUM, Some(15)).unwrap();
        let [read] = reads.as_slice() else {
            panic!("expected one bounded read, got {reads:?}");
        };
        assert_eq!(read.position, 0);
        assert_eq!(read.address.base, Some(Gpr::Rcx));
        assert_eq!(read.width, Width::W8);
        assert_eq!(read.end, 15);
        assert_eq!(bounds(BYTE_SUM, Some(14)), None);
        let mut bytes = BYTE_SUM.to_vec();
        bytes[4] = 0x1f; // and eax,31
        assert_eq!(bounds(&bytes, Some(31)).unwrap()[0].end, 31);
        assert_eq!(bounds(&bytes, Some(30)), None);
    }

    #[test]
    fn changing_the_counter_or_pointer_refuses_the_footprint() {
        let mut bytes = BYTE_SUM.to_vec();
        bytes[24] = 0; // sub eax,0
        assert_eq!(bounds(&bytes, Some(64)), None);
        let mut bytes = BYTE_SUM.to_vec();
        bytes[11] = 0x45;
        bytes[14] = 0x02; // movzx r8d,byte ptr [r10]
        assert_eq!(bounds(&bytes, None), None);
        let mut bytes = BYTE_SUM.to_vec();
        bytes[4] = 0x3f; // and eax,63 exceeds the finite split limit
        assert_eq!(bounds(&bytes, None), None);
    }

    #[test]
    fn a_single_site_needs_the_same_argument_origin_on_each_path() {
        let bytes = [
            0x45, 0x85, 0xc0, // test r8d,r8d
            0x74, 0x03, // je load
            0x48, 0x8b, 0xca, // mov rcx,rdx
            0x0f, 0xb6, 0x01, // load: movzx eax,byte ptr [rcx]
            0xc3, // ret
        ];
        assert_eq!(bounds(&bytes, None), None);
    }
}
