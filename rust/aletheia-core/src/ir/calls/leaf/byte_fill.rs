//! Prove the exact writes of a local byte fill at a constant call site.

use super::super::{ByteFill, graph::LocalFunction};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::evaluate::{Flags, Machine};
use crate::ir::flow::{Layout, register_projection};
use crate::ir::frame::{VOLATILE_REGS, WIN64_HOME_BYTES};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, FlagEffects, Gpr, Location, Operation, Register,
    RegisterPart, Target, Value, Width,
};
use std::collections::BTreeMap;

const MAX_BYTES: u64 = 64;
const MAX_STEPS: usize = 2048;
const ALIGNMENT_CLASSES: u64 = 16;
const SAVED_REGISTERS: [Gpr; 8] = [
    Gpr::Rbx,
    Gpr::Rbp,
    Gpr::Rsi,
    Gpr::Rdi,
    Gpr::R12,
    Gpr::R13,
    Gpr::R14,
    Gpr::R15,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Word {
    Integer(u64),
    Frame(i64),
    Destination(i64),
    NegatedDestination(i64),
    Incoming(Gpr),
}

impl Word {
    fn offset(self, delta: i64) -> Option<Self> {
        match self {
            Self::Frame(base) => Some(Self::Frame(base.checked_add(delta)?)),
            Self::Destination(base) => Some(Self::Destination(base.checked_add(delta)?)),
            Self::Integer(_) | Self::NegatedDestination(_) | Self::Incoming(_) => None,
        }
    }

    fn integer(self) -> Option<u64> {
        match self {
            Self::Integer(bits) => Some(bits),
            _ => None,
        }
    }
}

pub(in crate::ir::calls) fn prove(
    callee: &LocalFunction,
    value: u64,
    count: u64,
    cancel: Cancellation<'_>,
) -> Result<Option<ByteFill>, Cancelled> {
    if !(1..=MAX_BYTES).contains(&count)
        || !callee.image.code_is_read_only
        || callee.frame.partial
        || callee.function.seh.is_some()
        || callee.function.cxx_eh.is_some()
        || callee.stack_states.len() != callee.function.instructions.len()
    {
        return Ok(None);
    }
    let layout = Layout::new(&callee.function, cancel)?;
    if layout.overlapping {
        return Ok(None);
    }
    let Some(entry) = layout.index(callee.function.entry_va) else {
        return Ok(None);
    };
    let fill = ByteFill {
        count: count as u8,
        value: value as u8,
    };
    let Some(observes_alignment) = trace(callee, &layout, entry, fill, value, 0, cancel)? else {
        return Ok(None);
    };
    if observes_alignment {
        for residue in 1..ALIGNMENT_CLASSES {
            if trace(callee, &layout, entry, fill, value, residue, cancel)?.is_none() {
                return Ok(None);
            }
        }
    }
    Ok(Some(fill))
}

fn trace(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    mut at: usize,
    fill: ByteFill,
    value: u64,
    residue: u64,
    cancel: Cancellation<'_>,
) -> Result<Option<bool>, Cancelled> {
    let mut state = State {
        registers: [None; 16],
        stack: BTreeMap::new(),
        alu: Machine::default(),
        fill,
        written: 0,
        residue,
        observes_alignment: false,
    };
    state.registers[Gpr::Rsp as usize] = Some(Word::Frame(0));
    state.registers[Gpr::Rcx as usize] = Some(Word::Destination(0));
    state.registers[Gpr::Rdx as usize] = Some(Word::Integer(value));
    state.registers[Gpr::R8 as usize] = Some(Word::Integer(u64::from(fill.count)));
    for register in SAVED_REGISTERS {
        state.registers[register as usize] = Some(Word::Incoming(register));
    }
    for _ in 0..MAX_STEPS {
        cancel.check()?;
        if state.rsp() != callee.stack_states[at].rsp || state.rsp().is_none() {
            return Ok(None);
        }
        let instruction = &callee.function.instructions[at];
        if matches!(instruction.operation, Operation::Return { stack_adjust: 0 }) {
            let complete = u64::MAX >> (64 - fill.count);
            return Ok((state.rsp() == Some(0)
                && state.registers[Gpr::Rax as usize] == Some(Word::Destination(0))
                && SAVED_REGISTERS.iter().all(|&register| {
                    state.registers[register as usize] == Some(Word::Incoming(register))
                })
                && state.written == complete)
                .then_some(state.observes_alignment));
        }
        let next_va = if let Operation::Call {
            target: Target::Direct { va },
            return_va,
        } = instruction.operation
            && callee.image.fill_thunks.contains(&va)
            && instruction.source.next_va() == Some(return_va)
        {
            state.bound_fill().map(|()| return_va)
        } else {
            state.advance(&instruction.operation, instruction.source.next_va())
        };
        let Some(va) = next_va else {
            return Ok(None);
        };
        let Some(next) = layout
            .index(va)
            .filter(|next| layout.successors(at).contains(next))
        else {
            return Ok(None);
        };
        at = next;
    }
    Ok(None)
}

struct State {
    registers: [Option<Word>; 16],
    stack: BTreeMap<i64, (Width, Word)>,
    alu: Machine,
    fill: ByteFill,
    written: u64,
    residue: u64,
    observes_alignment: bool,
}

impl State {
    fn rsp(&self) -> Option<i64> {
        let Word::Frame(offset) = self.registers[Gpr::Rsp as usize]? else {
            return None;
        };
        Some(offset)
    }

    fn advance(&mut self, operation: &Operation, next: Option<u64>) -> Option<u64> {
        match *operation {
            Operation::Jump {
                target: Target::Direct { va },
            } => return Some(va),
            Operation::Branch {
                condition,
                target_va,
                fallthrough_va,
            } => {
                if next? != fallthrough_va {
                    return None;
                }
                return Some(if self.alu.flags.test(condition).ok()? {
                    target_va
                } else {
                    fallthrough_va
                });
            }
            Operation::Move {
                destination,
                source,
                extend,
            } => {
                let value = self.value(source)?;
                let value = match extend {
                    Extend::None => value,
                    Extend::Zero => Word::Integer(value.integer()?),
                    Extend::Sign => {
                        let shift = 64 - source.width().bits();
                        Word::Integer((((value.integer()? << shift) as i64) >> shift) as u64)
                    }
                };
                self.write(destination, value)?;
            }
            Operation::Address {
                destination,
                address,
            } => {
                let value = self.address(address)?;
                self.write(
                    Location::Register {
                        register: destination,
                    },
                    value,
                )?;
            }
            Operation::Push { source } if source.part == RegisterPart::Full64 => {
                let value = self.read(Location::Register { register: source })?;
                let rsp = self.rsp()?.checked_sub(8)?;
                self.write(rsp_register(), Word::Frame(rsp))?;
                self.write(stack_top(), value)?;
            }
            Operation::Pop { destination }
                if destination.part == RegisterPart::Full64 && destination.parent != Gpr::Rsp =>
            {
                let value = self.read(stack_top())?;
                let rsp = self.rsp()?.checked_add(8)?;
                self.write(rsp_register(), Word::Frame(rsp))?;
                self.write(
                    Location::Register {
                        register: destination,
                    },
                    value,
                )?;
            }
            Operation::Update {
                destination,
                operator,
                source,
                flags,
            } => {
                if destination.width() != source.width() {
                    return None;
                }
                let right = self.value(source)?;
                let left = self.read(destination).or_else(|| {
                    let Location::Register { register } = destination else {
                        return None;
                    };
                    if operator != Alu::And
                        || register.part != RegisterPart::Low32
                        || right.integer()? >= ALIGNMENT_CLASSES
                    {
                        return None;
                    }
                    self.alignment_bits(self.registers[register.parent as usize]?)
                        .map(Word::Integer)
                })?;
                let value = self.update(operator, flags, destination.width(), left, right)?;
                self.write(destination, value)?;
            }
            Operation::Compare {
                left,
                right,
                operator,
                flags,
            } if left.width() == right.width() => {
                self.alu
                    .alu(
                        operator,
                        flags,
                        left.width(),
                        self.value(left)?.integer()?,
                        self.value(right)?.integer()?,
                    )
                    .ok()?;
            }
            Operation::Multiply {
                destination,
                left,
                right,
            } => {
                let value = self
                    .value(left)?
                    .integer()?
                    .wrapping_mul(self.value(right)?.integer()?);
                self.alu.flags = Flags::default();
                self.write(
                    Location::Register {
                        register: destination,
                    },
                    Word::Integer(value),
                )?;
            }
            Operation::Negate { destination } => {
                let result = match self.read(destination)? {
                    Word::Integer(value) => Word::Integer(
                        self.alu
                            .alu(
                                Alu::Subtract,
                                FlagEffects::Arithmetic,
                                destination.width(),
                                0,
                                value,
                            )
                            .ok()?,
                    ),
                    Word::Destination(offset) if destination.width() == Width::W64 => {
                        self.alu.flags = Flags::default();
                        Word::NegatedDestination(offset)
                    }
                    _ => return None,
                };
                self.write(destination, result)?;
            }
            Operation::Nop => {}
            _ => return None,
        }
        next
    }

    fn update(
        &mut self,
        op: Alu,
        flags: FlagEffects,
        width: Width,
        left: Word,
        right: Word,
    ) -> Option<Word> {
        if let (Word::Integer(left), Word::Integer(right)) = (left, right) {
            return self
                .alu
                .alu(op, flags, width, left, right)
                .ok()
                .map(Word::Integer);
        }
        if width != Width::W64 {
            return None;
        }
        // Never let arithmetic on a symbolic address establish a branch flag.
        self.alu.flags = Flags::default();
        match (op, left, right) {
            (Alu::And, pointer, Word::Integer(mask)) if mask < ALIGNMENT_CLASSES => {
                // The mask removes all unknown bits from the address. A
                // successful proof must cover every possible low-bit value.
                let low = self.alignment_bits(pointer)?;
                self.alu
                    .alu(op, flags, width, low, mask)
                    .ok()
                    .map(Word::Integer)
            }
            (Alu::Add, Word::Integer(bits), pointer) | (Alu::Add, pointer, Word::Integer(bits)) => {
                pointer.offset(bits as i64)
            }
            (Alu::Subtract, pointer, Word::Integer(bits)) => {
                pointer.offset((bits as i64).checked_neg()?)
            }
            _ => None,
        }
    }

    fn alignment_bits(&mut self, word: Word) -> Option<u64> {
        let bits = match word {
            Word::Destination(offset) => self.residue.wrapping_add(offset as u64),
            Word::NegatedDestination(offset) => {
                self.residue.wrapping_add(offset as u64).wrapping_neg()
            }
            _ => return None,
        };
        self.observes_alignment = true;
        Some(bits)
    }

    /// Apply the verified VCRuntime binding without assuming any volatile
    /// register or outgoing home byte survives the call.
    fn bound_fill(&mut self) -> Option<()> {
        let rsp = self.rsp()?;
        let home_end = rsp.checked_add(WIN64_HOME_BYTES)?;
        if rsp.rem_euclid(16) != 8 || home_end > 0 {
            return None;
        }
        let destination @ Word::Destination(offset) = self.registers[Gpr::Rcx as usize]? else {
            return None;
        };
        let length = i64::try_from(self.registers[Gpr::R8 as usize]?.integer()?).ok()?;
        let byte = self.registers[Gpr::Rdx as usize]?.integer()? as u8;
        self.record_write(offset, length, byte)?;
        self.stack
            .retain(|&start, stored| start >= home_end || start + bytes(stored.0) <= rsp);
        for register in VOLATILE_REGS {
            self.registers[register as usize] = None;
        }
        self.registers[Gpr::Rax as usize] = Some(destination);
        self.alu.flags = Flags::default();
        Some(())
    }

    fn record_write(&mut self, offset: i64, length: i64, byte: u8) -> Option<()> {
        if offset < 0
            || offset.checked_add(length)? > i64::from(self.fill.count)
            || byte != self.fill.value
        {
            return None;
        }
        if length != 0 {
            self.written |= (u64::MAX >> (64 - length)) << offset;
        }
        Some(())
    }

    fn address(&self, address: Address) -> Option<Word> {
        if address.width != AddressWidth::W64 || !matches!(address.scale, 1 | 2 | 4 | 8) {
            return None;
        }
        let base = self.registers[address.base? as usize]?;
        let displacement = if let Some(index) = address.index {
            let index = self.registers[index as usize]?.integer()? as i64;
            (address.displacement as i64)
                .checked_add(index.checked_mul(i64::from(address.scale))?)?
        } else {
            address.displacement as i64
        };
        base.offset(displacement)
    }

    fn value(&self, source: Value) -> Option<Word> {
        match source {
            Value::Immediate { bits, width } => Some(Word::Integer(bits & width.mask())),
            Value::Read { location } => self.read(location),
        }
    }

    fn read(&self, location: Location) -> Option<Word> {
        match location {
            Location::Register { register } => match self.registers[register.parent as usize]? {
                Word::Integer(bits) => register_projection(
                    bits,
                    Register {
                        parent: register.parent,
                        part: RegisterPart::Full64,
                    },
                    register,
                )
                .map(Word::Integer),
                pointer if register.part == RegisterPart::Full64 => Some(pointer),
                _ => None,
            },
            Location::Memory { address, width } => {
                let Word::Frame(offset) = self.address(address)? else {
                    return None;
                };
                let end = self.stack_end(offset, width)?;
                let (&start, &(stored_width, value)) = self.stack.range(..=offset).next_back()?;
                if end > start + bytes(stored_width) {
                    return None;
                }
                match value {
                    Word::Integer(bits) => Some(Word::Integer(
                        (bits >> (8 * (offset - start))) & width.mask(),
                    )),
                    pointer if offset == start && width == Width::W64 => Some(pointer),
                    _ => None,
                }
            }
        }
    }

    fn write(&mut self, location: Location, value: Word) -> Option<()> {
        match location {
            Location::Register { register } => {
                let value = match register.part {
                    RegisterPart::Full64 => value,
                    RegisterPart::Low32 => Word::Integer(value.integer()? & Width::W32.mask()),
                    _ => return None,
                };
                if register.parent == Gpr::Rsp {
                    let Word::Frame(offset) = value else {
                        return None;
                    };
                    if offset > 0 {
                        return None;
                    }
                    // Bytes reclaimed by RSP never count as a prior initialization.
                    let keep = offset.max(self.rsp()?);
                    self.stack.retain(|&start, _| start >= keep);
                }
                self.registers[register.parent as usize] = Some(value);
            }
            Location::Memory { address, width } => match self.address(address)? {
                Word::Destination(offset) => {
                    let bits = value.integer()?;
                    if bits & width.mask()
                        != u64::from_le_bytes([self.fill.value; 8]) & width.mask()
                    {
                        return None;
                    }
                    self.record_write(offset, bytes(width), bits as u8)?;
                }
                Word::Frame(offset) => {
                    let end = self.stack_end(offset, width)?;
                    let value = match value {
                        Word::Integer(bits) => Word::Integer(bits & width.mask()),
                        pointer if width == Width::W64 => pointer,
                        _ => return None,
                    };
                    self.stack
                        .retain(|&start, stored| start >= end || start + bytes(stored.0) <= offset);
                    self.stack.insert(offset, (width, value));
                }
                Word::Integer(_) | Word::NegatedDestination(_) | Word::Incoming(_) => return None,
            },
        }
        Some(())
    }

    fn stack_end(&self, offset: i64, width: Width) -> Option<i64> {
        let end = offset.checked_add(bytes(width))?;
        // Exclude the return address and any caller-owned stack arguments.
        (offset >= self.rsp()? && (end <= 0 || offset >= 8 && end <= 40)).then_some(end)
    }
}

fn rsp_register() -> Location {
    Location::Register {
        register: Register {
            parent: Gpr::Rsp,
            part: RegisterPart::Full64,
        },
    }
}

fn stack_top() -> Location {
    Location::Memory {
        address: Address {
            width: AddressWidth::W64,
            base: Some(Gpr::Rsp),
            index: None,
            scale: 1,
            displacement: 0,
        },
        width: Width::W64,
    }
}

fn bytes(width: Width) -> i64 {
    i64::from(width.bits() / 8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{calls::graph::ImageCallFacts, frame};

    const ENTRY: u64 = 0x140001000;

    fn prove_code(
        code: &[u8],
        value: u64,
        count: u64,
        code_is_read_only: bool,
        fill_thunk: Option<u64>,
    ) -> Option<ByteFill> {
        let cancel = Cancellation::NEVER;
        let decoded = crate::disasm::disassemble_linear(code, ENTRY, 64);
        let function = crate::ir::lift_function(None, ENTRY, &decoded, Vec::new(), cancel).unwrap();
        let (frame, stack_states) = frame::recover(&function, Ok(None), cancel).unwrap();
        prove(
            &LocalFunction {
                rva: 0x1000,
                function,
                frame,
                stack_states,
                image: ImageCallFacts {
                    code_is_read_only,
                    fill_thunks: fill_thunk.into_iter().collect(),
                    ..Default::default()
                },
            },
            value,
            count,
            cancel,
        )
        .unwrap()
    }

    fn check(
        setup: &[u8],
        body: &[u8],
        value: u64,
        count: u64,
        code_is_read_only: bool,
    ) -> Option<ByteFill> {
        let mut code = vec![0x48, 0x89, 0xc8]; // mov rax, rcx
        code.extend_from_slice(setup);
        code.extend_from_slice(body);
        code.extend([0x75, 0_u8.wrapping_sub(body.len() as u8 + 2), 0xc3]); // jnz loop; ret
        prove_code(&code, value, count, code_is_read_only, None)
    }

    #[test]
    fn a_bound_fill_wrapper_preserves_saved_lanes_and_covers_the_entire_request() {
        let code = [
            0x53, // push rbx
            0x48, 0x83, 0xec, 32, // sub rsp, 32
            0x48, 0x89, 0xcb, // mov rbx, rcx
            0x90, 0x90, 0x90, 0x90, // room for an altered argument
            0xe8, 0xef, 0x0f, 0, 0, // call ENTRY + 0x1000
            0x48, 0x89, 0xd8, // mov rax, rbx
            0x48, 0x83, 0xc4, 32, // add rsp, 32
            0x5b, 0xc3, // pop rbx; ret
        ];
        let target = Some(ENTRY + 0x1000);
        assert_eq!(
            prove_code(&code, 0xab, 32, true, target),
            Some(ByteFill {
                count: 32,
                value: 0xab
            })
        );
        assert!(prove_code(&code, 0xab, 32, true, None).is_none());
        assert!(prove_code(&code, 0xab, 32, false, target).is_none());
        let mut other_restore = code;
        other_restore[24] = 0x5f; // pop rdi
        assert!(prove_code(&other_restore, 0xab, 32, true, target).is_none());
        let mut short_fill = code;
        short_fill[8..12].copy_from_slice(&[0x41, 0xff, 0xc8, 0x90]); // dec r8d; nop
        assert!(prove_code(&short_fill, 0xab, 32, true, target).is_none());
    }

    #[test]
    fn proves_every_byte_without_sampling_the_destination_address() {
        let store = [0x88, 0x11]; // mov [rcx], dl
        let step = [0x48, 0xff, 0xc1]; // inc rcx
        let decrement = [0x49, 0xff, 0xc8]; // dec r8
        let body = [&store[..], &step, &decrement].concat();
        assert_eq!(
            check(&[], &body, 0x0012_34ab, 32, true),
            Some(ByteFill {
                count: 32,
                value: 0xab
            })
        );
        assert_eq!(
            check(&[], &body, 0, 64, true),
            Some(ByteFill {
                count: 64,
                value: 0
            })
        );
        assert!(check(&[], &body, 0, 65, true).is_none());
        assert!(check(&[], &body, 0, 32, false).is_none());
        let alignment = [
            0x49, 0x89, 0xca, // mov r10, rcx
            0x49, 0xf7, 0xda, // neg r10
            0x49, 0x83, 0xe2, 3, // and r10, 3
        ];
        assert!(check(&alignment, &body, 0, 32, true).is_some());
        let add_bias = [0x4c, 0x01, 0xd1]; // add rcx, r10
        let misses_unaligned_prefix = [&alignment[..], &add_bias].concat();
        assert!(check(&misses_unaligned_prefix, &body, 0, 32, true).is_none());

        let wide_step = [0x48, 0x83, 0xc1, 2]; // add rcx, 2
        let different_byte = [0xc6, 0x01, 0xab]; // mov byte [rcx], 0xab
        let pointer_control = [0x48, 0x83, 0xf9, 0]; // cmp rcx, 0
        for body in [
            [&step[..], &store, &decrement].concat(),
            [&store[..], &wide_step, &decrement, &decrement].concat(),
            [&different_byte[..], &step, &decrement].concat(),
            [&store[..], &step, &decrement, &pointer_control].concat(),
        ] {
            assert!(check(&[], &body, 0, 32, true).is_none(), "{body:x?}");
        }
    }
}
