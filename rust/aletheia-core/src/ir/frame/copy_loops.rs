//! Prove the entry-object operands of counted and zero-terminated byte copies.

use super::{ARG_REGS, AccessKind, ArgumentMemoryAccess};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa, full_register_origin};
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Gpr, Location, Operation, Register,
    RegisterPart, Value, Width,
};

pub(crate) fn byte_copy_accesses(
    layout: &Layout<'_>,
    ssa: &Ssa,
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentMemoryAccess>, Cancelled> {
    collect(layout, cancel, |header, latch| {
        let body = CopyLoop::recover(layout, ssa, header, latch, 4)?;
        body.counted(layout, ssa)
            .or_else(|| body.zero_terminated(layout, ssa))
    })
}

/// Preserve the actual byte operands around a verified scalar transform.
pub(crate) fn mapped_byte_copy_accesses(
    layout: &Layout<'_>,
    ssa: &Ssa,
    maps_byte: impl Fn(u64) -> bool,
    clamped_count: impl Fn(Gpr, Definition) -> Option<Gpr>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ArgumentMemoryAccess>, Cancelled> {
    collect(layout, cancel, |header, latch| {
        CopyLoop::recover(layout, ssa, header, latch, 5)?.mapped(
            layout,
            ssa,
            &maps_byte,
            &clamped_count,
        )
    })
}

fn collect(
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
    prove: impl Fn(usize, usize) -> Option<[ArgumentMemoryAccess; 2]>,
) -> Result<Vec<ArgumentMemoryAccess>, Cancelled> {
    let mut accesses = Vec::new();
    if layout.overlapping {
        return Ok(accesses);
    }
    for (latch, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::Branch {
            condition: Condition::NotEqual,
            target_va,
            fallthrough_va,
        } = instruction.operation
        else {
            continue;
        };
        if target_va != fallthrough_va
            && let Some(header) = layout.index(target_va)
            && let Some(copy) = prove(header, latch)
        {
            accesses.extend(copy);
        }
    }
    Ok(accesses)
}

struct CopyLoop {
    header: usize,
    preheader: usize,
}

impl CopyLoop {
    fn recover(
        layout: &Layout<'_>,
        ssa: &Ssa,
        header: usize,
        latch: usize,
        steps: usize,
    ) -> Option<Self> {
        if header.checked_add(steps)? != latch
            || !layout.straight(header, latch)
            || !layout.has_incoming(latch, &[latch - 1])
            || ssa.flags(latch) != Some(Definition::Write(latch - 1))
        {
            return None;
        }
        let &[first, second] = layout.predecessors[header].as_slice() else {
            return None;
        };
        let preheader = if first == latch { second } else { first };
        if !layout.has_incoming(header, &[preheader, latch])
            || (header..=latch).contains(&preheader)
        {
            return None;
        }
        Some(Self { header, preheader })
    }

    fn mapped(
        &self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        maps_byte: &dyn Fn(u64) -> bool,
        clamped_count: &dyn Fn(Gpr, Definition) -> Option<Gpr>,
    ) -> Option<[ArgumentMemoryAccess; 2]> {
        let body = &layout.function.instructions[self.header..];
        let Operation::Move {
            destination:
                Location::Register {
                    register:
                        Register {
                            parent: Gpr::Rcx,
                            part: RegisterPart::Low32,
                        },
                },
            extend: Extend::Zero,
            ..
        } = body[0].operation
        else {
            return None;
        };
        if !maps_byte(body[1].source.va) {
            return None;
        }
        let cursor = cursor_step(&body[3].operation, 1)?;
        let count = cursor_step(&body[4].operation, -1)?;
        let pair = BytePair::recover(
            layout,
            self.header,
            self.header + 2,
            cursor,
            0,
            Some(Gpr::Rax),
        )?;
        if [cursor, pair.delta].contains(&count)
            || [cursor, pair.delta, count].into_iter().any(|register| {
                !matches!(
                    register,
                    Gpr::Rbx
                        | Gpr::Rbp
                        | Gpr::Rsi
                        | Gpr::Rdi
                        | Gpr::R12
                        | Gpr::R13
                        | Gpr::R14
                        | Gpr::R15
                )
            })
        {
            return None;
        }
        let (size_register, size_definition) = full_register_origin(
            layout,
            ssa,
            count,
            ssa.register_after(self.preheader, count)?,
        )?;
        let size = clamped_count(size_register, size_definition)?;
        if !nonzero_entry(layout, ssa, self.preheader, |compare| {
            let Operation::Compare {
                left:
                    Value::Read {
                        location: Location::Register { register },
                    },
                ..
            } = layout.function.instructions[compare].operation
            else {
                return false;
            };
            full_register(register).is_some()
                && tests_zero(&layout.function.instructions[compare].operation, register)
                && ssa
                    .register(compare, register.parent)
                    .and_then(|definition| {
                        full_register_origin(layout, ssa, register.parent, definition)
                    })
                    == Some((size_register, size_definition))
        }) {
            return None;
        }
        let destination = entry_argument(
            layout,
            ssa,
            cursor,
            ssa.register_after(self.preheader, cursor)?,
        )?;
        let source = pair.source_argument(layout, ssa, self.preheader, destination)?;
        if [source, destination]
            .into_iter()
            .any(|position| ARG_REGS[usize::from(position - 1)] == size)
        {
            return None;
        }

        // The transform reads only ECX and returns EAX. The three preserved
        // registers keep the original address difference and copy induction.
        Some(pair.accesses(layout, source, destination))
    }

    fn counted(&self, layout: &Layout<'_>, ssa: &Ssa) -> Option<[ArgumentMemoryAccess; 2]> {
        let body = &layout.function.instructions[self.header..];
        let Operation::Update {
            destination: Location::Register { register: count },
            operator: Alu::Subtract,
            source:
                Value::Immediate {
                    bits: 1,
                    width: Width::W64,
                },
            ..
        } = body[3].operation
        else {
            return None;
        };
        let count = full_register(count)?;
        let initial_count = ssa.register_after(self.preheader, count)?;
        let size = entry_argument(layout, ssa, count, initial_count)?;
        let count_register = Register {
            parent: count,
            part: RegisterPart::Full64,
        };
        if !nonzero_entry(layout, ssa, self.preheader, |compare| {
            ssa.register(compare, count) == Some(initial_count)
                && tests_zero(
                    &layout.function.instructions[compare].operation,
                    count_register,
                )
        }) {
            return None;
        }
        let (store, cursor, reverse) = if let Some(cursor) = cursor_step(&body[2].operation, 1) {
            (self.header + 1, cursor, false)
        } else {
            (self.header + 2, cursor_step(&body[1].operation, -1)?, true)
        };
        let pair = BytePair::recover(
            layout,
            self.header,
            store,
            cursor,
            if reverse { -1 } else { 0 },
            None,
        )?;
        if matches!(count, Gpr::Rsp | Gpr::Rbp)
            || [pair.cursor, pair.delta, pair.byte].contains(&count)
        {
            return None;
        }
        let initial_cursor = ssa.register_after(self.preheader, cursor)?;
        let destination = if reverse {
            let Definition::Write(setup) = initial_cursor else {
                return None;
            };
            let Operation::Update {
                destination: Location::Register { register },
                operator: Alu::Add,
                source,
                ..
            } = layout.function.instructions[setup].operation
            else {
                return None;
            };
            if full_register(register) != Some(cursor)
                || full_operand(source) != Some(count)
                || ssa.register(setup, count) != Some(initial_count)
            {
                return None;
            }
            entry_argument(layout, ssa, cursor, ssa.register(setup, cursor)?)?
        } else {
            entry_argument(layout, ssa, cursor, initial_cursor)?
        };
        let source = pair.source_argument(layout, ssa, self.preheader, destination)?;
        if size == source || size == destination {
            return None;
        }

        // With count k, the forward cursor is dst + (size - k). The
        // reverse cursor is dst + k and accesses cursor - 1. Both offsets
        // are in [0, size) until the original latch decrements k to zero.
        Some(pair.accesses(layout, source, destination))
    }

    fn zero_terminated(&self, layout: &Layout<'_>, ssa: &Ssa) -> Option<[ArgumentMemoryAccess; 2]> {
        let body = &layout.function.instructions[self.header..];
        let cursor = cursor_step(&body[1].operation, 1)?;
        let pair = BytePair::recover(layout, self.header, self.header + 2, cursor, 1, None)?;
        let byte = Register {
            parent: pair.byte,
            part: RegisterPart::Low8,
        };
        if ssa.register(self.header + 3, pair.byte) != Some(Definition::Write(self.header))
            || !tests_zero(&body[3].operation, byte)
        {
            return None;
        }
        let destination = entry_argument(
            layout,
            ssa,
            cursor,
            ssa.register_after(self.preheader, cursor)?,
        )?;
        let source = pair.source_argument(layout, ssa, self.preheader, destination)?;
        if !nonzero_entry(layout, ssa, self.preheader, |compare| {
            first_byte(layout, ssa, compare, source, destination).is_some()
        }) {
            return None;
        }

        // The preheader has already copied byte zero. Each iteration reads
        // the next source byte, advances the destination, then writes that
        // exact byte before testing for NUL. Keep the original operands and
        // ordering, including when the two buffers alias.
        Some(pair.accesses(layout, source, destination))
    }
}

struct BytePair {
    load_at: usize,
    store_at: usize,
    read: Address,
    write: Address,
    byte: Gpr,
    cursor: Gpr,
    delta: Gpr,
}

impl BytePair {
    fn recover(
        layout: &Layout<'_>,
        load_at: usize,
        store_at: usize,
        cursor: Gpr,
        displacement: i64,
        output: Option<Gpr>,
    ) -> Option<Self> {
        let instructions = &layout.function.instructions;
        let (byte, read) = load_byte(&instructions[load_at].operation)?;
        let write = store_byte(&instructions[store_at].operation, output.unwrap_or(byte))?;
        if direct_base(write) != Some(cursor)
            || read.width != AddressWidth::W64
            || read.scale != 1
            || read.displacement != displacement as u64
        {
            return None;
        }
        let delta = match (read.base?, read.index?) {
            (base, index) if base == cursor => index,
            (base, index) if index == cursor => base,
            _ => return None,
        };
        let registers = [cursor, delta, byte];
        if registers.iter().enumerate().any(|(index, register)| {
            matches!(register, Gpr::Rsp | Gpr::Rbp) || registers[..index].contains(register)
        }) {
            return None;
        }
        Some(Self {
            load_at,
            store_at,
            read,
            write,
            byte,
            cursor,
            delta,
        })
    }

    fn source_argument(
        &self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        preheader: usize,
        destination: u8,
    ) -> Option<u8> {
        // The loop does not define delta. At the entry edge it must hold
        // the full modular difference src - dst between original inputs.
        let Definition::Write(difference) = ssa.register_after(preheader, self.delta)? else {
            return None;
        };
        let Operation::Update {
            destination: Location::Register { register },
            operator: Alu::Subtract,
            source: subtrahend,
            ..
        } = layout.function.instructions[difference].operation
        else {
            return None;
        };
        let subtrahend = full_operand(subtrahend)?;
        if full_register(register) != Some(self.delta)
            || entry_argument(
                layout,
                ssa,
                subtrahend,
                ssa.register(difference, subtrahend)?,
            ) != Some(destination)
        {
            return None;
        }
        entry_argument(
            layout,
            ssa,
            self.delta,
            ssa.register(difference, self.delta)?,
        )
    }

    fn accesses(
        &self,
        layout: &Layout<'_>,
        source: u8,
        destination: u8,
    ) -> [ArgumentMemoryAccess; 2] {
        [
            access(layout, self.load_at, self.read, source, AccessKind::Read),
            access(
                layout,
                self.store_at,
                self.write,
                destination,
                AccessKind::Write,
            ),
        ]
    }
}

fn first_byte(
    layout: &Layout<'_>,
    ssa: &Ssa,
    compare: usize,
    source: u8,
    destination: u8,
) -> Option<()> {
    let load = compare.checked_sub(2)?;
    let store = load + 1;
    let instructions = &layout.function.instructions;
    if !layout.straight(load, compare) || !layout.has_incoming(compare, &[store]) {
        return None;
    }
    let (byte, read) = load_byte(&instructions[load].operation)?;
    let write = store_byte(&instructions[store].operation, byte)?;
    let read = direct_base(read)?;
    let write = direct_base(write)?;
    if entry_argument(layout, ssa, read, ssa.register(load, read)?) != Some(source)
        || entry_argument(layout, ssa, write, ssa.register(store, write)?) != Some(destination)
        || ssa.register(compare, byte) != Some(Definition::Write(load))
        || !tests_zero(
            &instructions[compare].operation,
            Register {
                parent: byte,
                part: RegisterPart::Low8,
            },
        )
    {
        return None;
    }
    Some(())
}

fn direct_base(address: Address) -> Option<Gpr> {
    let base = address.base?;
    (address.width == AddressWidth::W64
        && address.index.is_none()
        && address.scale == 1
        && address.displacement == 0)
        .then_some(base)
}

fn load_byte(operation: &Operation) -> Option<(Gpr, Address)> {
    let Operation::Move {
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
    } = *operation
    else {
        return None;
    };
    (register.part != RegisterPart::High8).then_some((register.parent, address))
}

fn store_byte(operation: &Operation, byte: Gpr) -> Option<Address> {
    let Operation::Move {
        destination: Location::Memory {
            address,
            width: Width::W8,
        },
        source: Value::Read {
            location: Location::Register { register },
        },
        extend: Extend::None,
    } = *operation
    else {
        return None;
    };
    (register.parent == byte && register.part == RegisterPart::Low8).then_some(address)
}

fn access(
    layout: &Layout<'_>,
    at: usize,
    address: Address,
    argument: u8,
    kind: AccessKind,
) -> ArgumentMemoryAccess {
    ArgumentMemoryAccess::cursor(
        layout.function.instructions[at].source,
        address,
        Width::W8,
        kind,
        Some(argument),
    )
}

fn cursor_step(operation: &Operation, change: i64) -> Option<Gpr> {
    match *operation {
        Operation::Address {
            destination,
            address:
                Address {
                    width: AddressWidth::W64,
                    base: Some(base),
                    index: None,
                    displacement,
                    ..
                },
        } if displacement == change as u64 && destination.parent == base => {
            full_register(destination)
        }
        Operation::Update {
            destination: Location::Register { register },
            operator,
            source:
                Value::Immediate {
                    bits,
                    width: Width::W64,
                },
            ..
        } if match operator {
            Alu::Add => bits == change as u64,
            Alu::Subtract => bits == (-change) as u64,
            _ => false,
        } =>
        {
            full_register(register)
        }
        _ => None,
    }
}

fn entry_argument(
    layout: &Layout<'_>,
    ssa: &Ssa,
    register: Gpr,
    definition: Definition,
) -> Option<u8> {
    let (register, Definition::Entry) = full_register_origin(layout, ssa, register, definition)?
    else {
        return None;
    };
    ARG_REGS
        .iter()
        .position(|&parent| parent == register)
        .map(|index| index as u8 + 1)
}

fn nonzero_entry(
    layout: &Layout<'_>,
    ssa: &Ssa,
    mut at: usize,
    accepts_test: impl Fn(usize) -> bool,
) -> bool {
    for _ in 0..32 {
        let &[previous] = layout.predecessors[at].as_slice() else {
            return false;
        };
        if !layout.has_incoming(at, &[previous]) {
            return false;
        }
        if let Operation::Branch {
            condition,
            target_va,
            fallthrough_va,
        } = layout.function.instructions[previous].operation
            && target_va != fallthrough_va
            && match condition {
                Condition::NotEqual => target_va == layout.va(at),
                Condition::Equal => fallthrough_va == layout.va(at),
                _ => false,
            }
            && let Some(Definition::Write(compare)) = ssa.flags(previous)
            && accepts_test(compare)
        {
            return true;
        }
        at = previous;
    }
    false
}

fn tests_zero(operation: &Operation, register: Register) -> bool {
    let value = Value::Read {
        location: Location::Register { register },
    };
    match *operation {
        Operation::Compare {
            left,
            right,
            operator: Alu::And,
            flags: FlagEffects::Logical,
        } => left == value && right == value,
        Operation::Compare {
            left,
            right: Value::Immediate { bits: 0, width },
            operator: Alu::Subtract,
            flags: FlagEffects::Arithmetic,
        } => left == value && width == register.part.width(),
        _ => false,
    }
}

fn full_operand(operand: Value) -> Option<Gpr> {
    match operand {
        Value::Read {
            location: Location::Register { register },
        } => full_register(register),
        _ => None,
    }
}

fn full_register(register: Register) -> Option<Gpr> {
    (register.part == RegisterPart::Full64).then_some(register.parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{disasm::disassemble_linear, ir::lift_function};

    #[test]
    fn counted_copy_uses_the_same_offset_in_both_objects() {
        const ENTRY: u64 = 0x1_4000_1000;
        let setup = [
            0x49, 0x89, 0xd2, // mov r10,rdx
            0x49, 0x29, 0xca, // sub r10,rcx
            0x4d, 0x85, 0xc0, // test r8,r8
            0x74, 21, // je done
        ];
        let forward = [
            0x49, 0x89, 0xc9, // mov r9,rcx
            0x43, 0x0f, 0xb6, 0x04, 0x0a, // loop: movzx eax,byte ptr [r10+r9]
            0x41, 0x88, 0x01, // mov [r9],al
            0x4d, 0x8d, 0x49, 0x01, // lea r9,[r9+1]
            0x49, 0x83, 0xe8, 1, // sub r8,1
            0x75, 0xee, // jne loop
        ];
        let reverse = [
            0x4c, 0x01, 0xc1, // add rcx,r8
            0x41, 0x0f, 0xb6, 0x44, 0x0a, 0xff, // loop: movzx eax,byte ptr [r10+rcx-1]
            0x48, 0x8d, 0x49, 0xff, // lea rcx,[rcx-1]
            0x88, 0x01, // mov [rcx],al
            0x49, 0x83, 0xe8, 1, // sub r8,1
            0x75, 0xee, // jne loop
        ];
        let verify = |bytes: &[u8], accepts| {
            let cancel = Cancellation::NEVER;
            let decoded = disassemble_linear(bytes, ENTRY, 64);
            let function =
                lift_function(Some(0x1_4000_0000), ENTRY, &decoded, vec![], cancel).unwrap();
            let layout = Layout::new(&function, cancel).unwrap();
            let ssa = Ssa::build(&layout, cancel).unwrap();
            let found = byte_copy_accesses(&layout, &ssa, cancel).unwrap();
            if accepts {
                assert_eq!(found.len(), 2, "{bytes:02x?}");
                assert_eq!(found[0].cursor_argument, Some(2));
                assert_eq!(found[1].cursor_argument, Some(1));
            } else {
                assert!(found.is_empty(), "{bytes:02x?}");
            }
        };
        for body in [forward, reverse] {
            let bytes = [setup.as_slice(), &body, &[0x48, 0x89, 0xc8, 0xc3]].concat();
            verify(&bytes, true);
            for (at, byte) in [
                (3, 0x41),  // Narrow the pointer difference.
                (5, 0xc2),  // Subtract RAX instead of the original destination.
                (9, 0x75),  // Enter on zero instead of positive length.
                (26, 0x41), // Narrow the countdown.
                (29, 2),    // Skip a count on each iteration.
            ] {
                let mut changed = bytes.clone();
                changed[at] = byte;
                verify(&changed, false);
            }
        }
        let mut higher_stride = [setup.as_slice(), &forward, &[0x48, 0x89, 0xc8, 0xc3]].concat();
        higher_stride[18] = 0x4a;
        verify(&higher_stride, false);
        let mut wrong_displacement =
            [setup.as_slice(), &reverse, &[0x48, 0x89, 0xc8, 0xc3]].concat();
        wrong_displacement[19] = 0xfe;
        verify(&wrong_displacement, false);
    }
}
