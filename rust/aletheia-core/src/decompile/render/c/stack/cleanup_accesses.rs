//! Keep ordered scalar accesses through a verified MSVC cleanup's parent frame.

use super::{FrameOp, memory_operand, prefix_read_barriers};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa, full_register_origin};
use crate::ir::liveness::{self, Liveness};
use crate::ir::{AddressWidth, Extend, Gpr, Location, Operation, RegisterPart, Value, Width};

pub(super) struct Access {
    pub(super) step: Option<&'static str>,
}

pub(super) fn prove(
    layout: &Layout<'_>,
    ssa: &Ssa,
    live: &Liveness,
    frame_operations: &[Option<FrameOp>],
    (private_write, vector_save, verified_call): (
        impl Fn(usize) -> bool,
        impl Fn(usize) -> bool,
        impl Fn(usize) -> bool,
    ),
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<Access>>, Cancelled> {
    let mut accesses = Vec::with_capacity(layout.function.instructions.len());
    let mut blocked_captures = None;
    for (at, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        let operation = &instruction.operation;
        let effects = liveness::effects(operation);
        let step = if live.live_out(at).has_flags() {
            None
        } else {
            super::super::memory_step(operation)
        };
        let supported = !effects.untracked
            && if effects.writes_memory {
                step.is_some()
                    || matches!(
                        operation,
                        Operation::Move {
                            destination: Location::Memory { .. },
                            ..
                        }
                    )
            } else {
                effects.reads_memory
            };
        let Some(captures) = supported.then(|| from_parent(layout, ssa, at)).flatten() else {
            accesses.push(None);
            continue;
        };
        if !captures.is_empty() {
            if blocked_captures.is_none() {
                blocked_captures = Some(prefix_read_barriers(
                    layout,
                    frame_operations,
                    &private_write,
                    &vector_save,
                    cancel,
                )?);
            }
            let blocked = blocked_captures.as_ref().unwrap();
            if captures.into_iter().any(|load| blocked[load]) {
                accesses.push(None);
                continue;
            }
        }
        accesses.push(Some(Access { step }));
    }

    // A2 applies to pointers captured from incoming storage before calls or
    // external writes. A later access uses that same value. Direct accesses
    // need only the preserved parent address. Neither path can cross an
    // unproved call, an unproved write, or a materialized private address.
    let blocked = prefix_read_barriers(
        layout,
        frame_operations,
        |at| accesses[at].is_some() || private_write(at),
        |at| vector_save(at) || verified_call(at),
        cancel,
    )?;
    for (entry, blocked) in accesses.iter_mut().zip(blocked) {
        if blocked {
            *entry = None;
        }
    }
    Ok(accesses)
}

fn from_parent(layout: &Layout<'_>, ssa: &Ssa, mut at: usize) -> Option<Vec<usize>> {
    let (mut address, mut width) =
        memory_operand(&layout.function.instructions[at].operation, None)?;
    let mut offset = 0i64;
    let mut captures = Vec::new();
    for _ in 0..16 {
        if address.width != AddressWidth::W64 || address.index.is_some() {
            return None;
        }
        offset = offset.checked_add(address.displacement as i64)?;
        let base = address.base?;
        let (base, definition) = full_register_origin(layout, ssa, base, ssa.register(at, base)?)?;
        let fits = || {
            u32::try_from(offset)
                .ok()
                .and_then(|start| start.checked_add(width.bits() / 8))
                .is_some()
        };
        let Definition::Write(write) = definition else {
            return (definition == Definition::Entry && base == Gpr::Rdx && fits())
                .then_some(captures);
        };
        match layout.function.instructions[write].operation {
            Operation::Address {
                destination,
                address: source,
            } if destination.parent == base && destination.part == RegisterPart::Full64 => {
                address = source;
            }
            Operation::Move {
                destination: Location::Register { register },
                source:
                    Value::Read {
                        location:
                            Location::Memory {
                                address: source,
                                width: Width::W64,
                            },
                    },
                extend: Extend::None,
            } if register.parent == base && register.part == RegisterPart::Full64 && fits() => {
                captures.push(write);
                address = source;
                width = Width::W64;
                offset = 0;
            }
            _ => return None,
        }
        at = write;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::Cancellation;
    use crate::{disasm::disassemble_linear, ir::lift_function};

    #[test]
    fn parent_reads_require_exact_full_width_provenance() {
        const ENTRY: u64 = 0x1_4000_1000;
        const NEVER: Cancellation<'static> = Cancellation::NEVER;
        for (bytes, expected) in [
            (
                &[
                    0x48, 0x8d, 0xaa, 0x80, 0, 0, 0, 0x48, 0x8b, 0x85, 0xe8, 0x0f, 0, 0, 0xc3,
                ][..],
                true,
            ),
            (
                &[
                    0x48, 0x8d, 0x6a, 0x50, 0x48, 0x8b, 0x45, 0xf8, 0x48, 0x8b, 0x48, 8, 0xc3,
                ],
                true,
            ),
            (&[0x8d, 0x6a, 0x50, 0x48, 0x8b, 0x45, 0xf8, 0xc3], false),
            (
                &[0x48, 0x8d, 0x6a, 0x50, 0x48, 0x8b, 0x45, 0xa0, 0xc3],
                false,
            ),
            (
                &[0x48, 0x8d, 0x69, 0x50, 0x48, 0x8b, 0x45, 0xf8, 0xc3],
                false,
            ),
            (
                &[
                    0x85, 0xc9, // test ecx,ecx
                    0x74, 5, // je parent
                    0x48, 0x89, 0xc8, // mov rax,rcx
                    0xeb, 3, // jmp read
                    0x48, 0x89, 0xd0, // parent: mov rax,rdx
                    0x48, 0x8b, 0x48, 8, // read: mov rcx,[rax+8]
                    0xc3,
                ],
                false,
            ),
        ] {
            let decoded = disassemble_linear(bytes, ENTRY, 64);
            let function =
                lift_function(Some(0x1_4000_0000), ENTRY, &decoded, vec![], NEVER).unwrap();
            let layout = Layout::new(&function, NEVER).unwrap();
            let ssa = Ssa::build(&layout, NEVER).unwrap();
            let at = function.instructions.len() - 2;
            assert_eq!(
                from_parent(&layout, &ssa, at).is_some(),
                expected,
                "{bytes:02x?}"
            );
        }
    }
}
