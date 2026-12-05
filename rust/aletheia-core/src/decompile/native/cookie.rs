//! Prove the normal return of a Win64 MSVC stack-cookie sequence.

use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::render::c::image::Image;
use crate::ir::{frame, *};
use crate::pe::{PeInfo, rva_range};

pub(super) struct Proof {
    pub(super) sources: [Source; 6],
    pub(super) result: Width,
}

impl Proof {
    pub(super) fn apply(&self, function: &mut Function) {
        for instruction in &mut function.instructions {
            if self.sources.contains(&instruction.source) {
                instruction.operation = Operation::Nop;
            }
        }
    }
}

pub(super) fn prove(
    layout: &flow::Layout<'_>,
    frame: &frame::Analysis,
    image: Image<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<Proof>, Cancelled> {
    cancel.check()?;
    let Image(raw, pe) = image;
    let function = layout.function;
    let Some(probe) = frame.stack_probe else {
        return Ok(None);
    };
    if frame.partial
        || !matches!(frame.unwind, frame::UnwindReport::Matched { .. })
        || layout.overlapping
        || pe.machine != 0x8664
        || function.seh.is_some()
        || function.cxx_eh.is_some()
    {
        return Ok(None);
    }
    let [
        allocation,
        probe_call,
        adjust,
        load,
        mix,
        save,
        arguments @ ..,
        pointer,
        call,
        reload,
        unmix,
        check,
        restore,
        ret,
    ] = function.instructions.as_slice()
    else {
        return Ok(None);
    };
    if allocation.source != probe.load
        || probe_call.source != probe.call
        || adjust.source != probe.adjustment
        || !layout.predecessors[0].is_empty()
        || !layout.straight(0, function.instructions.len() - 1)
        || frame::immediate_rsp_adjustment(&restore.operation) != Some(i64::from(probe.size))
        || ret.operation != (Operation::Return { stack_adjust: 0 })
        || arguments.len() > 8
        || !arguments
            .iter()
            .all(|instruction| argument_move(&instruction.operation))
    {
        return Ok(None);
    }
    let rax = register(Gpr::Rax);
    let rcx = register(Gpr::Rcx);
    let Operation::Move {
        destination,
        source:
            Value::Read {
                location:
                    Location::Memory {
                        address,
                        width: Width::W64,
                    },
            },
        extend: Extend::None,
    } = load.operation
    else {
        return Ok(None);
    };
    let global = address.displacement;
    let Some(rva) = global
        .checked_sub(pe.image_base)
        .and_then(|rva| u32::try_from(rva).ok())
    else {
        return Ok(None);
    };
    if destination != rax
        || address.width != AddressWidth::W64
        || address.base.is_some()
        || address.index.is_some()
        || mix.operation != xor_rsp(rax)
        || unmix.operation != xor_rsp(rcx)
    {
        return Ok(None);
    }
    let Operation::Move {
        destination:
            Location::Memory {
                address: slot,
                width: Width::W64,
            },
        source,
        extend: Extend::None,
    } = save.operation
    else {
        return Ok(None);
    };
    let Some(slot_offset) = rsp_offset(slot) else {
        return Ok(None);
    };
    let cookie = Location::Memory {
        address: slot,
        width: Width::W64,
    };
    if source != (Value::Read { location: rax })
        || slot_offset < 32
        || !slot_offset.is_multiple_of(8)
        || slot_offset
            .checked_add(8)
            .is_none_or(|end| end > probe.size)
        || reload.operation
            != (Operation::Move {
                destination: rcx,
                source: Value::Read { location: cookie },
                extend: Extend::None,
            })
    {
        return Ok(None);
    }
    let Some(result) = body_result(frame, pointer, call, slot_offset) else {
        return Ok(None);
    };
    let Operation::Call {
        target: Target::Direct { va: helper },
        return_va,
    } = check.operation
    else {
        return Ok(None);
    };
    if return_va != restore.source.va
        || !known_check(raw, pe, helper, global)
        || crate::pe::metadata::inspect(raw, pe, cancel)?
            .load_config
            .and_then(|config| config.security_cookie_rva)
            != Some(rva)
    {
        return Ok(None);
    }
    Ok(Some(Proof {
        sources: [
            load.source,
            mix.source,
            save.source,
            reload.source,
            unmix.source,
            check.source,
        ],
        result,
    }))
}

fn register(parent: Gpr) -> Location {
    Location::Register {
        register: Register {
            parent,
            part: RegisterPart::Full64,
        },
    }
}

fn xor_rsp(destination: Location) -> Operation {
    Operation::Update {
        destination,
        operator: Alu::Xor,
        source: Value::Read {
            location: register(Gpr::Rsp),
        },
        flags: FlagEffects::Logical,
    }
}

fn rsp_offset(address: Address) -> Option<u32> {
    if address.width != AddressWidth::W64
        || address.base != Some(Gpr::Rsp)
        || address.index.is_some()
    {
        return None;
    }
    u32::try_from(address.displacement).ok()
}

fn argument_move(operation: &Operation) -> bool {
    let Operation::Move {
        destination: Location::Register { register },
        source,
        ..
    } = *operation
    else {
        return false;
    };
    matches!(register.parent, Gpr::Rdx | Gpr::R8 | Gpr::R9)
        && match source {
            Value::Immediate { .. } => true,
            Value::Read {
                location: Location::Register { register },
            } => {
                matches!(register.parent, Gpr::Rcx | Gpr::Rdx | Gpr::R8 | Gpr::R9)
            }
            _ => false,
        }
}

fn body_result(
    frame: &frame::Analysis,
    pointer: &Instruction,
    call: &Instruction,
    cookie_offset: u32,
) -> Option<Width> {
    let Operation::Address {
        destination,
        address,
    } = pointer.operation
    else {
        return None;
    };
    let Operation::Call {
        target: Target::Direct { va },
        ..
    } = call.operation
    else {
        return None;
    };
    let site = frame
        .call_sites
        .iter()
        .find(|site| site.source == call.source)?;
    let mut pointers = site
        .arguments
        .iter()
        .filter(|argument| argument.minimum_object_size.is_some());
    let argument = pointers.next()?;
    let start = rsp_offset(address)?;
    if pointers.next().is_some()
        || site.target_va != va
        || !site.closed_integer_leaf
        || site.image_memory.is_some_and(|memory| memory.writes)
        || !site.stack_arguments.is_empty()
        || !site.scalar_arguments.is_empty()
        || destination.parent != Gpr::Rcx
        || destination.part != RegisterPart::Full64
        || argument.register != destination
        || !argument.relocatable_pointer
        || argument.nul_terminated_unit.is_some()
        || argument.value
            != (calls::ValueOrigin::Computed {
                definition: pointer.source,
            })
        || start < 32
        || start.checked_add(argument.minimum_object_size?)? > cookie_offset
    {
        return None;
    }
    Some(site.observed_result.as_ref()?.width)
}

fn known_check(raw: &[u8], pe: &PeInfo, helper: u64, global: u64) -> bool {
    // MSVC 14.44's PDB-identified x64 CRT helper from the /MD fixture.
    // Only the cookie comparison and terminal jump use relative operands.
    const CHECK_HEAD: &[u8] = &[0x48, 0x3b, 0x0d];
    const CHECK_BODY: &[u8] = &[
        0x75, 0x10, 0x48, 0xc1, 0xc1, 0x10, 0x66, 0xf7, 0xc1, 0xff, 0xff, 0x75, 0x01, 0xc3, 0x48,
        0xc1, 0xc9, 0x10, 0xe9,
    ];
    let Some(bytes) = executable_bytes(raw, pe, helper, 30) else {
        return false;
    };
    if &bytes[..3] != CHECK_HEAD || &bytes[7..26] != CHECK_BODY {
        return false;
    }
    let relative = |offset: usize| {
        let end = offset + 4;
        helper
            .checked_add(end as u64)?
            .checked_add_signed(i64::from(i32::from_le_bytes(
                bytes[offset..end].try_into().ok()?,
            )))
    };
    relative(3) == Some(global)
        && relative(26).is_some_and(|failure| {
            failure.abs_diff(helper) >= 30 && executable_bytes(raw, pe, failure, 1).is_some()
        })
}

fn executable_bytes<'a>(raw: &'a [u8], pe: &PeInfo, va: u64, len: usize) -> Option<&'a [u8]> {
    let rva = u32::try_from(va.checked_sub(pe.image_base)?).ok()?;
    let last = rva.checked_add(u32::try_from(len).ok()?.checked_sub(1)?)?;
    let mut sections = pe.sections.iter().filter(|section| {
        let end = u64::from(section.vaddr) + u64::from(section.vsize.max(section.raw_size));
        section.vaddr <= last && u64::from(rva) < end
    });
    let section = sections.next()?;
    if sections.next().is_some()
        || !section.executable
        || section.writable
        || !section.contains_rva(rva)
        || !section.contains_rva(last)
    {
        return None;
    }
    let (start, _) = rva_range(std::slice::from_ref(section), 0, rva, len, raw.len())?;
    raw.get(start..start + len)
}
