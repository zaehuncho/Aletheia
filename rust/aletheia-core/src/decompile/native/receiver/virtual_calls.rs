use super::{identifier, rip_relative_address_load, rtti_descriptor};
use crate::cancellation::{Cancellation, Cancelled};
use crate::debug_types::{CallValue, IntroducedVirtualMethod, Layout, Report, VirtualMethodAbi};
use crate::decompile::{ResolvedVirtualCall, VirtualCall, render::c::image::Image};
use crate::disasm;
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Location, Operation, Register, RegisterPart, ScalarWidth,
    Target, Value, Width, flow, frame, liveness,
};
use crate::pe::metadata;
use std::collections::BTreeMap;

const POINTER_BYTES: u32 = 8;

pub(in crate::decompile::native) fn recover_virtual_calls(
    report: &Report,
    image: Image<'_>,
    layout: &flow::Layout<'_>,
    ssa: &flow::Ssa,
    win64_frame: &frame::Analysis,
    cancel: Cancellation<'_>,
) -> Result<Vec<VirtualCall>, Cancelled> {
    if !report.arguments.iter().any(|argument| {
        argument.by_pointer
            && argument.abi_position.is_some()
            && argument.layout.complete
            && (!argument.layout.vtable_pointers.is_empty()
                || !argument.layout.base_classes.is_empty())
    }) || !layout.function.instructions.iter().any(|instruction| {
        matches!(
            instruction.operation,
            Operation::Call {
                target: Target::Indirect { .. },
                ..
            }
        )
    }) {
        return Ok(Vec::new());
    }
    let calls = frame::argument_virtual_calls(layout, Some(ssa), cancel)?;
    if calls.is_empty() {
        return Ok(Vec::new());
    }
    let tables = metadata::msvc_virtual_tables(image.0, image.1, cancel)?;
    let mut recovered = Vec::new();
    for call in calls {
        cancel.check()?;
        let Some((receiver, owner, method)) = declared_method(report, &call) else {
            continue;
        };
        let descriptor = rtti_descriptor(receiver);
        let mut compatible = tables.iter().filter(|table| {
            table.object_offset == call.object_offset
                && table.constructor_displacement == 0
                && table.bases.first().is_some_and(|base| {
                    base.ty
                        .demangled
                        .as_ref()
                        .is_some_and(|ty| ty.display == descriptor)
                })
        });
        let Some(table) = compatible.next() else {
            continue;
        };
        if compatible.next().is_some() {
            continue;
        }
        let slot_index = call.slot_offset / POINTER_BYTES;
        let Some(target_rva) = table
            .slots
            .get(slot_index as usize)
            .and_then(|slot| slot.target.rva)
        else {
            continue;
        };
        let member_call = if let Some(abi) = report
            .virtual_method_abis
            .get(&(owner.type_index, method.type_index))
            && stable_dispatch_operands(layout, ssa, win64_frame, &call, cancel)?
        {
            Some(render_member_call(owner, method, abi))
        } else {
            None
        };
        recovered.push(VirtualCall {
            call: call.call,
            vptr_load: call.vptr_load,
            slot_load: call.slot_load,
            receiver_argument: call.position,
            object_offset: call.object_offset,
            slot_index,
            nullable_base_cast: call.nullable_base_cast,
            receiver_type: receiver.name.clone(),
            declaring_type: owner.name.clone(),
            method: method.name.clone(),
            declared_table_rva: table.rva,
            declared_target_rva: target_rva,
            member_call,
        });
    }
    Ok(recovered)
}

fn stable_dispatch_operands(
    layout: &flow::Layout<'_>,
    ssa: &flow::Ssa,
    win64_frame: &frame::Analysis,
    call: &frame::ArgumentVirtualCall,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let (Some(load), Some(site)) = (layout.index(call.vptr_load.va), layout.index(call.call.va))
    else {
        return Ok(false);
    };
    if call.slot_load.va < call.vptr_load.va
        || call.slot_load.va > call.call.va
        || !layout.straight(load, site)
        || !layout.has_incoming(site, &[site - 1])
    {
        return Ok(false);
    }
    for (at, instruction) in (load..site).zip(&layout.function.instructions[load..site]) {
        cancel.check()?;
        let effect = liveness::effects(&instruction.operation);
        if effect.control != liveness::Control::Next
            || (effect.writes_memory && !vptr_spill(ssa, win64_frame, at, instruction, load))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn vptr_spill(
    ssa: &flow::Ssa,
    win64_frame: &frame::Analysis,
    at: usize,
    instruction: &crate::ir::Instruction,
    load: usize,
) -> bool {
    let Operation::Move {
        destination:
            Location::Memory {
                address:
                    Address {
                        width: AddressWidth::W64,
                        base: Some(Gpr::Rsp),
                        index: None,
                        ..
                    },
                width: Width::W64,
            },
        source: Value::Read {
            location: Location::Register { register },
        },
        extend: Extend::None,
    } = instruction.operation
    else {
        return false;
    };
    // Conventional Win64 entry arguments are separate from the active local
    // frame. Admit a compiler spill of the exact vptr in that frame, with the
    // slot used only for reads and writes.
    register.part == RegisterPart::Full64
        && ssa.register(at, register.parent) == Some(flow::Definition::Write(load))
        && win64_frame.stack_slots.iter().any(|slot| {
            slot.region == frame::StackRegion::Local
                && slot.width == Some(Width::W64)
                && slot.accesses.iter().any(|access| {
                    access.source == instruction.source && access.kind == frame::AccessKind::Write
                })
                && !win64_frame.stack_slots.iter().any(|other| {
                    other.entry_offset >= slot.entry_offset
                        && other.entry_offset < slot.entry_offset + 8
                        && other
                            .accesses
                            .iter()
                            .any(|access| access.kind == frame::AccessKind::Address)
                })
        })
}

fn render_member_call(
    owner: &Layout,
    method: &IntroducedVirtualMethod,
    abi: &VirtualMethodAbi,
) -> String {
    let const_type = if abi.this_const { "const " } else { "" };
    let volatile_type = if abi.this_volatile { "volatile " } else { "" };
    let receiver = format!(
        "reinterpret_cast<{const_type}{volatile_type}{} *>(rcx)",
        owner.name
    );
    let parameters = abi
        .parameters
        .iter()
        .copied()
        .enumerate()
        .map(|(index, value)| argument_location(index + 1, value))
        .collect::<Vec<_>>()
        .join(", ");
    if let Some(result) = abi.result {
        let result = match result {
            CallValue::Integer(width) => integer_register(Gpr::Rax, width).to_owned(),
            CallValue::Scalar(width) => scalar_lane(0, width),
        };
        format!("{result} = {receiver}->{}({parameters});", method.name)
    } else {
        format!("{receiver}->{}({parameters});", method.name)
    }
}

fn argument_location(index: usize, value: CallValue) -> String {
    let registers = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];
    if let Some(&register) = registers.get(index) {
        return match value {
            CallValue::Integer(width) => integer_register(register, width).to_owned(),
            CallValue::Scalar(width) => scalar_lane(index, width),
        };
    }
    let offset = frame::WIN64_HOME_BYTES as usize + (index - registers.len()) * 8;
    match value {
        CallValue::Integer(width) => format!("mem{}(rsp + {offset:#x})", width.bits()),
        CallValue::Scalar(width) => format!("mem_f{}(rsp + {offset:#x})", width.width().bits()),
    }
}

fn scalar_lane(index: usize, width: ScalarWidth) -> String {
    format!("xmm{index}.f{}", width.width().bits())
}

fn integer_register(parent: Gpr, width: Width) -> &'static str {
    let part = match width {
        Width::W8 => RegisterPart::Low8,
        Width::W16 => RegisterPart::Low16,
        Width::W32 => RegisterPart::Low32,
        Width::W64 => RegisterPart::Full64,
    };
    super::super::register_name(Register { parent, part })
}

pub(in crate::decompile::native) fn recover_resolved_virtual_calls(
    image: Image<'_>,
    layout: &flow::Layout<'_>,
    ssa: &flow::Ssa,
    original: &[disasm::Instruction],
    cancel: Cancellation<'_>,
) -> Result<Vec<ResolvedVirtualCall>, Cancelled> {
    // Most selected functions cannot install an image vptr. Keep the
    // dataflow and RTTI scans behind a cheap test for the three effects.
    let mut address = false;
    let mut store = false;
    let mut call = false;
    for instruction in &layout.function.instructions {
        cancel.check()?;
        match instruction.operation {
            Operation::Address {
                destination,
                address:
                    Address {
                        width: AddressWidth::W64,
                        base: None,
                        index: None,
                        ..
                    },
            } if destination.part == RegisterPart::Full64 => address = true,
            Operation::Move {
                destination:
                    Location::Memory {
                        width: Width::W64, ..
                    },
                source:
                    Value::Read {
                        location: Location::Register { register },
                    },
                extend: Extend::None,
            } if register.part == RegisterPart::Full64 => store = true,
            Operation::Call {
                target: Target::Indirect { .. },
                ..
            } => call = true,
            _ => {}
        }
    }
    if !(address && store && call) {
        return Ok(Vec::new());
    }
    let calls = frame::argument_virtual_calls(layout, None, cancel)?;
    if calls.is_empty() {
        return Ok(Vec::new());
    }
    let writes: BTreeMap<_, _> = frame::argument_address_writes(layout, ssa, false, cancel)?
        .into_iter()
        .filter(|write| rip_relative_address_load(original, write))
        .map(|write| (write.store.va, write))
        .collect();
    if writes.is_empty() {
        return Ok(Vec::new());
    }
    let mut reaching = Vec::new();
    let mut last_effect = None;
    let mut calls = calls.iter().peekable();
    for (index, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        if let Some(call) = calls.next_if(|call| call.call == instruction.source)
            && let Some(effect) = last_effect
            && let Some(write) = writes.get(&layout.va(effect))
            && write.position == call.position
            && write.object_offset == call.object_offset
            && call.vptr_load.va > write.store.va
            && call.vptr_load.va <= call.slot_load.va
            && call.slot_load.va <= call.call.va
            && layout.straight(effect, index)
            && layout.has_incoming(index, &[index - 1])
        {
            reaching.push((call, write));
        }
        let effects = liveness::effects(&instruction.operation);
        if effects.writes_memory || effects.control != liveness::Control::Next {
            last_effect = Some(index);
        }
    }
    if reaching.is_empty() {
        return Ok(Vec::new());
    }
    let Some(loader_owned) = crate::pe::loader_owned_pointer_range(image.0, image.1) else {
        return Ok(Vec::new());
    };
    let tables = metadata::msvc_virtual_tables(image.0, image.1, cancel)?;
    let tables: BTreeMap<_, _> = tables
        .iter()
        .filter(|table| table.constructor_displacement == 0)
        .map(|table| (table.rva, table))
        .collect();
    let mut resolved = Vec::new();
    for (call, write) in reaching {
        cancel.check()?;
        let Some(table_rva) = write
            .address_va
            .checked_sub(image.1.image_base)
            .and_then(|offset| u32::try_from(offset).ok())
        else {
            continue;
        };
        let slot_index = call.slot_offset / POINTER_BYTES;
        let Some(slot) = tables
            .get(&table_rva)
            .and_then(|table| table.slots.get(slot_index as usize))
        else {
            continue;
        };
        let (Some(slot_rva), Some(target_rva)) = (slot.pointer.rva, slot.target.rva) else {
            continue;
        };
        let slot_rva = u64::from(slot_rva);
        if slot_rva < loader_owned.end && loader_owned.start < slot_rva + u64::from(POINTER_BYTES) {
            continue;
        }
        resolved.push(ResolvedVirtualCall {
            call: call.call,
            vptr_load: call.vptr_load,
            slot_load: call.slot_load,
            vptr_store: write.store,
            address_load: write.address_load,
            receiver_argument: call.position,
            object_offset: call.object_offset,
            slot_index,
            table_rva,
            target_rva,
        });
    }
    Ok(resolved)
}

fn declared_method<'a>(
    report: &'a Report,
    call: &frame::ArgumentVirtualCall,
) -> Option<(&'a Layout, &'a Layout, &'a IntroducedVirtualMethod)> {
    let mut arguments = report.arguments.iter().filter(|argument| {
        argument.abi_position == Some(usize::from(call.position)) && argument.by_pointer
    });
    let receiver = &arguments.next()?.layout;
    let offset = u64::from(call.object_offset);
    if arguments.next().is_some()
        || !receiver.complete
        || offset + u64::from(POINTER_BYTES) > receiver.byte_size
        || !receiver.name.split("::").all(identifier)
    {
        return None;
    }
    let owner = if receiver.base_classes.is_empty() && offset == 0 {
        receiver
    } else {
        let mut bases = receiver
            .base_classes
            .iter()
            .filter(|base| base.offset == offset);
        let base = bases.next()?;
        if bases.next().is_some() {
            return None;
        }
        let owner = report.direct_base_layouts.get(&base.type_index)?;
        if owner.name != base.name || !owner.name.split("::").all(identifier) {
            return None;
        }
        owner
    };
    let [pointer] = owner.vtable_pointers.as_slice() else {
        return None;
    };
    if !owner.base_classes.is_empty()
        || pointer.object_offset.unwrap_or(0) != 0
        || call.slot_offset / POINTER_BYTES >= u32::from(pointer.declared_slots)
    {
        return None;
    }
    let mut methods = owner
        .introduced_virtual_methods
        .iter()
        .filter(|method| method.slot_offset == call.slot_offset);
    let method = methods.next()?;
    (methods.next().is_none() && identifier(&method.name)).then_some((receiver, owner, method))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_method_uses_positional_registers_and_caller_stack_offsets() {
        assert_eq!(argument_location(1, CallValue::Integer(Width::W8)), "dl");
        assert_eq!(
            argument_location(2, CallValue::Scalar(ScalarWidth::W64)),
            "xmm2.f64"
        );
        assert_eq!(argument_location(3, CallValue::Integer(Width::W64)), "r9");
        assert_eq!(
            argument_location(4, CallValue::Integer(Width::W16)),
            "mem16(rsp + 0x20)"
        );
        assert_eq!(
            argument_location(5, CallValue::Scalar(ScalarWidth::W32)),
            "mem_f32(rsp + 0x28)"
        );
    }
}
