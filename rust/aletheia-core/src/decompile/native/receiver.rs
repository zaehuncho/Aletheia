//! Corroborate fields and vtable writes of an unadjusted Win64 C++ receiver.

mod virtual_calls;

use std::collections::BTreeMap;
pub(super) use virtual_calls::{recover_resolved_virtual_calls, recover_virtual_calls};

use crate::cancellation::{Cancellation, Cancelled};
use crate::debug_types::{Layout, Report};
use crate::decompile::{VtableWrite, render::c::image::Image};
use crate::disasm;
use crate::ir::{Gpr, RegisterPart, Width, flow, frame};
use crate::pe::metadata;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register};

pub(super) struct Receiver {
    pub(super) declaration: String,
    fields: BTreeMap<(u32, u32), String>,
}

impl Receiver {
    pub(super) fn recover(
        report: &Report,
        frame: &frame::Analysis,
        proved_destructor_prefix: bool,
    ) -> Option<Self> {
        let lifetime_member = report.constructor.is_some() || report.destructor;
        if (frame.partial && !proved_destructor_prefix)
            || !frame.arguments.iter().any(|argument| {
                argument.position == 1
                    && argument.register == Gpr::Rcx
                    && argument.uses.iter().any(|usage| {
                        usage.part == RegisterPart::Full64
                            && usage.incoming == frame::IncomingBits::All
                    })
            })
        {
            return None;
        }
        let mut argument = report
            .arguments
            .iter()
            .find(|argument| {
                argument.position == 0
                    && argument.abi_position == Some(1)
                    && argument.by_pointer
                    && (argument.layout.complete || lifetime_member)
                    && matches!(argument.layout.kind, "class" | "struct")
            })?
            .clone();
        if !argument.layout.name.split("::").all(identifier) {
            return None;
        }
        let declaration = format!("{} {} *", argument.layout.kind, argument.layout.name);
        if frame.partial {
            return Some(Self {
                declaration,
                fields: BTreeMap::new(),
            });
        }
        argument.corroborate(frame);
        let mut name_counts = BTreeMap::new();
        for field in &argument.layout.fields {
            *name_counts.entry(field.name.as_str()).or_insert(0) += 1;
        }
        let mut fields = BTreeMap::new();
        for field in &argument.layout.fields {
            if field.array.is_some()
                || field.bitfield.is_some()
                || field.embedded.is_some()
                || !identifier(&field.name)
                || name_counts[field.name.as_str()] != 1
            {
                continue;
            }
            let Some(access) = field.observed_accesses.first() else {
                continue;
            };
            if u64::from(access.offset) == field.offset
                && Some(u64::from(access.width.bits() / 8)) == field.byte_size
            {
                fields.insert((access.offset, access.width.bits()), field.name.clone());
            }
        }
        (lifetime_member || !fields.is_empty()).then_some(Self {
            declaration,
            fields,
        })
    }

    pub(super) fn field(&self, offset: u32, width: Width) -> Option<&str> {
        self.fields.get(&(offset, width.bits())).map(String::as_str)
    }
}

pub(super) fn lifetime_vtable_writes(
    report: &Report,
    image: Image<'_>,
    layout: &flow::Layout<'_>,
    ssa: &flow::Ssa,
    (original, partial_frame): (&[disasm::Instruction], bool),
    cancel: Cancellation<'_>,
) -> Result<Vec<VtableWrite>, Cancelled> {
    if (partial_frame || report.constructor.is_none()) && !report.destructor {
        return Ok(Vec::new());
    }
    let Some(class) = report
        .arguments
        .iter()
        .find(|argument| argument.position == 0 && argument.abi_position == Some(1))
        .map(|argument| &argument.layout)
    else {
        return Ok(Vec::new());
    };
    let writes = frame::argument_address_writes(layout, ssa, partial_frame, cancel)?;
    if writes.is_empty() {
        return Ok(Vec::new());
    }
    let tables = metadata::msvc_virtual_tables(image.0, image.1, cancel)?;
    let descriptor = rtti_descriptor(class);
    let tables: BTreeMap<_, _> = tables
        .iter()
        .filter(|table| {
            table.constructor_displacement == 0
                && table.bases.first().is_some_and(|base| {
                    base.ty
                        .demangled
                        .as_ref()
                        .is_some_and(|ty| ty.display == descriptor)
                })
        })
        .map(|table| (table.rva, table))
        .collect();
    let mut recovered = Vec::new();
    for write in writes.into_iter().filter(|write| write.position == 1) {
        cancel.check()?;
        let Some(rva) = write
            .address_va
            .checked_sub(image.1.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
        else {
            continue;
        };
        let Some(table) = tables.get(&rva) else {
            continue;
        };
        let Some(locator_rva) = table.locator.rva else {
            continue;
        };
        if write.object_offset != table.object_offset
            || u64::from(write.object_offset) + 8 > class.byte_size
            || !rip_relative_address_load(original, &write)
        {
            continue;
        }
        recovered.push(VtableWrite {
            store: write.store,
            address_load: write.address_load,
            class_name: class.name.clone(),
            object_offset: write.object_offset,
            table_rva: table.rva,
            locator_rva,
        });
    }
    Ok(recovered)
}

fn rip_relative_address_load(
    original: &[disasm::Instruction],
    write: &frame::ArgumentAddressWrite,
) -> bool {
    let Ok(at) = original.binary_search_by_key(&write.address_load.va, |insn| insn.address) else {
        return false;
    };
    let instruction = &original[at];
    if instruction.size != write.address_load.byte_len
        || instruction.data_target != Some(write.address_va)
    {
        return false;
    }
    let mut decoder = Decoder::with_ip(
        64,
        &instruction.bytes,
        instruction.address,
        DecoderOptions::NONE,
    );
    let lea = decoder.decode();
    lea.mnemonic() == Mnemonic::Lea
        && lea.memory_base() == Register::RIP
        && lea.ip_rel_memory_address() == write.address_va
        && lea.len() == instruction.bytes.len()
}

fn rtti_descriptor(class: &Layout) -> String {
    format!("{} {} `RTTI Type Descriptor Name'", class.kind, class.name)
}

fn identifier(name: &str) -> bool {
    !name.is_empty() && name != "this" && super::super::present::identifier(name) == name
}
