//! Verify a supported Win64 CRT probe and its caller's unwind allocation.

use super::StackProbe;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Alu, Extend, FlagEffects, Function, Gpr, Location, Operation, Register, RegisterPart, Target,
    Value, Width,
};
use crate::pe::{PeInfo, rva_range, unwind};
use sha2::{Digest, Sha256};

// MSVC 14.44's Win64 __chkstk from the /MD CRT startup library. Its complete,
// position-independent body preserves RAX across a successful return. This
// fingerprint is from the PDB-identified helper in tests/fixtures/boilerplate.c
// linked with MSVC 19.44.35228. The report's heuristic name alone is insufficient.
const MSVC_PROBE_BYTES: usize = 78;
const MSVC_PROBE_SHA256: [u8; 32] = [
    0x24, 0xba, 0x2f, 0x8e, 0x6f, 0x97, 0xe3, 0xf8, 0xde, 0xc9, 0x77, 0x1f, 0x77, 0x5f, 0x11, 0x29,
    0x4b, 0x7d, 0xa4, 0x3b, 0xa0, 0x9e, 0xfa, 0xbb, 0xb1, 0xbd, 0x3c, 0x07, 0x9a, 0xc2, 0x5b, 0x6e,
];

pub(super) fn verify(
    function: &Function,
    info: &unwind::Info,
    raw: &[u8],
    pe: &PeInfo,
    cancel: Cancellation<'_>,
) -> Result<Option<StackProbe>, Cancelled> {
    cancel.check()?;
    let Some(probe) = recipe(function, info, raw, pe) else {
        return Ok(None);
    };
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping
        || !layout.predecessors[0].is_empty()
        || !layout.has_incoming(1, &[0])
        || !layout.has_incoming(2, &[1])
        || !layout.straight(0, 2)
    {
        return Ok(None);
    }
    Ok(Some(probe))
}

fn recipe(function: &Function, info: &unwind::Info, raw: &[u8], pe: &PeInfo) -> Option<StackProbe> {
    let [load, call, adjust, ..] = function.instructions.as_slice() else {
        return None;
    };
    let eax = Location::Register {
        register: Register {
            parent: Gpr::Rax,
            part: RegisterPart::Low32,
        },
    };
    let rax = Location::Register {
        register: Register {
            parent: Gpr::Rax,
            part: RegisterPart::Full64,
        },
    };
    let rsp = Location::Register {
        register: Register {
            parent: Gpr::Rsp,
            part: RegisterPart::Full64,
        },
    };
    let Operation::Move {
        destination,
        source: Value::Immediate {
            bits,
            width: Width::W32,
        },
        extend: Extend::None,
    } = load.operation
    else {
        return None;
    };
    let size = u32::try_from(bits).ok()?;
    if pe.machine != 0x8664
        || load.source.va != function.entry_va
        || load.source.rva != Some(info.range.start_rva)
        || destination != eax
        || !(0x1000..=i32::MAX as u32).contains(&size)
        || !size.is_multiple_of(8)
    {
        return None;
    }
    let Operation::Call {
        target: Target::Direct { va: target_va },
        return_va,
    } = call.operation
    else {
        return None;
    };
    let subtraction = Operation::Update {
        destination: rsp,
        operator: Alu::Subtract,
        source: Value::Read { location: rax },
        flags: FlagEffects::Arithmetic,
    };
    if call.source.va != load.source.next_va()?
        || adjust.source.va != call.source.next_va()?
        || return_va != adjust.source.va
        || adjust.operation != subtraction
    {
        return None;
    }
    let end = adjust.source.next_va()?.checked_sub(function.entry_va)?;
    let end_offset = u8::try_from(end).ok()?;
    if end_offset > info.prologue_size
        || !info.actions.contains(&unwind::Action {
            end_offset,
            operation: unwind::Operation::Allocate { bytes: size },
        })
        || !known_helper(raw, pe, target_va)
    {
        return None;
    }
    Some(StackProbe {
        size,
        load: load.source,
        call: call.source,
        adjustment: adjust.source,
        target_va,
    })
}

fn known_helper(raw: &[u8], pe: &PeInfo, va: u64) -> bool {
    let Some(rva) = va
        .checked_sub(pe.image_base)
        .and_then(|rva| u32::try_from(rva).ok())
    else {
        return false;
    };
    let Some(last) = rva.checked_add(MSVC_PROBE_BYTES as u32 - 1) else {
        return false;
    };
    let mut sections = pe.sections.iter().filter(|section| {
        let end = u64::from(section.vaddr) + u64::from(section.vsize.max(section.raw_size));
        section.vaddr <= last && u64::from(rva) < end
    });
    let Some(section) = sections.next() else {
        return false;
    };
    if sections.next().is_some()
        || !section.executable
        || section.writable
        || !section.contains_rva(rva)
        || !section.contains_rva(last)
    {
        return false;
    }
    let Some((start, _)) = rva_range(
        std::slice::from_ref(section),
        0,
        rva,
        MSVC_PROBE_BYTES,
        raw.len(),
    ) else {
        return false;
    };
    let digest: [u8; 32] = Sha256::digest(&raw[start..start + MSVC_PROBE_BYTES]).into();
    digest == MSVC_PROBE_SHA256
}
