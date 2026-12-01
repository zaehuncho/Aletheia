//! Win64 C structured-exception scopes for an identified runtime handler.

use super::{PeInfo, X64FunctionTable, resolve_import_slots, rva_range, u32_le, unwind};
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::Instruction;
use iced_x86::{Code, Decoder, DecoderOptions, OpKind, Register};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_SCOPES: usize = 256;
const MAX_THUNK_INSTRUCTIONS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub unwind_rva: u32,
    pub handler_rva: u32,
    pub import: HandlerImport,
    pub table_rva: u32,
    pub file_offset: usize,
    pub scopes: Vec<Scope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandlerImport {
    pub library: String,
    pub symbol: String,
    pub slot_rva: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub record_rva: u32,
    pub bytes: [u8; 16],
    pub action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Except {
        filter_rva: Option<u32>,
        landing_rva: u32,
    },
    Finally {
        funclet_rva: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Filter,
    Landing,
    Cleanup,
}

impl Scope {
    pub(crate) fn edges(&self) -> impl Iterator<Item = (EdgeKind, u32)> {
        let edges = match self.action {
            Action::Except {
                filter_rva,
                landing_rva,
            } => [
                filter_rva.map(|rva| (EdgeKind::Filter, rva)),
                Some((EdgeKind::Landing, landing_rva)),
            ],
            Action::Finally { funclet_rva } => [Some((EdgeKind::Cleanup, funclet_rva)), None],
        };
        edges.into_iter().flatten()
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(
        "Language-specific exception data at handler RVA {0:#x} has no supported runtime import identity."
    )]
    UnknownHandler(u32),
    #[error("Language-specific handler {0}!{1} is unsupported.")]
    UnsupportedHandler(String, String),
    #[error("C SEH scope table at RVA {0:#x} is invalid: {1}.")]
    Invalid(u32, &'static str),
}

pub(crate) fn recover(
    raw: &[u8],
    pe: &PeInfo,
    functions: &X64FunctionTable,
    info: &unwind::Info,
    import: HandlerImport,
    instructions: &[Instruction],
    cancel: Cancellation<'_>,
) -> Result<Option<Table>, Error> {
    let (Some(handler_rva), Some(table_rva)) = (info.handler_rva, info.handler_data_rva) else {
        return Ok(None);
    };
    let invalid = |message| Error::Invalid(table_rva, message);
    if !table_rva.is_multiple_of(4) {
        return Err(invalid("table is unaligned"));
    }
    let (file_offset, backing_end) = readonly_data(raw, pe, table_rva)
        .ok_or_else(|| invalid("table is unaligned, ambiguous, or lacks read-only file backing"))?;
    let count = u32_le(raw, file_offset) as usize;
    if count > MAX_SCOPES {
        return Err(invalid("scope count exceeds the analysis limit"));
    }
    let length = 4 + count * 16;
    let end_rva = table_rva
        .checked_add(length as u32)
        .ok_or_else(|| invalid("RVA overflow"))?;
    if file_offset + length > backing_end
        || functions
            .records
            .iter()
            .any(|record| record.unwind_rva > info.unwind_rva && record.unwind_rva < end_rva)
    {
        return Err(invalid(
            "table crosses its backing or another unwind record",
        ));
    }
    let mut scopes = Vec::with_capacity(count);
    for (index, &bytes) in raw[file_offset + 4..file_offset + length]
        .as_chunks::<16>()
        .0
        .iter()
        .enumerate()
    {
        cancel.check()?;
        let begin = u32_le(&bytes, 0);
        let end = u32_le(&bytes, 4);
        let handler = u32_le(&bytes, 8);
        let landing = u32_le(&bytes, 12);
        if begin >= end
            || begin < info.range.start_rva
            || end > info.range.end_rva
            || boundary(pe, instructions, begin) != Some(Boundary::Start)
            || !boundary(pe, instructions, end)
                .is_some_and(|evidence| end == info.range.end_rva || evidence != Boundary::Unseen)
        {
            return Err(invalid(
                "protected range lacks valid instruction boundaries",
            ));
        }
        let valid_target =
            |rva| boundary(pe, instructions, rva).is_some() && decode_code(raw, pe, rva).is_some();
        let action = if landing == 0 {
            if info.handler_flags & 2 == 0 || !valid_target(handler) {
                return Err(invalid("invalid cleanup funclet or unwind flag"));
            }
            Action::Finally {
                funclet_rva: handler,
            }
        } else {
            if info.handler_flags & 1 == 0
                || !(info.range.start_rva..info.range.end_rva).contains(&landing)
                || (begin..end).contains(&landing)
                || !valid_target(landing)
                || (handler != 1 && !valid_target(handler))
            {
                return Err(invalid("invalid filter, landing pad, or exception flag"));
            }
            Action::Except {
                filter_rva: (handler != 1).then_some(handler),
                landing_rva: landing,
            }
        };
        scopes.push(Scope {
            begin_rva: begin,
            end_rva: end,
            record_rva: table_rva + 4 + (index * 16) as u32,
            bytes,
            action,
        });
    }
    Ok(Some(Table {
        unwind_rva: info.unwind_rva,
        handler_rva,
        import,
        table_rva,
        file_offset,
        scopes,
    }))
}

pub(super) fn readonly_data(raw: &[u8], pe: &PeInfo, rva: u32) -> Option<(usize, usize)> {
    let mut sections = pe
        .sections
        .iter()
        .filter(|section| section.contains_rva(rva));
    let section = sections.next()?;
    if sections.next().is_some() || !section.readable || section.writable || section.executable {
        return None;
    }
    let (start, end) = rva_range(&pe.sections, pe.size_of_headers, rva, 4, raw.len())?;
    let first_overlap = pe
        .sections
        .iter()
        .filter(|other| other.vaddr > rva && other.raw_size.max(other.vsize) > 0)
        .map(|other| start.saturating_add((other.vaddr - rva) as usize))
        .min()
        .unwrap_or(end);
    Some((start, end.min(first_overlap)))
}

#[derive(PartialEq, Eq)]
pub(super) enum Boundary {
    Start,
    End,
    Unseen,
}

pub(super) fn boundary(pe: &PeInfo, instructions: &[Instruction], rva: u32) -> Option<Boundary> {
    let va = pe.image_base.checked_add(u64::from(rva))?;
    let first = instructions.partition_point(|insn| insn.address.saturating_add(15) < va);
    let mut evidence = Boundary::Unseen;
    for insn in instructions[first..]
        .iter()
        .take_while(|insn| insn.address <= va)
    {
        if insn.address == va {
            evidence = Boundary::Start;
        } else if insn.end() > va {
            return None;
        } else if insn.end() == va {
            evidence = Boundary::End;
        }
    }
    Some(evidence)
}

pub(crate) fn decode_code(raw: &[u8], pe: &PeInfo, rva: u32) -> Option<iced_x86::Instruction> {
    let mut sections = pe
        .sections
        .iter()
        .filter(|section| section.contains_rva(rva));
    let section = sections.next()?;
    if rva < pe.size_of_headers
        || rva < section.vaddr
        || !section.executable
        || sections.next().is_some()
    {
        return None;
    }
    let (start, end) = rva_range(&pe.sections, pe.size_of_headers, rva, 1, raw.len())?;
    let va = pe.image_base.checked_add(u64::from(rva))?;
    let decoded = Decoder::with_ip(64, &raw[start..end], va, DecoderOptions::NONE).decode();
    (!decoded.is_invalid()).then_some(decoded)
}

pub(crate) fn handler_import(raw: &[u8], pe: &PeInfo, mut rva: u32) -> Option<HandlerImport> {
    for _ in 0..MAX_THUNK_INSTRUCTIONS {
        let op = decode_code(raw, pe, rva)?;
        rva = match op.code() {
            Code::Jmp_rm64
                if op.op0_kind() == OpKind::Memory
                    && op.memory_base() == Register::RIP
                    && !matches!(op.memory_segment(), Register::FS | Register::GS) =>
            {
                let slot_rva = rva_from_va(pe, op.ip_rel_memory_address())?;
                let (library, symbol) =
                    resolve_import_slots(raw, pe, &BTreeSet::from([slot_rva])).remove(&slot_rva)?;
                return Some(HandlerImport {
                    library,
                    symbol,
                    slot_rva,
                });
            }
            Code::Jmp_rel8_64 | Code::Jmp_rel32_64 => rva_from_va(pe, op.near_branch_target())?,
            Code::Endbr64 => rva_from_va(pe, op.next_ip())?,
            _ => return None,
        };
    }
    None
}

fn rva_from_va(pe: &PeInfo, va: u64) -> Option<u32> {
    u32::try_from(va.checked_sub(pe.image_base)?).ok()
}

pub(crate) fn c_runtime(library: &str) -> bool {
    matches!(
        library.to_ascii_lowercase().as_str(),
        "vcruntime140.dll"
            | "vcruntime140_1.dll"
            | "msvcrt.dll"
            | "ntdll.dll"
            | "ntoskrnl.exe"
            | "ucrtbase.dll"
            | "api-ms-win-crt-private-l1-1-0.dll"
    )
}
