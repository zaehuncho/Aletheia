//! Evidence derived from the current bounded instruction traversal.

use crate::{disasm::Instruction, pe, win32_api};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    Call,
    Jump,
    Exception,
    Data,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReferenceDetail {
    Import {
        library: String,
        symbol: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prototype: Option<Box<win32_api::Prototype>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        demangled: Option<crate::symbols::DemangledName>,
    },
    RecoveredImport {
        observation: crate::recovered::imports::Observation,
    },
    String {
        encoding: String,
        text: String,
    },
    Bytes {
        bytes: Vec<u8>,
    },
    SwitchCase {
        index: u32,
        entry_rva: u32,
        bytes: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remap: Option<crate::switches::RemapEntry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stack_state: Option<crate::switches::StackSelector>,
    },
    IndirectTarget {
        definitions: Vec<crate::ir::Source>,
        pointer_slots: Vec<crate::indirect::PointerSlot>,
    },
    ExceptionScope {
        role: crate::pe::seh::EdgeKind,
        end_rva: u32,
        record_rva: u32,
        bytes: [u8; 16],
    },
    CppException {
        role: crate::pe::cxx_eh::EdgeKind,
        end_rva: u32,
        state: u32,
        state_record_rva: u32,
        target_record_rva: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CrossReference {
    pub source: u64,
    pub target: u64,
    pub kind: ReferenceKind,
    pub code_target: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<ReferenceDetail>,
}

pub(crate) fn import_slots<'a>(
    bytes: &[u8],
    pe: &pe::PeInfo,
    instructions: impl Iterator<Item = &'a Instruction>,
    additional_slots: impl IntoIterator<Item = u32>,
) -> BTreeMap<u32, (String, String)> {
    let wanted: BTreeSet<_> = instructions
        .filter_map(|instruction| {
            let rva = instruction.data_target?.checked_sub(pe.image_base)?;
            u32::try_from(rva).ok()
        })
        .chain(additional_slots)
        .collect();
    pe::resolve_import_slots(bytes, pe, &wanted)
}

pub(crate) fn collect(
    bytes: &[u8],
    pe: &pe::PeInfo,
    instructions: &[Instruction],
    has_code: impl Fn(u32) -> bool,
) -> Vec<CrossReference> {
    let to_rva = |address: u64| u32::try_from(address.checked_sub(pe.image_base)?).ok();
    let imports: BTreeMap<_, _> = import_slots(bytes, pe, instructions.iter(), [])
        .into_iter()
        .map(|(rva, (library, symbol))| {
            let prototype = win32_api::prototype(pe.machine, &library, &symbol).map(Box::new);
            let demangled = crate::symbols::demangle(&symbol);
            (
                rva,
                ReferenceDetail::Import {
                    library,
                    symbol,
                    prototype,
                    demangled,
                },
            )
        })
        .collect();
    let mut references = Vec::new();
    for instruction in instructions {
        if let Some(target) = instruction.target
            && (instruction.is_direct_near_call || instruction.is_direct_near_jump)
        {
            references.push(CrossReference {
                source: instruction.address,
                target,
                kind: if instruction.is_direct_near_call {
                    ReferenceKind::Call
                } else {
                    ReferenceKind::Jump
                },
                code_target: to_rva(target).is_some_and(&has_code),
                detail: None,
            });
        }
        if let Some(target) = instruction.data_target {
            let detail = to_rva(target).and_then(|rva| {
                if let Some(import) = imports.get(&rva) {
                    return Some(import.clone());
                }
                let (start, end) =
                    pe::rva_range(&pe.sections, pe.size_of_headers, rva, 1, bytes.len())?;
                let data = &bytes[start..end];
                if !has_code(rva)
                    && let Some(string) = string_at(data)
                {
                    return Some(string);
                }
                Some(ReferenceDetail::Bytes {
                    bytes: data[..data.len().min(16)].to_vec(),
                })
            });
            references.push(CrossReference {
                source: instruction.address,
                target,
                kind: ReferenceKind::Data,
                code_target: false,
                detail,
            });
        }
    }
    references
}

fn printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte) || matches!(byte, b'\t' | b'\n' | b'\r')
}

fn string_at(data: &[u8]) -> Option<ReferenceDetail> {
    const LIMIT: usize = 128;
    const MIN_LENGTH: usize = 4;
    let ascii = &data[..data.len().min(LIMIT)];
    if let Some(length) = ascii.iter().position(|&byte| byte == 0)
        && length >= MIN_LENGTH
        && ascii[..length].iter().all(|&byte| printable(byte))
    {
        return Some(ReferenceDetail::String {
            encoding: "ASCII".into(),
            text: String::from_utf8_lossy(&ascii[..length]).into_owned(),
        });
    }
    let wide = data.as_chunks::<2>().0;
    let wide = &wide[..wide.len().min(LIMIT)];
    let length = wide.iter().position(|&word| word == [0, 0])?;
    if length < MIN_LENGTH
        || !wide[..length]
            .iter()
            .all(|[byte, high]| *high == 0 && printable(*byte))
    {
        return None;
    }
    Some(ReferenceDetail::String {
        encoding: "UTF-16LE".into(),
        text: wide[..length]
            .iter()
            .map(|[byte, _]| char::from(*byte))
            .collect(),
    })
}
