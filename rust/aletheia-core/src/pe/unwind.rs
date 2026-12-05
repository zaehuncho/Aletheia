//! Selected-function, file-backed Win64 unwind evidence.

use super::{PeInfo, X64FunctionRange, X64FunctionTable, rva_range, u16_le, u32_le};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_CHAIN_DEPTH: usize = 32;
const CHAIN_FLAG: u8 = 4;
const EPILOG_OPCODE: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeFunction {
    pub range: X64FunctionRange,
    pub unwind_rva: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    pub range: X64FunctionRange,
    pub unwind_rva: u32,
    pub prologue_size: u8,
    pub frame: Option<FrameRegister>,
    pub handler_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_data_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub handler_flags: u8,
    /// Order from the function entry, including the code offset of each effect.
    pub actions: Vec<Action>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub epilogs: Vec<Epilog>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Epilog {
    /// Offset from the start of the range that owns the v2 unwind record.
    pub start_offset: u32,
    /// Encoded instruction-pointer span. Includes the start of the final
    /// instruction, which can extend past the encoded span.
    pub size: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnwindChain {
    pub primary: Info,
    /// Secondary records in traversal order, beginning with the selected entry.
    pub links: Vec<Info>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameRegister {
    /// The four-bit Win64 unwind register index.
    pub register: u8,
    pub offset_from_rsp: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    /// Offset immediately following the prologue instruction.
    pub end_offset: u8,
    pub operation: Operation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    Push { register: u8 },
    Allocate { bytes: u32 },
    SetFrame,
    SaveInteger { register: u8, frame_offset: u32 },
    SaveVector { register: u8, frame_offset: u32 },
    MachineFrame { error_code: bool },
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Conflicting x64 runtime-function records cover the selected entry.")]
    ConflictingRecords,
    #[error("Unwind metadata at RVA {0:#x} is truncated or not file-backed.")]
    Unbacked(u32),
    #[error("Unwind metadata at RVA {0:#x} is malformed: {1}.")]
    Invalid(u32, &'static str),
    #[error("Unwind metadata at RVA {0:#x} uses unsupported version {1}.")]
    Version(u32, u8),
    #[error("Unwind metadata at RVA {0:#x} is chained.")]
    Chained(u32),
    #[error("unwind.chain_cycle: repeated unwind metadata at RVA {0:#x}.")]
    ChainCycle(u32),
    #[error("unwind.chain_depth: unwind metadata at RVA {0:#x} exceeds {MAX_CHAIN_DEPTH} records.")]
    ChainDepth(u32),
    #[error("unwind.chain_parent: unwind metadata at RVA {0:#x} names an unrecorded parent.")]
    ChainParent(u32),
}

pub(crate) fn for_entry(
    data: &[u8],
    pe: &PeInfo,
    table: &X64FunctionTable,
    entry_rva: u32,
) -> Result<Option<Info>, Error> {
    let Some(record) = select_record(table, entry_rva)? else {
        return Ok(None);
    };
    Ok(Some(for_record(data, pe, record)?))
}

pub(crate) fn for_record(data: &[u8], pe: &PeInfo, record: RuntimeFunction) -> Result<Info, Error> {
    let (info, _) = decode(record_bytes(data, pe, record.unwind_rva)?, record, Mode::V1)?;
    Ok(info)
}

#[allow(dead_code, reason = "T07-M4 wires the extended reader into analysis")]
pub(crate) fn for_entry_chained(
    data: &[u8],
    pe: &PeInfo,
    table: &X64FunctionTable,
    entry_rva: u32,
) -> Result<Option<UnwindChain>, Error> {
    let Some(mut record) = select_record(table, entry_rva)? else {
        return Ok(None);
    };
    let origin = record.unwind_rva;
    let mut visited = BTreeSet::new();
    let mut links = Vec::<Info>::new();
    for _ in 0..MAX_CHAIN_DEPTH {
        let rva = record.unwind_rva;
        if !visited.insert(rva) {
            return Err(Error::ChainCycle(rva));
        }
        let (info, parent) = decode(record_bytes(data, pe, rva)?, record, Mode::Extended)?;
        if links.last().is_some_and(|link| link.frame != info.frame) {
            return Err(Error::Invalid(
                rva,
                "chained frame register differs from its child",
            ));
        }
        let Some(parent) = parent else {
            return Ok(Some(UnwindChain {
                primary: info,
                links,
            }));
        };
        record = select_record(table, parent.range.start_rva)?
            .filter(|record| *record == parent)
            .ok_or(Error::ChainParent(rva))?;
        links.push(info);
    }
    Err(Error::ChainDepth(origin))
}

fn select_record(
    table: &X64FunctionTable,
    entry_rva: u32,
) -> Result<Option<RuntimeFunction>, Error> {
    let index = table
        .records
        .partition_point(|record| record.range.start_rva < entry_rva);
    let Some(record) = table
        .records
        .get(index)
        .filter(|record| record.range.start_rva == entry_rva)
    else {
        return Ok(None);
    };
    if table.records[..index]
        .iter()
        .any(|prior| prior.range.end_rva > entry_rva)
        || table
            .records
            .get(index + 1)
            .is_some_and(|next| next.range.start_rva < record.range.end_rva)
    {
        return Err(Error::ConflictingRecords);
    }
    Ok(Some(*record))
}

fn record_bytes<'a>(data: &'a [u8], pe: &PeInfo, rva: u32) -> Result<&'a [u8], Error> {
    let Some((start, backing_end)) =
        rva_range(&pe.sections, pe.size_of_headers, rva, 4, data.len())
    else {
        return Err(Error::Unbacked(rva));
    };
    let mapped_size = (backing_end - start)
        .min(usize::try_from((1_u64 << 32) - u64::from(rva)).unwrap_or(usize::MAX));
    Ok(&data[start..start + mapped_size])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    V1,
    Extended,
}

fn decode(
    data: &[u8],
    record: RuntimeFunction,
    mode: Mode,
) -> Result<(Info, Option<RuntimeFunction>), Error> {
    let rva = record.unwind_rva;
    let unbacked = || Error::Unbacked(rva);
    let invalid = |text| Error::Invalid(rva, text);
    let &[header, prologue_size, count, frame_byte] =
        data.first_chunk::<4>().ok_or_else(unbacked)?;
    let version = header & 7;
    if version != 1 && !(version == 2 && mode == Mode::Extended) {
        return Err(Error::Version(rva, version));
    }
    let flags = header >> 3;
    let chained = flags & CHAIN_FLAG != 0;
    let handler_flags = flags & 3;
    if flags & !7 != 0 || chained && handler_flags != 0 {
        return Err(invalid("invalid flags"));
    }
    if chained && mode == Mode::V1 {
        return Err(Error::Chained(rva));
    }
    let range_size = record
        .range
        .end_rva
        .checked_sub(record.range.start_rva)
        .ok_or_else(|| invalid("invalid runtime-function range"))?;
    if u32::from(prologue_size) > range_size {
        return Err(invalid("prologue extends past the runtime-function range"));
    }
    let frame = match frame_byte & 15 {
        0 if frame_byte == 0 => None,
        register if is_nonvolatile_integer(register) && register != 4 => Some(FrameRegister {
            register,
            offset_from_rsp: (frame_byte >> 4) * 16,
        }),
        _ => return Err(invalid("invalid frame register or offset")),
    };

    let count = usize::from(count);
    let extent = 4 + count.next_multiple_of(2) * 2;
    let trailer_size = if chained {
        12
    } else if handler_flags != 0 {
        4
    } else {
        0
    };
    let data = data.get(..extent + trailer_size).ok_or_else(unbacked)?;
    let parent = chained.then(|| RuntimeFunction {
        range: X64FunctionRange {
            start_rva: u32_le(data, extent),
            end_rva: u32_le(data, extent + 4),
        },
        unwind_rva: u32_le(data, extent + 8),
    });
    let handler_rva = (handler_flags != 0).then(|| u32_le(data, extent));
    let handler_data_rva = if handler_rva.is_some() {
        Some(rva.checked_add((extent + 4) as u32).ok_or_else(unbacked)?)
    } else {
        None
    };
    let mut codes = data[4..4 + count * 2].as_chunks::<2>().0;
    let epilogs = if version == 2 {
        decode_epilogs(&mut codes, range_size, prologue_size).map_err(invalid)?
    } else {
        Vec::new()
    };
    let mut actions = Vec::with_capacity(count);
    let mut previous = prologue_size;
    let mut frame_setup = false;
    while let Some((&[end_offset, descriptor], tail)) = codes.split_first() {
        codes = tail;
        let info = descriptor >> 4;
        let opcode = descriptor & 15;
        // A secondary range can inherit register saves already in effect
        // when execution reaches its first byte.
        let established_save = chained && matches!(opcode, 4 | 5 | 8 | 9);
        if end_offset > previous || (end_offset == 0 && opcode != 10 && !established_save) {
            return Err(invalid("invalid prologue action offsets"));
        }
        previous = end_offset;
        let short = |tail: &mut &[[u8; 2]], scale: u32| {
            take_slots::<1>(tail)
                .map(|[bytes]| u32::from(u16_le(&bytes, 0)) * scale)
                .ok_or_else(unbacked)
        };
        let long = |tail: &mut &[[u8; 2]], alignment| {
            let [lower, upper] = take_slots::<2>(tail).ok_or_else(unbacked)?;
            let value = u32::from(u16_le(&lower, 0)) | (u32::from(u16_le(&upper, 0)) << 16);
            if value % alignment != 0 {
                return Err(invalid("unwind slot alignment"));
            }
            Ok(value)
        };
        let operation = match opcode {
            0 if is_nonvolatile_integer(info) => Operation::Push { register: info },
            1 if info == 0 => Operation::Allocate {
                bytes: short(&mut codes, 8)?,
            },
            1 if info == 1 => Operation::Allocate {
                bytes: long(&mut codes, 8)?,
            },
            2 => Operation::Allocate {
                bytes: u32::from(info) * 8 + 8,
            },
            // MASM's v1 .SETFRAME can repeat the header's register in OpInfo.
            3 if !frame_setup
                && frame
                    .is_some_and(|base| info == 0 || (version == 1 && info == base.register)) =>
            {
                frame_setup = true;
                Operation::SetFrame
            }
            4 | 5 if is_nonvolatile_integer(info) => Operation::SaveInteger {
                register: info,
                frame_offset: if opcode == 4 {
                    short(&mut codes, 8)?
                } else {
                    long(&mut codes, 8)?
                },
            },
            8 | 9 if info >= 6 => Operation::SaveVector {
                register: info,
                frame_offset: if opcode == 8 {
                    short(&mut codes, 16)?
                } else {
                    long(&mut codes, 16)?
                },
            },
            10 if info <= 1 => Operation::MachineFrame {
                error_code: info == 1,
            },
            _ if version == 1 => return Err(invalid("unsupported or invalid v1 unwind operation")),
            _ => return Err(invalid("unsupported or invalid v2 unwind operation")),
        };
        if operation == (Operation::Allocate { bytes: 0 }) {
            return Err(invalid("zero stack allocation"));
        }
        actions.push(Action {
            end_offset,
            operation,
        });
    }
    if !chained && frame.is_some() != frame_setup {
        return Err(invalid("missing frame-register setup"));
    }
    actions.reverse();
    Ok((
        Info {
            range: record.range,
            unwind_rva: rva,
            prologue_size,
            frame,
            handler_rva,
            handler_data_rva,
            handler_flags,
            actions,
            epilogs,
        },
        parent,
    ))
}

fn decode_epilogs(
    codes: &mut &[[u8; 2]],
    range_size: u32,
    prologue_size: u8,
) -> Result<Vec<Epilog>, &'static str> {
    let mut epilogs = Vec::new();
    let Some((&[size, opcode], rest)) = codes.split_first() else {
        return Ok(epilogs);
    };
    if opcode & 15 != EPILOG_OPCODE {
        return Ok(epilogs);
    }
    let implicit_last = opcode >> 4 == 1;
    if size == 0 || opcode >> 4 > 1 {
        return Err("invalid v2 epilog size or flags");
    }
    *codes = rest;
    let mut add = |offset_from_end: u32| -> Result<(), &'static str> {
        let start_offset = range_size
            .checked_sub(offset_from_end)
            .filter(|&offset| offset >= u32::from(prologue_size))
            .filter(|_| offset_from_end >= u32::from(size))
            .ok_or("v2 epilog falls outside its runtime-function body")?;
        epilogs.push(Epilog { start_offset, size });
        Ok(())
    };
    if implicit_last {
        add(u32::from(size))?;
    }
    // The leading descriptor supplies a shared size. Following opcode-six
    // slots encode 12-bit distances from the function end, with zero padding.
    while let Some((&[low, descriptor], rest)) = codes.split_first() {
        if descriptor & 15 != EPILOG_OPCODE {
            break;
        }
        *codes = rest;
        let offset = u32::from(low) | (u32::from(descriptor >> 4) << 8);
        if offset == 0 {
            break;
        }
        add(offset)?;
    }
    if epilogs.is_empty() {
        return Err("v2 epilog descriptor has no recorded start");
    }
    epilogs.sort_unstable_by_key(|epilog| epilog.start_offset);
    if epilogs
        .windows(2)
        .any(|pair| pair[1].start_offset - pair[0].start_offset < u32::from(size))
    {
        return Err("overlapping v2 epilog spans");
    }
    Ok(epilogs)
}

fn is_zero(value: &u8) -> bool {
    *value == 0
}

fn take_slots<const N: usize>(codes: &mut &[[u8; 2]]) -> Option<[[u8; 2]; N]> {
    let (head, tail) = codes.split_first_chunk::<N>()?;
    *codes = tail;
    Some(*head)
}

fn is_nonvolatile_integer(index: u8) -> bool {
    matches!(index, 3..=7 | 12..=15)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: RuntimeFunction = RuntimeFunction {
        range: X64FunctionRange {
            start_rva: 0x1000,
            end_rva: 0x1100,
        },
        unwind_rva: 0x3000,
    };

    #[test]
    fn multi_slot_unwind_operations_use_their_full_declared_width() {
        let bytes = [
            1, 16, 6, 0, 16, 0xf5, 0x18, 0, 8, 0, // save r15 at fixed base+0x80018
            7, 0x11, 0, 0, 8, 0, // allocate 0x80000
        ];
        let (info, parent) = decode(&bytes, RECORD, Mode::V1).unwrap();
        assert!(parent.is_none());
        assert_eq!(
            info.actions,
            [
                Action {
                    end_offset: 7,
                    operation: Operation::Allocate { bytes: 0x80000 }
                },
                Action {
                    end_offset: 16,
                    operation: Operation::SaveInteger {
                        register: 15,
                        frame_offset: 0x80018
                    }
                },
            ]
        );
        for end in 0..bytes.len() {
            assert!(matches!(
                decode(&bytes[..end], RECORD, Mode::V1),
                Err(Error::Unbacked(0x3000))
            ));
        }
        assert!(matches!(
            decode(&[2, 0, 0, 0], RECORD, Mode::V1),
            Err(Error::Version(0x3000, 2))
        ));
        assert!(matches!(
            decode(&[0x21, 0, 0, 0], RECORD, Mode::V1),
            Err(Error::Chained(0x3000))
        ));
    }

    #[test]
    fn v1_setframe_accepts_the_register_repeated_by_masm() {
        // ml64 14.44: push rbx; push rbp; sub rsp, 32; lea rbp, [rsp+16].
        let mut bytes = [1, 11, 4, 0x15, 11, 0x53, 6, 0x32, 2, 0x50, 1, 0x30];
        let (masm, _) = decode(&bytes, RECORD, Mode::V1).unwrap();
        assert_eq!(
            masm.frame,
            Some(FrameRegister {
                register: 5,
                offset_from_rsp: 16
            })
        );
        assert_eq!(masm.actions.last().unwrap().operation, Operation::SetFrame);
        bytes[5] = 0x03;
        assert_eq!(decode(&bytes, RECORD, Mode::V1).unwrap().0, masm);
        bytes[5] = 0x63;
        assert!(matches!(
            decode(&bytes, RECORD, Mode::V1),
            Err(Error::Invalid(0x3000, _))
        ));
    }

    fn synthetic_table(count: u32) -> (Vec<u8>, PeInfo, X64FunctionTable) {
        let records = (0..count)
            .map(|index| RuntimeFunction {
                range: X64FunctionRange {
                    start_rva: 0x1000 + index * 0x100,
                    end_rva: 0x1100 + index * 0x100,
                },
                unwind_rva: 0x100 + index * 0x20,
            })
            .collect();
        let mut pe = PeInfo::err("synthetic unwind backing");
        pe.size_of_headers = 0x100 + count * 0x20;
        let mut data = vec![0; pe.size_of_headers as usize];
        let table = X64FunctionTable {
            records,
            ..Default::default()
        };
        for pair in table.records.windows(2) {
            write_link(&mut data, pair[0], pair[1]);
        }
        let primary = table.records.last().unwrap().unwind_rva as usize;
        data[primary..primary + 8].copy_from_slice(&[1, 4, 1, 0, 4, 0x32, 0, 0]);
        (data, pe, table)
    }

    fn write_link(data: &mut [u8], child: RuntimeFunction, parent: RuntimeFunction) {
        let start = child.unwind_rva as usize;
        // SAVE_NONVOL_FAR occupies three slots and needs padding before the triple.
        data[start..start + 12].copy_from_slice(&[0x21, 5, 3, 0, 5, 0x35, 16, 0, 0, 0, 0, 0]);
        let (fields, _) = data[start + 12..start + 24].as_chunks_mut::<4>();
        for (destination, value) in fields.iter_mut().zip([
            parent.range.start_rva,
            parent.range.end_rva,
            parent.unwind_rva,
        ]) {
            destination.copy_from_slice(&value.to_le_bytes());
        }
    }

    #[test]
    fn resolves_two_links_to_the_primary_record() {
        let (data, pe, table) = synthetic_table(3);
        let chain = for_entry_chained(&data, &pe, &table, 0x1000)
            .unwrap()
            .unwrap();
        assert_eq!(chain.primary.range, table.records[2].range);
        assert_eq!(
            chain.primary.actions[0].operation,
            Operation::Allocate { bytes: 32 }
        );
        assert_eq!(
            chain
                .links
                .iter()
                .map(|info| info.range.start_rva)
                .collect::<Vec<_>>(),
            [0x1000, 0x1100]
        );
        assert!(
            chain
                .links
                .iter()
                .all(|info| info.handler_rva.is_none() && info.handler_flags == 0)
        );
        assert!(matches!(
            for_entry(&data, &pe, &table, 0x1000),
            Err(Error::Chained(0x100))
        ));
        assert!(
            for_entry_chained(&data, &pe, &table, 0x1001)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_chained_range_can_start_with_an_established_register_save() {
        let (mut data, pe, table) = synthetic_table(2);
        data[0x101] = 0; // No local prologue.
        data[0x104] = 0; // RBX was saved before entering this fragment.
        let chain = for_entry_chained(&data, &pe, &table, 0x1000)
            .unwrap()
            .unwrap();
        assert_eq!(
            chain.links[0].actions,
            [Action {
                end_offset: 0,
                operation: Operation::SaveInteger {
                    register: 3,
                    frame_offset: 16,
                },
            }]
        );
        data[0x100] = 1;
        assert!(matches!(
            for_entry(&data, &pe, &table, 0x1000),
            Err(Error::Invalid(0x100, "invalid prologue action offsets"))
        ));
        data[0x100] = 0x21;
        data[0x105] = 0x30; // A PUSH is not a save inherited at the range start.
        assert!(matches!(
            for_entry_chained(&data, &pe, &table, 0x1000),
            Err(Error::Invalid(0x100, "invalid prologue action offsets"))
        ));
    }

    #[test]
    fn bounds_cycles_depth_and_exact_record_membership() {
        let (mut data, pe, table) = synthetic_table(3);
        write_link(&mut data, table.records[2], table.records[0]);
        assert!(matches!(
            for_entry_chained(&data, &pe, &table, 0x1000),
            Err(Error::ChainCycle(0x100))
        ));
        write_link(&mut data, table.records[0], table.records[0]);
        assert!(matches!(
            for_entry_chained(&data, &pe, &table, 0x1000),
            Err(Error::ChainCycle(0x100))
        ));
        let altered = RuntimeFunction {
            unwind_rva: 0x10c,
            ..table.records[1]
        };
        write_link(&mut data, table.records[0], altered);
        assert!(matches!(
            for_entry_chained(&data, &pe, &table, 0x1000),
            Err(Error::ChainParent(0x100))
        ));

        let (data, pe, table) = synthetic_table(MAX_CHAIN_DEPTH as u32);
        let chain = for_entry_chained(&data, &pe, &table, 0x1000)
            .unwrap()
            .unwrap();
        assert_eq!(chain.links.len(), MAX_CHAIN_DEPTH - 1);
        let (data, pe, table) = synthetic_table(MAX_CHAIN_DEPTH as u32 + 1);
        assert!(matches!(
            for_entry_chained(&data, &pe, &table, 0x1000),
            Err(Error::ChainDepth(0x100))
        ));
    }

    #[test]
    fn rejects_each_truncation_of_a_chained_runtime_function() {
        let (data, pe, table) = synthetic_table(2);
        for bytes in 0..12 {
            assert!(
                matches!(
                    for_entry_chained(&data[..0x10c + bytes], &pe, &table, 0x1000),
                    Err(Error::Unbacked(0x100))
                ),
                "trailer bytes: {bytes}"
            );
        }
    }

    #[test]
    fn v2_epilogs_decode_separately_from_prologue_slots() {
        let bytes = [
            2, 4, 5, 0, // five slots with two padding positions of different kinds
            5, 0x16, // span 5, final epilog at end of range
            0x30, 0x06, // earlier epilog 0x30 bytes from range end
            0x50, 0x06, // earlier epilog 0x50 bytes from range end
            0, 0x06, // epilog padding slot included in CountOfCodes
            4, 0x32, // prologue allocation
            0, 0, // outer slot alignment, excluded from CountOfCodes
        ];
        let (info, _) = decode(&bytes, RECORD, Mode::Extended).unwrap();
        assert_eq!(
            info.epilogs,
            [
                Epilog {
                    start_offset: 0xb0,
                    size: 5
                },
                Epilog {
                    start_offset: 0xd0,
                    size: 5
                },
                Epilog {
                    start_offset: 0xfb,
                    size: 5
                }
            ]
        );
        assert_eq!(
            info.actions,
            [Action {
                end_offset: 4,
                operation: Operation::Allocate { bytes: 32 }
            }]
        );
        assert!(matches!(
            decode(&bytes, RECORD, Mode::V1),
            Err(Error::Version(0x3000, 2))
        ));
        let (info, _) = decode(&[2, 0, 2, 0, 6, 0x06, 0x10, 0x06], RECORD, Mode::Extended).unwrap();
        assert_eq!(
            info.epilogs,
            [Epilog {
                start_offset: 0xf0,
                size: 6
            }]
        );
        for end in 0..bytes.len() {
            assert!(matches!(
                decode(&bytes[..end], RECORD, Mode::Extended),
                Err(Error::Unbacked(0x3000))
            ));
        }
        assert!(matches!(
            decode(&[2, 0, 1, 0, 6, 0x06, 0, 0], RECORD, Mode::Extended),
            Err(Error::Invalid(0x3000, _))
        ));
        assert!(matches!(
            decode(&[2, 0, 2, 0, 6, 0x06, 0x10, 0x16], RECORD, Mode::Extended),
            Err(Error::Invalid(0x3000, _))
        ));
    }

    #[test]
    fn v1_frame_json_keeps_its_previous_shape() {
        use crate::ir::frame::UnwindReport;
        let (data, pe, table) = synthetic_table(1);
        let info = for_entry(&data, &pe, &table, 0x1000).unwrap().unwrap();
        let report = UnwindReport::Matched { info };
        let expected = serde_json::json!({
            "status": "matched", "info": {
                "range": {"start_rva": 0x1000, "end_rva": 0x1100},
                "unwind_rva": 0x100, "prologue_size": 4, "frame": null, "handler_rva": null,
                "actions": [{"end_offset": 4, "operation": {"kind": "allocate", "bytes": 32}}]
            }
        });
        assert_eq!(serde_json::to_value(&report).unwrap(), expected);
        assert_eq!(
            serde_json::from_value::<UnwindReport>(expected).unwrap(),
            report
        );
    }
}
