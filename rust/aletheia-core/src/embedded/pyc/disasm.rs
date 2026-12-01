//! A Python 3.12 wordcode listing with offsets into the original `.pyc`.

use super::marshal::{Bytes, MAX_CODE_BYTES};
use crate::{cancellation::Cancellation, image::FileSpan};
use serde::Serialize;
use std::sync::OnceLock;

const TABLE: &str = include_str!("../../../data/pyc/opcodes-3.12.tsv");

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Instruction {
    pub offset: usize,
    pub source: FileSpan,
    pub opcode: u8,
    pub name: &'static str,
    pub arg: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BytecodeBounds,
    UnknownOpcode { offset: usize, opcode: u8 },
    UnexpectedCache { offset: usize },
    TruncatedCache { offset: usize },
    ArgumentPrefix { offset: usize },
    Cancelled,
}

#[derive(Clone, Copy)]
struct Opcode {
    name: &'static str,
    has_arg: bool,
    caches: usize,
}

fn opcodes() -> &'static [Option<Opcode>; 256] {
    static OPCODES: OnceLock<[Option<Opcode>; 256]> = OnceLock::new();
    OPCODES.get_or_init(|| {
        let mut output = [None; 256];
        for row in TABLE.lines().skip(1) {
            let [code, name, argument, cache_count] = row.split('\t').collect::<Vec<_>>()[..]
            else {
                panic!("invalid checked-in CPython opcode table row")
            };
            let code = code.parse::<u8>().expect("opcode must fit in a byte");
            let opcode = Opcode {
                name,
                has_arg: argument == "1",
                caches: cache_count.parse().expect("invalid inline cache count"),
            };
            assert!(output[usize::from(code)].replace(opcode).is_none());
        }
        output
    })
}

pub fn list_312(bytes: &Bytes<'_>, cancel: Cancellation<'_>) -> Result<Vec<Instruction>, Error> {
    let size = bytes.data.len();
    if size > MAX_CODE_BYTES
        || !size.is_multiple_of(2)
        || bytes.source.length != size as u64
        || bytes.source.offset.checked_add(size as u64).is_none()
    {
        return Err(Error::BytecodeBounds);
    }
    cancel.check().map_err(|_| Error::Cancelled)?;
    let mut offset = 0;
    let mut prefixes = 0;
    let mut extended = 0;
    let mut output: Vec<Instruction> = Vec::new();
    let table = opcodes();
    while offset < size {
        if output.len().is_multiple_of(256) {
            cancel.check().map_err(|_| Error::Cancelled)?;
        }
        let opcode = bytes.data[offset];
        let info = table[usize::from(opcode)].ok_or(Error::UnknownOpcode { offset, opcode })?;
        if info.name == "CACHE" {
            return Err(Error::UnexpectedCache { offset });
        }
        if !info.has_arg && prefixes != 0 {
            return Err(Error::ArgumentPrefix { offset });
        }
        let arg = extended | u32::from(bytes.data[offset + 1]);
        if info.name == "EXTENDED_ARG" {
            if prefixes == 3 || offset + 2 == size {
                return Err(Error::ArgumentPrefix { offset });
            }
            extended = arg << 8;
            prefixes += 1;
        } else {
            extended = 0;
            prefixes = 0;
        }
        let next = offset + 2 + info.caches * 2;
        if next > size {
            return Err(Error::TruncatedCache { offset });
        }
        output.push(Instruction {
            offset,
            source: FileSpan {
                offset: bytes.source.offset + offset as u64,
                length: 2,
            },
            opcode,
            name: info.name,
            arg: info.has_arg.then_some(arg as i32),
        });
        offset = next;
    }
    Ok(output)
}
