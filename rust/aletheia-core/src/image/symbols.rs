//! Symbol and function-start evidence from already mapped portable images.

mod elf;
mod macho;

use super::{Architecture, Error, Format, Image, Segment};
use crate::cancellation::Cancellation;
use serde::Serialize;
use std::collections::BTreeMap;

const MAX_SYMBOLS: usize = 1_000_000;
const MAX_STARTS: usize = 1_000_000;
const MAX_NAME_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Symbol table entries examined, including entries that are filtered out.
    pub max_symbols: usize,
    /// Distinct function starts reported and encoded start deltas examined.
    pub max_function_starts: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_symbols: MAX_SYMBOLS,
            max_function_starts: MAX_STARTS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    ElfSymtab,
    ElfDynsym,
    /// A defined Mach-O symbol in an instruction-bearing section is a hint.
    MachSymtab,
    MachFunctionStarts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub source: Source,
    /// Absolute offset of the record in the original file or universal container.
    pub file_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Symbol<'a> {
    pub va: u64,
    pub size: Option<u64>,
    /// Raw string-table bytes. Empty names and unavailable names are distinct.
    pub name: Option<&'a [u8]>,
    pub section: usize,
    pub executable: bool,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionStart {
    pub va: u64,
    /// One record per source kind. Individual aliases remain in `symbols`.
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct SymbolTable<'a> {
    pub symbols: Vec<Symbol<'a>>,
    pub function_starts: Vec<FunctionStart>,
    pub truncated_symbols: bool,
    pub truncated_function_starts: bool,
    pub warnings: Vec<&'static str>,
}

/// Read metadata from the same snapshot that supplied `image`. For a universal
/// file, both symbol and string lookups are confined to the selected slice.
pub fn read<'a>(
    bytes: &'a [u8],
    image: &Image,
    limits: Limits,
    cancel: Cancellation<'_>,
) -> Result<SymbolTable<'a>, Error> {
    cancel.check()?;
    let slice = image
        .file_span()
        .bytes(bytes)
        .ok_or(Error::Invalid("selected image exceeds the supplied file"))?;
    let mut inventory = Inventory {
        symbols_left: limits.max_symbols.min(MAX_SYMBOLS),
        max_starts: limits.max_function_starts.min(MAX_STARTS),
        table: SymbolTable::default(),
        starts: BTreeMap::new(),
    };
    match image.format() {
        Format::Elf => elf::read(slice, image, &mut inventory, cancel)?,
        Format::MachO => macho::read(slice, image, &mut inventory, cancel)?,
        _ => {
            return Err(Error::Unsupported(
                "symbol reader requires ELF or thin Mach-O metadata",
            ));
        }
    }
    cancel.check()?;
    Ok(inventory.finish())
}

struct Inventory<'a> {
    symbols_left: usize,
    max_starts: usize,
    table: SymbolTable<'a>,
    starts: BTreeMap<u64, Vec<Evidence>>,
}

impl<'a> Inventory<'a> {
    fn take_symbol(&mut self) -> bool {
        if self.symbols_left == 0 {
            self.table.truncated_symbols = true;
            return false;
        }
        self.symbols_left -= 1;
        true
    }

    fn warn(&mut self, warning: &'static str) {
        if !self.table.warnings.contains(&warning) {
            self.table.warnings.push(warning);
        }
    }

    fn name(&mut self, strings: &'a [u8], index: u32) -> Option<&'a [u8]> {
        let name = strings.get(index as usize..).and_then(|tail| {
            let search = &tail[..tail.len().min(MAX_NAME_BYTES + 1)];
            let end = memchr::memchr(0, search)?;
            Some(&search[..end])
        });
        if name.is_none() {
            self.warn("Some symbol names are invalid or exceed the name limit.");
        }
        name
    }

    fn start(&mut self, va: u64, evidence: Evidence) {
        let at_limit = self.starts.len() == self.max_starts;
        match self.starts.entry(va) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let known = entry.get_mut();
                if known.iter().all(|item| item.source != evidence.source) {
                    known.push(evidence);
                }
            }
            std::collections::btree_map::Entry::Vacant(entry) if !at_limit => {
                entry.insert(vec![evidence]);
            }
            std::collections::btree_map::Entry::Vacant(_) => {
                self.table.truncated_function_starts = true;
            }
        }
    }

    fn symbol(&mut self, symbol: Symbol<'a>, seed: bool) {
        if seed {
            self.start(symbol.va, symbol.evidence);
        }
        self.table.symbols.push(symbol);
    }

    fn finish(mut self) -> SymbolTable<'a> {
        if self.table.truncated_symbols {
            self.warn("Symbol table scan reached its entry limit.");
        }
        if self.table.truncated_function_starts {
            self.warn("Function start inventory reached its limit.");
        }
        self.table.function_starts = self
            .starts
            .into_iter()
            .map(|(va, evidence)| FunctionStart { va, evidence })
            .collect();
        self.table
    }
}

fn includes(base: u64, size: u64, va: u64, length: u64) -> bool {
    base.checked_add(size).is_some()
        && va
            .checked_sub(base)
            .and_then(|offset| offset.checked_add(length))
            .is_some_and(|end| end <= size)
}

fn segment_at(image: &Image, va: u64) -> Option<&Segment> {
    let segments = image.segments();
    let next = segments.partition_point(|segment| segment.virtual_address <= va);
    let segment = segments.get(next.checked_sub(1)?)?;
    includes(segment.virtual_address, segment.memory_size, va, 1).then_some(segment)
}

fn file_offset(segment: &Segment, va: u64, length: u64) -> Option<u64> {
    if !includes(segment.backed_address, segment.file.length, va, length) {
        return None;
    }
    segment.file.offset.checked_add(va - segment.backed_address)
}

fn instruction_alignment(image: &Image) -> u64 {
    if image.architecture() == Architecture::Arm64 {
        4
    } else {
        1
    }
}

fn executable_offset(image: &Image, va: u64, declared_size: u64) -> Option<u64> {
    let minimum = instruction_alignment(image);
    if !va.is_multiple_of(minimum) {
        return None;
    }
    let segment = segment_at(image, va).filter(|segment| segment.executable)?;
    file_offset(segment, va, declared_size.max(minimum))
}

fn record_offset(image: &Image, offset: u64, index: usize, size: usize) -> Result<u64, Error> {
    (index as u64)
        .checked_mul(size as u64)
        .and_then(|delta| offset.checked_add(delta))
        .and_then(|relative| image.file_span().offset.checked_add(relative))
        .ok_or(Error::Invalid("symbol evidence offset overflows"))
}
