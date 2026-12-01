//! Resolve declared IAT slots using only bytes in the captured mappings.
//!
//! Export names that share one target RVA are one export: the primary name is
//! catalog-known first, then `Nt` over `Zw`, then the lowest ordinal's, and the
//! rest are `aliases`. Entry sets with no name at all stay ambiguous unless
//! there is only one.
//!
//! Forwarders. The primary name of a forwarded import is the declared one
//! (`KERNEL32.dll!HeapAlloc`, with the final target in `forwarded_from`). A
//! capture does not yet hold declared names (T02-M9 adds the lookup table), so
//! the slot's import run stands in for its declared module: the consecutive
//! non-null slots around it, which in a PE IAT are one import descriptor. An
//! exact export that forwarder strings in the captured export directories
//! reach within [`MAX_FORWARD_DEPTH`] hops is renamed to the forwarding export
//! whose module more of the run's other slots resolve into directly (with no
//! forwarder reaching them) than the target's own module or any other
//! forwarding module, and only when that module holds one such export. Without
//! such a majority, including when the run gives no evidence at all, the slot
//! keeps the target's own name: a direct import of `ntdll!RtlAllocateHeap`
//! stays itself, and `KERNEL32` and `KERNELBASE`, which both forward `HeapAlloc`
//! to it on current Windows, are told apart by the rest of the run. A forwarder
//! that repeats a name already met on the walk (a cycle) leaves the target as
//! it is. Forwarder strings name modules by file stem only, so two captured
//! images with one stem (a duplicate load) share forwarders; that usually
//! leaves the target unmapped.
//!
//! Memory. Every distinct target's reach is held until all slots are named,
//! so only what the rename needs is kept: per forwarding module, its one path
//! to the target, or a marker when it has several. The entries kept across
//! all targets (one per forwarding module plus one per kept path node) share
//! one budget, [`MAX_REACH_ENTRIES`]. A target whose reach does not fit keeps
//! its own name, and its slots carry [`ForwarderDiagnostic::ReachBudget`].

use super::{Error, MAX_IMPORTS, Machine, Mapping};
use crate::cancellation::Cancellation;
use crate::pe::metadata::Span;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

pub(crate) const MAX_MODULES: usize = 128;
const MAX_MODULE_EXPORTS: u32 = 32_768;
const MAX_EXPORT_RECORDS: u32 = 262_144;
const MAX_NAME_BYTES: usize = 256;
/// Total name and forwarder-string bytes kept across one reconstruction.
const MAX_EXPORT_TEXT_BYTES: usize = 8 << 20;
/// Forwarder hops followed back from a captured target.
pub const MAX_FORWARD_DEPTH: usize = 4;
/// Names and `#ordinal` keys examined per target while walking forwarders back.
const MAX_FORWARD_KEYS: usize = 4096;
/// Reach entries kept across all targets of one reconstruction: one per
/// forwarding module that reaches a target, plus one per node of the single
/// path kept for it (see the module documentation). About 3 MiB at most.
pub const MAX_REACH_ENTRIES: usize = 1 << 16;
/// Aliases kept per observation; further same-RVA names are dropped.
const MAX_ALIASES: usize = 32;
/// Same-RVA names checked against the prototype catalogs, in ordinal order.
const MAX_CATALOG_QUERIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reconstruction {
    pub slot_ranges: Vec<SlotRange>,
    pub modules: Vec<Module>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotRange {
    pub start_va: u64,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub name: String,
    pub base_va: u64,
    pub image_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    MissingSlotBytes,
    Null,
    OutsideReportedModules,
    ExportEvidenceUnavailable,
    NoExactExport,
    AmbiguousExport,
    ExactExport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub slot_va: u64,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointer_bytes: Vec<u8>,
    /// Hex keeps all observed pointer bits exact on JavaScript clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_address_entry: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slot_source: Vec<Span>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_entry_source: Vec<Span>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_name_source: Vec<Span>,
    /// Other names and nameless `#ordinal` entries of the same exported code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// When `module!symbol` is a forwarder, the `(module, symbol)` hops it forwards
    /// through, ending at the export that holds the observed target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarded_from: Vec<(String, String)>,
    /// Why forwarders reaching the exact target were not compared, when a
    /// limit stopped that; the slot then keeps the target's own name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder_diagnostic: Option<ForwarderDiagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ForwarderDiagnostic {
    /// The reach entries already kept for other targets left no room for
    /// this target's within `limit` ([`MAX_REACH_ENTRIES`]).
    ReachBudget { limit: usize },
}

impl Machine {
    fn pointer_bytes(self) -> u64 {
        match self {
            Self::X86 => 4,
            Self::X64 => 8,
        }
    }
}

impl Reconstruction {
    pub(super) fn validate(
        &self,
        machine: Machine,
        va_limit: u64,
        mappings: &[Range<u64>],
    ) -> Result<(), Error> {
        if self.modules.len() > MAX_MODULES || self.slot_ranges.len() > MAX_IMPORTS {
            return Err(Error::Invalid(
                "too many import slot ranges or captured modules",
            ));
        }
        let mut count = 0u64;
        let mut slots = Vec::new();
        for range in &self.slot_ranges {
            count += u64::from(range.count);
            let end = range
                .start_va
                .checked_add(u64::from(range.count) * machine.pointer_bytes());
            let Some(end) = end.filter(|&end| end > range.start_va && end <= va_limit) else {
                return Err(Error::Invalid("invalid import slot range"));
            };
            // A declared range may cross adjacent memory mappings, including uncaptured pages.
            let mut covered_end = range.start_va;
            for mapping in mappings {
                if mapping.start > covered_end {
                    break;
                }
                covered_end = covered_end.max(mapping.end);
                if covered_end >= end {
                    break;
                }
            }
            if count > MAX_IMPORTS as u64 || covered_end < end {
                return Err(Error::Invalid(
                    "import slot ranges exceed their budget or declared mappings",
                ));
            }
            slots.push(range.start_va..end);
        }
        let mut modules = Vec::new();
        for module in &self.modules {
            let end = module.base_va.checked_add(u64::from(module.image_size));
            let Some(end) = end.filter(|&end| end > module.base_va && end <= va_limit) else {
                return Err(Error::Invalid("invalid captured module range"));
            };
            if !super::clean_text(&module.name) {
                return Err(Error::Invalid("invalid captured module name"));
            }
            modules.push(module.base_va..end);
        }
        for ranges in [&mut slots, &mut modules] {
            ranges.sort_unstable_by_key(|range| range.start);
            if ranges.windows(2).any(|pair| pair[0].end > pair[1].start) {
                return Err(Error::Invalid(
                    "overlapping import slot ranges or captured modules",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn observe(
        &self,
        machine: Machine,
        mappings: &[Mapping],
        payload: &[u8],
        payload_file_offset: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Vec<Observation>, Error> {
        self.observe_within(
            machine,
            mappings,
            payload,
            payload_file_offset,
            MAX_REACH_ENTRIES,
            cancel,
        )
    }

    /// [`Self::observe`] with `reach_entries` in place of [`MAX_REACH_ENTRIES`].
    fn observe_within(
        &self,
        machine: Machine,
        mappings: &[Mapping],
        payload: &[u8],
        payload_file_offset: usize,
        reach_entries: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Vec<Observation>, Error> {
        let memory = Memory::new(mappings, payload, payload_file_offset);
        let mut observations = Vec::new();
        // The import run of each observation: a null or unread slot ends one,
        // as does the end of a slot range.
        let mut runs = Vec::new();
        let mut run = 0usize;
        // Group exact candidate RVAs by module so each export table is read once.
        let mut targets: Vec<BTreeMap<_, Vec<usize>>> = vec![BTreeMap::new(); self.modules.len()];
        for range in &self.slot_ranges {
            run += 1;
            for i in 0..range.count {
                cancel.check()?;
                let slot_va = range.start_va + u64::from(i) * machine.pointer_bytes();
                let mut item = Observation {
                    slot_va,
                    status: Status::MissingSlotBytes,
                    pointer_bytes: Vec::new(),
                    observed_target: None,
                    module: None,
                    symbol: None,
                    ordinal: None,
                    export_address_entry: None,
                    slot_source: Vec::new(),
                    export_entry_source: Vec::new(),
                    export_name_source: Vec::new(),
                    aliases: Vec::new(),
                    forwarded_from: Vec::new(),
                    forwarder_diagnostic: None,
                };
                let value = match machine {
                    Machine::X86 => memory
                        .read::<4>(slot_va)
                        .map(|bytes| (u64::from(u32::from_le_bytes(bytes)), bytes.to_vec())),
                    Machine::X64 => memory
                        .read::<8>(slot_va)
                        .map(|bytes| (u64::from_le_bytes(bytes), bytes.to_vec())),
                };
                if let Some((target, bytes)) = value {
                    item.slot_source = memory.file_parts(slot_va, bytes.len());
                    item.observed_target = Some(format!("{target:#x}"));
                    item.pointer_bytes = bytes;
                    item.status = if target == 0 {
                        Status::Null
                    } else {
                        Status::OutsideReportedModules
                    };
                    if target != 0
                        && let Some((index, module, rva)) =
                            self.modules.iter().enumerate().find_map(|(index, module)| {
                                let rva =
                                    u32::try_from(target.checked_sub(module.base_va)?).ok()?;
                                (rva < module.image_size).then_some((index, module, rva))
                            })
                    {
                        item.module = Some(module.name.clone());
                        item.status = Status::ExportEvidenceUnavailable;
                        targets[index]
                            .entry(rva)
                            .or_default()
                            .push(observations.len());
                    }
                }
                let ends_run = matches!(item.status, Status::MissingSlotBytes | Status::Null);
                observations.push(item);
                runs.push(run);
                if ends_run {
                    run += 1;
                }
            }
        }

        let mut budget = Budget {
            records: MAX_EXPORT_RECORDS,
            text: MAX_EXPORT_TEXT_BYTES,
        };
        let mut tables: Vec<Option<ModuleExports>> = self.modules.iter().map(|_| None).collect();
        // Targeted modules first, so forwarder-only directories cannot starve them.
        for forwarders_only in [false, true] {
            if forwarders_only
                && !tables
                    .iter()
                    .flatten()
                    .any(|table| table.exact.values().any(Option::is_some))
            {
                break;
            }
            for (index, module) in self.modules.iter().enumerate() {
                if targets[index].is_empty() != forwarders_only {
                    continue;
                }
                cancel.check()?;
                let wanted = targets[index].keys().copied().collect();
                tables[index] =
                    read_module_exports(&memory, module, machine, &wanted, &mut budget, cancel);
                cancel.check()?;
            }
        }
        let mut exact = vec![None; observations.len()];
        for (module_index, targets) in targets.into_iter().enumerate() {
            let Some(table) = &tables[module_index] else {
                continue;
            };
            for (rva, slots) in targets {
                for index in slots {
                    let observation = &mut observations[index];
                    observation.status = match table.exact.get(&rva) {
                        None => Status::NoExactExport,
                        Some(None) => Status::AmbiguousExport,
                        Some(Some(export)) => {
                            observation.describe(&memory, &self.modules[module_index], export);
                            exact[index] = Some((module_index, rva));
                            Status::ExactExport
                        }
                    };
                }
            }
        }
        link_forwarders(
            &mut observations,
            &exact,
            &runs,
            &self.modules,
            &tables,
            &memory,
            reach_entries,
            cancel,
        )?;
        observations.sort_unstable_by_key(|item| item.slot_va);
        Ok(observations)
    }
}

struct Region<'a> {
    va: u64,
    file_offset: usize,
    bytes: &'a [u8],
}

pub(crate) struct Memory<'a>(Vec<Region<'a>>);

impl<'a> Memory<'a> {
    pub(crate) fn new(mappings: &[Mapping], payload: &'a [u8], payload_file_offset: usize) -> Self {
        let mut regions: Vec<_> = mappings
            .iter()
            .filter_map(|mapping| {
                mapping.payload.map(|backing| Region {
                    va: mapping.base_va,
                    file_offset: payload_file_offset + backing.offset as usize,
                    bytes: &payload[backing.range()],
                })
            })
            .collect();
        regions.sort_unstable_by_key(|region| region.va);
        Self(regions)
    }

    pub(crate) fn bytes_at(&self, address: u64) -> Option<&'a [u8]> {
        self.region_at(address).map(|(bytes, _)| bytes)
    }

    fn region_at(&self, address: u64) -> Option<(&'a [u8], usize)> {
        let index = self
            .0
            .partition_point(|region| region.va <= address)
            .checked_sub(1)?;
        let region = &self.0[index];
        let offset = usize::try_from(address - region.va).ok()?;
        let bytes = region
            .bytes
            .get(offset..)
            .filter(|bytes| !bytes.is_empty())?;
        Some((bytes, region.file_offset + offset))
    }

    // Keep mapping boundaries even when the payload pieces are adjacent on disk.
    fn file_parts(&self, mut address: u64, mut size: usize) -> Vec<Span> {
        let mut parts = Vec::new();
        while size != 0 {
            let Some((bytes, file_offset)) = self.region_at(address) else {
                return Vec::new();
            };
            let count = size.min(bytes.len());
            parts.push(Span {
                rva: None,
                file_offset,
                size: count,
            });
            size -= count;
            let Some(next) = address.checked_add(count as u64) else {
                return Vec::new();
            };
            address = next;
        }
        parts
    }

    pub(crate) fn read<const N: usize>(&self, mut address: u64) -> Option<[u8; N]> {
        let mut bytes = [0; N];
        let mut remaining = bytes.as_mut_slice();
        while !remaining.is_empty() {
            let region = self.bytes_at(address)?;
            let count = remaining.len().min(region.len());
            let (chunk, rest) = remaining.split_at_mut(count);
            chunk.copy_from_slice(&region[..count]);
            remaining = rest;
            address = address.checked_add(count as u64)?;
        }
        Some(bytes)
    }
}

struct Image<'a, 'b> {
    memory: &'a Memory<'b>,
    module: &'a Module,
}

impl Image<'_, '_> {
    fn read<const N: usize>(&self, rva: u32) -> Option<[u8; N]> {
        (rva.checked_add(N as u32)? <= self.module.image_size).then_some(())?;
        self.memory.read(self.module.base_va + u64::from(rva))
    }

    fn u16(&self, rva: u32) -> Option<u16> {
        self.read(rva).map(u16::from_le_bytes)
    }

    fn u32(&self, rva: u32) -> Option<u32> {
        self.read(rva).map(u32::from_le_bytes)
    }

    fn name(&self, mut rva: u32) -> Option<String> {
        let mut text = Vec::new();
        while text.len() <= MAX_NAME_BYTES && rva < self.module.image_size {
            let remaining = (self.module.image_size - rva) as usize;
            let address = self.module.base_va + u64::from(rva);
            let data = self.memory.bytes_at(address)?;
            let limit = remaining
                .min(data.len())
                .min(MAX_NAME_BYTES + 1 - text.len());
            let data = &data[..limit];
            if let Some(nul) = data.iter().position(|&byte| byte == 0) {
                text.extend_from_slice(&data[..nul]);
                return String::from_utf8(text)
                    .ok()
                    .filter(|name| super::clean_text(name));
            }
            text.extend_from_slice(data);
            rva += limit as u32;
        }
        None
    }
}

/// One export address table entry that points at a wanted RVA or a forwarder string.
struct Entry {
    index: u32,
    ordinal: u32,
    address_entry: u64,
}

/// One export name and the VA of its bytes.
struct Name {
    text: String,
    address: u64,
    index: u32,
}

/// The EAT entries and names that share one target RVA.
#[derive(Default)]
struct Group {
    entries: Vec<Entry>,
    names: Vec<Name>,
}

/// The export reported for a group: its primary name and the rest as aliases.
struct Export {
    ordinal: u32,
    name: Option<(String, u64)>,
    address_entry: u64,
    aliases: Vec<String>,
    /// Every name and `#ordinal` that reaches this code, which forwarder strings may cite.
    keys: Vec<String>,
}

impl Export {
    fn symbol(&self) -> String {
        match &self.name {
            Some((name, _)) => name.clone(),
            None => format!("#{}", self.ordinal),
        }
    }
}

/// A forwarder export and its parsed `module.symbol` destination.
struct Forwarder {
    keys: Vec<String>,
    export: Option<Export>,
    module: String,
    symbol: String,
}

struct ModuleExports {
    /// Wanted RVAs outside the export directory; `None` marks an ambiguous entry set.
    exact: BTreeMap<u32, Option<Export>>,
    forwarders: Vec<Forwarder>,
}

/// Shared limits for one reconstruction across every module's export directory.
struct Budget {
    records: u32,
    text: usize,
}

impl Observation {
    fn describe(&mut self, memory: &Memory<'_>, module: &Module, export: &Export) {
        self.module = Some(module.name.clone());
        self.ordinal = Some(export.ordinal);
        self.export_address_entry = Some(format!("{:#x}", export.address_entry));
        self.export_entry_source = memory.file_parts(export.address_entry, 4);
        self.export_name_source = match &export.name {
            Some((name, address)) => memory.file_parts(*address, name.len() + 1),
            None => Vec::new(),
        };
        self.symbol = Some(export.symbol());
        self.aliases = export.aliases.clone();
        self.forwarded_from = Vec::new();
    }
}

/// Lowercase module name without a `.dll` suffix, as forwarder strings cite modules.
fn stem(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match lower.strip_suffix(".dll") {
        Some(stem) => stem.to_owned(),
        None => lower,
    }
}

fn parse_forwarder(text: &str) -> Option<(String, String)> {
    let (module, symbol) = text.rsplit_once('.')?;
    if module.is_empty() || symbol.is_empty() {
        return None;
    }
    let symbol = match symbol.strip_prefix('#') {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            format!("#{}", digits.parse::<u32>().ok()?)
        }
        Some(_) => return None,
        None => symbol.to_owned(),
    };
    Some((stem(module), symbol))
}

fn twin(symbol: &str) -> Option<String> {
    if let Some(rest) = symbol.strip_prefix("Nt") {
        (!rest.is_empty()).then(|| format!("Zw{rest}"))
    } else {
        let rest = symbol.strip_prefix("Zw")?;
        (!rest.is_empty()).then(|| format!("Nt{rest}"))
    }
}

/// Whether a Win32 or native prototype names `symbol` or its `Nt`/`Zw` twin.
fn catalog_known(machine: Machine, library: &str, symbol: &str) -> bool {
    let code = match machine {
        Machine::X86 => 0x14c,
        Machine::X64 => 0x8664,
    };
    let known = |symbol: &str| {
        crate::win32_api::prototype(code, library, symbol).is_some()
            || crate::native_api::prototype(symbol).is_some()
    };
    known(symbol) || twin(symbol).is_some_and(|twin| known(&twin))
}

/// Pick the primary name of a group: catalog-known, then `Nt` over `Zw`, then lowest ordinal.
/// Entries with no name at all stay ambiguous unless there is exactly one.
fn resolve(group: &Group, module: &Module, machine: Machine) -> Option<Export> {
    let by_index: BTreeMap<u32, &Entry> = group
        .entries
        .iter()
        .map(|entry| (entry.index, entry))
        .collect();
    let mut keys: BTreeSet<String> = group
        .entries
        .iter()
        .map(|entry| format!("#{}", entry.ordinal))
        .collect();
    // Keep each distinct name once, at its lowest ordinal.
    let mut unique: BTreeMap<&str, (&Name, &Entry)> = BTreeMap::new();
    for name in &group.names {
        let entry = *by_index.get(&name.index)?;
        keys.insert(name.text.clone());
        let slot = unique.entry(&name.text).or_insert((name, entry));
        if entry.ordinal < slot.1.ordinal {
            *slot = (name, entry);
        }
    }
    let keys = keys.into_iter().collect();
    let mut candidates: Vec<_> = unique.into_values().collect();
    if candidates.is_empty() {
        let [entry] = group.entries.as_slice() else {
            return None;
        };
        return Some(Export {
            ordinal: entry.ordinal,
            name: None,
            address_entry: entry.address_entry,
            aliases: Vec::new(),
            keys,
        });
    }
    candidates.sort_by(|a, b| (a.1.ordinal, &a.0.text).cmp(&(b.1.ordinal, &b.0.text)));
    let primary = if candidates.len() == 1 {
        0
    } else {
        let texts: BTreeSet<&str> = candidates
            .iter()
            .map(|(name, _)| name.text.as_str())
            .collect();
        (0..candidates.len())
            .min_by_key(|&position| {
                let text = candidates[position].0.text.as_str();
                let known =
                    position < MAX_CATALOG_QUERIES && catalog_known(machine, &module.name, text);
                let zw = text
                    .strip_prefix("Zw")
                    .is_some_and(|rest| texts.contains(format!("Nt{rest}").as_str()));
                (!known, zw, position)
            })
            .unwrap_or(0)
    };
    let (name, entry) = candidates[primary];
    let named: BTreeSet<u32> = group.names.iter().map(|name| name.index).collect();
    let mut nameless: Vec<u32> = group
        .entries
        .iter()
        .filter(|entry| !named.contains(&entry.index))
        .map(|entry| entry.ordinal)
        .collect();
    nameless.sort_unstable();
    let mut aliases: Vec<String> = candidates
        .iter()
        .enumerate()
        .filter(|&(position, _)| position != primary)
        .map(|(_, (name, _))| name.text.clone())
        .take(MAX_ALIASES)
        .collect();
    aliases.extend(
        nameless
            .into_iter()
            .take(MAX_ALIASES - aliases.len())
            .map(|ordinal| format!("#{ordinal}")),
    );
    Some(Export {
        ordinal: entry.ordinal,
        name: Some((name.text.clone(), name.address)),
        address_entry: entry.address_entry,
        aliases,
        keys,
    })
}

fn read_module_exports(
    memory: &Memory<'_>,
    module: &Module,
    machine: Machine,
    wanted: &BTreeSet<u32>,
    budget: &mut Budget,
    cancel: Cancellation<'_>,
) -> Option<ModuleExports> {
    let image = Image { memory, module };
    let mut exports = ModuleExports {
        exact: BTreeMap::new(),
        forwarders: Vec::new(),
    };
    if image.read::<2>(0)? != *b"MZ" {
        return None;
    }
    let nt = image.u32(0x3c)?;
    if image.read::<4>(nt)? != *b"PE\0\0" {
        return None;
    }
    let optional = nt.checked_add(24)?;
    let declared = u32::from(image.u16(nt.checked_add(20)?)?);
    let directory_offset = match image.u16(optional)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    if declared < directory_offset || optional.checked_add(declared)? > module.image_size {
        return None;
    }
    let directory = optional.checked_add(directory_offset)?;
    if image.u32(directory - 4)? == 0 {
        return Some(exports);
    }
    if declared < directory_offset + 8 {
        return None;
    }
    let start = image.u32(directory)?;
    let size = image.u32(directory + 4)?;
    if start == 0 && size == 0 {
        return Some(exports);
    }
    let end = start.checked_add(size)?;
    if start == 0 || size < 40 || end > module.image_size {
        return None;
    }
    let ordinal_base = image.u32(start + 16)?;
    let function_count = image.u32(start + 20)?;
    let name_count = image.u32(start + 24)?;
    let addresses = image.u32(start + 28)?;
    let names = image.u32(start + 32)?;
    let ordinals = image.u32(start + 36)?;
    if function_count > MAX_MODULE_EXPORTS
        || name_count > MAX_MODULE_EXPORTS
        || (function_count != 0 && addresses == 0)
        || (name_count != 0 && (names == 0 || ordinals == 0))
    {
        return None;
    }
    budget.records = budget.records.checked_sub(function_count + name_count)?;
    let forwarder = |rva: u32| (start..end).contains(&rva);
    // EAT index to the RVA of its group; a group inside the directory is a forwarder string.
    let mut indices = BTreeMap::new();
    let mut groups: BTreeMap<u32, Group> = BTreeMap::new();
    for index in 0..function_count {
        cancel.check().ok()?;
        let address_entry = addresses.checked_add(index * 4)?;
        let rva = image.u32(address_entry)?;
        if rva != 0 && (wanted.contains(&rva) || forwarder(rva)) {
            groups.entry(rva).or_default().entries.push(Entry {
                index,
                ordinal: ordinal_base.checked_add(index)?,
                address_entry: module.base_va + u64::from(address_entry),
            });
            indices.insert(index, rva);
        }
    }
    if indices.is_empty() {
        return Some(exports);
    }
    let mut unreadable = BTreeSet::new();
    for index in 0..name_count {
        cancel.check().ok()?;
        let ordinal_index = u32::from(image.u16(ordinals.checked_add(index * 2)?)?);
        if ordinal_index >= function_count {
            return None;
        }
        let Some(&rva) = indices.get(&ordinal_index) else {
            continue;
        };
        let named = image
            .u32(names.checked_add(index * 4)?)
            .filter(|&name_rva| name_rva != 0)
            .and_then(|name_rva| Some((name_rva, image.name(name_rva)?)));
        let Some((name_rva, text)) = named else {
            // A bad forwarder name drops only that forwarder; a bad wanted name drops the module.
            if forwarder(rva) {
                unreadable.insert(rva);
                continue;
            }
            return None;
        };
        budget.text = budget.text.checked_sub(text.len())?;
        groups.get_mut(&rva)?.names.push(Name {
            text,
            address: module.base_va + u64::from(name_rva),
            index: ordinal_index,
        });
    }
    for (rva, group) in groups {
        cancel.check().ok()?;
        if !forwarder(rva) {
            exports.exact.insert(rva, resolve(&group, module, machine));
            continue;
        }
        if unreadable.contains(&rva) {
            continue;
        }
        let Some(text) = image.name(rva) else {
            continue;
        };
        budget.text = budget.text.checked_sub(text.len())?;
        let Some((module_stem, symbol)) = parse_forwarder(&text) else {
            continue;
        };
        exports.forwarders.push(Forwarder {
            export: resolve(&group, module, machine),
            keys: Vec::new(),
            module: module_stem,
            symbol,
        });
        let forwarder = exports.forwarders.last_mut()?;
        forwarder.keys = group
            .entries
            .iter()
            .map(|entry| format!("#{}", entry.ordinal))
            .chain(group.names.iter().map(|name| name.text.clone()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    }
    Some(exports)
}

/// The forwarding exports that reach one exact target.
enum Reach {
    /// A forwarder repeats a name already met on the walk (a cycle, or two
    /// exports of one module under one name), or the walk passed
    /// [`MAX_FORWARD_KEYS`]: the target is not mapped.
    Unclear,
    /// The target is reached by forwarders, but its [`Roots`] did not fit in
    /// the reach budget: the target is not mapped, and its slots say so.
    OverBudget,
    Sources(Roots),
}

/// The modules whose forwarding exports reach one target within
/// [`MAX_FORWARD_DEPTH`] hops. Each keeps the forwarder nodes from its one
/// such export to the last hop before the target, or `None` when it has
/// several (which leaves the target unmapped if that module is chosen).
type Roots = BTreeMap<usize, Option<Vec<Node>>>;

/// Keep, per root module, the one path from it or a marker for several.
fn roots(paths: Vec<Vec<Node>>) -> Roots {
    let mut roots = Roots::new();
    for path in paths {
        let Some(&(module, _)) = path.first() else {
            continue;
        };
        roots
            .entry(module)
            .and_modify(|kept| *kept = None)
            .or_insert(Some(path));
    }
    roots
}

/// Reach entries `roots` holds: one per module plus its kept path's nodes.
fn reach_entries_of(roots: &Roots) -> usize {
    roots
        .values()
        .map(|path| 1 + path.as_ref().map_or(0, Vec::len))
        .sum()
}

/// A `(module stem, name or #ordinal)` a forwarder string may cite.
type Key<'a> = (&'a str, &'a str);
/// A forwarder node: (module index, index in that module's forwarders).
type Node = (usize, usize);

/// Walks forwarder strings back from a target with `target_keys`, one hop
/// level at a time, visiting each forwarder once. Every path found, or `None`
/// for [`Reach::Unclear`].
fn forward_sources<'a>(
    target_stem: &'a str,
    target_keys: &'a [String],
    stems: &'a [String],
    tables: &'a [Option<ModuleExports>],
    incoming: &BTreeMap<(&'a str, &'a str), Vec<(usize, usize)>>,
) -> Option<Vec<Vec<Node>>> {
    let mut budget = MAX_FORWARD_KEYS.checked_sub(target_keys.len())?;
    let keys: Vec<(&str, &str)> = target_keys
        .iter()
        .map(|key| (target_stem, key.as_str()))
        .collect();
    let mut seen_keys: BTreeSet<(&str, &str)> = keys.iter().copied().collect();
    let mut seen_nodes = BTreeSet::new();
    let mut sources = Vec::new();
    // Keys a forwarder may cite, with the path from that hop to the target.
    let mut frontier: Vec<(Vec<Key<'_>>, Vec<Node>)> = vec![(keys, Vec::new())];
    for _ in 0..MAX_FORWARD_DEPTH {
        let mut next = Vec::new();
        for (keys, path) in &frontier {
            for node in keys.iter().filter_map(|key| incoming.get(key)).flatten() {
                if !seen_nodes.insert(*node) {
                    continue;
                }
                let Some(forwarder) = tables[node.0]
                    .as_ref()
                    .and_then(|table| table.forwarders.get(node.1))
                else {
                    continue;
                };
                budget = budget.checked_sub(forwarder.keys.len())?;
                let node_keys: Vec<(&str, &str)> = forwarder
                    .keys
                    .iter()
                    .map(|key| (stems[node.0].as_str(), key.as_str()))
                    .collect();
                if !node_keys.iter().all(|&key| seen_keys.insert(key)) {
                    return None;
                }
                let mut node_path = Vec::with_capacity(path.len() + 1);
                node_path.push(*node);
                node_path.extend_from_slice(path);
                sources.push(node_path.clone());
                next.push((node_keys, node_path));
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    Some(sources)
}

/// Rename exact exports that forwarders reach to the forwarding export the
/// slot's import run points at (see the module documentation), and list the
/// later hops, ending at the target itself, in `forwarded_from`. At most
/// `reach_entries` reach entries are kept across all targets.
#[allow(clippy::too_many_arguments)]
fn link_forwarders(
    observations: &mut [Observation],
    exact: &[Option<(usize, u32)>],
    runs: &[usize],
    modules: &[Module],
    tables: &[Option<ModuleExports>],
    memory: &Memory<'_>,
    reach_entries: usize,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    let stems: Vec<String> = modules.iter().map(|module| stem(&module.name)).collect();
    let mut incoming: BTreeMap<(&str, &str), Vec<(usize, usize)>> = BTreeMap::new();
    for (module, table) in tables.iter().enumerate() {
        let Some(table) = table else { continue };
        for (index, forwarder) in table.forwarders.iter().enumerate() {
            incoming
                .entry((forwarder.module.as_str(), forwarder.symbol.as_str()))
                .or_default()
                .push((module, index));
        }
    }
    if incoming.is_empty() {
        return Ok(());
    }
    let export_at = |module: usize, rva: u32| match tables[module].as_ref()?.exact.get(&rva) {
        Some(Some(export)) => Some(export),
        _ => None,
    };
    let export_of = |(module, index): (usize, usize)| {
        tables[module]
            .as_ref()?
            .forwarders
            .get(index)?
            .export
            .as_ref()
    };
    // Each distinct target is walked once. A walk's full path list is
    // transient; only its per-module summary is kept, within the budget.
    let mut reach: BTreeMap<(usize, u32), Reach> = BTreeMap::new();
    let mut entries_left = reach_entries;
    for &(module, rva) in exact.iter().flatten() {
        cancel.check()?;
        if reach.contains_key(&(module, rva)) {
            continue;
        }
        let Some(export) = export_at(module, rva) else {
            continue;
        };
        let summary = match forward_sources(&stems[module], &export.keys, &stems, tables, &incoming)
        {
            None => Reach::Unclear,
            Some(paths) => {
                let roots = roots(paths);
                match entries_left.checked_sub(reach_entries_of(&roots)) {
                    Some(rest) => {
                        entries_left = rest;
                        Reach::Sources(roots)
                    }
                    None => Reach::OverBudget,
                }
            }
        };
        reach.insert((module, rva), summary);
    }
    // Declared-module evidence: per run, the slots that resolve straight into
    // each module with no forwarder reaching them.
    let mut evidence: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for (target, &run) in exact.iter().zip(runs) {
        if let Some((module, rva)) = *target
            && matches!(reach.get(&(module, rva)), Some(Reach::Sources(roots)) if roots.is_empty())
        {
            *evidence.entry((run, module)).or_default() += 1;
        }
    }
    for ((observation, target), &run) in observations.iter_mut().zip(exact).zip(runs) {
        cancel.check()?;
        let Some((module, rva)) = *target else {
            continue;
        };
        let roots = match reach.get(&(module, rva)) {
            Some(Reach::Sources(roots)) => roots,
            Some(Reach::OverBudget) => {
                observation.forwarder_diagnostic = Some(ForwarderDiagnostic::ReachBudget {
                    limit: reach_entries,
                });
                continue;
            }
            Some(Reach::Unclear) | None => continue,
        };
        let Some(export) = export_at(module, rva) else {
            continue;
        };
        let count = |module: usize| evidence.get(&(run, module)).copied().unwrap_or(0);
        // The forwarding module that strictly outweighs the target's own
        // module and every other forwarding module.
        let mut ranked: Vec<(usize, usize)> = roots
            .keys()
            .map(|&source| (count(source), source))
            .collect();
        ranked.sort_unstable_by(|a, b| b.cmp(a));
        let Some(&(best, source)) = ranked.first() else {
            continue;
        };
        if best <= count(module) || ranked.get(1).is_some_and(|&(next, _)| next == best) {
            continue;
        }
        let Some(Some(path)) = roots.get(&source) else {
            continue;
        };
        let Some(root) = export_of(path[0]) else {
            continue;
        };
        let mut hops = Vec::with_capacity(path.len());
        for &node in &path[1..] {
            let Some(hop) = export_of(node) else { break };
            hops.push((modules[node.0].name.clone(), hop.symbol()));
        }
        if hops.len() + 1 != path.len() {
            continue;
        }
        hops.push((modules[module].name.clone(), export.symbol()));
        observation.describe(memory, &modules[path[0].0], root);
        observation.forwarded_from = hops;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovered::Backing;

    const SLOTS: u64 = 0x5000_0000;
    const DIRECTORY: u32 = 0x400;
    const DIRECTORY_SIZE: u32 = 0xc00;
    const IMAGE_SIZE: u32 = 0x2000;
    const NTDLL: u64 = 0x7ff8_0000_0000;
    const KERNEL32: u64 = 0x7ff8_0010_0000;
    const KERNELBASE: u64 = 0x7ff8_0020_0000;

    enum Function {
        Code(u32),
        Forward(String),
    }

    struct Dll {
        name: String,
        base: u64,
        functions: Vec<Function>,
        /// Name text and the EAT index it names.
        names: Vec<(String, u32)>,
    }

    fn dll(name: &str, base: u64, functions: Vec<Function>, names: &[(&str, u32)]) -> Dll {
        Dll {
            name: name.into(),
            base,
            functions,
            names: names
                .iter()
                .map(|&(text, index)| (text.to_owned(), index))
                .collect(),
        }
    }

    fn forward(text: &str) -> Function {
        Function::Forward(text.into())
    }

    fn put(image: &mut [u8], at: u32, bytes: &[u8]) {
        image[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }

    /// Headers plus one export directory at `DIRECTORY`; ordinal base 1, so ordinal = index + 1.
    /// Only the first `DIRECTORY + DIRECTORY_SIZE` bytes are captured; exported code is not.
    fn image(dll: &Dll) -> Vec<u8> {
        let mut image = vec![0u8; (DIRECTORY + DIRECTORY_SIZE) as usize];
        put(&mut image, 0, b"MZ");
        put(&mut image, 0x3c, &0x80u32.to_le_bytes());
        put(&mut image, 0x80, b"PE\0\0");
        put(&mut image, 0x94, &240u16.to_le_bytes());
        put(&mut image, 0x98, &0x20bu16.to_le_bytes());
        put(&mut image, 0x104, &16u32.to_le_bytes());
        put(&mut image, 0x108, &DIRECTORY.to_le_bytes());
        put(&mut image, 0x10c, &DIRECTORY_SIZE.to_le_bytes());
        let functions = DIRECTORY + 40;
        let names = functions + 4 * dll.functions.len() as u32;
        let ordinals = names + 4 * dll.names.len() as u32;
        let mut strings = ordinals + 2 * dll.names.len() as u32;
        for (at, value) in [
            (16, 1),
            (20, dll.functions.len() as u32),
            (24, dll.names.len() as u32),
            (28, functions),
            (32, names),
            (36, ordinals),
        ] {
            put(&mut image, DIRECTORY + at, &u32::to_le_bytes(value));
        }
        let mut string = |image: &mut Vec<u8>, text: &str| {
            let at = strings;
            put(image, at, text.as_bytes());
            strings += text.len() as u32 + 1;
            assert!(
                strings <= DIRECTORY + DIRECTORY_SIZE,
                "fixture strings overflow"
            );
            at
        };
        for (index, function) in dll.functions.iter().enumerate() {
            let rva = match function {
                Function::Code(rva) => *rva,
                Function::Forward(text) => string(&mut image, text),
            };
            put(&mut image, functions + 4 * index as u32, &rva.to_le_bytes());
        }
        for (position, (text, index)) in dll.names.iter().enumerate() {
            let at = string(&mut image, text);
            put(&mut image, names + 4 * position as u32, &at.to_le_bytes());
            put(
                &mut image,
                ordinals + 2 * position as u32,
                &(*index as u16).to_le_bytes(),
            );
        }
        image
    }

    /// Capture the given slot values and module images, then reconstruct the slots.
    fn observe(dlls: &[Dll], slots: &[u64]) -> (Vec<Observation>, Vec<u8>) {
        observe_budget(dlls, slots, None)
    }

    /// [`observe`], with `reach_entries` in place of [`MAX_REACH_ENTRIES`] when given.
    fn observe_budget(
        dlls: &[Dll],
        slots: &[u64],
        reach_entries: Option<usize>,
    ) -> (Vec<Observation>, Vec<u8>) {
        let mut payload: Vec<u8> = slots.iter().flat_map(|slot| slot.to_le_bytes()).collect();
        let mut mappings = vec![Mapping {
            base_va: SLOTS,
            memory_size: payload.len() as u64,
            readable: true,
            writable: true,
            executable: false,
            payload: Some(Backing {
                offset: 0,
                byte_len: payload.len() as u32,
            }),
        }];
        for dll in dlls {
            let bytes = image(dll);
            mappings.push(Mapping {
                base_va: dll.base,
                memory_size: u64::from(IMAGE_SIZE),
                readable: true,
                writable: false,
                executable: false,
                payload: Some(Backing {
                    offset: payload.len() as u32,
                    byte_len: bytes.len() as u32,
                }),
            });
            payload.extend_from_slice(&bytes);
        }
        let reconstruction = Reconstruction {
            slot_ranges: vec![SlotRange {
                start_va: SLOTS,
                count: slots.len() as u32,
            }],
            modules: dlls
                .iter()
                .map(|dll| Module {
                    name: dll.name.clone(),
                    base_va: dll.base,
                    image_size: IMAGE_SIZE,
                })
                .collect(),
        };
        let mut ranges: Vec<_> = mappings
            .iter()
            .map(|mapping| mapping.base_va..mapping.base_va + mapping.memory_size)
            .collect();
        ranges.sort_unstable_by_key(|range| range.start);
        reconstruction
            .validate(Machine::X64, 1 << 47, &ranges)
            .unwrap();
        let observations = match reach_entries {
            None => {
                reconstruction.observe(Machine::X64, &mappings, &payload, 0, Cancellation::NEVER)
            }
            Some(entries) => reconstruction.observe_within(
                Machine::X64,
                &mappings,
                &payload,
                0,
                entries,
                Cancellation::NEVER,
            ),
        }
        .unwrap();
        assert_eq!(observations.len(), slots.len());
        (observations, payload)
    }

    fn backed(payload: &[u8], spans: &[Span]) -> Vec<u8> {
        spans
            .iter()
            .flat_map(|span| &payload[span.file_offset..span.file_offset + span.size])
            .copied()
            .collect()
    }

    fn hop(module: &str, symbol: &str) -> (String, String) {
        (module.into(), symbol.into())
    }

    #[test]
    fn same_rva_export_names_pick_one_primary_and_keep_aliases() {
        let ntdll = dll(
            "ntdll.dll",
            NTDLL,
            vec![Function::Code(0x1100), Function::Code(0x1100)],
            // The Zw name has the lower ordinal, so only the Nt rule makes NtClose primary.
            &[("ZwClose", 0), ("NtClose", 1)],
        );
        let kernel32 = dll(
            "KERNEL32.dll",
            KERNEL32,
            vec![
                Function::Code(0x1100),
                Function::Code(0x1100),
                Function::Code(0x1100),
                Function::Code(0x1200),
            ],
            // CloseHandle is in the Win32 catalog; the alias is not and has the lower ordinal.
            &[
                ("AaaAlias", 0),
                ("CloseHandle", 1),
                ("Zeta", 3),
                ("Alpha", 3),
            ],
        );
        let (observations, payload) = observe(
            &[ntdll, kernel32],
            &[NTDLL + 0x1100, KERNEL32 + 0x1100, KERNEL32 + 0x1200],
        );

        let nt = &observations[0];
        assert_eq!(nt.status, Status::ExactExport);
        assert_eq!(nt.module.as_deref(), Some("ntdll.dll"));
        assert_eq!(nt.symbol.as_deref(), Some("NtClose"));
        assert_eq!(nt.aliases, ["ZwClose"]);
        assert_eq!(nt.ordinal, Some(2));
        let entry = NTDLL + u64::from(DIRECTORY) + 40 + 4;
        assert_eq!(nt.export_address_entry, Some(format!("{entry:#x}")));
        assert_eq!(
            backed(&payload, &nt.export_entry_source),
            0x1100u32.to_le_bytes()
        );
        assert_eq!(backed(&payload, &nt.export_name_source), b"NtClose\0");
        assert!(nt.forwarded_from.is_empty());

        let known = &observations[1];
        assert_eq!(known.status, Status::ExactExport);
        assert_eq!(known.symbol.as_deref(), Some("CloseHandle"));
        assert_eq!(known.ordinal, Some(2));
        // The nameless third entry is listed by ordinal after the named aliases.
        assert_eq!(known.aliases, ["AaaAlias", "#3"]);
        assert_eq!(
            backed(&payload, &known.export_name_source),
            b"CloseHandle\0"
        );

        // One EAT entry with two uncatalogued names: at one ordinal the lower name in byte order wins.
        let two_names = &observations[2];
        assert_eq!(two_names.status, Status::ExactExport);
        assert_eq!(two_names.symbol.as_deref(), Some("Alpha"));
        assert_eq!(two_names.aliases, ["Zeta"]);
        assert_eq!(two_names.ordinal, Some(4));
        assert_eq!(backed(&payload, &two_names.export_name_source), b"Alpha\0");
    }

    #[test]
    fn nameless_ordinal_pairs_stay_ambiguous() {
        let fixture = dll(
            "fixture.dll",
            NTDLL,
            vec![
                Function::Code(0x1100),
                Function::Code(0x1100),
                Function::Code(0x1200),
            ],
            &[],
        );
        let (observations, _) = observe(&[fixture], &[NTDLL + 0x1100, NTDLL + 0x1200]);
        assert_eq!(observations[0].status, Status::AmbiguousExport);
        assert_eq!(observations[0].symbol, None);
        assert_eq!(observations[0].ordinal, None);
        assert!(observations[0].aliases.is_empty());
        assert!(observations[0].export_entry_source.is_empty());
        assert_eq!(observations[1].status, Status::ExactExport);
        assert_eq!(observations[1].symbol.as_deref(), Some("#3"));
        assert!(observations[1].export_name_source.is_empty());
    }

    #[test]
    fn forwarder_strings_map_final_targets_back_to_the_forwarding_export() {
        let ntdll = dll(
            "ntdll.dll",
            NTDLL,
            vec![Function::Code(0x1100), Function::Code(0x1200)],
            &[("RtlAllocateHeap", 0)],
        );
        // The run's direct CloseHandle import says it is KERNEL32's descriptor.
        let kernel32 = dll(
            "KERNEL32.dll",
            KERNEL32,
            vec![
                Function::Code(0x1100),
                forward("NTDLL.RtlAllocateHeap"),
                forward("NTDLL.#2"),
            ],
            &[("CloseHandle", 0), ("HeapAlloc", 1), ("ByOrdinal", 2)],
        );
        let (observations, payload) = observe(
            &[ntdll, kernel32],
            &[KERNEL32 + 0x1100, NTDLL + 0x1100, NTDLL + 0x1200],
        );

        assert_eq!(observations[0].symbol.as_deref(), Some("CloseHandle"));
        assert!(observations[0].forwarded_from.is_empty());
        let heap = &observations[1];
        assert_eq!(heap.status, Status::ExactExport);
        assert_eq!(heap.module.as_deref(), Some("KERNEL32.dll"));
        assert_eq!(heap.symbol.as_deref(), Some("HeapAlloc"));
        assert_eq!(heap.ordinal, Some(2));
        assert_eq!(heap.forwarded_from, [hop("ntdll.dll", "RtlAllocateHeap")]);
        assert_eq!(heap.observed_target, Some(format!("{:#x}", NTDLL + 0x1100)));
        let entry = KERNEL32 + u64::from(DIRECTORY) + 40 + 4;
        assert_eq!(heap.export_address_entry, Some(format!("{entry:#x}")));
        // The forwarding EAT entry holds the RVA of the forwarder string itself.
        let string_rva = u32::from_le_bytes(
            backed(&payload, &heap.export_entry_source)
                .try_into()
                .unwrap(),
        );
        assert!((DIRECTORY..DIRECTORY + DIRECTORY_SIZE).contains(&string_rva));
        assert_eq!(backed(&payload, &heap.export_name_source), b"HeapAlloc\0");

        let by_ordinal = &observations[2];
        assert_eq!(by_ordinal.symbol.as_deref(), Some("ByOrdinal"));
        assert_eq!(by_ordinal.forwarded_from, [hop("ntdll.dll", "#2")]);

        let serialized = serde_json::to_value(heap).unwrap();
        assert_eq!(
            serialized["forwarded_from"],
            serde_json::json!([["ntdll.dll", "RtlAllocateHeap"]])
        );
        let reread: Observation = serde_json::from_value(serialized).unwrap();
        assert_eq!(&reread, heap);
    }

    #[test]
    fn the_lowest_ordinal_breaks_a_tie_between_uncatalogued_names() {
        // Two EAT entries at one RVA, names sorted as a real name table is:
        // the lexically later Zulu has the lower ordinal and is primary.
        let fixture = dll(
            "fixture.dll",
            NTDLL,
            vec![Function::Code(0x1100), Function::Code(0x1100)],
            &[("Alpha", 1), ("Zulu", 0)],
        );
        let (observations, payload) = observe(&[fixture], &[NTDLL + 0x1100]);
        let observation = &observations[0];
        assert_eq!(observation.status, Status::ExactExport);
        assert_eq!(observation.symbol.as_deref(), Some("Zulu"));
        assert_eq!(observation.ordinal, Some(1));
        assert_eq!(observation.aliases, ["Alpha"]);
        let entry = NTDLL + u64::from(DIRECTORY) + 40;
        assert_eq!(
            observation.export_address_entry,
            Some(format!("{entry:#x}"))
        );
        assert_eq!(backed(&payload, &observation.export_name_source), b"Zulu\0");
    }

    /// ntdll's RtlAllocateHeap, which KERNEL32 and KERNELBASE both forward
    /// HeapAlloc to on current Windows, plus a direct export of each module.
    fn heap_modules() -> Vec<Dll> {
        vec![
            dll(
                "ntdll.dll",
                NTDLL,
                vec![Function::Code(0x1100), Function::Code(0x1300)],
                &[("NtClose", 1), ("RtlAllocateHeap", 0)],
            ),
            dll(
                "KERNEL32.dll",
                KERNEL32,
                vec![
                    Function::Code(0x1100),
                    forward("NTDLL.RtlAllocateHeap"),
                    Function::Code(0x1200),
                ],
                &[("CloseHandle", 0), ("GetTickCount", 2), ("HeapAlloc", 1)],
            ),
            dll(
                "KERNELBASE.dll",
                KERNELBASE,
                vec![Function::Code(0x1100), forward("NTDLL.RtlAllocateHeap")],
                &[("CreateFileW", 0), ("HeapAlloc", 1)],
            ),
        ]
    }

    #[test]
    fn forwarder_branches_are_settled_by_the_declared_module_of_the_slots_run() {
        let heap = NTDLL + 0x1100;
        let (observations, _) = observe(
            &heap_modules(),
            &[
                // KERNEL32's descriptor.
                KERNEL32 + 0x1100,
                heap,
                0,
                // KERNELBASE's.
                KERNELBASE + 0x1100,
                heap,
                0,
                // One direct import of each: a tie.
                KERNEL32 + 0x1100,
                KERNELBASE + 0x1100,
                heap,
                0,
                // Two KERNEL32 imports outweigh one KERNELBASE import.
                KERNEL32 + 0x1100,
                KERNELBASE + 0x1100,
                heap,
                KERNEL32 + 0x1200,
            ],
        );
        let named = |index: usize| {
            let observation = &observations[index];
            assert_eq!(observation.status, Status::ExactExport, "{observation:?}");
            assert_eq!(
                observation.observed_target,
                Some(format!("{heap:#x}")),
                "{observation:?}"
            );
            (
                observation.module.clone().unwrap(),
                observation.symbol.clone().unwrap(),
                observation.forwarded_from.clone(),
            )
        };
        let forwarded = vec![hop("ntdll.dll", "RtlAllocateHeap")];
        assert_eq!(
            named(1),
            ("KERNEL32.dll".into(), "HeapAlloc".into(), forwarded.clone())
        );
        assert_eq!(
            named(4),
            (
                "KERNELBASE.dll".into(),
                "HeapAlloc".into(),
                forwarded.clone()
            )
        );
        assert_eq!(
            named(8),
            ("ntdll.dll".into(), "RtlAllocateHeap".into(), Vec::new())
        );
        assert_eq!(
            named(12),
            ("KERNEL32.dll".into(), "HeapAlloc".into(), forwarded)
        );
        // The forwarding export's own EAT entry and name back the rename.
        assert_eq!(observations[1].ordinal, Some(2));
        assert_eq!(observations[4].ordinal, Some(2));
    }

    #[test]
    fn a_slot_whose_run_imports_the_target_module_directly_keeps_the_target_name() {
        let heap = NTDLL + 0x1100;
        let (observations, _) = observe(
            &heap_modules(),
            &[
                // ntdll's own descriptor: NtClose has no forwarder, so the run
                // imports from ntdll and RtlAllocateHeap was declared there.
                NTDLL + 0x1300,
                heap,
                0,
                // KERNEL32's descriptor, which keeps KERNEL32 captured.
                KERNEL32 + 0x1100,
                heap,
                0,
                // A lone slot: no evidence either way.
                heap,
            ],
        );
        for index in [1, 6] {
            let observation = &observations[index];
            assert_eq!(observation.status, Status::ExactExport);
            assert_eq!(observation.module.as_deref(), Some("ntdll.dll"));
            assert_eq!(observation.symbol.as_deref(), Some("RtlAllocateHeap"));
            assert_eq!(observation.ordinal, Some(1));
            assert!(observation.forwarded_from.is_empty(), "{observation:?}");
        }
        assert_eq!(observations[0].symbol.as_deref(), Some("NtClose"));
        assert_eq!(observations[4].module.as_deref(), Some("KERNEL32.dll"));
        assert_eq!(observations[4].symbol.as_deref(), Some("HeapAlloc"));
    }

    #[test]
    fn forwarder_chains_follow_four_hops_and_reject_longer_or_branching_chains() {
        let chain = |hops: usize| {
            let mut dlls = vec![dll(
                "ntdll.dll",
                NTDLL,
                vec![Function::Code(0x1100)],
                &[("RtlAllocateHeap", 0)],
            )];
            for index in 1..=hops {
                let next = if index == hops {
                    "NTDLL.RtlAllocateHeap".to_owned()
                } else {
                    format!("HOP{}.Step", index + 1)
                };
                dlls.push(dll(
                    &format!("hop{index}.dll"),
                    KERNEL32 + 0x10_0000 * index as u64,
                    vec![Function::Forward(next), Function::Code(0x1100)],
                    &[("Step", 0), ("Own", 1)],
                ));
            }
            // hop1's own export in the run makes hop1 the declared module;
            // the later hops hold no slot target and are read for forwarders.
            observe(&dlls, &[KERNEL32 + 0x10_1100, NTDLL + 0x1100])
                .0
                .remove(1)
        };
        let four = chain(4);
        assert_eq!(four.module.as_deref(), Some("hop1.dll"));
        assert_eq!(four.symbol.as_deref(), Some("Step"));
        assert_eq!(
            four.forwarded_from,
            [
                hop("hop2.dll", "Step"),
                hop("hop3.dll", "Step"),
                hop("hop4.dll", "Step"),
                hop("ntdll.dll", "RtlAllocateHeap"),
            ]
        );
        let five = chain(5);
        assert_eq!(five.status, Status::ExactExport);
        assert_eq!(five.module.as_deref(), Some("ntdll.dll"));
        assert_eq!(five.symbol.as_deref(), Some("RtlAllocateHeap"));
        assert!(five.forwarded_from.is_empty());

        // Two forwarders into one target and no other slot in the run: no
        // declared module to choose by, so keep the target.
        let ntdll = dll(
            "ntdll.dll",
            NTDLL,
            vec![Function::Code(0x1100)],
            &[("RtlAllocateHeap", 0)],
        );
        let kernel32 = dll(
            "KERNEL32.dll",
            KERNEL32,
            vec![forward("NTDLL.RtlAllocateHeap")],
            &[("HeapAlloc", 0)],
        );
        let kernelbase = dll(
            "KERNELBASE.dll",
            KERNELBASE,
            vec![forward("ntdll.RtlAllocateHeap")],
            &[("HeapAlloc", 0)],
        );
        let (observations, _) = observe(&[ntdll, kernel32, kernelbase], &[NTDLL + 0x1100]);
        assert_eq!(observations[0].module.as_deref(), Some("ntdll.dll"));
        assert_eq!(observations[0].symbol.as_deref(), Some("RtlAllocateHeap"));
        assert!(observations[0].forwarded_from.is_empty());
    }

    #[test]
    fn forwarder_cycles_are_rejected() {
        // target.dll's second "Code" name is a forwarder that loops back through one.dll.
        let target = dll(
            "target.dll",
            NTDLL,
            vec![Function::Code(0x1100), forward("ONE.Hop")],
            &[("Code", 0), ("Code", 1)],
        );
        // one.dll is the run's declared module, so only the cycle check keeps
        // the slot from being renamed to one.dll!Hop.
        let one = dll(
            "one.dll",
            KERNEL32,
            vec![forward("TARGET.Code"), Function::Code(0x1100)],
            &[("Hop", 0), ("Own", 1)],
        );
        // A detached two-module cycle that no slot reaches.
        let two = dll(
            "two.dll",
            KERNELBASE,
            vec![forward("THREE.Loop")],
            &[("Loop", 0)],
        );
        let three = dll(
            "three.dll",
            KERNELBASE + 0x10_0000,
            vec![forward("TWO.Loop")],
            &[("Loop", 0)],
        );
        let (observations, _) = observe(
            &[target, one, two, three],
            &[KERNEL32 + 0x1100, NTDLL + 0x1100],
        );
        assert_eq!(observations[0].symbol.as_deref(), Some("Own"));
        let observation = &observations[1];
        assert_eq!(observation.status, Status::ExactExport);
        assert_eq!(observation.module.as_deref(), Some("target.dll"));
        assert_eq!(observation.symbol.as_deref(), Some("Code"));
        assert_eq!(observation.ordinal, Some(1));
        assert!(observation.forwarded_from.is_empty());
    }

    #[test]
    fn names_and_forwarder_strings_over_256_bytes_are_rejected() {
        let a254 = "A".repeat(254);
        let b255 = "B".repeat(255);
        let target = dll(
            "t.dll",
            NTDLL,
            vec![Function::Code(0x1100), Function::Code(0x1200)],
            &[(&a254, 0), (&b255, 1)],
        );
        // 2 + 254 = 256 bytes is accepted; 2 + 255 = 257 bytes is not.
        let forwarders = dll(
            "fwd.dll",
            KERNEL32,
            vec![
                Function::Forward(format!("T.{a254}")),
                Function::Forward(format!("T.{b255}")),
                Function::Code(0x1100),
            ],
            &[("LongA", 0), ("LongB", 1), ("Own", 2)],
        );
        let c256 = "C".repeat(256);
        let d257 = "D".repeat(257);
        let accepted = dll(
            "n256.dll",
            KERNELBASE,
            vec![Function::Code(0x1100)],
            &[(&c256, 0)],
        );
        let rejected = dll(
            "n257.dll",
            KERNELBASE + 0x10_0000,
            vec![Function::Code(0x1100)],
            &[(&d257, 0)],
        );
        let (observations, payload) = observe(
            &[target, forwarders, accepted, rejected],
            &[
                // fwd.dll's descriptor: its own export, then the LongA target.
                KERNEL32 + 0x1100,
                NTDLL + 0x1100,
                0,
                // b255 resolves straight into t.dll, which would make this
                // run t.dll's own descriptor.
                NTDLL + 0x1200,
                KERNELBASE + 0x1100,
                KERNELBASE + 0x10_1100,
            ],
        );
        assert_eq!(observations[0].symbol.as_deref(), Some("Own"));
        assert_eq!(observations[1].symbol.as_deref(), Some("LongA"));
        assert_eq!(observations[1].forwarded_from, [hop("t.dll", &a254)]);
        assert_eq!(observations[3].status, Status::ExactExport);
        assert_eq!(observations[3].symbol.as_deref(), Some(b255.as_str()));
        assert!(observations[3].forwarded_from.is_empty());
        assert_eq!(observations[4].status, Status::ExactExport);
        assert_eq!(observations[4].symbol.as_deref(), Some(c256.as_str()));
        assert_eq!(
            backed(&payload, &observations[4].export_name_source),
            format!("{c256}\0").as_bytes()
        );
        assert_eq!(observations[5].status, Status::ExportEvidenceUnavailable);
        assert_eq!(observations[5].module.as_deref(), Some("n257.dll"));
        assert_eq!(observations[5].symbol, None);
    }

    #[test]
    fn observations_without_alias_fields_still_deserialize() {
        let observation: Observation = serde_json::from_value(serde_json::json!({
            "slot_va": 4096, "status": "exact_export", "module": "fixture.dll", "symbol": "Entry"
        }))
        .unwrap();
        assert!(observation.aliases.is_empty());
        assert!(observation.forwarded_from.is_empty());
        assert_eq!(observation.forwarder_diagnostic, None);
        let serialized = serde_json::to_value(&observation).unwrap();
        assert!(serialized.get("aliases").is_none());
        assert!(serialized.get("forwarded_from").is_none());
        assert!(serialized.get("forwarder_diagnostic").is_none());
    }

    #[test]
    fn reach_entries_kept_for_one_target_stop_at_the_budget_with_a_diagnostic() {
        let heap = NTDLL + 0x1100;
        // KERNEL32's descriptor. CloseHandle has no forwarder (0 entries);
        // RtlAllocateHeap is reached from KERNEL32 and KERNELBASE, one path
        // node each: 2 module entries + 2 nodes = 4 entries.
        let slots = [KERNEL32 + 0x1100, heap];
        let renamed = |observations: &[Observation]| {
            let observation = &observations[1];
            assert_eq!(observation.status, Status::ExactExport);
            (
                observation.module.clone().unwrap(),
                observation.symbol.clone().unwrap(),
                observation.forwarded_from.clone(),
                observation.forwarder_diagnostic,
            )
        };
        let as_heap_alloc = (
            "KERNEL32.dll".to_owned(),
            "HeapAlloc".to_owned(),
            vec![hop("ntdll.dll", "RtlAllocateHeap")],
            None,
        );
        let (observations, _) = observe(&heap_modules(), &slots);
        assert_eq!(renamed(&observations), as_heap_alloc);
        let (observations, _) = observe_budget(&heap_modules(), &slots, Some(4));
        assert_eq!(renamed(&observations), as_heap_alloc);

        // One entry short: the target keeps its own name and says why.
        let (observations, _) = observe_budget(&heap_modules(), &slots, Some(3));
        assert_eq!(
            renamed(&observations),
            (
                "ntdll.dll".to_owned(),
                "RtlAllocateHeap".to_owned(),
                Vec::new(),
                Some(ForwarderDiagnostic::ReachBudget { limit: 3 }),
            )
        );
        // The direct import costs nothing and still counts as evidence.
        assert_eq!(observations[0].symbol.as_deref(), Some("CloseHandle"));
        assert_eq!(observations[0].forwarder_diagnostic, None);
        let serialized = serde_json::to_value(&observations[1]).unwrap();
        assert_eq!(
            serialized["forwarder_diagnostic"],
            serde_json::json!({"kind": "reach_budget", "limit": 3})
        );
        let reread: Observation = serde_json::from_value(serialized).unwrap();
        assert_eq!(reread, observations[1]);
    }

    #[test]
    fn one_reach_budget_covers_every_target_of_a_reconstruction() {
        let ntdll = dll(
            "ntdll.dll",
            NTDLL,
            vec![Function::Code(0x1100), Function::Code(0x1200)],
            &[("RtlAllocateHeap", 0), ("RtlFreeHeap", 1)],
        );
        // Two targets, each reached by one KERNEL32 forwarder: 2 entries each.
        let kernel32 = dll(
            "KERNEL32.dll",
            KERNEL32,
            vec![
                Function::Code(0x1100),
                forward("NTDLL.RtlAllocateHeap"),
                forward("NTDLL.RtlFreeHeap"),
            ],
            &[("CloseHandle", 0), ("HeapAlloc", 1), ("HeapFree", 2)],
        );
        let slots = [KERNEL32 + 0x1100, NTDLL + 0x1100, NTDLL + 0x1200];
        let names = |observations: &[Observation]| {
            observations[1..]
                .iter()
                .map(|observation| {
                    (
                        observation.symbol.clone().unwrap(),
                        observation.forwarder_diagnostic,
                    )
                })
                .collect::<Vec<_>>()
        };
        let both = vec![
            ("HeapAlloc".to_owned(), None),
            ("HeapFree".to_owned(), None),
        ];
        let dlls = [ntdll, kernel32];
        assert_eq!(names(&observe_budget(&dlls, &slots, Some(4)).0), both);
        // The first target takes 2 of 3 entries; the second does not fit.
        assert_eq!(
            names(&observe_budget(&dlls, &slots, Some(3)).0),
            vec![
                ("HeapAlloc".to_owned(), None),
                (
                    "RtlFreeHeap".to_owned(),
                    Some(ForwarderDiagnostic::ReachBudget { limit: 3 })
                ),
            ]
        );

        // Two KERNEL32 forwarders to one target: one entry (a marker), and no
        // rename, since the module has two candidate exports.
        let ntdll = dll(
            "ntdll.dll",
            NTDLL,
            vec![Function::Code(0x1100)],
            &[("RtlAllocateHeap", 0)],
        );
        let kernel32 = dll(
            "KERNEL32.dll",
            KERNEL32,
            vec![
                Function::Code(0x1100),
                forward("NTDLL.RtlAllocateHeap"),
                forward("NTDLL.RtlAllocateHeap"),
            ],
            &[("CloseHandle", 0), ("HeapAlloc", 1), ("HeapAlloc2", 2)],
        );
        let dlls = [ntdll, kernel32];
        let slots = [KERNEL32 + 0x1100, NTDLL + 0x1100];
        let kept = |budget| {
            let (observations, _) = observe_budget(&dlls, &slots, Some(budget));
            (
                observations[1].symbol.clone().unwrap(),
                observations[1].forwarder_diagnostic,
            )
        };
        assert_eq!(kept(1), ("RtlAllocateHeap".to_owned(), None));
        assert_eq!(
            kept(0),
            (
                "RtlAllocateHeap".to_owned(),
                Some(ForwarderDiagnostic::ReachBudget { limit: 0 })
            )
        );
    }
}
