//! Static v2 fingerprint features from the pinned Win64 PE analysis view.

use crate::analysis::{AnalysisError, AnalysisSnapshot, DisasmView, MAX_INSTRUCTION_COUNT};
use crate::cancellation::Cancellation;
use crate::disasm;
use crate::fingerprints::{self, OmissionReason};
use crate::ir;
use crate::pe::{self, metadata::ImportSymbol};
use iced_x86::{ConstantOffsets, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

pub const SCHEME: &str = "aletheia-fn-features-v2";
const MAX_FUNCTIONS: usize = 65_536;
const MAX_TOTAL_INSTRUCTIONS: usize = 8_000_000;
const MAX_EDGES: usize = 8192;
const MAX_LITERAL_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureBudgets {
    pub max_functions: usize,
    pub max_instructions_per_function: u32,
    pub max_edges_per_function: usize,
    pub max_total_instructions: usize,
}

impl Default for FeatureBudgets {
    fn default() -> Self {
        Self {
            max_functions: MAX_FUNCTIONS,
            max_instructions_per_function: 4096,
            max_edges_per_function: 2048,
            max_total_instructions: MAX_TOTAL_INSTRUCTIONS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Ir,
    Cfg,
    Mnemonic,
    MaskedBytes,
    Imports,
    Strings,
    Constants,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyFeatures {
    /// Sorted multiset of the observed features.
    pub hashes: Vec<u64>,
    pub minhash: [u32; 16],
    pub partial: bool,
}

impl FamilyFeatures {
    fn new(mut hashes: Vec<u64>, partial: bool) -> Self {
        hashes.sort_unstable();
        let minhash = minhash(&hashes);
        Self {
            hashes,
            minhash,
            partial,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ExactHashes {
    pub ir_sha256: Option<String>,
    pub cfg_sha256: Option<String>,
    pub masked_bytes_sha256: Option<String>,
    pub mnemonic_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportGrade {
    Declared,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CalleeRef {
    Direct {
        site_rva: u32,
        rva: u32,
    },
    Import {
        site_rva: u32,
        library: String,
        symbol: String,
        grade: ImportGrade,
    },
}

impl CalleeRef {
    fn site(&self) -> u32 {
        match self {
            Self::Direct { site_rva, .. } | Self::Import { site_rva, .. } => *site_rva,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionFeatures {
    pub rva: u32,
    pub size_bytes: u32,
    pub instructions: u32,
    pub blocks: u32,
    pub partial: bool,
    pub families: BTreeMap<Family, FamilyFeatures>,
    pub omitted: Vec<(Family, OmissionReason)>,
    pub exact: ExactHashes,
    pub callees: Vec<CalleeRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "budget", rename_all = "snake_case")]
pub enum FeatureStop {
    Functions { limit: usize, at: usize },
    TotalInstructions { limit: usize, at: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeatureIndex {
    pub feature_scheme: &'static str,
    pub functions: Vec<FunctionFeatures>,
    pub skipped: Vec<fingerprints::Omission>,
    pub instructions: usize,
    pub pending_functions: usize,
    pub complete: bool,
    pub stopped_by: Option<FeatureStop>,
}

#[derive(Clone, Copy)]
struct DataReference {
    site: u32,
    slot: u32,
    call: bool,
}

struct Pending {
    features: FunctionFeatures,
    references: Vec<DataReference>,
    instruction_limit_hit: bool,
}

/// Extract the selected roots, then visit file-backed direct callees in
/// discovery order. Results are returned in RVA order.
pub fn extract(
    snapshot: &AnalysisSnapshot,
    rvas: &[u32],
    budgets: &FeatureBudgets,
    cancel: Cancellation<'_>,
) -> Result<FeatureIndex, AnalysisError> {
    cancel.check()?;
    if !snapshot.pe.ok {
        return Err(AnalysisError::InvalidPe(
            snapshot.pe.error.clone().unwrap_or_default(),
        ));
    }
    if snapshot.pe.machine != 0x8664 {
        return Err(AnalysisError::UnsupportedIrMachine(snapshot.pe.machine));
    }
    let mut known: BTreeSet<_> = rvas.iter().copied().collect();
    let mut queue: VecDeque<_> = known.iter().copied().collect();
    let mut index = FeatureIndex {
        feature_scheme: SCHEME,
        functions: Vec::new(),
        skipped: Vec::new(),
        instructions: 0,
        pending_functions: 0,
        complete: true,
        stopped_by: None,
    };
    if queue.is_empty() {
        return Ok(index);
    }
    let mut metadata = Metadata::new(snapshot, cancel)?;
    let function_limit = budgets.max_functions.min(MAX_FUNCTIONS);
    let instruction_limit = budgets.max_total_instructions.min(MAX_TOTAL_INSTRUCTIONS);
    let per_function = budgets
        .max_instructions_per_function
        .clamp(1, MAX_INSTRUCTION_COUNT);
    let edge_limit = budgets.max_edges_per_function.min(MAX_EDGES);
    let mut pending = Vec::new();

    while let Some(&rva) = queue.front() {
        cancel.check()?;
        let visited = pending.len() + index.skipped.len();
        if visited == function_limit {
            index.stopped_by = Some(FeatureStop::Functions {
                limit: function_limit,
                at: visited,
            });
            break;
        }
        let remaining = instruction_limit - index.instructions;
        if remaining == 0 {
            index.stopped_by = Some(FeatureStop::TotalInstructions {
                limit: instruction_limit,
                at: index.instructions,
            });
            break;
        }
        queue.pop_front();
        let count = per_function.min(remaining as u32);
        let result = if rva == 0 || !snapshot.has_file_backed_code_at(rva) {
            Err(OmissionReason::UnmappedEntry)
        } else {
            match snapshot.fingerprint_function(rva, count, cancel) {
                Ok((view, function)) => Ok(analyze_function(
                    rva, &view, &function, &metadata, edge_limit, cancel,
                )?),
                Err(error @ AnalysisError::Cancelled(_)) => return Err(error),
                Err(_) => Err(OmissionReason::DecodeFailed),
            }
        };
        let analyzed = match result {
            Ok(record) => record,
            Err(reason) => {
                index.skipped.push(fingerprints::Omission { rva, reason });
                continue;
            }
        };
        index.instructions += analyzed.features.instructions as usize;
        for callee in &analyzed.features.callees {
            if let CalleeRef::Direct { rva, .. } = *callee
                && known.insert(rva)
            {
                queue.push_back(rva);
            }
        }
        let stopped_in_function =
            analyzed.instruction_limit_hit && index.instructions == instruction_limit;
        pending.push(analyzed);
        if stopped_in_function {
            index.stopped_by = Some(FeatureStop::TotalInstructions {
                limit: instruction_limit,
                at: index.instructions,
            });
            break;
        }
    }
    index.pending_functions = queue.len();
    index.complete = index.stopped_by.is_none();
    metadata.resolve_missing_imports(&pending, cancel)?;
    for mut record in pending {
        cancel.check()?;
        metadata.add_import_features(&mut record);
        index.functions.push(record.features);
    }
    index.functions.sort_unstable_by_key(|item| item.rva);
    index.skipped.sort_unstable_by_key(|item| item.rva);
    Ok(index)
}

const MINHASH_PRIME: u64 = (1 << 61) - 1;

fn minhash(hashes: &[u64]) -> [u32; 16] {
    fn seed(mut x: u64) -> u64 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    std::array::from_fn(|i| {
        let lane = 2 * i as u64;
        let a = 1 + seed(0xa1e7_1e1a_0002_0000 + lane) % (MINHASH_PRIME - 1);
        let b = seed(0xa1e7_1e1a_0002_0001 + lane) % MINHASH_PRIME;
        hashes
            .chunk_by(|left, right| left == right)
            .map(|group| {
                let hash = group[0];
                let value =
                    (u128::from(a) * u128::from(hash) + u128::from(b)) % u128::from(MINHASH_PRIME);
                (value >> 29) as u32
            })
            .min()
            .unwrap_or(u32::MAX)
    })
}

fn short_hash(value: &impl Serialize) -> u64 {
    hex_feature(&fingerprints::feature_hash(value))
}

fn hex_feature(text: &str) -> u64 {
    u64::from_str_radix(text, 16).expect("the fingerprint helper emits 16 hex digits")
}

struct Relocation {
    width: u32,
    pointer: Option<u32>,
}

#[derive(Clone, PartialEq, Eq)]
struct Import {
    library: String,
    symbol: String,
}

struct Metadata<'a> {
    snapshot: &'a AnalysisSnapshot,
    bytes: &'a [u8],
    relocations: BTreeMap<u32, Relocation>,
    relocations_partial: bool,
    imports: BTreeMap<u32, Option<Import>>,
    imports_partial: bool,
    normal_import_directory: bool,
}

impl<'a> Metadata<'a> {
    fn new(
        snapshot: &'a AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<Self, AnalysisError> {
        let report = snapshot.pe_metadata(cancel)?;
        let bytes = snapshot
            .file_bytes(0..snapshot.byte_len())
            .expect("snapshot owns this range");
        let mut metadata = Self {
            snapshot,
            bytes,
            relocations: BTreeMap::new(),
            relocations_partial: report
                .warnings
                .iter()
                .any(|warning| warning.to_ascii_lowercase().contains("base relocation")),
            imports: BTreeMap::new(),
            imports_partial: report
                .directories
                .iter()
                .any(|directory| matches!(directory.index, 1 | 13) && directory.span.is_none())
                || report.warnings.iter().any(|warning| {
                    let warning = warning.to_ascii_lowercase();
                    warning.starts_with("import fingerprint") || warning.contains("delay import")
                }),
            normal_import_directory: report
                .directories
                .iter()
                .any(|directory| directory.index == 1 && directory.span.is_some()),
        };
        for relocation in report.relocations {
            cancel.check()?;
            if !matches!(relocation.type_id, 1 | 2 | 3 | 4 | 10) {
                metadata.relocations_partial = true;
                continue;
            }
            let Some(span) = relocation.target else {
                continue;
            };
            let pointer = match (relocation.type_id, span.size) {
                (3, 4) => bytes
                    .get(span.file_offset..span.file_offset + 4)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(|bytes| u64::from(u32::from_le_bytes(bytes))),
                (10, 8) => bytes
                    .get(span.file_offset..span.file_offset + 8)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_le_bytes),
                _ => None,
            }
            .and_then(|address| metadata.va_to_rva(address));
            let rva = relocation.target_rva;
            let width = span.size as u32;
            metadata
                .relocations
                .entry(rva)
                .and_modify(|old| {
                    if old.width != width || old.pointer != pointer {
                        old.width = old.width.max(width);
                        old.pointer = None;
                    }
                })
                .or_insert(Relocation { width, pointer });
        }
        if let Some(normal) = report.import_fingerprint {
            for module in normal.modules {
                metadata.imports_partial |= module.entry_count != module.entries.len();
                for entry in module.entries {
                    metadata.insert_import(
                        entry.slot_rva,
                        module.library.to_ascii_lowercase(),
                        symbol(entry.symbol),
                    );
                }
            }
        }
        for module in report.delay_imports {
            for entry in module.entries {
                metadata.insert_import(
                    entry.slot.and_then(|slot| slot.rva),
                    module.library.to_ascii_lowercase(),
                    symbol(entry.symbol),
                );
            }
        }
        Ok(metadata)
    }

    fn insert_import(&mut self, rva: Option<u32>, library: String, symbol: String) {
        let Some(rva) = rva.filter(|rva| {
            pe::codeview::mapped_offset(self.bytes, &self.snapshot.pe, *rva, 8).is_some()
        }) else {
            self.imports_partial = true;
            return;
        };
        let label = Import { library, symbol };
        match self.imports.entry(rva) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Some(label));
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if entry.get().as_ref() != Some(&label) {
                    entry.insert(None);
                    self.imports_partial = true;
                }
            }
        }
    }

    fn resolve_missing_imports(
        &mut self,
        records: &[Pending],
        cancel: Cancellation<'_>,
    ) -> Result<(), AnalysisError> {
        if self.normal_import_directory {
            let mut wanted = BTreeSet::new();
            for record in records {
                cancel.check()?;
                wanted.extend(record.references.iter().filter_map(|item| {
                    (!self.imports.contains_key(&item.slot)).then_some(item.slot)
                }));
            }
            for (slot, (library, symbol)) in
                pe::resolve_import_slots(self.bytes, &self.snapshot.pe, &wanted)
            {
                self.insert_import(Some(slot), library.to_ascii_lowercase(), symbol);
            }
        }
        cancel.check()?;
        Ok(())
    }

    fn add_import_features(&self, record: &mut Pending) {
        let mut hashes = Vec::new();
        let mut previous_call = None;
        for reference in &record.references {
            let Some(Some(import)) = self.imports.get(&reference.slot) else {
                continue;
            };
            let symbol_hash = short_hash(&("import", &import.library, &import.symbol));
            hashes.push(symbol_hash);
            if reference.call {
                if let Some(previous) = previous_call {
                    hashes.push(short_hash(&("import_pair", previous, symbol_hash)));
                }
                previous_call = Some(symbol_hash);
                record.features.callees.push(CalleeRef::Import {
                    site_rva: reference.site,
                    library: import.library.clone(),
                    symbol: import.symbol.clone(),
                    grade: ImportGrade::Declared,
                });
            }
        }
        record
            .features
            .callees
            .sort_unstable_by_key(CalleeRef::site);
        record.features.families.insert(
            Family::Imports,
            FamilyFeatures::new(hashes, record.features.partial || self.imports_partial),
        );
    }

    fn va_to_rva(&self, address: u64) -> Option<u32> {
        address
            .checked_sub(self.snapshot.pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
    }

    fn intersecting_relocations(
        &self,
        rva: u32,
        size: usize,
    ) -> impl Iterator<Item = (Range<usize>, Option<u32>)> + '_ {
        let end = u64::from(rva) + size as u64;
        // Supported x86/x64 relocations occupy at most eight bytes.
        self.relocations
            .range(rva.saturating_sub(7)..)
            .take_while(move |&(&start, _)| u64::from(start) < end)
            .filter_map(move |(&start, relocation)| {
                let last = (u64::from(start) + u64::from(relocation.width)).min(end);
                let first = start.max(rva);
                (u64::from(first) < last).then(|| {
                    (
                        (first - rva) as usize..(last - u64::from(rva)) as usize,
                        relocation.pointer,
                    )
                })
            })
    }

    fn literal(&self, rva: u32) -> Option<String> {
        let pe = &self.snapshot.pe;
        let offset = pe::codeview::mapped_offset(self.bytes, pe, rva, 1)?;
        if !pe
            .sections
            .iter()
            .any(|section| section.readable && !section.executable && section.contains_rva(rva))
        {
            return None;
        }
        let (_, end) = pe::rva_range(&pe.sections, pe.size_of_headers, rva, 1, self.bytes.len())?;
        let bytes = &self.bytes[offset..end.min(offset + MAX_LITERAL_BYTES)];
        if let Some(length) = bytes.iter().position(|byte| *byte == 0)
            && length >= 4
            && bytes[..length]
                .iter()
                .all(|byte| (0x20..=0x7e).contains(byte))
        {
            pe::codeview::mapped_offset(self.bytes, pe, rva, length + 1)?;
            return Some(String::from_utf8_lossy(&bytes[..length]).into_owned());
        }
        let (pairs, _) = bytes.as_chunks::<2>();
        let count = pairs.iter().position(|unit| *unit == [0, 0])?;
        pe::codeview::mapped_offset(self.bytes, pe, rva, 2 * (count + 1))?;
        let units = pairs[..count].iter().copied().map(u16::from_le_bytes);
        let text = char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .ok()?;
        (text.chars().count() >= 4 && !text.chars().any(char::is_control)).then_some(text)
    }
}

fn symbol(symbol: ImportSymbol) -> String {
    match symbol {
        ImportSymbol::Name { text, .. } => text,
        ImportSymbol::Ordinal { ordinal } => format!("#{ordinal}"),
    }
}

#[derive(Clone, Copy, Serialize)]
struct InstructionShape {
    opcode: u32,
    operands: [u8; 5],
    prefix_flags: u8,
}

impl InstructionShape {
    fn new(instruction: &Instruction) -> Self {
        let mut operands = [u8::MAX; 5];
        for (slot, kind) in operands.iter_mut().zip(instruction.op_kinds()) {
            *slot = kind as u8;
        }
        Self {
            opcode: instruction.code() as u32,
            operands,
            prefix_flags: u8::from(instruction.has_lock_prefix())
                | (u8::from(instruction.has_rep_prefix()) << 1)
                | (u8::from(instruction.has_repne_prefix()) << 2),
        }
    }
}

fn analyze_function(
    rva: u32,
    view: &DisasmView,
    function: &ir::Function,
    metadata: &Metadata<'_>,
    edge_limit: usize,
    cancel: Cancellation<'_>,
) -> Result<Pending, AnalysisError> {
    let mut result = FunctionFeatures {
        rva,
        size_bytes: view.instructions.iter().map(|item| item.size).sum(),
        instructions: view.instructions.len() as u32,
        blocks: view.blocks.len() as u32,
        partial: view.base_rva != rva
            || !view.diagnostics.complete
            || view.diagnostics.invalid_instructions != 0,
        families: BTreeMap::new(),
        omitted: Vec::new(),
        exact: ExactHashes::default(),
        callees: Vec::new(),
    };
    let mut references = Vec::new();
    let (mut shapes, mut masked, mut strings, mut constants) =
        (BTreeMap::new(), Vec::new(), Vec::new(), Vec::new());
    let mut masked_digest = Sha256::new();
    for item in &view.instructions {
        cancel.check()?;
        let Some(site_rva) = metadata.va_to_rva(item.address) else {
            result.partial = true;
            continue;
        };
        let target = item
            .data_target
            .and_then(|address| metadata.va_to_rva(address));
        let mut literals = BTreeSet::new();
        if let Some(slot) = target {
            references.push(DataReference {
                site: site_rva,
                slot,
                call: item.is_call,
            });
            literals.insert(slot);
            if let Some(pointer) = metadata
                .relocations
                .get(&slot)
                .and_then(|relocation| relocation.pointer)
            {
                literals.insert(pointer);
            }
        }
        if item.is_direct_near_call
            && let Some(rva) = item.target.and_then(|address| metadata.va_to_rva(address))
            && rva != 0
            && metadata.snapshot.has_file_backed_code_at(rva)
        {
            result.callees.push(CalleeRef::Direct { site_rva, rva });
        }

        let mut decoder = Decoder::with_ip(64, &item.bytes, item.address, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid() || instruction.len() != item.bytes.len() {
            result.partial = true;
            continue;
        }
        let offsets = decoder.get_constant_offsets(&instruction);
        let mut masks = [false; 15];
        mask_encoded_addresses(&instruction, offsets, &mut masks);
        for (range, pointer) in metadata.intersecting_relocations(site_rva, item.bytes.len()) {
            masks[range].fill(true);
            literals.extend(pointer);
        }
        constants.extend(immediates(&instruction, offsets, &masks));
        let mut normalized = [0; 15];
        for (index, &byte) in item.bytes.iter().enumerate() {
            if !masks[index] {
                normalized[index] = byte;
            }
        }
        let normalized = &normalized[..item.bytes.len()];
        masked_digest.update(normalized);
        masked.push(short_hash(&("bytes", normalized)));
        shapes.insert(item.address, InstructionShape::new(&instruction));
        strings.extend(literals.into_iter().filter_map(|rva| {
            (!metadata.imports.contains_key(&rva))
                .then(|| metadata.literal(rva))
                .flatten()
                .map(|value| short_hash(&("literal", value)))
        }));
    }

    if shapes.is_empty() {
        result.omitted.extend(
            [
                Family::Mnemonic,
                Family::MaskedBytes,
                Family::Strings,
                Family::Constants,
            ]
            .map(|family| (family, OmissionReason::DecodeFailed)),
        );
    } else {
        let mnemonic_hashes = mnemonic_ngrams(view, &shapes);
        let masked_partial = result.partial || metadata.relocations_partial;
        if !result.partial {
            result.exact.mnemonic_sha256 =
                Some(fingerprints::digest(&shapes.values().collect::<Vec<_>>()));
        }
        if !masked_partial {
            result.exact.masked_bytes_sha256 = Some(format!("{:x}", masked_digest.finalize()));
        }
        result.families.extend([
            (
                Family::Mnemonic,
                FamilyFeatures::new(mnemonic_hashes, result.partial),
            ),
            (
                Family::MaskedBytes,
                FamilyFeatures::new(masked, masked_partial),
            ),
            (
                Family::Strings,
                FamilyFeatures::new(strings, masked_partial),
            ),
            (
                Family::Constants,
                FamilyFeatures::new(constants, masked_partial),
            ),
        ]);
    }
    add_ir_features(&mut result, view, function, edge_limit);
    result.omitted.sort_unstable_by_key(|(family, _)| *family);
    Ok(Pending {
        features: result,
        references,
        instruction_limit_hit: view.diagnostics.stop_reason
            == Some(disasm::DisassemblyStopReason::InstructionLimit),
    })
}

fn add_ir_features(
    result: &mut FunctionFeatures,
    view: &DisasmView,
    function: &ir::Function,
    edge_limit: usize,
) {
    match fingerprints::from_view(result.rva, view, function, edge_limit) {
        Ok(fingerprint) => {
            let ir = fingerprint
                .ir_features
                .iter()
                .map(|hash| hex_feature(hash))
                .collect();
            let cfg = fingerprint
                .cfg_features
                .iter()
                .map(|hash| hex_feature(hash))
                .collect();
            result
                .families
                .insert(Family::Ir, FamilyFeatures::new(ir, false));
            result
                .families
                .insert(Family::Cfg, FamilyFeatures::new(cfg, false));
            result.exact.ir_sha256 = Some(fingerprint.ir_sha256);
            result.exact.cfg_sha256 = Some(fingerprint.cfg_sha256);
        }
        Err(reason) => result
            .omitted
            .extend([Family::Ir, Family::Cfg].map(|family| (family, reason))),
    }
}

fn mnemonic_ngrams(view: &DisasmView, shapes: &BTreeMap<u64, InstructionShape>) -> Vec<u64> {
    let mut features: Vec<_> = shapes
        .values()
        .map(|shape| short_hash(&("opcode", shape)))
        .collect();
    for block in &view.blocks {
        for size in [2, 3] {
            for window in block.instructions.windows(size) {
                if let Some(gram) = window
                    .iter()
                    .map(|address| shapes.get(address))
                    .collect::<Option<Vec<_>>>()
                {
                    features.push(short_hash(&("opcodes", gram)));
                }
            }
        }
    }
    features
}

fn mask_encoded_addresses(
    instruction: &Instruction,
    offsets: ConstantOffsets,
    masks: &mut [bool; 15],
) {
    let near_branch = instruction.op_kinds().any(|kind| {
        matches!(
            kind,
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    });
    if near_branch && offsets.immediate_size() == 4 {
        let start = offsets.immediate_offset();
        masks[start..start + offsets.immediate_size()].fill(true);
    }
    if instruction.is_ip_rel_memory_operand() && offsets.has_displacement() {
        let start = offsets.displacement_offset();
        masks[start..start + offsets.displacement_size()].fill(true);
    }
}

fn immediates<'a>(
    instruction: &'a Instruction,
    offsets: ConstantOffsets,
    masks: &'a [bool; 15],
) -> impl Iterator<Item = u64> + 'a {
    let adjusts_stack = matches!(
        instruction.mnemonic(),
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::And
    ) && instruction.op0_kind() == OpKind::Register
        && matches!(instruction.op0_register(), Register::RSP | Register::RBP);
    instruction
        .op_kinds()
        .enumerate()
        .filter_map(move |(index, kind)| {
            let (offset, width) = match kind {
                OpKind::Immediate8_2nd => (offsets.immediate_offset2(), offsets.immediate_size2()),
                OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64 => (offsets.immediate_offset(), offsets.immediate_size()),
                _ => return None,
            };
            if width == 0 || masks[offset..offset + width].contains(&true) {
                return None;
            }
            let value = instruction.immediate(index as u32);
            let ones = u64::MAX >> ((8 - width) * 8);
            if value == 0
                || value & ones == ones
                || (value <= 16 && value.is_power_of_two())
                || (adjusts_stack && (value as i64).unsigned_abs() <= 0x1000)
            {
                return None;
            }
            Some(short_hash(&("immediate", value)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pe_builder::{BuiltPe, CODE, DIR_EXCEPTION, Import, PeBuilder, RDATA};

    const NEVER: Cancellation<'_> = Cancellation::NEVER;
    const ENTRY: u32 = 0x1000;

    fn snapshot(code: &[u8]) -> AnalysisSnapshot {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", code, CODE);
        builder.entry(text, 0);
        AnalysisSnapshot::from_bytes(builder.build().bytes)
    }

    fn features(snapshot: &AnalysisSnapshot, rvas: &[u32]) -> FeatureIndex {
        extract(snapshot, rvas, &FeatureBudgets::default(), NEVER).unwrap()
    }

    fn relative(next_rva: u32, target: u32) -> [u8; 4] {
        i32::try_from(i64::from(target) - i64::from(next_rva))
            .unwrap()
            .to_le_bytes()
    }

    fn patch_indirect_call(pe: &mut BuiltPe, site: u32, slot: u32) {
        let mut code = [0xff, 0x15, 0, 0, 0, 0, 0xc3];
        code[2..6].copy_from_slice(&relative(site + 6, slot));
        pe.patch(site, &code);
    }

    #[test]
    fn unsupported_wide_repeat_keeps_non_ir_families() {
        let snapshot = snapshot(&[0xf3, 0xa5, 0xc3]); // rep movsd
        let index = features(&snapshot, &[ENTRY]);
        assert!(index.complete);
        let function = &index.functions[0];
        assert!(!function.partial);
        assert_eq!(function.instructions, 2);
        assert_eq!(
            function.omitted,
            [
                (Family::Ir, OmissionReason::UnsupportedEffects),
                (Family::Cfg, OmissionReason::UnsupportedEffects),
            ]
        );
        assert!(!function.families[&Family::Mnemonic].hashes.is_empty());
        assert_eq!(function.families[&Family::MaskedBytes].hashes.len(), 2);
        assert!(function.exact.ir_sha256.is_none());
        assert!(function.exact.masked_bytes_sha256.is_some());
    }

    #[test]
    fn calls_to_different_iat_slots_have_distinct_import_features() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xcc; 0x50], CODE);
        builder.entry(text, 0);
        builder.import(
            "KERNEL32.dll",
            &[
                Import::named("GetTickCount"),
                Import::named("GetCurrentProcessId"),
            ],
        );
        let mut built = builder.build();
        let first = built.layout.imports[0].slots[0].slot_rva;
        let second = built.layout.imports[0].slots[1].slot_rva;
        patch_indirect_call(&mut built, ENTRY, first);
        patch_indirect_call(&mut built, ENTRY + 0x20, second);
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let index = features(&snapshot, &[ENTRY + 0x20, ENTRY]);
        let [left, right] = index.functions.as_slice() else {
            panic!("expected two caller functions")
        };
        let left_imports = &left.families[&Family::Imports];
        let right_imports = &right.families[&Family::Imports];
        assert_eq!(
            left_imports.hashes,
            [short_hash(&("import", "kernel32.dll", "GetTickCount"))]
        );
        assert_eq!(
            right_imports.hashes,
            [short_hash(&(
                "import",
                "kernel32.dll",
                "GetCurrentProcessId"
            ))]
        );
        assert!(!left_imports.partial && !right_imports.partial);
        assert_ne!(left_imports.minhash, right_imports.minhash);
        assert_eq!(
            left.exact.masked_bytes_sha256,
            right.exact.masked_bytes_sha256
        );
        assert_eq!(
            left.callees,
            [CalleeRef::Import {
                site_rva: ENTRY,
                library: "kernel32.dll".into(),
                symbol: "GetTickCount".into(),
                grade: ImportGrade::Declared,
            }]
        );
    }

    #[test]
    fn delay_imports_and_call_order_bigrams_are_resolved() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xcc; 16], CODE);
        let delay = builder.section(".didat", &[0; 0xc0], RDATA);
        let rva = builder.section_rva(delay);
        builder.entry(text, 0).directory(13, delay, 0, 64);
        builder.import("Kernel32.dll", &[Import::Ordinal(17)]);
        let mut built = builder.build();
        let direct = built.layout.imports[0].slots[0].slot_rva;
        for (offset, value) in [(0, 1), (4, rva + 0x60), (12, rva + 0x80), (16, rva + 0x90)] {
            built.patch(rva + offset, &value.to_le_bytes());
        }
        built.patch(rva + 0x60, b"User32.dll\0");
        let thunk = u64::from(rva + 0xa0).to_le_bytes();
        built.patch(rva + 0x80, &thunk);
        built.patch(rva + 0x90, &thunk);
        built.patch(rva + 0xa0, b"\0\0MessageBeep\0");
        patch_indirect_call(&mut built, ENTRY, direct);
        patch_indirect_call(&mut built, ENTRY + 6, rva + 0x80);
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let report = features(&snapshot, &[ENTRY]);
        let function = &report.functions[0];
        let first = short_hash(&("import", "kernel32.dll", "#17"));
        let second = short_hash(&("import", "user32.dll", "MessageBeep"));
        let mut expected = [first, second, short_hash(&("import_pair", first, second))];
        expected.sort_unstable();
        assert_eq!(function.families[&Family::Imports].hashes, expected);
        assert_eq!(
            function
                .callees
                .iter()
                .map(CalleeRef::site)
                .collect::<Vec<_>>(),
            [ENTRY, ENTRY + 6]
        );
    }

    #[test]
    fn normal_import_fallback_recovers_a_referenced_slot_beyond_the_evidence_cap() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xcc; 7], CODE);
        builder.entry(text, 0);
        let mut symbols = vec![Import::Ordinal(1); 4096];
        symbols.push(Import::Ordinal(29));
        builder.import("fixture.dll", &symbols);
        let mut built = builder.build();
        let slot = built.layout.imports[0].slots[4096].slot_rva;
        patch_indirect_call(&mut built, ENTRY, slot);
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let report = features(&snapshot, &[ENTRY]);
        let imports = &report.functions[0].families[&Family::Imports];
        assert_eq!(
            imports.hashes,
            [short_hash(&("import", "fixture.dll", "#29"))]
        );
        assert!(imports.partial);
    }

    #[test]
    fn moved_code_masks_relative_targets_and_base_relocations() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xcc; 0x110], CODE);
        let mut data = [0; 64];
        data[..12].copy_from_slice(b"text ribbon\0");
        for (slot, unit) in data[16..]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip("wide label".encode_utf16())
        {
            *slot = unit.to_le_bytes();
        }
        let read_only = builder.section(".rdata", &data, RDATA);
        let data_rva = builder.section_rva(read_only);
        let reloc = builder.section(".reloc", &[0; 12], RDATA);
        let relocation_rva = builder.section_rva(reloc);
        builder.entry(text, 0).directory(5, reloc, 0, 12);
        let mut built = builder.build();
        let relocations = [
            ENTRY.to_le_bytes().to_vec(),
            12_u32.to_le_bytes().to_vec(),
            0xa00e_u16.to_le_bytes().to_vec(),
            0xa08e_u16.to_le_bytes().to_vec(),
        ]
        .concat();
        built.patch(relocation_rva, &relocations);
        let leaf = ENTRY + 0x100;
        built.patch(leaf, &[0xc3]);
        for (site, literal) in [(ENTRY, data_rva + 16), (ENTRY + 0x80, data_rva)] {
            let mut code = [0_u8; 23];
            code[..3].copy_from_slice(&[0x48, 0x8d, 0x0d]);
            code[3..7].copy_from_slice(&relative(site + 7, data_rva));
            code[7] = 0xe8;
            code[8..12].copy_from_slice(&relative(site + 12, leaf));
            code[12..14].copy_from_slice(&[0x48, 0xba]);
            code[14..22]
                .copy_from_slice(&(built.layout.image_base + u64::from(literal)).to_le_bytes());
            code[22] = 0xc3;
            built.patch(site, &code);
        }
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let index = features(&snapshot, &[ENTRY, ENTRY + 0x80]);
        let [left, right, callee] = index.functions.as_slice() else {
            panic!("expected moved functions and the shared leaf")
        };
        assert_eq!(callee.rva, leaf);
        assert!(left.exact.masked_bytes_sha256.is_some());
        assert_eq!(
            left.exact.masked_bytes_sha256,
            right.exact.masked_bytes_sha256
        );
        assert_eq!(
            left.families[&Family::MaskedBytes],
            right.families[&Family::MaskedBytes]
        );
        assert!(left.families[&Family::Constants].hashes.is_empty());
        let mut expected = [
            short_hash(&("literal", "text ribbon")),
            short_hash(&("literal", "wide label")),
        ];
        expected.sort_unstable();
        assert_eq!(left.families[&Family::Strings].hashes, expected);
    }

    #[test]
    fn masked_bytes_keep_short_branch_displacements() {
        let left = snapshot(&[0xeb, 0x01, 0xcc, 0xc3]);
        let right = snapshot(&[0xeb, 0x02, 0xcc, 0xcc, 0xc3]);
        let hash = |sample| {
            features(sample, &[ENTRY]).functions[0]
                .exact
                .masked_bytes_sha256
                .clone()
                .unwrap()
        };
        assert_ne!(hash(&left), hash(&right));
    }

    #[test]
    fn v2_traverses_functions_over_the_v1_instruction_limit() {
        let mut code = vec![0x90; 300];
        code.push(0xc3);
        let snapshot = snapshot(&code);
        let v1 = fingerprints::index(&snapshot, &[ENTRY], NEVER).unwrap();
        assert_eq!(v1.skipped[0].reason, OmissionReason::PartialTraversal);
        let v2 = features(&snapshot, &[ENTRY]);
        assert_eq!(v2.instructions, 301);
        assert_eq!(v2.functions[0].instructions, 301);
        assert!(!v2.functions[0].partial);
        assert_eq!(v2.functions[0].families.len(), 7);
        assert!(v2.functions[0].exact.ir_sha256.is_some());
    }

    #[test]
    fn direct_call_closure_reaches_leaf_without_pdata() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xcc; 0x60], CODE);
        let pdata = builder.section(".pdata", &[0; 12], RDATA);
        let xdata = builder.section(".xdata", &[1, 0, 0, 0], RDATA);
        let pdata_rva = builder.section_rva(pdata);
        let xdata_rva = builder.section_rva(xdata);
        builder
            .entry(text, 0)
            .directory(DIR_EXCEPTION, pdata, 0, 12);
        let mut built = builder.build();
        let leaf = ENTRY + 0x40;
        let mut caller = [0xe8, 0, 0, 0, 0, 0xc3];
        caller[1..5].copy_from_slice(&relative(ENTRY + 5, leaf));
        built.patch(ENTRY, &caller);
        built.patch(leaf, &[0xb8, 42, 0, 0, 0, 0xc3]);
        for (index, value) in [ENTRY, ENTRY + 6, xdata_rva].into_iter().enumerate() {
            built.patch(pdata_rva + index as u32 * 4, &value.to_le_bytes());
        }
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let extracted = features(&snapshot, &[ENTRY]);
        assert_eq!(
            extracted
                .functions
                .iter()
                .map(|entry| entry.rva)
                .collect::<Vec<_>>(),
            [ENTRY, leaf]
        );
        assert_eq!(
            extracted.functions[0].callees,
            [CalleeRef::Direct {
                site_rva: ENTRY,
                rva: leaf
            }]
        );
        assert!(extracted.functions[1].exact.ir_sha256.is_some());
    }

    #[test]
    fn budgets_keep_partial_evidence_and_explain_missing_families() {
        let snapshot = snapshot(&[0x31, 0xc0, 0x74, 1, 0xc3, 0xc3]);
        let edges = FeatureBudgets {
            max_edges_per_function: 0,
            ..FeatureBudgets::default()
        };
        let index = extract(&snapshot, &[ENTRY], &edges, NEVER).unwrap();
        assert_eq!(
            index.functions[0].omitted,
            [
                (Family::Ir, OmissionReason::FeatureLimit),
                (Family::Cfg, OmissionReason::FeatureLimit)
            ]
        );
        assert!(index.functions[0].exact.masked_bytes_sha256.is_some());

        let total = FeatureBudgets {
            max_total_instructions: 2,
            ..FeatureBudgets::default()
        };
        let limited = extract(&snapshot, &[ENTRY], &total, NEVER).unwrap();
        assert!(!limited.complete);
        assert_eq!(
            limited.stopped_by,
            Some(FeatureStop::TotalInstructions { limit: 2, at: 2 })
        );
        let function = &limited.functions[0];
        assert!(function.partial);
        assert!(function.families[&Family::Mnemonic].partial);
        assert!(function.exact.masked_bytes_sha256.is_none());

        let functions = FeatureBudgets {
            max_functions: 1,
            ..FeatureBudgets::default()
        };
        let limited = extract(&snapshot, &[ENTRY + 4, ENTRY, ENTRY], &functions, NEVER).unwrap();
        assert_eq!(limited.pending_functions, 1);
        assert_eq!(
            limited.stopped_by,
            Some(FeatureStop::Functions { limit: 1, at: 1 })
        );
        assert_eq!(limited.functions[0].rva, ENTRY);
    }

    #[test]
    fn constants_exclude_relocated_operands_and_small_stack_adjustments() {
        let snapshot = snapshot(&[
            0xb8, 42, 0, 0, 0, // mov eax,42
            0xb9, 1, 0, 0, 0, // mov ecx,1
            0xba, 8, 0, 0, 0, // mov edx,8
            0x48, 0x83, 0xec, 0x28, // sub rsp,40
            0x48, 0x83, 0xc4, 0x28, // add rsp,40
            0x3d, 0x34, 0x12, 0, 0, // cmp eax,0x1234
            0xc3,
        ]);
        let report = features(&snapshot, &[ENTRY]);
        let mut expected = [
            short_hash(&("immediate", 42_u64)),
            short_hash(&("immediate", 0x1234_u64)),
        ];
        expected.sort_unstable();
        assert_eq!(
            report.functions[0].families[&Family::Constants].hashes,
            expected
        );
    }
}
