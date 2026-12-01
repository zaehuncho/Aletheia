//! Static analysis of captured bytes with explicit virtual mappings.

use crate::analysis::{DisasmView, MAX_INSTRUCTION_COUNT, MAX_MAPPED_CODE_BYTES, NativeIrAnalysis};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::{self, DecompiledFunction};
use crate::disasm::{self, CodeRegion, DisassemblyLimits};
use crate::ir;
use crate::references::{CrossReference, ReferenceDetail, ReferenceKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ops::Range;

pub mod imports;

const MAGIC: &[u8; 8] = b"ALTR\x01\r\n\0";
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = MAX_MAPPED_CODE_BYTES;
pub(crate) const MAX_MAPPINGS: usize = 256;
pub(crate) const MAX_IMPORTS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub machine: Machine,
    pub entry_va: u64,
    pub mappings: Vec<Mapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<Capture>,
    #[serde(default)]
    pub imports: Imports,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Machine {
    X86,
    X64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub base_va: u64,
    pub memory_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Backing>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backing {
    pub offset: u32,
    pub byte_len: u32,
}

impl Backing {
    fn range(self) -> Range<usize> {
        self.offset as usize..self.offset as usize + self.byte_len as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_entry_va: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Imports {
    pub coverage: Coverage,
    #[serde(default)]
    pub entries: Vec<Import>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconstruction: Option<imports::Reconstruction>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    #[default]
    Unavailable,
    Partial,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub slot_va: u64,
    pub library: String,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_va: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub sha256: String,
    pub payload_bytes: usize,
    /// Offset of the concatenated captured payload inside the artifact file.
    #[serde(default)]
    pub payload_file_offset: usize,
    pub partial_mappings: bool,
    pub manifest: Manifest,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconstructed_imports: Vec<imports::Observation>,
}

impl Metadata {
    pub fn contains_captured_file_range(&self, range: &Range<usize>) -> bool {
        if self.payload_file_offset < 12 || range.is_empty() {
            return false;
        }
        let Some(start) = range.start.checked_sub(self.payload_file_offset) else {
            return false;
        };
        let end = range.end - self.payload_file_offset;
        end <= self.payload_bytes
            && self.manifest.mappings.iter().any(|mapping| {
                mapping.payload.is_some_and(|backing| {
                    start as u64 >= u64::from(backing.offset)
                        && end as u64 <= u64::from(backing.offset) + u64::from(backing.byte_len)
                })
            })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("invalid recovered artifact: {0}")]
    Invalid(&'static str),
    #[error("invalid recovered manifest: {0}")]
    Manifest(#[from] serde_json::Error),
    #[error("address {0:#x} has no captured executable bytes")]
    Unmapped(u64),
    #[error("recovered-code IR requires x64 captured bytes")]
    UnsupportedIr,
}

pub fn is_artifact(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC[..4])
}

/// Package an existing manifest and its bytes without reading any paths.
pub fn encode(manifest_json: &[u8], payload: &[u8]) -> Result<Vec<u8>, Error> {
    if manifest_json.len() > MAX_MANIFEST_BYTES || payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::Invalid("manifest or payload exceeds its byte limit"));
    }
    let manifest: Manifest = serde_json::from_slice(manifest_json)?;
    validate(&manifest, payload.len())?;
    let mut artifact = Vec::with_capacity(12 + manifest_json.len() + payload.len());
    artifact.extend_from_slice(MAGIC);
    artifact.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    artifact.extend_from_slice(manifest_json);
    artifact.extend_from_slice(payload);
    Ok(artifact)
}

pub struct Snapshot {
    raw: Vec<u8>,
    metadata: Metadata,
}

impl Snapshot {
    pub fn from_bytes(raw: Vec<u8>, cancel: Cancellation<'_>) -> Result<Self, Error> {
        cancel.check()?;
        let data = raw
            .strip_prefix(MAGIC)
            .ok_or(Error::Invalid("unrecognized artifact header or version"))?;
        let (length, data) = data
            .split_first_chunk::<4>()
            .ok_or(Error::Invalid("truncated artifact header"))?;
        let manifest_len = u32::from_le_bytes(*length) as usize;
        let (manifest, payload) = data
            .split_at_checked(manifest_len)
            .filter(|(_, payload)| {
                manifest_len <= MAX_MANIFEST_BYTES && payload.len() <= MAX_PAYLOAD_BYTES
            })
            .ok_or(Error::Invalid(
                "manifest or payload is truncated or over limits",
            ))?;
        let manifest: Manifest = serde_json::from_slice(manifest)?;
        validate(&manifest, payload.len())?;
        let payload_file_offset = 12 + manifest_len;
        let reconstructed_imports = match &manifest.imports.reconstruction {
            Some(options) => options.observe(
                manifest.machine,
                &manifest.mappings,
                payload,
                payload_file_offset,
                cancel,
            )?,
            None => Vec::new(),
        };
        let partial_mappings = manifest.mappings.iter().any(|mapping| {
            mapping.payload.map_or(0, |data| u64::from(data.byte_len)) < mapping.memory_size
        });
        let mut digest = Sha256::new();
        for bytes in raw.chunks(64 * 1024) {
            cancel.check()?;
            digest.update(bytes);
        }
        Ok(Self {
            metadata: Metadata {
                sha256: format!("{:x}", digest.finalize()),
                payload_bytes: payload.len(),
                payload_file_offset,
                partial_mappings,
                manifest,
                reconstructed_imports,
            },
            raw,
        })
    }

    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub fn byte_len(&self) -> usize {
        self.raw.len()
    }

    pub fn matches_bytes(&self, bytes: &[u8]) -> bool {
        self.raw == bytes
    }

    pub fn captured_file_bytes(&self, range: Range<usize>) -> Option<&[u8]> {
        self.metadata
            .contains_captured_file_range(&range)
            .then(|| self.raw.get(range))
            .flatten()
    }

    pub fn disassemble(
        &self,
        address: u64,
        count: u32,
        follow_calls: bool,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, Error> {
        let manifest = &self.metadata.manifest;
        let entry = if address == 0 {
            manifest.entry_va
        } else {
            address
        };
        let payload = &self.raw[self.metadata.payload_file_offset..];
        let regions: Vec<_> = manifest
            .mappings
            .iter()
            .filter_map(|mapping| {
                let backing = mapping.payload.filter(|_| mapping.executable)?;
                Some(CodeRegion {
                    base: mapping.base_va,
                    bytes: &payload[backing.range()],
                })
            })
            .collect();
        let has_code = |va| {
            regions
                .iter()
                .any(|region| va >= region.base && va - region.base < region.bytes.len() as u64)
        };
        if !has_code(entry) {
            return Err(Error::Unmapped(entry));
        }
        let count = count.clamp(1, MAX_INSTRUCTION_COUNT) as usize;
        let result = disasm::disassemble_regions_cancellable(
            &regions,
            &[entry],
            if manifest.machine == Machine::X64 {
                64
            } else {
                32
            },
            DisassemblyLimits {
                max_instructions: count,
                max_decode_attempts: count * 4,
                max_work_items: count * 4 + 64,
                follow_calls,
            },
            cancel,
        )?;
        let mut warnings = Vec::new();
        if self.metadata.partial_mappings {
            warnings.push(
                "Some mapped memory was not captured. Analysis uses only captured bytes.".into(),
            );
        }
        if let Some(reason) = result.diagnostics.stop_reason {
            warnings.push(format!("Instruction analysis stopped at {reason:?}."));
        }
        if result.diagnostics.out_of_range_targets != 0 {
            warnings.push("Some instruction targets lie outside captured executable bytes.".into());
        }
        if result.diagnostics.invalid_instructions != 0 {
            warnings.push("Invalid instructions stopped one or more decoded paths.".into());
        }
        let imports: BTreeMap<_, _> = manifest
            .imports
            .entries
            .iter()
            .map(|import| (import.slot_va, import))
            .collect();
        let reconstructed: BTreeMap<_, _> = self
            .metadata
            .reconstructed_imports
            .iter()
            .map(|observation| (observation.slot_va, observation))
            .collect();
        let mut references = Vec::new();
        for instruction in &result.instructions {
            cancel.check()?;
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
                    code_target: has_code(target),
                    detail: None,
                });
            }
            if let Some(slot) = instruction.data_target {
                let detail = if let Some(observation) = reconstructed.get(&slot) {
                    Some(ReferenceDetail::RecoveredImport {
                        observation: (*observation).clone(),
                    })
                } else {
                    imports.get(&slot).map(|import| ReferenceDetail::Import {
                        library: import.library.clone(),
                        symbol: import.symbol.clone(),
                        prototype: None,
                        demangled: crate::symbols::demangle(&import.symbol),
                    })
                };
                if detail.is_some() {
                    references.push(CrossReference {
                        source: instruction.address,
                        target: slot,
                        kind: ReferenceKind::Data,
                        code_target: false,
                        detail,
                    });
                }
            }
        }
        Ok(DisasmView {
            base_rva: 0,
            entry_va: Some(entry),
            blocks: disasm::build_cfg(&result.instructions),
            instructions: result.instructions,
            function_entries: result.function_entries,
            references,
            jump_tables: Vec::new(),
            indirect_targets: Vec::new(),
            seh: None,
            cxx_eh: None,
            diagnostics: result.diagnostics,
            warnings,
        })
    }

    pub fn analyze_ir(
        &self,
        address: u64,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<NativeIrAnalysis, Error> {
        let view = self.disassemble(address, count, false, cancel)?;
        self.lift(&view, cancel)
    }

    fn lift(&self, view: &DisasmView, cancel: Cancellation<'_>) -> Result<NativeIrAnalysis, Error> {
        if self.metadata.manifest.machine != Machine::X64 {
            return Err(Error::UnsupportedIr);
        }
        let ir = ir::lift_function(
            None,
            view.entry_va.unwrap(),
            &view.instructions,
            view.warnings.clone(),
            cancel,
        )?;
        let (frame, _) = ir::frame::recover(&ir, Ok(None), cancel)?;
        Ok(NativeIrAnalysis { ir, frame })
    }

    pub fn decompile(
        &self,
        address: u64,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<DecompiledFunction, Error> {
        let view = self.disassemble(address, count, false, cancel)?;
        let name = format!("func_{:x}", view.entry_va.unwrap());
        if self.metadata.manifest.machine == Machine::X86 {
            return Ok(decompile::decompile(
                &name,
                &view.instructions,
                &view.blocks,
            ));
        }
        let lifted = self.lift(&view, cancel)?;
        Ok(decompile::native::render(
            &name,
            &lifted.ir,
            &lifted.frame,
            &view.instructions,
            None,
            cancel,
        )?)
    }
}

pub(crate) fn clean_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

fn validate(manifest: &Manifest, payload_len: usize) -> Result<(), Error> {
    if manifest.mappings.is_empty() || manifest.mappings.len() > MAX_MAPPINGS {
        return Err(Error::Invalid(
            "mapping count is outside the supported range",
        ));
    }
    let va_limit = if manifest.machine == Machine::X86 {
        1u64 << 32
    } else {
        u64::MAX
    };
    let mut virtual_ranges = Vec::new();
    let mut file_ranges = Vec::new();
    let mut entry_backed = false;
    for mapping in &manifest.mappings {
        let end = mapping
            .base_va
            .checked_add(mapping.memory_size)
            .filter(|&end| end > mapping.base_va && end <= va_limit)
            .ok_or(Error::Invalid("invalid virtual mapping span"))?;
        virtual_ranges.push(mapping.base_va..end);
        if let Some(backing) = mapping.payload {
            if backing.byte_len == 0
                || u64::from(backing.byte_len) > mapping.memory_size
                || u64::from(backing.offset) + u64::from(backing.byte_len) > payload_len as u64
            {
                return Err(Error::Invalid("invalid captured payload span"));
            }
            file_ranges.push(backing.range());
            entry_backed |= mapping.executable
                && (mapping.base_va..mapping.base_va + u64::from(backing.byte_len))
                    .contains(&manifest.entry_va);
        }
    }
    virtual_ranges.sort_unstable_by_key(|range| range.start);
    if virtual_ranges
        .windows(2)
        .any(|pair| pair[0].end > pair[1].start)
    {
        return Err(Error::Invalid("virtual mappings overlap"));
    }
    file_ranges.sort_unstable_by_key(|range| range.start);
    if file_ranges.first().is_none_or(|range| range.start != 0)
        || file_ranges
            .last()
            .is_none_or(|range| range.end != payload_len)
        || file_ranges
            .windows(2)
            .any(|pair| pair[0].end != pair[1].start)
    {
        return Err(Error::Invalid(
            "payload spans overlap or leave bytes unassigned",
        ));
    }
    if !entry_backed {
        return Err(Error::Unmapped(manifest.entry_va));
    }
    if let Some(capture) = &manifest.capture
        && (capture.parent_sha256.as_ref().is_some_and(|hash| {
            hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) || capture
            .event
            .as_ref()
            .is_some_and(|event| !clean_text(event))
            || capture
                .observed_entry_va
                .is_some_and(|entry| entry >= va_limit))
    {
        return Err(Error::Invalid("invalid capture provenance"));
    }
    let imports = &manifest.imports;
    if let Some(options) = &imports.reconstruction {
        options.validate(manifest.machine, va_limit, &virtual_ranges)?;
    }
    if imports.entries.len() > MAX_IMPORTS
        || (imports.coverage == Coverage::Unavailable && !imports.entries.is_empty())
    {
        return Err(Error::Invalid("invalid import inventory or coverage"));
    }
    let slot_size = if manifest.machine == Machine::X86 {
        4
    } else {
        8
    };
    let mut slots = std::collections::BTreeSet::new();
    for import in &imports.entries {
        if !clean_text(&import.library)
            || !clean_text(&import.symbol)
            || import.target_va.is_some_and(|target| target >= va_limit)
            || !slots.insert(import.slot_va)
            || !virtual_ranges.iter().any(|range| {
                range.contains(&import.slot_va)
                    && import
                        .slot_va
                        .checked_add(slot_size)
                        .is_some_and(|end| end <= range.end)
            })
        {
            return Err(Error::Invalid(
                "invalid or duplicate import slot in captured mappings",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mutations as mutations;

    const ENTRY: u64 = 0x6000_0000_1000;
    const FAR: u64 = 0x7200_0000_1000;

    fn manifest() -> Manifest {
        serde_json::from_value(serde_json::json!({
            "machine": "x64", "entry_va": ENTRY,
            "mappings": [
                {"base_va": ENTRY, "memory_size": 32, "readable": true, "writable": false, "executable": true,
                    "payload": {"offset": 0, "byte_len": 17}},
                {"base_va": ENTRY+0x2000, "memory_size": 1, "readable": true, "writable": false, "executable": true,
                    "payload": {"offset": 17, "byte_len": 1}},
                {"base_va": ENTRY+0x3000, "memory_size": 8, "readable": true, "writable": true, "executable": false},
                {"base_va": FAR, "memory_size": 1, "readable": true, "writable": false, "executable": true,
                    "payload": {"offset": 18, "byte_len": 1}},
            ],
            "capture": {"event": "fixture", "observed_entry_va": ENTRY+1, "parent_sha256": "a".repeat(64)},
            "imports": {"coverage": "partial", "entries": [
                {"slot_va": ENTRY+0x3000, "library": "fixture.dll", "symbol": "CopiedName"}
            ]}
        })).unwrap()
    }

    fn encoded(manifest: &Manifest) -> Result<Vec<u8>, Error> {
        encode(
            &serde_json::to_vec(manifest).unwrap(),
            &[
                0xe8, 0xfb, 0x1f, 0, 0, // call ENTRY+0x2000
                0xff, 0x15, 0xf5, 0x2f, 0, 0, // call captured import slot
                0xb8, 42, 0, 0, 0, 0xc3, // mov eax,42; ret
                0xc3, 0xc3, // separately mapped functions
            ],
        )
    }

    #[test]
    fn recovered_views_keep_absolute_addresses_and_capture_metadata() {
        let manifest = manifest();
        let raw = encoded(&manifest).unwrap();
        let snapshot = Snapshot::from_bytes(raw.clone(), Cancellation::NEVER).unwrap();
        assert!(snapshot.matches_bytes(&raw));
        assert_eq!(
            snapshot.metadata.sha256,
            format!("{:x}", Sha256::digest(&raw))
        );
        assert_eq!(snapshot.metadata.manifest, manifest);
        assert!(snapshot.metadata.partial_mappings);
        let payload = snapshot.metadata.payload_file_offset;
        assert_eq!(payload, 12 + serde_json::to_vec(&manifest).unwrap().len());
        assert_eq!(
            snapshot.captured_file_bytes(payload + 11..payload + 17),
            Some(&[0xb8, 42, 0, 0, 0, 0xc3][..])
        );
        assert!(
            snapshot
                .captured_file_bytes(payload - 1..payload + 1)
                .is_none()
        );
        assert!(
            snapshot
                .captured_file_bytes(payload + 16..payload + 18)
                .is_none()
        );
        assert!(
            snapshot
                .captured_file_bytes(payload + 19..payload + 20)
                .is_none()
        );
        let view = snapshot
            .disassemble(0, 32, true, Cancellation::NEVER)
            .unwrap();
        assert_eq!(view.entry_va, Some(ENTRY));
        assert!(
            view.instructions
                .iter()
                .any(|i| i.address == ENTRY + 0x2000)
        );
        assert!(view.references.iter().any(|edge| {
            edge.source == ENTRY + 5 && edge.target == ENTRY + 0x3000
                && matches!(&edge.detail, Some(ReferenceDetail::Import { symbol, .. }) if symbol == "CopiedName")
        }));
        let scoped = snapshot
            .disassemble(0, 32, false, Cancellation::NEVER)
            .unwrap();
        assert!(
            !scoped
                .instructions
                .iter()
                .any(|i| i.address == ENTRY + 0x2000)
        );
        assert_eq!(
            snapshot
                .disassemble(FAR, 32, false, Cancellation::NEVER)
                .unwrap()
                .entry_va,
            Some(FAR)
        );
        assert!(matches!(
            snapshot.disassemble(ENTRY + 17, 32, false, Cancellation::NEVER),
            Err(Error::Unmapped(_))
        ));
        assert!(matches!(
            snapshot.disassemble(ENTRY + 0x3000, 32, false, Cancellation::NEVER),
            Err(Error::Unmapped(_))
        ));
        let ir = snapshot.analyze_ir(0, 32, Cancellation::NEVER).unwrap();
        assert!(ir.ir.instructions.iter().all(|i| i.source.rva.is_none()));
        let pseudo = snapshot.decompile(0, 32, Cancellation::NEVER).unwrap();
        assert!(pseudo.source.contains("return eax;"));
        assert!(
            pseudo
                .source_locations
                .iter()
                .any(|location| location.address == ENTRY)
        );
    }

    #[test]
    fn rejects_unbound_or_conflicting_capture_metadata() {
        let mut bad = manifest();
        bad.mappings[1].base_va = ENTRY + 16;
        assert!(encoded(&bad).is_err());
        let mut bad = manifest();
        bad.mappings[1].payload.as_mut().unwrap().offset = 16;
        assert!(encoded(&bad).is_err());
        let mut bad = manifest();
        bad.entry_va = ENTRY + 17;
        assert!(encoded(&bad).is_err());
        let mut bad = manifest();
        bad.imports.coverage = Coverage::Unavailable;
        assert!(encoded(&bad).is_err());
        let mut bad = manifest();
        bad.capture.as_mut().unwrap().parent_sha256 = Some("invalid".into());
        assert!(encoded(&bad).is_err());
        let mut raw = encoded(&manifest()).unwrap();
        raw.pop();
        assert!(Snapshot::from_bytes(raw, Cancellation::NEVER).is_err());
    }

    fn x64_reconstruction_fixture() -> (Manifest, Vec<u8>) {
        use imports::{Module, Reconstruction, SlotRange};

        let slot = ENTRY + 0x3000;
        let mut payload = vec![0xff, 0x15, 0xfa, 0x2f, 0, 0, 0xc3]; // call [slot]; ret
        let slots_offset = payload.len() as u32;
        let values = [
            FAR + 0x1100,          // named export
            FAR + 0x1150,          // ordinal-only export
            FAR + 0x450,           // forwarder string
            FAR + 0x1200,          // in module, no export
            FAR + 0x1170,          // two ordinals with the same address
            FAR + 0x8100,          // listed module with no PE headers captured
            0xf123_4567_89ab_cdef, // exact pointer outside reported modules
            0,
        ];
        for value in values {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        let image_offset = payload.len() as u32;
        let mut image = vec![0u8; 0x670];
        image[..2].copy_from_slice(b"MZ");
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        image[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        image[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        image[0x620..0x62d].copy_from_slice(b"FixtureEntry\0");
        for (at, value) in [
            (0x3c, 0x80u32),
            (0x104, 16),
            (0x108, 0x400),
            (0x10c, 0x180),
            (0x410, 7),
            (0x414, 5),
            (0x418, 1),
            (0x41c, 0x500),
            (0x420, 0x540),
            (0x424, 0x550),
            (0x500, 0x1100),
            (0x504, 0x1150),
            (0x508, 0x450),
            (0x50c, 0x1170),
            (0x510, 0x1170),
            (0x540, 0x620),
        ] {
            image[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(&image);
        let mappings = vec![
            Mapping {
                base_va: ENTRY,
                memory_size: 7,
                readable: true,
                writable: false,
                executable: true,
                payload: Some(Backing {
                    offset: 0,
                    byte_len: 7,
                }),
            },
            // The first pointer crosses two adjacent captured mappings.
            Mapping {
                base_va: slot,
                memory_size: 3,
                readable: true,
                writable: true,
                executable: false,
                payload: Some(Backing {
                    offset: slots_offset,
                    byte_len: 3,
                }),
            },
            Mapping {
                base_va: slot + 3,
                memory_size: 69,
                readable: true,
                writable: true,
                executable: false,
                payload: Some(Backing {
                    offset: slots_offset + 3,
                    byte_len: 61,
                }),
            },
            // Headers and exports are backed. The exported code is outside the captured bytes.
            Mapping {
                base_va: FAR,
                memory_size: 0x2000,
                readable: true,
                writable: false,
                executable: false,
                payload: Some(Backing {
                    offset: image_offset,
                    byte_len: image.len() as u32,
                }),
            },
        ];
        let reconstruction = Reconstruction {
            slot_ranges: vec![SlotRange {
                start_va: slot,
                count: 9,
            }],
            modules: vec![
                Module {
                    name: "fixture.dll".into(),
                    base_va: FAR,
                    image_size: 0x2000,
                },
                Module {
                    name: "missing.dll".into(),
                    base_va: FAR + 0x8000,
                    image_size: 0x1000,
                },
            ],
        };
        let manifest = Manifest {
            machine: Machine::X64,
            entry_va: ENTRY,
            mappings,
            capture: None,
            imports: Imports {
                reconstruction: Some(reconstruction),
                ..Imports::default()
            },
        };
        (manifest, payload)
    }

    #[test]
    fn reconstructs_captured_slots_and_links_exact_export_evidence_to_the_call() {
        use imports::Status;

        let (mut manifest, payload) = x64_reconstruction_fixture();
        let slot = manifest.mappings[1].base_va;
        let slots_offset = manifest.mappings[1].payload.unwrap().offset;
        let image_offset = manifest.mappings[3].payload.unwrap().offset;
        let manifest_json = serde_json::to_vec(&manifest).unwrap();
        let snapshot = Snapshot::from_bytes(
            encode(&manifest_json, &payload).unwrap(),
            Cancellation::NEVER,
        )
        .unwrap();
        let resolved = &snapshot.metadata().reconstructed_imports;
        assert_eq!(
            resolved.iter().map(|item| item.status).collect::<Vec<_>>(),
            [
                Status::ExactExport,
                Status::ExactExport,
                Status::NoExactExport,
                Status::NoExactExport,
                Status::AmbiguousExport,
                Status::ExportEvidenceUnavailable,
                Status::OutsideReportedModules,
                Status::Null,
                Status::MissingSlotBytes,
            ]
        );
        assert_eq!(resolved[0].symbol.as_deref(), Some("FixtureEntry"));
        assert_eq!(resolved[0].ordinal, Some(7));
        assert_eq!(
            resolved[0].export_address_entry,
            Some(format!("{:#x}", FAR + 0x500))
        );
        assert_eq!(resolved[0].pointer_bytes, (FAR + 0x1100).to_le_bytes());
        let payload_start = snapshot.metadata().payload_file_offset;
        let slot_start = payload_start + slots_offset as usize;
        let entry_start = payload_start + image_offset as usize + 0x500;
        let name_start = payload_start + image_offset as usize + 0x620;
        let verify =
            |sources: &[crate::pe::metadata::Span], expected: &[(usize, usize)], bytes: &[u8]| {
                assert_eq!(
                    sources
                        .iter()
                        .map(|span| (span.file_offset, span.size))
                        .collect::<Vec<_>>(),
                    expected
                );
                let backing: Vec<_> = sources
                    .iter()
                    .flat_map(|span| {
                        assert_eq!(span.rva, None);
                        snapshot
                            .captured_file_bytes(span.file_offset..span.file_offset + span.size)
                            .unwrap()
                            .iter()
                            .copied()
                    })
                    .collect();
                assert_eq!(bytes, backing);
            };
        verify(
            &resolved[0].slot_source,
            &[(slot_start, 3), (slot_start + 3, 5)],
            &resolved[0].pointer_bytes,
        );
        verify(
            &resolved[0].export_entry_source,
            &[(entry_start, 4)],
            &0x1100u32.to_le_bytes(),
        );
        verify(
            &resolved[0].export_name_source,
            &[(name_start, 13)],
            b"FixtureEntry\0",
        );
        assert_eq!(resolved[1].symbol.as_deref(), Some("#8"));
        assert!(resolved[1].export_name_source.is_empty());
        assert_eq!(
            resolved[6].observed_target.as_deref(),
            Some("0xf123456789abcdef")
        );
        assert_eq!(resolved[8].observed_target, None);
        assert!(resolved[8].slot_source.is_empty());
        assert!(resolved[4].export_entry_source.is_empty());
        let view = snapshot
            .disassemble(ENTRY, 32, false, Cancellation::NEVER)
            .unwrap();
        assert!(view.references.iter().any(|edge| {
            edge.source == ENTRY && edge.target == slot && !edge.code_target
                && matches!(&edge.detail, Some(ReferenceDetail::RecoveredImport { observation }) if observation == &resolved[0])
        }));
        let request = manifest.imports.reconstruction.as_mut().unwrap();
        request.slot_ranges.push(request.slot_ranges[0].clone());
        assert!(encode(&serde_json::to_vec(&manifest).unwrap(), &payload).is_err());
    }

    fn x86_reconstruction_artifact() -> Vec<u8> {
        let manifest = br#"{
            "machine":"x86", "entry_va":4198400,
            "mappings":[
                {"base_va":4198400,"memory_size":7,"readable":true,"writable":false,"executable":true,
                 "payload":{"offset":0,"byte_len":7}},
                {"base_va":4210688,"memory_size":8,"readable":true,"writable":true,"executable":false,
                 "payload":{"offset":7,"byte_len":8}}
            ],
            "imports":{"coverage":"unavailable","reconstruction":{
                "slot_ranges":[{"start_va":4210688,"count":2}],"modules":[]
            }}
        }"#;
        let payload = [
            0xff, 0x15, 0x00, 0x40, 0x40, 0x00, 0xc3, 0x12, 0x30, 0x63, 0, 0, 0, 0, 0,
        ];
        encode(manifest, &payload).unwrap()
    }

    #[test]
    fn recovered_x86_import_slots_use_four_byte_pointers() {
        let raw = x86_reconstruction_artifact();
        let payload_file_offset = 12 + u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let snapshot = Snapshot::from_bytes(raw, Cancellation::NEVER).unwrap();
        let imports = &snapshot.metadata().reconstructed_imports;
        assert_eq!(imports[0].pointer_bytes, [0x12, 0x30, 0x63, 0]);
        assert_eq!(imports[0].observed_target.as_deref(), Some("0x633012"));
        assert_eq!(
            imports[0].slot_source[0].file_offset,
            payload_file_offset + 7
        );
        assert_eq!(imports[0].slot_source[0].size, 4);
        assert_eq!(imports[0].status, imports::Status::OutsideReportedModules);
        assert_eq!(imports[1].status, imports::Status::Null);
        let view = snapshot
            .disassemble(0, 7, false, Cancellation::NEVER)
            .unwrap();
        assert!(
            view.references
                .iter()
                .any(|edge| edge.target == imports[0].slot_va)
        );
    }

    #[test]
    fn bounded_recovered_mutations_preserve_capture_evidence() {
        const CASES: usize = 256;
        let (mapped_imports, payload) = x64_reconstruction_fixture();
        let seeds = [
            ("x64-view", encoded(&manifest()).unwrap()),
            (
                "x64-imports",
                encode(&serde_json::to_vec(&mapped_imports).unwrap(), &payload).unwrap(),
            ),
            ("x86-imports", x86_reconstruction_artifact()),
        ];
        let start = std::time::Instant::now();
        let mut accepted = 0;
        let mut instructions = 0;
        let mut slots = 0;
        for (seed_index, (name, seed)) in seeds.into_iter().enumerate() {
            let payload_start = Snapshot::from_bytes(seed.clone(), Cancellation::NEVER)
                .unwrap()
                .metadata()
                .payload_file_offset;
            let mut accepted_seed = 0;
            for (pass, range) in [0..seed.len(), 12..payload_start, payload_start..seed.len()]
                .into_iter()
                .enumerate()
            {
                let state = 0xa1ce + (seed_index * 3 + pass) as u64;
                for (case, part) in
                    mutations::byte_mutations(&seed[range.clone()], CASES, state).enumerate()
                {
                    let label = format!("{name}, pass {pass}, case {case}");
                    let mut raw = [&seed[..range.start], &part, &seed[range.end..]].concat();
                    if pass == 1 {
                        // Exercise validation on changed JSON lengths as well as corrupt containers.
                        raw[8..12].copy_from_slice(&(part.len() as u32).to_le_bytes());
                    }
                    let parsed = std::panic::catch_unwind(|| {
                        Snapshot::from_bytes(raw.clone(), Cancellation::NEVER)
                    })
                    .unwrap_or_else(|failure| {
                        eprintln!("Recovered artifact mutation failed at {label}");
                        std::panic::resume_unwind(failure)
                    });
                    let Ok(snapshot) = parsed else { continue };
                    accepted_seed += 1;
                    let (decoded, inspected) = verify_mutation(&raw, &snapshot, &label);
                    instructions += decoded;
                    slots += inspected;
                }
            }
            assert!(
                (1..3 * CASES).contains(&accepted_seed),
                "{name} requires accepted and rejected cases"
            );
            accepted += accepted_seed;
        }
        assert!(instructions > 0 && slots > 0);
        println!(
            "2304 recovered artifact mutations, {accepted} accepted snapshots, {instructions} backed instructions and {slots} import observations in {:?}",
            start.elapsed()
        );
    }

    fn captured_offsets(
        metadata: &Metadata,
        address: u64,
        size: usize,
        executable: bool,
    ) -> Option<Vec<usize>> {
        (0..size)
            .map(|index| {
                let va = address.checked_add(index as u64)?;
                metadata.manifest.mappings.iter().find_map(|mapping| {
                    let payload = mapping.payload?;
                    let offset = va.checked_sub(mapping.base_va)?;
                    (offset < u64::from(payload.byte_len) && (!executable || mapping.executable))
                        .then(|| {
                            metadata.payload_file_offset + payload.offset as usize + offset as usize
                        })
                })
            })
            .collect()
    }

    fn reported_offsets(
        snapshot: &Snapshot,
        spans: &[crate::pe::metadata::Span],
        label: &str,
    ) -> Vec<usize> {
        spans
            .iter()
            .flat_map(|span| {
                assert_eq!(span.rva, None, "{label}");
                let range = span.file_offset..span.file_offset.checked_add(span.size).expect(label);
                assert!(
                    snapshot.captured_file_bytes(range.clone()).is_some(),
                    "{label}: source span must lie inside one captured mapping"
                );
                range
            })
            .collect()
    }

    fn verify_mutation(raw: &[u8], snapshot: &Snapshot, label: &str) -> (usize, usize) {
        let metadata = snapshot.metadata();
        let payload_start = 12 + u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        assert_eq!(metadata.payload_file_offset, payload_start, "{label}");
        assert_eq!(metadata.payload_bytes, raw.len() - payload_start, "{label}");
        assert_eq!(
            metadata.sha256,
            format!("{:x}", Sha256::digest(raw)),
            "{label}"
        );
        let view = snapshot
            .disassemble(0, 32, true, Cancellation::NEVER)
            .expect(label);
        assert!(view.instructions.len() <= 32, "{label}");
        let read = |offsets: Vec<usize>| {
            offsets
                .into_iter()
                .map(|offset| raw[offset])
                .collect::<Vec<_>>()
        };
        for instruction in &view.instructions {
            let offsets = captured_offsets(
                metadata,
                instruction.address,
                instruction.size as usize,
                true,
            )
            .expect(label);
            assert_eq!(
                instruction.bytes,
                read(offsets),
                "{label}: instruction provenance"
            );
        }

        let pointer_size = match metadata.manifest.machine {
            Machine::X86 => 4,
            Machine::X64 => 8,
        };
        assert!(
            metadata.reconstructed_imports.len() <= MAX_IMPORTS,
            "{label}"
        );
        for observation in &metadata.reconstructed_imports {
            let slot = captured_offsets(metadata, observation.slot_va, pointer_size, false);
            let reported = reported_offsets(snapshot, &observation.slot_source, label);
            assert_eq!(
                reported.as_slice(),
                slot.as_deref().unwrap_or(&[]),
                "{label}: slot provenance"
            );
            assert_eq!(
                observation.pointer_bytes,
                read(reported),
                "{label}: pointer bytes"
            );
            if let Some(entry) = &observation.export_address_entry {
                let va = u64::from_str_radix(entry.trim_start_matches("0x"), 16).expect(label);
                assert_eq!(
                    reported_offsets(snapshot, &observation.export_entry_source, label),
                    captured_offsets(metadata, va, 4, false).expect(label),
                    "{label}: export address entry"
                );
            } else {
                assert!(observation.export_entry_source.is_empty(), "{label}");
            }
            if !observation.export_name_source.is_empty() {
                let bytes = read(reported_offsets(
                    snapshot,
                    &observation.export_name_source,
                    label,
                ));
                assert_eq!(
                    bytes.strip_suffix(&[0]),
                    observation.symbol.as_deref().map(str::as_bytes),
                    "{label}: export name"
                );
            }
        }
        (
            view.instructions.len(),
            metadata.reconstructed_imports.len(),
        )
    }
}
