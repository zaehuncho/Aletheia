//! Image-declared entries: the PE entry, TLS callbacks, and exports (suite
//! plan T20 §4.4, first paragraph).
//!
//! Everything here comes from parsed metadata, so every item is
//! `Proved { method: Declared }`. Exported code becomes an [`EntryPoint`];
//! exported data, forwarders, and exports without file backing become
//! [`Endpoint`]s with no code. The entry's role name follows the target
//! classification (`ProcessEntry`, `DllMain`, `DriverEntry`, `UefiEntry`); in
//! an MSVC image it is the CRT or `GsDriverEntry` stub, not the user routine.
//!
//! Exports come from `pe::metadata::Exports`, which stops at 4,096 address
//! entries, while the function catalog seeds up to 32,768 export targets.
//! When an export table is larger than the metadata cap, `ExportCapReached`
//! states how many catalog export targets are not listed; nothing is invented
//! for them.

use super::report::{
    Boundary, DiagnosticKind, Endpoint, EndpointId, EndpointKind, EntryId, EntryKind, EntryPoint,
    Evidence, ExportTarget, Exposure, Label, SurfaceDiagnostic,
};
use super::target::TargetKind;
use crate::pe::PeInfo;
use crate::pe::function_catalog::{FunctionCatalog, FunctionSource};
use crate::pe::metadata::{Export, ExportKind, Report, Span};
use std::collections::BTreeSet;

/// The export address entries `pe::metadata` reads (its private
/// `MAX_EXPORTS`).
pub const METADATA_EXPORT_CAP: usize = 4_096;
/// The export targets `pe::function_catalog` seeds (its private
/// `MAX_EXPORTS`).
pub const CATALOG_EXPORT_CAP: usize = 32_768;

pub const DEFAULT_MAX_ENTRIES: usize = 16_384;
pub const MAX_ENTRIES_CAP: usize = 65_536;
pub const DEFAULT_MAX_ENDPOINTS: usize = 4_096;
pub const MAX_ENDPOINTS_CAP: usize = 16_384;

/// Offset of `AddressOfEntryPoint` in the optional header.
const ENTRY_FIELD_OFFSET: usize = 16;

/// Per-report item budgets (T20 §4.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryLimits {
    pub max_entries: usize,
    pub max_endpoints: usize,
}

impl Default for EntryLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_endpoints: DEFAULT_MAX_ENDPOINTS,
        }
    }
}

impl EntryLimits {
    /// Budgets clamped to the hard caps.
    pub fn new(max_entries: usize, max_endpoints: usize) -> Self {
        Self {
            max_entries: max_entries.min(MAX_ENTRIES_CAP),
            max_endpoints: max_endpoints.min(MAX_ENDPOINTS_CAP),
        }
    }
}

/// The image-declared items, in order: the PE entry, TLS callbacks in table
/// order, then exports by ordinal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageEntries {
    pub entries: Vec<EntryPoint>,
    pub endpoints: Vec<Endpoint>,
    pub diagnostics: Vec<SurfaceDiagnostic>,
}

/// Collects items under the budgets and keeps ids unique.
struct Collector<'a> {
    limits: &'a EntryLimits,
    out: ImageEntries,
    entry_ids: BTreeSet<EntryId>,
    endpoint_ids: BTreeSet<EndpointId>,
    entries_full: bool,
    endpoints_full: bool,
}

impl Collector<'_> {
    fn entry(
        &mut self,
        kind: EntryKind,
        function_rva: u32,
        discriminator: u64,
        evidence: Vec<Evidence>,
        exposure: Exposure,
    ) {
        if self.out.entries.len() >= self.limits.max_entries {
            if !self.entries_full {
                self.entries_full = true;
                self.out.diagnostics.push(SurfaceDiagnostic::new(
                    DiagnosticKind::BudgetHit {
                        which: "entries".into(),
                    },
                    Some(function_rva),
                    format!(
                        "Entry listing stopped at the budget of {} entries.",
                        self.limits.max_entries
                    ),
                ));
            }
            return;
        }
        let key = kind.stable_key(Some(function_rva));
        let mut id = EntryId::from_key(&key);
        if !self.entry_ids.insert(id) {
            id = EntryId::from_key(&key.with_discriminator(discriminator));
            self.out.diagnostics.push(SurfaceDiagnostic::new(
                DiagnosticKind::DuplicateKey,
                Some(function_rva),
                format!(
                    "Entry {kind:?} repeats an earlier entry's key; its id also covers {discriminator}."
                ),
            ));
            if !self.entry_ids.insert(id) {
                return;
            }
        }
        self.out.entries.push(EntryPoint {
            id,
            kind,
            function_rva: Some(function_rva),
            endpoint: None,
            label: Label::DECLARED,
            exposure,
            evidence,
        });
    }

    fn endpoint(
        &mut self,
        kind: EndpointKind,
        rva: u32,
        discriminator: u64,
        evidence: Vec<Evidence>,
        exposure: Exposure,
    ) {
        if self.out.endpoints.len() >= self.limits.max_endpoints {
            if !self.endpoints_full {
                self.endpoints_full = true;
                self.out.diagnostics.push(SurfaceDiagnostic::new(
                    DiagnosticKind::BudgetHit {
                        which: "endpoints".into(),
                    },
                    Some(rva),
                    format!(
                        "Endpoint listing stopped at the budget of {} endpoints.",
                        self.limits.max_endpoints
                    ),
                ));
            }
            return;
        }
        let key = kind.stable_key(Some(rva));
        let mut id = EndpointId::from_key(&key);
        if !self.endpoint_ids.insert(id) {
            id = EndpointId::from_key(&key.with_discriminator(discriminator));
            self.out.diagnostics.push(SurfaceDiagnostic::new(
                DiagnosticKind::DuplicateKey,
                Some(rva),
                format!(
                    "Endpoint {kind:?} repeats an earlier endpoint's key; its id also covers {discriminator}."
                ),
            ));
            if !self.endpoint_ids.insert(id) {
                return;
            }
        }
        self.out.endpoints.push(Endpoint {
            id,
            kind,
            label: Label::DECLARED,
            exposure,
            evidence,
        });
    }
}

fn caller_defined(rule: &str, basis: &str) -> Exposure {
    Exposure::heuristic(Boundary::CallerDefined, rule, vec![basis.into()])
}

/// The file span of `AddressOfEntryPoint`, when it lies in the headers.
fn entry_field(raw: &[u8], pe: &PeInfo) -> Option<Span> {
    let e_lfanew = u32::from_le_bytes(raw.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let start = e_lfanew.checked_add(24 + ENTRY_FIELD_OFFSET)?;
    let end = start.checked_add(4)?;
    (end <= raw.len() && end <= pe.size_of_headers as usize).then_some(Span {
        rva: Some(u32::try_from(start).ok()?),
        file_offset: start,
        size: 4,
    })
}

fn entry_kind(target: &TargetKind, pe: &PeInfo) -> EntryKind {
    match target {
        TargetKind::UserExe { .. } | TargetKind::Service => EntryKind::ProcessEntry,
        TargetKind::UserDll => EntryKind::DllMain,
        TargetKind::KernelDriver { .. } => EntryKind::DriverEntry,
        TargetKind::UefiModule { .. } => EntryKind::UefiEntry,
        TargetKind::Unknown if pe.is_dll => EntryKind::DllMain,
        TargetKind::Unknown => EntryKind::ProcessEntry,
    }
}

fn export_names(export: &Export) -> (Option<String>, Vec<String>, Vec<Evidence>) {
    let mut names = export.names.iter();
    let name = names.next().map(|name| name.text.clone());
    let aliases = names.map(|name| name.text.clone()).collect();
    let evidence = export
        .names
        .iter()
        .map(|name| Evidence::Bytes { span: name.source })
        .collect();
    (name, aliases, evidence)
}

/// List the image-declared entries and endpoints. `catalog` is the
/// snapshot's function catalog; `target` picks the entry's role name.
pub fn image_entries(
    raw: &[u8],
    pe: &PeInfo,
    metadata: &Report,
    catalog: &FunctionCatalog,
    target: &TargetKind,
    limits: &EntryLimits,
) -> ImageEntries {
    let mut collector = Collector {
        limits,
        out: ImageEntries::default(),
        entry_ids: BTreeSet::new(),
        endpoint_ids: BTreeSet::new(),
        entries_full: false,
        endpoints_full: false,
    };
    let in_catalog = |rva: u32, source: FunctionSource| {
        catalog
            .candidates
            .binary_search_by_key(&rva, |candidate| candidate.rva)
            .ok()
            .is_some_and(|index| catalog.candidates[index].sources.contains(&source))
    };

    if pe.ok && pe.entry_rva != 0 {
        let rva = pe.entry_rva;
        if in_catalog(rva, FunctionSource::Entry) {
            let mut evidence: Vec<Evidence> = entry_field(raw, pe)
                .map(|span| Evidence::Bytes { span })
                .into_iter()
                .collect();
            evidence.push(Evidence::Instruction { rva });
            collector.entry(
                entry_kind(target, pe),
                rva,
                u64::from(rva),
                evidence,
                caller_defined(
                    "exposure.image-entry",
                    "the loader calls the image entry; whoever starts or loads the image decides its input",
                ),
            );
        } else {
            collector.out.diagnostics.push(SurfaceDiagnostic::new(
                DiagnosticKind::EntryNotExecutable,
                Some(rva),
                format!("The declared entry RVA {rva:#x} is not file-backed executable code."),
            ));
        }
    }

    if let Some(tls) = &metadata.tls {
        for (index, callback) in tls.callbacks.iter().enumerate() {
            let Some(rva) = callback.target.rva else {
                continue;
            };
            collector.entry(
                EntryKind::TlsCallback {
                    index: index as u32,
                },
                rva,
                index as u64,
                vec![
                    Evidence::Bytes {
                        span: callback.slot,
                    },
                    Evidence::Instruction { rva },
                ],
                caller_defined(
                    "exposure.tls-callback",
                    "the loader calls TLS callbacks on process and thread events",
                ),
            );
        }
    }

    let Some(exports) = &metadata.exports else {
        return collector.out;
    };
    let mut code_targets = BTreeSet::new();
    for export in &exports.entries {
        let (name, aliases, mut evidence) = export_names(export);
        evidence.insert(
            0,
            Evidence::Bytes {
                span: export.address_entry,
            },
        );
        let exposure = || {
            caller_defined(
                "exposure.export",
                "any module that loads the image can call or read its exports",
            )
        };
        let ordinal = u64::from(export.ordinal);
        let target = match export.kind {
            ExportKind::Code => {
                code_targets.insert(export.target_rva);
                evidence.push(Evidence::Instruction {
                    rva: export.target_rva,
                });
                collector.entry(
                    EntryKind::Export {
                        ordinal: export.ordinal,
                        name,
                        aliases,
                    },
                    export.target_rva,
                    ordinal,
                    evidence,
                    exposure(),
                );
                continue;
            }
            ExportKind::Data => ExportTarget::Data {
                rva: export.target_rva,
            },
            ExportKind::Forwarder => ExportTarget::Forwarder {
                to: export.forwarder.clone(),
            },
            ExportKind::Unbacked => ExportTarget::Unbacked {
                rva: export.target_rva,
            },
        };
        if let Some(span) = export.target {
            evidence.push(Evidence::Bytes { span });
        }
        collector.endpoint(
            EndpointKind::Export {
                ordinal: export.ordinal,
                name,
                aliases,
                target,
            },
            export.target_rva,
            ordinal,
            evidence,
            exposure(),
        );
    }

    let declared = exports.declared_address_count;
    if declared as usize > METADATA_EXPORT_CAP {
        let catalog_only = catalog
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.sources.contains(&FunctionSource::Export)
                    && !code_targets.contains(&candidate.rva)
            })
            .count();
        let catalog_note = if declared as usize > CATALOG_EXPORT_CAP {
            format!(" The function catalog also stops at {CATALOG_EXPORT_CAP} export targets.")
        } else {
            String::new()
        };
        collector.out.diagnostics.push(SurfaceDiagnostic::new(
            DiagnosticKind::ExportCapReached {
                declared,
                listed: exports.entries.len() as u32,
                catalog_only: catalog_only as u32,
            },
            None,
            format!(
                "The export table declares {declared} address entries; the metadata reader stops at {METADATA_EXPORT_CAP}, so {catalog_only} export targets in the function catalog are not listed.{catalog_note}"
            ),
        ));
    }
    collector.out
}

#[cfg(test)]
mod tests {
    use super::super::report::{self, Completeness, SurfaceReport};
    use super::*;
    use crate::analysis::AnalysisSnapshot;
    use crate::cancellation::Cancellation;
    use crate::test_pe_builder::{
        BuiltPe, CODE, DATA, DIR_EXPORT, DIR_TLS, Import, PeBuilder, RDATA,
    };

    fn snapshot(bytes: &[u8]) -> AnalysisSnapshot {
        AnalysisSnapshot::from_bytes(bytes.to_vec())
    }

    fn surface(bytes: &[u8]) -> SurfaceReport {
        surface_with(bytes, &EntryLimits::default())
    }

    fn surface_with(bytes: &[u8], limits: &EntryLimits) -> SurfaceReport {
        report::image_declared(&snapshot(bytes), limits, Cancellation::NEVER).unwrap()
    }

    fn u32_at(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    /// A DLL with code, data, and soon-to-be-forwarded exports, a TLS
    /// callback, and imports. The export directory's `Name` string reads
    /// `fwd.Target`, so pointing an address entry at it makes a forwarder.
    struct Fixture {
        built: BuiltPe,
        text_rva: u32,
        callback_rva: u32,
    }

    fn fixture() -> Fixture {
        let mut builder = PeBuilder::pe32_plus();
        builder.dll();
        let text = builder.section(".text", &[0xc3; 0x40], CODE);
        let text_rva = builder.section_rva(text);
        let image_base = 0x1_4000_0000u64;
        // TLS directory (40 bytes) then the callback array.
        let rdata_rva = text_rva + 0x1000;
        let callback_rva = text_rva + 0x20;
        let mut tls = vec![0u8; 40];
        tls[24..32].copy_from_slice(&(image_base + u64::from(rdata_rva) + 40).to_le_bytes());
        tls.extend_from_slice(&(image_base + u64::from(callback_rva)).to_le_bytes());
        tls.extend_from_slice(&0u64.to_le_bytes());
        let rdata = builder.section(".rdata", &tls, RDATA);
        assert_eq!(builder.section_rva(rdata), rdata_rva);
        let data = builder.section(".data", &[7; 0x10], DATA);
        builder
            .entry(text, 0)
            .directory(DIR_TLS, rdata, 0, 40)
            .import("KERNEL32.dll", &[Import::named("Sleep")])
            .library_name("fwd.Target")
            .export("parse_record", text, 0x10)
            .export("parse_header", text, 0x18)
            .export("exported_table", data, 4)
            .export("forwarded", text, 0x30)
            .export("zz_unnamed", text, 0x38);
        let mut built = builder.build();
        // Point `forwarded` at the export directory's `Name` string.
        let export_dir = built.layout.directories[DIR_EXPORT].unwrap();
        let name_rva = u32_at(&built.bytes, export_dir.file_offset + 12);
        let forwarded = built
            .layout
            .exports
            .iter()
            .find(|export| export.name == "forwarded")
            .unwrap()
            .address_entry_rva;
        built.patch(forwarded, &name_rva.to_le_bytes());
        // Drop the last sorted name (`zz_unnamed`) so its ordinal has no name.
        let names = u32_at(&built.bytes, export_dir.file_offset + 24);
        let at = export_dir.file_offset + 24;
        built.bytes[at..at + 4].copy_from_slice(&(names - 1).to_le_bytes());
        Fixture {
            built,
            text_rva,
            callback_rva,
        }
    }

    fn ordinal_of(built: &BuiltPe, name: &str) -> u32 {
        built
            .layout
            .exports
            .iter()
            .find(|export| export.name == name)
            .unwrap()
            .ordinal
    }

    #[test]
    fn image_declared_entries_and_export_kinds_equal_the_layout() {
        let Fixture {
            built,
            text_rva,
            callback_rva,
        } = fixture();
        let report = surface(&built.bytes);
        assert_eq!(report.target.kind, TargetKind::UserDll);
        assert_eq!(report.completeness, Completeness::Complete);
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);

        let entries: Vec<_> = report
            .entries
            .iter()
            .map(|entry| (entry.kind.clone(), entry.function_rva))
            .collect();
        let named = |ordinal, name: &str| EntryKind::Export {
            ordinal,
            name: Some(name.into()),
            aliases: Vec::new(),
        };
        assert_eq!(
            entries,
            [
                (EntryKind::DllMain, Some(text_rva)),
                (EntryKind::TlsCallback { index: 0 }, Some(callback_rva)),
                (
                    named(ordinal_of(&built, "parse_record"), "parse_record"),
                    Some(text_rva + 0x10)
                ),
                (
                    named(ordinal_of(&built, "parse_header"), "parse_header"),
                    Some(text_rva + 0x18)
                ),
                (
                    EntryKind::Export {
                        ordinal: ordinal_of(&built, "zz_unnamed"),
                        name: None,
                        aliases: Vec::new(),
                    },
                    Some(text_rva + 0x38)
                ),
            ]
        );
        assert!(
            report
                .entries
                .iter()
                .all(|entry| entry.label == Label::DECLARED)
        );
        // The entry's evidence is the AddressOfEntryPoint header field.
        assert_eq!(
            report.entries[0].evidence[0],
            Evidence::Bytes {
                span: Span {
                    rva: Some(0x80 + 24 + 16),
                    file_offset: 0x80 + 24 + 16,
                    size: 4,
                }
            }
        );

        // Data and forwarder exports are endpoints without code.
        let data_rva = built.layout.sections[2].rva + 4;
        let endpoints: Vec<_> = report.endpoints.iter().map(|e| e.kind.clone()).collect();
        assert_eq!(
            endpoints,
            [
                EndpointKind::Export {
                    ordinal: ordinal_of(&built, "exported_table"),
                    name: Some("exported_table".into()),
                    aliases: Vec::new(),
                    target: ExportTarget::Data { rva: data_rva },
                },
                EndpointKind::Export {
                    ordinal: ordinal_of(&built, "forwarded"),
                    name: Some("forwarded".into()),
                    aliases: Vec::new(),
                    target: ExportTarget::Forwarder {
                        to: Some("fwd.Target".into())
                    },
                },
            ]
        );
        let code_rvas: BTreeSet<u32> = report
            .entries
            .iter()
            .filter_map(|entry| entry.function_rva)
            .collect();
        assert!(!code_rvas.contains(&data_rva));
        for endpoint in &report.endpoints {
            assert_eq!(endpoint.exposure.boundary, Boundary::CallerDefined);
            assert!(matches!(endpoint.exposure.label, Label::Heuristic { .. }));
        }
    }

    #[test]
    fn entry_ids_key_named_exports_by_name_and_unnamed_by_ordinal() {
        let report = surface(&fixture().built.bytes);
        let id_of = |name: Option<&str>| {
            report
                .entries
                .iter()
                .find(|entry| {
                    matches!(&entry.kind, EntryKind::Export { name: n, .. } if n.as_deref() == name)
                })
                .unwrap()
                .id
        };
        let named = id_of(Some("parse_record"));
        // The same name at any ordinal or RVA has the same id.
        assert_eq!(
            named,
            EntryId::for_kind(
                &EntryKind::Export {
                    ordinal: 99,
                    name: Some("parse_record".into()),
                    aliases: Vec::new(),
                },
                Some(0x9999)
            )
        );
        let unnamed = id_of(None);
        let ordinal = ordinal_of(&fixture().built, "zz_unnamed");
        let unnamed_at = |ordinal| {
            EntryId::for_kind(
                &EntryKind::Export {
                    ordinal,
                    name: None,
                    aliases: Vec::new(),
                },
                Some(0x9999),
            )
        };
        assert_eq!(unnamed, unnamed_at(ordinal));
        assert_ne!(unnamed, unnamed_at(ordinal + 1));

        // Reordering the exports moves ordinals and RVAs but not named ids.
        let mut builder = PeBuilder::pe32_plus();
        builder.dll();
        let text = builder.section(".text", &[0xc3; 0x40], CODE);
        builder
            .entry(text, 0)
            .export("other", text, 4)
            .export("parse_record", text, 8);
        let moved = surface(&builder.build().bytes);
        let moved_entry = moved
            .entries
            .iter()
            .find(|entry| {
                matches!(&entry.kind, EntryKind::Export { name: Some(n), .. } if n == "parse_record")
            })
            .unwrap();
        assert_eq!(moved_entry.id, named);
        assert_ne!(moved_entry.function_rva, report.entries[2].function_rva);
    }

    #[test]
    fn a_repeated_export_name_keeps_ids_unique() {
        let mut builder = PeBuilder::pe32_plus();
        builder.dll();
        let text = builder.section(".text", &[0xc3; 0x20], CODE);
        builder
            .entry(text, 0)
            .export("alpha", text, 4)
            .export("beta", text, 8);
        let mut built = builder.build();
        // Point the second name pointer at the first name string.
        let export_dir = built.layout.directories[DIR_EXPORT].unwrap();
        let name_table = u32_at(&built.bytes, export_dir.file_offset + 32);
        let table = built.file_offset(name_table, 8).unwrap();
        let first = u32_at(&built.bytes, table);
        built.bytes[table + 4..table + 8].copy_from_slice(&first.to_le_bytes());
        let report = surface(&built.bytes);
        let alphas: Vec<_> = report
            .entries
            .iter()
            .filter(|entry| {
                matches!(&entry.kind, EntryKind::Export { name: Some(n), .. } if n == "alpha")
            })
            .collect();
        assert_eq!(alphas.len(), 2);
        assert_ne!(alphas[0].id, alphas[1].id);
        let kinds: Vec<_> = report.diagnostics.iter().map(|d| &d.kind).collect();
        assert_eq!(kinds, [&DiagnosticKind::DuplicateKey]);
    }

    #[test]
    fn five_thousand_exports_reach_the_metadata_cap() {
        const COUNT: usize = 5_000;
        let mut builder = PeBuilder::pe32_plus();
        builder.dll();
        let text = builder.section(".text", &[0xc3; COUNT + 0x10], CODE);
        builder.entry(text, 0);
        for index in 0..COUNT {
            builder.export(&format!("e{index:05}"), text, 0x10 + index as u32);
        }
        let report = surface(&builder.build().bytes);
        let caps: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| matches!(d.kind, DiagnosticKind::ExportCapReached { .. }))
            .collect();
        assert_eq!(caps.len(), 1, "{:?}", report.diagnostics);
        assert_eq!(
            caps[0].kind,
            DiagnosticKind::ExportCapReached {
                declared: COUNT as u32,
                listed: METADATA_EXPORT_CAP as u32,
                catalog_only: (COUNT - METADATA_EXPORT_CAP) as u32,
            }
        );
        assert_eq!(report.completeness, Completeness::Partial);
        let exports = report
            .entries
            .iter()
            .filter(|entry| matches!(entry.kind, EntryKind::Export { .. }))
            .count();
        assert_eq!(exports, METADATA_EXPORT_CAP);
    }

    #[test]
    fn budgets_stop_listing_and_mark_the_report_partial() {
        let report = surface_with(&fixture().built.bytes, &EntryLimits::new(2, 1));
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.endpoints.len(), 1);
        let budgets: Vec<_> = report
            .diagnostics
            .iter()
            .filter_map(|d| match &d.kind {
                DiagnosticKind::BudgetHit { which } => Some(which.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(budgets, ["entries", "endpoints"]);
        assert_eq!(report.completeness, Completeness::Partial);
        assert_eq!(
            EntryLimits::new(usize::MAX, usize::MAX),
            EntryLimits::new(MAX_ENTRIES_CAP, MAX_ENDPOINTS_CAP)
        );
    }

    #[test]
    fn a_non_executable_entry_is_diagnosed_not_listed() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 0x10], CODE);
        let data = builder.section(".data", &[0; 0x10], DATA);
        builder.entry(data, 0).export("f", text, 0);
        let built = builder.build();
        let report = surface(&built.bytes);
        assert!(
            report
                .entries
                .iter()
                .all(|entry| entry.kind != EntryKind::ProcessEntry)
        );
        assert_eq!(
            report.diagnostics[0].kind,
            DiagnosticKind::EntryNotExecutable
        );
        assert_eq!(report.diagnostics[0].rva, Some(built.layout.entry_rva));
    }

    #[test]
    fn driver_and_uefi_entries_take_their_role_names() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 0x10], CODE);
        builder
            .entry(text, 0)
            .import("ntoskrnl.exe", &[Import::named("IoCreateDevice")]);
        let mut bytes = builder.build().bytes;
        let subsystem = crate::test_pe_builder::OPTIONAL_HEADER + 68;
        bytes[subsystem..subsystem + 2].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(surface(&bytes).entries[0].kind, EntryKind::DriverEntry);

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 0x10], CODE);
        builder.entry(text, 0);
        let mut bytes = builder.build().bytes;
        bytes[subsystem..subsystem + 2].copy_from_slice(&11u16.to_le_bytes());
        assert_eq!(surface(&bytes).entries[0].kind, EntryKind::UefiEntry);
    }

    #[test]
    fn two_runs_serialize_byte_identically() {
        let bytes = fixture().built.bytes;
        let first = serde_json::to_vec(&surface(&bytes)).unwrap();
        let second = serde_json::to_vec(&surface(&bytes)).unwrap();
        assert_eq!(first, second);
        // The JSON round-trips and still serializes to the same bytes.
        let parsed: SurfaceReport = serde_json::from_slice(&first).unwrap();
        assert_eq!(serde_json::to_vec(&parsed).unwrap(), first);
        let text = String::from_utf8(first).unwrap();
        for word in ["unreachable", "safe", "vulnerable"] {
            assert!(!text.contains(word), "{word}");
        }
    }

    #[test]
    fn mutated_images_never_panic() {
        let seed = fixture().built.bytes;
        for (case, bytes) in
            crate::test_mutations::byte_mutations(&seed, 2_048, 0x7a20_5031_0000_0001).enumerate()
        {
            let report = surface(&bytes);
            assert_eq!(report.schema, report::SCHEMA_VERSION, "case {case}");
            let ids: BTreeSet<_> = report.entries.iter().map(|entry| entry.id).collect();
            assert_eq!(ids.len(), report.entries.len(), "case {case}");
            let ids: BTreeSet<_> = report.endpoints.iter().map(|e| e.id).collect();
            assert_eq!(ids.len(), report.endpoints.len(), "case {case}");
            for entry in &report.entries {
                assert!(entry.function_rva.is_some(), "case {case}");
            }
            serde_json::to_vec(&report).unwrap();
        }
    }
}
