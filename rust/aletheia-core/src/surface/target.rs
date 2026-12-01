//! Target classification for the attack-surface inventory (suite plan T20
//! §4.2).
//!
//! [`classify`] reads `Subsystem` and `DllCharacteristics` straight from the
//! raw optional header (offsets 68 and 70 in both PE32 and PE32+), so `pe.rs`
//! and its Python parity stay untouched, and combines them with the import
//! table:
//!
//! | Subsystem | Signals | Kind | Label |
//! |---|---|---|---|
//! | 1 (native) | kernel imports or the WDM bit, no user-mode imports | `KernelDriver` | heuristic |
//! | 1 (native) | user-mode imports (`ntdll.dll`), no kernel signal | `UserExe { native: true }` or `UserDll` | heuristic |
//! | 2, 3, 5, 7, 9 | `IMAGE_FILE_DLL` | `UserDll` | declared |
//! | 2, 3, 5, 7, 9 | an EXE importing `StartServiceCtrlDispatcher*` | `Service` | heuristic |
//! | 2, 3, 5, 7, 9 | otherwise | `UserExe { native: false }` | declared |
//! | 10, 11, 12, 13 | no import table entries | `UefiModule` | declared |
//!
//! Kernel imports are `ntoskrnl.exe`, `hal.dll`, and any `.sys` module;
//! `fltmgr.sys` makes the model `Minifilter` and `wdfldr.sys` `Kmdf`.
//! Subsystem 1 alone is not a driver: a native image that imports only
//! `ntdll.dll` (the `smss.exe` shape) is a user-mode native executable.
//! Conflicting signals, such as subsystem 2 importing `ntoskrnl.exe`, a native
//! image importing both kernel and user-mode modules, or a UEFI image with an
//! import table, give `Unknown` with a `TargetConflict` diagnostic.

use super::report::{DiagnosticKind, Evidence, Label, SurfaceDiagnostic};
use crate::pe::PeInfo;
use crate::pe::metadata::{ImportSymbol, Report, Span};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// `IMAGE_DLLCHARACTERISTICS_WDM_DRIVER`.
pub const DLL_CHARACTERISTICS_WDM_DRIVER: u16 = 0x2000;
/// Offset of `Subsystem` in the optional header, PE32 and PE32+ alike.
const SUBSYSTEM_OFFSET: usize = 68;
const DLL_CHARACTERISTICS_OFFSET: usize = 70;
/// Import evidence items kept per classification.
const MAX_IMPORT_EVIDENCE: usize = 16;

const SUBSYSTEM_NATIVE: u16 = 1;
/// Windows GUI and CUI, OS/2 CUI, POSIX CUI, Windows CE GUI.
const USER_SUBSYSTEMS: [u16; 5] = [2, 3, 5, 7, 9];

const KERNEL_MODULES: [&str; 2] = ["ntoskrnl.exe", "hal.dll"];
const USER_MODULES: [&str; 17] = [
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "user32.dll",
    "gdi32.dll",
    "advapi32.dll",
    "sechost.dll",
    "ole32.dll",
    "oleaut32.dll",
    "rpcrt4.dll",
    "ws2_32.dll",
    "shell32.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "vcruntime140.dll",
    "msvcp140.dll",
    "combase.dll",
];
const USER_MODULE_PREFIXES: [&str; 2] = ["api-ms-win-core-", "api-ms-win-crt-"];
const SERVICE_DISPATCHERS: [&str; 2] =
    ["StartServiceCtrlDispatcherA", "StartServiceCtrlDispatcherW"];
const SERVICE_MODULES: [&str; 2] = ["advapi32.dll", "sechost.dll"];
const SERVICE_MODULE_PREFIX: &str = "api-ms-win-service-";

/// What kind of image a sample is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TargetKind {
    UserExe {
        native: bool,
    },
    UserDll,
    /// A user-mode EXE that starts a service control dispatcher.
    Service,
    KernelDriver {
        model: DriverModel,
    },
    UefiModule {
        subsystem: UefiSubsystem,
    },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverModel {
    Wdm,
    Kmdf,
    Minifilter,
    /// Kernel imports from modules that name no driver model.
    Unknown,
}

/// The UEFI image subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UefiSubsystem {
    /// 10, `IMAGE_SUBSYSTEM_EFI_APPLICATION`.
    Application,
    /// 11, `IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER`.
    BootServiceDriver,
    /// 12, `IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER`.
    RuntimeDriver,
    /// 13, `IMAGE_SUBSYSTEM_EFI_ROM`.
    Rom,
}

impl UefiSubsystem {
    pub const fn from_subsystem(subsystem: u16) -> Option<Self> {
        match subsystem {
            10 => Some(Self::Application),
            11 => Some(Self::BootServiceDriver),
            12 => Some(Self::RuntimeDriver),
            13 => Some(Self::Rom),
            _ => None,
        }
    }
}

/// A target kind with the label, header fields, and evidence behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetClassification {
    pub kind: TargetKind,
    /// Declared when the kind follows from header fields alone, heuristic when
    /// imports or the WDM bit decided it.
    pub label: Label,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dll_characteristics: Option<u16>,
    /// The signals that decided the kind, in a fixed order.
    pub basis: Vec<String>,
    pub evidence: Vec<Evidence>,
}

impl TargetClassification {
    /// An `Unknown` target with no header facts.
    pub fn unknown() -> Self {
        Self {
            kind: TargetKind::Unknown,
            label: Label::heuristic("target.unreadable"),
            subsystem: None,
            dll_characteristics: None,
            basis: Vec::new(),
            evidence: Vec::new(),
        }
    }
}

/// The two optional-header fields with their file spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderFields {
    pub subsystem: u16,
    pub subsystem_span: Span,
    pub dll_characteristics: u16,
    pub dll_characteristics_span: Span,
}

/// Read `Subsystem` and `DllCharacteristics` from raw header bytes. Both
/// fields must lie inside the file and inside `SizeOfHeaders`.
pub fn header_fields(raw: &[u8], pe: &PeInfo) -> Option<HeaderFields> {
    if !pe.ok {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(raw.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let optional = e_lfanew.checked_add(24)?;
    let field = |offset: usize| -> Option<(u16, Span)> {
        let start = optional.checked_add(offset)?;
        let end = start.checked_add(2)?;
        if end > pe.size_of_headers as usize {
            return None;
        }
        let bytes = raw.get(start..end)?;
        let span = Span {
            rva: Some(u32::try_from(start).ok()?),
            file_offset: start,
            size: 2,
        };
        Some((u16::from_le_bytes([bytes[0], bytes[1]]), span))
    };
    let (subsystem, subsystem_span) = field(SUBSYSTEM_OFFSET)?;
    let (dll_characteristics, dll_characteristics_span) = field(DLL_CHARACTERISTICS_OFFSET)?;
    Some(HeaderFields {
        subsystem,
        subsystem_span,
        dll_characteristics,
        dll_characteristics_span,
    })
}

/// One imported module, merged from the PE import list, the import
/// fingerprint, and delay imports.
struct ImportedModule {
    name: String,
    span: Option<Span>,
}

#[derive(Default)]
struct Signals {
    modules: Vec<ImportedModule>,
    service_import: Option<Option<Span>>,
}

fn signals(pe: &PeInfo, metadata: &Report) -> Signals {
    let mut seen = BTreeSet::new();
    let mut result = Signals::default();
    let mut add = |name: &str, span: Option<Span>, result: &mut Signals| {
        let name = name.to_ascii_lowercase();
        if seen.insert(name.clone()) {
            result.modules.push(ImportedModule { name, span });
        } else if let Some(module) = result.modules.iter_mut().find(|m| m.name == name) {
            module.span = module.span.or(span);
        }
    };
    let service = |library: &str, symbol: &ImportSymbol, result: &mut Signals| {
        let library = library.to_ascii_lowercase();
        let ImportSymbol::Name { text, source, .. } = symbol else {
            return;
        };
        let service_module = SERVICE_MODULES.contains(&library.as_str())
            || library.starts_with(SERVICE_MODULE_PREFIX);
        if service_module
            && SERVICE_DISPATCHERS.contains(&text.as_str())
            && result.service_import.is_none()
        {
            result.service_import = Some(Some(*source));
        }
    };
    if let Some(fingerprint) = &metadata.import_fingerprint {
        for module in &fingerprint.modules {
            add(&module.library, Some(module.name), &mut result);
            for entry in &module.entries {
                service(&module.library, &entry.symbol, &mut result);
            }
        }
    }
    for module in &metadata.delay_imports {
        add(&module.library, Some(module.library_name), &mut result);
        for entry in &module.entries {
            service(&module.library, &entry.symbol, &mut result);
        }
    }
    for library in &pe.import_dlls {
        add(library, None, &mut result);
    }
    result
}

fn is_kernel_module(name: &str) -> bool {
    KERNEL_MODULES.contains(&name) || name.ends_with(".sys")
}

fn is_user_module(name: &str) -> bool {
    USER_MODULES.contains(&name)
        || USER_MODULE_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Classify the image. Never panics on malformed input: unreadable headers
/// give `Unknown` with `HeaderUnreadable`.
pub fn classify(
    raw: &[u8],
    pe: &PeInfo,
    metadata: &Report,
) -> (TargetClassification, Vec<SurfaceDiagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(header) = header_fields(raw, pe) else {
        diagnostics.push(SurfaceDiagnostic::new(
            DiagnosticKind::HeaderUnreadable,
            None,
            "The optional header's Subsystem and DllCharacteristics fields are not readable.",
        ));
        return (TargetClassification::unknown(), diagnostics);
    };
    let signals = signals(pe, metadata);
    let kernel: Vec<&ImportedModule> = signals
        .modules
        .iter()
        .filter(|module| is_kernel_module(&module.name))
        .collect();
    let user: Vec<&ImportedModule> = signals
        .modules
        .iter()
        .filter(|module| is_user_module(&module.name))
        .collect();
    let wdm_bit = header.dll_characteristics & DLL_CHARACTERISTICS_WDM_DRIVER != 0;

    let mut evidence = vec![Evidence::Bytes {
        span: header.subsystem_span,
    }];
    let mut basis = vec![format!("subsystem {}", header.subsystem)];
    let mut cite = |modules: &[&ImportedModule], what: &str, basis: &mut Vec<String>| {
        for module in modules {
            basis.push(format!("imports {} ({what})", module.name));
            if let Some(span) = module.span
                && evidence.len() < MAX_IMPORT_EVIDENCE
            {
                evidence.push(Evidence::Bytes { span });
            }
        }
    };
    if !kernel.is_empty() {
        cite(&kernel, "kernel module", &mut basis);
    }
    if !user.is_empty() {
        cite(&user, "user-mode module", &mut basis);
    }
    if wdm_bit {
        basis.push("DllCharacteristics has IMAGE_DLLCHARACTERISTICS_WDM_DRIVER".into());
        evidence.push(Evidence::Bytes {
            span: header.dll_characteristics_span,
        });
    }
    let kernel_signal = !kernel.is_empty() || wdm_bit;
    let conflict = |message: String, diagnostics: &mut Vec<SurfaceDiagnostic>| {
        diagnostics.push(SurfaceDiagnostic::new(
            DiagnosticKind::TargetConflict,
            None,
            message,
        ));
        (TargetKind::Unknown, Label::heuristic("target.conflict"))
    };

    let subsystem = header.subsystem;
    let (kind, label) = if subsystem == SUBSYSTEM_NATIVE {
        if kernel_signal && !user.is_empty() {
            conflict(
                "A native-subsystem image imports both kernel and user-mode modules.".into(),
                &mut diagnostics,
            )
        } else if kernel_signal {
            let has = |name: &str| kernel.iter().any(|module| module.name == name);
            let model = if has("fltmgr.sys") {
                DriverModel::Minifilter
            } else if has("wdfldr.sys") {
                DriverModel::Kmdf
            } else if wdm_bit || KERNEL_MODULES.iter().any(|name| has(name)) {
                DriverModel::Wdm
            } else {
                DriverModel::Unknown
            };
            let rule = if kernel.is_empty() {
                "target.wdm-bit"
            } else {
                "target.kernel-imports"
            };
            (TargetKind::KernelDriver { model }, Label::heuristic(rule))
        } else if !user.is_empty() {
            let kind = if pe.is_dll {
                TargetKind::UserDll
            } else {
                TargetKind::UserExe { native: true }
            };
            (kind, Label::heuristic("target.native-user-imports"))
        } else {
            basis.push("no kernel or user-mode import decides the native image".into());
            (
                TargetKind::Unknown,
                Label::heuristic("target.native-undecided"),
            )
        }
    } else if USER_SUBSYSTEMS.contains(&subsystem) {
        if kernel_signal {
            conflict(
                format!("A user-mode subsystem {subsystem} image carries a kernel-driver signal."),
                &mut diagnostics,
            )
        } else if pe.is_dll {
            basis.push("IMAGE_FILE_DLL".into());
            (TargetKind::UserDll, Label::DECLARED)
        } else if let Some(span) = signals.service_import {
            basis.push("imports StartServiceCtrlDispatcher".into());
            if let Some(span) = span {
                evidence.push(Evidence::Bytes { span });
            }
            (
                TargetKind::Service,
                Label::heuristic("target.service-dispatcher"),
            )
        } else {
            (TargetKind::UserExe { native: false }, Label::DECLARED)
        }
    } else if let Some(uefi) = UefiSubsystem::from_subsystem(subsystem) {
        if kernel_signal || !signals.modules.is_empty() {
            conflict(
                format!(
                    "A UEFI subsystem {subsystem} image has an import table or a kernel-driver signal."
                ),
                &mut diagnostics,
            )
        } else {
            (TargetKind::UefiModule { subsystem: uefi }, Label::DECLARED)
        }
    } else {
        diagnostics.push(SurfaceDiagnostic::new(
            DiagnosticKind::SubsystemUnknown { subsystem },
            None,
            format!("Subsystem {subsystem} names no target family this report covers."),
        ));
        (
            TargetKind::Unknown,
            Label::heuristic("target.subsystem-unknown"),
        )
    };
    let classification = TargetClassification {
        kind,
        label,
        subsystem: Some(header.subsystem),
        dll_characteristics: Some(header.dll_characteristics),
        basis,
        evidence,
    };
    (classification, diagnostics)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::AnalysisSnapshot;
    use crate::cancellation::Cancellation;
    use crate::test_pe_builder::{CODE, Import, OPTIONAL_HEADER, PeBuilder};

    struct Case {
        subsystem: u16,
        dll: bool,
        wdm_bit: bool,
        imports: &'static [(&'static str, &'static [&'static str])],
    }

    fn build(case: &Case) -> Vec<u8> {
        let mut builder = PeBuilder::pe32_plus();
        if case.dll {
            builder.dll();
        }
        let text = builder.section(".text", &[0xc3; 16], CODE);
        builder.entry(text, 0);
        for (library, symbols) in case.imports {
            let symbols: Vec<Import> = symbols.iter().map(|name| Import::named(name)).collect();
            builder.import(library, &symbols);
        }
        let mut bytes = builder.build().bytes;
        let subsystem = OPTIONAL_HEADER + SUBSYSTEM_OFFSET;
        bytes[subsystem..subsystem + 2].copy_from_slice(&case.subsystem.to_le_bytes());
        let characteristics = OPTIONAL_HEADER + DLL_CHARACTERISTICS_OFFSET;
        let mut flags = u16::from_le_bytes([bytes[characteristics], bytes[characteristics + 1]]);
        if case.wdm_bit {
            flags |= DLL_CHARACTERISTICS_WDM_DRIVER;
        }
        bytes[characteristics..characteristics + 2].copy_from_slice(&flags.to_le_bytes());
        bytes
    }

    fn run(bytes: Vec<u8>) -> (TargetClassification, Vec<SurfaceDiagnostic>) {
        let snapshot = AnalysisSnapshot::from_bytes(bytes.clone());
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        classify(&bytes, &snapshot.pe, &metadata)
    }

    const NTOSKRNL: (&str, &[&str]) = ("ntoskrnl.exe", &["IoCreateDevice"]);
    const NTDLL: (&str, &[&str]) = ("ntdll.dll", &["NtTerminateProcess"]);
    const KERNEL32: (&str, &[&str]) = ("KERNEL32.dll", &["ExitProcess"]);

    #[test]
    fn the_classification_table_holds() {
        let declared = Label::DECLARED;
        let heuristic = |rule: &str| Label::heuristic(rule);
        let table: Vec<(Case, TargetKind, Label)> = vec![
            (
                Case {
                    subsystem: 1,
                    dll: false,
                    wdm_bit: false,
                    imports: &[NTOSKRNL],
                },
                TargetKind::KernelDriver {
                    model: DriverModel::Wdm,
                },
                heuristic("target.kernel-imports"),
            ),
            (
                Case {
                    subsystem: 1,
                    dll: false,
                    wdm_bit: true,
                    imports: &[],
                },
                TargetKind::KernelDriver {
                    model: DriverModel::Wdm,
                },
                heuristic("target.wdm-bit"),
            ),
            (
                Case {
                    subsystem: 1,
                    dll: false,
                    wdm_bit: false,
                    imports: &[NTOSKRNL, ("WDFLDR.SYS", &["WdfVersionBind"])],
                },
                TargetKind::KernelDriver {
                    model: DriverModel::Kmdf,
                },
                heuristic("target.kernel-imports"),
            ),
            (
                Case {
                    subsystem: 1,
                    dll: false,
                    wdm_bit: false,
                    imports: &[("FLTMGR.SYS", &["FltRegisterFilter"]), NTOSKRNL],
                },
                TargetKind::KernelDriver {
                    model: DriverModel::Minifilter,
                },
                heuristic("target.kernel-imports"),
            ),
            (
                Case {
                    subsystem: 1,
                    dll: false,
                    wdm_bit: false,
                    imports: &[("ndis.sys", &["NdisAllocateMemoryWithTagPriority"])],
                },
                TargetKind::KernelDriver {
                    model: DriverModel::Unknown,
                },
                heuristic("target.kernel-imports"),
            ),
            // The smss.exe shape: native subsystem, ntdll.dll only.
            (
                Case {
                    subsystem: 1,
                    dll: false,
                    wdm_bit: false,
                    imports: &[NTDLL],
                },
                TargetKind::UserExe { native: true },
                heuristic("target.native-user-imports"),
            ),
            (
                Case {
                    subsystem: 1,
                    dll: true,
                    wdm_bit: false,
                    imports: &[NTDLL],
                },
                TargetKind::UserDll,
                heuristic("target.native-user-imports"),
            ),
            (
                Case {
                    subsystem: 1,
                    dll: false,
                    wdm_bit: false,
                    imports: &[],
                },
                TargetKind::Unknown,
                heuristic("target.native-undecided"),
            ),
            (
                Case {
                    subsystem: 2,
                    dll: false,
                    wdm_bit: false,
                    imports: &[KERNEL32],
                },
                TargetKind::UserExe { native: false },
                declared.clone(),
            ),
            (
                Case {
                    subsystem: 3,
                    dll: false,
                    wdm_bit: false,
                    imports: &[],
                },
                TargetKind::UserExe { native: false },
                declared.clone(),
            ),
            (
                Case {
                    subsystem: 3,
                    dll: true,
                    wdm_bit: false,
                    imports: &[KERNEL32],
                },
                TargetKind::UserDll,
                declared.clone(),
            ),
            (
                Case {
                    subsystem: 3,
                    dll: false,
                    wdm_bit: false,
                    imports: &[KERNEL32, ("ADVAPI32.dll", &["StartServiceCtrlDispatcherW"])],
                },
                TargetKind::Service,
                heuristic("target.service-dispatcher"),
            ),
            (
                Case {
                    subsystem: 10,
                    dll: false,
                    wdm_bit: false,
                    imports: &[],
                },
                TargetKind::UefiModule {
                    subsystem: UefiSubsystem::Application,
                },
                declared.clone(),
            ),
            (
                Case {
                    subsystem: 11,
                    dll: false,
                    wdm_bit: false,
                    imports: &[],
                },
                TargetKind::UefiModule {
                    subsystem: UefiSubsystem::BootServiceDriver,
                },
                declared.clone(),
            ),
            (
                Case {
                    subsystem: 12,
                    dll: false,
                    wdm_bit: false,
                    imports: &[],
                },
                TargetKind::UefiModule {
                    subsystem: UefiSubsystem::RuntimeDriver,
                },
                declared.clone(),
            ),
            (
                Case {
                    subsystem: 13,
                    dll: false,
                    wdm_bit: false,
                    imports: &[],
                },
                TargetKind::UefiModule {
                    subsystem: UefiSubsystem::Rom,
                },
                declared.clone(),
            ),
        ];
        for (case, kind, label) in table {
            let (classification, diagnostics) = run(build(&case));
            let what = format!("subsystem {} imports {:?}", case.subsystem, case.imports);
            assert_eq!(classification.kind, kind, "{what}");
            assert_eq!(classification.label, label, "{what}");
            assert_eq!(classification.subsystem, Some(case.subsystem), "{what}");
            assert!(diagnostics.is_empty(), "{what}: {diagnostics:?}");
            // The subsystem field is always the first piece of evidence.
            let Evidence::Bytes { span } = &classification.evidence[0] else {
                panic!("{what}: {:?}", classification.evidence)
            };
            assert_eq!(
                span.file_offset,
                OPTIONAL_HEADER + SUBSYSTEM_OFFSET,
                "{what}"
            );
        }
    }

    #[test]
    fn conflicting_signals_give_unknown_with_target_conflict() {
        let conflicts = [
            Case {
                subsystem: 2,
                dll: false,
                wdm_bit: false,
                imports: &[NTOSKRNL],
            },
            Case {
                subsystem: 3,
                dll: true,
                wdm_bit: true,
                imports: &[KERNEL32],
            },
            Case {
                subsystem: 1,
                dll: false,
                wdm_bit: false,
                imports: &[NTOSKRNL, NTDLL],
            },
            Case {
                subsystem: 11,
                dll: false,
                wdm_bit: false,
                imports: &[KERNEL32],
            },
            Case {
                subsystem: 12,
                dll: false,
                wdm_bit: true,
                imports: &[],
            },
        ];
        for case in conflicts {
            let (classification, diagnostics) = run(build(&case));
            let what = format!("subsystem {} imports {:?}", case.subsystem, case.imports);
            assert_eq!(classification.kind, TargetKind::Unknown, "{what}");
            assert_eq!(classification.label, Label::heuristic("target.conflict"));
            let kinds: Vec<_> = diagnostics.iter().map(|d| &d.kind).collect();
            assert_eq!(kinds, [&DiagnosticKind::TargetConflict], "{what}");
        }
    }

    #[test]
    fn subsystem_2_importing_ntoskrnl_cites_the_import() {
        let (classification, _) = run(build(&Case {
            subsystem: 2,
            dll: false,
            wdm_bit: false,
            imports: &[NTOSKRNL],
        }));
        assert!(
            classification
                .basis
                .contains(&"imports ntoskrnl.exe (kernel module)".to_string()),
            "{:?}",
            classification.basis
        );
        assert_eq!(classification.evidence.len(), 2);
    }

    #[test]
    fn unreadable_and_unknown_subsystems_are_diagnosed() {
        let (classification, diagnostics) = run(build(&Case {
            subsystem: 16,
            dll: false,
            wdm_bit: false,
            imports: &[],
        }));
        assert_eq!(classification.kind, TargetKind::Unknown);
        assert_eq!(
            diagnostics[0].kind,
            DiagnosticKind::SubsystemUnknown { subsystem: 16 }
        );

        let (classification, diagnostics) = run(b"MZ not a portable executable".to_vec());
        assert_eq!(classification, TargetClassification::unknown());
        assert_eq!(diagnostics[0].kind, DiagnosticKind::HeaderUnreadable);

        // A parsed PE whose raw bytes are cut before the optional header.
        let bytes = build(&Case {
            subsystem: 3,
            dll: false,
            wdm_bit: false,
            imports: &[],
        });
        let snapshot = AnalysisSnapshot::from_bytes(bytes.clone());
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        let (classification, diagnostics) =
            classify(&bytes[..OPTIONAL_HEADER + 40], &snapshot.pe, &metadata);
        assert_eq!(classification.kind, TargetKind::Unknown);
        assert_eq!(diagnostics[0].kind, DiagnosticKind::HeaderUnreadable);
    }
}
