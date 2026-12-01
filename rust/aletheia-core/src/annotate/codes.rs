//! `HRESULT`, `NTSTATUS` and Win32 error decoding (suite plan T18 §4.8).
//!
//! Bit layouts, the mapping macros, and the facility tables follow the
//! Windows SDK headers in Windows Kits 10.0.26100.0: `shared/winerror.h`
//! (`HRESULT` layout, `HRESULT_FACILITY`, `FACILITY_NT_BIT`,
//! `HRESULT_FROM_WIN32`, `HRESULT_FROM_NT`, the `FACILITY_*` values) and
//! `shared/ntstatus.h` (`NTSTATUS` layout, its `FACILITY_*` values including
//! `FACILITY_NTWIN32`, `NTSTATUS_FROM_WIN32`); `um/winnt.h` defines the
//! `ERROR_SEVERITY_*` values. `data/annotate/provenance.json` records the
//! files' sizes and SHA-256, and the ignored test
//! `facility_tables_match_windows_kits_headers` re-reads them.
//!
//! Win32 error names come from the bundled Win32 metadata through
//! `win32_api::associated_enum` on `WIN32_ERROR`. That accessor returns one
//! name per value (the first member with it), so a value with aliases, such
//! as 13 (`ERROR_INVALID_DATA`, `DNS_ERROR_INVALID_DATA`), reports only its
//! first. The enumeration is parsed once per architecture and cached, since
//! a sample can carry many `SetLastError` and `HRESULT_FROM_WIN32` sites.
//! `HRESULT` and `NTSTATUS` constant names wait for T18-M11's
//! `constants.tsv`; until then those values decode by layout.

use super::Family;
use crate::win32_api::CatalogEnum;
use std::sync::OnceLock;

/// `FACILITY_NT_BIT` (winerror.h): marks an `HRESULT` that maps an `NTSTATUS`.
pub const FACILITY_NT_BIT: u32 = 0x1000_0000;
/// `FACILITY_WIN32` (winerror.h), the `HRESULT` facility of mapped Win32 errors.
pub const FACILITY_WIN32: u16 = 7;
/// `FACILITY_NTWIN32` (ntstatus.h), the `NTSTATUS` facility of mapped Win32 errors.
pub const FACILITY_NTWIN32: u16 = 7;
/// `ERROR_SEVERITY_ERROR` (winnt.h).
pub const ERROR_SEVERITY_ERROR: u32 = 0xC000_0000;
/// The metadata key of the Win32 error enumeration.
pub const WIN32_ERROR_KEY: &str = "Windows.Win32.Foundation.WIN32_ERROR";

/// `HRESULT_FROM_WIN32(x)`: values that are zero or negative as `HRESULT`
/// pass through; others keep their low 16 bits under `FACILITY_WIN32` with
/// the failure bit set.
pub const fn hresult_from_win32(x: u32) -> u32 {
    if (x as i32) <= 0 {
        x
    } else {
        (x & 0xFFFF) | ((FACILITY_WIN32 as u32) << 16) | 0x8000_0000
    }
}

/// `HRESULT_FROM_NT(x)`: `x | FACILITY_NT_BIT`.
pub const fn hresult_from_nt(x: u32) -> u32 {
    x | FACILITY_NT_BIT
}

/// `NTSTATUS_FROM_WIN32(x)`: like [`hresult_from_win32`] but under
/// `FACILITY_NTWIN32` with `ERROR_SEVERITY_ERROR`.
pub const fn ntstatus_from_win32(x: u32) -> u32 {
    if (x as i32) <= 0 {
        x
    } else {
        (x & 0xFFFF) | ((FACILITY_NTWIN32 as u32) << 16) | ERROR_SEVERITY_ERROR
    }
}

/// The fields of an `HRESULT` (winerror.h):
/// `S R C N r Facility Code` from bit 31 down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HresultFields {
    /// S, bit 31: failure (`SEVERITY_ERROR`).
    pub failure: bool,
    /// R, bit 30: reserved, NT's second severity bit.
    pub reserved: bool,
    /// C, bit 29: customer.
    pub customer: bool,
    /// N, bit 28: a mapped `NTSTATUS` (`FACILITY_NT_BIT`).
    pub nt_mapped: bool,
    /// `HRESULT_FACILITY(hr)`, bits 16 to 28 (`(hr >> 16) & 0x1fff`). The
    /// header's diagram shows 11 bits, but its macro and facilities up to
    /// `FACILITY_PIX` (0xABC) use more, overlapping the `r` bit (27); with
    /// `nt_mapped` set it includes N as well.
    pub facility: u16,
    /// `HRESULT_CODE(hr)`, bits 0 to 15.
    pub code: u16,
}

/// Splits an `HRESULT` into its fields.
pub const fn hresult_fields(value: u32) -> HresultFields {
    HresultFields {
        failure: value & 0x8000_0000 != 0,
        reserved: value & 0x4000_0000 != 0,
        customer: value & 0x2000_0000 != 0,
        nt_mapped: value & FACILITY_NT_BIT != 0,
        facility: ((value >> 16) & 0x1FFF) as u16,
        code: (value & 0xFFFF) as u16,
    }
}

/// `NTSTATUS` severity, bits 30 and 31 (ntstatus.h).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Success,
    Informational,
    Warning,
    Error,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Informational => "informational",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// The fields of an `NTSTATUS` (ntstatus.h): `Sev C R Facility Code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NtstatusFields {
    pub severity: Severity,
    /// C, bit 29: customer.
    pub customer: bool,
    /// R, bit 28: reserved.
    pub reserved: bool,
    /// Bits 16 to 27.
    pub facility: u16,
    /// Bits 0 to 15.
    pub code: u16,
}

/// Splits an `NTSTATUS` into its fields.
pub const fn ntstatus_fields(value: u32) -> NtstatusFields {
    NtstatusFields {
        severity: match value >> 30 {
            0 => Severity::Success,
            1 => Severity::Informational,
            2 => Severity::Warning,
            _ => Severity::Error,
        },
        customer: value & 0x2000_0000 != 0,
        reserved: value & 0x1000_0000 != 0,
        facility: ((value >> 16) & 0x0FFF) as u16,
        code: (value & 0xFFFF) as u16,
    }
}

/// How a status value was built from another, when its bits show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Derivation {
    /// `HRESULT_FROM_WIN32(code)` or `NTSTATUS_FROM_WIN32(code)`. Only the
    /// low 16 bits of the Win32 error survive the mapping; `code` is never 0
    /// (the macros pass 0 through unchanged).
    FromWin32 { code: u16 },
    /// `HRESULT_FROM_NT(status)`.
    FromNt { status: u32 },
}

/// The mapping an `HRESULT` shows: `FromNt` when N is set, `FromWin32` for
/// `0x8007xxxx` with a non-zero code.
pub const fn hresult_derivation(value: u32) -> Option<Derivation> {
    if value & FACILITY_NT_BIT != 0 {
        return Some(Derivation::FromNt {
            status: value & !FACILITY_NT_BIT,
        });
    }
    let code = (value & 0xFFFF) as u16;
    if value & 0xFFFF_0000 == 0x8007_0000 && code != 0 {
        Some(Derivation::FromWin32 { code })
    } else {
        None
    }
}

/// The mapping an `NTSTATUS` shows: `FromWin32` for `0xC007xxxx` (error
/// severity, `FACILITY_NTWIN32`) with a non-zero code. A `FACILITY_NTWIN32`
/// value of another severity was not built by `NTSTATUS_FROM_WIN32`.
pub const fn ntstatus_derivation(value: u32) -> Option<Derivation> {
    let code = (value & 0xFFFF) as u16;
    if value & 0xFFFF_0000 == 0xC007_0000 && code != 0 {
        Some(Derivation::FromWin32 { code })
    } else {
        None
    }
}

/// The name of Win32 error `code` from the `WIN32_ERROR` metadata
/// enumeration, for `machine` 0x14c or 0x8664; empty when it has none.
///
/// The enumeration is deserialized once per architecture (see
/// [`win32_errors`]), so a lookup costs a scan of the parsed members, not a
/// parse of the bundled JSON.
pub fn win32_error_names(machine: u16, code: u32) -> Vec<String> {
    win32_errors(machine)
        .map(|errors| errors.names(u64::from(code)))
        .unwrap_or_default()
}

/// The parsed `WIN32_ERROR` enumeration for `machine`, built on first use and
/// kept for the life of the process. Only 0x14c and 0x8664 have one, as in
/// `win32_api::associated_enum`.
fn win32_errors(machine: u16) -> Option<&'static CatalogEnum> {
    static X86: OnceLock<Option<CatalogEnum>> = OnceLock::new();
    static AMD64: OnceLock<Option<CatalogEnum>> = OnceLock::new();
    let cell = match machine {
        0x14c => &X86,
        0x8664 => &AMD64,
        _ => return None,
    };
    cell.get_or_init(|| load_win32_errors(machine)).as_ref()
}

fn load_win32_errors(machine: u16) -> Option<CatalogEnum> {
    #[cfg(test)]
    tests::CATALOG_LOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    crate::win32_api::associated_enum(machine, WIN32_ERROR_KEY)
}

/// Every name of `value` as a constant of `family`. In this package only
/// Win32 errors have names; `HRESULT` and `NTSTATUS` names arrive with
/// T18-M11, and other families are not status codes.
pub fn name(machine: u16, family: Family, value: u32) -> Vec<String> {
    match family {
        Family::Win32Error => win32_error_names(machine, value),
        _ => Vec::new(),
    }
}

/// Every `HRESULT` facility name with value `facility`, in header order.
pub fn hresult_facility_names(facility: u16) -> Vec<&'static str> {
    names_of(HRESULT_FACILITIES, facility)
}

/// Every `NTSTATUS` facility name with value `facility`, in header order.
pub fn ntstatus_facility_names(facility: u16) -> Vec<&'static str> {
    names_of(NTSTATUS_FACILITIES, facility)
}

fn names_of(table: &'static [(u16, &'static str)], value: u16) -> Vec<&'static str> {
    let start = table.partition_point(|(v, _)| *v < value);
    table[start..]
        .iter()
        .take_while(|(v, _)| *v == value)
        .map(|(_, name)| *name)
        .collect()
}

/// The fields of a decoded status value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fields {
    Hresult(HresultFields),
    Ntstatus(NtstatusFields),
    Win32Error,
}

/// A status value decoded for display.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Description {
    pub family: Family,
    pub value: u32,
    /// Every name of the value itself.
    pub names: Vec<String>,
    pub fields: Fields,
    pub derivation: Option<Derivation>,
    /// Every name of the Win32 error or the facility the value refers to.
    pub related_names: Vec<String>,
    /// One line, such as `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)`.
    pub text: String,
}

/// Decodes `value` as a constant of `family`: `Ntstatus`, `Hresult` or
/// `Win32Error`. Any other family is treated as `Win32Error`; callers route
/// window messages and control codes to [`super::messages`] and
/// [`super::ioctl`] instead.
pub fn describe(machine: u16, family: Family, value: u32) -> Description {
    let names = name(machine, family, value);
    let mut related_names = Vec::new();
    let (fields, derivation, text) = match family {
        Family::Hresult => {
            let fields = hresult_fields(value);
            let derivation = hresult_derivation(value);
            let text = match derivation {
                Some(Derivation::FromWin32 { code }) => {
                    related_names = win32_error_names(machine, u32::from(code));
                    format!("HRESULT_FROM_WIN32({})", win32_text(&related_names, code))
                }
                Some(Derivation::FromNt { status }) => format!("HRESULT_FROM_NT({status:#010X})"),
                None => {
                    related_names = owned(hresult_facility_names(fields.facility));
                    format!(
                        "HRESULT {value:#010X}: {}, {}, code {:#x}",
                        if fields.failure { "failure" } else { "success" },
                        facility_text(&related_names, fields.facility),
                        fields.code
                    )
                }
            };
            (Fields::Hresult(fields), derivation, text)
        }
        Family::Ntstatus => {
            let fields = ntstatus_fields(value);
            let derivation = ntstatus_derivation(value);
            let text = match derivation {
                Some(Derivation::FromWin32 { code }) => {
                    related_names = win32_error_names(machine, u32::from(code));
                    format!("NTSTATUS_FROM_WIN32({})", win32_text(&related_names, code))
                }
                _ => {
                    related_names = owned(ntstatus_facility_names(fields.facility));
                    format!(
                        "NTSTATUS {value:#010X}: {}, {}, code {:#x}",
                        fields.severity.as_str(),
                        facility_text(&related_names, fields.facility),
                        fields.code
                    )
                }
            };
            (Fields::Ntstatus(fields), derivation, text)
        }
        _ => {
            let text = if names.is_empty() {
                format!("Win32 error {value}")
            } else {
                names.join(" / ")
            };
            (Fields::Win32Error, None, text)
        }
    };
    Description {
        family,
        value,
        names,
        fields,
        derivation,
        related_names,
        text,
    }
}

fn owned(names: Vec<&'static str>) -> Vec<String> {
    names.into_iter().map(str::to_owned).collect()
}

fn win32_text(names: &[String], code: u16) -> String {
    if names.is_empty() {
        code.to_string()
    } else {
        names.join(" / ")
    }
}

fn facility_text(names: &[String], facility: u16) -> String {
    if names.is_empty() {
        format!("facility {facility:#x}")
    } else {
        names.join(" / ")
    }
}

// Generated from the `#define FACILITY_* <number>` lines of
// Windows Kits 10.0.26100.0 `shared/winerror.h`, without `FACILITY_NT_BIT`,
// sorted by value with ties in header order (see provenance.json).
const HRESULT_FACILITIES: &[(u16, &str)] = &[
    (0x000, "FACILITY_NULL"),
    (0x001, "FACILITY_RPC"),
    (0x002, "FACILITY_DISPATCH"),
    (0x003, "FACILITY_STORAGE"),
    (0x004, "FACILITY_ITF"),
    (0x007, "FACILITY_WIN32"),
    (0x008, "FACILITY_WINDOWS"),
    (0x009, "FACILITY_SSPI"),
    (0x009, "FACILITY_SECURITY"),
    (0x00A, "FACILITY_CONTROL"),
    (0x00B, "FACILITY_CERT"),
    (0x00C, "FACILITY_INTERNET"),
    (0x00D, "FACILITY_MEDIASERVER"),
    (0x00E, "FACILITY_MSMQ"),
    (0x00F, "FACILITY_SETUPAPI"),
    (0x010, "FACILITY_SCARD"),
    (0x011, "FACILITY_COMPLUS"),
    (0x012, "FACILITY_AAF"),
    (0x013, "FACILITY_URT"),
    (0x014, "FACILITY_ACS"),
    (0x015, "FACILITY_DPLAY"),
    (0x016, "FACILITY_UMI"),
    (0x017, "FACILITY_SXS"),
    (0x018, "FACILITY_WINDOWS_CE"),
    (0x019, "FACILITY_HTTP"),
    (0x01A, "FACILITY_USERMODE_COMMONLOG"),
    (0x01B, "FACILITY_WER"),
    (0x01F, "FACILITY_USERMODE_FILTER_MANAGER"),
    (0x020, "FACILITY_BACKGROUNDCOPY"),
    (0x021, "FACILITY_CONFIGURATION"),
    (0x021, "FACILITY_WIA"),
    (0x022, "FACILITY_STATE_MANAGEMENT"),
    (0x023, "FACILITY_METADIRECTORY"),
    (0x024, "FACILITY_WINDOWSUPDATE"),
    (0x025, "FACILITY_DIRECTORYSERVICE"),
    (0x026, "FACILITY_GRAPHICS"),
    (0x027, "FACILITY_SHELL"),
    (0x027, "FACILITY_NAP"),
    (0x028, "FACILITY_TPM_SERVICES"),
    (0x029, "FACILITY_TPM_SOFTWARE"),
    (0x02A, "FACILITY_UI"),
    (0x02B, "FACILITY_XAML"),
    (0x02C, "FACILITY_ACTION_QUEUE"),
    (0x030, "FACILITY_PLA"),
    (0x030, "FACILITY_WINDOWS_SETUP"),
    (0x031, "FACILITY_FVE"),
    (0x032, "FACILITY_FWP"),
    (0x033, "FACILITY_WINRM"),
    (0x034, "FACILITY_NDIS"),
    (0x035, "FACILITY_USERMODE_HYPERVISOR"),
    (0x036, "FACILITY_CMI"),
    (0x037, "FACILITY_USERMODE_VIRTUALIZATION"),
    (0x038, "FACILITY_USERMODE_VOLMGR"),
    (0x039, "FACILITY_BCD"),
    (0x03A, "FACILITY_USERMODE_VHD"),
    (0x03B, "FACILITY_USERMODE_HNS"),
    (0x03C, "FACILITY_SDIAG"),
    (0x03D, "FACILITY_WEBSERVICES"),
    (0x03D, "FACILITY_WINPE"),
    (0x03E, "FACILITY_WPN"),
    (0x03F, "FACILITY_WINDOWS_STORE"),
    (0x040, "FACILITY_INPUT"),
    (0x041, "FACILITY_QUIC"),
    (0x042, "FACILITY_EAP"),
    (0x046, "FACILITY_IORING"),
    (0x050, "FACILITY_WINDOWS_DEFENDER"),
    (0x051, "FACILITY_OPC"),
    (0x052, "FACILITY_XPS"),
    (0x053, "FACILITY_RAS"),
    (0x054, "FACILITY_MBN"),
    (0x054, "FACILITY_POWERSHELL"),
    (0x055, "FACILITY_EAS"),
    (0x062, "FACILITY_P2P_INT"),
    (0x063, "FACILITY_P2P"),
    (0x064, "FACILITY_DAF"),
    (0x065, "FACILITY_BLUETOOTH_ATT"),
    (0x066, "FACILITY_AUDIO"),
    (0x067, "FACILITY_STATEREPOSITORY"),
    (0x06D, "FACILITY_VISUALCPP"),
    (0x070, "FACILITY_SCRIPT"),
    (0x071, "FACILITY_PARSE"),
    (0x078, "FACILITY_BLB"),
    (0x079, "FACILITY_BLB_CLI"),
    (0x07A, "FACILITY_WSBAPP"),
    (0x080, "FACILITY_BLBUI"),
    (0x081, "FACILITY_USN"),
    (0x082, "FACILITY_USERMODE_VOLSNAP"),
    (0x083, "FACILITY_TIERING"),
    (0x085, "FACILITY_WSB_ONLINE"),
    (0x086, "FACILITY_ONLINE_ID"),
    (0x087, "FACILITY_DEVICE_UPDATE_AGENT"),
    (0x088, "FACILITY_DRVSERVICING"),
    (0x099, "FACILITY_DLS"),
    (0x0A0, "FACILITY_SOS"),
    (0x0AD, "FACILITY_OCP_UPDATE_AGENT"),
    (0x0B0, "FACILITY_DEBUGGERS"),
    (0x0D0, "FACILITY_DELIVERY_OPTIMIZATION"),
    (0x0E7, "FACILITY_USERMODE_SPACES"),
    (0x0E8, "FACILITY_USER_MODE_SECURITY_CORE"),
    (0x0EA, "FACILITY_USERMODE_LICENSING"),
    (0x100, "FACILITY_SPP"),
    (0x100, "FACILITY_RESTORE"),
    (0x100, "FACILITY_DMSERVER"),
    (0x101, "FACILITY_DEPLOYMENT_SERVICES_SERVER"),
    (0x102, "FACILITY_DEPLOYMENT_SERVICES_IMAGING"),
    (0x103, "FACILITY_DEPLOYMENT_SERVICES_MANAGEMENT"),
    (0x104, "FACILITY_DEPLOYMENT_SERVICES_UTIL"),
    (0x105, "FACILITY_DEPLOYMENT_SERVICES_BINLSVC"),
    (0x107, "FACILITY_DEPLOYMENT_SERVICES_PXE"),
    (0x108, "FACILITY_DEPLOYMENT_SERVICES_TFTP"),
    (0x110, "FACILITY_DEPLOYMENT_SERVICES_TRANSPORT_MANAGEMENT"),
    (0x116, "FACILITY_DEPLOYMENT_SERVICES_DRIVER_PROVISIONING"),
    (0x121, "FACILITY_DEPLOYMENT_SERVICES_MULTICAST_SERVER"),
    (0x122, "FACILITY_DEPLOYMENT_SERVICES_MULTICAST_CLIENT"),
    (0x125, "FACILITY_DEPLOYMENT_SERVICES_CONTENT_PROVIDER"),
    (0x128, "FACILITY_HSP_SERVICES"),
    (0x129, "FACILITY_HSP_SOFTWARE"),
    (0x131, "FACILITY_LINGUISTIC_SERVICES"),
    (0x375, "FACILITY_WEB"),
    (0x376, "FACILITY_WEB_SOCKET"),
    (0x446, "FACILITY_AUDIOSTREAMING"),
    (0x5D2, "FACILITY_TTD"),
    (0x600, "FACILITY_ACCELERATOR"),
    (0x701, "FACILITY_MOBILE"),
    (0x7AF, "FACILITY_SQLITE"),
    (0x7B0, "FACILITY_SERVICE_FABRIC"),
    (0x7C5, "FACILITY_UTC"),
    (0x7CC, "FACILITY_WMAAECMA"),
    (0x801, "FACILITY_WEP"),
    (0x802, "FACILITY_SYNCENGINE"),
    (0x878, "FACILITY_DIRECTMUSIC"),
    (0x879, "FACILITY_DIRECT3D10"),
    (0x87A, "FACILITY_DXGI"),
    (0x87B, "FACILITY_DXGI_DDI"),
    (0x87C, "FACILITY_DIRECT3D11"),
    (0x87D, "FACILITY_DIRECT3D11_DEBUG"),
    (0x87E, "FACILITY_DIRECT3D12"),
    (0x87F, "FACILITY_DIRECT3D12_DEBUG"),
    (0x880, "FACILITY_DXCORE"),
    (0x881, "FACILITY_PRESENTATION"),
    (0x888, "FACILITY_LEAP"),
    (0x889, "FACILITY_AUDCLNT"),
    (0x890, "FACILITY_WINML"),
    (0x898, "FACILITY_WINCODEC_DWRITE_DWM"),
    (0x899, "FACILITY_DIRECT2D"),
    (0x900, "FACILITY_DEFRAG"),
    (0x901, "FACILITY_USERMODE_SDBUS"),
    (0x902, "FACILITY_JSCRIPT"),
    (0x923, "FACILITY_XBOX"),
    (0x924, "FACILITY_GAME"),
    (0x925, "FACILITY_USERMODE_UNIONFS"),
    (0x926, "FACILITY_USERMODE_PRM"),
    (0x927, "FACILITY_USERMODE_WIN_ACCEL"),
    (0x928, "FACILITY_PPF"),
    (0xA01, "FACILITY_PIDGENX"),
    (0xABC, "FACILITY_PIX"),
];

// Generated from the `#define FACILITY_* <number>` lines of
// Windows Kits 10.0.26100.0 `shared/ntstatus.h`, including the header's
// misspelled `FACILTIY_MUI_ERROR_CODE` and without `FACILITY_MAXIMUM_VALUE`
// (a bound, not a facility), sorted by value with ties in header order.
const NTSTATUS_FACILITIES: &[(u16, &str)] = &[
    (0x001, "FACILITY_DEBUGGER"),
    (0x002, "FACILITY_RPC_RUNTIME"),
    (0x003, "FACILITY_RPC_STUBS"),
    (0x004, "FACILITY_IO_ERROR_CODE"),
    (0x006, "FACILITY_CODCLASS_ERROR_CODE"),
    (0x007, "FACILITY_NTWIN32"),
    (0x008, "FACILITY_NTCERT"),
    (0x009, "FACILITY_NTSSPI"),
    (0x00A, "FACILITY_TERMINAL_SERVER"),
    (0x00B, "FACILTIY_MUI_ERROR_CODE"),
    (0x010, "FACILITY_USB_ERROR_CODE"),
    (0x011, "FACILITY_HID_ERROR_CODE"),
    (0x012, "FACILITY_FIREWIRE_ERROR_CODE"),
    (0x013, "FACILITY_CLUSTER_ERROR_CODE"),
    (0x014, "FACILITY_ACPI_ERROR_CODE"),
    (0x015, "FACILITY_SXS_ERROR_CODE"),
    (0x019, "FACILITY_TRANSACTION"),
    (0x01A, "FACILITY_COMMONLOG"),
    (0x01B, "FACILITY_VIDEO"),
    (0x01C, "FACILITY_FILTER_MANAGER"),
    (0x01D, "FACILITY_MONITOR"),
    (0x01E, "FACILITY_GRAPHICS_KERNEL"),
    (0x01F, "FACILITY_CAMERA"),
    (0x020, "FACILITY_DRIVER_FRAMEWORK"),
    (0x021, "FACILITY_FVE_ERROR_CODE"),
    (0x022, "FACILITY_FWP_ERROR_CODE"),
    (0x023, "FACILITY_NDIS_ERROR_CODE"),
    (0x024, "FACILITY_QUIC_ERROR_CODE"),
    (0x029, "FACILITY_TPM"),
    (0x02A, "FACILITY_RTPM"),
    (0x035, "FACILITY_HYPERVISOR"),
    (0x036, "FACILITY_IPSEC"),
    (0x037, "FACILITY_VIRTUALIZATION"),
    (0x038, "FACILITY_VOLMGR"),
    (0x039, "FACILITY_BCD_ERROR_CODE"),
    (0x03E, "FACILITY_WIN32K_NTUSER"),
    (0x03F, "FACILITY_WIN32K_NTGDI"),
    (0x040, "FACILITY_RESUME_KEY_FILTER"),
    (0x041, "FACILITY_RDBSS"),
    (0x042, "FACILITY_BTH_ATT"),
    (0x043, "FACILITY_SECUREBOOT"),
    (0x044, "FACILITY_AUDIO_KERNEL"),
    (0x045, "FACILITY_VSM"),
    (0x046, "FACILITY_NT_IORING"),
    (0x050, "FACILITY_VOLSNAP"),
    (0x051, "FACILITY_SDBUS"),
    (0x05C, "FACILITY_SHARED_VHDX"),
    (0x05D, "FACILITY_SMB"),
    (0x05E, "FACILITY_XVS"),
    (0x099, "FACILITY_INTERIX"),
    (0x0E7, "FACILITY_SPACES"),
    (0x0E8, "FACILITY_SECURITY_CORE"),
    (0x0E9, "FACILITY_SYSTEM_INTEGRITY"),
    (0x0EA, "FACILITY_LICENSING"),
    (0x0EB, "FACILITY_PLATFORM_MANIFEST"),
    (0x0EC, "FACILITY_APP_EXEC"),
    (0x0ED, "FACILITY_UNIONFS"),
    (0x0EE, "FACILITY_PLATFORM_RUNTIME_MECHANISM"),
    (0x0EF, "FACILITY_WIN_ACCEL"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const AMD64: u16 = 0x8664;

    /// Times the `WIN32_ERROR` catalog was deserialized in this test process.
    pub(super) static CATALOG_LOADS: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn the_win32_error_catalog_is_parsed_once_per_architecture() {
        // Mapped codes reach the catalog through every describing path.
        for round in 0..200u32 {
            for machine in [AMD64, 0x14c] {
                assert_eq!(win32_error_names(machine, 5), ["ERROR_ACCESS_DENIED"]);
                let d = describe(machine, Family::Hresult, hresult_from_win32(183));
                assert_eq!(d.related_names, ["ERROR_ALREADY_EXISTS"]);
                let d = describe(machine, Family::Ntstatus, ntstatus_from_win32(round + 1));
                assert!(matches!(d.derivation, Some(Derivation::FromWin32 { .. })));
            }
            assert!(win32_error_names(0xAA64, 5).is_empty());
        }
        // Other tests may look codes up first or in parallel, but the catalog
        // is built exactly once for each of the two architectures.
        let loads = CATALOG_LOADS.load(Ordering::Relaxed);
        assert_eq!(loads, 2, "catalog parsed {loads} times");
    }

    #[test]
    fn cached_names_match_the_metadata_enum() {
        let mut named = 0;
        for machine in [AMD64, 0x14c, 0xAA64, 0] {
            let direct = crate::win32_api::associated_enum(machine, WIN32_ERROR_KEY);
            for code in (0..16_384u32)
                .step_by(3)
                .chain([0x8000_4005, 0xC000_0022, u32::MAX])
            {
                let expected = direct
                    .as_ref()
                    .map(|errors| errors.names(u64::from(code)))
                    .unwrap_or_default();
                named += usize::from(!expected.is_empty());
                assert_eq!(
                    win32_error_names(machine, code),
                    expected,
                    "{machine:#x} {code}"
                );
            }
        }
        // Both supported architectures name thousands of codes.
        assert!(named > 1_000, "{named}");
    }

    #[test]
    fn hresult_bit_layout_and_boundaries() {
        let f = hresult_fields(0x8007_0005);
        assert!(f.failure && !f.reserved && !f.customer && !f.nt_mapped);
        assert_eq!((f.facility, f.code), (FACILITY_WIN32, 5));
        let f = hresult_fields(0xFFFF_FFFF);
        assert!(f.failure && f.reserved && f.customer && f.nt_mapped);
        assert_eq!((f.facility, f.code), (0x1FFF, 0xFFFF));
        let f = hresult_fields(0);
        assert!(!f.failure && !f.reserved && !f.customer && !f.nt_mapped);
        assert_eq!((f.facility, f.code), (0, 0));
        // Each flag bit alone sets exactly its field.
        assert!(hresult_fields(0x8000_0000).failure);
        assert!(!hresult_fields(0x7FFF_FFFF).failure);
        assert!(hresult_fields(0x4000_0000).reserved);
        assert!(hresult_fields(0x2000_0000).customer);
        assert_eq!(hresult_fields(0x2000_0000).facility, 0);
        assert!(hresult_fields(0x1000_0000).nt_mapped);
        assert_eq!(hresult_fields(0x1000_0000).facility, 0x1000);
        // The widest facility, FACILITY_PIX, uses bit 27.
        assert_eq!(hresult_fields(0x8ABC_0001).facility, 0xABC);
        assert_eq!(hresult_facility_names(0xABC), ["FACILITY_PIX"]);
        assert_eq!(hresult_fields(0x0001_FFFF).code, 0xFFFF);
        assert_eq!(hresult_fields(0x0001_FFFF).facility, 1);
    }

    #[test]
    fn ntstatus_bit_layout_and_boundaries() {
        let f = ntstatus_fields(0xC000_0022);
        assert_eq!(f.severity, Severity::Error);
        assert!(!f.customer && !f.reserved);
        assert_eq!((f.facility, f.code), (0, 0x22));
        assert_eq!(ntstatus_fields(0x0000_0000).severity, Severity::Success);
        assert_eq!(ntstatus_fields(0x3FFF_FFFF).severity, Severity::Success);
        assert_eq!(
            ntstatus_fields(0x4000_0000).severity,
            Severity::Informational
        );
        assert_eq!(
            ntstatus_fields(0x7FFF_FFFF).severity,
            Severity::Informational
        );
        assert_eq!(ntstatus_fields(0x8000_0000).severity, Severity::Warning);
        assert_eq!(ntstatus_fields(0xBFFF_FFFF).severity, Severity::Warning);
        assert_eq!(ntstatus_fields(0xC000_0000).severity, Severity::Error);
        let f = ntstatus_fields(0x3FFF_FFFF);
        assert!(f.customer && f.reserved);
        assert_eq!((f.facility, f.code), (0xFFF, 0xFFFF));
        assert!(ntstatus_fields(0x2000_0000).customer);
        assert!(!ntstatus_fields(0x2000_0000).reserved);
        assert!(ntstatus_fields(0x1000_0000).reserved);
        assert_eq!(ntstatus_fields(0x1000_0000).facility, 0);
        assert_eq!(ntstatus_fields(0x0FFF_0000).facility, 0xFFF);
        assert_eq!(ntstatus_fields(0xC007_0005).facility, FACILITY_NTWIN32);
        assert_eq!(
            ntstatus_facility_names(FACILITY_NTWIN32),
            ["FACILITY_NTWIN32"]
        );
    }

    #[test]
    fn mapping_macros_match_the_headers() {
        assert_eq!(hresult_from_win32(5), 0x8007_0005);
        assert_eq!(hresult_from_win32(0), 0);
        assert_eq!(hresult_from_win32(0x8000_4005), 0x8000_4005);
        // Only the low 16 bits survive.
        assert_eq!(hresult_from_win32(0x0001_0005), 0x8007_0005);
        assert_eq!(hresult_from_win32(0x7FFF_FFFF), 0x8007_FFFF);
        assert_eq!(hresult_from_nt(0xC000_0022), 0xD000_0022);
        assert_eq!(ntstatus_from_win32(5), 0xC007_0005);
        assert_eq!(ntstatus_from_win32(0), 0);
        assert_eq!(ntstatus_from_win32(0xC000_0022), 0xC000_0022);
        for code in 1..=0xFFFF_u32 {
            let hr = hresult_from_win32(code);
            assert_eq!(
                hresult_derivation(hr),
                Some(Derivation::FromWin32 { code: code as u16 })
            );
            let status = ntstatus_from_win32(code);
            assert_eq!(
                ntstatus_derivation(status),
                Some(Derivation::FromWin32 { code: code as u16 })
            );
        }
        assert_eq!(hresult_derivation(0x8007_0000), None);
        assert_eq!(hresult_derivation(0x0007_0005), None);
        assert_eq!(hresult_derivation(0x8008_0005), None);
        assert_eq!(
            hresult_derivation(0xD000_0022),
            Some(Derivation::FromNt {
                status: 0xC000_0022
            })
        );
        assert_eq!(ntstatus_derivation(0xC007_0000), None);
        // FACILITY_NTWIN32 at warning severity is not NTSTATUS_FROM_WIN32.
        assert_eq!(ntstatus_derivation(0x8007_0005), None);
        assert_eq!(ntstatus_derivation(0xC008_0005), None);
    }

    #[test]
    fn win32_errors_are_named_through_the_metadata_enum() {
        assert_eq!(win32_error_names(AMD64, 5), ["ERROR_ACCESS_DENIED"]);
        assert_eq!(win32_error_names(0x14c, 5), ["ERROR_ACCESS_DENIED"]);
        assert_eq!(win32_error_names(AMD64, 183), ["ERROR_ALREADY_EXISTS"]);
        assert!(win32_error_names(0xAA64, 5).is_empty());
        assert!(win32_error_names(AMD64, 0x0BAD_F00D).is_empty());
        let d = describe(AMD64, Family::Win32Error, 5);
        assert_eq!(d.text, "ERROR_ACCESS_DENIED");
        assert_eq!(d.names, ["ERROR_ACCESS_DENIED"]);
        assert_eq!(
            describe(AMD64, Family::Win32Error, 0x0BAD_F00D).text,
            "Win32 error 195948557"
        );
    }

    #[test]
    fn descriptions_name_mapped_codes_and_facilities() {
        let d = describe(AMD64, Family::Hresult, 0x8007_0005);
        assert_eq!(d.text, "HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)");
        assert_eq!(d.related_names, ["ERROR_ACCESS_DENIED"]);
        assert!(d.names.is_empty());
        let d = describe(AMD64, Family::Hresult, 0xD000_0022);
        assert_eq!(d.text, "HRESULT_FROM_NT(0xC0000022)");
        let d = describe(AMD64, Family::Hresult, 0x8000_4002);
        assert_eq!(
            d.text,
            "HRESULT 0x80004002: failure, FACILITY_NULL, code 0x4002"
        );
        let d = describe(AMD64, Family::Hresult, 0x8009_0001);
        assert_eq!(
            d.text,
            "HRESULT 0x80090001: failure, FACILITY_SSPI / FACILITY_SECURITY, code 0x1"
        );
        assert_eq!(d.related_names, ["FACILITY_SSPI", "FACILITY_SECURITY"]);
        let d = describe(AMD64, Family::Ntstatus, 0xC007_0005);
        assert_eq!(d.text, "NTSTATUS_FROM_WIN32(ERROR_ACCESS_DENIED)");
        let d = describe(AMD64, Family::Ntstatus, 0xC000_0022);
        assert_eq!(
            d.text,
            "NTSTATUS 0xC0000022: error, facility 0x0, code 0x22"
        );
        let d = describe(AMD64, Family::Ntstatus, 0x8007_0005);
        assert_eq!(
            d.text,
            "NTSTATUS 0x80070005: warning, FACILITY_NTWIN32, code 0x5"
        );
        let d = describe(AMD64, Family::Ntstatus, 0xC00B_0001);
        assert_eq!(d.related_names, ["FACILTIY_MUI_ERROR_CODE"]);
    }

    #[test]
    fn facility_tables_are_sorted_and_unique_per_name() {
        for table in [HRESULT_FACILITIES, NTSTATUS_FACILITIES] {
            assert!(table.windows(2).all(|w| w[0].0 <= w[1].0));
            let mut names: Vec<_> = table.iter().map(|(_, n)| *n).collect();
            names.sort_unstable();
            let before = names.len();
            names.dedup();
            assert_eq!(names.len(), before);
        }
        assert_eq!(HRESULT_FACILITIES.len(), 156);
        assert_eq!(NTSTATUS_FACILITIES.len(), 59);
        assert_eq!(hresult_facility_names(FACILITY_WIN32), ["FACILITY_WIN32"]);
        assert_eq!(
            hresult_facility_names(0x100),
            ["FACILITY_SPP", "FACILITY_RESTORE", "FACILITY_DMSERVER"]
        );
        assert!(hresult_facility_names(5).is_empty());
        assert!(ntstatus_facility_names(0).is_empty());
        assert!(ntstatus_facility_names(0xF0).is_empty());
    }

    /// Re-reads the Windows Kits headers that the constants and facility
    /// tables came from: `cargo test -p aletheia-core annotate -- --ignored`.
    /// Set `ALETHEIA_WINDOWS_KITS_INCLUDE` to another include root.
    #[test]
    #[ignore = "reads the Windows Kits headers installed on this machine"]
    fn facility_tables_match_windows_kits_headers() {
        let Some(root) = super::super::tests::kits_root() else {
            return;
        };
        let read = |path: &str| super::super::tests::defines(&root.join(path));
        let winerror = read("shared/winerror.h");
        let ntstatus = read("shared/ntstatus.h");
        let winnt = read("um/winnt.h");
        let facilities = |defines: &[(String, u64)], skip: &[&str]| {
            let mut rows: Vec<(u16, String)> = defines
                .iter()
                .filter(|(name, _)| {
                    (name.starts_with("FACILITY_") || name.starts_with("FACILTIY_"))
                        && !skip.contains(&name.as_str())
                })
                .map(|(name, value)| (u16::try_from(*value).unwrap(), name.clone()))
                .collect();
            rows.sort_by_key(|row| row.0);
            rows
        };
        let ours = |table: &[(u16, &str)]| -> Vec<(u16, String)> {
            table.iter().map(|(v, n)| (*v, (*n).to_owned())).collect()
        };
        assert_eq!(
            facilities(&winerror, &["FACILITY_NT_BIT"]),
            ours(HRESULT_FACILITIES)
        );
        assert_eq!(
            facilities(&ntstatus, &["FACILITY_MAXIMUM_VALUE"]),
            ours(NTSTATUS_FACILITIES)
        );
        let value = |defines: &[(String, u64)], name: &str| {
            defines
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| *v)
                .unwrap_or_else(|| panic!("{name} not defined"))
        };
        assert_eq!(
            value(&winerror, "FACILITY_NT_BIT"),
            u64::from(FACILITY_NT_BIT)
        );
        assert_eq!(
            value(&winerror, "FACILITY_WIN32"),
            u64::from(FACILITY_WIN32)
        );
        assert_eq!(
            value(&ntstatus, "FACILITY_NTWIN32"),
            u64::from(FACILITY_NTWIN32)
        );
        assert_eq!(
            value(&winnt, "ERROR_SEVERITY_ERROR"),
            u64::from(ERROR_SEVERITY_ERROR)
        );
    }
}
