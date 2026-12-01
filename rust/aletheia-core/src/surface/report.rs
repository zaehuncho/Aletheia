//! The `aletheia-surface` v1 report model (suite plan T20 §4.3, contract C39).
//!
//! A [`SurfaceReport`] lists the ways input reaches a binary's code: entry
//! points ([`EntryPoint`]), the named objects they serve ([`Endpoint`]), and
//! review candidates ([`Candidate`]). Every item carries one claim [`Label`]
//! from contract C4 and the [`Evidence`] behind it, so each claim links back to
//! bytes or instructions.
//!
//! The schema is additive within v1: a new field is optional and a new enum
//! variant is a new name. Removing or renaming a field bumps
//! [`SCHEMA_VERSION`]. Every collection is a `Vec` in a documented order, so
//! two runs over the same bytes serialize byte for byte the same.
//!
//! Wording rule: nothing in a report says "unreachable", "safe", or
//! "vulnerable". A candidate is a review item, and exposure only orders review.

use super::exports::{self, EntryLimits};
use super::target::{self, TargetClassification};
use crate::analysis::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::guid::Guid;
use crate::pe::metadata::Span;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// The schema name written in [`SurfaceReport::format`].
pub const SCHEMA_NAME: &str = "aletheia-surface";
/// Additive within v1; a removed or renamed field bumps it.
pub const SCHEMA_VERSION: u32 = 1;

/// One attack-surface inventory for one sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceReport {
    /// Always [`SCHEMA_NAME`].
    pub format: String,
    /// Always [`SCHEMA_VERSION`] for reports this build writes.
    pub schema: u32,
    /// Lower-case hex SHA-256 of the analyzed file.
    pub sample_sha256: String,
    pub target: TargetClassification,
    /// In discovery order of the producing passes; ids are unique.
    pub endpoints: Vec<Endpoint>,
    /// In discovery order of the producing passes; ids are unique.
    pub entries: Vec<EntryPoint>,
    pub candidates: Vec<Candidate>,
    pub tables: TableVersions,
    pub diagnostics: Vec<SurfaceDiagnostic>,
    pub completeness: Completeness,
}

impl SurfaceReport {
    /// An empty report for `target`, to which passes append.
    pub fn new(sample_sha256: impl Into<String>, target: TargetClassification) -> Self {
        Self {
            format: SCHEMA_NAME.into(),
            schema: SCHEMA_VERSION,
            sample_sha256: sample_sha256.into(),
            target,
            endpoints: Vec::new(),
            entries: Vec::new(),
            candidates: Vec::new(),
            tables: TableVersions::default(),
            diagnostics: Vec::new(),
            completeness: Completeness::Complete,
        }
    }

    /// Add a pass's diagnostics and mark the report partial when any of them
    /// means an item may be missing.
    pub fn extend_diagnostics(&mut self, diagnostics: impl IntoIterator<Item = SurfaceDiagnostic>) {
        for diagnostic in diagnostics {
            if diagnostic.kind.makes_partial() {
                self.completeness = Completeness::Partial;
            }
            self.diagnostics.push(diagnostic);
        }
    }
}

/// The image-declared part of the inventory (T20-P1): target classification,
/// the PE entry, TLS callbacks, and exports. Endpoint rules, RPC, COM, kernel,
/// and UEFI recovery are later passes that append to this report.
pub fn image_declared(
    snapshot: &AnalysisSnapshot,
    limits: &EntryLimits,
    cancel: Cancellation<'_>,
) -> Result<SurfaceReport, Cancelled> {
    let sha256 = snapshot.sha256(cancel)?.to_owned();
    let metadata = snapshot.pe_metadata(cancel)?;
    let raw = snapshot
        .file_bytes(0..snapshot.byte_len())
        .unwrap_or_default();
    cancel.check()?;
    let (classification, target_diagnostics) = target::classify(raw, &snapshot.pe, &metadata);
    let image = exports::image_entries(
        raw,
        &snapshot.pe,
        &metadata,
        &snapshot.function_catalog,
        &classification.kind,
        limits,
    );
    let mut report = SurfaceReport::new(sha256, classification);
    report.entries = image.entries;
    report.endpoints = image.endpoints;
    report.extend_diagnostics(target_diagnostics);
    report.extend_diagnostics(image.diagnostics);
    Ok(report)
}

/// Versions of the bundled tables a report used. A table that did not take
/// part is absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableVersions {
    pub schema: u32,
    /// Endpoint rule table (`surface::endpoints::RULES_VERSION`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<u32>,
    /// Kernel structure layouts (`surface::kernel::layout::LAYOUT_VERSION`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<u32>,
    /// UEFI service and GUID tables (`UEFI_TABLE_VERSION`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uefi_tables: Option<u32>,
    /// `aletheia-harness` manifest version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_manifest: Option<u32>,
}

impl Default for TableVersions {
    fn default() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            rules: None,
            layout: None,
            uefi_tables: None,
            harness_manifest: None,
        }
    }
}

/// Whether the passes that ran listed everything they look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    /// A budget, cap, or unresolved structure stopped a pass; the diagnostics
    /// say which.
    Partial,
}

// ---------------------------------------------------------------------------
// Labels and evidence
// ---------------------------------------------------------------------------

/// The C4 claim label of one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "label", rename_all = "snake_case")]
pub enum Label {
    /// Proved by the named method. Parsed image metadata is `Declared`.
    Proved { method: ProofMethod },
    /// Agreement on `runs` runs. Emulated runs name their model and stubs and
    /// are never shown as observed.
    Tested { runs: u32, basis: TestBasis },
    /// Seen in `runs` real runs. T20's static passes never produce it.
    Observed { runs: u32 },
    /// Inferred by the named rule; orders review only.
    Heuristic { rule: String },
    /// Refuted by the stated counterexample.
    Rejected { counterexample: String },
}

impl Label {
    pub const DECLARED: Self = Self::Proved {
        method: ProofMethod::Declared,
    };

    pub fn heuristic(rule: impl Into<String>) -> Self {
        Self::Heuristic { rule: rule.into() }
    }
}

/// How a proved item was derived (T20 §4.15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum ProofMethod {
    /// Read from parsed headers, directories, or tables.
    Declared,
    /// A validated structure that code links (RPC interface, minifilter
    /// registration).
    Structure,
    /// Register dataflow over the IR (dispatch stores, UEFI service slots).
    Dataflow,
    /// The cases of a recovered jump table.
    JumpTable,
    /// An affine compare chain decoded exactly.
    AffineCompareChain,
    /// An external solver proved the case set complete (through T09).
    Smt { solver: String },
}

/// What a tested label's runs were.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum TestBasis {
    /// T08 region emulation under a versioned environment model; `stubs` are
    /// the modeled imports that supplied values.
    Emulated { model: String, stubs: Vec<String> },
    /// T09 evaluator replay of a witness.
    EvaluatorReplay,
}

/// What links an item to the sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Evidence {
    /// File bytes, such as a header field, export address entry, or name.
    Bytes {
        span: Span,
    },
    Instruction {
        rva: u32,
    },
    /// A structure of the named kind at `rva` (`RPC_SERVER_INTERFACE`, ...).
    Structure {
        rva: u32,
        structure: String,
    },
    /// Argument `position` (0-based) of the call at `site_rva`.
    CallArgument {
        site_rva: u32,
        position: u8,
    },
    /// A store at `rva` to `[base + offset]`.
    Store {
        rva: u32,
        offset: i64,
    },
}

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

/// A 128-bit truncated SHA-256 over an item's kind and a build-stable key, so
/// later builds of the same binary give the same id (T20 §4.3). Serialized as
/// 32 lower-case hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId([u8; 16]);

/// Like [`EntryId`], for endpoints.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointId([u8; 16]);

const ENTRY_DOMAIN: &[u8] = b"aletheia-surface/v1/entry\0";
const ENDPOINT_DOMAIN: &[u8] = b"aletheia-surface/v1/endpoint\0";

/// Canonical key bytes: a domain, a kind tag, then length-prefixed fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StableKey(Vec<u8>);

impl StableKey {
    fn new(tag: &str) -> Self {
        let mut key = Self(Vec::with_capacity(64));
        key.field(tag.as_bytes());
        key
    }

    fn field(&mut self, value: &[u8]) -> &mut Self {
        self.0
            .extend_from_slice(&(value.len() as u64).to_le_bytes());
        self.0.extend_from_slice(value);
        self
    }

    fn text(&mut self, name: &str, value: &str) -> &mut Self {
        self.field(name.as_bytes()).field(value.as_bytes())
    }

    fn number(&mut self, name: &str, value: u64) -> &mut Self {
        self.field(name.as_bytes()).field(&value.to_le_bytes())
    }

    fn guid(&mut self, name: &str, value: Guid) -> &mut Self {
        self.field(name.as_bytes()).field(&value.to_bytes())
    }

    /// Append a discriminator, for an item whose key collided with an earlier
    /// item in the same report.
    pub fn with_discriminator(mut self, value: u64) -> Self {
        self.number("discriminator", value);
        self
    }

    fn done(&mut self) -> Self {
        std::mem::replace(self, Self(Vec::new()))
    }

    fn digest(&self, domain: &[u8]) -> [u8; 16] {
        let hash = Sha256::new()
            .chain_update(domain)
            .chain_update(&self.0)
            .finalize();
        let mut id = [0; 16];
        id.copy_from_slice(&hash[..16]);
        id
    }
}

macro_rules! hex_id {
    ($name:ident, $domain:expr) => {
        impl $name {
            /// The id of a build-stable key.
            pub fn from_key(key: &StableKey) -> Self {
                Self(key.digest($domain))
            }

            pub const fn to_bytes(self) -> [u8; 16] {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
                parse_hex_id(&text)
                    .map(Self)
                    .ok_or_else(|| serde::de::Error::custom("expected 32 lower-case hex digits"))
            }
        }
    };
}

hex_id!(EntryId, ENTRY_DOMAIN);
hex_id!(EndpointId, ENDPOINT_DOMAIN);

fn parse_hex_id(text: &str) -> Option<[u8; 16]> {
    let text = text.as_bytes();
    if text.len() != 32 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut id = [0; 16];
    for (slot, &[high, low]) in id.iter_mut().zip(text.as_chunks::<2>().0) {
        *slot = nibble(high)? << 4 | nibble(low)?;
    }
    Some(id)
}

impl EntryId {
    /// The id of `kind`. A kind with a build-stable key (an export name, an
    /// RPC opnum, an IOCTL code, ...) ignores `function_rva`; one without
    /// (an unnamed window class, for example) falls back to the function RVA,
    /// which is unique in one build but moves between builds.
    pub fn for_kind(kind: &EntryKind, function_rva: Option<u32>) -> Self {
        Self::from_key(&kind.stable_key(function_rva))
    }
}

impl EndpointId {
    /// The id of `kind`, with the same RVA fallback as [`EntryId::for_kind`].
    pub fn for_kind(kind: &EndpointKind, fallback_rva: Option<u32>) -> Self {
        Self::from_key(&kind.stable_key(fallback_rva))
    }
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/// One place where input enters code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPoint {
    pub id: EntryId,
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
    /// The endpoint this entry serves, when one is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointId>,
    pub label: Label,
    pub exposure: Exposure,
    pub evidence: Vec<Evidence>,
}

/// What kind of entry point an [`EntryPoint`] is.
///
/// `ProcessEntry` and `DllMain` name the PE entry, which in an MSVC image is
/// the CRT stub (`mainCRTStartup`, `_DllMainCRTStartup`); the user `main` or
/// `DllMain` is named only when a PDB or a boilerplate anchor identifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EntryKind {
    ProcessEntry,
    DllMain,
    /// `index` is the callback's position among the image's valid TLS
    /// callbacks, in table order.
    TlsCallback {
        index: u32,
    },
    /// An exported code address. `name` is the first exported name;
    /// `aliases` are further names for the same ordinal.
    Export {
        ordinal: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        aliases: Vec<String>,
    },
    RpcProcedure {
        interface: Guid,
        version: InterfaceVersion,
        opnum: u32,
        syntax: NdrSyntax,
    },
    ComClassFactory {
        clsid: Guid,
    },
    ComMethod {
        iid: Guid,
        slot: u32,
    },
    WindowProc {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        class: Option<String>,
    },
    ServiceMain {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
    },
    ServiceHandler {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
    },
    DriverEntry,
    /// `DRIVER_OBJECT.MajorFunction[major]`.
    DriverDispatch {
        major: u8,
    },
    DriverUnload,
    AddDevice,
    /// An IOCTL the device-control routine handles, decoded from its
    /// `CTL_CODE` fields (decoded by T18's `annotate::ioctl`).
    Ioctl {
        code: u32,
        device_type: u16,
        function: u16,
        method: u8,
        access: u8,
        buffers: BufferModel,
    },
    KmdfCallback {
        role: String,
    },
    MinifilterCallback {
        major: u8,
        post: bool,
    },
    UefiEntry,
    UefiProtocolMember {
        protocol: Guid,
        slot: u32,
    },
    SmiHandler {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guid: Option<Guid>,
    },
}

impl EntryKind {
    /// The canonical key behind [`EntryId::for_kind`].
    pub fn stable_key(&self, function_rva: Option<u32>) -> StableKey {
        let rva_fallback = |mut key: StableKey| {
            key.number("rva", u64::from(function_rva.unwrap_or(0)));
            key
        };
        match self {
            Self::ProcessEntry => StableKey::new("process_entry"),
            Self::DllMain => StableKey::new("dll_main"),
            Self::TlsCallback { index } => StableKey::new("tls_callback")
                .number("index", u64::from(*index))
                .done(),
            Self::Export { ordinal, name, .. } => {
                let mut key = StableKey::new("export");
                match name {
                    Some(name) => key.text("name", name),
                    // Ordinals move between builds unless a `.def` pins them,
                    // so they key only unnamed exports.
                    None => key.number("ordinal", u64::from(*ordinal)),
                };
                key
            }
            Self::RpcProcedure {
                interface,
                version,
                opnum,
                ..
            } => StableKey::new("rpc_procedure")
                .guid("interface", *interface)
                .number("major", u64::from(version.major))
                .number("minor", u64::from(version.minor))
                .number("opnum", u64::from(*opnum))
                .done(),
            Self::ComClassFactory { clsid } => StableKey::new("com_class_factory")
                .guid("clsid", *clsid)
                .done(),
            Self::ComMethod { iid, slot } => StableKey::new("com_method")
                .guid("iid", *iid)
                .number("slot", u64::from(*slot))
                .done(),
            Self::WindowProc { class } => named_or_rva("window_proc", "class", class, rva_fallback),
            Self::ServiceMain { service } => {
                named_or_rva("service_main", "service", service, rva_fallback)
            }
            Self::ServiceHandler { service } => {
                named_or_rva("service_handler", "service", service, rva_fallback)
            }
            Self::DriverEntry => StableKey::new("driver_entry"),
            Self::DriverDispatch { major } => StableKey::new("driver_dispatch")
                .number("major", u64::from(*major))
                .done(),
            Self::DriverUnload => StableKey::new("driver_unload"),
            Self::AddDevice => StableKey::new("add_device"),
            Self::Ioctl { code, .. } => StableKey::new("ioctl")
                .number("code", u64::from(*code))
                .done(),
            Self::KmdfCallback { role } => {
                StableKey::new("kmdf_callback").text("role", role).done()
            }
            Self::MinifilterCallback { major, post } => StableKey::new("minifilter_callback")
                .number("major", u64::from(*major))
                .number("post", u64::from(*post))
                .done(),
            Self::UefiEntry => StableKey::new("uefi_entry"),
            Self::UefiProtocolMember { protocol, slot } => StableKey::new("uefi_protocol_member")
                .guid("protocol", *protocol)
                .number("slot", u64::from(*slot))
                .done(),
            Self::SmiHandler { guid: Some(guid) } => {
                StableKey::new("smi_handler").guid("guid", *guid).done()
            }
            Self::SmiHandler { guid: None } => rva_fallback(StableKey::new("smi_handler")),
        }
    }
}

fn named_or_rva(
    tag: &str,
    field: &str,
    name: &Option<String>,
    rva_fallback: impl FnOnce(StableKey) -> StableKey,
) -> StableKey {
    match name {
        Some(name) => StableKey::new(tag).text(field, name).done(),
        None => rva_fallback(StableKey::new(tag)),
    }
}

/// An RPC interface version (`RPC_VERSION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InterfaceVersion {
    pub major: u16,
    pub minor: u16,
}

/// The NDR transfer syntax a procedure's format strings use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NdrSyntax {
    /// NDR 2.0, `8a885d04-1ceb-11c9-9fe8-08002b104860` version 2.
    Ndr20,
    /// NDR64, `71710533-beba-4937-8319-b5dbef9ccc36` version 1.
    Ndr64,
}

impl NdrSyntax {
    /// The transfer-syntax GUID and its version, as `RPC_SYNTAX_IDENTIFIER`
    /// stores them.
    pub const fn transfer_syntax(self) -> (Guid, InterfaceVersion) {
        match self {
            Self::Ndr20 => (
                Guid::from_fields(
                    0x8a88_5d04,
                    0x1ceb,
                    0x11c9,
                    [0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60],
                ),
                InterfaceVersion { major: 2, minor: 0 },
            ),
            Self::Ndr64 => (
                Guid::from_fields(
                    0x7171_0533,
                    0xbeba,
                    0x4937,
                    [0x83, 0x19, 0xb5, 0xdb, 0xef, 0x9c, 0xcc, 0x36],
                ),
                InterfaceVersion { major: 1, minor: 0 },
            ),
        }
    }
}

/// Where an IOCTL's buffers live, by its transfer method (the low two bits of
/// the code). Both lengths always come from
/// `IO_STACK_LOCATION.Parameters.DeviceIoControl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferModel {
    pub transfer: TransferMethod,
    pub input: IrpField,
    pub output: IrpField,
    pub input_length: IrpField,
    pub output_length: IrpField,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferMethod {
    /// `METHOD_BUFFERED` (0).
    Buffered,
    /// `METHOD_IN_DIRECT` (1).
    InDirect,
    /// `METHOD_OUT_DIRECT` (2).
    OutDirect,
    /// `METHOD_NEITHER` (3).
    Neither,
}

/// An IRP or stack-location field that holds a buffer or a length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrpField {
    /// `IRP.AssociatedIrp.SystemBuffer`.
    SystemBuffer,
    /// `IRP.MdlAddress`.
    MdlAddress,
    /// `IRP.UserBuffer`.
    UserBuffer,
    /// `IO_STACK_LOCATION.Parameters.DeviceIoControl.Type3InputBuffer`.
    Type3InputBuffer,
    /// `IO_STACK_LOCATION.Parameters.DeviceIoControl.InputBufferLength`.
    InputBufferLength,
    /// `IO_STACK_LOCATION.Parameters.DeviceIoControl.OutputBufferLength`.
    OutputBufferLength,
}

impl BufferModel {
    /// The model for `method`; only its low two bits are read.
    pub const fn for_method(method: u8) -> Self {
        let (transfer, input, output) = match method & 3 {
            0 => (
                TransferMethod::Buffered,
                IrpField::SystemBuffer,
                IrpField::SystemBuffer,
            ),
            1 => (
                TransferMethod::InDirect,
                IrpField::SystemBuffer,
                IrpField::MdlAddress,
            ),
            2 => (
                TransferMethod::OutDirect,
                IrpField::SystemBuffer,
                IrpField::MdlAddress,
            ),
            _ => (
                TransferMethod::Neither,
                IrpField::Type3InputBuffer,
                IrpField::UserBuffer,
            ),
        };
        Self {
            transfer,
            input,
            output,
            input_length: IrpField::InputBufferLength,
            output_length: IrpField::OutputBufferLength,
        }
    }
}

// ---------------------------------------------------------------------------
// Exposure
// ---------------------------------------------------------------------------

/// Who can supply input to an item. Heuristic throughout (T20 §4.9): it only
/// orders review, and `label` is always a heuristic label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposure {
    pub boundary: Boundary,
    /// The facts the estimate rests on.
    pub basis: Vec<String>,
    pub label: Label,
}

impl Exposure {
    pub fn heuristic(boundary: Boundary, rule: &str, basis: Vec<String>) -> Self {
        Self {
            boundary,
            basis,
            label: Label::heuristic(rule),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    Remote,
    LocalCrossPrivilege,
    LocalSameUser,
    UserToKernel,
    OsToFirmware,
    /// Whoever loads or calls the image decides (exports, image entries).
    CallerDefined,
    Unknown,
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

/// A named object or declared item that input arrives through, possibly with
/// no code of its own (a data export, a forwarder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: EndpointId,
    pub kind: EndpointKind,
    pub label: Label,
    pub exposure: Exposure,
    pub evidence: Vec<Evidence>,
}

/// What an [`Endpoint`] is, with its decoded attributes. An attribute that was
/// not recovered is absent, never guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EndpointKind {
    /// An export with no code entry: exported data, a forwarder, or an address
    /// without file backing.
    Export {
        ordinal: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        aliases: Vec<String>,
        target: ExportTarget,
    },
    NamedPipe {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        open_mode: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pipe_mode: Option<u32>,
        /// `PIPE_REJECT_REMOTE_CLIENTS` in the pipe mode.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reject_remote_clients: Option<bool>,
    },
    WindowClass {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    Service {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    RpcProtseq {
        protseq: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint: Option<String>,
    },
    RpcInterface {
        interface: Guid,
        version: InterfaceVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flags: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        security_callback: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        security_descriptor: Option<bool>,
    },
    ComServer {
        clsid: Guid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        class_context: Option<u32>,
    },
    Device {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_type: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        characteristics: Option<u32>,
        /// `FILE_DEVICE_SECURE_OPEN` in the characteristics.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secure_open: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sddl: Option<String>,
    },
    SymbolicLink {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<EndpointId>,
    },
    /// A client-side `CreateFile` path used with `DeviceIoControl`.
    DeviceClient {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ioctl: Option<u32>,
    },
    UefiVariable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vendor: Option<Guid>,
    },
}

/// Where a non-code export points.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExportTarget {
    /// A file-backed address outside executable sections.
    Data { rva: u32 },
    /// A forwarder string such as `KERNEL32.Sleep`; absent when the string
    /// inside the export directory is not a valid label.
    Forwarder {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
    },
    /// An address with no file backing (virtual zero-fill or outside the
    /// image).
    Unbacked { rva: u32 },
}

impl EndpointKind {
    /// The canonical key behind [`EndpointId::for_kind`].
    pub fn stable_key(&self, fallback_rva: Option<u32>) -> StableKey {
        let rva_fallback = |mut key: StableKey| {
            key.number("rva", u64::from(fallback_rva.unwrap_or(0)));
            key
        };
        match self {
            Self::Export { ordinal, name, .. } => {
                let mut key = StableKey::new("export");
                match name {
                    Some(name) => key.text("name", name),
                    None => key.number("ordinal", u64::from(*ordinal)),
                };
                key
            }
            Self::NamedPipe { name, .. } => named_or_rva("named_pipe", "name", name, rva_fallback),
            Self::WindowClass { name } => named_or_rva("window_class", "name", name, rva_fallback),
            Self::Service { name } => named_or_rva("service", "name", name, rva_fallback),
            Self::RpcProtseq { protseq, endpoint } => {
                let mut key = StableKey::new("rpc_protseq");
                key.text("protseq", protseq);
                if let Some(endpoint) = endpoint {
                    key.text("endpoint", endpoint);
                }
                key
            }
            Self::RpcInterface {
                interface, version, ..
            } => StableKey::new("rpc_interface")
                .guid("interface", *interface)
                .number("major", u64::from(version.major))
                .number("minor", u64::from(version.minor))
                .done(),
            Self::ComServer { clsid, .. } => {
                StableKey::new("com_server").guid("clsid", *clsid).done()
            }
            Self::Device { name, .. } => named_or_rva("device", "name", name, rva_fallback),
            Self::SymbolicLink { name, .. } => {
                named_or_rva("symbolic_link", "name", name, rva_fallback)
            }
            Self::DeviceClient { path, ioctl } => {
                let mut key = named_or_rva("device_client", "path", path, rva_fallback);
                if let Some(code) = ioctl {
                    key.number("ioctl", u64::from(*code));
                }
                key
            }
            Self::UefiVariable { name, vendor } => {
                let mut key = named_or_rva("uefi_variable", "name", name, rva_fallback);
                if let Some(vendor) = vendor {
                    key.guid("vendor", *vendor);
                }
                key
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Review candidates
// ---------------------------------------------------------------------------

/// A call whose size or destination is not bounded by a proven check on the
/// path from an entry. A review item, not a finding (T20 §4.10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub entry: EntryId,
    /// The sink call site.
    pub site_rva: u32,
    /// `library!symbol`, or a local function the sink table names.
    pub sink: String,
    /// 0-based argument position the entry's input reaches.
    pub argument: u8,
    pub status: CandidateStatus,
    pub label: Label,
    pub evidence: Vec<Evidence>,
}

/// T09's verdict on a candidate; `Bounded` results are dropped from the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CandidateStatus {
    /// Heuristic tier: forwarded from an entry source, no verdict requested.
    Listed,
    /// A replayed counterexample exceeds the bound.
    Unbounded {
        counterexample: String,
    },
    Undecided {
        reason: String,
    },
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

/// One thing a pass could not do or wants the reader to know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceDiagnostic {
    pub kind: DiagnosticKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    pub message: String,
}

impl SurfaceDiagnostic {
    pub fn new(kind: DiagnosticKind, rva: Option<u32>, message: impl Into<String>) -> Self {
        Self {
            kind,
            rva,
            message: message.into(),
        }
    }
}

/// The diagnostic vocabulary of T20 §4.15. Later passes add variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DiagnosticKind {
    /// The PE headers needed for classification are missing or unreadable.
    HeaderUnreadable,
    /// The subsystem field names no target family this report knows.
    SubsystemUnknown {
        subsystem: u16,
    },
    /// Classification signals disagree; the target is `Unknown`.
    TargetConflict,
    /// The image entry is declared but not file-backed executable code.
    EntryNotExecutable,
    /// The export table is larger than the metadata reader's cap, so some
    /// exports the function catalog knows are not listed.
    ExportCapReached {
        declared: u32,
        listed: u32,
        catalog_only: u32,
    },
    /// Two items produced the same id; the later one was keyed by ordinal or
    /// RVA as well.
    DuplicateKey,
    BudgetHit {
        which: String,
    },
    NameUnresolved,
    StructureRejected {
        reason: String,
    },
    RelocationsTruncated,
    FormatUnsupported {
        code: u8,
        offset: u32,
    },
    DispatchStoreUnresolved,
    EmulationStopped {
        reason: String,
    },
    IoctlSelectorBiasUnknown,
    IoctlCaseUndecided,
    DeviceTypeMismatch,
    ServiceBaseUnknown,
    GuidUnknown,
    UnresolvedIndirect {
        count: u32,
    },
    TypeAssumed {
        param: u32,
    },
    Sanitized {
        field: String,
    },
}

impl DiagnosticKind {
    /// True when the diagnostic means an item may be missing from the report.
    pub fn makes_partial(&self) -> bool {
        matches!(
            self,
            Self::HeaderUnreadable
                | Self::ExportCapReached { .. }
                | Self::BudgetHit { .. }
                | Self::RelocationsTruncated
                | Self::DispatchStoreUnresolved
                | Self::EmulationStopped { .. }
                | Self::IoctlCaseUndecided
                | Self::UnresolvedIndirect { .. }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn export(ordinal: u32, name: Option<&str>) -> EntryKind {
        EntryKind::Export {
            ordinal,
            name: name.map(Into::into),
            aliases: Vec::new(),
        }
    }

    #[test]
    fn entry_ids_follow_the_build_stable_key() {
        // A named export keeps its id when its ordinal and RVA move.
        let named = EntryId::for_kind(&export(1, Some("parse_record")), Some(0x1000));
        assert_eq!(
            named,
            EntryId::for_kind(&export(7, Some("parse_record")), Some(0x2040))
        );
        assert_ne!(
            named,
            EntryId::for_kind(&export(1, Some("parse_header")), Some(0x1000))
        );
        // An unnamed export is keyed by its ordinal.
        let unnamed = EntryId::for_kind(&export(3, None), Some(0x1000));
        assert_eq!(unnamed, EntryId::for_kind(&export(3, None), Some(0x3000)));
        assert_ne!(unnamed, EntryId::for_kind(&export(4, None), Some(0x1000)));
        // Kinds are domain-separated: an IOCTL code is not a dispatch major.
        assert_ne!(
            EntryId::for_kind(&EntryKind::DriverDispatch { major: 14 }, None),
            EntryId::for_kind(
                &EntryKind::Ioctl {
                    code: 14,
                    device_type: 0,
                    function: 3,
                    method: 2,
                    access: 0,
                    buffers: BufferModel::for_method(2),
                },
                None
            )
        );
        // Without a stable key, the function RVA tells entries apart.
        let class = |rva| EntryId::for_kind(&EntryKind::WindowProc { class: None }, Some(rva));
        assert_ne!(class(0x1000), class(0x1010));
        // Entry and endpoint ids use different domains.
        let endpoint = EndpointId::for_kind(
            &EndpointKind::Export {
                ordinal: 1,
                name: Some("parse_record".into()),
                aliases: Vec::new(),
                target: ExportTarget::Data { rva: 0x2000 },
            },
            None,
        );
        assert_ne!(endpoint.to_bytes(), named.to_bytes());
    }

    #[test]
    fn ids_are_truncated_sha256_and_round_trip_as_hex() {
        // The digest of the domain plus the length-prefixed tag.
        let mut preimage = ENTRY_DOMAIN.to_vec();
        preimage.extend_from_slice(&13u64.to_le_bytes());
        preimage.extend_from_slice(b"process_entry");
        let expected = Sha256::digest(&preimage);
        let id = EntryId::for_kind(&EntryKind::ProcessEntry, None);
        assert_eq!(id.to_bytes(), expected[..16]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json.len(), 34);
        assert_eq!(serde_json::from_str::<EntryId>(&json).unwrap(), id);
        let upper = json.to_uppercase();
        for bad in [
            "\"\"",
            "\"0123\"",
            upper.as_str(),
            "\"zz000000000000000000000000000000\"",
        ] {
            if bad == json {
                continue;
            }
            assert!(serde_json::from_str::<EntryId>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn buffer_models_follow_the_transfer_method() {
        let neither = BufferModel::for_method(3);
        assert_eq!(
            (neither.transfer, neither.input, neither.output),
            (
                TransferMethod::Neither,
                IrpField::Type3InputBuffer,
                IrpField::UserBuffer
            )
        );
        let buffered = BufferModel::for_method(0);
        assert_eq!(
            (buffered.input, buffered.output),
            (IrpField::SystemBuffer, IrpField::SystemBuffer)
        );
        for method in [1, 2] {
            let direct = BufferModel::for_method(method);
            assert_eq!(
                (direct.input, direct.output),
                (IrpField::SystemBuffer, IrpField::MdlAddress)
            );
        }
        assert_eq!(BufferModel::for_method(0x7), neither);
        assert_eq!(
            (buffered.input_length, buffered.output_length),
            (IrpField::InputBufferLength, IrpField::OutputBufferLength)
        );
    }

    #[test]
    fn transfer_syntaxes_match_rpcdce() {
        let (ndr, ndr_version) = NdrSyntax::Ndr20.transfer_syntax();
        assert_eq!(ndr.to_string(), "8a885d04-1ceb-11c9-9fe8-08002b104860");
        assert_eq!(ndr_version, InterfaceVersion { major: 2, minor: 0 });
        let (ndr64, ndr64_version) = NdrSyntax::Ndr64.transfer_syntax();
        assert_eq!(ndr64.to_string(), "71710533-beba-4937-8319-b5dbef9ccc36");
        assert_eq!(ndr64_version, InterfaceVersion { major: 1, minor: 0 });
    }

    #[test]
    fn partial_diagnostics_mark_the_report() {
        let target = TargetClassification::unknown();
        let mut report = SurfaceReport::new("00", target);
        report.extend_diagnostics([SurfaceDiagnostic::new(
            DiagnosticKind::TargetConflict,
            None,
            "conflict",
        )]);
        assert_eq!(report.completeness, Completeness::Complete);
        report.extend_diagnostics([SurfaceDiagnostic::new(
            DiagnosticKind::BudgetHit {
                which: "entries".into(),
            },
            None,
            "budget",
        )]);
        assert_eq!(report.completeness, Completeness::Partial);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["format"], "aletheia-surface");
        assert_eq!(json["schema"], 1);
        assert_eq!(json["diagnostics"][1]["kind"]["type"], "budget_hit");
        let back: SurfaceReport = serde_json::from_value(json).unwrap();
        assert_eq!(back, report);
    }
}
