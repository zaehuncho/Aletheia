//! STIX 2.1 export built in the core.
//!
//! [`build`] ports the desktop `buildStixBundle` (`evidenceExport.ts`): the
//! same `file` SCO and the seven `aletheia-evidence` v1 notes, with unchanged
//! payloads and whole-row truncation at [`NOTE_RECORD_BUDGET`] per note. It
//! adds the fixed Aletheia `identity`, the `aletheia-provenance` extension
//! definition that the notes use, and a `malware-analysis` SDO whose result
//! defaults to `unknown`. Every id is derived from the input ([`ids`]) and
//! every timestamp comes from [`StixOptions`], so the same input and options
//! give byte-identical output.
//!
//! [`Bundle::validate_for`] generalizes the desktop `stix_bytes` check: the
//! first object is the pinned sample `file`, ids are well formed and unique,
//! and every reference resolves inside the bundle.
//!
//! Evidence arrives as the JSON reports the desktop already holds. Records
//! are kept as [`Json`], which preserves key order and integer values, so a
//! payload without fractional numbers serializes as `JSON.stringify` wrote
//! it. Report fields this export does not read are ignored, so they never
//! reach the output. Known differences from the TypeScript: an address above
//! 2^53 is written exactly instead of as `null` (JavaScript cannot hold it),
//! and keys that look like array indices keep their input position instead
//! of moving first.
//!
//! Number text is not preserved. An integer is held exactly and written in
//! its shortest form. Any other number is held as the `f64` that
//! `serde_json` parsed, and the writer prints that double exactly as
//! `JSON.stringify` would ([`ids::es_number`]). This workspace builds
//! `serde_json` without its `float_roundtrip` feature, so that parse is not
//! always correctly rounded: a long decimal (17 significant digits, such as
//! `5.960464477539063e-8`) can come back one unit in the last place away,
//! and parsing the written text again can move it once more. Short decimals
//! such as `0.25` or `1.5` are read exactly. No field of the reports the
//! notes are built from is fractional today.
//!
//! The module does no I/O. Sizes are capped before allocation: a note keeps
//! at most [`NOTE_RECORD_BUDGET`] bytes of records, and a bundle, built or
//! parsed, is at most [`MAX_BUNDLE_BYTES`].

pub mod ids;

use crate::unpack::{UnpackEvent, UnpackResult};
use ids::Order;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// Largest bundle [`build`] produces and [`Bundle::from_json_slice`] accepts.
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Serialized record bytes per note, each record counted with one separator
/// byte, as `noteRecordBudget` in `evidenceExport.ts`.
pub const NOTE_RECORD_BUDGET: usize = 160 * 1024;
/// Longest sample file name accepted, in UTF-8 bytes.
pub const MAX_NAME_BYTES: usize = 1024;
/// Longest product version accepted, in bytes.
pub const MAX_PRODUCT_VERSION_BYTES: usize = 128;

pub const EVIDENCE_SCHEMA: &str = "aletheia-evidence";
pub const EVIDENCE_SCHEMA_VERSION: u64 = 1;

/// The fixed Aletheia `identity` SDO, `created_by_ref` of the extension definition.
pub const IDENTITY_ID: &str = "identity--e06dcb1a-4b59-48a8-be06-e3f1152b4f42";
/// The `aletheia-provenance` v1 property extension.
pub const PROVENANCE_EXTENSION_ID: &str =
    "extension-definition--83b830fa-458c-4df8-abc3-db306e98502d";
pub const PROVENANCE_EXTENSION_NAME: &str = "aletheia-provenance";
pub const PROVENANCE_EXTENSION_VERSION: &str = "1.0.0";
/// `created` and `modified` of the two fixed objects. They never change, so
/// every export carries the same version of each.
pub const FIXED_OBJECTS_TIMESTAMP: &str = "2026-11-27T00:00:00.000Z";

const PROVENANCE_SCHEMA: &str = "Property extension, plain-text definition. On an aletheia-evidence \
note: evidence_kind (string), evidence_schema (\"aletheia-evidence\"), evidence_schema_version \
(integer), reported and omitted_by_export (integers: whole records kept in content and dropped by \
the note's 160 KiB record budget). On an object derived from sample bytes: provenance, a list of \
{source (string), file_offset, rva, size, function_rva (integers, optional), instruction (string, \
optional)}, relative to the sample named by the malware-analysis sample_ref.";

/// Note kinds in the order the desktop export emits them.
pub const LEGACY_NOTE_KINDS: [&str; 7] = [
    "strings",
    "regular_imports",
    "delay_imports",
    "built_in_signatures",
    "yara_x",
    "capa",
    "behavior",
];

#[derive(Debug, thiserror::Error)]
pub enum StixError {
    #[error("the sample SHA-256 must be 64 lowercase hex digits")]
    InvalidSha256,
    #[error("the sample {algorithm} must be {digits} lowercase hex digits")]
    InvalidHash {
        algorithm: &'static str,
        digits: usize,
    },
    #[error(
        "the sample name must be a file name of 1 to {MAX_NAME_BYTES} bytes, without path separators or control characters"
    )]
    InvalidName,
    #[error(
        "the product version must be 1 to {MAX_PRODUCT_VERSION_BYTES} bytes without control characters"
    )]
    InvalidProductVersion,
    #[error("the timestamp {0} ms is after 9999-12-31T23:59:59.999Z")]
    TimestampOutOfRange(u64),
    #[error("the {what} exceeds its {limit}-byte limit")]
    TooLarge { what: &'static str, limit: usize },
    #[error("the STIX bundle is not valid JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("the STIX bundle does not describe the selected sample: {0}")]
    InvalidBundle(BundleDefect),
}

/// Why [`Bundle::validate_for`] or [`Bundle::from_json_slice`] refused a bundle.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleDefect {
    #[error("the envelope is not a STIX bundle with only type, id, and objects")]
    Envelope,
    #[error("the bundle id is malformed")]
    BundleId,
    #[error("object {index} lacks a well-formed type and id or spec_version 2.1")]
    Object { index: usize },
    #[error("object id {0} appears twice")]
    DuplicateId(String),
    #[error("the first object is not a file SCO")]
    MissingSampleFile,
    #[error("the file SCO's SHA-256 is not the sample's")]
    HashMismatch,
    #[error("the file SCO's size is not the sample's")]
    SizeMismatch,
    #[error("{object} {property} is not a reference or a list of references")]
    MalformedReference { object: String, property: String },
    #[error("{object} {property} references {reference}, which is not in the bundle")]
    DanglingReference {
        object: String,
        property: String,
        reference: String,
    },
    #[error("note {0} lacks string content or object_refs")]
    Note(String),
}

// ----- JSON values that keep key order and integer values -----

/// A JSON value whose objects keep insertion order. Parsing rejects duplicate
/// keys; serialization is [`ids::write`]. Number text is not kept; see the
/// module documentation for how fractional numbers can change.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<Json>),
    Object(JsonObject),
}

/// A JSON number. Integers stay exact; `Negative` holds only values below 0
/// and `Float` only finite values. A parsed `Float` is the double
/// `serde_json` read, which can be one unit in the last place from the
/// correctly rounded value of the input text.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum JsonNumber {
    Unsigned(u64),
    Negative(i64),
    Float(f64),
}

impl JsonNumber {
    fn as_f64(self) -> f64 {
        match self {
            Self::Unsigned(value) => value as f64,
            Self::Negative(value) => value as f64,
            Self::Float(value) => value,
        }
    }
}

/// A JSON object in insertion order, without duplicate keys.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JsonObject {
    entries: Vec<(String, Json)>,
}

impl JsonObject {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `key` like JavaScript assignment: an existing key keeps its position.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<Json>) {
        let key = key.into();
        let value = value.into();
        match self
            .entries
            .iter_mut()
            .find(|(existing, _)| *existing == key)
        {
            Some(entry) => entry.1 = value,
            None => self.entries.push((key, value)),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        self.entries
            .iter()
            .find(|(existing, _)| existing == key)
            .map(|(_, value)| value)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Json)> {
        self.entries
            .iter()
            .map(|(key, value)| (key.as_str(), value))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Json {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&JsonObject> {
        match self {
            Self::Object(object) => Some(object),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_object()?.get(key)
    }
}

impl From<&str> for Json {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for Json {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<u64> for Json {
    fn from(value: u64) -> Self {
        Self::Number(JsonNumber::Unsigned(value))
    }
}

impl From<u32> for Json {
    fn from(value: u32) -> Self {
        Self::from(u64::from(value))
    }
}

impl From<usize> for Json {
    fn from(value: usize) -> Self {
        Self::from(value as u64)
    }
}

impl From<i64> for Json {
    fn from(value: i64) -> Self {
        match u64::try_from(value) {
            Ok(value) => Self::from(value),
            Err(_) => Self::Number(JsonNumber::Negative(value)),
        }
    }
}

/// Non-finite values become `null`, as `JSON.stringify` writes them.
impl From<f64> for Json {
    fn from(value: f64) -> Self {
        if value.is_finite() {
            Self::Number(JsonNumber::Float(value))
        } else {
            Self::Null
        }
    }
}

impl From<JsonObject> for Json {
    fn from(value: JsonObject) -> Self {
        Self::Object(value)
    }
}

impl From<Vec<Json>> for Json {
    fn from(value: Vec<Json>) -> Self {
        Self::Array(value)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Json, E> {
        Ok(Json::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Json, E> {
        Ok(Json::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
        if value.is_finite() {
            Ok(Json::Number(JsonNumber::Float(value)))
        } else {
            Err(E::custom("non-finite number"))
        }
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Json, E> {
        Ok(Json::from(value))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Json, E> {
        Ok(Json::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Json, D::Error> {
        Json::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Json::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut entries: Vec<(String, Json)> = Vec::new();
        while let Some(entry) = map.next_entry()? {
            entries.push(entry);
        }
        let mut order: Vec<usize> = (0..entries.len()).collect();
        order.sort_unstable_by(|left, right| entries[*left].0.cmp(&entries[*right].0));
        if order
            .windows(2)
            .any(|pair| entries[pair[0]].0 == entries[pair[1]].0)
        {
            return Err(de::Error::custom("duplicate object key"));
        }
        Ok(Json::Object(JsonObject { entries }))
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

impl<'de> Deserialize<'de> for JsonObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Json::deserialize(deserializer)? {
            Json::Object(object) => Ok(object),
            _ => Err(de::Error::custom("expected a JSON object")),
        }
    }
}

/// Deserializes a present field, `null` included, as `Some`. With
/// `#[serde(default)]` an absent field stays `None`, which the export omits
/// the way `JSON.stringify` omits `undefined`.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Json>, D::Error> {
    Json::deserialize(deserializer).map(Some)
}

// ----- Inputs -----

/// Everything one export reads.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportInput {
    pub sample: SampleIdentity,
    /// The desktop evidence behind the seven `aletheia-evidence` v1 notes.
    /// `None` exports no notes.
    #[serde(default)]
    pub legacy_evidence: Option<LegacyEvidence>,
}

/// The pinned sample. Hashes are lowercase hex.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampleIdentity {
    /// A file name, never a path. [`StixOptions::redact_name`] leaves it out.
    #[serde(default)]
    pub name: Option<String>,
    pub sha256: String,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub md5: Option<String>,
    pub size: u64,
}

/// The reports `buildStixBundle` reads, in the shape the desktop holds them.
#[derive(Debug, Clone, Deserialize)]
pub struct LegacyEvidence {
    /// The snapshot session the evidence belongs to. Behavior from another
    /// session is reported as unavailable, as on the desktop.
    #[serde(default)]
    pub session_id: Option<String>,
    pub triage: TriageEvidence,
    pub metadata: MetadataEvidence,
    #[serde(default)]
    pub yara: Option<YaraEvidence>,
    #[serde(default)]
    pub capa: Option<CapaEvidence>,
    #[serde(default)]
    pub behavior: Option<BehaviorEvidence>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TriageEvidence {
    pub strings: Vec<Json>,
    pub signatures: Vec<Json>,
    #[serde(default, deserialize_with = "present")]
    pub reference_scan: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub warnings: Option<Json>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetadataEvidence {
    pub directories: Vec<Json>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub import_fingerprint: Option<ImportFingerprint>,
    #[serde(default)]
    pub delay_imports: Option<Vec<DelayImportModule>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImportFingerprint {
    #[serde(default, deserialize_with = "present")]
    pub entry_count: Option<Json>,
    #[serde(default)]
    pub modules: Option<Vec<ImportModule>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImportModule {
    #[serde(default, deserialize_with = "present")]
    pub library: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub descriptor: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub name: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub entry_count: Option<Json>,
    #[serde(default)]
    pub entries: Option<Vec<JsonObject>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DelayImportModule {
    #[serde(default, deserialize_with = "present")]
    pub library: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub library_name: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub descriptor: Option<Json>,
    pub entries: Vec<JsonObject>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct YaraEvidence {
    #[serde(default, deserialize_with = "present")]
    pub rule_source_sha256: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub matching_rule_count: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub reference_scan: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub warnings: Option<Json>,
    #[serde(default)]
    pub rules: Option<Vec<Json>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CapaEvidence {
    #[serde(default)]
    pub coverage: Option<JsonObject>,
    #[serde(default, deserialize_with = "present")]
    pub warnings: Option<Json>,
    #[serde(default)]
    pub matches: Option<Vec<Json>>,
}

/// A desktop unpack run. Each event's `dumped` preview never reaches the output.
#[derive(Debug, Clone, Deserialize)]
pub struct BehaviorEvidence {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub main_base: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub oep: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub detected: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub gave_up: Option<Json>,
    #[serde(default, deserialize_with = "present")]
    pub exit_code: Option<Json>,
    #[serde(default)]
    pub events: Vec<UnpackEvent>,
}

impl BehaviorEvidence {
    /// The evidence an [`UnpackResult`] gives, as the desktop passes it.
    pub fn from_unpack(result: &UnpackResult, session_id: Option<String>) -> Self {
        Self {
            session_id,
            main_base: Some(Json::from(result.main_base)),
            oep: Some(result.oep.map_or(Json::Null, Json::from)),
            detected: Some(Json::Bool(result.detected)),
            gave_up: Some(Json::Bool(result.gave_up)),
            exit_code: Some(result.exit_code.map_or(Json::Null, Json::from)),
            events: result.events.clone(),
        }
    }
}

// ----- Options -----

/// A STIX timestamp, UTC with millisecond precision (`2026-11-27T00:00:00.000Z`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StixTimestamp(String);

impl StixTimestamp {
    /// 9999-12-31T23:59:59.999Z, the last instant with a four-digit year.
    pub const MAX_UNIX_MILLIS: u64 = 253_402_300_799_999;

    pub fn from_unix_millis(millis: u64) -> Result<Self, StixError> {
        if millis > Self::MAX_UNIX_MILLIS {
            return Err(StixError::TimestampOutOfRange(millis));
        }
        let days = (millis / 86_400_000) as i64;
        let in_day = millis % 86_400_000;
        let (year, month, day) = civil_from_days(days);
        Ok(Self(format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
            in_day / 3_600_000,
            in_day / 60_000 % 60,
            in_day / 1000 % 60,
            in_day % 1000
        )))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Howard Hinnant's days-to-civil conversion for the proleptic Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `malware-analysis.result`, from the STIX `malware-result-ov` vocabulary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisResult {
    Malicious,
    Suspicious,
    Benign,
    #[default]
    Unknown,
}

impl AnalysisResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Suspicious => "suspicious",
            Self::Benign => "benign",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StixOptions {
    /// `created` and `modified` of every object this export makes.
    pub timestamp: StixTimestamp,
    /// `malware-analysis.version`.
    pub product_version: String,
    pub result: AnalysisResult,
    /// Leave the sample name out of the `file` SCO (its id changes too).
    pub redact_name: bool,
}

impl StixOptions {
    /// This build's version, `result: unknown`, and the name kept.
    pub fn new(timestamp: StixTimestamp) -> Self {
        Self {
            timestamp,
            product_version: env!("CARGO_PKG_VERSION").into(),
            result: AnalysisResult::Unknown,
            redact_name: false,
        }
    }
}

// ----- Bundle -----

/// A STIX 2.1 bundle. Objects keep their key order; [`Bundle::to_json_bytes`]
/// is deterministic.
#[derive(Debug, Clone, PartialEq)]
pub struct Bundle {
    id: String,
    objects: Vec<JsonObject>,
}

impl Bundle {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn objects(&self) -> &[JsonObject] {
        &self.objects
    }

    /// Compact JSON, at most [`MAX_BUNDLE_BYTES`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, StixError> {
        let objects = objects_text(&self.objects)?;
        let head = format!(
            "{{\"type\":\"bundle\",\"id\":{},\"objects\":",
            ids::string_literal(&self.id)
        );
        if head.len() + objects.len() + 1 > MAX_BUNDLE_BYTES {
            return Err(too_large_bundle());
        }
        let mut bytes = Vec::with_capacity(head.len() + objects.len() + 1);
        bytes.extend_from_slice(head.as_bytes());
        bytes.extend_from_slice(objects.as_bytes());
        bytes.push(b'}');
        Ok(bytes)
    }

    /// Parses an untrusted bundle. The size is checked before parsing, the
    /// default `serde_json` depth limit applies, duplicate keys are refused,
    /// and the envelope may hold only `type`, `id`, and `objects`.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, StixError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(too_large_bundle());
        }
        let envelope = match serde_json::from_slice::<Json>(bytes)? {
            Json::Object(envelope) => envelope,
            _ => return Err(StixError::InvalidBundle(BundleDefect::Envelope)),
        };
        let (mut kind, mut id, mut objects) = (None, None, Vec::new());
        for (key, value) in envelope.entries {
            match (key.as_str(), value) {
                ("type", Json::String(value)) => kind = Some(value),
                ("id", Json::String(value)) => id = Some(value),
                ("objects", Json::Array(items)) => {
                    for (index, item) in items.into_iter().enumerate() {
                        match item {
                            Json::Object(object) => objects.push(object),
                            _ => {
                                return Err(StixError::InvalidBundle(BundleDefect::Object {
                                    index,
                                }));
                            }
                        }
                    }
                }
                _ => return Err(StixError::InvalidBundle(BundleDefect::Envelope)),
            }
        }
        match (kind.as_deref(), id) {
            (Some("bundle"), Some(id)) => Ok(Self { id, objects }),
            _ => Err(StixError::InvalidBundle(BundleDefect::Envelope)),
        }
    }

    /// Checks that the bundle describes the pinned sample: its first object
    /// is a `file` SCO with this SHA-256 and size, every object has a
    /// well-formed `<type>--<uuid>` id that is unique and `spec_version`
    /// 2.1, every `*_ref`, `*_refs`, and extension-definition key resolves
    /// inside the bundle, and every note has content and `object_refs`.
    pub fn validate_for(&self, sample_sha256: &str, sample_size: u64) -> Result<(), StixError> {
        self.check(sample_sha256, sample_size)
            .map_err(StixError::InvalidBundle)
    }

    fn check(&self, sample_sha256: &str, sample_size: u64) -> Result<(), BundleDefect> {
        if !matches!(ids::split_id(&self.id), Some(("bundle", _))) {
            return Err(BundleDefect::BundleId);
        }
        let mut known = HashSet::with_capacity(self.objects.len());
        for (index, object) in self.objects.iter().enumerate() {
            let text = |key: &str| object.get(key).and_then(Json::as_str);
            let (Some(kind), Some(id)) = (text("type"), text("id")) else {
                return Err(BundleDefect::Object { index });
            };
            if text("spec_version") != Some("2.1")
                || ids::split_id(id).map(|(prefix, _)| prefix) != Some(kind)
            {
                return Err(BundleDefect::Object { index });
            }
            if !known.insert(id) {
                return Err(BundleDefect::DuplicateId(id.to_owned()));
            }
        }
        let file = self
            .objects
            .first()
            .filter(|object| object.get("type").and_then(Json::as_str) == Some("file"))
            .ok_or(BundleDefect::MissingSampleFile)?;
        if file
            .get("hashes")
            .and_then(|hashes| hashes.get("SHA-256"))
            .and_then(Json::as_str)
            != Some(sample_sha256)
        {
            return Err(BundleDefect::HashMismatch);
        }
        if !matches!(file.get("size"), Some(Json::Number(JsonNumber::Unsigned(size))) if *size == sample_size)
        {
            return Err(BundleDefect::SizeMismatch);
        }
        for object in &self.objects {
            let id = object.get("id").and_then(Json::as_str).unwrap_or_default();
            check_references(object, id, &known)?;
            if object.get("type").and_then(Json::as_str) == Some("note") {
                let content = matches!(object.get("content"), Some(Json::String(_)));
                let refs = matches!(object.get("object_refs"), Some(Json::Array(items)) if !items.is_empty());
                if !content || !refs {
                    return Err(BundleDefect::Note(id.to_owned()));
                }
            }
        }
        Ok(())
    }
}

fn too_large_bundle() -> StixError {
    StixError::TooLarge {
        what: "STIX bundle",
        limit: MAX_BUNDLE_BYTES,
    }
}

/// Keeps error text short when a hostile bundle carries a huge reference.
fn clipped(text: &str) -> String {
    match text.char_indices().nth(96) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// Walks `object` with an explicit stack, so nesting depth cannot grow the call stack.
fn check_references(
    object: &JsonObject,
    owner: &str,
    known: &HashSet<&str>,
) -> Result<(), BundleDefect> {
    let malformed = |property: &str| BundleDefect::MalformedReference {
        object: clipped(owner),
        property: clipped(property),
    };
    let dangling = |property: &str, reference: &str| BundleDefect::DanglingReference {
        object: clipped(owner),
        property: clipped(property),
        reference: clipped(reference),
    };
    let mut pending: Vec<&JsonObject> = vec![object];
    let mut arrays: Vec<&[Json]> = Vec::new();
    loop {
        if let Some(current) = pending.pop() {
            for (key, value) in &current.entries {
                if key.ends_with("_ref") {
                    let reference = value.as_str().ok_or_else(|| malformed(key))?;
                    if !known.contains(reference) {
                        return Err(dangling(key, reference));
                    }
                } else if key.ends_with("_refs") {
                    let Json::Array(items) = value else {
                        return Err(malformed(key));
                    };
                    for item in items {
                        let reference = item.as_str().ok_or_else(|| malformed(key))?;
                        if !known.contains(reference) {
                            return Err(dangling(key, reference));
                        }
                    }
                    continue;
                } else if key == "extensions"
                    && let Json::Object(extensions) = value
                {
                    for (name, _) in &extensions.entries {
                        if name.starts_with("extension-definition--")
                            && !known.contains(name.as_str())
                        {
                            return Err(dangling(key, name));
                        }
                    }
                }
                match value {
                    Json::Object(inner) => pending.push(inner),
                    Json::Array(items) => arrays.push(items),
                    _ => {}
                }
            }
        } else if let Some(items) = arrays.pop() {
            for item in items {
                match item {
                    Json::Object(inner) => pending.push(inner),
                    Json::Array(inner) => arrays.push(inner),
                    _ => {}
                }
            }
        } else {
            return Ok(());
        }
    }
}

/// The `objects` array text, written within [`MAX_BUNDLE_BYTES`].
fn objects_text(objects: &[JsonObject]) -> Result<String, StixError> {
    let mut text = String::from("[");
    for (index, object) in objects.iter().enumerate() {
        if index > 0 {
            text.push(',');
        }
        let remaining = MAX_BUNDLE_BYTES.saturating_sub(text.len() + 1);
        let written = ids::write_object(object, Order::Insertion, remaining)
            .map_err(|_| too_large_bundle())?;
        text.push_str(&written);
    }
    text.push(']');
    Ok(text)
}

// ----- Build -----

/// Builds the bundle: the sample `file`, the fixed `identity` and extension
/// definition, the `malware-analysis`, and the seven legacy notes when
/// `input.legacy_evidence` is set.
pub fn build(input: &ExportInput, options: &StixOptions) -> Result<Bundle, StixError> {
    let sample = &input.sample;
    validate_sample(sample)?;
    let version = &options.product_version;
    if version.is_empty()
        || version.len() > MAX_PRODUCT_VERSION_BYTES
        || version.chars().any(char::is_control)
    {
        return Err(StixError::InvalidProductVersion);
    }
    let name = sample.name.as_deref().filter(|_| !options.redact_name);
    let file_id = derived(ids::file_id(
        sample.md5.as_deref(),
        sample.sha1.as_deref(),
        &sample.sha256,
        name,
    ))?;

    let mut objects = vec![
        file_object(&file_id, sample, name),
        identity_object(),
        extension_definition_object(),
        malware_analysis_object(&file_id, sample, options)?,
    ];
    if let Some(evidence) = &input.legacy_evidence {
        for payload in legacy_payloads(evidence)? {
            objects.push(note_object(&file_id, &sample.sha256, payload, options)?);
        }
    }

    let objects_sha256 = sha256_hex(objects_text(&objects)?.as_bytes());
    let mut value = JsonObject::new();
    value.insert("objects_sha256", objects_sha256);
    let id = derived(ids::derived_id(
        "bundle",
        &sample.sha256,
        "bundle",
        value.into(),
    ))?;
    let bundle = Bundle { id, objects };
    bundle.to_json_bytes()?;
    Ok(bundle)
}

fn validate_sample(sample: &SampleIdentity) -> Result<(), StixError> {
    let hex = |value: &str, digits: usize| {
        value.len() == digits
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if !hex(&sample.sha256, 64) {
        return Err(StixError::InvalidSha256);
    }
    for (value, algorithm, digits) in [(&sample.sha1, "SHA-1", 40), (&sample.md5, "MD5", 32)] {
        if value.as_deref().is_some_and(|value| !hex(value, digits)) {
            return Err(StixError::InvalidHash { algorithm, digits });
        }
    }
    if let Some(name) = &sample.name
        && (name.is_empty()
            || name.len() > MAX_NAME_BYTES
            || name
                .chars()
                .any(|c| c == '/' || c == '\\' || c.is_control()))
    {
        return Err(StixError::InvalidName);
    }
    Ok(())
}

fn derived(id: Result<String, ids::Overflow>) -> Result<String, StixError> {
    id.map_err(|_| StixError::TooLarge {
        what: "id input",
        limit: ids::MAX_ID_INPUT_BYTES,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn common(kind: &str, id: &str) -> JsonObject {
    let mut object = JsonObject::new();
    object.insert("type", kind);
    object.insert("spec_version", "2.1");
    object.insert("id", id);
    object
}

fn file_object(file_id: &str, sample: &SampleIdentity, name: Option<&str>) -> JsonObject {
    let mut file = common("file", file_id);
    if let Some(name) = name {
        file.insert("name", name);
    }
    file.insert("size", sample.size);
    let mut hashes = JsonObject::new();
    if let Some(md5) = &sample.md5 {
        hashes.insert("MD5", md5.as_str());
    }
    if let Some(sha1) = &sample.sha1 {
        hashes.insert("SHA-1", sha1.as_str());
    }
    hashes.insert("SHA-256", sample.sha256.as_str());
    file.insert("hashes", hashes);
    file
}

fn identity_object() -> JsonObject {
    let mut identity = common("identity", IDENTITY_ID);
    identity.insert("created", FIXED_OBJECTS_TIMESTAMP);
    identity.insert("modified", FIXED_OBJECTS_TIMESTAMP);
    identity.insert("name", "Aletheia");
    identity.insert("identity_class", "system");
    identity
}

fn extension_definition_object() -> JsonObject {
    let mut extension = common("extension-definition", PROVENANCE_EXTENSION_ID);
    extension.insert("created_by_ref", IDENTITY_ID);
    extension.insert("created", FIXED_OBJECTS_TIMESTAMP);
    extension.insert("modified", FIXED_OBJECTS_TIMESTAMP);
    extension.insert("name", PROVENANCE_EXTENSION_NAME);
    extension.insert(
        "description",
        "Byte and instruction provenance for objects Aletheia derives from a sample.",
    );
    extension.insert("schema", PROVENANCE_SCHEMA);
    extension.insert("version", PROVENANCE_EXTENSION_VERSION);
    extension.insert("extension_types", vec![Json::from("property-extension")]);
    extension
}

fn malware_analysis_object(
    file_id: &str,
    sample: &SampleIdentity,
    options: &StixOptions,
) -> Result<JsonObject, StixError> {
    let mut value = JsonObject::new();
    value.insert("product", "aletheia");
    value.insert("result", options.result.as_str());
    value.insert("sample_ref", file_id);
    value.insert("version", options.product_version.as_str());
    let id = derived(ids::derived_id(
        "malware-analysis",
        &sample.sha256,
        "analysis",
        value.into(),
    ))?;
    let mut analysis = common("malware-analysis", &id);
    analysis.insert("created_by_ref", IDENTITY_ID);
    analysis.insert("created", options.timestamp.as_str());
    analysis.insert("modified", options.timestamp.as_str());
    analysis.insert("product", "aletheia");
    analysis.insert("version", options.product_version.as_str());
    analysis.insert("result", options.result.as_str());
    analysis.insert("sample_ref", file_id);
    Ok(analysis)
}

fn note_object(
    file_id: &str,
    sample_sha256: &str,
    payload: NotePayload,
    options: &StixOptions,
) -> Result<JsonObject, StixError> {
    let mut value = JsonObject::new();
    value.insert("content_sha256", sha256_hex(payload.content.as_bytes()));
    value.insert("evidence_kind", payload.kind);
    value.insert("object_refs", vec![Json::from(file_id)]);
    let id = derived(ids::derived_id(
        "note",
        sample_sha256,
        "legacy_evidence",
        value.into(),
    ))?;
    let mut provenance = JsonObject::new();
    provenance.insert("extension_type", "property-extension");
    provenance.insert("evidence_kind", payload.kind);
    provenance.insert("evidence_schema", EVIDENCE_SCHEMA);
    provenance.insert("evidence_schema_version", EVIDENCE_SCHEMA_VERSION);
    provenance.insert("reported", payload.reported);
    provenance.insert("omitted_by_export", payload.omitted);
    let mut extensions = JsonObject::new();
    extensions.insert(PROVENANCE_EXTENSION_ID, provenance);

    let mut note = common("note", &id);
    note.insert("created", options.timestamp.as_str());
    note.insert("modified", options.timestamp.as_str());
    note.insert("abstract", format!("Aletheia {} evidence", payload.kind));
    note.insert("content", payload.content);
    note.insert("object_refs", vec![Json::from(file_id)]);
    note.insert("extensions", extensions);
    Ok(note)
}

// ----- Legacy `aletheia-evidence` v1 payloads -----

/// One note's `content` and its record counts.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NotePayload {
    kind: &'static str,
    content: String,
    reported: usize,
    omitted: usize,
}

/// Builds an object the way a JavaScript literal with spreads does: a later
/// key replaces an earlier one in place, and `None` (`undefined`) entries
/// are dropped when finished.
#[derive(Default)]
struct Draft {
    entries: Vec<(String, Option<Json>)>,
}

impl Draft {
    fn set(mut self, key: &str, value: Option<Json>) -> Self {
        match self
            .entries
            .iter_mut()
            .find(|(existing, _)| existing == key)
        {
            Some(entry) => entry.1 = value,
            None => self.entries.push((key.to_owned(), value)),
        }
        self
    }

    fn put(self, key: &str, value: impl Into<Json>) -> Self {
        self.set(key, Some(value.into()))
    }

    /// `...source`. Source keys are unique, so only keys already present
    /// before the spread can be replaced; the scan stays linear.
    fn spread(mut self, source: &JsonObject) -> Self {
        let before = self.entries.len();
        for (key, value) in &source.entries {
            match self.entries[..before]
                .iter_mut()
                .find(|(existing, _)| existing == key)
            {
                Some(entry) => entry.1 = Some(value.clone()),
                None => self.entries.push((key.clone(), Some(value.clone()))),
            }
        }
        self
    }

    fn finish(self) -> Json {
        Json::Object(JsonObject {
            entries: self
                .entries
                .into_iter()
                .filter_map(|(key, value)| value.map(|value| (key, value)))
                .collect(),
        })
    }
}

/// `hexAddress`: a non-negative integer as `0x…`, anything else `null`.
fn hex_address(value: Option<&Json>) -> Json {
    let exact = match value {
        Some(Json::Number(JsonNumber::Unsigned(value))) => Some(*value),
        // JavaScript's `Number.isSafeInteger` bound for doubles.
        Some(Json::Number(JsonNumber::Float(value)))
            if *value >= 0.0 && value.fract() == 0.0 && *value <= 9_007_199_254_740_991.0 =>
        {
            Some(*value as u64)
        }
        _ => None,
    };
    exact.map_or(Json::Null, |value| Json::String(format!("0x{value:x}")))
}

fn behavior_record(event: &UnpackEvent, index: usize) -> Json {
    let record = Draft::default().put("index", index);
    match event {
        UnpackEvent::Alloc {
            addr,
            size,
            protect,
        } => record
            .put("kind", "Alloc")
            .put("va", hex_address(Some(&Json::from(*addr))))
            .put("size", *size)
            .put("protect", *protect),
        UnpackEvent::ProtectFlipToX {
            addr,
            size,
            old_protect,
            new_protect,
            dumped: _,
        } => record
            .put("kind", "ProtectFlipToX")
            .put("va", hex_address(Some(&Json::from(*addr))))
            .put("size", *size)
            .put("old_protect", *old_protect)
            .put("new_protect", *new_protect),
        UnpackEvent::ThreadFromNonImage { start } => record
            .put("kind", "ThreadFromNonImage")
            .put("start_va", hex_address(Some(&Json::from(*start)))),
        UnpackEvent::Wrote { page } => record
            .put("kind", "Wrote")
            .put("page_va", hex_address(Some(&Json::from(*page)))),
    }
    .finish()
}

/// `item.index === index` for a directory entry.
fn directory(directories: &[Json], index: u64) -> Option<Json> {
    directories
        .iter()
        .find(|item| {
            matches!(item.get("index"), Some(Json::Number(number)) if number.as_f64() == index as f64)
        })
        .cloned()
}

/// `warnings.filter(warning => /needle/i.test(warning))` for an ASCII needle.
fn warnings_matching(warnings: &[String], needle: &str) -> Json {
    Json::Array(
        warnings
            .iter()
            .filter(|warning| warning.to_ascii_lowercase().contains(needle))
            .map(|warning| Json::from(warning.as_str()))
            .collect(),
    )
}

fn unavailable() -> Json {
    Draft::default().put("available", false).finish()
}

fn legacy_payloads(evidence: &LegacyEvidence) -> Result<Vec<NotePayload>, StixError> {
    let LegacyEvidence {
        session_id,
        triage,
        metadata,
        yara,
        capa,
        behavior,
    } = evidence;
    // The desktop's `candidateBehavior?.sessionId === sample.sessionId`: two
    // absent ids compare equal there too, though its types make both required.
    let behavior = behavior
        .as_ref()
        .filter(|behavior| behavior.session_id == *session_id);
    let triage_coverage = || {
        Draft::default()
            .set("reference_scan", triage.reference_scan.clone())
            .set("warnings", triage.warnings.clone())
            .finish()
    };

    let fingerprint = metadata.import_fingerprint.as_ref();
    let modules = fingerprint
        .and_then(|fingerprint| fingerprint.modules.as_deref())
        .unwrap_or_default();
    let mut regular = Vec::new();
    for module in modules {
        regular.push(
            Draft::default()
                .put("kind", "library")
                .set("library", module.library.clone())
                .set("descriptor", module.descriptor.clone())
                .set("source", module.name.clone())
                .set("entry_count", module.entry_count.clone())
                .finish(),
        );
        for entry in module.entries.as_deref().unwrap_or_default() {
            regular.push(symbol_record(module.library.as_ref(), entry));
        }
    }
    let regular_coverage = Draft::default()
        .set("directory", directory(&metadata.directories, 1))
        .set(
            "indexed_symbol_count",
            fingerprint.and_then(|fingerprint| fingerprint.entry_count.clone()),
        )
        .put("evidence_symbol_count", regular.len() - modules.len())
        .put("warnings", warnings_matching(&metadata.warnings, "import"))
        .finish();

    let mut delayed = Vec::new();
    for module in metadata.delay_imports.as_deref().unwrap_or_default() {
        delayed.push(
            Draft::default()
                .put("kind", "library")
                .set("library", module.library.clone())
                .set("descriptor", module.descriptor.clone())
                .set("source", module.library_name.clone())
                .put("entry_count", module.entries.len())
                .finish(),
        );
        for entry in &module.entries {
            delayed.push(symbol_record(module.library.as_ref(), entry));
        }
    }
    let delayed_coverage = Draft::default()
        .set("directory", directory(&metadata.directories, 13))
        .put(
            "warnings",
            warnings_matching(&metadata.warnings, "delay import"),
        )
        .finish();

    let yara_rules = yara
        .as_ref()
        .and_then(|yara| yara.rules.as_deref())
        .unwrap_or_default();
    let yara_coverage = match yara {
        Some(yara) => Draft::default()
            .put("available", true)
            .set("rule_source_sha256", yara.rule_source_sha256.clone())
            .set("matching_rule_count", yara.matching_rule_count.clone())
            .set("reference_scan", yara.reference_scan.clone())
            .set("warnings", yara.warnings.clone())
            .finish(),
        None => unavailable(),
    };

    let capa_matches = capa
        .as_ref()
        .and_then(|capa| capa.matches.as_deref())
        .unwrap_or_default();
    let capa_coverage = match capa {
        Some(capa) => {
            let mut draft = Draft::default().put("available", true);
            if let Some(coverage) = &capa.coverage {
                draft = draft.spread(coverage);
            }
            draft.set("warnings", capa.warnings.clone()).finish()
        }
        None => unavailable(),
    };

    let events = behavior
        .map(|behavior| behavior.events.as_slice())
        .unwrap_or_default();
    let behavior_coverage = match behavior {
        Some(behavior) => Draft::default()
            .put("available", true)
            .put("source", "desktop_unpack_result")
            .put("address_space", "runtime_va")
            .put("main_base", hex_address(behavior.main_base.as_ref()))
            .put("oep", hex_address(behavior.oep.as_ref()))
            .set("detected", behavior.detected.clone())
            .set("gave_up", behavior.gave_up.clone())
            .set("exit_code", behavior.exit_code.clone())
            .finish(),
        None => unavailable(),
    };

    let records = |kind, records: &[Json], coverage: &Json| {
        note_payload(kind, records.len(), records.iter(), coverage)
    };
    let [
        strings,
        regular_imports,
        delay_imports,
        signatures,
        yara_x,
        capa_kind,
        behavior_kind,
    ] = LEGACY_NOTE_KINDS;
    Ok(vec![
        records(strings, &triage.strings, &triage_coverage())?,
        records(regular_imports, &regular, &regular_coverage)?,
        records(delay_imports, &delayed, &delayed_coverage)?,
        records(signatures, &triage.signatures, &triage_coverage())?,
        records(yara_x, yara_rules, &yara_coverage)?,
        records(capa_kind, capa_matches, &capa_coverage)?,
        note_payload(
            behavior_kind,
            events.len(),
            events
                .iter()
                .enumerate()
                .map(|(index, event)| behavior_record(event, index)),
            &behavior_coverage,
        )?,
    ])
}

/// `{ kind: "symbol", library: module.library, ...entry }`.
fn symbol_record(library: Option<&Json>, entry: &JsonObject) -> Json {
    Draft::default()
        .put("kind", "symbol")
        .set("library", library.cloned())
        .spread(entry)
        .finish()
}

/// `notePayload`: whole records while they fit the budget, counting one
/// separator byte each, then stop at the first that does not. `total`
/// counts every record, including those `records` never yields.
fn note_payload<R: std::borrow::Borrow<Json>>(
    kind: &'static str,
    total: usize,
    records: impl Iterator<Item = R>,
    coverage: &Json,
) -> Result<NotePayload, StixError> {
    let mut available = NOTE_RECORD_BUDGET;
    let mut rows = Vec::new();
    for record in records {
        let Some(limit) = available.checked_sub(1) else {
            break;
        };
        let Ok(row) = ids::write(record.borrow(), Order::Insertion, limit) else {
            break;
        };
        available -= row.len() + 1;
        rows.push(row);
    }
    let coverage = ids::write(coverage, Order::Insertion, MAX_BUNDLE_BYTES).map_err(|_| {
        StixError::TooLarge {
            what: "note coverage",
            limit: MAX_BUNDLE_BYTES,
        }
    })?;
    let reported = rows.len();
    let omitted = total - reported;
    let mut content =
        String::with_capacity(160 + coverage.len() + (NOTE_RECORD_BUDGET - available));
    content.push_str("{\"schema\":");
    content.push_str(&ids::string_literal(EVIDENCE_SCHEMA));
    content.push_str(",\"schema_version\":");
    content.push_str(&EVIDENCE_SCHEMA_VERSION.to_string());
    content.push_str(",\"kind\":");
    content.push_str(&ids::string_literal(kind));
    content.push_str(",\"coverage\":");
    content.push_str(&coverage);
    content.push_str(&format!(
        ",\"reported\":{reported},\"omitted_by_export\":{omitted},\"records\":["
    ));
    content.push_str(&rows.join(","));
    content.push_str("]}");
    Ok(NotePayload {
        kind,
        content,
        reported,
        omitted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const INPUT: &str = include_str!("../../tests/fixtures/stix/evidence_input.json");
    const EXPECTED: &str = include_str!("../../tests/fixtures/stix/expected_payloads.json");
    /// The desktop `fileId` for the fixture, pinned once from Node and Python (see `ids`).
    const FIXTURE_FILE_ID: &str = "file--9ab75408-11fc-58b6-a7da-e069b9a32984";
    const FIXTURE_SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn input() -> ExportInput {
        serde_json::from_str(INPUT).unwrap()
    }

    fn evidence(input: &mut ExportInput) -> &mut LegacyEvidence {
        input.legacy_evidence.as_mut().unwrap()
    }

    fn expected() -> Value {
        serde_json::from_str(EXPECTED).unwrap()
    }

    fn options() -> StixOptions {
        StixOptions::new(StixTimestamp::from_unix_millis(1_764_201_600_123).unwrap())
    }

    fn bundle_bytes(input: &ExportInput, options: &StixOptions) -> Vec<u8> {
        build(input, options).unwrap().to_json_bytes().unwrap()
    }

    fn text<'a>(object: &'a JsonObject, key: &str) -> &'a str {
        object.get(key).and_then(Json::as_str).unwrap()
    }

    fn of_type<'a>(bundle: &'a Bundle, kind: &str) -> Vec<&'a JsonObject> {
        bundle
            .objects()
            .iter()
            .filter(|object| text(object, "type") == kind)
            .collect()
    }

    /// `(payload kind, content)` for every note, in bundle order.
    fn notes(bundle: &Bundle) -> Vec<(String, String)> {
        of_type(bundle, "note")
            .into_iter()
            .map(|note| {
                let content = text(note, "content").to_owned();
                let kind = serde_json::from_str::<Value>(&content).unwrap()["kind"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                (kind, content)
            })
            .collect()
    }

    fn content(bundle: &Bundle, kind: &str) -> String {
        notes(bundle)
            .into_iter()
            .find(|(note, _)| note == kind)
            .unwrap()
            .1
    }

    fn json(text: &str) -> Json {
        serde_json::from_str(text).unwrap()
    }

    fn defect(result: Result<(), StixError>) -> BundleDefect {
        match result {
            Err(StixError::InvalidBundle(defect)) => defect,
            other => panic!("expected a bundle defect, got {other:?}"),
        }
    }

    fn reparse(value: &Value) -> Bundle {
        Bundle::from_json_slice(&serde_json::to_vec(value).unwrap()).unwrap()
    }

    #[test]
    fn two_runs_give_byte_identical_bundles() {
        let first = bundle_bytes(&input(), &options());
        assert_eq!(first, bundle_bytes(&input(), &options()));
        let parsed = Bundle::from_json_slice(&first).unwrap();
        assert_eq!(parsed, build(&input(), &options()).unwrap());
        assert_eq!(parsed.to_json_bytes().unwrap(), first);
        parsed.validate_for(FIXTURE_SHA256, 4096).unwrap();

        // Another export time changes only created, modified, and the bundle id.
        let later = StixOptions::new(StixTimestamp::from_unix_millis(1_800_000_000_000).unwrap());
        let later = build(&input(), &later).unwrap();
        assert_ne!(later.to_json_bytes().unwrap(), first);
        assert_ne!(later.id(), parsed.id());
        assert_eq!(notes(&later), notes(&parsed));
        let ids = |bundle: &Bundle| {
            bundle
                .objects()
                .iter()
                .map(|object| text(object, "id").to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&later), ids(&parsed));
        assert_eq!(
            text(&later.objects()[3], "created"),
            "2027-01-15T08:00:00.000Z"
        );
    }

    #[test]
    fn the_file_id_equals_the_desktop_file_id() {
        let bundle = build(&input(), &options()).unwrap();
        let file = &bundle.objects()[0];
        assert_eq!(text(file, "id"), FIXTURE_FILE_ID);
        assert_eq!(expected()["file"]["id"], FIXTURE_FILE_ID);
        // The same object, key for key, as `buildStixBundle` writes it.
        assert_eq!(
            ids::write_object(file, Order::Insertion, 4096).unwrap(),
            format!(
                "{{\"type\":\"file\",\"spec_version\":\"2.1\",\"id\":\"{FIXTURE_FILE_ID}\",\
                 \"name\":\"fixture.dll\",\"size\":4096,\"hashes\":{{\"SHA-256\":\"{FIXTURE_SHA256}\"}}}}"
            )
        );
    }

    #[test]
    fn legacy_notes_match_the_desktop_payloads() {
        let bundle = build(&input(), &options()).unwrap();
        let expected = expected();
        let notes = notes(&bundle);
        assert_eq!(
            notes
                .iter()
                .map(|(kind, _)| kind.as_str())
                .collect::<Vec<_>>(),
            LEGACY_NOTE_KINDS
        );
        for (note, (kind, content)) in of_type(&bundle, "note").into_iter().zip(&notes) {
            let want = &expected["notes"][kind];
            // Byte for byte: the SHA-256 of the TypeScript content string.
            assert_eq!(
                Value::from(sha256_hex(content.as_bytes())),
                want["content_sha256"],
                "{kind}"
            );
            assert_eq!(
                serde_json::from_str::<Value>(content).unwrap(),
                want["payload"],
                "{kind}"
            );
            assert_eq!(Value::from(text(note, "abstract")), want["abstract"]);
            assert_eq!(
                note.get("object_refs"),
                Some(&Json::Array(vec![Json::from(FIXTURE_FILE_ID)]))
            );
        }
        let bytes = String::from_utf8(bundle.to_json_bytes().unwrap()).unwrap();
        assert!(!bytes.contains("private"), "the dumped preview leaked");
    }

    #[test]
    fn behavior_from_another_session_is_reported_unavailable() {
        let mut stale = input();
        evidence(&mut stale).behavior.as_mut().unwrap().session_id = Some("old".into());
        let bundle = build(&stale, &options()).unwrap();
        let behavior = content(&bundle, "behavior");
        assert_eq!(
            Value::from(sha256_hex(behavior.as_bytes())),
            expected()["stale_behavior"]["content_sha256"]
        );
        assert_eq!(text(&bundle.objects()[0], "id"), FIXTURE_FILE_ID);
    }

    #[test]
    fn notes_keep_whole_rows_within_160_kib() {
        // The desktop truncation case: 8,000 multi-byte strings.
        let mut input = input();
        let evidence = evidence(&mut input);
        (evidence.yara, evidence.capa, evidence.behavior) = (None, None, None);
        evidence.triage.strings = (0..8000)
            .map(|index| {
                let mut record = JsonObject::new();
                record.insert("span", json(r#"{"file_offset":1032,"rva":4104,"size":9}"#));
                record.insert("reference_count", 0u64);
                record.insert("text", format!("名前 {index} ").repeat(20));
                Json::Object(record)
            })
            .collect();
        let bundle = build(&input, &options()).unwrap();
        let strings = content(&bundle, "strings");
        let truncation = &expected()["truncation"];
        assert_eq!(
            Value::from(sha256_hex(strings.as_bytes())),
            truncation["content_sha256"]
        );
        let payload: Value = serde_json::from_str(&strings).unwrap();
        assert_eq!(payload["reported"], truncation["reported"]);
        assert_eq!(
            payload["omitted_by_export"],
            truncation["omitted_by_export"]
        );
        assert_eq!(payload["reported"], 553);
        assert_eq!(payload["records"].as_array().unwrap().len(), 553);
        let records_bytes: usize = payload["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| serde_json::to_string(record).unwrap().len() + 1)
            .sum();
        assert!(records_bytes <= NOTE_RECORD_BUDGET);
        let note = of_type(&bundle, "note")[0];
        let provenance = note
            .get("extensions")
            .and_then(|extensions| extensions.get(PROVENANCE_EXTENSION_ID))
            .unwrap();
        assert_eq!(provenance.get("reported"), Some(&Json::from(553u64)));
        assert_eq!(
            provenance.get("omitted_by_export"),
            Some(&Json::from(7447u64))
        );
        for kind in ["yara_x", "capa", "behavior"] {
            let payload: Value = serde_json::from_str(&content(&bundle, kind)).unwrap();
            assert_eq!(payload["coverage"], json!({"available": false}), "{kind}");
        }
    }

    #[test]
    fn the_record_budget_is_exact_and_stops_at_the_first_row_that_does_not_fit() {
        let counts = |rows: &[Json]| {
            let payload = note_payload("strings", rows.len(), rows.iter(), &unavailable()).unwrap();
            (payload.reported, payload.omitted)
        };
        // 1,021 characters serialize to 1,023 bytes, 1,024 with the separator:
        // 160 rows fill the 160 KiB budget exactly.
        let row = Json::from("x".repeat(1021));
        assert_eq!(counts(&vec![row.clone(); 160]), (160, 0));
        assert_eq!(counts(&vec![row.clone(); 161]), (160, 1));
        let mut tight = vec![row.clone(); 159];
        tight.push(Json::from("x".repeat(1022)));
        assert_eq!(counts(&tight), (159, 1));

        let rows = [
            Json::from("a"),
            Json::from("y".repeat(NOTE_RECORD_BUDGET)),
            Json::from("b"),
        ];
        let payload = note_payload("strings", rows.len(), rows.iter(), &unavailable()).unwrap();
        assert_eq!((payload.reported, payload.omitted), (1, 2));
        assert_eq!(
            payload.content,
            "{\"schema\":\"aletheia-evidence\",\"schema_version\":1,\"kind\":\"strings\",\
             \"coverage\":{\"available\":false},\"reported\":1,\"omitted_by_export\":2,\"records\":[\"a\"]}"
        );
    }

    #[test]
    fn validate_for_ports_the_desktop_stix_bytes_checks() {
        // The bundle of `stix_export_requires_the_pinned_hash_size_and_note_reference`.
        let sha256 = "a".repeat(64);
        let file_id = "file--07025e2a-ac5f-5fb7-9f2d-9b5b0ec3f459";
        let mut bundle = json!({
            "type": "bundle", "id": "bundle--c208deb6-5802-4a35-98c9-a38c4924b328", "objects": [
                {"type":"file", "spec_version":"2.1", "id":file_id, "size":512,"hashes":{"SHA-256":sha256}},
                {"type":"note", "spec_version":"2.1", "id":"note--62468c7c-87cb-4aa6-a02b-108959cf7b9f",
                    "object_refs":[file_id], "content":"fixture evidence"}
            ]
        });
        let accepted = reparse(&bundle);
        accepted.validate_for(&sha256, 512).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&accepted.to_json_bytes().unwrap()).unwrap(),
            bundle
        );
        assert_eq!(
            defect(accepted.validate_for(&"b".repeat(64), 512)),
            BundleDefect::HashMismatch
        );
        assert_eq!(
            defect(accepted.validate_for(&sha256, 513)),
            BundleDefect::SizeMismatch
        );
        bundle["objects"][1]["object_refs"][0] = json!("file--unrelated");
        assert_eq!(
            defect(reparse(&bundle).validate_for(&sha256, 512)),
            BundleDefect::DanglingReference {
                object: "note--62468c7c-87cb-4aa6-a02b-108959cf7b9f".into(),
                property: "object_refs".into(),
                reference: "file--unrelated".into(),
            }
        );
    }

    #[test]
    fn validate_for_rejects_structural_defects() {
        let mut bare = input();
        bare.legacy_evidence = None;
        let bare = build(&bare, &options()).unwrap();
        assert_eq!(bare.objects().len(), 4);
        bare.validate_for(FIXTURE_SHA256, 4096).unwrap();

        let good: Value = serde_json::from_slice(&bundle_bytes(&input(), &options())).unwrap();
        reparse(&good).validate_for(FIXTURE_SHA256, 4096).unwrap();
        let check = |edit: &dyn Fn(&mut Value)| {
            let mut value = good.clone();
            edit(&mut value);
            defect(reparse(&value).validate_for(FIXTURE_SHA256, 4096))
        };
        assert_eq!(
            check(&|value| value["id"] = json!("bundle--x")),
            BundleDefect::BundleId
        );
        let duplicate = good["objects"][1].clone();
        assert!(matches!(
            check(&|value| value["objects"].as_array_mut().unwrap().push(duplicate.clone())),
            BundleDefect::DuplicateId(id) if id == IDENTITY_ID
        ));
        assert_eq!(
            check(&|value| value["objects"][2]["id"] = json!("extension-definition--x")),
            BundleDefect::Object { index: 2 }
        );
        assert_eq!(
            check(&|value| value["objects"][1]["type"] = json!("malware")),
            BundleDefect::Object { index: 1 }
        );
        assert_eq!(
            check(&|value| value["objects"][3]["spec_version"] = json!("2.0")),
            BundleDefect::Object { index: 3 }
        );
        assert_eq!(
            check(&|value| value["objects"].as_array_mut().unwrap().swap(0, 1)),
            BundleDefect::MissingSampleFile
        );
        assert!(matches!(
            check(&|value| {
                value["objects"].as_array_mut().unwrap().remove(2);
            }),
            BundleDefect::DanglingReference { property, reference, .. }
                if property == "extensions" && reference == PROVENANCE_EXTENSION_ID
        ));
        let marking = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
        assert!(matches!(
            check(&|value| value["objects"][4]["granular_markings"] =
                json!([{"marking_ref": marking, "selectors": ["content"]}])),
            BundleDefect::DanglingReference { property, reference, .. }
                if property == "marking_ref" && reference == marking
        ));
        assert!(matches!(
            check(&|value| value["objects"][3]["sample_ref"] = json!(5)),
            BundleDefect::MalformedReference { property, .. } if property == "sample_ref"
        ));
        assert!(matches!(
            check(&|value| {
                value["objects"][4]
                    .as_object_mut()
                    .unwrap()
                    .remove("content");
            }),
            BundleDefect::Note(_)
        ));
        assert!(matches!(
            check(&|value| value["objects"][4]["object_refs"] = json!([])),
            BundleDefect::Note(_)
        ));

        for envelope in [
            json!({"type": "bundle", "id": good["id"], "objects": [], "spec_version": "2.1"}),
            json!({"type": "Bundle", "id": good["id"], "objects": []}),
            json!({"type": "bundle", "objects": []}),
            json!({"type": "bundle", "id": good["id"], "objects": {}}),
            json!([]),
        ] {
            assert!(matches!(
                Bundle::from_json_slice(&serde_json::to_vec(&envelope).unwrap()),
                Err(StixError::InvalidBundle(BundleDefect::Envelope))
            ));
        }
        assert!(matches!(
            Bundle::from_json_slice(br#"{"type":"bundle","id":"bundle--x","objects":[{},7]}"#),
            Err(StixError::InvalidBundle(BundleDefect::Object { index: 1 }))
        ));
        let empty = Bundle::from_json_slice(
            br#"{"type":"bundle","id":"bundle--c208deb6-5802-4a35-98c9-a38c4924b328"}"#,
        )
        .unwrap();
        assert_eq!(
            defect(empty.validate_for(FIXTURE_SHA256, 4096)),
            BundleDefect::MissingSampleFile
        );
    }

    #[test]
    fn the_bundle_parser_survives_mutations() {
        let seed = bundle_bytes(&input(), &options());
        let mut parsed = 0;
        for variant in crate::test_mutations::byte_mutations(&seed, 2048, 0x9e37_79b9_7f4a_7c15) {
            let Ok(bundle) = Bundle::from_json_slice(&variant) else {
                continue;
            };
            parsed += 1;
            let _ = bundle.validate_for(FIXTURE_SHA256, 4096);
            // Writing normalizes; a second round trip changes nothing.
            let once = bundle.to_json_bytes().unwrap();
            let twice = Bundle::from_json_slice(&once)
                .unwrap()
                .to_json_bytes()
                .unwrap();
            assert_eq!(once, twice);
        }
        assert!(parsed > 0, "no mutation stayed parseable");
    }

    #[test]
    fn oversize_bundles_are_refused() {
        let spaces = vec![b' '; MAX_BUNDLE_BYTES + 1];
        assert!(matches!(
            Bundle::from_json_slice(&spaces),
            Err(StixError::TooLarge {
                what: "STIX bundle",
                ..
            })
        ));
        // Two notes repeat the triage warnings, 9 MiB each.
        let mut input = input();
        evidence(&mut input).triage.warnings = Some(Json::Array(
            (0..9)
                .map(|_| Json::from("w".repeat(1024 * 1024)))
                .collect(),
        ));
        assert!(matches!(
            build(&input, &options()),
            Err(StixError::TooLarge {
                what: "STIX bundle",
                ..
            })
        ));
    }

    #[test]
    fn json_input_keeps_order_and_rejects_duplicates_and_excess_depth() {
        assert!(serde_json::from_str::<Json>(r#"{"a":1,"a":2}"#).is_err());
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(serde_json::from_str::<Json>(&deep).is_err());
        assert!(
            Bundle::from_json_slice(br#"{"type":"bundle","type":"bundle","id":"bundle--x"}"#)
                .is_err()
        );
        let value = json(r#"{"b":1.0,"a":[-5,18446744073709551615,0.25,"\u0001"],"c":null}"#);
        assert_eq!(
            ids::write(&value, Order::Insertion, 4096).unwrap(),
            r#"{"b":1,"a":[-5,18446744073709551615,0.25,"\u0001"],"c":null}"#
        );
    }

    /// Pins what the module documentation says about numbers: integers keep
    /// their value, other numbers keep the double `serde_json` read and are
    /// printed the way `JSON.stringify` prints it, and a long decimal can
    /// move by one unit in the last place.
    #[test]
    fn numbers_keep_integer_values_but_not_float_text() {
        let write = |text: &str| ids::write(&json(text), Order::Insertion, 4096).unwrap();
        // Integers are exact at any magnitude, including past 2^53.
        for text in [
            "9007199254740993",
            "18446744073709551615",
            "-9223372036854775808",
            "-1",
        ] {
            assert_eq!(write(text), text);
        }
        // Other numbers are rewritten in ECMAScript form, not kept as typed.
        for (text, written) in [
            ("1.0", "1"),
            ("1e2", "100"),
            ("2.50", "2.5"),
            ("1e21", "1e+21"),
            ("1.5E300", "1.5e+300"),
            ("0.000001", "0.000001"),
            ("1e-7", "1e-7"),
            ("-0.0", "0"),
        ] {
            assert_eq!(write(text), written, "{text}");
        }

        // 2^-24 as JSON.stringify writes it. serde_json without
        // `float_roundtrip` reads the next double up, so the output is one
        // unit in the last place away and parsing it again moves it again.
        const TWO_TO_MINUS_24: u64 = 0x3e70_0000_0000_0000;
        let input = "5.960464477539063e-8";
        assert_eq!(input.parse::<f64>().unwrap().to_bits(), TWO_TO_MINUS_24);
        let Json::Number(JsonNumber::Float(read)) = json(input) else {
            panic!("not a float");
        };
        assert_eq!(read.to_bits().abs_diff(TWO_TO_MINUS_24), 1);
        let once = write(input);
        assert_eq!(once, "5.960464477539064e-8");
        assert_eq!(write(&once), "5.960464477539065e-8");

        // The writer itself is exact for the double it holds.
        let exact = Json::from(f64::from_bits(TWO_TO_MINUS_24));
        assert_eq!(ids::write(&exact, Order::Insertion, 64).unwrap(), input);
    }

    #[test]
    fn sample_identity_is_validated_and_redaction_changes_the_file_id() {
        let mut redact = options();
        redact.redact_name = true;
        let bundle = build(&input(), &redact).unwrap();
        let file = &bundle.objects()[0];
        assert_eq!(
            text(file, "id"),
            "file--75cb38d5-2055-5354-b75a-8299a2d670b5"
        );
        assert_eq!(file.get("name"), None);

        let mut hashed = input();
        hashed.sample.md5 = Some("c".repeat(32));
        hashed.sample.sha1 = Some("d".repeat(40));
        let bundle = build(&hashed, &options()).unwrap();
        let file = &bundle.objects()[0];
        assert_eq!(
            text(file, "id"),
            "file--e9b8ea00-127c-5d2f-8b6b-676a611bcc2e"
        );
        let hashes: Vec<&str> = file
            .get("hashes")
            .and_then(Json::as_object)
            .unwrap()
            .iter()
            .map(|(algorithm, _)| algorithm)
            .collect();
        assert_eq!(hashes, ["MD5", "SHA-1", "SHA-256"]);
        bundle.validate_for(FIXTURE_SHA256, 4096).unwrap();

        let refused = |edit: &dyn Fn(&mut SampleIdentity)| {
            let mut input = input();
            edit(&mut input.sample);
            build(&input, &options()).unwrap_err()
        };
        assert!(matches!(
            refused(&|sample| sample.sha256 = "A".repeat(64)),
            StixError::InvalidSha256
        ));
        assert!(matches!(
            refused(&|sample| sample.sha256 = "a".repeat(63)),
            StixError::InvalidSha256
        ));
        assert!(matches!(
            refused(&|sample| sample.sha1 = Some("d".repeat(39))),
            StixError::InvalidHash {
                algorithm: "SHA-1",
                digits: 40
            }
        ));
        assert!(matches!(
            refused(&|sample| sample.md5 = Some("g".repeat(32))),
            StixError::InvalidHash {
                algorithm: "MD5",
                digits: 32
            }
        ));
        let long = "n".repeat(MAX_NAME_BYTES + 1);
        for name in [
            "C:\\private\\fixture.dll",
            "dir/fixture.dll",
            "a\u{7}b",
            "",
            &long,
        ] {
            assert!(
                matches!(
                    refused(&|sample| sample.name = Some(name.to_owned())),
                    StixError::InvalidName
                ),
                "{name:?}"
            );
        }
        let mut version = options();
        version.product_version = String::new();
        assert!(matches!(
            build(&input(), &version),
            Err(StixError::InvalidProductVersion)
        ));
        let with_path = r#"{"sample":{"sha256":"","size":1,"path":"C:\\x"}}"#;
        assert!(serde_json::from_str::<ExportInput>(with_path).is_err());
    }

    #[test]
    fn fixed_objects_and_the_malware_analysis() {
        let bundle = build(&input(), &options()).unwrap();
        let types: Vec<&str> = bundle
            .objects()
            .iter()
            .map(|object| text(object, "type"))
            .collect();
        assert_eq!(
            types[..4],
            [
                "file",
                "identity",
                "extension-definition",
                "malware-analysis"
            ]
        );
        let identity = &bundle.objects()[1];
        assert_eq!(text(identity, "id"), IDENTITY_ID);
        assert_eq!(text(identity, "created"), FIXED_OBJECTS_TIMESTAMP);
        assert_eq!(text(identity, "identity_class"), "system");
        let extension = &bundle.objects()[2];
        assert_eq!(text(extension, "id"), PROVENANCE_EXTENSION_ID);
        assert_eq!(text(extension, "created_by_ref"), IDENTITY_ID);
        assert_eq!(text(extension, "name"), "aletheia-provenance");
        assert_eq!(text(extension, "version"), "1.0.0");
        assert_eq!(
            extension.get("extension_types"),
            Some(&Json::Array(vec![Json::from("property-extension")]))
        );
        let analysis = &bundle.objects()[3];
        assert_eq!(text(analysis, "product"), "aletheia");
        assert_eq!(text(analysis, "version"), env!("CARGO_PKG_VERSION"));
        assert_eq!(text(analysis, "result"), "unknown");
        assert_eq!(text(analysis, "sample_ref"), FIXTURE_FILE_ID);
        assert_eq!(text(analysis, "created"), "2025-11-27T00:00:00.123Z");
        for object in bundle.objects() {
            let id = text(object, "id");
            let (kind, uuid) = ids::split_id(id).unwrap();
            assert_eq!(kind, text(object, "type"));
            let version = &uuid[14..15];
            assert_eq!(version, if kind == "file" { "5" } else { "4" }, "{id}");
        }
        assert!(ids::split_id(bundle.id()).is_some_and(|(kind, _)| kind == "bundle"));

        let mut malicious = options();
        malicious.result = AnalysisResult::Malicious;
        let other = build(&input(), &malicious).unwrap();
        assert_eq!(text(&other.objects()[3], "result"), "malicious");
        assert_ne!(text(&other.objects()[3], "id"), text(analysis, "id"));
    }

    #[test]
    fn behavior_evidence_from_an_unpack_result() {
        let result: UnpackResult = serde_json::from_value(json!({
            "detected": false, "oep": null, "main_base": 0x1_4000_0000u64, "exit_code": null,
            "gave_up": true, "reason": "step budget", "events": [
                {"kind": "Alloc", "addr": 0x10000, "size": 4096, "protect": 64},
                {"kind": "ThreadFromNonImage", "start": 0x20000},
                {"kind": "Wrote", "page": 0xffff_8000_0000_0000u64},
            ]
        }))
        .unwrap();
        let mut input = input();
        evidence(&mut input).behavior = Some(BehaviorEvidence::from_unpack(
            &result,
            Some("snapshot-1".into()),
        ));
        let bundle = build(&input, &options()).unwrap();
        // The page above 2^53 is exact here; the TypeScript wrote null for it.
        assert_eq!(
            content(&bundle, "behavior"),
            concat!(
                r#"{"schema":"aletheia-evidence","schema_version":1,"kind":"behavior","#,
                r#""coverage":{"available":true,"source":"desktop_unpack_result","#,
                r#""address_space":"runtime_va","main_base":"0x140000000","oep":null,"#,
                r#""detected":false,"gave_up":true,"exit_code":null},"#,
                r#""reported":3,"omitted_by_export":0,"records":["#,
                r#"{"index":0,"kind":"Alloc","va":"0x10000","size":4096,"protect":64},"#,
                r#"{"index":1,"kind":"ThreadFromNonImage","start_va":"0x20000"},"#,
                r#"{"index":2,"kind":"Wrote","page_va":"0xffff800000000000"}]}"#
            )
        );
    }

    #[test]
    fn import_and_capa_coverage_follow_the_desktop_rules() {
        let mut input = input();
        let evidence = evidence(&mut input);
        evidence.metadata = serde_json::from_str(
            r#"{
                "directories": [
                    {"index": 13, "name": "delay", "size": 64},
                    {"index": 1.0, "name": "import", "size": 40}
                ],
                "warnings": ["Import table truncated", "Delay import descriptor bad",
                    "resource oddity", "IMPORT hint"],
                "import_fingerprint": {"entry_count": 3, "modules": [
                    {"library": "a.dll", "descriptor": 1, "name": 2, "entry_count": 0},
                    {"library": "b.dll", "descriptor": 3, "name": 4, "entry_count": 1,
                        "entries": [{"lookup": 5, "library": "override.dll", "slot_rva": 6}]}
                ]},
                "delay_imports": [{"library": "c.dll", "library_name": 7, "descriptor": 8,
                    "entries": []}]
            }"#,
        )
        .unwrap();
        // The spread replaces `available` in place, and `warnings: undefined`
        // then drops the coverage's own `warnings`.
        evidence.capa = Some(
            serde_json::from_str(
                r#"{"coverage": {"available": "x", "engine_version": "10.0.0",
                    "warnings": ["stale"]}, "matches": []}"#,
            )
            .unwrap(),
        );
        let bundle = build(&input, &options()).unwrap();
        // `1.0` from the input prints as `1`, as `JSON.stringify` prints it.
        assert_eq!(
            content(&bundle, "regular_imports"),
            concat!(
                r#"{"schema":"aletheia-evidence","schema_version":1,"kind":"regular_imports","#,
                r#""coverage":{"directory":{"index":1,"name":"import","size":40},"#,
                r#""indexed_symbol_count":3,"evidence_symbol_count":1,"#,
                r#""warnings":["Import table truncated","Delay import descriptor bad","IMPORT hint"]},"#,
                r#""reported":3,"omitted_by_export":0,"records":["#,
                r#"{"kind":"library","library":"a.dll","descriptor":1,"source":2,"entry_count":0},"#,
                r#"{"kind":"library","library":"b.dll","descriptor":3,"source":4,"entry_count":1},"#,
                r#"{"kind":"symbol","library":"override.dll","lookup":5,"slot_rva":6}]}"#
            )
        );
        assert_eq!(
            content(&bundle, "delay_imports"),
            concat!(
                r#"{"schema":"aletheia-evidence","schema_version":1,"kind":"delay_imports","#,
                r#""coverage":{"directory":{"index":13,"name":"delay","size":64},"#,
                r#""warnings":["Delay import descriptor bad"]},"#,
                r#""reported":1,"omitted_by_export":0,"records":["#,
                r#"{"kind":"library","library":"c.dll","descriptor":8,"source":7,"entry_count":0}]}"#
            )
        );
        assert!(
            content(&bundle, "capa").contains(
                r#""coverage":{"available":"x","engine_version":"10.0.0"},"reported":0,"#
            )
        );
    }

    #[test]
    fn timestamps_are_utc_with_milliseconds() {
        // Python `datetime` gave each of these.
        for (millis, expected) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (1_709_164_800_000, "2024-02-29T00:00:00.000Z"),
            (1_764_201_600_123, "2025-11-27T00:00:00.123Z"),
            (4_102_444_800_000, "2100-01-01T00:00:00.000Z"),
            (StixTimestamp::MAX_UNIX_MILLIS, "9999-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(
                StixTimestamp::from_unix_millis(millis).unwrap().as_str(),
                expected
            );
        }
        assert!(matches!(
            StixTimestamp::from_unix_millis(StixTimestamp::MAX_UNIX_MILLIS + 1),
            Err(StixError::TimestampOutOfRange(_))
        ));
    }
}
