//! Read-only signature set metadata and validation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
pub(super) mod tests;

const BUNDLED: &[u8] = include_bytes!("../../data/msvc-library-fingerprints.json");
const FORMAT: &str = "aletheia-signatures";
pub(crate) const AMD64: u16 = 0x8664;
pub(crate) const I386: u16 = 0x014c;
pub(crate) const HEAD_BYTES: usize = 32;
pub(crate) const PREFIXES: [usize; 4] = [8, 16, 24, 32];
pub(crate) const MIN_BODY_BYTES: usize = 16;
pub(crate) const MAX_BODY_BYTES: usize = 16_384;
pub(crate) const MAX_ALIASES: usize = 64;
const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SETS: usize = 64;
const MAX_SIGNATURES: usize = 4_000_000;
const MAX_NAMES: usize = 1_000_000;
const MAX_NAME_BYTES: usize = 512;
const MAX_MASKS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Bundled,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum SetStatus {
    #[error("Signature set loaded.")]
    Loaded,
    #[error("The signature set exceeds a storage limit.")]
    Limit,
    #[error("A signature set with the same identifier is already loaded.")]
    DuplicateSet,
    #[error("Malformed signature set JSON.")]
    Malformed,
    #[error("Unknown signature set field.")]
    UnknownField,
    #[error("Unrecognized signature set format.")]
    Format,
    #[error("Unsupported signature set schema.")]
    Schema,
    #[error("Unsupported machine or relocation kind for this machine.")]
    Machine,
    #[error("Invalid or oversized signature name or metadata text.")]
    Name,
    #[error("Invalid signature digest or index key.")]
    Digest,
    #[error("The fingerprint body length is outside the supported range.")]
    BodyLength,
    #[error("A relocation mask goes outside the fingerprint body.")]
    MaskOutOfBounds,
    #[error("Relocation masks overlap.")]
    OverlappingMasks,
    #[error("Too few unmasked bytes remain in the fingerprint.")]
    InsufficientUnmaskedBytes,
    #[error("The fingerprint prefix does not agree with the body and mask.")]
    Prefix,
    #[error("Invalid signature name, relocation target, or archive reference.")]
    Reference,
    #[error("A fingerprint has more than 64 aliases.")]
    AliasLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Archive {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub id: String,
    pub component: String,
    pub version: String,
    pub kind: String,
    pub machine: u16,
    pub toolchain: Toolchain,
    pub license: String,
    pub mask_source: String,
    pub generator: Generator,
    inputs: Vec<Input>,
    pub recipe: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_markers: Vec<VersionMarker>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    pub compiler: String,
    pub build: u32,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generator {
    pub name: String,
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionMarker {
    pub before: String,
    pub token: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    name: String,
    sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationKind {
    Addr64,
    Addr32,
    Addr32nb,
    Dir32,
    Dir32nb,
    Rel32,
    #[serde(rename = "rel32+1")]
    Rel32Plus1,
    #[serde(rename = "rel32+2")]
    Rel32Plus2,
    #[serde(rename = "rel32+3")]
    Rel32Plus3,
    #[serde(rename = "rel32+4")]
    Rel32Plus4,
    #[serde(rename = "rel32+5")]
    Rel32Plus5,
    Secrel,
    Section,
}

impl RelocationKind {
    pub const fn width(self) -> usize {
        match self {
            Self::Addr64 => 8,
            Self::Section => 2,
            _ => 4,
        }
    }

    fn supports(self, machine: u16) -> bool {
        match self {
            Self::Dir32 | Self::Dir32nb => machine == I386,
            Self::Rel32 | Self::Secrel | Self::Section => matches!(machine, AMD64 | I386),
            _ => machine == AMD64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetClass {
    Code,
    Data,
    Import,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Relocation(
    pub u16,
    pub RelocationKind,
    pub Option<u32>,
    pub TargetClass,
);

impl Relocation {
    pub fn bytes(self) -> std::ops::Range<usize> {
        let offset = usize::from(self.0);
        offset..offset + self.1.width()
    }
}

/// Input archive index and member file offset as recorded by the generator.
pub type SignatureSource = (usize, usize);

#[derive(Debug)]
pub struct Signature {
    pub(crate) shape: SignatureShape,
    pub(crate) prefix: usize,
    pub(crate) key: u64,
    pub(crate) names: Vec<u32>,
    pub(crate) sources: Vec<SignatureSource>,
}

impl Signature {
    pub fn length(&self) -> usize {
        self.shape.length
    }
    pub fn relocations(&self) -> &[Relocation] {
        &self.shape.relocations
    }
    pub fn sources(&self) -> &[SignatureSource] {
        &self.sources
    }
    pub fn masked_bytes(&self) -> usize {
        self.relocations().iter().map(|mask| mask.1.width()).sum()
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SignatureShape {
    pub(crate) length: usize,
    pub(crate) digest: [u8; 16],
    pub(crate) relocations: Vec<Relocation>,
}

#[derive(Debug)]
pub struct Set {
    pub id: String,
    pub component: String,
    pub machine: u16,
    pub origin: Origin,
    pub schema: u8,
    pub toolset: String,
    pub sdk: String,
    pub metadata: Option<Metadata>,
    pub(crate) names: Vec<String>,
    pub(crate) archives: Vec<Archive>,
    pub(crate) signatures: Vec<Signature>,
}

impl Set {
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    pub fn name(&self, index: u32) -> Option<&str> {
        self.names.get(index as usize).map(String::as_str)
    }

    pub fn archive(&self, index: usize) -> Option<&Archive> {
        self.archives.get(index)
    }
}

#[derive(Debug, Default)]
pub struct SetCollection {
    sets: Vec<Set>,
}

impl SetCollection {
    pub fn bundled() -> Result<Self, SetStatus> {
        Ok(Self {
            sets: vec![load(BUNDLED, Origin::Bundled)?],
        })
    }

    pub fn sets(&self) -> &[Set] {
        &self.sets
    }

    pub fn add(&mut self, bytes: &[u8], origin: Origin) -> SetStatus {
        if self.sets.len() == MAX_SETS {
            return SetStatus::Limit;
        }
        let set = match load(bytes, origin) {
            Ok(set) => set,
            Err(status) => return status,
        };
        if self.sets.iter().any(|existing| existing.id == set.id) {
            return SetStatus::DuplicateSet;
        }
        self.sets.push(set);
        SetStatus::Loaded
    }
}

#[derive(Deserialize)]
struct Header {
    schema: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema1 {
    schema: u8,
    machine: u16,
    toolset: String,
    sdk: String,
    libraries: Vec<Input>,
    records: Vec<(String, usize, String, String, usize, usize)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema2 {
    format: String,
    schema: u8,
    set: Metadata,
    names: Vec<String>,
    signatures: Vec<Schema2Signature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema2Signature {
    len: usize,
    prefix: usize,
    key: String,
    hash: String,
    mask: Vec<Relocation>,
    names: Vec<u32>,
    src: Vec<SignatureSource>,
}

fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, SetStatus> {
    serde_json::from_slice(bytes).map_err(|error| {
        if error.to_string().starts_with("unknown field ") {
            SetStatus::UnknownField
        } else {
            SetStatus::Malformed
        }
    })
}

pub fn load(bytes: &[u8], origin: Origin) -> Result<Set, SetStatus> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(SetStatus::Limit);
    }
    match decode::<Header>(bytes)?.schema {
        1 => load_v1(bytes, origin),
        2 => load_v2(bytes, origin),
        _ => Err(SetStatus::Schema),
    }
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_NAME_BYTES && !value.chars().any(char::is_control)
}

fn require_text<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<(), SetStatus> {
    if texts.into_iter().all(valid_text) {
        Ok(())
    } else {
        Err(SetStatus::Name)
    }
}

fn hex<const N: usize>(text: &str) -> Result<[u8; N], SetStatus> {
    if text.len() != N * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SetStatus::Digest);
    }
    let mut output = [0; N];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| SetStatus::Digest)?;
    }
    Ok(output)
}

fn archives(inputs: &[Input]) -> Result<Vec<Archive>, SetStatus> {
    if inputs.len() > MAX_NAMES {
        return Err(SetStatus::Limit);
    }
    inputs
        .iter()
        .map(|input| {
            require_text([input.name.as_str()])?;
            hex::<32>(&input.sha256)?;
            Ok(Archive {
                name: input.name.clone(),
                sha256: input.sha256.clone(),
            })
        })
        .collect()
}

fn load_v1(bytes: &[u8], origin: Origin) -> Result<Set, SetStatus> {
    let file: Schema1 = decode(bytes)?;
    if file.machine != AMD64 {
        return Err(SetStatus::Machine);
    }
    if file.records.len() > MAX_SIGNATURES {
        return Err(SetStatus::Limit);
    }
    require_text([file.toolset.as_str(), file.sdk.as_str()])?;
    let archives = archives(&file.libraries)?;
    let mut name_ids = BTreeMap::new();
    let mut names = Vec::new();
    let mut groups = BTreeMap::new();
    for (key, length, sha256, name, archive, offset) in file.records {
        if !(HEAD_BYTES..=4096).contains(&length) {
            return Err(SetStatus::BodyLength);
        }
        require_text([name.as_str()])?;
        if archive >= archives.len() {
            return Err(SetStatus::Reference);
        }
        let name_id = match name_ids.get(&name) {
            Some(&index) => index,
            None => {
                if names.len() == MAX_NAMES {
                    return Err(SetStatus::Limit);
                }
                let index = names.len() as u32;
                names.push(name.clone());
                name_ids.insert(name, index);
                index
            }
        };
        let sha256 = hex::<32>(&sha256)?;
        let shape = SignatureShape {
            length,
            digest: sha256[..16].try_into().expect("SHA-256 prefix"),
            relocations: Vec::new(),
        };
        merge(
            &mut groups,
            shape,
            HEAD_BYTES,
            u64::from_be_bytes(hex(&key)?),
            &[name_id],
            &[(archive, offset)],
        )?;
    }
    let id = format!("msvc-x64-v1-{:016x}", digest_key(bytes));
    Ok(Set {
        id,
        component: "msvc-crt".into(),
        machine: file.machine,
        schema: file.schema,
        origin,
        toolset: file.toolset,
        sdk: file.sdk,
        metadata: None,
        names,
        archives,
        signatures: signatures(groups),
    })
}

fn load_v2(bytes: &[u8], origin: Origin) -> Result<Set, SetStatus> {
    let file: Schema2 = decode(bytes)?;
    if file.format != FORMAT {
        return Err(SetStatus::Format);
    }
    let metadata = file.set;
    if !matches!(metadata.machine, AMD64 | I386) {
        return Err(SetStatus::Machine);
    }
    if file.signatures.len() > MAX_SIGNATURES || file.names.len() > MAX_NAMES {
        return Err(SetStatus::Limit);
    }
    require_text([
        metadata.id.as_str(),
        metadata.component.as_str(),
        metadata.version.as_str(),
        metadata.kind.as_str(),
        metadata.toolchain.compiler.as_str(),
        metadata.license.as_str(),
        metadata.mask_source.as_str(),
        metadata.generator.name.as_str(),
        metadata.generator.version.as_str(),
        metadata.recipe.as_str(),
    ])?;
    require_text(metadata.toolchain.flags.iter().map(String::as_str))?;
    for marker in &metadata.version_markers {
        require_text([
            marker.before.as_str(),
            marker.token.as_str(),
            marker.after.as_str(),
        ])?;
    }
    hex::<32>(&metadata.generator.sha256)?;
    require_text(file.names.iter().map(String::as_str))?;
    let archives = archives(&metadata.inputs)?;
    let mut canonical_names = BTreeMap::new();
    let canonical_indices: Vec<_> = file
        .names
        .iter()
        .enumerate()
        .map(|(index, name)| *canonical_names.entry(name.as_str()).or_insert(index as u32))
        .collect();
    let mut groups = BTreeMap::new();
    for mut row in file.signatures {
        let mut shape = validate_v2_row(&row, metadata.machine, file.names.len(), archives.len())?;
        for name in &mut row.names {
            *name = canonical_indices[*name as usize];
        }
        for relocation in &mut shape.relocations {
            relocation.2 = relocation.2.map(|name| canonical_indices[name as usize]);
        }
        merge(
            &mut groups,
            shape,
            row.prefix,
            u64::from_be_bytes(hex(&row.key)?),
            &row.names,
            &row.src,
        )?;
    }
    Ok(Set {
        id: metadata.id.clone(),
        component: metadata.component.clone(),
        machine: metadata.machine,
        toolset: metadata.version.clone(),
        sdk: String::new(),
        metadata: Some(metadata),
        schema: file.schema,
        origin,
        names: file.names,
        archives,
        signatures: signatures(groups),
    })
}

fn validate_v2_row(
    row: &Schema2Signature,
    machine: u16,
    names: usize,
    archives: usize,
) -> Result<SignatureShape, SetStatus> {
    if !(MIN_BODY_BYTES..=MAX_BODY_BYTES).contains(&row.len) {
        return Err(SetStatus::BodyLength);
    }
    if row.mask.len() > MAX_MASKS || row.src.len() > MAX_NAMES {
        return Err(SetStatus::Limit);
    }
    if row.names.len() > MAX_ALIASES {
        return Err(SetStatus::AliasLimit);
    }
    if row.names.is_empty()
        || row.src.is_empty()
        || row.names.iter().any(|&name| name as usize >= names)
        || row.src.iter().any(|&(archive, _)| archive >= archives)
    {
        return Err(SetStatus::Reference);
    }
    let mut relocations = row.mask.clone();
    relocations.sort_unstable();
    let mut end = 0;
    let mut masked_bytes = 0;
    for &relocation in &relocations {
        if !relocation.1.supports(machine) {
            return Err(SetStatus::Machine);
        }
        if relocation.2.is_some_and(|name| name as usize >= names) {
            return Err(SetStatus::Reference);
        }
        let range = relocation.bytes();
        if range.end > row.len {
            return Err(SetStatus::MaskOutOfBounds);
        }
        if range.start < end {
            return Err(SetStatus::OverlappingMasks);
        }
        masked_bytes += range.len();
        end = range.end;
    }
    if row.len - masked_bytes < MIN_BODY_BYTES {
        return Err(SetStatus::InsufficientUnmaskedBytes);
    }
    let first_mask = relocations
        .first()
        .map_or(row.len, |mask| usize::from(mask.0));
    let expected_prefix = PREFIXES
        .iter()
        .rev()
        .copied()
        .find(|&prefix| prefix <= first_mask)
        .unwrap_or(0);
    if row.prefix != expected_prefix {
        return Err(SetStatus::Prefix);
    }
    Ok(SignatureShape {
        length: row.len,
        digest: hex(&row.hash)?,
        relocations,
    })
}

#[derive(Default)]
struct Group {
    prefix: usize,
    key: u64,
    names: BTreeSet<u32>,
    sources: BTreeSet<SignatureSource>,
}

fn merge(
    groups: &mut BTreeMap<SignatureShape, Group>,
    shape: SignatureShape,
    prefix: usize,
    key: u64,
    names: &[u32],
    sources: &[SignatureSource],
) -> Result<(), SetStatus> {
    let group = groups.entry(shape).or_insert_with(|| Group {
        prefix,
        key,
        ..Group::default()
    });
    if group.prefix != prefix || group.key != key {
        return Err(SetStatus::Digest);
    }
    group.names.extend(names);
    if group.names.len() > MAX_ALIASES {
        return Err(SetStatus::AliasLimit);
    }
    group.sources.extend(sources);
    Ok(())
}

fn signatures(groups: BTreeMap<SignatureShape, Group>) -> Vec<Signature> {
    groups
        .into_iter()
        .map(|(shape, group)| Signature {
            shape,
            prefix: group.prefix,
            key: group.key,
            names: group.names.into_iter().collect(),
            sources: group.sources.into_iter().collect(),
        })
        .collect()
}

pub(crate) fn digest_key(data: &[u8]) -> u64 {
    u64::from_be_bytes(
        Sha256::digest(data)[..8]
            .try_into()
            .expect("SHA-256 prefix"),
    )
}
