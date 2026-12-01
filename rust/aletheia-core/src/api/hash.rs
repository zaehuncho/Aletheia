//! Export-name hashing (suite plan T02 §4.3, package T02-P3).
//!
//! Code that hides its imports often finds each API by walking a module's
//! export names and comparing a hash of every name with a constant it
//! carries. This module recomputes such hashes offline and turns the
//! constants back into candidate names.
//!
//! - [`HashSpec`] describes one parameterized hash: a [`Family`], a [`Width`],
//!   an initial value, a final XOR, the [`NameForm`] a name is hashed in
//!   (case, encoding, terminator), and an optional [`Combine`] step that mixes
//!   a module hash into the function hash, as Metasploit's `block_api` does.
//!   [`specs()`] is the built-in registry (module [`specs`](mod@specs)). Every family
//!   is implemented here from its public definition; no hash code is vendored.
//! - [`Index`] maps a (spec, value) pair to candidate names. Each spec's table
//!   is built the first time it is looked up, inside a byte budget. A
//!   [`NameSet`] supplies the names. [`Index::builtin`] covers the export names
//!   of the bundled Win32 metadata catalog (`data/win32/imports.tsv`) and the
//!   hand-written module list `data/api/modules.txt`. Names absent from that
//!   catalog, such as most `Nt*`, `Ldr*`, and `Rtl*` exports, cannot match
//!   until T02-P4's system corpus supplies them.
//! - [`scan_function`] reads one function's 32- and 64-bit immediate operands
//!   and reports a [`HashHit`] for each cluster: at least
//!   [`MIN_CLUSTER_VALUES`] distinct immediates in the function that match one
//!   spec. A single matching immediate is not a hit; it is listed in
//!   [`HashScan::lone`] so later resolver evidence (T02-M5) can confirm it.
//!   Every hit is a `Matched` candidate in T02's grade terms: a comment, never
//!   a rename (master plan C22, B4). Specs that explain exactly the same
//!   matches are reported together in one hit.
//!
//! Hash tables stored as data, and constants split across two 32-bit
//! immediates, are not scanned yet; T02-M4 adds data tables.
//!
//! ## Name forms
//!
//! Names are printable ASCII (`0x20..=0x7e`), at most [`MAX_NAME_BYTES`]
//! bytes. Case folding is ASCII only. [`Encoding::Utf16Le`] feeds each
//! character as two bytes, low byte first, to the byte-oriented families;
//! [`Family::X65599`] instead consumes one 16-bit unit per character, as
//! `RtlHashUnicodeString` does. With `include_nul` the terminator (one zero
//! byte, or one zero unit) is hashed too. The final XOR applies to each
//! string's hash; a combining spec then mixes the module hash with the
//! function hash.
//!
//! ## Budgets (T02 §4.6)
//!
//! | Limit | Value |
//! |---|---|
//! | Specs per index | [`MAX_SPECS`] |
//! | Names per [`NameSet`] (functions plus modules, and module-function pairs) | [`MAX_NAMES`] |
//! | Index memory, summed over built tables | [`MAX_INDEX_BYTES`] |
//! | Instructions decoded per function | [`crate::analysis::MAX_INSTRUCTION_COUNT`] |
//! | Immediates considered per function | [`MAX_IMMEDIATES`] |
//! | Matches kept per scan | [`MAX_MATCHES`] |
//! | Candidates listed per value | [`MAX_CANDIDATES`] |
//!
//! A table that would exceed the index budget is not built; the scan lists
//! that spec under [`ScanBudget::unavailable_specs`]. Immediates past the
//! per-function limit are counted, not matched.
//!
//! ## Hostile input
//!
//! Nothing here executes or modifies the sample. Instructions come from the
//! bounded traversal in [`AnalysisSnapshot::disassemble_cancellable`] and are
//! re-decoded from their recorded bytes. Every loop is bounded by a limit
//! above or by the input length, allocation sizes are checked against the
//! budget before the allocation, and malformed input returns an error rather
//! than panicking. Crafted collisions only add candidates.

use crate::analysis::{AnalysisError, AnalysisSnapshot, MAX_INSTRUCTION_COUNT};
use crate::cancellation::Cancellation;
use iced_x86::{Decoder, DecoderOptions, OpKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

pub mod specs;

/// Most specs one [`Index`] holds.
pub const MAX_SPECS: usize = 256;
/// Most distinct names (functions plus standalone modules) one [`NameSet`]
/// holds, and separately its most module-function pairs.
pub const MAX_NAMES: usize = 65_536;
/// Index memory, summed over every built spec table.
pub const MAX_INDEX_BYTES: usize = 16 * 1024 * 1024;
/// Immediate operands considered per function.
pub const MAX_IMMEDIATES: usize = 4_096;
/// Matches (one value under one spec) kept per scan, over hits and lone
/// matches.
pub const MAX_MATCHES: usize = 1_024;
/// Candidates listed per matched value; [`HashMatch::candidate_count`] and
/// [`Lookup::total`] give the full count.
pub const MAX_CANDIDATES: usize = 32;
/// Libraries listed per [`Candidate::Function`].
pub const MAX_CANDIDATE_LIBRARIES: usize = 16;
/// Longest name hashed, in bytes.
pub const MAX_NAME_BYTES: usize = 256;
/// Longest spec name, in bytes.
pub const MAX_SPEC_NAME_BYTES: usize = 64;
/// Distinct matching values one spec needs in one function for a hit.
pub const MIN_CLUSTER_VALUES: usize = 2;

const BUNDLED_IMPORTS: &[u8] = include_bytes!("../../data/win32/imports.tsv");
const BUNDLED_MODULES: &str = include_str!("../../data/api/modules.txt");
/// Instructions between cancellation checks.
const CANCEL_STRIDE: usize = 256;
const FNV32_PRIME: u64 = 0x0100_0193;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Hash width in bits. Every value is reduced modulo `2^width`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Width {
    Bits32,
    Bits64,
}

impl Width {
    pub fn bits(self) -> u32 {
        match self {
            Self::Bits32 => 32,
            Self::Bits64 => 64,
        }
    }

    pub fn mask(self) -> u64 {
        match self {
            Self::Bits32 => u64::from(u32::MAX),
            Self::Bits64 => u64::MAX,
        }
    }
}

/// ASCII case folding applied before hashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Case {
    AsIs,
    Upper,
    Lower,
}

/// How characters become hashed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    /// One byte per character.
    Ascii,
    /// Two bytes per character, low byte first (`UNICODE_STRING` buffers).
    Utf16Le,
}

/// The text a spec hashes for one name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameForm {
    pub case: Case,
    pub encoding: Encoding,
    /// Hash the terminating NUL character too.
    pub include_nul: bool,
}

impl NameForm {
    /// ASCII, case unchanged, no terminator: how most export-name loops read.
    pub const ASCII: Self = Self {
        case: Case::AsIs,
        encoding: Encoding::Ascii,
        include_nul: false,
    };
}

/// How one input unit joins the running hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mix {
    Add,
    Xor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rotation {
    Left,
    Right,
}

/// Step order of a [`Family::Rotate`] hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    /// `h = rotate(h); h = mix(h, byte)`, as in `ror13_add`.
    RotateFirst,
    /// `h = mix(h, byte); h = rotate(h)`, as in `add_ror13`.
    MixFirst,
}

/// A hash algorithm, before its width, seed, and name form are chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Family {
    /// Rotate by `count` bits and mix in each byte (ROR13 and its relatives).
    Rotate {
        rotation: Rotation,
        count: u32,
        mix: Mix,
        order: Order,
    },
    /// CRC-32 over `polynomial` in normal (MSB-first) notation, processed
    /// LSB-first when `reflected`. `init` is the register's starting value in
    /// the processing bit order, as the hashing code loads it.
    Crc32 {
        #[serde(with = "hex32")]
        polynomial: u32,
        reflected: bool,
    },
    /// FNV-1: multiply by the FNV prime, then XOR the byte.
    Fnv1,
    /// FNV-1a: XOR the byte, then multiply by the FNV prime.
    Fnv1a,
    /// djb2: `h * 33` mixed with each byte.
    Djb2 { mix: Mix },
    /// sdbm: `h = byte + (h << 6) + (h << 16) - h`, that is `h * 65599 + byte`.
    Sdbm,
    /// Bob Jenkins' one-at-a-time hash (32-bit).
    OneAtATime,
    /// MurmurHash3 x86 32-bit, with `init` as the seed.
    Murmur3,
    /// `h = h * 65599 + unit`, where a unit is one character: a byte for
    /// ASCII and a 16-bit code unit for UTF-16 (`RtlHashUnicodeString`'s
    /// `HASH_STRING_ALGORITHM_X65599`).
    X65599,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Self::Rotate { .. } => "rotate",
            Self::Crc32 { .. } => "crc32",
            Self::Fnv1 => "fnv1",
            Self::Fnv1a => "fnv1a",
            Self::Djb2 { .. } => "djb2",
            Self::Sdbm => "sdbm",
            Self::OneAtATime => "one_at_a_time",
            Self::Murmur3 => "murmur3",
            Self::X65599 => "x65599",
        }
    }

    fn supports(self, width: Width) -> bool {
        match self {
            Self::Crc32 { .. } | Self::OneAtATime | Self::Murmur3 => width == Width::Bits32,
            _ => true,
        }
    }
}

/// Mixes a module-name hash into the function-name hash:
/// `value = mix(module_hash, function_hash)`. The module half uses the same
/// family, width, seed, and final XOR as the function half.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Combine {
    pub module: NameForm,
    pub mix: Mix,
}

/// One parameterized export-name hash.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashSpec {
    /// Lowercase ASCII letters, digits, and underscores; unique per index.
    pub name: String,
    pub family: Family,
    pub width: Width,
    #[serde(with = "hex64")]
    pub init: u64,
    #[serde(with = "hex64")]
    pub final_xor: u64,
    /// The form of a function name, and of a module name hashed on its own.
    pub form: NameForm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub combine: Option<Combine>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SpecError {
    #[error(
        "spec name {0:?} must be 1 to {MAX_SPEC_NAME_BYTES} lowercase ASCII letters, digits, or underscores"
    )]
    BadName(String),
    #[error("spec {spec}: the {family} family has no {bits}-bit form")]
    UnsupportedWidth {
        spec: String,
        family: &'static str,
        bits: u32,
    },
    #[error("spec {spec}: rotate count {count} is outside 1..{bits}")]
    RotateCount { spec: String, count: u32, bits: u32 },
    #[error("spec {spec}: {field} {value:#x} does not fit in {bits} bits")]
    ValueTooWide {
        spec: String,
        field: &'static str,
        value: u64,
        bits: u32,
    },
    #[error("spec {spec}: CRC polynomial {polynomial:#010x} lacks the x^0 term")]
    CrcPolynomial { spec: String, polynomial: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("name is empty")]
    Empty,
    #[error("name has {len} bytes; the limit is {MAX_NAME_BYTES}")]
    TooLong { len: usize },
    #[error("name byte {byte:#04x} at offset {offset} is not printable ASCII")]
    NotPrintableAscii { offset: usize, byte: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HashError {
    #[error(transparent)]
    Spec(#[from] SpecError),
    #[error(transparent)]
    Name(#[from] NameError),
}

impl HashSpec {
    /// Check the name and the parameters against the family's definition.
    pub fn validate(&self) -> Result<(), SpecError> {
        let name_ok = !self.name.is_empty()
            && self.name.len() <= MAX_SPEC_NAME_BYTES
            && self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if !name_ok {
            return Err(SpecError::BadName(clip(&self.name)));
        }
        let bits = self.width.bits();
        if !self.family.supports(self.width) {
            return Err(SpecError::UnsupportedWidth {
                spec: self.name.clone(),
                family: self.family.label(),
                bits,
            });
        }
        for (field, value) in [("init", self.init), ("final_xor", self.final_xor)] {
            if value & !self.width.mask() != 0 {
                return Err(SpecError::ValueTooWide {
                    spec: self.name.clone(),
                    field,
                    value,
                    bits,
                });
            }
        }
        match self.family {
            Family::Rotate { count, .. } if count == 0 || count >= bits => {
                Err(SpecError::RotateCount {
                    spec: self.name.clone(),
                    count,
                    bits,
                })
            }
            Family::Crc32 { polynomial, .. } if polynomial & 1 == 0 => {
                Err(SpecError::CrcPolynomial {
                    spec: self.name.clone(),
                    polynomial,
                })
            }
            _ => Ok(()),
        }
    }

    /// Hash `text` in the spec's own [`NameForm`]: a function name, or a
    /// module name hashed on its own. A combining spec's module half is not
    /// applied; use [`HashSpec::hash_export`] for the combined value.
    pub fn hash(&self, text: &str) -> Result<u64, HashError> {
        let hasher = Hasher::new(self)?;
        Ok(hasher.hash(text, self.form, &mut Vec::new())?)
    }

    /// The value a resolver compares for `module!function`: the combined
    /// value for a combining spec, otherwise the function hash alone.
    pub fn hash_export(&self, module: &str, function: &str) -> Result<u64, HashError> {
        let hasher = Hasher::new(self)?;
        let mut buffer = Vec::new();
        let function = hasher.hash(function, self.form, &mut buffer)?;
        match self.combine {
            Some(combine) => {
                let module = hasher.hash(module, combine.module, &mut buffer)?;
                Ok(mix(module, function, combine.mix, self.width))
            }
            None => Ok(function),
        }
    }
}

fn mix(hash: u64, input: u64, mix: Mix, width: Width) -> u64 {
    match mix {
        Mix::Add => hash.wrapping_add(input) & width.mask(),
        Mix::Xor => (hash ^ input) & width.mask(),
    }
}

fn rotate(hash: u64, rotation: Rotation, count: u32, width: Width) -> u64 {
    match (width, rotation) {
        (Width::Bits32, Rotation::Left) => u64::from((hash as u32).rotate_left(count)),
        (Width::Bits32, Rotation::Right) => u64::from((hash as u32).rotate_right(count)),
        (Width::Bits64, Rotation::Left) => hash.rotate_left(count),
        (Width::Bits64, Rotation::Right) => hash.rotate_right(count),
    }
}

/// A validated spec with its precomputed tables.
#[derive(Debug)]
struct Hasher<'a> {
    spec: &'a HashSpec,
    crc: Option<Box<[u32; 256]>>,
}

impl<'a> Hasher<'a> {
    fn new(spec: &'a HashSpec) -> Result<Self, SpecError> {
        spec.validate()?;
        let crc = match spec.family {
            Family::Crc32 {
                polynomial,
                reflected,
            } => Some(crc_table(polynomial, reflected)),
            _ => None,
        };
        Ok(Self { spec, crc })
    }

    fn hash(&self, text: &str, form: NameForm, buffer: &mut Vec<u8>) -> Result<u64, NameError> {
        encode(text, form, buffer)?;
        Ok(self.digest(buffer, form.encoding))
    }

    fn digest(&self, data: &[u8], encoding: Encoding) -> u64 {
        let spec = self.spec;
        let width = spec.width;
        let mask = width.mask();
        let hash = match spec.family {
            Family::Rotate {
                rotation,
                count,
                mix: how,
                order,
            } => data.iter().fold(spec.init, |hash, &byte| match order {
                Order::RotateFirst => mix(
                    rotate(hash, rotation, count, width),
                    u64::from(byte),
                    how,
                    width,
                ),
                Order::MixFirst => rotate(
                    mix(hash, u64::from(byte), how, width),
                    rotation,
                    count,
                    width,
                ),
            }),
            Family::Crc32 { reflected, .. } => match &self.crc {
                Some(table) => u64::from(crc32(table, reflected, spec.init as u32, data)),
                None => spec.init,
            },
            Family::Fnv1 | Family::Fnv1a => {
                let prime = match width {
                    Width::Bits32 => FNV32_PRIME,
                    Width::Bits64 => FNV64_PRIME,
                };
                let first = spec.family == Family::Fnv1;
                data.iter().fold(spec.init, |hash, &byte| {
                    if first {
                        (hash.wrapping_mul(prime) & mask) ^ u64::from(byte)
                    } else {
                        (hash ^ u64::from(byte)).wrapping_mul(prime) & mask
                    }
                })
            }
            Family::Djb2 { mix: how } => data.iter().fold(spec.init, |hash, &byte| {
                mix(hash.wrapping_mul(33), u64::from(byte), how, width)
            }),
            Family::Sdbm => data.iter().fold(spec.init, |hash, &byte| {
                u64::from(byte)
                    .wrapping_add(hash << 6)
                    .wrapping_add(hash << 16)
                    .wrapping_sub(hash)
                    & mask
            }),
            Family::OneAtATime => u64::from(one_at_a_time(spec.init as u32, data)),
            Family::Murmur3 => u64::from(murmur3_32(spec.init as u32, data)),
            Family::X65599 => {
                let step =
                    |hash: u64, unit: u64| hash.wrapping_mul(65_599).wrapping_add(unit) & mask;
                match encoding {
                    Encoding::Ascii => data
                        .iter()
                        .fold(spec.init, |hash, &byte| step(hash, u64::from(byte))),
                    Encoding::Utf16Le => data
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .fold(spec.init, |hash, &unit| {
                            step(hash, u64::from(u16::from_le_bytes(unit)))
                        }),
                }
            }
        };
        (hash ^ spec.final_xor) & mask
    }

    /// The value for one export: combined for a combining spec.
    fn export_value(
        &self,
        module: &str,
        function: &str,
        buffer: &mut Vec<u8>,
    ) -> Result<u64, NameError> {
        let function = self.hash(function, self.spec.form, buffer)?;
        match self.spec.combine {
            Some(combine) => {
                let module = self.hash(module, combine.module, buffer)?;
                Ok(mix(module, function, combine.mix, self.spec.width))
            }
            None => Ok(function),
        }
    }
}

fn encode(text: &str, form: NameForm, out: &mut Vec<u8>) -> Result<(), NameError> {
    let bytes = text.as_bytes();
    if bytes.len() > MAX_NAME_BYTES {
        return Err(NameError::TooLong { len: bytes.len() });
    }
    out.clear();
    for (offset, &byte) in bytes.iter().enumerate() {
        if !(0x20..=0x7e).contains(&byte) {
            return Err(NameError::NotPrintableAscii { offset, byte });
        }
        out.push(match form.case {
            Case::AsIs => byte,
            Case::Upper => byte.to_ascii_uppercase(),
            Case::Lower => byte.to_ascii_lowercase(),
        });
        if form.encoding == Encoding::Utf16Le {
            out.push(0);
        }
    }
    if form.include_nul {
        out.push(0);
        if form.encoding == Encoding::Utf16Le {
            out.push(0);
        }
    }
    Ok(())
}

fn crc_table(polynomial: u32, reflected: bool) -> Box<[u32; 256]> {
    let mut table = Box::new([0u32; 256]);
    let reversed = polynomial.reverse_bits();
    for (index, slot) in (0u32..).zip(table.iter_mut()) {
        *slot = if reflected {
            (0..8).fold(index, |crc, _| {
                if crc & 1 != 0 {
                    (crc >> 1) ^ reversed
                } else {
                    crc >> 1
                }
            })
        } else {
            (0..8).fold(index << 24, |crc, _| {
                if crc & 0x8000_0000 != 0 {
                    (crc << 1) ^ polynomial
                } else {
                    crc << 1
                }
            })
        };
    }
    table
}

fn crc32(table: &[u32; 256], reflected: bool, init: u32, data: &[u8]) -> u32 {
    data.iter().fold(init, |crc, &byte| {
        if reflected {
            (crc >> 8) ^ table[usize::from(crc as u8 ^ byte)]
        } else {
            (crc << 8) ^ table[usize::from((crc >> 24) as u8 ^ byte)]
        }
    })
}

fn one_at_a_time(seed: u32, data: &[u8]) -> u32 {
    let mut hash = data.iter().fold(seed, |hash, &byte| {
        let hash = hash.wrapping_add(u32::from(byte));
        let hash = hash.wrapping_add(hash << 10);
        hash ^ (hash >> 6)
    });
    hash = hash.wrapping_add(hash << 3);
    hash ^= hash >> 11;
    hash.wrapping_add(hash << 15)
}

fn murmur3_32(seed: u32, data: &[u8]) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let scramble = |k: u32| k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
    let (blocks, tail) = data.as_chunks::<4>();
    let mut hash = seed;
    for &block in blocks {
        hash ^= scramble(u32::from_le_bytes(block));
        hash = hash
            .rotate_left(13)
            .wrapping_mul(5)
            .wrapping_add(0xe654_6b64);
    }
    if !tail.is_empty() {
        let k = tail
            .iter()
            .rev()
            .fold(0u32, |k, &byte| (k << 8) | u32::from(byte));
        hash ^= scramble(k);
    }
    // The length is mixed in modulo 2^32, as the reference does.
    hash ^= data.len() as u32;
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x85eb_ca6b);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(0xc2b2_ae35);
    hash ^ (hash >> 16)
}

/// The built-in spec registry (see [`specs`]), validated once.
pub fn specs() -> &'static [HashSpec] {
    static SPECS: OnceLock<Vec<HashSpec>> = OnceLock::new();
    SPECS.get_or_init(specs::builtin)
}

/// The names an [`Index`] hashes: function names with the libraries that
/// export them, and module names hashed on their own.
#[derive(Debug, Clone, Default)]
pub struct NameSet {
    /// Sorted, unique.
    functions: Vec<Box<str>>,
    /// Sorted, unique; standalone module names.
    modules: Vec<Box<str>>,
    /// Sorted, unique; the libraries named by `exports`.
    libraries: Vec<Box<str>>,
    /// `(function, library)` indexes, sorted and unique.
    exports: Vec<(u32, u32)>,
    skipped: usize,
}

impl NameSet {
    /// Collect `exports` (module file name, function name) and standalone
    /// `modules`. A name that is empty, longer than [`MAX_NAME_BYTES`], or
    /// not printable ASCII is skipped and counted in [`NameSet::skipped`].
    /// More than [`MAX_NAMES`] distinct names, or pairs, is an error.
    pub fn new<'a>(
        exports: impl IntoIterator<Item = (&'a str, &'a str)>,
        modules: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, IndexError> {
        let mut skipped = 0usize;
        let mut pairs = BTreeSet::new();
        for (library, function) in exports {
            if check_name(library).is_err() || check_name(function).is_err() {
                skipped += 1;
                continue;
            }
            pairs.insert((function, library));
            if pairs.len() > MAX_NAMES {
                return Err(IndexError::TooManyNames { max: MAX_NAMES });
            }
        }
        let mut standalone = BTreeSet::new();
        for module in modules {
            if check_name(module).is_err() {
                skipped += 1;
                continue;
            }
            standalone.insert(module);
            if standalone.len() > MAX_NAMES {
                return Err(IndexError::TooManyNames { max: MAX_NAMES });
            }
        }
        let functions: Vec<&str> = pairs
            .iter()
            .map(|&(function, _)| function)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if functions.len() + standalone.len() > MAX_NAMES {
            return Err(IndexError::TooManyNames { max: MAX_NAMES });
        }
        let libraries: Vec<&str> = pairs
            .iter()
            .map(|&(_, library)| library)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        // Both lists are sorted and hold every name in `pairs`, and their
        // lengths are at most MAX_NAMES, so each search succeeds and fits u32.
        let position = |list: &[&str], name: &str| {
            list.binary_search(&name)
                .ok()
                .and_then(|at| u32::try_from(at).ok())
        };
        let exports = pairs
            .iter()
            .filter_map(|&(function, library)| {
                Some((
                    position(&functions, function)?,
                    position(&libraries, library)?,
                ))
            })
            .collect();
        Ok(Self {
            functions: functions.into_iter().map(Box::from).collect(),
            modules: standalone.into_iter().map(Box::from).collect(),
            libraries: libraries.into_iter().map(Box::from).collect(),
            exports,
            skipped,
        })
    }

    /// The bundled names: every `library\tsymbol` key of the Win32 metadata
    /// catalog, with `.dll` appended to a library that has no file
    /// extension, and the modules in `data/api/modules.txt`.
    pub fn builtin() -> Result<Self, IndexError> {
        let mut exports = Vec::new();
        for line in BUNDLED_IMPORTS.split(|&byte| byte == b'\n') {
            let mut columns = line.splitn(3, |&byte| byte == b'\t');
            let (Some(library), Some(symbol), Some(_)) =
                (columns.next(), columns.next(), columns.next())
            else {
                continue;
            };
            let (Ok(library), Ok(symbol)) =
                (std::str::from_utf8(library), std::str::from_utf8(symbol))
            else {
                continue;
            };
            exports.push((library_file_name(library), symbol));
        }
        let modules = parse_module_list(BUNDLED_MODULES);
        Self::new(
            exports
                .iter()
                .map(|(library, symbol)| (library.as_str(), *symbol)),
            modules,
        )
    }

    pub fn functions(&self) -> impl ExactSizeIterator<Item = &str> {
        self.functions.iter().map(|name| &**name)
    }

    pub fn modules(&self) -> impl ExactSizeIterator<Item = &str> {
        self.modules.iter().map(|name| &**name)
    }

    /// `(library, function)` pairs, sorted by function, then library.
    pub fn exports(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.exports.iter().map(|&(function, library)| {
            (
                &*self.libraries[library as usize],
                &*self.functions[function as usize],
            )
        })
    }

    /// Inputs rejected by the name checks.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    /// Libraries exporting `function` (an index into `functions`).
    fn libraries_of(&self, function: u32) -> impl Iterator<Item = &str> {
        let start = self.exports.partition_point(|&(f, _)| f < function);
        let end = self.exports.partition_point(|&(f, _)| f <= function);
        self.exports[start..end]
            .iter()
            .map(|&(_, library)| &*self.libraries[library as usize])
    }
}

fn check_name(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(NameError::TooLong { len: name.len() });
    }
    match name
        .bytes()
        .enumerate()
        .find(|(_, byte)| !(0x20..=0x7e).contains(byte))
    {
        Some((offset, byte)) => Err(NameError::NotPrintableAscii { offset, byte }),
        None => Ok(()),
    }
}

/// `kernel32` becomes `kernel32.dll`; `winspool.drv` keeps its extension.
fn library_file_name(library: &str) -> String {
    const EXTENSIONS: [&str; 8] = ["dll", "drv", "ocx", "ax", "cpl", "exe", "sys", "acm"];
    let has_extension = library
        .rsplit_once('.')
        .is_some_and(|(_, extension)| EXTENSIONS.contains(&extension));
    if has_extension {
        library.to_owned()
    } else {
        format!("{library}.dll")
    }
}

/// Non-comment, non-blank lines of a module list, trimmed; at most
/// [`MAX_NAMES`] of them.
fn parse_module_list(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take(MAX_NAMES)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexLimits {
    /// At most [`MAX_SPECS`].
    pub max_specs: usize,
    /// At most [`MAX_INDEX_BYTES`].
    pub max_bytes: usize,
}

impl Default for IndexLimits {
    fn default() -> Self {
        Self {
            max_specs: MAX_SPECS,
            max_bytes: MAX_INDEX_BYTES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexError {
    #[error(transparent)]
    Spec(#[from] SpecError),
    #[error("an index holds at most {max} specs; {count} were given")]
    TooManySpecs { count: usize, max: usize },
    #[error("spec name {0:?} appears more than once")]
    DuplicateSpec(String),
    #[error("a name set holds at most {max} names")]
    TooManyNames { max: usize },
    #[error("no spec at position {0}")]
    UnknownSpec(usize),
    #[error(
        "spec {spec} needs {needed} index bytes; {used} of the {limit}-byte budget are already in use"
    )]
    BudgetExhausted {
        spec: String,
        needed: usize,
        used: usize,
        limit: usize,
    },
}

/// One candidate name for a hash value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Candidate {
    /// A function name; `libraries` lists the catalog libraries that export
    /// it (at most [`MAX_CANDIDATE_LIBRARIES`]).
    Function {
        name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        libraries: Vec<String>,
    },
    /// A module name hashed on its own.
    Module { name: String },
    /// A module and function under a combining spec.
    Export { module: String, function: String },
}

/// Candidates for one value under one spec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lookup {
    /// The first [`MAX_CANDIDATES`] candidates in name order.
    pub candidates: Vec<Candidate>,
    /// Every candidate, listed or not.
    pub total: usize,
}

#[derive(Debug)]
enum Keys {
    Narrow(Box<[u32]>),
    Wide(Box<[u64]>),
}

/// One spec's sorted (value, name id) table.
#[derive(Debug)]
struct Table {
    keys: Keys,
    ids: Box<[u32]>,
    /// Names whose text this spec could not hash.
    skipped: usize,
}

/// Hash values to candidate names, one lazily built table per spec.
#[derive(Debug)]
pub struct Index {
    specs: Vec<HashSpec>,
    names: NameSet,
    tables: Vec<OnceLock<Result<Table, IndexError>>>,
    used_bytes: AtomicUsize,
    limits: IndexLimits,
}

impl Index {
    /// Validate `specs` (unique names, at most `limits.max_specs`) over
    /// `names`. No table is built until it is looked up.
    pub fn new(
        specs: Vec<HashSpec>,
        names: NameSet,
        limits: IndexLimits,
    ) -> Result<Self, IndexError> {
        let limits = IndexLimits {
            max_specs: limits.max_specs.min(MAX_SPECS),
            max_bytes: limits.max_bytes.min(MAX_INDEX_BYTES),
        };
        if specs.len() > limits.max_specs {
            return Err(IndexError::TooManySpecs {
                count: specs.len(),
                max: limits.max_specs,
            });
        }
        let mut seen = BTreeSet::new();
        for spec in &specs {
            spec.validate()?;
            if !seen.insert(spec.name.as_str()) {
                return Err(IndexError::DuplicateSpec(spec.name.clone()));
            }
        }
        let tables = specs.iter().map(|_| OnceLock::new()).collect();
        Ok(Self {
            specs,
            names,
            tables,
            used_bytes: AtomicUsize::new(0),
            limits,
        })
    }

    /// The built-in registry over the bundled names, built on first use.
    pub fn builtin() -> Result<&'static Self, IndexError> {
        static BUILTIN: OnceLock<Result<Index, IndexError>> = OnceLock::new();
        BUILTIN
            .get_or_init(|| {
                Self::new(
                    specs().to_vec(),
                    NameSet::builtin()?,
                    IndexLimits::default(),
                )
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn specs(&self) -> &[HashSpec] {
        &self.specs
    }

    /// Position of the spec called `name`.
    pub fn position(&self, name: &str) -> Option<usize> {
        self.specs.iter().position(|spec| spec.name == name)
    }

    pub fn names(&self) -> &NameSet {
        &self.names
    }

    pub fn limits(&self) -> IndexLimits {
        self.limits
    }

    /// Bytes reserved by the tables built so far.
    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(AtomicOrdering::Acquire)
    }

    /// Names the spec at `spec` could not hash, building its table if needed.
    pub fn skipped_names(&self, spec: usize) -> Result<usize, IndexError> {
        Ok(self.table(spec)?.skipped)
    }

    /// Candidates whose hash under the spec at position `spec` is `value`.
    pub fn lookup(&self, spec: usize, value: u64) -> Result<Lookup, IndexError> {
        let ids = self.ids(spec, value)?;
        Ok(Lookup {
            candidates: ids
                .iter()
                .take(MAX_CANDIDATES)
                .filter_map(|&id| self.candidate(spec, id))
                .collect(),
            total: ids.len(),
        })
    }

    fn table(&self, spec: usize) -> Result<&Table, IndexError> {
        let cell = self.tables.get(spec).ok_or(IndexError::UnknownSpec(spec))?;
        cell.get_or_init(|| self.build(spec))
            .as_ref()
            .map_err(Clone::clone)
    }

    fn ids(&self, spec: usize, value: u64) -> Result<&[u32], IndexError> {
        let table = self.table(spec)?;
        let (start, end) = match &table.keys {
            Keys::Narrow(keys) => match u32::try_from(value) {
                Ok(value) => (
                    keys.partition_point(|&key| key < value),
                    keys.partition_point(|&key| key <= value),
                ),
                Err(_) => (0, 0),
            },
            Keys::Wide(keys) => (
                keys.partition_point(|&key| key < value),
                keys.partition_point(|&key| key <= value),
            ),
        };
        Ok(&table.ids[start..end])
    }

    fn entry_count(&self, spec: &HashSpec) -> usize {
        if spec.combine.is_some() {
            self.names.exports.len()
        } else {
            self.names.functions.len() + self.names.modules.len()
        }
    }

    fn build(&self, position: usize) -> Result<Table, IndexError> {
        let spec = &self.specs[position];
        let entries = self.entry_count(spec);
        let key_bytes = match spec.width {
            Width::Bits32 => size_of::<u32>(),
            Width::Bits64 => size_of::<u64>(),
        };
        let needed = entries.saturating_mul(key_bytes + size_of::<u32>());
        let limit = self.limits.max_bytes;
        self.used_bytes
            .fetch_update(AtomicOrdering::AcqRel, AtomicOrdering::Acquire, |used| {
                used.checked_add(needed).filter(|&total| total <= limit)
            })
            .map_err(|used| IndexError::BudgetExhausted {
                spec: spec.name.clone(),
                needed,
                used,
                limit,
            })?;
        let hasher = Hasher::new(spec)?;
        let mut buffer = Vec::with_capacity(2 * MAX_NAME_BYTES + 2);
        let mut rows: Vec<(u64, u32)> = Vec::with_capacity(entries);
        let mut skipped = 0;
        if spec.combine.is_some() {
            for (id, &(function, library)) in (0u32..).zip(&self.names.exports) {
                let module = &self.names.libraries[library as usize];
                let function = &self.names.functions[function as usize];
                match hasher.export_value(module, function, &mut buffer) {
                    Ok(value) => rows.push((value, id)),
                    Err(_) => skipped += 1,
                }
            }
        } else {
            let names = self.names.functions.iter().chain(&self.names.modules);
            for (id, name) in (0u32..).zip(names) {
                match hasher.hash(name, spec.form, &mut buffer) {
                    Ok(value) => rows.push((value, id)),
                    Err(_) => skipped += 1,
                }
            }
        }
        rows.sort_unstable();
        let ids = rows.iter().map(|&(_, id)| id).collect();
        let keys = match spec.width {
            // Every 32-bit value is masked to 32 bits by `digest`.
            Width::Bits32 => Keys::Narrow(rows.iter().map(|&(value, _)| value as u32).collect()),
            Width::Bits64 => Keys::Wide(rows.iter().map(|&(value, _)| value).collect()),
        };
        Ok(Table { keys, ids, skipped })
    }

    fn candidate(&self, spec: usize, id: u32) -> Option<Candidate> {
        let names = &self.names;
        let id = id as usize;
        if self.specs.get(spec)?.combine.is_some() {
            let &(function, library) = names.exports.get(id)?;
            return Some(Candidate::Export {
                module: names.libraries.get(library as usize)?.to_string(),
                function: names.functions.get(function as usize)?.to_string(),
            });
        }
        match names.functions.get(id) {
            Some(name) => Some(Candidate::Function {
                name: name.to_string(),
                libraries: names
                    .libraries_of(id as u32)
                    .take(MAX_CANDIDATE_LIBRARIES)
                    .map(str::to_owned)
                    .collect(),
            }),
            None => Some(Candidate::Module {
                name: names.modules.get(id - names.functions.len())?.to_string(),
            }),
        }
    }

    /// Scan one function's immediates against every spec in this index.
    /// See [`scan_function`].
    pub fn scan_function(
        &self,
        snapshot: &AnalysisSnapshot,
        entry_rva: u32,
        budgets: &Budgets,
        cancel: Cancellation<'_>,
    ) -> Result<HashScan, ScanError> {
        let bits = snapshot.instruction_bitness()?;
        let entry_va = snapshot
            .pe
            .image_base
            .checked_add(u64::from(entry_rva))
            .ok_or(AnalysisError::AddressOverflow)?;
        let max_instructions = budgets.max_instructions.min(MAX_INSTRUCTION_COUNT);
        let view = snapshot.disassemble_cancellable(entry_va, max_instructions, false, cancel)?;
        let mut budget = ScanBudget {
            instructions: view.instructions.len(),
            disassembly_complete: view.diagnostics.complete,
            ..ScanBudget::default()
        };
        let immediates = collect_immediates(
            &view.instructions,
            bits,
            budgets.max_immediates.min(MAX_IMMEDIATES),
            &mut budget,
            cancel,
        )?;
        let max_matches = budgets.max_matches.min(MAX_MATCHES);
        let mut clusters: Vec<(usize, Vec<Found<'_>>)> = Vec::new();
        let mut singles: Vec<(usize, Found<'_>)> = Vec::new();
        for (position, spec) in self.specs.iter().enumerate() {
            cancel.check().map_err(AnalysisError::from)?;
            let values: Vec<(u64, &[u64])> = match spec.width {
                Width::Bits32 => immediates
                    .narrow
                    .iter()
                    .map(|(&value, sites)| (u64::from(value), sites.as_slice()))
                    .collect(),
                Width::Bits64 => immediates
                    .wide
                    .iter()
                    .map(|(&value, sites)| (value, sites.as_slice()))
                    .collect(),
            };
            if values.is_empty() {
                continue;
            }
            let mut found = Vec::new();
            for (value, sites) in values {
                match self.ids(position, value) {
                    Ok([]) => {}
                    Ok(ids) => found.push((value, sites, ids)),
                    Err(error) => {
                        budget.unavailable_specs.push(UnavailableSpec {
                            spec: spec.name.clone(),
                            reason: error.to_string(),
                        });
                        found.clear();
                        break;
                    }
                }
            }
            if found.len() >= MIN_CLUSTER_VALUES {
                clusters.push((position, found));
            } else {
                singles.extend(found.into_iter().map(|single| (position, single)));
            }
        }
        let mut kept = 0usize;
        let mut hits: Vec<HashHit> = Vec::new();
        for (position, found) in clusters {
            if kept + found.len() > max_matches {
                budget.matches_dropped += found.len();
                continue;
            }
            kept += found.len();
            let mut matches: Vec<HashMatch> = found
                .into_iter()
                .map(|(value, sites, ids)| self.hash_match(position, value, sites, ids))
                .collect();
            matches.sort_by_key(|matched| (matched.sites.first().copied(), matched.value));
            let name = self.specs[position].name.clone();
            match hits.iter_mut().find(|hit| hit.matches == matches) {
                Some(hit) => hit.specs.push(name),
                None => hits.push(HashHit {
                    specs: vec![name],
                    matches,
                }),
            }
        }
        hits.sort_by_key(HashHit::first_site);
        let mut lone = Vec::new();
        for (position, (value, sites, ids)) in singles {
            if kept >= max_matches {
                budget.matches_dropped += 1;
                continue;
            }
            kept += 1;
            lone.push(LoneMatch {
                spec: self.specs[position].name.clone(),
                matched: self.hash_match(position, value, sites, ids),
            });
        }
        lone.sort_by_key(|single| single.matched.sites.first().copied());
        Ok(HashScan {
            function_va: view.entry_va.unwrap_or(entry_va),
            hits,
            lone,
            budget,
        })
    }

    fn hash_match(&self, spec: usize, value: u64, sites: &[u64], ids: &[u32]) -> HashMatch {
        HashMatch {
            value,
            sites: sites.to_vec(),
            candidates: ids
                .iter()
                .take(MAX_CANDIDATES)
                .filter_map(|&id| self.candidate(spec, id))
                .collect(),
            candidate_count: ids.len(),
        }
    }
}

/// Per-scan limits; each is clamped to its constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budgets {
    /// Instructions decoded from the entry, at most
    /// [`crate::analysis::MAX_INSTRUCTION_COUNT`].
    pub max_instructions: u32,
    /// At most [`MAX_IMMEDIATES`].
    pub max_immediates: usize,
    /// At most [`MAX_MATCHES`].
    pub max_matches: usize,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            max_instructions: MAX_INSTRUCTION_COUNT,
            max_immediates: MAX_IMMEDIATES,
            max_matches: MAX_MATCHES,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error(transparent)]
    Analysis(#[from] AnalysisError),
    #[error("hash index unavailable: {0}")]
    Index(#[from] IndexError),
}

/// What one function's immediates matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashScan {
    pub function_va: u64,
    /// Clusters, in order of their first site.
    pub hits: Vec<HashHit>,
    /// Specs with exactly one matching value in this function. Not hits:
    /// shown only with resolver evidence or analyst confirmation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lone: Vec<LoneMatch>,
    pub budget: ScanBudget,
}

/// At least [`MIN_CLUSTER_VALUES`] distinct immediates of one function that
/// match the same spec. Every name is a `Matched` candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashHit {
    /// Specs that explain exactly these matches, in registry order.
    pub specs: Vec<String>,
    /// In order of their first site.
    pub matches: Vec<HashMatch>,
}

impl HashHit {
    fn first_site(&self) -> Option<u64> {
        self.matches
            .iter()
            .filter_map(|matched| matched.sites.first().copied())
            .min()
    }
}

/// One immediate value and the names it hashes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashMatch {
    /// Hexadecimal in JSON, so 64-bit values survive JavaScript consumers.
    #[serde(with = "hex64")]
    pub value: u64,
    /// Addresses of the instructions that hold the value, ascending.
    pub sites: Vec<u64>,
    /// The first [`MAX_CANDIDATES`] candidates in name order.
    pub candidates: Vec<Candidate>,
    pub candidate_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoneMatch {
    pub spec: String,
    #[serde(flatten)]
    pub matched: HashMatch,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanBudget {
    /// Instructions in the function traversal.
    pub instructions: usize,
    /// False when the traversal stopped on a limit.
    pub disassembly_complete: bool,
    /// Immediate operands matched.
    pub immediates: usize,
    /// Immediate operands past [`Budgets::max_immediates`], not matched.
    pub immediates_skipped: usize,
    /// Matches past [`Budgets::max_matches`], not reported.
    pub matches_dropped: usize,
    /// Specs whose table could not be built, with the reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable_specs: Vec<UnavailableSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableSpec {
    pub spec: String,
    pub reason: String,
}

/// One matched value of a scan: the value, its sites, and its name ids.
type Found<'a> = (u64, &'a [u64], &'a [u32]);

/// Instruction addresses by immediate value, for 32-bit and 64-bit specs.
#[derive(Default)]
struct Immediates {
    narrow: BTreeMap<u32, Vec<u64>>,
    wide: BTreeMap<u64, Vec<u64>>,
}

/// imm32 operands give 32-bit values. A sign-extended imm32 in a 64-bit
/// operation gives its low 32 bits and the extended 64-bit value; an imm64
/// gives the 64-bit value, and a 32-bit value when its high half is zero.
/// 8- and 16-bit immediates cannot hold a 32-bit hash and are ignored.
fn collect_immediates(
    instructions: &[crate::disasm::Instruction],
    bits: u32,
    max_immediates: usize,
    budget: &mut ScanBudget,
    cancel: Cancellation<'_>,
) -> Result<Immediates, AnalysisError> {
    let mut immediates = Immediates::default();
    for (count, instruction) in instructions.iter().enumerate() {
        if count % CANCEL_STRIDE == 0 {
            cancel.check()?;
        }
        let mut decoder = Decoder::with_ip(
            bits,
            &instruction.bytes,
            instruction.address,
            DecoderOptions::NONE,
        );
        let decoded = decoder.decode();
        if decoded.is_invalid() {
            continue;
        }
        for operand in 0..decoded.op_count() {
            // `immediate` panics on a non-immediate operand, so read the
            // value only after the kind is known.
            let (narrow, wide) = match decoded.op_kind(operand) {
                OpKind::Immediate32 => (Some(decoded.immediate32()), None),
                OpKind::Immediate32to64 => {
                    let value = decoded.immediate32to64() as u64;
                    (Some(value as u32), Some(value))
                }
                OpKind::Immediate64 => {
                    let value = decoded.immediate64();
                    (u32::try_from(value).ok(), Some(value))
                }
                _ => continue,
            };
            if budget.immediates >= max_immediates {
                budget.immediates_skipped += 1;
                continue;
            }
            budget.immediates += 1;
            if let Some(value) = narrow {
                immediates
                    .narrow
                    .entry(value)
                    .or_default()
                    .push(instruction.address);
            }
            if let Some(value) = wide {
                immediates
                    .wide
                    .entry(value)
                    .or_default()
                    .push(instruction.address);
            }
        }
    }
    // An instruction holding one value twice is one site.
    for sites in immediates
        .narrow
        .values_mut()
        .chain(immediates.wide.values_mut())
    {
        sites.sort_unstable();
        sites.dedup();
    }
    Ok(immediates)
}

/// Scan the function at `entry_rva` of `snapshot` against the built-in
/// [`Index`]: decode it (callees excluded), collect its 32- and 64-bit
/// immediates, and report the clusters that match one spec.
pub fn scan_function(
    snapshot: &AnalysisSnapshot,
    entry_rva: u32,
    budgets: &Budgets,
    cancel: Cancellation<'_>,
) -> Result<HashScan, ScanError> {
    Index::builtin()?.scan_function(snapshot, entry_rva, budgets, cancel)
}

fn clip(text: &str) -> String {
    const MAX_SNIPPET_BYTES: usize = 64;
    let mut end = text.len().min(MAX_SNIPPET_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// `0x`-prefixed lowercase hexadecimal for `u64` values in JSON.
mod hex64 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{value:#x}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = text
            .strip_prefix("0x")
            .ok_or_else(|| D::Error::custom("expected a 0x-prefixed hexadecimal value"))?;
        if digits.is_empty() || digits.len() > 16 {
            return Err(D::Error::custom("expected 1 to 16 hexadecimal digits"));
        }
        u64::from_str_radix(digits, 16).map_err(D::Error::custom)
    }
}

/// `0x`-prefixed lowercase hexadecimal for `u32` values in JSON.
mod hex32 {
    use serde::{Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &u32, serializer: S) -> Result<S::Ok, S::Error> {
        super::hex64::serialize(&u64::from(*value), serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        let value = super::hex64::deserialize(deserializer)?;
        u32::try_from(value).map_err(|_| D::Error::custom("value does not fit in 32 bits"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, family: Family, width: Width) -> HashSpec {
        HashSpec {
            name: name.into(),
            family,
            width,
            init: 0,
            final_xor: 0,
            form: NameForm::ASCII,
            combine: None,
        }
    }

    #[test]
    fn validation_rejects_bad_parameters() {
        let rotate = |count| Family::Rotate {
            rotation: Rotation::Right,
            count,
            mix: Mix::Add,
            order: Order::RotateFirst,
        };
        assert!(spec("ror13", rotate(13), Width::Bits32).validate().is_ok());
        assert!(matches!(
            spec("ror0", rotate(0), Width::Bits32).validate(),
            Err(SpecError::RotateCount { count: 0, .. })
        ));
        assert!(matches!(
            spec("ror32", rotate(32), Width::Bits32).validate(),
            Err(SpecError::RotateCount { count: 32, .. })
        ));
        assert!(spec("ror63", rotate(63), Width::Bits64).validate().is_ok());
        for name in ["", "Upper", "with space", "dash-ed", &"x".repeat(65)] {
            assert!(matches!(
                spec(name, Family::Sdbm, Width::Bits32).validate(),
                Err(SpecError::BadName(_))
            ));
        }
        for family in [
            Family::OneAtATime,
            Family::Murmur3,
            Family::Crc32 {
                polynomial: 0x04c1_1db7,
                reflected: true,
            },
        ] {
            assert!(matches!(
                spec("wide", family, Width::Bits64).validate(),
                Err(SpecError::UnsupportedWidth { bits: 64, .. })
            ));
        }
        let mut wide_init = spec("seeded", Family::Fnv1a, Width::Bits32);
        wide_init.init = 0x1_0000_0000;
        assert!(matches!(
            wide_init.validate(),
            Err(SpecError::ValueTooWide { field: "init", .. })
        ));
        let mut wide_xor = spec("xored", Family::Fnv1a, Width::Bits32);
        wide_xor.final_xor = u64::MAX;
        assert!(matches!(
            wide_xor.validate(),
            Err(SpecError::ValueTooWide {
                field: "final_xor",
                ..
            })
        ));
        assert!(matches!(
            spec(
                "even",
                Family::Crc32 {
                    polynomial: 0x04c1_1db6,
                    reflected: false
                },
                Width::Bits32
            )
            .validate(),
            Err(SpecError::CrcPolynomial { .. })
        ));
    }

    #[test]
    fn names_are_bounded_printable_ascii() {
        let fnv = spec("fnv1a_32", Family::Fnv1a, Width::Bits32);
        assert_eq!(
            fnv.hash(&"a".repeat(MAX_NAME_BYTES + 1)),
            Err(HashError::Name(NameError::TooLong {
                len: MAX_NAME_BYTES + 1
            }))
        );
        assert!(fnv.hash(&"a".repeat(MAX_NAME_BYTES)).is_ok());
        assert_eq!(
            fnv.hash("Load\tLibrary"),
            Err(HashError::Name(NameError::NotPrintableAscii {
                offset: 4,
                byte: b'\t'
            }))
        );
        assert!(matches!(
            fnv.hash("caf\u{e9}"),
            Err(HashError::Name(NameError::NotPrintableAscii {
                offset: 3,
                ..
            }))
        ));
    }

    #[test]
    fn encoding_applies_case_terminator_and_utf16() {
        let mut out = Vec::new();
        let form = NameForm {
            case: Case::Upper,
            encoding: Encoding::Utf16Le,
            include_nul: true,
        };
        encode("ab.c", form, &mut out).unwrap();
        assert_eq!(out, b"A\0B\0.\0C\0\0\0");
        encode("AbC", NameForm::ASCII, &mut out).unwrap();
        assert_eq!(out, b"AbC");
        let lower_nul = NameForm {
            case: Case::Lower,
            encoding: Encoding::Ascii,
            include_nul: true,
        };
        encode("AbC", lower_nul, &mut out).unwrap();
        assert_eq!(out, b"abc\0");
    }

    #[test]
    fn crc_tables_match_the_published_first_entries() {
        // Entry 1 of each table is the (reflected) polynomial itself; entry
        // 128 of the reflected table is the reversed polynomial shifted once.
        let reflected = crc_table(0x04c1_1db7, true);
        assert_eq!(reflected[1], 0x7707_3096);
        assert_eq!(reflected[128], 0xedb8_8320);
        let normal = crc_table(0x04c1_1db7, false);
        assert_eq!(normal[1], 0x04c1_1db7);
        assert_eq!(normal[255], 0xb1f7_40b4);
    }

    #[test]
    fn name_set_dedups_sorts_and_counts_rejects() {
        let set = NameSet::new(
            [
                ("kernel32.dll", "LoadLibraryA"),
                ("kernelbase.dll", "LoadLibraryA"),
                ("kernel32.dll", "LoadLibraryA"),
                ("kernel32.dll", "Bad\u{1}Name"),
                ("", "Empty"),
            ],
            ["ntdll.dll", "ntdll.dll", "bad\nmodule"],
        )
        .unwrap();
        assert_eq!(set.functions().collect::<Vec<_>>(), ["LoadLibraryA"]);
        assert_eq!(set.modules().collect::<Vec<_>>(), ["ntdll.dll"]);
        assert_eq!(
            set.exports().collect::<Vec<_>>(),
            [
                ("kernel32.dll", "LoadLibraryA"),
                ("kernelbase.dll", "LoadLibraryA")
            ]
        );
        assert_eq!(set.skipped(), 3);
        assert_eq!(
            set.libraries_of(0).collect::<Vec<_>>(),
            ["kernel32.dll", "kernelbase.dll"]
        );
    }

    #[test]
    fn name_set_rejects_more_than_the_name_cap() {
        let names: Vec<String> = (0..=MAX_NAMES).map(|n| format!("F{n}")).collect();
        let result = NameSet::new(names.iter().map(|name| ("m.dll", name.as_str())), []);
        assert_eq!(
            result.unwrap_err(),
            IndexError::TooManyNames { max: MAX_NAMES }
        );
        let modules = NameSet::new(
            names[..MAX_NAMES]
                .iter()
                .map(|name| ("m.dll", name.as_str())),
            ["extra.dll"],
        );
        assert_eq!(
            modules.unwrap_err(),
            IndexError::TooManyNames { max: MAX_NAMES }
        );
    }

    #[test]
    fn library_file_names_keep_known_extensions() {
        assert_eq!(library_file_name("kernel32"), "kernel32.dll");
        assert_eq!(library_file_name("winspool.drv"), "winspool.drv");
        assert_eq!(library_file_name("windows.ui"), "windows.ui.dll");
        assert_eq!(library_file_name("hhctrl.ocx"), "hhctrl.ocx");
    }

    #[test]
    fn bundled_names_parse_without_rejects() {
        let set = NameSet::builtin().unwrap();
        assert_eq!(set.skipped(), 0);
        assert!(set.functions().len() > 18_000);
        assert!(set.modules().any(|module| module == "kernel32.dll"));
        assert!(
            set.modules()
                .all(|module| module == module.to_ascii_lowercase())
        );
        assert!(
            set.exports()
                .any(|export| export == ("kernel32.dll", "LoadLibraryA"))
        );
        assert!(
            set.exports()
                .any(|export| export == ("winspool.drv", "OpenPrinterW"))
        );
    }

    #[test]
    fn index_rejects_duplicate_and_excess_specs() {
        let names = NameSet::new([("m.dll", "F")], []).unwrap();
        let one = spec("same", Family::Sdbm, Width::Bits32);
        assert_eq!(
            Index::new(
                vec![one.clone(), one.clone()],
                names.clone(),
                IndexLimits::default()
            )
            .unwrap_err(),
            IndexError::DuplicateSpec("same".into())
        );
        let many = (0..=MAX_SPECS)
            .map(|n| spec(&format!("s{n}"), Family::Sdbm, Width::Bits32))
            .collect();
        assert_eq!(
            Index::new(many, names.clone(), IndexLimits::default()).unwrap_err(),
            IndexError::TooManySpecs {
                count: MAX_SPECS + 1,
                max: MAX_SPECS
            }
        );
        let bad = spec("bad", Family::Murmur3, Width::Bits64);
        assert!(matches!(
            Index::new(vec![bad], names, IndexLimits::default()),
            Err(IndexError::Spec(SpecError::UnsupportedWidth { .. }))
        ));
    }

    #[test]
    fn tables_respect_the_byte_budget_and_unknown_specs_fail() {
        let names = NameSet::new(
            [("m.dll", "Alpha"), ("m.dll", "Beta"), ("m.dll", "Gamma")],
            ["m.dll"],
        )
        .unwrap();
        // Four 32-bit entries take 4 * (4 + 4) bytes; a 64-bit table 4 * 12.
        let limits = IndexLimits {
            max_specs: 4,
            max_bytes: 32 + 40,
        };
        let index = Index::new(
            vec![
                spec("narrow", Family::Fnv1a, Width::Bits32),
                spec("wide", Family::Fnv1a, Width::Bits64),
            ],
            names,
            limits,
        )
        .unwrap();
        let alpha = index.specs()[0].hash("Alpha").unwrap();
        let found = index.lookup(0, alpha).unwrap();
        assert_eq!(found.total, 1);
        assert_eq!(
            found.candidates,
            [Candidate::Function {
                name: "Alpha".into(),
                libraries: vec!["m.dll".into()]
            }]
        );
        assert_eq!(index.used_bytes(), 32);
        assert_eq!(
            index.lookup(1, 0).unwrap_err(),
            IndexError::BudgetExhausted {
                spec: "wide".into(),
                needed: 48,
                used: 32,
                limit: 72
            }
        );
        // The failure is remembered, and the budget is unchanged.
        assert!(index.lookup(1, 0).is_err());
        assert_eq!(index.used_bytes(), 32);
        assert_eq!(index.lookup(2, 0).unwrap_err(), IndexError::UnknownSpec(2));
        // A 64-bit value can never match a 32-bit table.
        assert_eq!(index.lookup(0, alpha | 1 << 32).unwrap().total, 0);
    }

    #[test]
    fn module_entries_follow_function_entries() {
        let names = NameSet::new([("m.dll", "Alpha")], ["m.dll"]).unwrap();
        let index = Index::new(
            vec![spec("fnv", Family::Fnv1a, Width::Bits32)],
            names,
            IndexLimits::default(),
        )
        .unwrap();
        let module = index.specs()[0].hash("m.dll").unwrap();
        assert_eq!(
            index.lookup(0, module).unwrap().candidates,
            [Candidate::Module {
                name: "m.dll".into()
            }]
        );
    }

    #[test]
    fn hex_fields_round_trip_and_reject_malformed_text() {
        let spec = spec("seeded", Family::Fnv1a, Width::Bits64);
        let json = serde_json::to_value(&spec).unwrap();
        assert_eq!(json["init"], "0x0");
        assert_eq!(serde_json::from_value::<HashSpec>(json).unwrap(), spec);
        let crc = Family::Crc32 {
            polynomial: 0x1edc_6f41,
            reflected: true,
        };
        let json = serde_json::to_value(crc).unwrap();
        assert_eq!(json["polynomial"], "0x1edc6f41");
        assert_eq!(serde_json::from_value::<Family>(json).unwrap(), crc);
        for bad in ["12", "0x", "0x1ffffffffffffffff", "0xzz"] {
            let text = format!(
                r#"{{"name":"s","family":{{"kind":"sdbm"}},"width":"bits32","init":"{bad}","final_xor":"0x0","form":{{"case":"as_is","encoding":"ascii","include_nul":false}}}}"#
            );
            assert!(serde_json::from_str::<HashSpec>(&text).is_err(), "{bad}");
        }
        let too_wide = r#"{"kind":"crc32","polynomial":"0x100000000","reflected":true}"#;
        assert!(serde_json::from_str::<Family>(too_wide).is_err());
    }

    #[test]
    fn module_list_parsing_skips_comments_and_blank_lines() {
        let parsed: Vec<_> =
            parse_module_list("# header\n\n  a.dll  \n#b.dll\nc.drv\r\n").collect();
        assert_eq!(parsed, ["a.dll", "c.drv"]);
    }

    /// A PE32+ whose `.text` holds `functions` (each followed by `ret`) at
    /// 0x40-byte offsets; returns the snapshot and each function's RVA.
    fn image(functions: &[Vec<u8>]) -> (AnalysisSnapshot, Vec<u32>) {
        use crate::test_pe_builder::{CODE, PeBuilder};
        const STRIDE: usize = 0x40;
        let mut code = vec![0xcc; functions.len() * STRIDE];
        for (index, body) in functions.iter().enumerate() {
            assert!(body.len() < STRIDE);
            code[index * STRIDE..][..body.len()].copy_from_slice(body);
            code[index * STRIDE + body.len()] = 0xc3;
        }
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &code, CODE);
        builder.entry(text, 0);
        let rva = builder.section_rva(text);
        let built = builder.build();
        let rvas = (0..functions.len())
            .map(|index| rva + (index * STRIDE) as u32)
            .collect();
        (AnalysisSnapshot::from_bytes(built.bytes), rvas)
    }

    /// `mov r32, imm32` for each value, into `eax`, `ecx`, `edx`, ... in turn.
    fn moves(values: &[u64]) -> Vec<u8> {
        values
            .iter()
            .enumerate()
            .flat_map(|(register, &value)| {
                let mut bytes = vec![0xb8 + register as u8];
                bytes.extend_from_slice(&(value as u32).to_le_bytes());
                bytes
            })
            .collect()
    }

    fn renamed(name: &str, builtin: &str) -> HashSpec {
        let spec = specs()
            .iter()
            .find(|spec| spec.name == builtin)
            .unwrap()
            .clone();
        HashSpec {
            name: name.into(),
            ..spec
        }
    }

    /// The specs of each hit and how many matches it holds.
    fn hits(index: &Index, snapshot: &AnalysisSnapshot, rva: u32) -> Vec<(Vec<String>, usize)> {
        index
            .scan_function(snapshot, rva, &Budgets::default(), Cancellation::NEVER)
            .unwrap()
            .hits
            .into_iter()
            .map(|hit| (hit.specs, hit.matches.len()))
            .collect()
    }

    #[test]
    fn only_specs_with_identical_matches_share_a_hit() {
        let as_is = renamed("crc_as_is", "crc32");
        let lower = renamed("crc_lower", "crc32_lower");
        let fnv = renamed("fnv", "fnv1a");
        let hash = |spec: &HashSpec, name: &str| spec.hash(name).unwrap();
        // The two CRC specs agree on lower-case names; FNV-1a explains two
        // other constants in the same function.
        let disjoint = moves(&[
            hash(&as_is, "kernel32.dll"),
            hash(&as_is, "ntdll.dll"),
            hash(&fnv, "user32.dll"),
            hash(&fnv, "advapi32.dll"),
        ]);
        // With `User32.dll` in the names, the lower-casing spec explains a
        // third constant that the as-is spec cannot: overlapping matches,
        // not identical ones.
        let overlapping = moves(&[
            hash(&as_is, "kernel32.dll"),
            hash(&as_is, "ntdll.dll"),
            hash(&lower, "User32.dll"),
        ]);
        let (snapshot, rvas) = image(&[disjoint, overlapping]);
        let specs = vec![as_is, lower, fnv];

        let names = NameSet::new(
            [],
            ["kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll"],
        )
        .unwrap();
        let index = Index::new(specs.clone(), names, IndexLimits::default()).unwrap();
        assert_eq!(
            hits(&index, &snapshot, rvas[0]),
            [
                (vec!["crc_as_is".to_owned(), "crc_lower".to_owned()], 2),
                (vec!["fnv".to_owned()], 2),
            ]
        );

        let names = NameSet::new([], ["kernel32.dll", "ntdll.dll", "User32.dll"]).unwrap();
        let index = Index::new(specs, names, IndexLimits::default()).unwrap();
        assert_eq!(
            hits(&index, &snapshot, rvas[1]),
            [
                (vec!["crc_as_is".to_owned()], 2),
                (vec!["crc_lower".to_owned()], 3),
            ]
        );
    }
}
