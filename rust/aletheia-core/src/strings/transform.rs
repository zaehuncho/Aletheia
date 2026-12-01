//! Bounded, pure byte transforms and transform chains (suite plan T18 §4.4,
//! §4.12; C35, C43).
//!
//! A [`Step`] turns bytes into bytes in the decoding direction: XOR with a
//! repeating key, a rolling key, or the previous input byte; add/sub;
//! rotate per byte; strict Base64 (standard, URL-safe, or a custom
//! alphabet); hex; and RC4 with a given key. A [`TransformChain`] holds at
//! most [`MAX_CHAIN_STEPS`] steps, the limit T11-M11's decode steps share;
//! the transform search (`strings::search`) composes at most three. This is
//! the one transform implementation C35 asks for: T11-M11 calls [`apply`]
//! rather than keeping its own XOR, RC4, or Base64 code. The workbench
//! library of T18-M19 (AES, ChaCha20, compression through T01-M4) adds steps
//! later; this set stays a subset of it.
//!
//! Every step is pure: no I/O, no clock, the input slice is never mutated,
//! and the output is checked against [`Limits`] before it is allocated.
//! Malformed input returns a typed [`TransformError`], never a panic.
//!
//! Step semantics (decoding direction, `in` the step input, `out` its
//! output, arithmetic on bytes wrapping):
//! - `xor`: `out[i] = in[i] ^ key[i % key.len()]`, keys of 1 to 256 bytes.
//! - `xor_rolling`: `out[i] = in[i] ^ (seed + i * step)`.
//! - `xor_chained`: input differential, `out[0] = in[0] ^ iv` and
//!   `out[i] = in[i] ^ in[i - 1]`; it undoes `c[i] = p[i] ^ c[i - 1]`.
//! - `add_sub`: `out[i] = in[i] + delta` (a subtraction is the negated
//!   delta).
//! - `rotate_byte`: each byte rotated left by 1 to 7 bits.
//! - `base64`: RFC 4648 decoding, strict: only alphabet symbols, `=` only as
//!   the last one or two symbols of a length that is a multiple of four,
//!   no whitespace, a final group of 2 or 3 symbols allowed without padding,
//!   and unused trailing bits zero (RFC 4648 §3.5 canonical encoding).
//! - `hex`: pairs of `0-9a-fA-F` digits, an even length.
//! - `rc4`: the RC4 key schedule and keystream XORed with the input; keys
//!   of 1 to 256 bytes.
//!
//! Each step reports as a [`ChainStep`] with a stable name and canonical
//! parameter text (lowercase hex for bytes), and parses back from it
//! exactly ([`Step::from_chain_step`]).

use super::model::ChainStep;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Most steps in a chain (C35: T11-M11's limit).
pub const MAX_CHAIN_STEPS: usize = 8;
/// Largest input of one step (§4.10 workbench row).
pub const MAX_INPUT: usize = 16 * 1024 * 1024;
/// Largest output of one step (§4.10 workbench row).
pub const MAX_OUTPUT: usize = 64 * 1024 * 1024;
/// Longest XOR or RC4 key.
pub const MAX_KEY_BYTES: usize = 256;

const BASE64_STANDARD: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL_SAFE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const PAD: u8 = b'=';
const INVALID: u8 = 0xff;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Most input bytes per step.
    pub max_input: usize,
    /// Most output bytes per step.
    pub max_output: usize,
    /// Most steps per chain; never more than [`MAX_CHAIN_STEPS`].
    pub max_steps: usize,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        max_input: MAX_INPUT,
        max_output: MAX_OUTPUT,
        max_steps: MAX_CHAIN_STEPS,
    };

    fn steps(self) -> usize {
        self.max_steps.min(MAX_CHAIN_STEPS)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransformError {
    #[error("chain of {steps} steps; at most {limit} are allowed")]
    TooManySteps { steps: usize, limit: usize },
    #[error("input of {size} bytes exceeds the {limit}-byte limit")]
    InputLimit { size: usize, limit: usize },
    #[error("output of {size} bytes exceeds the {limit}-byte limit")]
    OutputLimit { size: usize, limit: usize },
    #[error("key of {size} bytes; 1 to 256 bytes are allowed")]
    KeyLength { size: usize },
    #[error("rotation by {bits} bits; 1 to 7 are allowed")]
    Rotation { bits: u8 },
    #[error("{transform} input of {size} bytes has an impossible length")]
    Length {
        transform: &'static str,
        size: usize,
    },
    #[error("byte {offset}: misplaced padding or nonzero trailing bits")]
    Padding { offset: usize },
    #[error("byte {offset}: 0x{byte:02x} is not in the {transform} alphabet")]
    Symbol {
        transform: &'static str,
        offset: usize,
        byte: u8,
    },
    #[error("custom Base64 alphabet: {0}")]
    Alphabet(&'static str),
    #[error("unknown transform `{0}`")]
    UnknownTransform(String),
    #[error("{transform} parameters `{text}`: {reason}")]
    Parameters {
        transform: &'static str,
        text: String,
        reason: &'static str,
    },
    #[error("step {index}: {source}")]
    Step {
        index: usize,
        #[source]
        source: Box<TransformError>,
    },
}

/// 64 distinct printable ASCII symbols other than `=`, in value order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CustomAlphabet([u8; 64]);

impl CustomAlphabet {
    pub fn new(symbols: &[u8]) -> Result<Self, TransformError> {
        let symbols: [u8; 64] = symbols
            .try_into()
            .map_err(|_| TransformError::Alphabet("needs exactly 64 symbols"))?;
        let mut seen = [false; 256];
        for &symbol in &symbols {
            if !(0x21..=0x7e).contains(&symbol) {
                return Err(TransformError::Alphabet("symbols must be printable ASCII"));
            }
            if symbol == PAD {
                return Err(TransformError::Alphabet("`=` is the padding symbol"));
            }
            if std::mem::replace(&mut seen[usize::from(symbol)], true) {
                return Err(TransformError::Alphabet("symbols must be distinct"));
            }
        }
        Ok(Self(symbols))
    }

    pub fn symbols(&self) -> &[u8; 64] {
        &self.0
    }
}

impl std::fmt::Debug for CustomAlphabet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Symbols are printable ASCII by construction.
        let text: String = self.0.iter().map(|&b| char::from(b)).collect();
        f.debug_tuple("CustomAlphabet").field(&text).finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Alphabet {
    /// RFC 4648 §4.
    Standard,
    /// RFC 4648 §5.
    UrlSafe,
    Custom(CustomAlphabet),
}

impl Alphabet {
    pub fn symbols(&self) -> &[u8; 64] {
        match self {
            Self::Standard => BASE64_STANDARD,
            Self::UrlSafe => BASE64_URL_SAFE,
            Self::Custom(custom) => custom.symbols(),
        }
    }

    fn table(&self) -> [u8; 256] {
        let mut table = [INVALID; 256];
        for (value, &symbol) in (0u8..).zip(self.symbols()) {
            table[usize::from(symbol)] = value;
        }
        table
    }
}

/// One transform with its parameters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Step {
    Xor { key: Vec<u8> },
    XorRolling { seed: u8, step: i8 },
    XorChained { iv: u8 },
    AddSub { delta: u8 },
    RotateByte { bits: u8 },
    Base64 { alphabet: Alphabet },
    Hex,
    Rc4 { key: Vec<u8> },
}

impl Step {
    /// Stable transform name, as reported in [`ChainStep::transform`].
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Xor { .. } => "xor",
            Self::XorRolling { .. } => "xor_rolling",
            Self::XorChained { .. } => "xor_chained",
            Self::AddSub { .. } => "add_sub",
            Self::RotateByte { .. } => "rotate_byte",
            Self::Base64 { .. } => "base64",
            Self::Hex => "hex",
            Self::Rc4 { .. } => "rc4",
        }
    }

    /// Canonical parameter text, as reported in [`ChainStep::parameters`].
    pub fn parameters(&self) -> String {
        match self {
            Self::Xor { key } | Self::Rc4 { key } => format!("key={}", hex_text(key)),
            Self::XorRolling { seed, step } => format!("seed={seed:02x},step={step}"),
            Self::XorChained { iv } => format!("iv={iv:02x}"),
            Self::AddSub { delta } => format!("delta={delta:02x}"),
            Self::RotateByte { bits } => format!("bits={bits}"),
            Self::Base64 { alphabet } => match alphabet {
                Alphabet::Standard => "alphabet=standard".into(),
                Alphabet::UrlSafe => "alphabet=url_safe".into(),
                Alphabet::Custom(custom) => {
                    format!("alphabet=custom:{}", hex_text(custom.symbols()))
                }
            },
            Self::Hex => String::new(),
        }
    }

    pub fn to_chain_step(&self) -> ChainStep {
        ChainStep {
            transform: self.name().into(),
            parameters: self.parameters(),
        }
    }

    /// Parses a reported step. Only the canonical parameter text of
    /// [`Step::parameters`] is accepted, so a parsed step reports back
    /// byte-identically.
    pub fn from_chain_step(step: &ChainStep) -> Result<Self, TransformError> {
        let text = step.parameters.as_str();
        let parsed = match step.transform.as_str() {
            "xor" => Self::Xor {
                key: key_param("xor", text)?,
            },
            "rc4" => Self::Rc4 {
                key: key_param("rc4", text)?,
            },
            "xor_rolling" => {
                let [seed, step] = fields("xor_rolling", text, ["seed", "step"])?;
                Self::XorRolling {
                    seed: hex_byte("xor_rolling", text, seed)?,
                    step: step
                        .parse()
                        .map_err(|_| bad("xor_rolling", text, "bad step"))?,
                }
            }
            "xor_chained" => {
                let [iv] = fields("xor_chained", text, ["iv"])?;
                Self::XorChained {
                    iv: hex_byte("xor_chained", text, iv)?,
                }
            }
            "add_sub" => {
                let [delta] = fields("add_sub", text, ["delta"])?;
                Self::AddSub {
                    delta: hex_byte("add_sub", text, delta)?,
                }
            }
            "rotate_byte" => {
                let [bits] = fields("rotate_byte", text, ["bits"])?;
                let bits = bits
                    .parse()
                    .map_err(|_| bad("rotate_byte", text, "bad bit count"))?;
                Self::RotateByte { bits }
            }
            "base64" => {
                let [alphabet] = fields("base64", text, ["alphabet"])?;
                let alphabet = match alphabet {
                    "standard" => Alphabet::Standard,
                    "url_safe" => Alphabet::UrlSafe,
                    other => {
                        let symbols = other
                            .strip_prefix("custom:")
                            .and_then(parse_hex_text)
                            .ok_or_else(|| bad("base64", text, "unknown alphabet"))?;
                        Alphabet::Custom(CustomAlphabet::new(&symbols)?)
                    }
                };
                Self::Base64 { alphabet }
            }
            "hex" if text.is_empty() => Self::Hex,
            "hex" => return Err(bad("hex", text, "takes no parameters")),
            other => return Err(TransformError::UnknownTransform(other.into())),
        };
        parsed.validate()?;
        if parsed.parameters() != text {
            return Err(bad(parsed.name(), text, "not in canonical form"));
        }
        Ok(parsed)
    }

    /// Checks the parameters without touching any input.
    pub fn validate(&self) -> Result<(), TransformError> {
        match self {
            Self::Xor { key } | Self::Rc4 { key } => {
                if key.is_empty() || key.len() > MAX_KEY_BYTES {
                    return Err(TransformError::KeyLength { size: key.len() });
                }
            }
            Self::RotateByte { bits } => {
                if !(1..=7).contains(bits) {
                    return Err(TransformError::Rotation { bits: *bits });
                }
            }
            Self::XorRolling { .. }
            | Self::XorChained { .. }
            | Self::AddSub { .. }
            | Self::Base64 { .. }
            | Self::Hex => {}
        }
        Ok(())
    }

    /// Applies this step to `input`.
    pub fn apply(&self, input: &[u8], limits: &Limits) -> Result<Vec<u8>, TransformError> {
        let mut output = Vec::new();
        self.apply_into(input, &mut output, limits)?;
        Ok(output)
    }

    /// Applies this step to `input`, replacing the contents of `output`
    /// (its allocation is reused). On error `output` is left empty.
    pub fn apply_into(
        &self,
        input: &[u8],
        output: &mut Vec<u8>,
        limits: &Limits,
    ) -> Result<(), TransformError> {
        output.clear();
        self.validate()?;
        if input.len() > limits.max_input {
            return Err(TransformError::InputLimit {
                size: input.len(),
                limit: limits.max_input,
            });
        }
        let bound = match self {
            Self::Base64 { .. } => input.len() / 4 * 3 + 2,
            Self::Hex => input.len() / 2,
            _ => input.len(),
        };
        let size = bound.min(input.len());
        if size > limits.max_output {
            return Err(TransformError::OutputLimit {
                size,
                limit: limits.max_output,
            });
        }
        output.reserve_exact(size);
        let result = match self {
            Self::Xor { key } => {
                output.extend(input.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
                Ok(())
            }
            Self::XorRolling { seed, step } => {
                let step = step.cast_unsigned();
                let mut key = *seed;
                output.extend(input.iter().map(|&b| {
                    let out = b ^ key;
                    key = key.wrapping_add(step);
                    out
                }));
                Ok(())
            }
            Self::XorChained { iv } => {
                let mut previous = *iv;
                output.extend(input.iter().map(|&b| {
                    let out = b ^ previous;
                    previous = b;
                    out
                }));
                Ok(())
            }
            Self::AddSub { delta } => {
                output.extend(input.iter().map(|b| b.wrapping_add(*delta)));
                Ok(())
            }
            Self::RotateByte { bits } => {
                output.extend(input.iter().map(|b| b.rotate_left(u32::from(*bits))));
                Ok(())
            }
            Self::Base64 { alphabet } => decode_base64(&alphabet.table(), input, output),
            Self::Hex => decode_hex(input, output),
            Self::Rc4 { key } => {
                rc4(key, input, output);
                Ok(())
            }
        };
        if result.is_err() {
            output.clear();
        }
        result
    }
}

/// An ordered list of at most [`MAX_CHAIN_STEPS`] steps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransformChain {
    steps: Vec<Step>,
}

impl TransformChain {
    pub fn new(steps: Vec<Step>) -> Result<Self, TransformError> {
        if steps.len() > MAX_CHAIN_STEPS {
            return Err(TransformError::TooManySteps {
                steps: steps.len(),
                limit: MAX_CHAIN_STEPS,
            });
        }
        for (index, step) in steps.iter().enumerate() {
            step.validate().map_err(|error| at_step(index, error))?;
        }
        Ok(Self { steps })
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// This chain with `step` appended.
    pub fn with(&self, step: Step) -> Result<Self, TransformError> {
        let mut steps = Vec::with_capacity(self.steps.len() + 1);
        steps.extend(self.steps.iter().cloned());
        steps.push(step);
        Self::new(steps)
    }

    pub fn apply(&self, input: &[u8], limits: &Limits) -> Result<Vec<u8>, TransformError> {
        apply(self, input, limits)
    }

    pub fn to_report(&self) -> Vec<ChainStep> {
        self.steps.iter().map(Step::to_chain_step).collect()
    }

    pub fn from_report(steps: &[ChainStep]) -> Result<Self, TransformError> {
        if steps.len() > MAX_CHAIN_STEPS {
            return Err(TransformError::TooManySteps {
                steps: steps.len(),
                limit: MAX_CHAIN_STEPS,
            });
        }
        let parsed = steps
            .iter()
            .enumerate()
            .map(|(index, step)| Step::from_chain_step(step).map_err(|e| at_step(index, e)))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(parsed)
    }
}

/// Applies `chain` to `input` under `limits`; the empty chain returns a copy
/// of the input. Errors name the failing step.
pub fn apply(
    chain: &TransformChain,
    input: &[u8],
    limits: &Limits,
) -> Result<Vec<u8>, TransformError> {
    let limit = limits.steps();
    if chain.len() > limit {
        return Err(TransformError::TooManySteps {
            steps: chain.len(),
            limit,
        });
    }
    let Some((first, rest)) = chain.steps.split_first() else {
        if input.len() > limits.max_input {
            return Err(TransformError::InputLimit {
                size: input.len(),
                limit: limits.max_input,
            });
        }
        return Ok(input.to_vec());
    };
    let mut current = first.apply(input, limits).map_err(|e| at_step(0, e))?;
    let mut next = Vec::new();
    for (index, step) in rest.iter().enumerate() {
        step.apply_into(&current, &mut next, limits)
            .map_err(|e| at_step(index + 1, e))?;
        std::mem::swap(&mut current, &mut next);
    }
    Ok(current)
}

fn at_step(index: usize, error: TransformError) -> TransformError {
    TransformError::Step {
        index,
        source: Box::new(error),
    }
}

fn decode_base64(
    table: &[u8; 256],
    input: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), TransformError> {
    let size = input.len();
    let pad = input.iter().rev().take_while(|&&b| b == PAD).count();
    let body = &input[..size - pad];
    if pad > 2 {
        return Err(TransformError::Padding { offset: body.len() });
    }
    if body.len() % 4 == 1 || (pad > 0 && !size.is_multiple_of(4)) {
        return Err(TransformError::Length {
            transform: "base64",
            size,
        });
    }
    let mut bits = 0u32;
    let mut held = 0u32;
    for (offset, &byte) in body.iter().enumerate() {
        let value = table[usize::from(byte)];
        if value == INVALID {
            if byte == PAD {
                return Err(TransformError::Padding { offset });
            }
            return Err(TransformError::Symbol {
                transform: "base64",
                offset,
                byte,
            });
        }
        bits = (bits << 6) | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            output.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // A final group of 2 or 3 symbols leaves 4 or 2 unused bits.
    if bits != 0 {
        return Err(TransformError::Padding {
            offset: body.len().saturating_sub(1),
        });
    }
    Ok(())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(input: &[u8], output: &mut Vec<u8>) -> Result<(), TransformError> {
    if !input.len().is_multiple_of(2) {
        return Err(TransformError::Length {
            transform: "hex",
            size: input.len(),
        });
    }
    for (index, pair) in input.as_chunks::<2>().0.iter().enumerate() {
        let digit = |at: usize| {
            hex_value(pair[at]).ok_or(TransformError::Symbol {
                transform: "hex",
                offset: index * 2 + at,
                byte: pair[at],
            })
        };
        output.push((digit(0)? << 4) | digit(1)?);
    }
    Ok(())
}

/// RC4 (key-scheduling algorithm and pseudo-random generation), from the
/// public description; known-answer vectors from RFC 6229 are in the tests.
fn rc4(key: &[u8], input: &[u8], output: &mut Vec<u8>) {
    let mut state = [0u8; 256];
    for (slot, value) in state.iter_mut().zip(0u8..=255) {
        *slot = value;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
        state.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    output.extend(input.iter().map(|&byte| {
        i = i.wrapping_add(1);
        j = j.wrapping_add(state[usize::from(i)]);
        state.swap(usize::from(i), usize::from(j));
        let k = state[usize::from(state[usize::from(i)].wrapping_add(state[usize::from(j)]))];
        byte ^ k
    }));
}

fn hex_text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Lowercase hex only (the canonical form).
fn parse_hex_text(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f').then(|| hex_value(b));
            Some((digit(pair[0])?? << 4) | digit(pair[1])??)
        })
        .collect()
}

fn bad(transform: &'static str, text: &str, reason: &'static str) -> TransformError {
    TransformError::Parameters {
        transform,
        text: text.into(),
        reason,
    }
}

/// Splits `name=value,...` into the values of exactly `names`, in order.
fn fields<'t, const N: usize>(
    transform: &'static str,
    text: &'t str,
    names: [&str; N],
) -> Result<[&'t str; N], TransformError> {
    let mut values = [""; N];
    let mut parts = text.split(',');
    for (slot, name) in values.iter_mut().zip(names) {
        let part = parts
            .next()
            .ok_or_else(|| bad(transform, text, "missing parameter"))?;
        *slot = part
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('='))
            .ok_or_else(|| bad(transform, text, "unexpected parameter"))?;
    }
    if parts.next().is_some() {
        return Err(bad(transform, text, "too many parameters"));
    }
    Ok(values)
}

fn key_param(transform: &'static str, text: &str) -> Result<Vec<u8>, TransformError> {
    let [key] = fields(transform, text, ["key"])?;
    if key.len() > MAX_KEY_BYTES * 2 {
        return Err(TransformError::KeyLength {
            size: key.len() / 2,
        });
    }
    parse_hex_text(key).ok_or_else(|| bad(transform, text, "key is not lowercase hex"))
}

fn hex_byte(transform: &'static str, text: &str, value: &str) -> Result<u8, TransformError> {
    match parse_hex_text(value).as_deref() {
        Some(&[byte]) => Ok(byte),
        _ => Err(bad(transform, text, "expected one lowercase hex byte")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic xorshift stream.
    fn random_bytes(size: usize, mut state: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(size + 8);
        while bytes.len() < size {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.extend_from_slice(&state.to_le_bytes());
        }
        bytes.truncate(size);
        bytes
    }

    fn from_hex(text: &str) -> Vec<u8> {
        let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Independent RFC 4648 encoder for round trips.
    fn encode_base64(alphabet: &[u8; 64], bytes: &[u8], padded: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            let symbols = chunk.len() + 1;
            for k in 0..4 {
                if k < symbols {
                    out.push(alphabet[((n >> (18 - 6 * k)) & 63) as usize]);
                } else if padded {
                    out.push(b'=');
                }
            }
        }
        out
    }

    fn encode_hex(bytes: &[u8], upper: bool) -> Vec<u8> {
        let text = bytes
            .iter()
            .map(|b| {
                if upper {
                    format!("{b:02X}")
                } else {
                    format!("{b:02x}")
                }
            })
            .collect::<String>();
        text.into_bytes()
    }

    fn step(step: Step, input: &[u8]) -> Result<Vec<u8>, TransformError> {
        step.apply(input, &Limits::DEFAULT)
    }

    #[test]
    fn rc4_known_answers() {
        // Widely published RC4 test vectors.
        assert_eq!(
            step(
                Step::Rc4 {
                    key: b"Key".to_vec()
                },
                b"Plaintext"
            )
            .unwrap(),
            from_hex("BBF316E8D940AF0AD3")
        );
        assert_eq!(
            step(
                Step::Rc4 {
                    key: b"Wiki".to_vec()
                },
                b"pedia"
            )
            .unwrap(),
            from_hex("1021BF0420")
        );
        assert_eq!(
            step(
                Step::Rc4 {
                    key: b"Secret".to_vec()
                },
                b"Attack at dawn"
            )
            .unwrap(),
            from_hex("45A01F645FC35B383552544B9BF5")
        );
        // RFC 6229 §2, 40-bit key 0x0102030405, keystream offsets 0 and 16.
        let keystream = step(
            Step::Rc4 {
                key: vec![1, 2, 3, 4, 5],
            },
            &[0; 32],
        )
        .unwrap();
        assert_eq!(
            keystream,
            from_hex("b2396305f03dc027ccc3524a0a1118a8 6982944f18fc82d589c403a47a0d0919")
        );
    }

    #[test]
    fn base64_rfc4648_vectors() {
        // RFC 4648 §10.
        let vectors: [(&[u8], &[u8]); 7] = [
            (b"", b""),
            (b"Zg==", b"f"),
            (b"Zm8=", b"fo"),
            (b"Zm9v", b"foo"),
            (b"Zm9vYg==", b"foob"),
            (b"Zm9vYmE=", b"fooba"),
            (b"Zm9vYmFy", b"foobar"),
        ];
        for (encoded, plain) in vectors {
            let alphabet = Alphabet::Standard;
            assert_eq!(step(Step::Base64 { alphabet }, encoded).unwrap(), plain);
        }
        // Unpadded final groups.
        assert_eq!(
            step(
                Step::Base64 {
                    alphabet: Alphabet::Standard
                },
                b"Zm8"
            )
            .unwrap(),
            b"fo"
        );
        // RFC 4648 §16 test vectors for hex.
        assert_eq!(step(Step::Hex, b"666F6F626172").unwrap(), b"foobar");
        assert_eq!(step(Step::Hex, b"666f6f").unwrap(), b"foo");
    }

    #[test]
    fn bad_base64_is_refused() {
        let decode = |text: &[u8]| {
            step(
                Step::Base64 {
                    alphabet: Alphabet::Standard,
                },
                text,
            )
        };
        let length = |size| TransformError::Length {
            transform: "base64",
            size,
        };
        // Length: one symbol left over, padding on a non-multiple of four.
        assert_eq!(decode(b"Zm9vY"), Err(length(5)));
        assert_eq!(decode(b"Z"), Err(length(1)));
        assert_eq!(decode(b"Zg="), Err(length(3)));
        assert_eq!(decode(b"Zm9=="), Err(length(5)));
        // Padding: too much, misplaced, wrong amount, nonzero trailing bits.
        assert_eq!(decode(b"Z==="), Err(TransformError::Padding { offset: 1 }));
        assert_eq!(
            decode(b"Zg==Zg=="),
            Err(TransformError::Padding { offset: 2 })
        );
        assert_eq!(decode(b"Zm=v"), Err(TransformError::Padding { offset: 2 }));
        assert_eq!(decode(b"Zm9v="), Err(length(5)));
        assert_eq!(
            decode(b"Zm9vY==="),
            Err(TransformError::Padding { offset: 5 })
        );
        assert_eq!(decode(b"Zh=="), Err(TransformError::Padding { offset: 1 }));
        assert_eq!(decode(b"Zm9="), Err(TransformError::Padding { offset: 2 }));
        // Alphabet: whitespace, URL-safe symbols in the standard alphabet.
        assert_eq!(
            decode(b"Zm9v YmF"),
            Err(TransformError::Symbol {
                transform: "base64",
                offset: 4,
                byte: b' '
            })
        );
        assert_eq!(
            decode(b"Zm-_"),
            Err(TransformError::Symbol {
                transform: "base64",
                offset: 2,
                byte: b'-'
            })
        );
        let url = |text: &[u8]| {
            step(
                Step::Base64 {
                    alphabet: Alphabet::UrlSafe,
                },
                text,
            )
        };
        assert_eq!(url(b"-_-_").unwrap(), vec![0xfb, 0xff, 0xbf]);
        assert!(matches!(url(b"+/+/"), Err(TransformError::Symbol { .. })));
    }

    #[test]
    fn bad_hex_is_refused() {
        assert_eq!(
            step(Step::Hex, b"abc"),
            Err(TransformError::Length {
                transform: "hex",
                size: 3
            })
        );
        assert_eq!(
            step(Step::Hex, b"0g"),
            Err(TransformError::Symbol {
                transform: "hex",
                offset: 1,
                byte: b'g'
            })
        );
        assert_eq!(
            step(Step::Hex, b"12 4"),
            Err(TransformError::Symbol {
                transform: "hex",
                offset: 2,
                byte: b' '
            })
        );
    }

    #[test]
    fn custom_alphabets_are_validated_and_used() {
        let mut symbols = *BASE64_STANDARD;
        symbols.reverse();
        let custom = CustomAlphabet::new(&symbols).unwrap();
        let plain = b"custom alphabet text";
        let encoded = encode_base64(&symbols, plain, true);
        let alphabet = Alphabet::Custom(custom);
        assert_eq!(step(Step::Base64 { alphabet }, &encoded).unwrap(), plain);
        // The same symbols under the standard alphabet decode to other bytes.
        let standard = step(
            Step::Base64 {
                alphabet: Alphabet::Standard,
            },
            &encoded,
        );
        assert_ne!(standard.ok().as_deref(), Some(&plain[..]));

        let alphabet_error = |symbols: &[u8]| CustomAlphabet::new(symbols).unwrap_err();
        assert!(matches!(
            alphabet_error(&symbols[..63]),
            TransformError::Alphabet(_)
        ));
        let mut duplicate = symbols;
        duplicate[5] = duplicate[6];
        assert!(matches!(
            alphabet_error(&duplicate),
            TransformError::Alphabet(_)
        ));
        let mut padded = symbols;
        padded[0] = b'=';
        assert!(matches!(
            alphabet_error(&padded),
            TransformError::Alphabet(_)
        ));
        let mut control = symbols;
        control[0] = b'\n';
        assert!(matches!(
            alphabet_error(&control),
            TransformError::Alphabet(_)
        ));
        let mut space = symbols;
        space[0] = b' ';
        assert!(matches!(
            alphabet_error(&space),
            TransformError::Alphabet(_)
        ));
    }

    /// Independent encoders for every searched transform; `apply` must
    /// invert each one for seeded keys and plaintexts.
    #[test]
    fn seeded_round_trips() {
        let mut state = 0x5eed_0000_0000_0001u64;
        for round in 0..64u64 {
            let params = random_bytes(8, state ^ round.wrapping_mul(0x9e37_79b9));
            state = state.rotate_left(7) ^ round;
            let size = 1 + usize::from(params[0]) * 3;
            let plain = random_bytes(
                size,
                u64::from_le_bytes(params[..8].try_into().unwrap()) | 1,
            );

            // xor, repeating key.
            let key_len = 1 + usize::from(params[1] % 16);
            let key = random_bytes(key_len, u64::from(params[2]) + 7);
            let cipher: Vec<u8> = plain
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % key_len])
                .collect();
            assert_eq!(step(Step::Xor { key }, &cipher).unwrap(), plain);

            // xor_rolling: key_i = seed + i * step.
            let (seed, delta) = (params[3], params[4].cast_signed());
            let cipher: Vec<u8> = plain
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ seed.wrapping_add((i as u8).wrapping_mul(delta.cast_unsigned())))
                .collect();
            assert_eq!(
                step(Step::XorRolling { seed, step: delta }, &cipher).unwrap(),
                plain
            );

            // xor_chained: c[i] = p[i] ^ c[i - 1], c[-1] = iv.
            let iv = params[5];
            let mut previous = iv;
            let cipher: Vec<u8> = plain
                .iter()
                .map(|b| {
                    previous ^= b;
                    previous
                })
                .collect();
            assert_eq!(step(Step::XorChained { iv }, &cipher).unwrap(), plain);

            // add_sub: the encoder subtracted delta.
            let delta = params[6];
            let cipher: Vec<u8> = plain.iter().map(|b| b.wrapping_sub(delta)).collect();
            assert_eq!(step(Step::AddSub { delta }, &cipher).unwrap(), plain);

            // rotate_byte: the encoder rotated right.
            let bits = 1 + params[7] % 7;
            let cipher: Vec<u8> = plain
                .iter()
                .map(|b| b.rotate_right(u32::from(bits)))
                .collect();
            assert_eq!(step(Step::RotateByte { bits }, &cipher).unwrap(), plain);

            // base64 and hex, padded and unpadded, both cases.
            for (alphabet, padded) in [
                (Alphabet::Standard, true),
                (Alphabet::Standard, false),
                (Alphabet::UrlSafe, false),
            ] {
                let encoded = encode_base64(alphabet.symbols(), &plain, padded);
                assert_eq!(step(Step::Base64 { alphabet }, &encoded).unwrap(), plain);
            }
            let upper = round % 2 == 0;
            assert_eq!(step(Step::Hex, &encode_hex(&plain, upper)).unwrap(), plain);

            // rc4 is its own inverse.
            let key = random_bytes(1 + usize::from(params[1]), u64::from(params[3]) + 1);
            let cipher = step(Step::Rc4 { key: key.clone() }, &plain).unwrap();
            if plain.len() > 8 {
                assert_ne!(cipher, plain);
            }
            assert_eq!(step(Step::Rc4 { key }, &cipher).unwrap(), plain);
        }
    }

    #[test]
    fn chains_compose_in_order_and_report_round_trip() {
        let plain = b"GET /gate.php?id=42 HTTP/1.1";
        let xored: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let b64 = encode_base64(BASE64_STANDARD, &xored, true);
        let hexed = encode_hex(&b64, false);
        let chain = TransformChain::new(vec![
            Step::Hex,
            Step::Base64 {
                alphabet: Alphabet::Standard,
            },
            Step::Xor { key: vec![0x5a] },
        ])
        .unwrap();
        assert_eq!(apply(&chain, &hexed, &Limits::DEFAULT).unwrap(), plain);
        // The wrong order fails at the step that cannot read its input.
        let reversed = TransformChain::new(chain.steps().iter().rev().cloned().collect()).unwrap();
        assert!(matches!(
            apply(&reversed, &hexed, &Limits::DEFAULT),
            Err(TransformError::Step { index: 1, .. })
        ));
        assert_eq!(
            TransformChain::default()
                .apply(plain, &Limits::DEFAULT)
                .unwrap(),
            plain
        );

        let mut custom = *BASE64_URL_SAFE;
        custom.swap(0, 63);
        let every = TransformChain::new(vec![
            Step::Xor {
                key: vec![0x00, 0xab],
            },
            Step::XorRolling {
                seed: 0x10,
                step: -3,
            },
            Step::XorChained { iv: 0x7f },
            Step::AddSub { delta: 0xf3 },
            Step::RotateByte { bits: 5 },
            Step::Base64 {
                alphabet: Alphabet::Custom(CustomAlphabet::new(&custom).unwrap()),
            },
            Step::Hex,
            Step::Rc4 {
                key: b"k3y".to_vec(),
            },
        ])
        .unwrap();
        let report = every.to_report();
        let names: Vec<&str> = report.iter().map(|s| s.transform.as_str()).collect();
        assert_eq!(
            names,
            [
                "xor",
                "xor_rolling",
                "xor_chained",
                "add_sub",
                "rotate_byte",
                "base64",
                "hex",
                "rc4"
            ]
        );
        assert_eq!(report[0].parameters, "key=00ab");
        assert_eq!(report[1].parameters, "seed=10,step=-3");
        assert_eq!(report[2].parameters, "iv=7f");
        assert_eq!(report[3].parameters, "delta=f3");
        assert_eq!(report[4].parameters, "bits=5");
        assert!(report[5].parameters.starts_with("alphabet=custom:5f42"));
        assert_eq!(report[6].parameters, "");
        assert_eq!(report[7].parameters, "key=6b3379");
        assert_eq!(TransformChain::from_report(&report).unwrap(), every);
        let json = serde_json::to_string(&report).unwrap();
        let back: Vec<ChainStep> = serde_json::from_str(&json).unwrap();
        assert_eq!(TransformChain::from_report(&back).unwrap(), every);
    }

    #[test]
    fn reported_steps_parse_strictly() {
        let parse = |transform: &str, parameters: &str| {
            Step::from_chain_step(&ChainStep {
                transform: transform.into(),
                parameters: parameters.into(),
            })
        };
        assert_eq!(
            parse("xor", "key=5a").unwrap(),
            Step::Xor { key: vec![0x5a] }
        );
        assert_eq!(parse("hex", "").unwrap(), Step::Hex);
        for (transform, parameters) in [
            ("xor", "key=5A"),
            ("xor", "key="),
            ("xor", "key=5"),
            ("xor", "kee=5a"),
            ("xor", "key=5a,key=5a"),
            ("xor", ""),
            ("xor_rolling", "step=1,seed=00"),
            ("xor_rolling", "seed=00,step=+1"),
            ("xor_rolling", "seed=00,step=128"),
            ("add_sub", "delta=100"),
            ("rotate_byte", "bits=0"),
            ("rotate_byte", "bits=8"),
            ("rotate_byte", "bits=03"),
            ("base64", "alphabet=Standard"),
            ("base64", "alphabet=custom:41"),
            ("hex", "x=1"),
            ("aes", ""),
        ] {
            assert!(
                parse(transform, parameters).is_err(),
                "{transform} {parameters}"
            );
        }
        assert_eq!(
            parse("aes", ""),
            Err(TransformError::UnknownTransform("aes".into()))
        );
        let long_key = format!("key={}", "ab".repeat(MAX_KEY_BYTES + 1));
        assert_eq!(
            parse("rc4", &long_key),
            Err(TransformError::KeyLength {
                size: MAX_KEY_BYTES + 1
            })
        );
    }

    #[test]
    fn limits_and_parameters_are_enforced() {
        let tight = Limits {
            max_input: 16,
            max_output: 8,
            max_steps: 2,
        };
        let xor = Step::Xor { key: vec![1] };
        assert_eq!(xor.apply(&[0; 8], &tight).unwrap(), vec![1; 8]);
        assert_eq!(
            xor.apply(&[0; 9], &tight),
            Err(TransformError::OutputLimit { size: 9, limit: 8 })
        );
        assert_eq!(
            xor.apply(&[0; 17], &tight),
            Err(TransformError::InputLimit {
                size: 17,
                limit: 16
            })
        );
        // Hex halves its input, so 16 input bytes fit an 8-byte output.
        assert_eq!(Step::Hex.apply(&[b'4'; 16], &tight).unwrap(), vec![0x44; 8]);
        let three = TransformChain::new(vec![xor.clone(), xor.clone(), xor.clone()]).unwrap();
        assert_eq!(
            three.apply(b"abc", &tight),
            Err(TransformError::TooManySteps { steps: 3, limit: 2 })
        );
        // max_steps never exceeds the hard limit.
        let lax = Limits {
            max_steps: 100,
            ..Limits::DEFAULT
        };
        assert_eq!(lax.steps(), MAX_CHAIN_STEPS);
        assert!(matches!(
            TransformChain::new(vec![xor.clone(); MAX_CHAIN_STEPS + 1]),
            Err(TransformError::TooManySteps { steps: 9, limit: 8 })
        ));
        let eight = TransformChain::new(vec![xor.clone(); MAX_CHAIN_STEPS]).unwrap();
        assert_eq!(eight.apply(b"ab", &lax).unwrap(), b"ab");
        assert!(eight.with(xor.clone()).is_err());

        assert_eq!(
            step(Step::Xor { key: vec![] }, b"x"),
            Err(TransformError::KeyLength { size: 0 })
        );
        assert_eq!(
            step(
                Step::Rc4 {
                    key: vec![0; MAX_KEY_BYTES + 1]
                },
                b"x"
            ),
            Err(TransformError::KeyLength {
                size: MAX_KEY_BYTES + 1
            })
        );
        assert!(
            step(
                Step::Rc4 {
                    key: vec![7; MAX_KEY_BYTES]
                },
                b"x"
            )
            .is_ok()
        );
        assert_eq!(
            step(Step::RotateByte { bits: 0 }, b"x"),
            Err(TransformError::Rotation { bits: 0 })
        );
        assert_eq!(
            step(Step::RotateByte { bits: 8 }, b"x"),
            Err(TransformError::Rotation { bits: 8 })
        );
        assert!(matches!(
            TransformChain::new(vec![Step::Hex, Step::RotateByte { bits: 9 }]),
            Err(TransformError::Step { index: 1, .. })
        ));
    }

    #[test]
    fn mutations_never_panic_and_never_mutate_input() {
        let mut custom = *BASE64_STANDARD;
        custom.rotate_left(11);
        let steps = [
            Step::Xor {
                key: vec![0x13, 0x37],
            },
            Step::XorRolling { seed: 9, step: 3 },
            Step::XorChained { iv: 0x42 },
            Step::AddSub { delta: 0x80 },
            Step::RotateByte { bits: 3 },
            Step::Base64 {
                alphabet: Alphabet::Standard,
            },
            Step::Base64 {
                alphabet: Alphabet::UrlSafe,
            },
            Step::Base64 {
                alphabet: Alphabet::Custom(CustomAlphabet::new(&custom).unwrap()),
            },
            Step::Hex,
            Step::Rc4 {
                key: b"mutation".to_vec(),
            },
        ];
        let mut seed = encode_base64(BASE64_STANDARD, b"seed text for mutation tests", true);
        seed.extend(encode_hex(b"hex part", false));
        seed.extend(b"==");
        let limits = Limits {
            max_input: 96,
            max_output: 64,
            max_steps: 8,
        };
        let mut state = 0x0123_4567_89ab_cdefu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (mut ok, mut failed) = (0u32, 0u32);
        for _ in 0..4_096 {
            let mut input = seed.clone();
            for _ in 0..1 + next() % 4 {
                let r = next();
                let at = (r as usize) % (input.len() + 1);
                match r >> 60 {
                    0..=7 if !input.is_empty() => {
                        let i = at.min(input.len() - 1);
                        input[i] = (r >> 32) as u8;
                    }
                    8..=11 => input.insert(at, (r >> 40) as u8),
                    12..=13 if !input.is_empty() => {
                        input.remove(at.min(input.len() - 1));
                    }
                    _ => input.truncate(at),
                }
            }
            let before = input.clone();
            for step in &steps {
                match step.apply(&input, &limits) {
                    Ok(output) => {
                        ok += 1;
                        assert!(output.len() <= limits.max_output);
                    }
                    Err(_) => failed += 1,
                }
            }
            let chain = TransformChain::new(vec![steps[5].clone(), steps[0].clone()]).unwrap();
            let _ = chain.apply(&input, &limits);
            assert_eq!(input, before);
        }
        assert!(ok > 4_096 && failed > 4_096, "ok {ok} failed {failed}");
    }
}
