//! Table-driven bytecode decoder for described ISAs (T12 section 4.2).
//!
//! A [`Decoder`] is built from a [`VmDescription`], which it validates, and
//! turns bytes into listing [`Record`]s (offset, length, bytes, mnemonic,
//! operand text, and decoded operand values) plus typed [`Diagnostic`]s. On
//! the built-in ALVM v1 description it lists exactly what
//! [`crate::fixture_vm`] lists: the same mnemonics and operand text, and the
//! same `UnsupportedOpcode` and `InvalidOperands` findings at the same
//! offsets. A record that does not decode is listed as
//! [`UNKNOWN_MNEMONIC`] with its opcode in hex, as the fixture lists it.
//! Edge checks (`UnresolvedEdge`) and IR lifting from semantics templates are
//! T12-M1.
//!
//! Bytecode is attacker-controlled. Every read is bounds-checked against the
//! input, decoding is a single linear pass, every record advances by at least
//! one byte, and the record count is capped by [`DecodeLimits`] (and by the
//! container's `max_records`). Each stop is reported as a [`StopReason`].

use super::description::{
    DescriptionError, FormatSegment, Framing, Opcode, OperandKind, UNKNOWN_MNEMONIC, VmDescription,
    compile_format,
};
use crate::cancellation::{Cancellation, Cancelled};
use serde::Serialize;
use std::fmt;

/// Default record budget for one decode.
pub const DEFAULT_MAX_RECORDS: u32 = 8_192;
/// Hard record cap; larger requested budgets are clamped to it.
pub const HARD_MAX_RECORDS: u32 = 32_768;
/// Records decoded between cancellation checks.
const CANCEL_INTERVAL: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DecodeLimits {
    pub max_records: u32,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl DecodeLimits {
    fn effective(self) -> u32 {
        self.max_records.min(HARD_MAX_RECORDS)
    }
}

/// One listed record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Record {
    /// Offset from the start of the bytecode (after any container header).
    pub offset: u32,
    pub length: u32,
    pub bytes: Vec<u8>,
    /// The extracted opcode, after its transforms.
    pub opcode: u32,
    /// Index of the opcode-map entry, for a record that decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<u32>,
    pub mnemonic: String,
    /// Operand text, rendered through the entry's format.
    pub operands: String,
    /// Decoded value of every operand field, in the entry's order; empty for a
    /// record that did not decode.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    UnsupportedOpcode {
        offset: u32,
        opcode: u32,
    },
    /// `operand` names the first operand field that failed its check.
    InvalidOperands {
        offset: u32,
        opcode: u32,
        operand: String,
    },
    TruncatedRecord {
        offset: u32,
        needed: u32,
        available: u32,
    },
    BudgetExhausted {
        offset: u32,
        limit: u32,
    },
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedOpcode { offset, opcode } => write!(
                f,
                "Unsupported bytecode opcode {opcode:#04x} at offset {offset:#x}."
            ),
            Self::InvalidOperands {
                offset,
                opcode,
                operand,
            } => write!(
                f,
                "Invalid operand `{operand}` for bytecode opcode {opcode:#04x} at offset {offset:#x}."
            ),
            Self::TruncatedRecord {
                offset,
                needed,
                available,
            } => write!(
                f,
                "Bytecode record at offset {offset:#x} needs {needed} bytes; {available} remain."
            ),
            Self::BudgetExhausted { offset, limit } => write!(
                f,
                "Bytecode decoding stopped at offset {offset:#x} after {limit} records."
            ),
        }
    }
}

/// Why a decode ended before the end of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The last record runs past the end of the input.
    Truncated,
    /// Variable framing met an unknown opcode, whose length is unknown.
    UnknownLength,
    /// The record budget ran out.
    Budget,
}

/// The result of a linear decode.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Listing {
    pub records: Vec<Record>,
    pub diagnostics: Vec<Diagnostic>,
    /// `None` when every input byte was decoded.
    pub stop_reason: Option<StopReason>,
    /// Bytes covered by `records`, from offset zero.
    pub decoded_bytes: u32,
}

/// The result of decoding one record. A step always carries a record, a stop,
/// or both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub record: Option<Record>,
    pub diagnostic: Option<Diagnostic>,
    pub stop: Option<StopReason>,
}

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("the bytecode does not start with the description's container header")]
    Header,
    #[error("the container must hold 1 to {max_records} complete records")]
    Size { max_records: u32 },
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

/// A decoder over one validated description.
pub struct Decoder<'a> {
    description: &'a VmDescription,
    /// Opcode value to entry index plus one; zero for an unmapped opcode.
    lookup: Vec<u32>,
    formats: Vec<Vec<FormatSegment>>,
    fixed_length: Option<u32>,
    /// Bytes needed to read the opcode field.
    opcode_end: u32,
    /// Hex digits used to show an opcode that did not decode.
    opcode_digits: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(description: &'a VmDescription) -> Result<Self, DescriptionError> {
        description.validate()?;
        let isa = &description.isa;
        let bits = isa.opcode.bit_width();
        // Validation bounds the opcode field to 16 bits and every value to it.
        let mut lookup = vec![0u32; 1usize << bits];
        for (index, opcode) in (1u32..).zip(&isa.opcodes) {
            if let Some(slot) = lookup.get_mut(opcode.value as usize) {
                *slot = index;
            }
        }
        let formats = isa
            .opcodes
            .iter()
            .map(|opcode| compile_format(&opcode.format, &opcode.operands).unwrap_or_default())
            .collect();
        Ok(Self {
            description,
            lookup,
            formats,
            fixed_length: match isa.framing {
                Framing::Fixed { length } => Some(length),
                Framing::Variable { .. } => None,
            },
            opcode_end: isa.opcode.end(),
            opcode_digits: bits.div_ceil(8) as usize * 2,
        })
    }

    pub fn description(&self) -> &'a VmDescription {
        self.description
    }

    fn unknown(&self, offset: u32, bytes: &[u8], opcode: u32) -> Record {
        Record {
            offset,
            length: bytes.len() as u32,
            bytes: bytes.to_vec(),
            opcode,
            entry: None,
            mnemonic: UNKNOWN_MNEMONIC.to_owned(),
            operands: format!("{opcode:#0width$x}", width = self.opcode_digits + 2),
            values: Vec::new(),
        }
    }

    fn truncated(offset: u32, needed: u32, available: usize) -> Step {
        Step {
            record: None,
            diagnostic: Some(Diagnostic::TruncatedRecord {
                offset,
                needed,
                available: u32::try_from(available).unwrap_or(u32::MAX),
            }),
            stop: Some(StopReason::Truncated),
        }
    }

    /// Decodes the record at `offset` of `code`.
    pub fn decode_at(&self, code: &[u8], offset: u32) -> Step {
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|start| code.get(start..))
            .unwrap_or(&[]);
        let needed = self.fixed_length.unwrap_or(self.opcode_end);
        if rest.len() < needed as usize {
            return Self::truncated(offset, needed, rest.len());
        }
        let isa = &self.description.isa;
        // The opcode field fits every record, so this read is in bounds.
        let opcode = isa.opcode.extract(rest).unwrap_or(0) as u32;
        let entry = self
            .lookup
            .get(opcode as usize)
            .and_then(|index| index.checked_sub(1));
        let found = entry.and_then(|index| {
            isa.opcodes
                .get(index as usize)
                .map(|definition| (index, definition))
        });
        let Some((index, definition)) = found else {
            let record = self.unknown(offset, &rest[..needed as usize], opcode);
            return Step {
                record: Some(record),
                diagnostic: Some(Diagnostic::UnsupportedOpcode { offset, opcode }),
                stop: self
                    .fixed_length
                    .is_none()
                    .then_some(StopReason::UnknownLength),
            };
        };
        let length = self
            .fixed_length
            .or(definition.length)
            .unwrap_or(self.opcode_end);
        let Some(bytes) = rest.get(..length as usize) else {
            return Self::truncated(offset, length, rest.len());
        };
        match self.operands(index as usize, definition, bytes) {
            Ok((values, text)) => Step {
                record: Some(Record {
                    offset,
                    length,
                    bytes: bytes.to_vec(),
                    opcode,
                    entry: Some(index),
                    mnemonic: definition.mnemonic.clone(),
                    operands: text,
                    values,
                }),
                diagnostic: None,
                stop: None,
            },
            Err(operand) => Step {
                record: Some(self.unknown(offset, bytes, opcode)),
                diagnostic: Some(Diagnostic::InvalidOperands {
                    offset,
                    opcode,
                    operand,
                }),
                stop: None,
            },
        }
    }

    /// Extracts and checks every operand, then renders the format. The error
    /// is the name of the first operand that failed its check.
    fn operands(
        &self,
        index: usize,
        definition: &Opcode,
        bytes: &[u8],
    ) -> Result<(Vec<u64>, String), String> {
        let state = &self.description.state;
        let mut values = Vec::with_capacity(definition.operands.len());
        for operand in &definition.operands {
            let value = operand.field.extract(bytes);
            let valid = value.is_some_and(|value| match operand.kind {
                OperandKind::Register => value < state.registers.len() as u64,
                OperandKind::Slot => state
                    .slots
                    .as_ref()
                    .is_some_and(|slots| value < u64::from(slots.count)),
                OperandKind::Reserved => operand.value == Some(value),
                OperandKind::Immediate | OperandKind::Target => true,
            });
            match value {
                Some(value) if valid => values.push(value),
                _ => return Err(operand.name.clone()),
            }
        }
        let mut text = String::new();
        for segment in self.formats.get(index).into_iter().flatten() {
            match *segment {
                FormatSegment::Text(ref literal) => text.push_str(literal),
                FormatSegment::Operand(operand) => {
                    let (Some(field), Some(&value)) =
                        (definition.operands.get(operand), values.get(operand))
                    else {
                        continue;
                    };
                    self.render(field.kind, value, &mut text);
                }
            }
        }
        Ok((values, text))
    }

    fn render(&self, kind: OperandKind, value: u64, text: &mut String) {
        use std::fmt::Write;
        let state = &self.description.state;
        match kind {
            OperandKind::Register => {
                if let Some(register) = usize::try_from(value)
                    .ok()
                    .and_then(|index| state.registers.get(index))
                {
                    text.push_str(&register.name);
                }
            }
            OperandKind::Slot => {
                if let Some(slots) = &state.slots {
                    let _ = write!(text, "{}[{value}]", slots.name);
                }
            }
            OperandKind::Immediate | OperandKind::Target | OperandKind::Reserved => {
                let _ = write!(text, "{value:#x}");
            }
        }
    }

    /// Decodes `code` linearly from offset zero.
    pub fn decode(
        &self,
        code: &[u8],
        limits: DecodeLimits,
        cancel: Cancellation<'_>,
    ) -> Result<Listing, Cancelled> {
        cancel.check()?;
        let limit = limits.effective();
        let mut listing = Listing::default();
        let mut offset = 0usize;
        while offset < code.len() {
            let Ok(at) = u32::try_from(offset) else {
                listing.stop_reason = Some(StopReason::Budget);
                break;
            };
            if listing.records.len() >= limit as usize {
                listing
                    .diagnostics
                    .push(Diagnostic::BudgetExhausted { offset: at, limit });
                listing.stop_reason = Some(StopReason::Budget);
                break;
            }
            if listing.records.len() % CANCEL_INTERVAL == CANCEL_INTERVAL - 1 {
                cancel.check()?;
            }
            let step = self.decode_at(code, at);
            if let Some(diagnostic) = step.diagnostic {
                listing.diagnostics.push(diagnostic);
            }
            let advanced = match step.record {
                Some(record) => {
                    let length = record.length as usize;
                    listing.records.push(record);
                    length
                }
                None => 0,
            };
            if step.stop.is_some() || advanced == 0 {
                listing.stop_reason = step.stop.or(Some(StopReason::Truncated));
                break;
            }
            offset += advanced;
        }
        listing.decoded_bytes = listing
            .records
            .iter()
            .map(|record| record.length)
            .fold(0u32, u32::saturating_add);
        Ok(listing)
    }

    /// Strips and checks the description's container, then decodes. A
    /// description without a container decodes the whole input.
    pub fn decode_container(
        &self,
        bytes: &[u8],
        limits: DecodeLimits,
        cancel: Cancellation<'_>,
    ) -> Result<Listing, DecodeError> {
        let (header, max_records) = match &self.description.isa.container {
            Some(container) => (container.header.as_slice(), container.max_records),
            None => (&[][..], HARD_MAX_RECORDS),
        };
        let code = bytes.strip_prefix(header).ok_or(DecodeError::Header)?;
        let size = DecodeError::Size { max_records };
        if code.is_empty() {
            return Err(size);
        }
        if let Some(length) = self.fixed_length {
            let length = length as usize;
            if !code.len().is_multiple_of(length) || code.len() / length > max_records as usize {
                return Err(size);
            }
        }
        let budget = DecodeLimits {
            max_records: limits.max_records.min(max_records),
        };
        let listing = self.decode(code, budget, cancel)?;
        let container_full =
            listing.stop_reason == Some(StopReason::Budget) && budget.effective() >= max_records;
        if self.fixed_length.is_none()
            && (listing.stop_reason == Some(StopReason::Truncated) || container_full)
        {
            return Err(size);
        }
        Ok(listing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devirt::description::{
        Endian, ErrorKind, FieldLayout, Isa, Operand, Origin, OriginKind, RegisterBinding, State,
        Transform, TransformOp,
    };
    use crate::fixture_vm::{self, Program};
    use crate::ir::{self, Gpr, Location, Operation, RegisterPart};
    use crate::test_mutations as mutations;

    const NEVER: Cancellation<'static> = Cancellation::NEVER;

    fn header() -> Vec<u8> {
        fixture_vm::reference_fixture()[..8].to_vec()
    }

    fn container(records: &[[u8; 4]]) -> Vec<u8> {
        let mut bytes = header();
        bytes.extend(records.iter().flatten());
        bytes
    }

    /// The findings both decoders report, as (class, offset, opcode).
    type Finding = (&'static str, u32, u32);

    fn fixture_findings(evidence: &fixture_vm::Evidence) -> Vec<Finding> {
        evidence
            .diagnostics
            .iter()
            .filter_map(|diagnostic| match *diagnostic {
                fixture_vm::Diagnostic::UnsupportedOpcode { offset, opcode } => {
                    Some(("unsupported", offset, u32::from(opcode)))
                }
                fixture_vm::Diagnostic::InvalidOperands { offset, opcode } => {
                    Some(("invalid", offset, u32::from(opcode)))
                }
                // A whole-program edge check, compared in T12-M1.
                fixture_vm::Diagnostic::UnresolvedEdge { .. } => None,
            })
            .collect()
    }

    fn findings(listing: &Listing) -> Vec<Finding> {
        listing
            .diagnostics
            .iter()
            .map(|diagnostic| match *diagnostic {
                Diagnostic::UnsupportedOpcode { offset, opcode } => ("unsupported", offset, opcode),
                Diagnostic::InvalidOperands { offset, opcode, .. } => ("invalid", offset, opcode),
                ref other => panic!("unexpected diagnostic {other:?}"),
            })
            .collect()
    }

    fn assert_same_listing(evidence: &fixture_vm::Evidence, listing: &Listing, label: &str) {
        assert_eq!(
            listing.records.len(),
            evidence.instructions.len(),
            "{label}"
        );
        for (record, expected) in listing.records.iter().zip(&evidence.instructions) {
            assert_eq!(
                (
                    record.offset,
                    record.bytes.as_slice(),
                    record.mnemonic.as_str(),
                    record.operands.as_str()
                ),
                (
                    expected.offset,
                    &expected.bytes[..],
                    expected.mnemonic,
                    expected.operands.as_str()
                ),
                "{label}"
            );
            assert_eq!(record.length, 4, "{label}");
        }
        assert_eq!(findings(listing), fixture_findings(evidence), "{label}");
        assert_eq!(listing.stop_reason, None, "{label}");
        assert_eq!(
            listing.decoded_bytes as usize,
            4 * evidence.instructions.len(),
            "{label}"
        );
    }

    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Operand bytes biased toward the register and slot range and zero, so
    /// both valid and invalid encodings of every opcode occur.
    fn triple(case: usize, state: &mut u64) -> [u8; 3] {
        const EDGES: [[u8; 3]; 8] = [
            [0, 0, 0],
            [3, 3, 0],
            [4, 0, 0],
            [0, 4, 0],
            [0, 0, 1],
            [1, 2, 0],
            [0, 0xff, 0xff],
            [0xff, 0xff, 0xff],
        ];
        if let Some(&edge) = EDGES.get(case) {
            return edge;
        }
        std::array::from_fn(|_| {
            let bits = next(state);
            match bits % 4 {
                0 => (bits >> 8) as u8 % 5,
                1 => 0,
                2 => (bits >> 16) as u8,
                _ => [0, 3, 4, 0xff][(bits >> 24) as usize % 4],
            }
        })
    }

    #[test]
    fn every_opcode_byte_and_64_operand_triples_match_fixture_vm() {
        let description = VmDescription::alvm_v1();
        let decoder = Decoder::new(&description).unwrap();
        assert_eq!(
            description.isa.container.as_ref().unwrap().header,
            header(),
            "the built-in header is the fixture's"
        );
        let mut state = 0x5eed_0f12_u64;
        let mut totals = [0usize; 3];
        for opcode in 0..=u8::MAX {
            let mut classes = [0usize; 3];
            for case in 0..64 {
                let [a, b, c] = triple(case, &mut state);
                let bytes = container(&[[opcode, a, b, c]]);
                let label = format!("record {:02x?}", [opcode, a, b, c]);
                let program = Program::parse(&bytes).expect(&label);
                let evidence = program.analyze(NEVER).expect(&label).evidence;
                let listing = decoder
                    .decode_container(&bytes, DecodeLimits::default(), NEVER)
                    .expect(&label);
                assert_same_listing(&evidence, &listing, &label);
                let record = &listing.records[0];
                let class = match findings(&listing).first() {
                    None => 0,
                    Some(("invalid", ..)) => 1,
                    Some(_) => 2,
                };
                assert_eq!(record.entry.is_some(), class == 0, "{label}");
                assert_eq!(record.opcode, u32::from(opcode), "{label}");
                classes[class] += 1;
            }
            if matches!(opcode, 0x10..=0x17 | 0x20..=0x23) {
                assert!(
                    classes[0] > 0 && classes[1] > 0 && classes[2] == 0,
                    "opcode {opcode:#04x}: {classes:?}"
                );
            } else {
                assert_eq!(classes, [0, 0, 64], "opcode {opcode:#04x}");
            }
            for (total, count) in totals.iter_mut().zip(classes) {
                *total += count;
            }
        }
        assert_eq!(totals.iter().sum::<usize>(), 256 * 64);
        println!(
            "16384 one-record containers: {} decoded, {} invalid operands, {} unsupported, all equal to fixture_vm",
            totals[0], totals[1], totals[2]
        );
    }

    #[test]
    fn builtin_bindings_are_the_fixture_lift_bindings() {
        let description = VmDescription::alvm_v1();
        let registers = &description.state.registers;
        let slots = description.state.slots.as_ref().unwrap();
        let lift = |record: [u8; 4]| {
            let bytes = container(&[record]);
            let program = Program::parse(&bytes).unwrap();
            program.analyze(NEVER).unwrap().ir.instructions[0]
                .operation
                .clone()
        };
        for destination in 0..4u8 {
            for source in 0..4u8 {
                let Operation::Move {
                    destination: Location::Register { register: to },
                    source:
                        ir::Value::Read {
                            location: Location::Register { register: from },
                        },
                    ..
                } = lift([0x11, destination, source, 0])
                else {
                    panic!("mov r{destination}, r{source} did not lift to a register move");
                };
                for (index, register) in [(destination, to), (source, from)] {
                    let binding = &registers[usize::from(index)];
                    assert_eq!(
                        (register.parent, register.part),
                        (binding.native, binding.part)
                    );
                }
            }
            let Operation::Move {
                source:
                    ir::Value::Read {
                        location: Location::Memory { address, width },
                    },
                ..
            } = lift([0x16, 0, destination, 0])
            else {
                panic!("load did not lift to a memory read");
            };
            assert_eq!(
                (address.base, address.index, address.displacement),
                (None, None, slots.address(u32::from(destination)).unwrap())
            );
            assert_eq!(Some(width), slots.width());
        }
    }

    #[test]
    fn fixture_container_mutations_list_exactly_like_fixture_vm() {
        let description = VmDescription::alvm_v1();
        let decoder = Decoder::new(&description).unwrap();
        let seeds = [
            fixture_vm::reference_fixture(),
            container(&[[0x20, 0, 8, 0], [0x21, 0, 4, 0], [0x22, 0, 0, 0]]),
            container(&[[0x21, 0, 0, 0], [0x17, 3, 2, 0], [0x22, 0, 0, 0]]),
        ];
        let (mut accepted, mut rejected) = (0, 0);
        for (index, seed) in seeds.iter().enumerate() {
            for (pass, prefix) in [0, header().len()].into_iter().enumerate() {
                let state = 0x7a1c + (2 * index + pass) as u64;
                for (case, body) in
                    mutations::byte_mutations(&seed[prefix..], 256, state).enumerate()
                {
                    let label = format!("seed {index}, pass {pass}, case {case}");
                    let mutated = [&seed[..prefix], &body].concat();
                    let ours = decoder.decode_container(&mutated, DecodeLimits::default(), NEVER);
                    match Program::parse(&mutated) {
                        Ok(program) => {
                            accepted += 1;
                            let evidence = program.analyze(NEVER).expect(&label).evidence;
                            assert_same_listing(&evidence, &ours.expect(&label), &label);
                        }
                        Err(fixture_vm::Error::Header) => {
                            rejected += 1;
                            assert!(matches!(ours, Err(DecodeError::Header)), "{label}");
                        }
                        Err(fixture_vm::Error::Size) => {
                            rejected += 1;
                            assert!(
                                matches!(ours, Err(DecodeError::Size { max_records: 1024 })),
                                "{label}"
                            );
                        }
                        Err(other) => panic!("{label}: {other}"),
                    }
                }
            }
        }
        assert_eq!(accepted + rejected, 1536);
        assert!(
            accepted > 0 && rejected > 0,
            "{accepted} accepted, {rejected} rejected"
        );
        println!(
            "1536 container mutations: {accepted} listed like fixture_vm, {rejected} refused alike"
        );
    }

    /// A described ISA unlike ALVM: variable-length records, a six-bit opcode
    /// under an XOR mask, two register nibbles in one byte, and a big-endian
    /// immediate stored negated.
    fn variable_description() -> VmDescription {
        use crate::devirt::description::OperandKind::{Immediate, Register, Target};
        let operand = |name: &str, kind, field| Operand {
            name: name.to_owned(),
            kind,
            field,
            value: None,
        };
        let nibble = |lsb| FieldLayout {
            lsb: Some(lsb),
            bits: Some(4),
            ..FieldLayout::new(1, 1)
        };
        let register = |name: &str, native| RegisterBinding {
            name: name.to_owned(),
            native,
            part: RegisterPart::Low32,
        };
        let opcode = |value, mnemonic: &str, length, operands, format: &str| Opcode {
            value,
            mnemonic: mnemonic.to_owned(),
            length: Some(length),
            operands,
            format: format.to_owned(),
        };
        VmDescription::new(
            Isa {
                container: None,
                framing: Framing::Variable { max_length: 4 },
                opcode: FieldLayout {
                    bits: Some(6),
                    transform: vec![Transform {
                        op: TransformOp::Xor,
                        value: 0x2a,
                    }],
                    ..FieldLayout::new(0, 1)
                },
                opcodes: vec![
                    opcode(
                        1,
                        "add",
                        2,
                        vec![
                            operand("dst", Register, nibble(0)),
                            operand("src", Register, nibble(4)),
                        ],
                        "{dst}, {src}",
                    ),
                    opcode(
                        2,
                        "movi",
                        4,
                        vec![
                            operand("dst", Register, FieldLayout::new(1, 1)),
                            operand(
                                "value",
                                Immediate,
                                FieldLayout {
                                    endian: Some(Endian::Big),
                                    transform: vec![
                                        Transform {
                                            op: TransformOp::Xor,
                                            value: 0xffff,
                                        },
                                        Transform {
                                            op: TransformOp::Add,
                                            value: 1,
                                        },
                                    ],
                                    ..FieldLayout::new(2, 2)
                                },
                            ),
                        ],
                        "{dst}, {value}",
                    ),
                    opcode(
                        3,
                        "jmp",
                        3,
                        vec![operand("target", Target, FieldLayout::new(1, 2))],
                        "{target}",
                    ),
                    opcode(4, "ret", 1, Vec::new(), ""),
                ],
            },
            State {
                registers: vec![register("a", Gpr::Rax), register("b", Gpr::Rcx)],
                slots: None,
            },
            Origin {
                kind: OriginKind::Static,
                sample_sha256: None,
                image_base: None,
                aletheia_version: None,
            },
        )
    }

    #[test]
    fn variable_records_bit_fields_and_transforms_decode_by_description() {
        let description = variable_description();
        // The same description survives its own JSON.
        assert_eq!(
            VmDescription::from_json(description.to_json().as_bytes()).unwrap(),
            description
        );
        let decoder = Decoder::new(&description).unwrap();
        let code = [
            0xeb, 0x10, // add a, b (opcode bits 6-7 are ignored)
            0x28, 0x01, 0xed, 0xcc, // movi b, -(0xedcc) = 0x1234
            0x29, 0x00, 0x00, // jmp 0x0
            0x2b, 0x32, // add with dst = 2: only two registers
            0x2e, // ret
            0x3f, 0x99, // opcode 0x15 is unmapped, so its length is unknown
        ];
        let listing = decoder
            .decode(&code, DecodeLimits::default(), NEVER)
            .unwrap();
        let summary: Vec<_> = listing
            .records
            .iter()
            .map(|record| {
                (
                    record.offset,
                    record.length,
                    record.opcode,
                    record.entry,
                    record.mnemonic.as_str(),
                    record.operands.as_str(),
                    record.values.as_slice(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (0, 2, 1, Some(0), "add", "a, b", &[0, 1][..]),
                (2, 4, 2, Some(1), "movi", "b, 0x1234", &[1, 0x1234][..]),
                (6, 3, 3, Some(2), "jmp", "0x0", &[0][..]),
                (9, 2, 1, None, "unknown", "0x01", &[][..]),
                (11, 1, 4, Some(3), "ret", "", &[][..]),
                (12, 1, 0x15, None, "unknown", "0x15", &[][..]),
            ]
        );
        assert_eq!(listing.records[1].bytes, [0x28, 0x01, 0xed, 0xcc]);
        assert_eq!(
            listing.diagnostics,
            [
                Diagnostic::InvalidOperands {
                    offset: 9,
                    opcode: 1,
                    operand: "dst".into()
                },
                Diagnostic::UnsupportedOpcode {
                    offset: 12,
                    opcode: 0x15
                },
            ]
        );
        assert_eq!(listing.stop_reason, Some(StopReason::UnknownLength));
        assert_eq!(listing.decoded_bytes, 13);

        let short = decoder
            .decode(&[0x2b, 0x10, 0x28, 0x01], DecodeLimits::default(), NEVER)
            .unwrap();
        assert_eq!(short.records.len(), 1);
        assert_eq!(
            short.diagnostics,
            [Diagnostic::TruncatedRecord {
                offset: 2,
                needed: 4,
                available: 2
            }]
        );
        assert_eq!(short.stop_reason, Some(StopReason::Truncated));
        assert!(matches!(
            decoder.decode_container(&[0x2b, 0x10, 0x28], DecodeLimits::default(), NEVER),
            Err(DecodeError::Size { .. })
        ));

        // The decoder re-validates what it is given.
        let mut broken = description.clone();
        broken.isa.opcodes[1].value = 1;
        let rejected = Decoder::new(&broken).err().unwrap();
        assert_eq!(
            (rejected.pointer.as_str(), rejected.kind),
            ("/isa/opcodes/1/value", ErrorKind::Duplicate)
        );
    }

    #[test]
    fn budgets_truncation_containers_and_cancellation() {
        let description = VmDescription::alvm_v1();
        let decoder = Decoder::new(&description).unwrap();
        let ret = [0x22, 0, 0, 0];

        let tail = decoder
            .decode(&[0x10, 0, 1, 0, 0x22, 0], DecodeLimits::default(), NEVER)
            .unwrap();
        assert_eq!(tail.records.len(), 1);
        assert_eq!(
            tail.diagnostics,
            [Diagnostic::TruncatedRecord {
                offset: 4,
                needed: 4,
                available: 2
            }]
        );
        assert_eq!(
            (tail.stop_reason, tail.decoded_bytes),
            (Some(StopReason::Truncated), 4)
        );

        let ten = ret.repeat(10);
        let limited = decoder
            .decode(&ten, DecodeLimits { max_records: 3 }, NEVER)
            .unwrap();
        assert_eq!(limited.records.len(), 3);
        assert_eq!(
            limited.diagnostics,
            [Diagnostic::BudgetExhausted {
                offset: 12,
                limit: 3
            }]
        );
        assert_eq!(limited.stop_reason, Some(StopReason::Budget));

        let huge = ret.repeat(HARD_MAX_RECORDS as usize + 100);
        let clamped = decoder
            .decode(
                &huge,
                DecodeLimits {
                    max_records: u32::MAX,
                },
                NEVER,
            )
            .unwrap();
        assert_eq!(clamped.records.len(), HARD_MAX_RECORDS as usize);
        assert_eq!(clamped.stop_reason, Some(StopReason::Budget));

        let full = container(&[ret; 1024]);
        assert_eq!(
            decoder
                .decode_container(&full, DecodeLimits::default(), NEVER)
                .unwrap()
                .records
                .len(),
            1024
        );
        let over = container(&[ret; 1025]);
        assert!(matches!(
            decoder.decode_container(&over, DecodeLimits::default(), NEVER),
            Err(DecodeError::Size { max_records: 1024 })
        ));
        assert!(matches!(
            decoder.decode_container(&header(), DecodeLimits::default(), NEVER),
            Err(DecodeError::Size { .. })
        ));
        assert!(matches!(
            decoder.decode_container(&ret, DecodeLimits::default(), NEVER),
            Err(DecodeError::Header)
        ));

        let cancelled = || true;
        assert!(
            decoder
                .decode(&ten, DecodeLimits::default(), Cancellation::new(&cancelled))
                .is_err()
        );
        assert!(matches!(
            decoder.decode_container(
                &container(&[ret]),
                DecodeLimits::default(),
                Cancellation::new(&cancelled)
            ),
            Err(DecodeError::Cancelled(_))
        ));
    }

    #[test]
    fn random_bytes_under_variable_framing_decode_contiguously() {
        let description = variable_description();
        let decoder = Decoder::new(&description).unwrap();
        let seed = [
            0xeb, 0x10, 0x28, 0x01, 0xed, 0xcc, 0x29, 0x00, 0x00, 0x2e, 0x2b, 0x10,
        ];
        for (case, bytes) in mutations::byte_mutations(&seed, 1024, 0x0b1e_c0de).enumerate() {
            let listing = decoder
                .decode(&bytes, DecodeLimits::default(), NEVER)
                .unwrap();
            let mut offset = 0;
            for record in &listing.records {
                assert_eq!(record.offset, offset, "case {case}");
                assert!((1..=4).contains(&record.length), "case {case}");
                assert_eq!(
                    record.bytes,
                    bytes[offset as usize..(offset + record.length) as usize],
                    "case {case}"
                );
                offset += record.length;
            }
            assert_eq!(listing.decoded_bytes, offset, "case {case}");
            let last_decoded = listing.records.last().map(|record| record.entry.is_some());
            match listing.stop_reason {
                None => assert_eq!(offset as usize, bytes.len(), "case {case}"),
                // The unknown record is listed, even when it is the last byte.
                Some(StopReason::UnknownLength) => {
                    assert_eq!(last_decoded, Some(false), "case {case}")
                }
                Some(StopReason::Truncated) => {
                    assert!((offset as usize) < bytes.len(), "case {case}")
                }
                Some(StopReason::Budget) => panic!("case {case}: budget"),
            }
        }
    }
}
