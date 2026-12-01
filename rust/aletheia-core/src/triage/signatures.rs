use super::evidence::{Index, References, Site};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::metadata::Span;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use memchr::memmem::Finder;
use serde::{Deserialize, Serialize};

const CHUNK_BYTES: usize = 64 * 1024;
const MAX_BYTE_HITS: usize = 1024;
const MAX_CODE_HITS: usize = 1024;
const ROUND_LENGTH: usize = 12;

// Same literal patterns as the Python reference's crypto-constants rule.
const PATTERNS: [(&str, &str, [u8; 16]); 4] = [
    (
        "aes_sbox",
        "AES forward S-box prefix",
        [
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ],
    ),
    (
        "md5_sha1_init",
        "Shared MD5 and SHA-1 initial state prefix",
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ],
    ),
    (
        "sha256_k_le",
        "SHA-256 round constants prefix (little endian)",
        [
            0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb,
            0xb5, 0xe9,
        ],
    ),
    (
        "sha256_k_be",
        "SHA-256 round constants prefix (big endian)",
        [
            0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5,
            0xdb, 0xa5,
        ],
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureKind {
    BytePattern,
    Instruction,
    Structure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureHit {
    pub id: String,
    pub label: String,
    pub kind: SignatureKind,
    pub span: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instructions: Vec<Span>,
    #[serde(flatten)]
    pub references: References,
}

pub(super) fn scan(
    raw: &[u8],
    evidence: &Index<'_>,
    bitness: Option<u32>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<SignatureHit>, Cancelled> {
    let mut hits = Vec::new();
    let patterns = PATTERNS
        .each_ref()
        .map(|(_, _, needle)| Finder::new(needle));
    'file: for start in (0..raw.len()).step_by(CHUNK_BYTES) {
        let stop = start.saturating_add(CHUNK_BYTES);
        // Include enough bytes for a match starting on the chunk's final byte.
        let end = stop.saturating_add(PATTERNS[0].2.len() - 1).min(raw.len());
        for ((id, label, needle), finder) in PATTERNS.iter().zip(&patterns) {
            cancel.check()?;
            for offset in finder
                .find_iter(&raw[start..end])
                .map(|index| start + index)
            {
                if offset >= stop {
                    break;
                }
                if hits.len() == MAX_BYTE_HITS {
                    warnings.push(format!(
                        "Byte signatures reached the {MAX_BYTE_HITS}-hit budget."
                    ));
                    break 'file;
                }
                let range = offset..offset + needle.len();
                hits.push(SignatureHit {
                    id: (*id).into(),
                    label: (*label).into(),
                    kind: SignatureKind::BytePattern,
                    span: evidence.span(range.clone()),
                    function_rva: None,
                    instructions: Vec::new(),
                    references: evidence.references(range),
                });
            }
        }
    }
    if let Some(bits) = bitness {
        scan_code(evidence, bits, &mut hits, warnings, cancel)?;
    }
    hits.sort_unstable_by(|left, right| {
        (left.span.file_offset, &left.id).cmp(&(right.span.file_offset, &right.id))
    });
    Ok(hits)
}

fn scan_code(
    evidence: &Index<'_>,
    bits: u32,
    hits: &mut Vec<SignatureHit>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut shapes = Vec::with_capacity(evidence.sites.len());
    for site in &evidence.sites {
        cancel.check()?;
        let instruction = Decoder::with_ip(
            bits,
            &site.instruction.bytes,
            site.instruction.address,
            DecoderOptions::NONE,
        )
        .decode();
        shapes.push(Shape::of(&instruction));
    }
    let limit = hits.len() + MAX_CODE_HITS;
    for (index, site) in evidence.sites.iter().enumerate() {
        cancel.check()?;
        let candidate = if shapes[index] == Shape::Aes {
            Some((
                "aes_instruction",
                format!(
                    "{} instruction",
                    site.instruction.mnemonic.to_ascii_uppercase()
                ),
                SignatureKind::Instruction,
                &evidence.sites[index..index + 1],
            ))
        } else if let Some(group) = evidence.sites.get(index..index + ROUND_LENGTH)
            && is_quarter_round(&shapes[index..index + ROUND_LENGTH])
            && contiguous_function(group)
        {
            Some((
                "chacha_quarter_round_shape",
                "ChaCha scalar quarter-round shape".into(),
                SignatureKind::Structure,
                group,
            ))
        } else {
            None
        };
        let Some((id, label, kind, group)) = candidate else {
            continue;
        };
        if hits.len() == limit {
            warnings.push(format!(
                "Decoded signatures reached the {MAX_CODE_HITS}-hit budget."
            ));
            break;
        }
        let end = group.last().unwrap().source;
        let range = site.source.file_offset..end.file_offset + end.size;
        hits.push(SignatureHit {
            id: id.into(),
            label,
            kind,
            span: evidence.span(range.clone()),
            function_rva: site.function_rva,
            instructions: group.iter().map(|site| site.source).collect(),
            references: evidence.references(range),
        });
    }
    Ok(())
}

fn contiguous_function(sites: &[Site<'_>]) -> bool {
    let owner = sites[0].function_rva;
    owner.is_some()
        && sites.windows(2).all(|pair| {
            let [current, next] = [&pair[0], &pair[1]];
            current.instruction.checked_end() == Some(next.instruction.address)
                && current.source.file_offset + current.source.size == next.source.file_offset
                && next.function_rva == owner
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Aes,
    Add(Register, Register),
    Xor(Register, Register),
    Rotate(Register, u8),
    Other,
}

impl Shape {
    fn of(instruction: &Instruction) -> Self {
        let mnemonic = instruction.mnemonic();
        if matches!(
            mnemonic,
            Mnemonic::Aesenc
                | Mnemonic::Aesenclast
                | Mnemonic::Aesdec
                | Mnemonic::Aesdeclast
                | Mnemonic::Aesimc
                | Mnemonic::Aeskeygenassist
                | Mnemonic::Vaesenc
                | Mnemonic::Vaesenclast
                | Mnemonic::Vaesdec
                | Mnemonic::Vaesdeclast
        ) {
            return Self::Aes;
        }
        if instruction.op_count() != 2 || instruction.op0_kind() != OpKind::Register {
            return Self::Other;
        }
        let dst = instruction.op0_register();
        if !dst.is_gpr32() {
            return Self::Other;
        }
        match (mnemonic, instruction.op1_kind()) {
            (Mnemonic::Add, OpKind::Register) if instruction.op1_register().is_gpr32() => {
                Self::Add(dst, instruction.op1_register())
            }
            (Mnemonic::Xor, OpKind::Register) if instruction.op1_register().is_gpr32() => {
                Self::Xor(dst, instruction.op1_register())
            }
            (Mnemonic::Rol, OpKind::Immediate8) => Self::Rotate(dst, instruction.immediate8() & 31),
            (Mnemonic::Ror, OpKind::Immediate8) => {
                Self::Rotate(dst, instruction.immediate8().wrapping_neg() & 31)
            }
            _ => Self::Other,
        }
    }
}

fn is_quarter_round(shapes: &[Shape]) -> bool {
    use Shape::{Add, Rotate, Xor};
    let [Add(a, b), Xor(d, _), _, Add(c, _), ..] = *shapes else {
        return false;
    };
    a != b
        && a != c
        && a != d
        && b != c
        && b != d
        && c != d
        && shapes
            == [
                Add(a, b),
                Xor(d, a),
                Rotate(d, 16),
                Add(c, d),
                Xor(b, c),
                Rotate(b, 12),
                Add(a, b),
                Xor(d, a),
                Rotate(d, 8),
                Add(c, d),
                Xor(b, c),
                Rotate(b, 7),
            ]
}
