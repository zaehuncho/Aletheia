use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::{
    DecompiledFunction,
    ast::Presentation,
    present::constant_text,
    render::{self, Dialect, OperandLink},
};
use crate::ir::{Function, Width};
use crate::journal::{ExtEntry, Target};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_CONSTANT_FORMATS: usize = 512;
pub const CONSTANT_FORMAT_KIND: &str = "ast.const_format";
pub(crate) const CONSTANT_FORMAT_VALUE_CAP: usize = br#"{"format":"unsigned_decimal"}"#.len();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperandAnchor {
    pub rva: u32,
    /// Zero-based index in the decoded instruction's operand list.
    pub operand: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstantFormat {
    Hex,
    SignedDecimal,
    UnsignedDecimal,
    Character,
}

impl ConstantFormat {
    fn from_value(value: &serde_json::Value) -> Option<Self> {
        let fields = value.as_object()?;
        if fields.len() != 1 {
            return None;
        }
        match fields.get("format")?.as_str()? {
            "hex" => Some(Self::Hex),
            "signed_decimal" => Some(Self::SignedDecimal),
            "unsigned_decimal" => Some(Self::UnsignedDecimal),
            "character" => Some(Self::Character),
            _ => None,
        }
    }

    fn text(self, bits: u64, width: Width, dialect: Dialect) -> Option<String> {
        let presentation = match self {
            Self::Hex => Presentation::Hex,
            Self::SignedDecimal => Presentation::SignedDecimal,
            Self::UnsignedDecimal => Presentation::UnsignedDecimal,
            Self::Character => Presentation::Character,
        };
        let text = constant_text(bits, width, &presentation);
        if self == Self::Character && !text.starts_with('\'') {
            return None;
        }
        // The existing C cast still applies to the whole replacement.
        Some(match (dialect, self) {
            (Dialect::C, Self::Hex | Self::UnsignedDecimal) => format!("{text}ULL"),
            (Dialect::C, Self::SignedDecimal) if width == Width::W64 && bits == 1 << 63 => {
                "(-9223372036854775807LL - 1LL)".into()
            }
            (Dialect::C, Self::SignedDecimal) => format!("({text}LL)"),
            _ => text,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstantFormatEdit {
    pub anchor: OperandAnchor,
    pub format: ConstantFormat,
}

impl ConstantFormatEdit {
    /// Read one settled edit for the supplied function in the bound sample.
    pub fn from_journal(function_rva: u32, entry: &ExtEntry) -> Option<Self> {
        if entry.kind != CONSTANT_FORMAT_KIND || !entry.known || entry.conflicted {
            return None;
        }
        let Target::Operand {
            function_rva: owner,
            rva,
            operand,
        } = entry.target
        else {
            return None;
        };
        (owner == function_rva).then_some(Self {
            anchor: OperandAnchor { rva, operand },
            format: ConstantFormat::from_value(&entry.value)?,
        })
    }
}

pub(crate) fn validate_constant_format(
    target: &Target,
    value: &serde_json::Value,
) -> Result<(), &'static str> {
    if !matches!(target, Target::Operand { .. }) {
        return Err("constant format needs a decoded operand target");
    }
    ConstantFormat::from_value(value).ok_or("constant format needs one supported format name")?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ConstantFormatOutcome {
    Applied { occurrences: usize },
    RepeatedTarget,
    MissingInstruction,
    UnrenderedOperand,
    RenderUnavailable,
    CharacterUnavailable,
    DisplayLimit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstantFormatReport {
    pub decompiled: DecompiledFunction,
    pub outcomes: Vec<ConstantFormatOutcome>,
}

pub(crate) fn apply_constant_formats(
    view: &mut DecompiledFunction,
    original: Option<&Function>,
    requests: &[ConstantFormatEdit],
    cancel: Cancellation<'_>,
) -> Result<Vec<ConstantFormatOutcome>, Cancelled> {
    use ConstantFormatOutcome::*;

    let mut outcomes = vec![RenderUnavailable; requests.len()];
    let Some(dialect) = view
        .dialect
        .filter(|_| !requests.is_empty() && view.ast.is_some() && !view.tokens.is_empty())
    else {
        return Ok(outcomes);
    };
    let mut instructions = HashSet::new();
    if let Some(original) = original {
        for instruction in &original.instructions {
            cancel.check()?;
            instructions.extend(instruction.source.rva);
        }
    }
    let mut wanted = HashMap::new();
    for (index, request) in requests.iter().enumerate() {
        cancel.check()?;
        if let Some(prior) = wanted.insert(request.anchor, index) {
            outcomes[prior] = RepeatedTarget;
            outcomes[index] = RepeatedTarget;
        } else if instructions.contains(&request.anchor.rva) {
            outcomes[index] = UnrenderedOperand;
        } else {
            outcomes[index] = MissingInstruction;
        }
    }

    let mut replacements = vec![None; requests.len()];
    let mut occurrences = vec![0; requests.len()];
    for token in &view.tokens {
        cancel.check()?;
        let Some(OperandLink { anchor, width }) = token.operand else {
            continue;
        };
        let Some(&index) = wanted.get(&anchor) else {
            continue;
        };
        if outcomes[index] != UnrenderedOperand {
            continue;
        }
        if replacements[index].is_none() {
            let text = &view.source[token.start..token.start + token.len];
            let hex = text.strip_suffix("ULL").unwrap_or(text);
            let Some(bits) = hex
                .strip_prefix("0x")
                .and_then(|digits| u64::from_str_radix(digits, 16).ok())
            else {
                continue;
            };
            replacements[index] = requests[index].format.text(bits, width, dialect);
            if replacements[index].is_none() {
                outcomes[index] = CharacterUnavailable;
                continue;
            }
        }
        occurrences[index] += 1;
    }
    if replacements.iter().all(Option::is_none) {
        return Ok(outcomes);
    }

    let mut source = String::with_capacity(view.source.len());
    let mut tokens = Vec::with_capacity(view.tokens.len());
    let mut previous_end = 0;
    let mut within_budget = true;
    for &original in &view.tokens {
        cancel.check()?;
        source.push_str(&view.source[previous_end..original.start]);
        previous_end = original.start + original.len;
        let token = render::Token {
            start: source.len(),
            ..original
        };
        let replacement = original
            .operand
            .and_then(|operand| wanted.get(&operand.anchor))
            .and_then(|&index| replacements[index].as_deref());
        if let Some(text) = replacement {
            source.push_str(text);
            if !render::append_operand_tokens(&mut tokens, text, token) {
                within_budget = false;
                break;
            }
        } else {
            source.push_str(&view.source[original.start..previous_end]);
            tokens.push(token);
        }
        if tokens.len() > render::MAX_TOKENS || source.len() > render::MAX_OUTPUT_BYTES {
            within_budget = false;
            break;
        }
    }
    if within_budget {
        source.push_str(&view.source[previous_end..]);
        within_budget =
            source.len() <= render::MAX_OUTPUT_BYTES && render::fits_json_budget(&tokens, cancel)?;
    }
    for (outcome, occurrences) in outcomes.iter_mut().zip(occurrences) {
        if occurrences > 0 {
            *outcome = if within_budget {
                Applied { occurrences }
            } else {
                DisplayLimit
            };
        }
    }
    if within_budget {
        view.source = source;
        view.tokens = tokens;
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_literals_keep_the_cast_and_use_representable_literals() {
        assert_eq!(
            ConstantFormat::SignedDecimal
                .text(1 << 63, Width::W64, Dialect::C)
                .as_deref(),
            Some("(-9223372036854775807LL - 1LL)")
        );
        assert_eq!(
            ConstantFormat::UnsignedDecimal
                .text(u64::MAX, Width::W64, Dialect::C)
                .as_deref(),
            Some("18446744073709551615ULL")
        );
        assert_eq!(
            ConstantFormat::Character
                .text(u64::from(b'\n'), Width::W8, Dialect::C)
                .as_deref(),
            Some(r"'\n'")
        );
        assert_eq!(
            ConstantFormat::Character.text(0x141, Width::W16, Dialect::C),
            None
        );
    }

    #[test]
    fn journal_round_trip_keeps_operand_indices_distinct() {
        use crate::journal::{self, ActorId, AnnotationKey, Op, OpId, Origin, Value, kinds};
        use serde_json::json;

        let target = |operand| Target::Operand {
            function_rva: 0x1000,
            rva: 0x1002,
            operand,
        };
        let op = |seq, target, value| Op {
            id: OpId {
                actor: ActorId([0x27; 16]),
                seq,
            },
            lamport: u64::from(seq),
            parents: Vec::new(),
            key: AnnotationKey::Ext {
                ext: CONSTANT_FORMAT_KIND.into(),
                target,
            },
            value: Some(Value::Ext(value)),
            origin: Origin::Manual,
            confidence: None,
            wall_time: None,
            signature: None,
        };
        let left = [op(1, target(0), json!({"format":"hex"}))];
        let right = [
            op(2, target(1), json!({"format":"unsigned_decimal"})),
            op(3, target(1), json!({"format":{"hex":null}})),
            op(4, Target::Rva { rva: 0x1002 }, json!({"format":"hex"})),
        ];
        let merged = journal::merge(&left, &right, kinds::KNOWN, Cancellation::NEVER).unwrap();
        assert_eq!(merged.report.rejected.len(), 2);
        let parsed = journal::parse_journal(&merged.to_bytes().unwrap()).unwrap();
        let reloaded = journal::load(&parsed, kinds::KNOWN, Cancellation::NEVER).unwrap();
        let edits = reloaded
            .view
            .ext
            .iter()
            .map(|entry| {
                assert!(ConstantFormatEdit::from_journal(0x1100, entry).is_none());
                ConstantFormatEdit::from_journal(0x1000, entry).unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            edits,
            [
                ConstantFormatEdit {
                    anchor: OperandAnchor {
                        rva: 0x1002,
                        operand: 0
                    },
                    format: ConstantFormat::Hex,
                },
                ConstantFormatEdit {
                    anchor: OperandAnchor {
                        rva: 0x1002,
                        operand: 1
                    },
                    format: ConstantFormat::UnsignedDecimal,
                },
            ]
        );
    }
}
