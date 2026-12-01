//! Actor and operation identities, annotation keys, and extension targets.

use crate::decompile::ast::{Role, VarAnchor};
use crate::ir::Gpr;
use crate::project::Bookmark;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;
use std::str::FromStr;

/// A random per-profile actor identity. JSON: 32 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActorId(pub [u8; 16]);

impl ActorId {
    pub fn to_hex(&self) -> String {
        let mut text = String::with_capacity(32);
        for byte in self.0 {
            text.push(hex_digit(byte >> 4));
            text.push(hex_digit(byte & 0xf));
        }
        text
    }

    /// Parse exactly 32 lowercase hex digits.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 32 {
            return None;
        }
        let mut id = [0u8; 16];
        for (slot, pair) in id.iter_mut().zip(bytes.as_chunks::<2>().0) {
            *slot = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
        }
        Some(Self(id))
    }
}

fn hex_digit(nibble: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(nibble & 0xf)])
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Debug for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ActorId({})", self.to_hex())
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for ActorId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ActorId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Self::from_hex(&text)
            .ok_or_else(|| de::Error::custom("actor ids are 32 lowercase hex digits"))
    }
}

/// An op identity: the author and the author's sequence number.
/// JSON: `"<actor hex>:<seq>"`, with `seq` in decimal without leading zeros.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId {
    pub actor: ActorId,
    pub seq: u32,
}

impl fmt::Debug for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpId({self})")
    }
}

impl fmt::Display for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.actor, self.seq)
    }
}

/// The text is not a canonical `"<32 hex>:<decimal>"` op id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("op ids are \"<32 lowercase hex digits>:<decimal seq without leading zeros>\"")]
pub struct OpIdParseError;

impl FromStr for OpId {
    type Err = OpIdParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (actor, seq) = text.split_once(':').ok_or(OpIdParseError)?;
        let actor = ActorId::from_hex(actor).ok_or(OpIdParseError)?;
        let digits = seq.as_bytes();
        if digits.is_empty()
            || digits.len() > 10
            || !digits.iter().all(u8::is_ascii_digit)
            || (digits.len() > 1 && digits[0] == b'0')
        {
            return Err(OpIdParseError);
        }
        let seq = seq.parse::<u32>().map_err(|_| OpIdParseError)?;
        Ok(Self { actor, seq })
    }
}

impl Serialize for OpId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for OpId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(de::Error::custom)
    }
}

/// Which analyst sample label a [`AnnotationKey::SampleLabel`] key holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelKind {
    Family,
    Tag,
}

impl<'de> Deserialize<'de> for LabelKind {
    /// Only the snake_case name. A derived unit-enum reader would also accept
    /// the externally tagged map forms (`{"family":null}`) inside the
    /// internally tagged [`AnnotationKey`].
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        match name.as_ref() {
            "family" => Ok(Self::Family),
            "tag" => Ok(Self::Tag),
            other => Err(de::Error::unknown_variant(other, &["family", "tag"])),
        }
    }
}

/// Read a register name as a plain string only, then parse it with the IR's
/// own reader. Inside an internally tagged envelope a derived unit-enum reader
/// would also accept `{"rax":null}`.
fn strict_gpr<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Gpr, D::Error> {
    use serde::de::IntoDeserializer;
    let name = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
    let reader: serde::de::value::StrDeserializer<'_, D::Error> = name.as_ref().into_deserializer();
    Gpr::deserialize(reader)
}

/// The register an op writes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AnnotationKey {
    FunctionName {
        rva: u32,
    },
    FunctionComment {
        rva: u32,
    },
    FunctionSignature {
        rva: u32,
    },
    /// Keyed by RVA for code bookmarks and by file offset for hex bookmarks.
    Bookmark {
        bookmark: Bookmark,
    },
    SampleLabel {
        label: LabelKind,
    },
    /// Display name of an actor. Only that actor may write it.
    Actor {
        id: ActorId,
    },
    /// A kind from `kinds::KNOWN`, or an opaque kind from a newer client.
    Ext {
        ext: String,
        target: Target,
    },
}

/// Where an extension kind's value applies.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Rva {
        rva: u32,
    },
    FileOffset {
        offset: u32,
    },
    Function {
        rva: u32,
        #[serde(
            default,
            deserialize_with = "strict_anchor",
            skip_serializing_if = "Option::is_none"
        )]
        anchor: Option<VarAnchor>,
    },
    /// A canonical name, such as a T06 structural type key.
    Name {
        name: String,
    },
    /// One instruction inside a function, in the part it plays in the
    /// rendered code. Separates annotations on different roles at one RVA,
    /// such as a comment and a constant's presentation.
    Instruction {
        function_rva: u32,
        rva: u32,
        #[serde(serialize_with = "wire_role", deserialize_with = "strict_role")]
        role: Role,
    },
    /// One operand of an instruction inside a function, by operand index.
    Operand {
        function_rva: u32,
        rva: u32,
        operand: u8,
    },
}

/// The wire form of [`Role`]. `Role` belongs to the decompiler; the journal
/// writes and reads its own copy, so a renamed decompiler variant cannot
/// change or break saved journals without a deliberate change here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum WireRole {
    Defines,
    Reads,
    Controls,
    Dispatch,
    Folded,
    Scaffolding,
    Evidence,
}

impl From<WireRole> for Role {
    fn from(role: WireRole) -> Self {
        match role {
            WireRole::Defines => Self::Defines,
            WireRole::Reads => Self::Reads,
            WireRole::Controls => Self::Controls,
            WireRole::Dispatch => Self::Dispatch,
            WireRole::Folded => Self::Folded,
            WireRole::Scaffolding => Self::Scaffolding,
            WireRole::Evidence => Self::Evidence,
        }
    }
}

impl From<Role> for WireRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Defines => Self::Defines,
            Role::Reads => Self::Reads,
            Role::Controls => Self::Controls,
            Role::Dispatch => Self::Dispatch,
            Role::Folded => Self::Folded,
            Role::Scaffolding => Self::Scaffolding,
            Role::Evidence => Self::Evidence,
        }
    }
}

fn wire_role<S: Serializer>(role: &Role, serializer: S) -> Result<S::Ok, S::Error> {
    WireRole::from(*role).serialize(serializer)
}

/// Wire names of [`WireRole`], in declaration order.
const ROLE_NAMES: &[&str] = &[
    "defines",
    "reads",
    "controls",
    "dispatch",
    "folded",
    "scaffolding",
    "evidence",
];

/// Read a role as exactly one of [`ROLE_NAMES`]. A derived unit-enum reader
/// would also accept the externally tagged map forms (`{"reads":null}`) when
/// the value sits inside an internally tagged envelope, so the string is read
/// first and matched by hand.
fn strict_role<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Role, D::Error> {
    let name = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
    let wire = match name.as_ref() {
        "defines" => WireRole::Defines,
        "reads" => WireRole::Reads,
        "controls" => WireRole::Controls,
        "dispatch" => WireRole::Dispatch,
        "folded" => WireRole::Folded,
        "scaffolding" => WireRole::Scaffolding,
        "evidence" => WireRole::Evidence,
        other => return Err(de::Error::unknown_variant(other, ROLE_NAMES)),
    };
    Ok(Role::from(wire))
}

/// The wire form of [`VarAnchor`], read strictly. `VarAnchor` belongs to the
/// decompiler and ignores unknown fields, but every journal envelope refuses
/// them, so a target's anchor is read through this copy and converted.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum StrictAnchor {
    Argument {
        position: u8,
    },
    Stack {
        entry_offset: i64,
        width_bits: u16,
    },
    Register {
        #[serde(deserialize_with = "strict_gpr")]
        gpr: Gpr,
        first_def_rva: u32,
    },
    Global {
        rva: u32,
    },
}

impl From<StrictAnchor> for VarAnchor {
    fn from(anchor: StrictAnchor) -> Self {
        match anchor {
            StrictAnchor::Argument { position } => Self::Argument { position },
            StrictAnchor::Stack {
                entry_offset,
                width_bits,
            } => Self::Stack {
                entry_offset,
                width_bits,
            },
            StrictAnchor::Register { gpr, first_def_rva } => Self::Register { gpr, first_def_rva },
            StrictAnchor::Global { rva } => Self::Global { rva },
        }
    }
}

fn strict_anchor<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<VarAnchor>, D::Error> {
    Ok(Option::<StrictAnchor>::deserialize(deserializer)?.map(VarAnchor::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One anchor of every [`VarAnchor`] variant. The match fails to compile
    /// when the decompiler adds a variant, so [`StrictAnchor`] is updated too.
    fn every_anchor() -> Vec<VarAnchor> {
        let anchors = vec![
            VarAnchor::Argument { position: 3 },
            VarAnchor::Stack {
                entry_offset: -0x28,
                width_bits: 32,
            },
            VarAnchor::Register {
                gpr: Gpr::Rbx,
                first_def_rva: 0x1010,
            },
            VarAnchor::Global { rva: 0x3000 },
        ];
        for anchor in &anchors {
            match anchor {
                VarAnchor::Argument { .. }
                | VarAnchor::Stack { .. }
                | VarAnchor::Register { .. }
                | VarAnchor::Global { .. } => {}
            }
        }
        anchors
    }

    fn function_key(anchor: &str) -> String {
        format!(
            r#"{{"kind":"ext","ext":"var.name","target":{{"kind":"function","rva":4096,"anchor":{anchor}}}}}"#
        )
    }

    #[test]
    fn function_targets_read_every_anchor_the_decompiler_writes() {
        for anchor in every_anchor() {
            let written = serde_json::to_string(&anchor).unwrap();
            let text = function_key(&written);
            let key: AnnotationKey = serde_json::from_str(&text).unwrap();
            assert_eq!(
                key,
                AnnotationKey::Ext {
                    ext: "var.name".into(),
                    target: Target::Function {
                        rva: 4096,
                        anchor: Some(anchor),
                    },
                },
                "{text}"
            );
            assert_eq!(serde_json::to_string(&key).unwrap(), text);
        }
        let bare = r#"{"kind":"ext","ext":"var.name","target":{"kind":"function","rva":4096}}"#;
        let key: AnnotationKey = serde_json::from_str(bare).unwrap();
        assert_eq!(serde_json::to_string(&key).unwrap(), bare);
        let null = function_key("null");
        let key: AnnotationKey = serde_json::from_str(&null).unwrap();
        assert_eq!(serde_json::to_string(&key).unwrap(), bare);
    }

    #[test]
    fn function_target_anchors_refuse_unknown_fields() {
        for hostile in [
            r#"{"kind":"global","rva":5,"junk":1}"#,
            r#"{"kind":"argument","position":1,"kind2":"x"}"#,
            r#"{"kind":"stack","entry_offset":-8,"width_bits":64,"rva":0}"#,
            r#"{"kind":"register","gpr":"rax","first_def_rva":16,"position":0}"#,
            r#"{"kind":"global"}"#,
            r#"{"kind":"heap","rva":5}"#,
            r#"{"kind":"register","gpr":"zz","first_def_rva":16}"#,
            r#"{"kind":"register","gpr":{"rax":null},"first_def_rva":16}"#,
            r#"{"kind":"register","gpr":{"rax":{}},"first_def_rva":16}"#,
            r#"{"kind":"register","gpr":["rax"],"first_def_rva":16}"#,
        ] {
            let text = function_key(hostile);
            assert!(
                serde_json::from_str::<AnnotationKey>(&text).is_err(),
                "{text}"
            );
        }
    }

    fn ext_key(target: &str) -> String {
        format!(r#"{{"kind":"ext","ext":"ast.comment","target":{target}}}"#)
    }

    /// Every [`Role`] variant. The match fails to compile when the decompiler
    /// adds one, so [`WireRole`] is updated too.
    fn every_role() -> Vec<Role> {
        let roles = vec![
            Role::Defines,
            Role::Reads,
            Role::Controls,
            Role::Dispatch,
            Role::Folded,
            Role::Scaffolding,
            Role::Evidence,
        ];
        for role in &roles {
            match role {
                Role::Defines
                | Role::Reads
                | Role::Controls
                | Role::Dispatch
                | Role::Folded
                | Role::Scaffolding
                | Role::Evidence => {}
            }
        }
        roles
    }

    #[test]
    fn instruction_and_operand_targets_round_trip_with_a_fixed_encoding() {
        let names = [
            "defines",
            "reads",
            "controls",
            "dispatch",
            "folded",
            "scaffolding",
            "evidence",
        ];
        for (role, name) in every_role().into_iter().zip(names) {
            let text = ext_key(&format!(
                r#"{{"kind":"instruction","function_rva":4096,"rva":4112,"role":"{name}"}}"#
            ));
            let key: AnnotationKey = serde_json::from_str(&text).unwrap();
            assert_eq!(
                key,
                AnnotationKey::Ext {
                    ext: "ast.comment".into(),
                    target: Target::Instruction {
                        function_rva: 4096,
                        rva: 4112,
                        role,
                    },
                },
                "{text}"
            );
            assert_eq!(serde_json::to_string(&key).unwrap(), text);
        }
        let text = ext_key(r#"{"kind":"operand","function_rva":4096,"rva":4112,"operand":2}"#);
        let key: AnnotationKey = serde_json::from_str(&text).unwrap();
        assert_eq!(
            key,
            AnnotationKey::Ext {
                ext: "ast.comment".into(),
                target: Target::Operand {
                    function_rva: 4096,
                    rva: 4112,
                    operand: 2,
                },
            }
        );
        assert_eq!(serde_json::to_string(&key).unwrap(), text);
    }

    #[test]
    fn sample_labels_read_only_plain_names() {
        for (label, name) in [(LabelKind::Family, "family"), (LabelKind::Tag, "tag")] {
            let text = format!(r#"{{"kind":"sample_label","label":"{name}"}}"#);
            let key: AnnotationKey = serde_json::from_str(&text).unwrap();
            assert_eq!(key, AnnotationKey::SampleLabel { label }, "{text}");
            assert_eq!(serde_json::to_string(&key).unwrap(), text);
        }
        for hostile in [
            r#"{"kind":"sample_label","label":{"family":null}}"#,
            r#"{"kind":"sample_label","label":{"tag":{}}}"#,
            r#"{"kind":"sample_label","label":"Family"}"#,
            r#"{"kind":"sample_label","label":"genus"}"#,
            r#"{"kind":"sample_label","label":null}"#,
            r#"{"kind":"sample_label","label":["tag"]}"#,
        ] {
            assert!(
                serde_json::from_str::<AnnotationKey>(hostile).is_err(),
                "{hostile}"
            );
        }
    }

    #[test]
    fn role_wire_names_match_the_serializer() {
        for (role, name) in every_role().into_iter().zip(ROLE_NAMES) {
            assert_eq!(
                serde_json::to_string(&WireRole::from(role)).unwrap(),
                format!("\"{name}\"")
            );
        }
        assert_eq!(ROLE_NAMES.len(), every_role().len());
    }

    #[test]
    fn same_rva_targets_are_distinct_keys() {
        let comment = Target::Instruction {
            function_rva: 4096,
            rva: 4112,
            role: Role::Reads,
        };
        let constant = Target::Operand {
            function_rva: 4096,
            rva: 4112,
            operand: 1,
        };
        assert_ne!(comment, constant);
        assert_ne!(comment, Target::Rva { rva: 4112 });
        assert_ne!(
            comment,
            Target::Instruction {
                function_rva: 4096,
                rva: 4112,
                role: Role::Defines,
            }
        );
        assert_ne!(
            constant,
            Target::Operand {
                function_rva: 4096,
                rva: 4112,
                operand: 0,
            }
        );
    }

    #[test]
    fn instruction_and_operand_targets_refuse_bad_shapes() {
        for hostile in [
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":"reads","junk":0}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":"writes"}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":"Reads"}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":{"reads":null}}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":{"reads":{}}}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":["reads"]}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":null}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2,"role":1}"#,
            r#"{"kind":"instruction","function_rva":1,"rva":2}"#,
            r#"{"kind":"instruction","function_rva":1,"role":"reads"}"#,
            r#"{"kind":"instruction","function_rva":-1,"rva":2,"role":"reads"}"#,
            r#"{"kind":"operand","function_rva":1,"rva":2,"operand":256}"#,
            r#"{"kind":"operand","function_rva":1,"rva":2,"operand":-1}"#,
            r#"{"kind":"operand","function_rva":1,"rva":2}"#,
            r#"{"kind":"operand","function_rva":1,"rva":2,"operand":0,"role":"reads"}"#,
            r#"{"kind":"operand","function_rva":4294967296,"rva":2,"operand":0}"#,
        ] {
            let text = ext_key(hostile);
            assert!(
                serde_json::from_str::<AnnotationKey>(&text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn existing_target_encodings_are_unchanged() {
        for (target, text) in [
            (Target::Rva { rva: 7 }, r#"{"kind":"rva","rva":7}"#),
            (
                Target::FileOffset { offset: 9 },
                r#"{"kind":"file_offset","offset":9}"#,
            ),
            (
                Target::Function {
                    rva: 4096,
                    anchor: None,
                },
                r#"{"kind":"function","rva":4096}"#,
            ),
            (
                Target::Name {
                    name: "struct a".into(),
                },
                r#"{"kind":"name","name":"struct a"}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&target).unwrap(), text);
            assert_eq!(serde_json::from_str::<Target>(text).unwrap(), target);
        }
    }

    #[test]
    fn op_ids_parse_only_the_canonical_form() {
        let actor = "00112233445566778899aabbccddeeff";
        let id: OpId = format!("{actor}:17").parse().unwrap();
        assert_eq!(id.seq, 17);
        assert_eq!(id.actor.0[15], 0xff);
        assert_eq!(id.to_string(), format!("{actor}:17"));
        assert_eq!(format!("{actor}:0").parse::<OpId>().unwrap().seq, 0);
        assert_eq!(
            format!("{actor}:4294967295").parse::<OpId>().unwrap().seq,
            u32::MAX
        );
        for bad in [
            format!("{actor}:017"),
            format!("{actor}:+1"),
            format!("{actor}:"),
            format!("{actor}:4294967296"),
            format!("{actor}:1:2"),
            format!("{}:1", actor.to_uppercase()),
            format!("{}:1", &actor[..30]),
            format!("{actor}0:1"),
            actor.to_string(),
        ] {
            assert!(bad.parse::<OpId>().is_err(), "{bad}");
        }
    }
}
