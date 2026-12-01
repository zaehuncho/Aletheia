//! Discovery and report metadata shared by static analysis entry points.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// Stable keys for optional analysis sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineId {
    Decompiler,
    Strings,
    HostUnpack,
}

impl EngineId {
    pub fn name(self) -> &'static str {
        match self {
            Self::Decompiler => "decompiler",
            Self::Strings => "strings",
            Self::HostUnpack => "host_unpack",
        }
    }
}

/// File formats accepted by a registered stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineInput {
    Pe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EngineAvailability {
    Available,
    Unavailable { reason: &'static str },
}

/// Version information shared by a registry entry and its report section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineSchema {
    pub stage: u16,
    pub value_schema: u32,
}

pub const DECOMPILER_SCHEMA: EngineSchema = EngineSchema {
    stage: 1,
    value_schema: 1,
};

pub const STRINGS_SCHEMA: EngineSchema = EngineSchema {
    stage: 1,
    value_schema: crate::strings::SCHEMA_VERSION,
};

/// A stage that the CLI and workbench can discover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct EngineCapability {
    pub id: EngineId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flag: Option<&'static str>,
    pub name: &'static str,
    pub description: &'static str,
    #[serde(flatten)]
    pub schema: Option<EngineSchema>,
    pub inputs: &'static [EngineInput],
    pub workbench: bool,
    pub executes_sample: bool,
    pub availability: EngineAvailability,
}

const CAPABILITIES: &[EngineCapability] = &[
    EngineCapability {
        id: EngineId::Decompiler,
        flag: Some("--c"),
        name: "Decompiler",
        description: "Preview C for native Win64 functions, with an explained Evidence fallback.",
        schema: Some(DECOMPILER_SCHEMA),
        inputs: &[EngineInput::Pe],
        workbench: true,
        executes_sample: false,
        availability: EngineAvailability::Available,
    },
    EngineCapability {
        id: EngineId::Strings,
        flag: Some("--strings"),
        name: "Strings",
        description: "List literal strings with image placement and references.",
        schema: Some(STRINGS_SCHEMA),
        inputs: &[EngineInput::Pe],
        workbench: true,
        executes_sample: false,
        availability: EngineAvailability::Available,
    },
    EngineCapability {
        id: EngineId::HostUnpack,
        flag: None,
        name: "Host unpacking",
        description: "Executes a Windows x64 sample on this machine after confirmation.",
        schema: None,
        inputs: &[EngineInput::Pe],
        workbench: cfg!(windows),
        executes_sample: true,
        availability: if cfg!(windows) {
            EngineAvailability::Available
        } else {
            EngineAvailability::Unavailable {
                reason: "Host unpacking requires the Windows workbench.",
            }
        },
    },
];

/// The capability list used by analysis clients.
pub fn capabilities() -> &'static [EngineCapability] {
    CAPABILITIES
}

/// Coverage of the declared stage for the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineCompleteness {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

/// One measured quantity and its limit, when the stage configured one.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineBudget {
    pub metric: Cow<'static, str>,
    pub used: u64,
    pub unit: Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineDiagnostic {
    pub code: Cow<'static, str>,
    pub message: String,
}

/// A result with the metadata needed to interpret its payload.
#[derive(Debug, Serialize, Deserialize)]
pub struct EngineSection<T> {
    #[serde(flatten)]
    pub schema: EngineSchema,
    pub completeness: EngineCompleteness,
    pub budget_used: Vec<EngineBudget>,
    pub diagnostics: Vec<EngineDiagnostic>,
    pub value: Option<T>,
}

impl<T> EngineSection<T> {
    /// Change the payload type while retaining the stage's evidence.
    pub fn map<U>(self, convert: impl FnOnce(T) -> U) -> EngineSection<U> {
        EngineSection {
            schema: self.schema,
            completeness: self.completeness,
            budget_used: self.budget_used,
            diagnostics: self.diagnostics,
            value: self.value.map(convert),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn engine_sections_keep_schema_budget_and_diagnostics_in_every_state() {
        for (completeness, name, value) in [
            (
                EngineCompleteness::Complete,
                "complete",
                Some(vec!["first"]),
            ),
            (EngineCompleteness::Partial, "partial", Some(vec!["first"])),
            (EngineCompleteness::Unsupported, "unsupported", None),
            (EngineCompleteness::Failed, "failed", None),
        ] {
            let expected_len = value.as_ref().map(Vec::len);
            let section = EngineSection {
                schema: STRINGS_SCHEMA,
                completeness,
                budget_used: vec![EngineBudget {
                    metric: "items".into(),
                    used: 1,
                    unit: "items".into(),
                    limit: Some(1),
                }],
                diagnostics: vec![EngineDiagnostic {
                    code: "fixture.diagnostic".into(),
                    message: "An example diagnostic.".into(),
                }],
                value,
            };
            let section = section.map(|items| items.len());
            let report = serde_json::to_value(BTreeMap::from([(EngineId::Strings, section)]))
                .expect("engine sections serialize as a map");
            let decoded: BTreeMap<EngineId, EngineSection<usize>> =
                serde_json::from_value(report.clone()).expect("typed worker replies round trip");
            assert_eq!(decoded[&EngineId::Strings].value, expected_len);
            assert_eq!(serde_json::to_value(decoded).unwrap(), report);
            assert_eq!(report["strings"]["stage"], 1);
            assert_eq!(
                report["strings"]["value_schema"],
                crate::strings::SCHEMA_VERSION
            );
            assert_eq!(report["strings"]["completeness"], name);
            assert_eq!(
                report["strings"]["budget_used"],
                json!([{"metric": "items", "used": 1, "unit": "items", "limit": 1}])
            );
            assert_eq!(
                report["strings"]["diagnostics"][0]["code"],
                "fixture.diagnostic"
            );
            assert_eq!(
                report["strings"]["value"].is_null(),
                matches!(
                    completeness,
                    EngineCompleteness::Unsupported | EngineCompleteness::Failed
                )
            );
        }
    }
}
