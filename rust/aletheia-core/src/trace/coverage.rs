//! Block coverage records (`COVR`), the coverage statement, and the `END `
//! chunk that carries it (T08 §4.3).
//!
//! A coverage statement says what a trace can and cannot answer: which event
//! kinds were recorded, for which threads and modules, what was dropped, and
//! which budgets stopped the run. A trace without `END ` has no statement and
//! is reported as truncated.

use super::event::BudgetKind;
use super::format::{
    FieldError, HeapBytes, Limits, MAX_LIST_ENTRIES, Sha256Digest, check_count, check_range,
    check_text,
};
use serde::{Deserialize, Serialize};

/// `module u16 | rva u32 | size u16 | hits u32`, little-endian.
pub const COVERAGE_RECORD_BYTES: usize = 12;

/// One executed block. Records are strictly ascending by `(module, rva)`
/// across all `COVR` chunks. `hits` counts observed executions and is at
/// least 1; one-shot block breakpoints record 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct CoverageRecord {
    pub module: u16,
    pub rva: u32,
    pub size: u16,
    pub hits: u32,
}

impl CoverageRecord {
    pub fn key(&self) -> (u16, u32) {
        (self.module, self.rva)
    }

    pub(crate) fn validate(&self) -> Result<(), FieldError> {
        check_range(
            "coverage.size",
            u64::from(self.size),
            1,
            u64::from(u16::MAX),
        )?;
        check_range(
            "coverage.hits",
            u64::from(self.hits),
            1,
            u64::from(u32::MAX),
        )
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.module.to_le_bytes());
        out.extend_from_slice(&self.rva.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.hits.to_le_bytes());
    }

    pub(crate) fn decode(bytes: &[u8; COVERAGE_RECORD_BYTES]) -> Self {
        Self {
            module: u16::from_le_bytes([bytes[0], bytes[1]]),
            rva: u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
            size: u16::from_le_bytes([bytes[6], bytes[7]]),
            hits: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        }
    }
}

impl HeapBytes for CoverageRecord {
    fn heap_bytes(&self) -> usize {
        0
    }
}

/// Records lost to a budget or a failure, by what was lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropCount {
    pub what: String,
    pub count: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetStop {
    pub budget: BudgetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
}

/// What the trace covers. `event_kinds` lists the kinds the producer recorded
/// completely for the listed threads (all of them when `all_threads`) and
/// modules (indexes into `MODS`). `notes` states known blind spots, such as
/// direct system calls bypassing API hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageStatement {
    #[serde(default)]
    pub event_kinds: Vec<String>,
    #[serde(default)]
    pub all_threads: bool,
    #[serde(default)]
    pub threads: Vec<u32>,
    #[serde(default)]
    pub modules: Vec<u16>,
    #[serde(default)]
    pub drops: Vec<DropCount>,
    #[serde(default)]
    pub budget_stops: Vec<BudgetStop>,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl CoverageStatement {
    pub(crate) fn validate(&self, limits: &Limits) -> Result<(), FieldError> {
        let text = limits.string_bytes;
        check_count(
            "statement.event_kinds",
            self.event_kinds.len(),
            MAX_LIST_ENTRIES,
        )?;
        check_count("statement.threads", self.threads.len(), MAX_LIST_ENTRIES)?;
        check_count("statement.modules", self.modules.len(), MAX_LIST_ENTRIES)?;
        check_count("statement.drops", self.drops.len(), MAX_LIST_ENTRIES)?;
        check_count(
            "statement.budget_stops",
            self.budget_stops.len(),
            MAX_LIST_ENTRIES,
        )?;
        check_count("statement.notes", self.notes.len(), MAX_LIST_ENTRIES)?;
        for kind in &self.event_kinds {
            check_text("statement.event_kinds", kind, text)?;
        }
        for drop in &self.drops {
            check_text("statement.drops.what", &drop.what, text)?;
            check_text("statement.drops.reason", &drop.reason, text)?;
        }
        for stop in &self.budget_stops {
            check_text("statement.budget_stops.budget", stop.budget.as_str(), text)?;
        }
        for note in &self.notes {
            check_text("statement.notes", note, text)?;
        }
        Ok(())
    }
}

/// Records written per chunk kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    pub modules: u64,
    pub threads: u64,
    pub events: u64,
    pub coverage: u64,
    pub steps: u64,
    pub blobs: u64,
    pub instrumentation: u64,
    pub diagnostics: u64,
}

/// The `END ` chunk. `sha256` covers every byte of the file before the
/// `END ` chunk header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub totals: Totals,
    pub statement: CoverageStatement,
    pub sha256: Sha256Digest,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_record_layout_is_pinned() {
        let record = CoverageRecord {
            module: 0x0102,
            rva: 0x0304_0506,
            size: 0x0708,
            hits: 0x090A_0B0C,
        };
        let mut bytes = Vec::new();
        record.encode(&mut bytes);
        assert_eq!(
            bytes,
            [
                0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 0x08, 0x07, 0x0C, 0x0B, 0x0A, 0x09
            ]
        );
        let array: [u8; COVERAGE_RECORD_BYTES] = bytes.try_into().unwrap();
        assert_eq!(CoverageRecord::decode(&array), record);
    }

    #[test]
    fn coverage_records_need_a_size_and_a_hit() {
        let record = CoverageRecord {
            module: 0,
            rva: 0x1000,
            size: 1,
            hits: 1,
        };
        assert_eq!(record.validate(), Ok(()));
        assert!(CoverageRecord { size: 0, ..record }.validate().is_err());
        assert!(CoverageRecord { hits: 0, ..record }.validate().is_err());
        assert!(
            record.key()
                < CoverageRecord {
                    rva: 0x1001,
                    ..record
                }
                .key()
        );
        assert!(
            CoverageRecord {
                rva: 0xFFFF_FFFF,
                ..record
            }
            .key()
                < (1, 0)
        );
    }

    #[test]
    fn statement_lists_and_strings_are_bounded() {
        let limits = Limits::default();
        let mut statement = CoverageStatement {
            notes: vec!["n".repeat(520)],
            threads: vec![1; MAX_LIST_ENTRIES],
            ..CoverageStatement::default()
        };
        assert_eq!(statement.validate(&limits), Ok(()));
        statement.notes[0].push('n');
        assert!(matches!(
            statement.validate(&limits),
            Err(FieldError::TooLong {
                field: "statement.notes",
                ..
            })
        ));
        statement.notes.clear();
        statement.threads.push(1);
        assert!(matches!(
            statement.validate(&limits),
            Err(FieldError::TooMany {
                field: "statement.threads",
                ..
            })
        ));
    }
}
