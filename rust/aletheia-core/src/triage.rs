//! Bounded triage observations over an immutable PE snapshot.

pub mod capa;
mod entropy;
pub(crate) mod evidence;
mod signatures;
mod strings;
pub mod yara;

use crate::{
    analysis::AnalysisSnapshot,
    cancellation::{Cancellation, Cancelled},
};
use serde::{Deserialize, Serialize};

pub use entropy::{EntropyMap, EntropyWindow};
pub use evidence::{Reference, ReferenceKind, ReferenceScan, References};
pub use signatures::{SignatureHit, SignatureKind};
pub use strings::{Encoding, FoundString};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub strings: Vec<FoundString>,
    pub entropy: EntropyMap,
    pub signatures: Vec<SignatureHit>,
    pub reference_scan: ReferenceScan,
    pub warnings: Vec<String>,
}

pub(crate) fn inspect(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    cancel.check()?;
    let mut warnings = Vec::new();
    let code = evidence::scan(snapshot, &mut warnings, cancel)?;
    let evidence = evidence::Index::new(
        raw,
        &snapshot.pe,
        &snapshot.x64_function_table,
        &code,
        cancel,
    )?;
    let strings = strings::scan(raw, &evidence, &mut warnings, cancel)?;
    let entropy = entropy::scan(raw, &evidence, cancel)?;
    let signatures = signatures::scan(raw, &evidence, code.bitness, &mut warnings, cancel)?;
    Ok(Report {
        strings,
        entropy,
        signatures,
        reference_scan: code.coverage,
        warnings,
    })
}
