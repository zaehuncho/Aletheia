//! Optional YARA-X evaluation over a pinned PE's file bytes.

use crate::{
    analysis::AnalysisSnapshot,
    cancellation::{Cancellation, Cancelled},
    pe::metadata::Span,
};
use serde::{Deserialize, Serialize};

pub const AVAILABLE: bool = cfg!(feature = "yara-rules");
pub const MAX_SOURCE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub rule_source_sha256: String,
    pub matching_rule_count: usize,
    pub rules: Vec<RuleHit>,
    pub reference_scan: super::ReferenceScan,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleHit {
    pub identifier: String,
    pub tags: Vec<String>,
    pub pattern_match_count: usize,
    pub matches: Vec<PatternHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternHit {
    pub pattern: String,
    pub span: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("YARA-X rules are disabled in this build.")]
    Disabled,
    #[error("YARA-X rules require a valid PE sample.")]
    InvalidPe,
    #[error("Choose a nonempty UTF-8 YARA rule file of at most {MAX_SOURCE_BYTES} bytes.")]
    SourceSize,
    #[error("YARA-X compilation failed:\n{0}")]
    Compile(String),
    #[error("YARA-X scan failed: {0}")]
    Scan(String),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

#[cfg(not(feature = "yara-rules"))]
pub(crate) fn inspect(
    _snapshot: &AnalysisSnapshot,
    _raw: &[u8],
    _source: &str,
    cancel: Cancellation<'_>,
) -> Result<Report, Error> {
    cancel.check()?;
    Err(Error::Disabled)
}

#[cfg(feature = "yara-rules")]
pub(crate) fn inspect(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    source: &str,
    cancel: Cancellation<'_>,
) -> Result<Report, Error> {
    use sha2::{Digest, Sha256};
    use std::time::Duration;

    const MAX_RULE_HITS: usize = 128;
    const MAX_MATCHES_PER_RULE: usize = 64;
    const MAX_MATCHES: usize = 2048;

    cancel.check()?;
    if !snapshot.pe.ok {
        return Err(Error::InvalidPe);
    }
    if source.len() > MAX_SOURCE_BYTES || source.trim().is_empty() {
        return Err(Error::SourceSize);
    }
    let mut compiler = yara_x::Compiler::new();
    compiler.enable_includes(false).max_warnings(16);
    compiler
        .add_source(yara_x::SourceCode::from(source).with_origin("selected rule file"))
        .map_err(|error| Error::Compile(diagnostic(error)))?;
    cancel.check()?;
    let mut warnings: Vec<_> = compiler.warnings().iter().map(diagnostic).collect();
    let rules = compiler.build();
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.set_timeout(Duration::from_secs(5));
    let result = scanner
        .scan(raw)
        .map_err(|error| Error::Scan(diagnostic(error)))?;
    cancel.check()?;
    // Reporting caps must not alter predicates that count or index matches.
    let hits = result.matching_rules();
    let matching_rule_count = hits.len();
    let mut coverage = super::ReferenceScan::default();
    let mut report_rules = Vec::new();
    let mut remaining = MAX_MATCHES;
    for rule in hits.take(MAX_RULE_HITS) {
        cancel.check()?;
        let mut hit = RuleHit {
            identifier: rule.identifier().into(),
            tags: rule.tags().map(|tag| tag.identifier().into()).collect(),
            pattern_match_count: 0,
            matches: Vec::new(),
        };
        for pattern in rule.patterns() {
            let matches = pattern.matches();
            hit.pattern_match_count += matches.len();
            let limit = (MAX_MATCHES_PER_RULE - hit.matches.len()).min(remaining);
            for matched in matches.take(limit) {
                cancel.check()?;
                let range = matched.range();
                hit.matches.push(PatternHit {
                    pattern: pattern.identifier().into(),
                    span: Span {
                        rva: None,
                        file_offset: range.start,
                        size: range.len(),
                    },
                    section: None,
                    function_rva: None,
                });
                remaining -= 1;
            }
        }
        report_rules.push(hit);
    }
    if report_rules
        .iter()
        .flat_map(|rule| &rule.matches)
        .any(|hit| hit.span.size != 0)
    {
        let code = super::evidence::scan(snapshot, &mut warnings, cancel)?;
        let evidence = super::evidence::Index::new(
            raw,
            &snapshot.pe,
            &snapshot.x64_function_table,
            &code,
            cancel,
        )?;
        for hit in report_rules.iter_mut().flat_map(|rule| &mut rule.matches) {
            cancel.check()?;
            let start = hit.span.file_offset;
            let (span, section, function_rva) =
                evidence.locate_pattern(start..start + hit.span.size);
            hit.span = span;
            hit.section = section.map(str::to_owned);
            hit.function_rva = function_rva;
        }
        coverage = code.coverage;
    }
    Ok(Report {
        rule_source_sha256: format!("{:x}", Sha256::digest(source.as_bytes())),
        matching_rule_count,
        rules: report_rules,
        reference_scan: coverage,
        warnings,
    })
}

#[cfg(feature = "yara-rules")]
fn diagnostic(value: impl std::fmt::Display) -> String {
    const MAX_DIAGNOSTIC_BYTES: usize = 4096;
    let mut message = value.to_string();
    if message.len() > MAX_DIAGNOSTIC_BYTES {
        message.truncate(message.floor_char_boundary(MAX_DIAGNOSTIC_BYTES));
        message.push('…');
    }
    message
}
