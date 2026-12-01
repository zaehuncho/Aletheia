//! Identify known library bodies at independently discovered PE function entries.

use crate::{
    analysis::AnalysisSnapshot,
    cancellation::{Cancellation, Cancelled},
    identify::{
        catalog::{AMD64, I386, MAX_ALIASES, SetCollection},
        matcher::{self, Budget, IncompleteReason, Match, Matcher, body_span},
    },
    pe,
};
use pe::{function_catalog::FunctionSource, metadata::Span};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

const MAX_REPORTED_MATCHES: usize = 4096;

pub use crate::identify::catalog::Archive;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub toolset: String,
    pub sdk: String,
    pub tested_candidates: usize,
    pub ambiguous_candidates: usize,
    pub omitted_matches: usize,
    pub matches: Vec<LibraryFunction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alias_sets: Vec<AliasSet>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_alias_sets: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub verify_budget_hits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hash_budget_hits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unindexed_signatures: usize,
    pub reference_scan: crate::triage::ReferenceScan,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryFunction {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<crate::symbols::DemangledName>,
    pub body: Span,
    pub body_sha256: String,
    pub archive: Archive,
    pub archive_file_offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<Basis>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<FunctionSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_site: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Exact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasSet {
    pub rva: u32,
    pub component: String,
    pub names: Vec<String>,
    pub bodies: Vec<Span>,
    pub set_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_names: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Default)]
struct Candidate {
    sources: Vec<FunctionSource>,
    call_site: Option<Span>,
}

pub(crate) fn inspect(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    cancel.check()?;
    if !snapshot.pe.ok || snapshot.pe.machine != AMD64 {
        return Ok(warning(
            "The bundled MSVC library fingerprints apply to valid Windows x64 PEs.",
        ));
    }
    static SETS: OnceLock<Option<SetCollection>> = OnceLock::new();
    static MATCHER: OnceLock<Matcher<'static>> = OnceLock::new();
    let Some(sets) = SETS.get_or_init(|| SetCollection::bundled().ok()).as_ref() else {
        return Ok(warning(
            "The bundled MSVC library fingerprint catalog could not be read.",
        ));
    };
    let matcher = MATCHER.get_or_init(|| {
        Matcher::new(sets, AMD64, Cancellation::NEVER).expect("non-cancellable bundled index")
    });
    inspect_indexed(snapshot, raw, sets, matcher, cancel)
}

/// Match analyst-supplied data-only signature sets against this snapshot.
pub fn inspect_with_sets(
    snapshot: &AnalysisSnapshot,
    sets: &SetCollection,
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    cancel.check()?;
    if !snapshot.pe.ok || !matches!(snapshot.pe.machine, AMD64 | I386) {
        return Ok(warning(
            "Library signatures apply to valid Windows x86 and x64 PEs.",
        ));
    }
    let Some(raw) = snapshot.file_bytes(0..snapshot.byte_len()) else {
        return Ok(warning("The snapshot has no file-backed image bytes."));
    };
    let matcher = Matcher::new(sets, snapshot.pe.machine, cancel)?;
    inspect_indexed(snapshot, raw, sets, &matcher, cancel)
}

fn warning(message: &str) -> Report {
    Report {
        warnings: vec![message.into()],
        ..Report::default()
    }
}

fn inspect_indexed(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    sets: &SetCollection,
    matcher: &Matcher<'_>,
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    let pe = &snapshot.pe;
    let Some(set) = sets.sets().iter().find(|set| set.machine == pe.machine) else {
        return Ok(warning("No signature set applies to this PE machine."));
    };
    let mut report = Report {
        toolset: set.toolset.clone(),
        sdk: set.sdk.clone(),
        unindexed_signatures: matcher.unindexed_signatures(),
        ..Report::default()
    };
    let mut candidates: BTreeMap<_, _> = snapshot
        .function_catalog
        .candidates
        .iter()
        .map(|candidate| {
            (
                candidate.rva,
                Candidate {
                    sources: candidate.sources.clone(),
                    call_site: None,
                },
            )
        })
        .collect();
    let scan = crate::triage::evidence::scan(snapshot, &mut report.warnings, cancel)?;
    let rva = |va: u64| u32::try_from(va.checked_sub(pe.image_base)?).ok();
    let mut furthest_end = 0;
    for (index, instruction) in scan.instructions.iter().enumerate() {
        cancel.check()?;
        let Some(end) = instruction.checked_end() else {
            continue;
        };
        let overlaps = instruction.address < furthest_end
            || scan
                .instructions
                .get(index + 1)
                .is_some_and(|next| next.address < end);
        furthest_end = furthest_end.max(end);
        if overlaps || !instruction.is_direct_near_call {
            continue;
        }
        if let Some(target) = instruction.target.and_then(rva)
            && let Some(call) = rva(instruction.address)
                .and_then(|rva| body_span(raw, pe, rva, instruction.size as usize))
            && raw.get(call.file_offset..call.file_offset + call.size)
                == Some(instruction.bytes.as_slice())
        {
            candidates
                .entry(target)
                .or_default()
                .call_site
                .get_or_insert(call);
        }
    }
    report.reference_scan = scan.coverage;
    let mut ranges = snapshot.x64_function_table.ranges.iter().peekable();
    let mut active = BTreeSet::new();
    let mut budget = Budget::default();
    for (rva, candidate) in candidates {
        cancel.check()?;
        while let Some(range) = ranges.next_if(|range| range.start_rva <= rva) {
            active.insert((range.end_rva, range.start_rva));
        }
        while active.first().is_some_and(|&(end, _)| end <= rva) {
            active.pop_first();
        }
        let containing = active.first().copied();
        if active.len() > 1 || containing.is_some_and(|(_, start)| start != rva) {
            continue;
        }
        let bounds = matcher::Candidate {
            rva,
            recorded_end: containing.map(|(end, _)| end),
            next_range: ranges.peek().map_or(u32::MAX, |range| range.start_rva),
            reference_confirmed: false,
        };
        match matcher.check(raw, pe, bounds, &mut budget, cancel)? {
            Match::Missing | Match::Incomplete(IncompleteReason::VerificationBudget) => {}
            Match::Incomplete(
                IncompleteReason::HashBudget | IncompleteReason::UnindexedSignatures,
            ) => break,
            Match::ComponentAmbiguous => report.ambiguous_candidates += 1,
            Match::AliasSet(hits) => {
                report.ambiguous_candidates += 1;
                if report.alias_sets.len() == MAX_REPORTED_MATCHES {
                    report.omitted_alias_sets += 1;
                } else {
                    report.alias_sets.push(alias_set(rva, &hits));
                }
            }
            Match::Unique { .. } if report.matches.len() == MAX_REPORTED_MATCHES => {
                report.omitted_matches += 1
            }
            Match::Unique { hit, body_sha256 } => {
                let name = hit.names().next().expect("validated exact signature name");
                let v2 = hit.set.schema == 2;
                let sources = hit.signature.sources();
                // Schema 1 historically retains the last archive row for a
                // duplicate name. The bundled file orders those rows canonically.
                let &(archive_index, archive_file_offset) =
                    if v2 { sources.first() } else { sources.last() }
                        .expect("validated archive source");
                report.matches.push(LibraryFunction {
                    name: name.into(),
                    demangled: crate::symbols::demangle(name),
                    body: hit.body,
                    body_sha256: format!(
                        "{:x}",
                        sha2::digest::Output::<sha2::Sha256>::from(body_sha256)
                    ),
                    archive: hit
                        .set
                        .archive(archive_index)
                        .expect("validated archive index")
                        .clone(),
                    archive_file_offset,
                    set_id: v2.then(|| hit.set.id.clone()),
                    masked_bytes: v2.then(|| hit.signature.masked_bytes()),
                    basis: v2.then_some(Basis::Exact),
                    sources: candidate.sources,
                    call_site: candidate.call_site,
                });
            }
        }
    }
    let coverage = budget.coverage();
    report.tested_candidates = coverage.tested;
    report.verify_budget_hits = coverage.verify_budget_hits;
    report.hash_budget_hits = coverage.hash_budget_hits;
    Ok(report)
}

fn alias_set(rva: u32, hits: &[matcher::Hit<'_>]) -> AliasSet {
    let names: BTreeSet<_> = hits.iter().flat_map(matcher::Hit::names).collect();
    let omitted_names = names.len().saturating_sub(MAX_ALIASES);
    let mut bodies: Vec<_> = hits.iter().map(|hit| hit.body).collect();
    bodies.sort_unstable_by_key(|span| span.size);
    bodies.dedup();
    let set_ids: BTreeSet<_> = hits.iter().map(|hit| hit.set.id.as_str()).collect();
    AliasSet {
        rva,
        component: hits[0].set.component.clone(),
        names: names
            .into_iter()
            .take(MAX_ALIASES)
            .map(str::to_owned)
            .collect(),
        bodies,
        set_ids: set_ids.into_iter().map(str::to_owned).collect(),
        omitted_names,
    }
}
