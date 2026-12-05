//! Static T04-M8 comparison of Evidence pseudocode and Ghidra 12.2.
//!
//! Each row comes from the accepted ordinary-v1 freeze and uses the same
//! DLL and entry RVA on both sides. A render with incomplete source mapping
//! contributes to the rendered totals, but cannot satisfy the complete gate.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use aletheia_core::analysis::MAX_INSTRUCTION_COUNT;
use aletheia_core::cli::report::{self, Request};
use aletheia_core::decompile::ast;
use aletheia_core::interop::backend::TailBoundary;
use aletheia_core::pe::{self, PeInfo};
use serde::{Deserialize, Serialize};

use super::{scorecard::SourceDigest, verified_sources};
use crate::build::{pe::MACHINE_AMD64, sha256_hex};
use crate::envelope::{EnvelopeError, read_bounded};
use crate::freeze::{FreezeRecord, MAX_FREEZE_BYTES, RECORD_PATH};
use crate::manifest::{Corpus, VariantId};
use crate::truth::{Confidence, FunctionTruth, MAX_TRUTH_BYTES, Truth};

const FREEZE_SHA256: &str = "dc8fac7dbfffe726813132992cb1128deeb72ec958f2e031078be00761a70fa5";
const BACKEND_VERSION: &str = "12.2";
const MAX_REPORT_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct StructureError(String);

#[derive(Debug, Serialize)]
pub struct Scorecard {
    pub format: &'static str,
    pub schema_version: u32,
    pub freeze_sha256: String,
    pub source_sets: Vec<SourceDigest>,
    pub ghidra_version: &'static str,
    pub instruction_limit: u32,
    pub summary: Summary,
    pub by_recipe: BTreeMap<String, Summary>,
    pub rows: Vec<Row>,
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub variant: VariantId,
    pub name: String,
    pub rva: u64,
    pub sample_sha256: String,
    pub truth_sha256: String,
    pub aletheia: Outcome,
    pub ghidra: Outcome,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Complete(Rendering),
    Partial(Rendering),
    Missing { reason: &'static str },
    Invalid { reason: String },
}

impl Outcome {
    fn rendering(&self) -> Option<&Rendering> {
        match self {
            Self::Complete(rendering) | Self::Partial(rendering) => Some(rendering),
            Self::Missing { .. } | Self::Invalid { .. } => None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Rendering {
    pub gotos: usize,
    pub source_anchors: usize,
    pub anchors_outside_truth: Vec<u64>,
    pub diagnostics: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native: Option<NativeMetrics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tail_boundary: Option<TailBoundary>,
}

#[derive(Debug, Serialize)]
pub struct NativeMetrics {
    pub max_depth: u32,
    pub duplicated_stmts: u32,
    pub budget_stops: u32,
    pub unresolved_transfers: usize,
    pub fallback_regions: Vec<ast::FallbackRegion>,
    pub instructions_outside_truth: Vec<u64>,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub frozen_rows: usize,
    pub aletheia_complete_rows: usize,
    pub ghidra_complete_rows: usize,
    pub paired_rendering: GotoTotals,
    pub paired_complete: GotoTotals,
    pub aletheia_max_depth: u32,
    pub aletheia_duplicated_stmts: u64,
    pub rendered_corpus_goto_test: Option<bool>,
    pub complete_corpus_goto_test: Option<bool>,
}

#[derive(Debug, Default, Serialize)]
pub struct GotoTotals {
    pub rows: usize,
    pub aletheia: usize,
    pub ghidra: usize,
}

impl GotoTotals {
    fn record(&mut self, native: &Rendering, ghidra: &Rendering) {
        self.rows += 1;
        self.aletheia += native.gotos;
        self.ghidra += ghidra.gotos;
    }

    fn gate(&self, expected_rows: usize) -> Option<bool> {
        (expected_rows != 0 && self.rows == expected_rows).then_some(self.aletheia <= self.ghidra)
    }
}

impl Summary {
    fn record(&mut self, row: &Row) {
        self.frozen_rows += 1;
        self.aletheia_complete_rows += usize::from(matches!(row.aletheia, Outcome::Complete(_)));
        self.ghidra_complete_rows += usize::from(matches!(row.ghidra, Outcome::Complete(_)));
        if let (Some(native), Some(ghidra)) = (row.aletheia.rendering(), row.ghidra.rendering()) {
            self.paired_rendering.record(native, ghidra);
        }
        if let (Outcome::Complete(native), Outcome::Complete(ghidra)) = (&row.aletheia, &row.ghidra)
        {
            self.paired_complete.record(native, ghidra);
        }
        if let Some(metrics) = row
            .aletheia
            .rendering()
            .and_then(|view| view.native.as_ref())
        {
            self.aletheia_max_depth = self.aletheia_max_depth.max(metrics.max_depth);
            self.aletheia_duplicated_stmts += u64::from(metrics.duplicated_stmts);
        }
    }

    fn finish(&mut self) {
        self.rendered_corpus_goto_test = self.paired_rendering.gate(self.frozen_rows);
        self.complete_corpus_goto_test = self.paired_complete.gate(self.frozen_rows);
    }
}

/// Score the verified on-disk freeze and cached build outputs. The comparator
/// directory contains one `<variant>/<rva:08x>.json` per exported Ghidra
/// report. No sample, compiler, or Ghidra process is run by the scorer.
pub fn score(
    repo: &Path,
    build_cache: &Path,
    ghidra_reports: &Path,
) -> Result<Scorecard, StructureError> {
    let source_sets = verified_sources(repo).map_err(|error| StructureError(error.to_string()))?;
    let freeze_path = repo.join(RECORD_PATH);
    let freeze_bytes = checked_bytes(&freeze_path, MAX_FREEZE_BYTES, FREEZE_SHA256)?;
    let freeze = FreezeRecord::from_slice(&freeze_bytes, &freeze_path)
        .map_err(|error| StructureError(error.to_string()))?;
    if freeze.status != "accepted" {
        return Err(StructureError("ordinary-v1 is not accepted".into()));
    }
    let corpus = Corpus::load(repo).map_err(|error| StructureError(error.to_string()))?;
    let mismatches = freeze
        .check_sources(&corpus, &freeze.toolchain)
        .map_err(|error| StructureError(error.to_string()))?;
    if let Some(first) = mismatches.first() {
        return Err(StructureError(format!("{}: {}", first.path, first.what)));
    }

    let mut rows = Vec::new();
    let mut summary = Summary::default();
    let mut by_recipe = BTreeMap::<String, Summary>::new();
    for variant in freeze.variants {
        let truth_path = repo.join(&variant.truth.path);
        let truth_bytes = checked_bytes(&truth_path, MAX_TRUTH_BYTES, &variant.truth.sha256)?;
        let truth = Truth::from_slice(&truth_bytes, &truth_path)
            .map_err(|error| StructureError(error.to_string()))?;
        let entries = truth
            .functions
            .iter()
            .map(|f| f.rva)
            .collect::<BTreeSet<_>>();
        if truth.variant != variant.variant
            || truth_bytes.len() as u64 != variant.truth.bytes
            || truth.functions.len() != variant.identities as usize
            || entries.len() != truth.functions.len()
            || truth
                .functions
                .iter()
                .any(|f| f.confidence != Confidence::Exact)
        {
            return Err(StructureError(format!(
                "{}: frozen identity mismatch",
                variant.variant
            )));
        }

        let dll_path = build_cache
            .join(&variant.input_digest)
            .join("build")
            .join(format!("{}.dll", variant.variant.program()));
        let raw = checked_bytes(&dll_path, MAX_PE_LIMIT, &variant.dll_sha256)?;
        let image = pe::parse_bytes(&raw);
        if !image.ok || !image.is_dll || image.machine != MACHINE_AMD64 {
            return Err(StructureError(format!(
                "{}: expected an AMD64 PE DLL",
                variant.variant
            )));
        }
        let variant_name = variant.variant.to_string();
        let report_dir = ghidra_reports.join(&variant_name);
        let recipe = by_recipe
            .entry(variant.variant.recipe().to_owned())
            .or_default();
        for function in truth.functions {
            if !inside(&function, function.rva, 1)
                || !executable_byte(&image, raw.len(), function.rva)
            {
                return Err(StructureError(format!(
                    "{variant_name}: invalid frozen entry {:#x}",
                    function.rva
                )));
            }
            let request = Request {
                address: function.rva,
                count: MAX_INSTRUCTION_COUNT,
                ast: true,
                ir: true,
                ..Request::default()
            };
            let native = report::analyze_bytes(variant_name.clone(), raw.clone(), &request);
            let ghidra_path = report_dir.join(format!("{:08x}.json", function.rva));
            let aletheia = measure_native(native, &image, &function).unwrap_or_else(invalid);
            let ghidra = measure_ghidra(&ghidra_path, &variant.dll_sha256, &image, &raw, &function)
                .unwrap_or_else(invalid);
            let row = Row {
                variant: variant.variant.clone(),
                rva: function.rva,
                name: function.name,
                sample_sha256: variant.dll_sha256.clone(),
                truth_sha256: variant.truth.sha256.clone(),
                aletheia,
                ghidra,
            };
            summary.record(&row);
            recipe.record(&row);
            rows.push(row);
        }
    }
    if rows.len() != freeze.totals.rows as usize {
        return Err(StructureError("frozen row total does not match".into()));
    }
    summary.finish();
    by_recipe.values_mut().for_each(Summary::finish);
    verified_sources(repo).map_err(|error| StructureError(error.to_string()))?;
    Ok(Scorecard {
        format: "aletheia.t04-structure-scorecard",
        schema_version: 1,
        freeze_sha256: FREEZE_SHA256.to_owned(),
        source_sets: source_sets
            .into_iter()
            .map(|set| SourceDigest {
                path: set.path,
                files: set.files,
                sha256: set.sha256,
            })
            .collect(),
        ghidra_version: BACKEND_VERSION,
        instruction_limit: MAX_INSTRUCTION_COUNT,
        summary,
        by_recipe,
        rows,
    })
}

const MAX_PE_LIMIT: u64 = crate::build::pe::MAX_IMAGE_BYTES as u64;

fn checked_bytes(path: &Path, limit: u64, digest: &str) -> Result<Vec<u8>, StructureError> {
    let bytes = read_bounded(path, limit)
        .map_err(|error| StructureError(format!("{}: {error:?}", path.display())))?;
    if sha256_hex(&bytes) != digest {
        return Err(StructureError(format!(
            "{}: SHA-256 differs",
            path.display()
        )));
    }
    Ok(bytes)
}

fn invalid(reason: String) -> Outcome {
    Outcome::Invalid { reason }
}

fn measure_native(
    report: report::Report,
    image: &PeInfo,
    function: &FunctionTruth,
) -> Result<Outcome, String> {
    if !report.errors.is_empty() {
        return Err(report
            .errors
            .iter()
            .map(|e| format!("{}: {}", e.stage, e.message))
            .collect::<Vec<_>>()
            .join("\n"));
    }
    let (Some(pe), Some(disasm), Some(view), Some(ir)) =
        (report.pe, report.disassembly, report.decompiled, report.ir)
    else {
        return Err("native report lacks PE, disassembly, pseudocode, or IR".into());
    };
    if report.schema_version != 1
        || pe.machine != image.machine
        || pe.image_base != image.image_base
        || u64::from(disasm.base_rva) != function.rva
    {
        return Err("native report identity differs".into());
    }
    let (Some(ast), Some(flow)) = (view.ast, view.control_flow) else {
        return Err("native report lacks AST or control-flow metrics".into());
    };
    let violations = ast::check::validate(&ast, Some(&ir));
    if let Some(first) = violations.first() {
        return Err(format!("invalid Evidence AST: {first:?}"));
    }
    let gotos = rendered_gotos(&view.source);
    if gotos != flow.gotos || gotos != ast.metrics.gotos as usize {
        return Err("native source, renderer, and AST goto counts disagree".into());
    }
    let anchors = source_anchors(
        &view.source,
        view.source_locations
            .into_iter()
            .map(|location| (location.line, location.address)),
        image.image_base,
    )?;
    let anchors_outside_truth = outside_truth(function, &anchors);
    let mut instructions_outside_truth = BTreeSet::new();
    for instruction in &ir.instructions {
        let rva = instruction
            .source
            .va
            .checked_sub(image.image_base)
            .ok_or("lifted instruction below image base")?;
        if !inside(function, rva, u64::from(instruction.source.byte_len)) {
            instructions_outside_truth.insert(rva);
        }
    }
    let complete = disasm.diagnostics.complete
        && ast.metrics.budget_stops == 0
        && flow.unresolved_transfers == 0
        && !anchors.is_empty()
        && !ir.instructions.is_empty()
        && anchors_outside_truth.is_empty()
        && instructions_outside_truth.is_empty();
    let mut diagnostics = view.warnings;
    if !disasm.diagnostics.complete {
        diagnostics.push(format!(
            "incomplete disassembly: {:?}",
            disasm.diagnostics.stop_reason
        ));
    }
    if ir.instructions.is_empty() {
        diagnostics.push("no lifted instructions".into());
    }
    Ok(classify(
        complete,
        Rendering {
            gotos,
            source_anchors: anchors.len(),
            anchors_outside_truth,
            diagnostics,
            native: Some(NativeMetrics {
                max_depth: ast.metrics.max_depth,
                duplicated_stmts: ast.metrics.duplicated_stmts,
                budget_stops: ast.metrics.budget_stops,
                unresolved_transfers: flow.unresolved_transfers,
                fallback_regions: ast.metrics.fallback_regions,
                instructions_outside_truth: instructions_outside_truth.into_iter().collect(),
            }),
            report_sha256: None,
            tail_boundary: None,
        },
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GhidraReport {
    format: String,
    schema_version: u32,
    backend: String,
    backend_version: String,
    sample_sha256: String,
    pe_machine: u16,
    entry_rva: u64,
    #[serde(rename = "name")]
    _name: String,
    source: String,
    source_locations: Vec<GhidraLocation>,
    warnings: Vec<String>,
    #[serde(default)]
    tail_boundary: Option<TailBoundary>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GhidraLocation {
    line: usize,
    rva: u64,
}

fn measure_ghidra(
    path: &Path,
    digest: &str,
    image: &PeInfo,
    raw: &[u8],
    function: &FunctionTruth,
) -> Result<Outcome, String> {
    let bytes = match read_bounded(path, MAX_REPORT_BYTES) {
        Ok(bytes) => bytes,
        Err(EnvelopeError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Outcome::Missing {
                reason: "Ghidra report missing",
            });
        }
        Err(error) => return Err(format!("cannot read Ghidra report: {error:?}")),
    };
    let report: GhidraReport = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    if report.format != "aletheia-backend-decompilation"
        || report.schema_version != 1
        || report.backend != "ghidra"
        || report.backend_version != BACKEND_VERSION
        || report.sample_sha256 != digest
        || report.pe_machine != image.machine
        || report.entry_rva != function.rva
    {
        return Err("Ghidra report identity differs".into());
    }
    let anchors = source_anchors(
        &report.source,
        report
            .source_locations
            .into_iter()
            .map(|location| (location.line, location.rva)),
        0,
    )?;
    if anchors
        .iter()
        .any(|&rva| !executable_byte(image, raw.len(), rva))
    {
        return Err("Ghidra source anchor is not a unique file-backed executable address".into());
    }
    if let Some(boundary) = &report.tail_boundary {
        let entry = u32::try_from(function.rva).map_err(|_| "Invalid Ghidra tail entry")?;
        if !matches!(function.chunks.as_slice(), [chunk]
            if chunk.start == function.rva && chunk.size == boundary.jump_bytes.len() as u64)
            || !boundary.matches_report(
                &report.backend,
                report.pe_machine,
                entry,
                anchors.iter().map(|&rva| rva as u32),
            )
            || !boundary.matches_image(entry, image, raw)
        {
            return Err(
                "Ghidra tail boundary differs from the frozen instruction and range".into(),
            );
        }
    }
    let anchors_outside_truth = outside_truth(function, &anchors);
    let complete =
        report.warnings.is_empty() && !anchors.is_empty() && anchors_outside_truth.is_empty();
    Ok(classify(
        complete,
        Rendering {
            gotos: rendered_gotos(&report.source),
            source_anchors: anchors.len(),
            anchors_outside_truth,
            diagnostics: report.warnings,
            native: None,
            report_sha256: Some(sha256_hex(&bytes)),
            tail_boundary: report.tail_boundary,
        },
    ))
}

fn classify(complete: bool, mut rendering: Rendering) -> Outcome {
    if rendering.source_anchors == 0 {
        rendering.diagnostics.push("no source anchors".into());
    }
    if complete {
        Outcome::Complete(rendering)
    } else {
        Outcome::Partial(rendering)
    }
}

fn source_anchors(
    source: &str,
    locations: impl IntoIterator<Item = (usize, u64)>,
    base: u64,
) -> Result<BTreeSet<u64>, String> {
    if source.trim().is_empty() {
        return Err("decompilation report has no source".into());
    }
    let lines = source.lines().count();
    let mut seen_lines = BTreeSet::new();
    let mut anchors = BTreeSet::new();
    for (line, address) in locations {
        let rva = address
            .checked_sub(base)
            .filter(|&rva| (1..=u64::from(u32::MAX)).contains(&rva));
        let Some(rva) = rva.filter(|_| (1..=lines).contains(&line) && seen_lines.insert(line))
        else {
            return Err("invalid decompilation source location".into());
        };
        anchors.insert(rva);
    }
    Ok(anchors)
}

fn executable_byte(image: &PeInfo, image_len: usize, rva: u64) -> bool {
    let Ok(rva) = u32::try_from(rva) else {
        return false;
    };
    let mut owners = image
        .sections
        .iter()
        .filter(|section| section.contains_rva(rva));
    owners.next().is_some_and(|section| {
        let delta = rva - section.vaddr;
        section.executable
            && section.raw_ptr != 0
            && delta < section.raw_size
            && u64::from(section.raw_ptr) + u64::from(delta) < image_len as u64
    }) && owners.next().is_none()
}

fn inside(function: &FunctionTruth, rva: u64, len: u64) -> bool {
    function.chunks.iter().any(|chunk| {
        rva.checked_sub(chunk.start)
            .and_then(|offset| offset.checked_add(len))
            .is_some_and(|end| end <= chunk.size)
    })
}

fn outside_truth(function: &FunctionTruth, anchors: &BTreeSet<u64>) -> Vec<u64> {
    anchors
        .iter()
        .copied()
        .filter(|&rva| !inside(function, rva, 1))
        .collect()
}

// Skip C-style comments and quoted literals before classifying whole words.
fn rendered_gotos(source: &str) -> usize {
    let mut chars = source.char_indices().peekable();
    let mut count = 0;
    let word = |ch: char| ch.is_alphanumeric() || ch == '_';
    while let Some((start, ch)) = chars.next() {
        match ch {
            '/' if chars.next_if(|&(_, ch)| ch == '/').is_some() => {
                while chars
                    .next_if(|&(_, ch)| !matches!(ch, '\r' | '\n'))
                    .is_some()
                {}
            }
            '/' if chars.next_if(|&(_, ch)| ch == '*').is_some() => {
                while let Some((_, ch)) = chars.next() {
                    if ch == '*' && chars.next_if(|&(_, ch)| ch == '/').is_some() {
                        break;
                    }
                }
            }
            '"' | '\'' => {
                while let Some((_, next)) = chars.next() {
                    if next == ch {
                        break;
                    }
                    if next == '\\' {
                        chars.next();
                    }
                }
            }
            _ if word(ch) => {
                while chars.next_if(|&(_, ch)| word(ch)).is_some() {}
                let end = chars.peek().map_or(source.len(), |&(offset, _)| offset);
                count += usize::from(&source[start..end] == "goto");
            }
            _ => {}
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_goto_tokens() {
        assert_eq!(
            rendered_gotos(
                r#"goto yes; /* goto */ "a \" goto"; '\''; // goto
            goto no; gotos(); _goto = goto_42 + éagoto; /* goto"#
            ),
            2
        );
    }

    #[test]
    fn validates_anchor_lines_and_rvas() {
        assert!(source_anchors("line", [(1, 0x1001), (1, 0x1002)], 0x1000).is_err());
        assert!(source_anchors("line", [(2, 0x1001)], 0x1000).is_err());
        assert!(source_anchors("line", [(1, 0x1000)], 0x1000).is_err());
        assert_eq!(
            source_anchors("one\ntwo", [(1, 0x1001), (2, 0x1001)], 0x1000).unwrap(),
            BTreeSet::from([1])
        );
    }

    #[test]
    fn incomplete_rows_cannot_satisfy_the_complete_gate() {
        let mut summary = Summary::default();
        let rendering = |gotos, source_anchors| Rendering {
            gotos,
            source_anchors,
            anchors_outside_truth: Vec::new(),
            diagnostics: Vec::new(),
            native: None,
            report_sha256: None,
            tail_boundary: None,
        };
        let mut row = Row {
            variant: VariantId::new("example", "msvc-o2-ord").unwrap(),
            name: "f".into(),
            rva: 1,
            sample_sha256: String::new(),
            truth_sha256: String::new(),
            aletheia: classify(true, rendering(1, 1)),
            ghidra: classify(false, rendering(2, 0)),
        };
        summary.record(&row);
        summary.finish();
        assert_eq!(summary.paired_rendering.rows, 1);
        assert_eq!(summary.paired_complete.rows, 0);
        assert_eq!(summary.rendered_corpus_goto_test, Some(true));
        assert_eq!(summary.complete_corpus_goto_test, None);
        row.ghidra = Outcome::Missing { reason: "test" };
        summary.record(&row);
        summary.finish();
        assert_eq!(summary.rendered_corpus_goto_test, None);
    }
}
