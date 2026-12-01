//! The ordinary-code corpus freeze record (corpus design section 3,
//! "Freeze"; WP5), format `aletheia.freeze` v1.
//!
//! `test-corpus/frozen/ordinary-v1.json` records, for corpus `ordinary-v1`:
//! the corpus `manifest_sha256`; the toolchain id and its digest; the build
//! driver and identity extractor versions; the SHA-256 of each `-ord`
//! recipe; per program the SHA-256 of its `selection.json` (vendored
//! programs only) and `inputs.json`, and the **lock**: every file under
//! `test-corpus/programs/<id>/` and `test-corpus/vendor/<id>/` (wrappers,
//! shim headers, vendored upstream files, licence texts) with its size and
//! SHA-256; and per variant the DLL, `.text`, MAP, export-table, and truth
//! SHA-256s, the `selection.json` and `inputs.json` SHA-256s, the identity
//! count, and the line-check counts. Truth documents are checked in beside
//! it, under `test-corpus/frozen/ordinary-v1/truth/<program>@<recipe>.json`.
//!
//! The record is written by the WP5 acceptance run (`tests/freeze.rs`,
//! ignored by default: it builds every variant twice and extracts its
//! identities), which also requires the regenerated record to equal the
//! checked-in one. [`FreezeRecord::check_sources`] re-hashes everything
//! that does not need a build (manifests, recipes, locks, selections,
//! plans, and the truth files), compares the record's driver version,
//! extractor version, and toolchain id with the current ones, requires its
//! recipe, program, and variant lists to be exactly the corpus's (each entry
//! once), cross-checks each variant with its program row and its truth, and
//! checks the totals, reporting each difference, so a scorer can refuse a
//! corpus, a build, or a record that drifted from its freeze.
//!
//! Status: a record written here is a **proposal** ([`PROPOSED`]). Only the
//! reviewer's acceptance makes it frozen; that change is made by hand in
//! the reviewed file, never by this code.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::build::BuildError;
use crate::build::lock::{InputFile, LockEntry, MAX_INPUT_FILE_BYTES, collect_inputs, sha256_file};
use crate::build::msvc::{DRIVER_VERSION, ToolchainId};
use crate::build::pe::ImportedModule;
use crate::envelope::{self, EnvelopeError};
use crate::identity::{ChecksumCheck, EXTRACTOR_VERSION, Extraction, LineClass};
use crate::manifest::{Corpus, VariantId};
use crate::paths;
use crate::truth::{Confidence, Truth};

/// `format` of a freeze record.
pub const FREEZE_FORMAT: &str = "aletheia.freeze";
/// The only freeze record version.
pub const FREEZE_VERSION: u32 = 1;
/// Largest freeze record, in bytes.
pub const MAX_FREEZE_BYTES: u64 = 16 * 1024 * 1024;
/// The corpus this record freezes.
pub const CORPUS_NAME: &str = "ordinary-v1";
/// The status every record this code writes carries.
pub const PROPOSED: &str = "proposed, awaiting review";
/// A record accepted by the reviewer.
pub const ACCEPTED: &str = "accepted";
/// Repository-relative path of the record.
pub const RECORD_PATH: &str = "test-corpus/frozen/ordinary-v1.json";
/// Repository-relative directory of the truth documents.
pub const TRUTH_DIR: &str = "test-corpus/frozen/ordinary-v1/truth";
/// The recipes of the ordinary-code corpus.
pub const ORDINARY_RECIPES: [&str; 2] = ["msvc-od-ord", "msvc-o2-ord"];

/// Why a freeze record could not be built, read, or checked.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FreezeError {
    #[error("{path}: {reason}")]
    Read { path: String, reason: String },
    #[error("{0}")]
    Build(#[from] BuildError),
    #[error("variant {0} is not an ordinary-code variant of the corpus")]
    UnknownVariant(String),
    #[error("{path}: required file is missing")]
    Missing { path: String },
}

impl FreezeError {
    /// A stable code naming the variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Read { .. } => "read",
            Self::Build(_) => "build",
            Self::UnknownVariant(_) => "unknown_variant",
            Self::Missing { .. } => "missing",
        }
    }
}

/// One program's frozen sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenProgram {
    pub id: String,
    /// `test-corpus/vendor/<id>/selection.json`; absent for the in-repo gap
    /// programs, whose selection is every function of their files (design
    /// section 2, rule 1 and section 1.2).
    pub selection: Option<InputFile>,
    /// `test-corpus/plans/<id>/inputs.json`.
    pub inputs: InputFile,
    /// Every file under the program and vendor directories, sorted by path.
    pub lock: Vec<InputFile>,
}

/// One variant's frozen outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenVariant {
    pub variant: VariantId,
    /// The build driver's input digest (driver version, variant, toolchain
    /// id, and every input file).
    pub input_digest: String,
    pub dll_sha256: String,
    pub text_sha256: String,
    pub map_sha256: String,
    /// SHA-256 over the sorted `name rva` lines of the export table.
    pub exports_sha256: String,
    /// The truth document: repository path, size, and SHA-256.
    pub truth: InputFile,
    pub selection_sha256: Option<String>,
    pub inputs_sha256: String,
    /// Identities (truth `functions[]` entries), one per export.
    pub identities: u32,
    pub lines_exact: u32,
    pub lines_approximate: u32,
    /// Identities whose PDB file checksum was a SHA-256 equal to the
    /// repository file.
    pub checksums_sha256: u32,
    /// Informational: static procedures of corpus objects.
    pub static_functions: Vec<String>,
    /// Informational: global procedures of corpus objects not exported.
    pub unexported_globals: Vec<String>,
    /// Informational: C runtime import thunks, `member!name`.
    pub import_thunks: Vec<String>,
    pub imports: Vec<ImportedModule>,
}

/// Corpus totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    pub programs: u32,
    pub variants: u32,
    /// Distinct `(program, export)` identities.
    pub identities: u32,
    /// Identity rows over all variants.
    pub rows: u32,
    pub lines_exact: u32,
    pub lines_approximate: u32,
}

/// A recipe file and its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenRecipe {
    pub id: String,
    pub file: InputFile,
}

/// `test-corpus/frozen/ordinary-v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeRecord {
    pub format: String,
    pub version: u32,
    pub corpus: String,
    pub status: String,
    pub status_note: String,
    pub manifest_sha256: String,
    /// [`ToolchainId::digest`].
    pub toolchain_id: String,
    pub toolchain: ToolchainId,
    pub driver_version: u32,
    pub extractor_version: u32,
    pub recipes: Vec<FrozenRecipe>,
    pub programs: Vec<FrozenProgram>,
    pub variants: Vec<FrozenVariant>,
    pub totals: Totals,
}

/// One built and extracted variant, the input of [`FreezeRecord::new`].
#[derive(Debug, Clone)]
pub struct VariantRecord {
    pub lock: LockEntry,
    pub extraction: Extraction,
}

/// A difference between a freeze record and the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mismatch {
    pub path: String,
    pub what: String,
}

impl FreezeRecord {
    /// A proposed record over `variants`, which must be exactly the
    /// ordinary-code variants of `corpus`, built by `toolchain`.
    pub fn new(
        corpus: &Corpus,
        toolchain: &ToolchainId,
        variants: &[VariantRecord],
    ) -> Result<Self, FreezeError> {
        let mut recipes = Vec::new();
        for id in ORDINARY_RECIPES {
            recipes.push(FrozenRecipe {
                id: id.to_owned(),
                file: hash_file(corpus.root(), &recipe_path(id))?,
            });
        }
        recipes.sort_by(|a, b| a.id.cmp(&b.id));
        let expected = ordinary_variants(corpus);
        let mut given: Vec<&VariantId> = variants.iter().map(|v| &v.lock.variant).collect();
        given.sort();
        if given.len() != expected.len() || given.iter().zip(&expected).any(|(a, b)| *a != b) {
            let missing = expected.iter().find(|id| !given.contains(id)).map_or_else(
                || "an extra or repeated variant".to_owned(),
                ToString::to_string,
            );
            return Err(FreezeError::UnknownVariant(missing));
        }

        let mut program_ids: Vec<&str> = expected.iter().map(VariantId::program).collect();
        program_ids.dedup();
        let mut programs = Vec::new();
        for id in program_ids {
            programs.push(program_sources(corpus, id)?);
        }

        let mut frozen = Vec::new();
        let mut totals = Totals {
            programs: count(programs.len()),
            variants: count(variants.len()),
            identities: 0,
            rows: 0,
            lines_exact: 0,
            lines_approximate: 0,
        };
        for record in variants {
            let variant = &record.lock.variant;
            if record.extraction.variant != *variant {
                return Err(FreezeError::UnknownVariant(variant.to_string()));
            }
            let program = programs
                .iter()
                .find(|program| program.id == variant.program())
                .ok_or_else(|| FreezeError::UnknownVariant(variant.to_string()))?;
            let bytes = record.extraction.truth_bytes();
            let identities = &record.extraction.identities;
            let lines_exact = count(
                identities
                    .iter()
                    .filter(|identity| identity.line.class == LineClass::Exact)
                    .count(),
            );
            let lines_approximate = count(identities.len()) - lines_exact;
            totals.rows += count(identities.len());
            totals.lines_exact += lines_exact;
            totals.lines_approximate += lines_approximate;
            frozen.push(FrozenVariant {
                variant: variant.clone(),
                input_digest: record.lock.input_digest.clone(),
                dll_sha256: record.lock.dll_sha256.clone(),
                text_sha256: record.lock.text_sha256.clone(),
                map_sha256: record
                    .lock
                    .map_sha256
                    .clone()
                    .ok_or_else(|| FreezeError::Missing {
                        path: format!("{variant}: MAP"),
                    })?,
                exports_sha256: record.lock.exports_sha256.clone(),
                truth: InputFile {
                    path: truth_path(variant),
                    bytes: bytes.len() as u64,
                    sha256: crate::build::sha256_hex(&bytes),
                },
                selection_sha256: program.selection.as_ref().map(|file| file.sha256.clone()),
                inputs_sha256: program.inputs.sha256.clone(),
                identities: count(identities.len()),
                lines_exact,
                lines_approximate,
                checksums_sha256: count(
                    identities
                        .iter()
                        .filter(|identity| identity.line.checksum == ChecksumCheck::Sha256Match)
                        .count(),
                ),
                static_functions: record.extraction.static_functions.clone(),
                unexported_globals: record.extraction.unexported_globals.clone(),
                import_thunks: record.extraction.import_thunks.clone(),
                imports: record.lock.imports.clone(),
            });
        }
        frozen.sort_by(|a, b| a.variant.cmp(&b.variant));
        totals.identities = count(
            programs
                .iter()
                .filter_map(|program| corpus.program(&program.id))
                .map(|program| program.exports.len())
                .sum(),
        );
        Ok(Self {
            format: FREEZE_FORMAT.to_owned(),
            version: FREEZE_VERSION,
            corpus: CORPUS_NAME.to_owned(),
            status: PROPOSED.to_owned(),
            status_note: "Proposal written by the corpus WP5 acceptance run. It is not frozen until \
                          the reviewer (Codex) accepts it; no decompiler or Aletheia analysis may run \
                          over the corpus before then. See test-corpus/frozen/README.md."
                .to_owned(),
            manifest_sha256: corpus.manifest_sha256().to_owned(),
            toolchain_id: toolchain.digest(),
            toolchain: toolchain.clone(),
            driver_version: DRIVER_VERSION,
            extractor_version: EXTRACTOR_VERSION,
            recipes,
            programs,
            variants: frozen,
            totals,
        })
    }

    /// The record as written to disk: pretty JSON and a newline.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Reads and checks a record.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, FreezeError> {
        let path = path.as_ref();
        let bytes = envelope::read_bounded(path, MAX_FREEZE_BYTES)
            .map_err(|error| read_error(path, error))?;
        Self::from_slice(&bytes, path)
    }

    /// Parses a record. `origin` names it in errors.
    pub fn from_slice(bytes: &[u8], origin: &Path) -> Result<Self, FreezeError> {
        let record: Self = envelope::parse(
            bytes,
            MAX_FREEZE_BYTES,
            FREEZE_FORMAT,
            FREEZE_VERSION.into(),
        )
        .map_err(|error| read_error(origin, error))?;
        let invalid = |reason: &str| FreezeError::Read {
            path: origin.display().to_string(),
            reason: reason.to_owned(),
        };
        if record.corpus != CORPUS_NAME {
            return Err(invalid("corpus is not ordinary-v1"));
        }
        let mut hashes = vec![&record.manifest_sha256, &record.toolchain_id];
        for variant in &record.variants {
            hashes.extend([
                &variant.dll_sha256,
                &variant.text_sha256,
                &variant.map_sha256,
                &variant.exports_sha256,
                &variant.truth.sha256,
                &variant.inputs_sha256,
                &variant.input_digest,
            ]);
        }
        for variant in &record.variants {
            hashes.extend(&variant.selection_sha256);
        }
        for program in &record.programs {
            hashes.push(&program.inputs.sha256);
            hashes.extend(program.selection.iter().map(|file| &file.sha256));
            hashes.extend(program.lock.iter().map(|file| &file.sha256));
        }
        hashes.extend(record.recipes.iter().map(|recipe| &recipe.file.sha256));
        hashes.extend(record.toolchain.files.iter().map(|file| &file.sha256));
        if !hashes.iter().all(|hash| envelope::is_sha256_hex(hash)) {
            return Err(invalid("a hash is not a lowercase hex SHA-256"));
        }
        if record.toolchain.digest() != record.toolchain_id {
            return Err(invalid("toolchain_id is not the digest of toolchain"));
        }
        Ok(record)
    }

    /// Checks the record against `corpus` and the current build: the
    /// record's driver and extractor versions and toolchain id must be the
    /// current [`DRIVER_VERSION`], [`EXTRACTOR_VERSION`], and
    /// `toolchain.digest()`; its recipe, program, and variant lists must be
    /// exactly the ordinary-code ones, each entry once (an omitted entry or
    /// a duplicate is a mismatch, never skipped); every frozen source
    /// (manifests, recipes, each program's lock, selection, and input plan,
    /// and the truth files) is re-hashed; each variant's `inputs_sha256`
    /// and `selection_sha256` must be its program row's, and its identity
    /// count the number of exact functions in its truth; and the totals
    /// must follow from the rows and the corpus. Returns each difference.
    /// Build outputs (DLL, MAP, `.text`) are not rebuilt here; the WP5
    /// acceptance run checks those.
    pub fn check_sources(
        &self,
        corpus: &Corpus,
        toolchain: &ToolchainId,
    ) -> Result<Vec<Mismatch>, FreezeError> {
        let mut found = Vec::new();
        let mut differ = |path: &str, what: &str| {
            found.push(Mismatch {
                path: path.to_owned(),
                what: what.to_owned(),
            });
        };
        if corpus.manifest_sha256() != self.manifest_sha256 {
            differ("test-corpus", "manifest_sha256 differs");
        }
        self.check_header(toolchain, &mut differ);
        self.check_recipes(corpus, &mut differ);
        let expected = ordinary_variants(corpus);
        let programs: BTreeSet<&str> = expected.iter().map(VariantId::program).collect();
        self.check_programs(corpus, &programs, &mut differ);
        self.check_variants(corpus, &expected, &mut differ);
        self.check_totals(corpus, &programs, &expected, &mut differ);
        Ok(found)
    }

    /// Format, corpus, versions, and toolchain id.
    fn check_header(&self, toolchain: &ToolchainId, differ: &mut impl FnMut(&str, &str)) {
        if self.format != FREEZE_FORMAT || self.version != FREEZE_VERSION {
            differ(RECORD_PATH, "not an aletheia.freeze v1 record");
        }
        if self.corpus != CORPUS_NAME {
            differ(RECORD_PATH, "corpus is not ordinary-v1");
        }
        if self.driver_version != DRIVER_VERSION {
            differ(
                RECORD_PATH,
                &format!(
                    "driver_version {} is not the current {DRIVER_VERSION}",
                    self.driver_version
                ),
            );
        }
        if self.extractor_version != EXTRACTOR_VERSION {
            differ(
                RECORD_PATH,
                &format!(
                    "extractor_version {} is not the current {EXTRACTOR_VERSION}",
                    self.extractor_version
                ),
            );
        }
        if self.toolchain.digest() != self.toolchain_id {
            differ(RECORD_PATH, "toolchain_id is not the digest of toolchain");
        }
        if self.toolchain_id != toolchain.digest() {
            differ(RECORD_PATH, "toolchain_id is not the current toolchain's");
        }
    }

    /// Exactly the ordinary-code recipes, each once, at their own paths,
    /// with their current hashes.
    fn check_recipes(&self, corpus: &Corpus, differ: &mut impl FnMut(&str, &str)) {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for recipe in &self.recipes {
            if !seen.insert(recipe.id.as_str()) {
                differ(&recipe.id, "recipe listed twice");
                continue;
            }
            if !ORDINARY_RECIPES.contains(&recipe.id.as_str()) {
                differ(&recipe.id, "not an ordinary-code recipe");
                continue;
            }
            if recipe.file.path != recipe_path(&recipe.id) {
                differ(&recipe.file.path, "recipe path is not the recipe's");
                continue;
            }
            match hash_file(corpus.root(), &recipe.file.path) {
                Ok(file) if file == recipe.file => {}
                Ok(_) => differ(&recipe.file.path, "recipe hash differs"),
                Err(_) => differ(&recipe.file.path, "recipe missing"),
            }
        }
        for id in ORDINARY_RECIPES {
            if !seen.contains(id) {
                differ(&recipe_path(id), "recipe not in the freeze record");
            }
        }
    }

    /// Exactly the programs of the ordinary-code variants, each once, with
    /// their current selection, plan, and lock.
    fn check_programs(
        &self,
        corpus: &Corpus,
        expected: &BTreeSet<&str>,
        differ: &mut impl FnMut(&str, &str),
    ) {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for program in &self.programs {
            if !seen.insert(program.id.as_str()) {
                differ(&program.id, "program listed twice");
                continue;
            }
            if !expected.contains(program.id.as_str()) {
                differ(&program.id, "frozen program no longer in the corpus");
                continue;
            }
            let current = match program_sources(corpus, &program.id) {
                Ok(current) => current,
                Err(error) => {
                    differ(&program.id, &format!("cannot re-hash: {error}"));
                    continue;
                }
            };
            if current.selection != program.selection {
                differ(&program.id, "selection.json differs");
            }
            if current.inputs != program.inputs {
                differ(&program.inputs.path, "inputs.json differs");
            }
            let mut locked: BTreeSet<&str> = BTreeSet::new();
            for file in &program.lock {
                if !locked.insert(file.path.as_str()) {
                    differ(&file.path, "locked file listed twice");
                    continue;
                }
                match current.lock.iter().find(|now| now.path == file.path) {
                    Some(now) if now == file => {}
                    Some(_) => differ(&file.path, "locked file changed"),
                    None => differ(&file.path, "locked file removed"),
                }
            }
            for now in &current.lock {
                if !locked.contains(now.path.as_str()) {
                    differ(&now.path, "file added after the freeze");
                }
            }
        }
        for id in expected {
            if !seen.contains(id) {
                differ(id, "program not in the freeze record");
            }
        }
    }

    /// Exactly the ordinary-code variants, each once, consistent with their
    /// program rows and their truth.
    fn check_variants(
        &self,
        corpus: &Corpus,
        expected: &[VariantId],
        differ: &mut impl FnMut(&str, &str),
    ) {
        let mut seen: BTreeSet<&VariantId> = BTreeSet::new();
        for variant in &self.variants {
            let id = variant.variant.to_string();
            if !seen.insert(&variant.variant) {
                differ(&id, "variant listed twice");
                continue;
            }
            if !expected.contains(&variant.variant) {
                differ(&id, "frozen variant no longer in the corpus");
                continue;
            }
            match self
                .programs
                .iter()
                .find(|program| program.id == variant.variant.program())
            {
                Some(program) => {
                    if variant.inputs_sha256 != program.inputs.sha256 {
                        differ(&id, "inputs_sha256 is not its program's inputs.json hash");
                    }
                    let selection = program.selection.as_ref().map(|file| &file.sha256);
                    if variant.selection_sha256.as_ref() != selection {
                        differ(
                            &id,
                            "selection_sha256 is not its program's selection.json hash",
                        );
                    }
                }
                None => differ(&id, "variant has no program row"),
            }
            if variant.lines_exact.checked_add(variant.lines_approximate)
                != Some(variant.identities)
            {
                differ(&id, "line counts do not add up to the identities");
            }
            if variant.checksums_sha256 > variant.identities {
                differ(&id, "more checksum matches than identities");
            }
            self.check_truth(corpus, variant, differ);
        }
        for id in expected {
            if !seen.contains(id) {
                differ(&id.to_string(), "variant not in the freeze record");
            }
        }
    }

    /// The totals follow from the record's rows and from the corpus.
    fn check_totals(
        &self,
        corpus: &Corpus,
        programs: &BTreeSet<&str>,
        expected: &[VariantId],
        differ: &mut impl FnMut(&str, &str),
    ) {
        let sum = |field: fn(&FrozenVariant) -> u32| -> u64 {
            self.variants
                .iter()
                .map(|variant| u64::from(field(variant)))
                .sum()
        };
        let identities: u64 = programs
            .iter()
            .filter_map(|id| corpus.program(id))
            .map(|program| program.exports.len() as u64)
            .sum();
        // One row per export of each expected variant's program.
        let rows: u64 = expected
            .iter()
            .filter_map(|variant| corpus.program(variant.program()))
            .map(|program| program.exports.len() as u64)
            .sum();
        let totals = &self.totals;
        // Each total and every value it must equal: what the record's own
        // lists give and, where it has one, what the corpus gives.
        let checks: [(&str, u32, &[u64]); 6] = [
            (
                "programs",
                totals.programs,
                &[self.programs.len() as u64, programs.len() as u64],
            ),
            (
                "variants",
                totals.variants,
                &[self.variants.len() as u64, expected.len() as u64],
            ),
            ("identities", totals.identities, &[identities]),
            ("rows", totals.rows, &[sum(|v| v.identities), rows]),
            ("lines_exact", totals.lines_exact, &[sum(|v| v.lines_exact)]),
            (
                "lines_approximate",
                totals.lines_approximate,
                &[sum(|v| v.lines_approximate)],
            ),
        ];
        for (name, recorded, values) in checks {
            let recorded = u64::from(recorded);
            if let Some(value) = values.iter().find(|&&value| value != recorded) {
                differ(
                    RECORD_PATH,
                    &format!("totals.{name} is {recorded}, inconsistent with {value}"),
                );
            }
        }
    }

    fn check_truth(
        &self,
        corpus: &Corpus,
        variant: &FrozenVariant,
        differ: &mut impl FnMut(&str, &str),
    ) {
        let path = &variant.truth.path;
        if *path != truth_path(&variant.variant) {
            differ(path, "truth path is not the variant's");
            return;
        }
        match hash_file(corpus.root(), path) {
            Ok(file) if file == variant.truth => {}
            Ok(_) => {
                differ(path, "truth hash differs");
                return;
            }
            Err(_) => {
                differ(path, "truth missing");
                return;
            }
        }
        let truth = match paths::resolve_file(corpus.root(), path)
            .ok()
            .map(Truth::load)
        {
            Some(Ok(truth)) => truth,
            _ => {
                differ(path, "truth does not load");
                return;
            }
        };
        if truth.variant != variant.variant {
            differ(path, "truth names another variant");
        }
        let names: Vec<&str> = truth.functions.iter().map(|f| f.name.as_str()).collect();
        let declared: Vec<&str> = corpus
            .program(variant.variant.program())
            .map(|program| program.exports.iter().map(|e| e.name.as_str()).collect())
            .unwrap_or_default();
        if names != declared {
            differ(path, "truth functions are not the program's exports");
        }
        let exact = truth
            .functions
            .iter()
            .filter(|function| function.confidence == Confidence::Exact)
            .count();
        if exact != truth.functions.len() {
            differ(path, "a truth function is not exact");
        }
        if count(exact) != variant.identities {
            differ(path, "identities is not the exact truth's function count");
        }
    }
}

/// The ordinary-code variants of `corpus`, in id order.
pub fn ordinary_variants(corpus: &Corpus) -> Vec<VariantId> {
    corpus
        .variants(&crate::manifest::Filter::default())
        .filter(|variant| ORDINARY_RECIPES.contains(&variant.id.recipe()))
        .map(|variant| variant.id.clone())
        .collect()
}

/// Repository path of a variant's truth document.
pub fn truth_path(variant: &VariantId) -> String {
    format!("{TRUTH_DIR}/{variant}.json")
}

/// One program's selection, plan, and lock, hashed now.
pub fn program_sources(corpus: &Corpus, id: &str) -> Result<FrozenProgram, FreezeError> {
    let root = corpus.root();
    let lock = collect_inputs(
        root,
        &[
            format!("test-corpus/programs/{id}"),
            format!("test-corpus/vendor/{id}"),
        ],
        &[],
    )?;
    let selection_path = format!("test-corpus/vendor/{id}/selection.json");
    let selection = lock
        .iter()
        .find(|file| file.path == selection_path)
        .cloned();
    let inputs = hash_file(root, &format!("test-corpus/plans/{id}/inputs.json"))?;
    Ok(FrozenProgram {
        id: id.to_owned(),
        selection,
        inputs,
        lock,
    })
}

/// Repository path of a recipe file.
fn recipe_path(id: &str) -> String {
    format!("test-corpus/recipes/{id}.json")
}

fn hash_file(root: &Path, relative: &str) -> Result<InputFile, FreezeError> {
    let resolved = paths::resolve_file(root, relative).map_err(|_| FreezeError::Missing {
        path: relative.to_owned(),
    })?;
    let (bytes, sha256) = sha256_file(&resolved, MAX_INPUT_FILE_BYTES)?;
    Ok(InputFile {
        path: relative.to_owned(),
        bytes,
        sha256,
    })
}

fn read_error(path: &Path, error: EnvelopeError) -> FreezeError {
    let reason = match error {
        EnvelopeError::Io(source) => source.to_string(),
        EnvelopeError::TooLarge => format!("larger than {MAX_FREEZE_BYTES} bytes"),
        EnvelopeError::Syntax(message) | EnvelopeError::Invalid(message) => message,
        EnvelopeError::NotAnObject => "the top level is not a JSON object".to_owned(),
        EnvelopeError::WrongFormat(found) => {
            format!(
                "format is {}, expected {FREEZE_FORMAT:?}",
                found.unwrap_or_default()
            )
        }
        EnvelopeError::WrongVersion(found) => {
            format!(
                "version is {}, expected {FREEZE_VERSION}",
                found.unwrap_or_default()
            )
        }
        EnvelopeError::UnknownField(field) => format!("unknown field {field:?}"),
    };
    FreezeError::Read {
        path: path.display().to_string(),
        reason,
    }
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}
