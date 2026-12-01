//! Bounded transform search over candidate spans (suite plan T18 §4.4,
//! §4.10).
//!
//! [`search`] takes candidate spans (code-referenced bytes that the scanner
//! rejects as text, or Base64 and hex runs) and tries transform chains of at
//! most [`MAX_SEARCH_STEPS`] steps from [`super::transform`] on each, under
//! a per-candidate trial budget. It does no PE parsing and finds no
//! references: the caller (T18-M4) supplies the spans, the immediates of the
//! functions that reference each one, and any referenced custom Base64
//! alphabets, and turns results into `Form::Transformed` items.
//!
//! Trials, in this order for each node of the search (the candidate first,
//! then the outputs worth decoding further):
//! - A node that is a strict hex, Base64, URL-safe Base64, or custom-alphabet
//!   Base64 run is decoded (one trial per alphabet that reads it); a run is
//!   never brute-forced, since a byte transform of printable symbols is not
//!   a plausible encoding. Checking whether a custom alphabet reads a node
//!   costs one trial as well (a node holding a byte no alphabet contains is
//!   not checked), and at most [`MAX_CUSTOM_ALPHABETS`] distinct custom
//!   alphabets are tried; later ones are counted in
//!   [`SearchCoverage::alphabets_omitted`].
//! - Any other node gets the byte transforms once per chain: XOR keys 1 to
//!   255, add/sub deltas 1 to 255 (0x80 is skipped, it equals XOR 0x80), and
//!   rotations 1 to 7. Single-byte XOR, add, and rotate preserve the byte
//!   histogram, so entropy is not a gate for them; a 12-byte XOR string is
//!   searched like any other.
//! - On nodes of [`MULTI_BYTE_MIN_BYTES`] or more whose Shannon entropy is at
//!   least [`MULTI_BYTE_MIN_ENTROPY_MILLIBITS`], the multi-byte forms too:
//!   the chained form with `iv` 0 and with each byte-sized immediate as `iv`
//!   (only the first output byte depends on it), and rolling XOR with steps
//!   ±1 to ±4. Rolling seeds are screened without a trial: a seed is tried
//!   only when at least 90% of its output bytes are ASCII text or NUL, so
//!   rolling search finds ASCII, mostly-Latin UTF-8, and Basic Latin
//!   UTF-16/32 plaintexts only. Seeds near the right one also pass (they
//!   differ from it in bit 7 on few bytes), so up to [`MAX_ROLLING_SEEDS`]
//!   per step are tried, fewest failing bytes first.
//! - An output that is itself a strict run is decoded further, up to three
//!   steps (Base64 then XOR, XOR then Base64, hex then Base64 then XOR); an
//!   accepted output whose decoding is accepted too is superseded by it. A
//!   decoded run that reads as text but has no class or key evidence is
//!   still brute-forced, since XOR with a key below 0x80 often leaves text
//!   printable.
//!
//! Candidates that are already text by the §4.3 rules and are not runs are
//! skipped and counted (§4.4 searches spans the scanner rejects), unless
//! [`Options::search_text`] is set: a key below 0x20 keeps printable ASCII
//! printable, so such spans are text to the scanner.
//!
//! Acceptance: the output must pass a cheap gate (one of ASCII-or-NUL,
//! UTF-8, UTF-16, or UTF-32 reads at least 90% of its bytes as text) and
//! then the §4.3 scanner rules must cover at least 90% of its bytes with
//! strings of at least [`MIN_TEXT_UNITS`] code points (a UTF-16 or UTF-32
//! Han, kana, or Hangul string must end at a NUL inside the output, as in a
//! file region, since random words read as such runs). An accepted text is
//! kept only with a class hit from the caller's classifier or key evidence:
//! an immediate of the referencing function equal to the key (a byte key in
//! its zero- or sign-extended 8, 16, 32, and 64-bit forms; for add/sub also
//! the negated delta; for rotations also `8 - bits`; never the value zero).
//! Among a candidate's kept chains the best is reported: key evidence first,
//! then more classes, more text bytes, fewer steps, and the earlier trial.
//! The others are counted in [`Found::alternatives`].
//!
//! Budgets (§4.10, each exhaustion counted in [`SearchCoverage`]):
//! [`MAX_CANDIDATES`] candidates of [`MIN_CANDIDATE_BYTES`] to
//! [`MAX_CANDIDATE_BYTES`] bytes, [`MAX_TRIALS`] trials each, and
//! [`MAX_TOTAL_OUTPUT`] bytes of kept output. Candidates run in descending
//! entropy (then input order); results are sorted by file offset, so output
//! is deterministic. Transformed text is always heuristic (§4.2); the
//! caller labels it.

use super::encoding;
use super::model::{Class, Encoding, KeyEvidence, RegionTag};
use super::scan::{self, Hit, Region};
use super::transform::{self, Alphabet, CustomAlphabet, Step, TransformChain};
use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::VecDeque;

/// Version of the trial order and acceptance rules.
pub const SEARCH_VERSION: u32 = 1;
/// Most candidates examined.
pub const MAX_CANDIDATES: usize = 4_096;
/// Shortest candidate.
pub const MIN_CANDIDATE_BYTES: usize = 6;
/// Longest candidate.
pub const MAX_CANDIDATE_BYTES: usize = 4_096;
/// Most trials per candidate.
pub const MAX_TRIALS: u32 = 1_024;
/// Most output bytes kept over all results.
pub const MAX_TOTAL_OUTPUT: usize = 16 * 1024 * 1024;
/// Most steps the search composes (T11-M11's chains may hold up to 8).
pub const MAX_SEARCH_STEPS: usize = 3;
/// Fewest code points in an accepted string.
pub const MIN_TEXT_UNITS: u32 = 6;
/// Share of the output, in percent, that accepted strings must cover.
pub const ACCEPT_PERCENT: usize = 90;
/// Shortest node on which rolling and chained XOR are tried.
pub const MULTI_BYTE_MIN_BYTES: usize = 64;
/// Lowest entropy, in millibits per byte, for rolling and chained XOR.
pub const MULTI_BYTE_MIN_ENTROPY_MILLIBITS: u32 = 4_500;
/// Rolling XOR steps, in trial order.
pub const ROLLING_STEPS: [i8; 8] = [1, -1, 2, -2, 3, -3, 4, -4];
/// Most rolling seeds tried per step.
pub const MAX_ROLLING_SEEDS: usize = 32;
/// Most `iv` values taken from immediates for the chained form.
const MAX_CHAINED_IVS: usize = 16;
/// Most distinct custom Base64 alphabets tried; later entries of
/// [`Options::alphabets`] are counted, not tried.
pub const MAX_CUSTOM_ALPHABETS: usize = 16;
const CHECK_INTERVAL: u32 = 64;

/// One span to search.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    /// File offset of `bytes[0]` (or any caller key that orders results).
    pub file_offset: usize,
    pub bytes: &'a [u8],
    /// Immediates of the functions that reference the span.
    pub immediates: &'a [KeyEvidence],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_candidates: usize,
    pub min_bytes: usize,
    /// At most [`MAX_CANDIDATE_BYTES`].
    pub max_bytes: usize,
    pub max_trials: u32,
    pub max_total_output: usize,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        max_candidates: MAX_CANDIDATES,
        min_bytes: MIN_CANDIDATE_BYTES,
        max_bytes: MAX_CANDIDATE_BYTES,
        max_trials: MAX_TRIALS,
        max_total_output: MAX_TOTAL_OUTPUT,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub limits: Limits,
    /// Custom Base64 alphabets the caller found referenced (§4.4: a
    /// referenced 64-byte printable permutation). Duplicates and copies of
    /// the standard and URL-safe alphabets are dropped, and at most
    /// [`MAX_CUSTOM_ALPHABETS`] distinct ones are tried.
    pub alphabets: Vec<CustomAlphabet>,
    /// Also search candidates that are already text.
    pub search_text: bool,
}

/// The best kept chain of one candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Index in the candidate list.
    pub candidate: usize,
    pub file_offset: usize,
    pub chain: TransformChain,
    pub key_evidence: Vec<KeyEvidence>,
    /// Sorted, without duplicates.
    pub classes: Vec<Class>,
    pub output: Vec<u8>,
    /// Strings in `output`; each hit's `file_offset` is an output offset.
    pub strings: Vec<Hit>,
    /// Output bytes the strings cover.
    pub text_bytes: usize,
    /// Other kept chains of this candidate.
    pub alternatives: u32,
    pub entropy_millibits: u32,
}

/// What the search examined and why results were dropped (§4.10).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchCoverage {
    pub version: u32,
    /// Candidates searched.
    pub candidates: u64,
    /// Candidates past [`Limits::max_candidates`].
    pub omitted_by_limit: u64,
    pub too_short: u64,
    pub too_long: u64,
    /// Candidates that are text as they stand and not a run.
    pub already_text: u64,
    /// Trials, custom-alphabet checks included.
    pub trials: u64,
    /// Entries of [`Options::alphabets`] after the first
    /// [`MAX_CUSTOM_ALPHABETS`] distinct ones; never tried.
    #[serde(default)]
    pub alphabets_omitted: u64,
    /// Candidates whose trial budget ran out.
    pub trial_limit: u64,
    /// Rolling seeds screened out without a trial.
    pub screened_out: u64,
    /// Nodes too short or too low in entropy for rolling and chained XOR.
    pub multi_byte_skipped: u64,
    /// Accepted texts dropped for want of a class hit or key evidence.
    pub text_without_evidence: u64,
    /// Chains kept, alternatives included.
    pub accepted: u64,
    pub found: u64,
    /// Results dropped by [`Limits::max_total_output`].
    pub output_limit: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Search {
    /// Sorted by (file offset, candidate index).
    pub found: Vec<Found>,
    pub coverage: SearchCoverage,
}

/// Searches `candidates` under `options`. `classify` returns the content
/// classes of one decoded string (T18 `classify`, or a caller's stand-in).
pub fn search(
    candidates: &[Candidate<'_>],
    options: &Options,
    classify: &mut dyn FnMut(&str) -> Vec<Class>,
    cancel: Cancellation<'_>,
) -> Result<Search, Cancelled> {
    cancel.check()?;
    let limits = &options.limits;
    let max_bytes = limits.max_bytes.min(MAX_CANDIDATE_BYTES);
    let min_bytes = limits.min_bytes.max(1);
    let max_candidates = limits.max_candidates.min(MAX_CANDIDATES);
    let mut coverage = SearchCoverage {
        version: SEARCH_VERSION,
        ..SearchCoverage::default()
    };
    let mut order = Vec::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let size = candidate.bytes.len();
        if size < min_bytes {
            coverage.too_short += 1;
        } else if size > max_bytes {
            coverage.too_long += 1;
        } else if order.len() >= max_candidates {
            coverage.omitted_by_limit += 1;
        } else {
            order.push((entropy_millibits(candidate.bytes), index));
        }
    }
    order.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    let (alphabets, omitted) = custom_alphabets(&options.alphabets);
    coverage.alphabets_omitted = omitted;
    let mut searcher = Searcher {
        options,
        alphabets,
        min_bytes,
        transform_limits: transform::Limits {
            max_input: max_bytes,
            max_output: max_bytes,
            max_steps: MAX_SEARCH_STEPS,
        },
        coverage,
        classify,
        cancel,
        scratch: Vec::new(),
    };
    let mut found = Vec::new();
    let mut total_output = 0usize;
    for (entropy, index) in order {
        cancel.check()?;
        let candidate = &candidates[index];
        searcher.coverage.candidates += 1;
        let Some(mut best) = searcher.candidate(candidate)? else {
            continue;
        };
        let size = best.output.len();
        if total_output.saturating_add(size) > limits.max_total_output {
            searcher.coverage.output_limit += 1;
            continue;
        }
        total_output += size;
        best.candidate = index;
        best.file_offset = candidate.file_offset;
        best.entropy_millibits = entropy;
        searcher.coverage.found += 1;
        found.push(best);
    }
    found.sort_by_key(|f| (f.file_offset, f.candidate));
    Ok(Search {
        found,
        coverage: searcher.coverage,
    })
}

struct Searcher<'o, 'c, 'k> {
    options: &'o Options,
    /// Distinct custom alphabets to try, at most [`MAX_CUSTOM_ALPHABETS`].
    alphabets: Vec<CustomAlphabet>,
    min_bytes: usize,
    transform_limits: transform::Limits,
    coverage: SearchCoverage,
    classify: &'c mut dyn FnMut(&str) -> Vec<Class>,
    cancel: Cancellation<'k>,
    scratch: Vec<u8>,
}

struct Node {
    chain: TransformChain,
    bytes: Vec<u8>,
    /// The decoders that read `bytes`, when already found.
    decoders: Option<Vec<Step>>,
    brute_used: bool,
    /// The kept result this node's bytes produced, if any.
    result: Option<usize>,
}

struct Kept {
    chain: TransformChain,
    output: Vec<u8>,
    accepted: Accepted,
    classes: Vec<Class>,
    key_evidence: Vec<KeyEvidence>,
    trial: u32,
    superseded: bool,
}

struct Accepted {
    strings: Vec<Hit>,
    text_bytes: usize,
}

/// Outcome of one trial.
enum Trial {
    Rejected,
    /// Accepted as text; the index of the kept result, if it was kept.
    Text(Option<usize>),
}

struct Budget {
    used: u32,
    limit: u32,
    /// A trial was refused for want of budget.
    exhausted: bool,
}

impl Budget {
    /// Charges one trial; `false` when the budget is spent. Checks for
    /// cancellation every [`CHECK_INTERVAL`] trials.
    fn charge(
        &mut self,
        coverage: &mut SearchCoverage,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        if self.used >= self.limit {
            self.exhausted = true;
            return Ok(false);
        }
        self.used += 1;
        coverage.trials += 1;
        if self.used.is_multiple_of(CHECK_INTERVAL) {
            cancel.check()?;
        }
        Ok(true)
    }
}

impl Searcher<'_, '_, '_> {
    fn candidate(&mut self, candidate: &Candidate<'_>) -> Result<Option<Found>, Cancelled> {
        let mut budget = Budget {
            used: 0,
            limit: self.options.limits.max_trials.min(MAX_TRIALS),
            exhausted: false,
        };
        let found = self.search_candidate(candidate, &mut budget);
        if budget.exhausted {
            self.coverage.trial_limit += 1;
        }
        found
    }

    fn search_candidate(
        &mut self,
        candidate: &Candidate<'_>,
        budget: &mut Budget,
    ) -> Result<Option<Found>, Cancelled> {
        let root_runs = self.runs(candidate.bytes, budget)?;
        if root_runs.is_empty()
            && !self.options.search_text
            && self.accept(candidate.bytes)?.is_some()
        {
            self.coverage.already_text += 1;
            return Ok(None);
        }
        let mut kept: Vec<Kept> = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back(Node {
            chain: TransformChain::default(),
            bytes: candidate.bytes.to_vec(),
            decoders: Some(root_runs),
            brute_used: false,
            result: None,
        });
        'nodes: while let Some(node) = queue.pop_front() {
            if node.chain.len() >= MAX_SEARCH_STEPS {
                continue;
            }
            let decoders = match node.decoders {
                Some(decoders) => decoders,
                None => self.runs(&node.bytes, budget)?,
            };
            let brute = if decoders.is_empty() && !node.brute_used {
                self.brute_steps(&node.bytes, candidate.immediates)
            } else {
                Vec::new()
            };
            let is_run = !decoders.is_empty();
            for step in decoders.into_iter().chain(brute) {
                if !budget.charge(&mut self.coverage, self.cancel)? {
                    break 'nodes;
                }
                let Ok(chain) = node.chain.with(step.clone()) else {
                    continue;
                };
                let mut output = std::mem::take(&mut self.scratch);
                if step
                    .apply_into(&node.bytes, &mut output, &self.transform_limits)
                    .is_err()
                {
                    self.scratch = output;
                    continue;
                }
                let outcome = self.trial(
                    &chain,
                    &output,
                    candidate.immediates,
                    budget.used,
                    &mut kept,
                )?;
                if is_run && let (Trial::Text(Some(_)), Some(parent)) = (&outcome, node.result) {
                    kept[parent].superseded = true;
                }
                // Go deeper: decode any output that is a run, and
                // brute-force what a run decodes to unless it is kept text.
                let deeper = chain.len() < MAX_SEARCH_STEPS && output.len() >= self.min_bytes;
                let brute_next =
                    is_run && !node.brute_used && !matches!(outcome, Trial::Text(Some(_)));
                let decoders = if deeper && !brute_next {
                    Some(self.runs(&output, budget)?)
                } else {
                    None
                };
                let push =
                    deeper && (brute_next || decoders.as_ref().is_some_and(|d| !d.is_empty()));
                if push {
                    queue.push_back(Node {
                        chain,
                        bytes: output.clone(),
                        decoders,
                        brute_used: node.brute_used || !is_run,
                        result: match outcome {
                            Trial::Text(result) => result,
                            Trial::Rejected => None,
                        },
                    });
                }
                self.scratch = output;
            }
        }
        Ok(best(kept))
    }

    /// Evaluates one chain output; keeps it when accepted with evidence.
    fn trial(
        &mut self,
        chain: &TransformChain,
        output: &[u8],
        immediates: &[KeyEvidence],
        trial: u32,
        kept: &mut Vec<Kept>,
    ) -> Result<Trial, Cancelled> {
        let Some(accepted) = self.accept(output)? else {
            return Ok(Trial::Rejected);
        };
        let mut classes = Vec::new();
        for hit in &accepted.strings {
            classes.extend((self.classify)(&hit.text));
        }
        classes.sort();
        classes.dedup();
        let key_evidence = key_evidence(chain, immediates);
        if classes.is_empty() && key_evidence.is_empty() {
            self.coverage.text_without_evidence += 1;
            return Ok(Trial::Text(None));
        }
        self.coverage.accepted += 1;
        kept.push(Kept {
            chain: chain.clone(),
            output: output.to_vec(),
            accepted,
            classes,
            key_evidence,
            trial,
            superseded: false,
        });
        Ok(Trial::Text(Some(kept.len() - 1)))
    }

    /// §4.3 acceptance: at least 90% of `bytes` covered by strings of at
    /// least [`MIN_TEXT_UNITS`] code points.
    fn accept(&self, bytes: &[u8]) -> Result<Option<Accepted>, Cancelled> {
        if bytes.len() < MIN_TEXT_UNITS as usize || !gate(bytes) {
            return Ok(None);
        }
        let options = scan::Options {
            min_units: MIN_TEXT_UNITS,
            min_cjk_units: MIN_TEXT_UNITS,
            // A wide Han, kana, or Hangul string must end at a NUL inside
            // the output: random words form such runs up to the end.
            end_terminates: false,
            ..scan::Options::default()
        };
        let region = Region {
            tag: RegionTag::Buffer,
            file_offset: 0,
            bytes,
        };
        let scanned = scan::scan(&[region], &options, self.cancel)?;
        let mut text_bytes = 0usize;
        let mut end = 0usize;
        for hit in &scanned.hits {
            let range = hit.file_range();
            let start = range.start.max(end);
            if range.end > start {
                text_bytes += range.end - start;
                end = range.end;
            }
        }
        if text_bytes * 100 < bytes.len() * ACCEPT_PERCENT {
            return Ok(None);
        }
        Ok(Some(Accepted {
            strings: scanned.hits,
            text_bytes,
        }))
    }

    /// Decoders that read all of `bytes`: hex, then Base64 (standard, else
    /// URL-safe), then each custom alphabet; only when the decoded output
    /// reaches the minimum candidate size. Each custom-alphabet check is
    /// charged to `budget`, and the checks stop when it is spent.
    fn runs(&mut self, bytes: &[u8], budget: &mut Budget) -> Result<Vec<Step>, Cancelled> {
        let mut steps = Vec::new();
        if bytes.len() / 2 < self.min_bytes {
            return Ok(steps);
        }
        let mut scratch = std::mem::take(&mut self.scratch);
        let reads = |step: &Step, scratch: &mut Vec<u8>| {
            step.apply_into(bytes, scratch, &self.transform_limits)
                .is_ok()
                && scratch.len() >= self.min_bytes
        };
        let hex = Step::Hex;
        if reads(&hex, &mut scratch) {
            steps.push(hex);
        }
        let standard = Step::Base64 {
            alphabet: Alphabet::Standard,
        };
        let url_safe = Step::Base64 {
            alphabet: Alphabet::UrlSafe,
        };
        if reads(&standard, &mut scratch) {
            steps.push(standard);
        } else if reads(&url_safe, &mut scratch) {
            steps.push(url_safe);
        }
        // Custom symbols and the padding are printable ASCII other than space.
        let printable = bytes.iter().all(|b| (0x21..=0x7e).contains(b));
        for &custom in self.alphabets.iter().take_while(|_| printable) {
            if !budget.charge(&mut self.coverage, self.cancel)? {
                break;
            }
            let step = Step::Base64 {
                alphabet: Alphabet::Custom(custom),
            };
            if reads(&step, &mut scratch) {
                steps.push(step);
            }
        }
        scratch.clear();
        self.scratch = scratch;
        Ok(steps)
    }

    fn brute_steps(&mut self, bytes: &[u8], immediates: &[KeyEvidence]) -> Vec<Step> {
        let mut steps: Vec<Step> = Vec::with_capacity(600);
        steps.extend((1..=255u8).map(|key| Step::Xor { key: vec![key] }));
        steps.extend(
            (1..=255u8)
                .filter(|&delta| delta != 0x80)
                .map(|delta| Step::AddSub { delta }),
        );
        steps.extend((1..=7u8).map(|bits| Step::RotateByte { bits }));
        if bytes.len() < MULTI_BYTE_MIN_BYTES
            || entropy_millibits(bytes) < MULTI_BYTE_MIN_ENTROPY_MILLIBITS
        {
            self.coverage.multi_byte_skipped += 1;
            return steps;
        }
        let mut ivs: Vec<u8> = immediates
            .iter()
            .filter_map(|immediate| byte_of(immediate.value))
            .filter(|&iv| iv != 0)
            .collect();
        ivs.sort_unstable();
        ivs.dedup();
        ivs.truncate(MAX_CHAINED_IVS);
        steps.push(Step::XorChained { iv: 0 });
        steps.extend(ivs.into_iter().map(|iv| Step::XorChained { iv }));

        let allowed = bytes.len() - (bytes.len() * ACCEPT_PERCENT).div_ceil(100);
        for step in ROLLING_STEPS {
            let mut seeds: Vec<(usize, u8)> = (0..=255u8)
                .filter_map(|seed| {
                    let mut key = seed;
                    let mut bad = 0usize;
                    for &b in bytes {
                        bad += usize::from(!ascii_or_nul(b ^ key));
                        if bad > allowed {
                            return None;
                        }
                        key = key.wrapping_add(step.cast_unsigned());
                    }
                    Some((bad, seed))
                })
                .collect();
            seeds.sort_unstable();
            seeds.truncate(MAX_ROLLING_SEEDS);
            self.coverage.screened_out += 256 - seeds.len() as u64;
            steps.extend(
                seeds
                    .into_iter()
                    .map(|(_, seed)| Step::XorRolling { seed, step }),
            );
        }
        steps
    }
}

/// The first [`MAX_CUSTOM_ALPHABETS`] distinct alphabets of `given` other
/// than the standard and URL-safe ones (always tried), and the number of
/// entries after them.
fn custom_alphabets(given: &[CustomAlphabet]) -> (Vec<CustomAlphabet>, u64) {
    let mut kept: Vec<CustomAlphabet> = Vec::new();
    let mut consumed = 0usize;
    for alphabet in given {
        if kept.len() >= MAX_CUSTOM_ALPHABETS {
            break;
        }
        consumed += 1;
        let builtin = [Alphabet::Standard, Alphabet::UrlSafe]
            .iter()
            .any(|builtin| builtin.symbols() == alphabet.symbols());
        if !builtin && !kept.contains(alphabet) {
            kept.push(*alphabet);
        }
    }
    (kept, (given.len() - consumed) as u64)
}

fn best(kept: Vec<Kept>) -> Option<Found> {
    let live: Vec<Kept> = kept.into_iter().filter(|k| !k.superseded).collect();
    let alternatives = u32::try_from(live.len().saturating_sub(1)).unwrap_or(u32::MAX);
    // Smallest key wins: key evidence, more classes, more text bytes, fewer
    // steps, earlier trial.
    let winner = live.into_iter().min_by_key(|k| {
        (
            k.key_evidence.is_empty(),
            Reverse(k.classes.len()),
            Reverse(k.accepted.text_bytes),
            k.chain.len(),
            k.trial,
        )
    })?;
    Some(Found {
        candidate: 0,
        file_offset: 0,
        chain: winner.chain,
        key_evidence: winner.key_evidence,
        classes: winner.classes,
        output: winner.output,
        strings: winner.accepted.strings,
        text_bytes: winner.accepted.text_bytes,
        alternatives,
        entropy_millibits: 0,
    })
}

/// The immediates that equal a key of `chain`, sorted, without zero.
pub fn key_evidence(chain: &TransformChain, immediates: &[KeyEvidence]) -> Vec<KeyEvidence> {
    let mut forms: Vec<u64> = Vec::new();
    for step in chain.steps() {
        match step {
            Step::Xor { key } if key.len() == 1 => forms.extend(byte_forms(key[0])),
            Step::AddSub { delta } => {
                forms.extend(byte_forms(*delta));
                forms.extend(byte_forms(delta.wrapping_neg()));
            }
            Step::RotateByte { bits } => {
                forms.push(u64::from(*bits));
                forms.push(u64::from(8u8.saturating_sub(*bits)));
            }
            Step::XorRolling { seed, .. } => forms.extend(byte_forms(*seed)),
            Step::XorChained { iv } => forms.extend(byte_forms(*iv)),
            _ => {}
        }
    }
    let mut evidence: Vec<KeyEvidence> = immediates
        .iter()
        .filter(|immediate| immediate.value != 0 && forms.contains(&immediate.value))
        .copied()
        .collect();
    evidence.sort_by_key(|e| (e.instruction_rva, e.value));
    evidence.dedup();
    evidence
}

/// A byte as an 8-bit immediate may appear: zero-extended, or sign-extended
/// to 16, 32, or 64 bits.
fn byte_forms(byte: u8) -> [u64; 4] {
    let signed = i64::from(byte.cast_signed());
    [
        u64::from(byte),
        u64::from(signed as u16),
        u64::from(signed as u32),
        signed.cast_unsigned(),
    ]
}

/// The byte whose [`byte_forms`] include `value`.
fn byte_of(value: u64) -> Option<u8> {
    let low = value as u8;
    byte_forms(low).contains(&value).then_some(low)
}

/// Shannon entropy of `bytes` in millibits per byte, rounded down.
pub fn entropy_millibits(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut histogram = [0u32; 256];
    for &b in bytes {
        histogram[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    let bits: f64 = histogram
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = f64::from(count) / total;
            -p * p.log2()
        })
        .sum();
    (bits * 1000.0).floor().clamp(0.0, 8000.0) as u32
}

fn ascii_or_nul(b: u8) -> bool {
    matches!(b, 0 | b'\t' | b'\n' | b'\r' | 0x20..=0x7e)
}

/// A necessary-in-practice condition before the scanner runs: one reading
/// of `bytes` takes at least 90% of them as text. Each reading stops as soon
/// as it cannot reach that share.
fn gate(bytes: &[u8]) -> bool {
    let size = bytes.len();
    let allowed = size - (size * ACCEPT_PERCENT).div_ceil(100);
    let mut bad = 0usize;
    let ascii = bytes.iter().all(|&b| {
        bad += usize::from(!ascii_or_nul(b));
        bad <= allowed
    });
    ascii
        || [
            Encoding::Utf8,
            Encoding::Utf16Le,
            Encoding::Utf16Be,
            Encoding::Utf32Le,
            Encoding::Utf32Be,
        ]
        .into_iter()
        .any(|encoding| reads_as_text(encoding, bytes, allowed))
}

fn reads_as_text(encoding: Encoding, bytes: &[u8], allowed: usize) -> bool {
    let unit = encoding.unit_bytes().unwrap_or(1).max(1);
    let mut at = 0usize;
    let mut bad = 0usize;
    while at < bytes.len() {
        match encoding::decode_at(encoding, bytes, at) {
            Ok((c, length)) if encoding::is_text(c) => at += length.max(1),
            _ => {
                let skip = unit.min(bytes.len() - at);
                bad += skip;
                at += skip;
                if bad > allowed {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic xorshift stream.
    fn random_bytes(size: usize, mut state: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(size + 8);
        while bytes.len() < size {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.extend_from_slice(&state.to_le_bytes());
        }
        bytes.truncate(size);
        bytes
    }

    /// A syntactic stand-in for T18 `classify`: URLs and Windows paths.
    fn classify(text: &str) -> Vec<Class> {
        let mut classes = Vec::new();
        if text.contains("http://") || text.contains("https://") {
            classes.push(Class::Ioc { ioc: "url".into() });
        }
        if text.contains(":\\") || text.ends_with(".dll") {
            classes.push(Class::SourcePath);
        }
        classes
    }

    fn run(candidates: &[Candidate<'_>], options: &Options) -> Search {
        search(candidates, options, &mut classify, Cancellation::NEVER).unwrap()
    }

    fn one(bytes: &[u8], immediates: &[KeyEvidence]) -> Search {
        run(
            &[Candidate {
                file_offset: 0x400,
                bytes,
                immediates,
            }],
            &Options::default(),
        )
    }

    fn base64(bytes: &[u8]) -> Vec<u8> {
        const SYMBOLS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        encode_base64(SYMBOLS, bytes)
    }

    fn encode_base64(symbols: &[u8; 64], bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for k in 0..4 {
                out.push(if k <= chunk.len() {
                    symbols[((n >> (18 - 6 * k)) & 63) as usize]
                } else {
                    b'='
                });
            }
        }
        out
    }

    fn xor(bytes: &[u8], key: u8) -> Vec<u8> {
        bytes.iter().map(|b| b ^ key).collect()
    }

    fn steps(found: &Found) -> Vec<String> {
        found
            .chain
            .to_report()
            .into_iter()
            .map(|s| {
                if s.parameters.is_empty() {
                    s.transform
                } else {
                    format!("{} {}", s.transform, s.parameters)
                }
            })
            .collect()
    }

    const URL: &[u8] = b"http://update.example.org/gate.php?id=";

    #[test]
    fn every_single_byte_key_recovers_the_plaintext() {
        let options = Options {
            search_text: true,
            ..Options::default()
        };
        let mut printable = 0;
        for key in 1..=255u8 {
            let cipher = xor(URL, key);
            // By default a cipher text that is still text is skipped.
            let default = one(&cipher, &[]);
            if default.coverage.already_text == 1 {
                printable += 1;
                assert!(default.found.is_empty());
            } else {
                assert_eq!(default.found.len(), 1, "key {key:02x}");
                assert_eq!(default.found[0].output, URL);
            }
            let result = run(
                &[Candidate {
                    file_offset: 0x400,
                    bytes: &cipher,
                    immediates: &[],
                }],
                &options,
            );
            assert_eq!(
                result.found.len(),
                1,
                "key {key:02x}: {:?}",
                result.coverage
            );
            let found = &result.found[0];
            assert_eq!(steps(found), [format!("xor key={key:02x}")]);
            assert_eq!(found.output, URL);
            assert_eq!(found.strings.len(), 1);
            assert_eq!(found.strings[0].text.as_bytes(), URL);
            assert_eq!(found.text_bytes, URL.len());
            assert_eq!(found.classes, [Class::Ioc { ioc: "url".into() }]);
            assert!(found.key_evidence.is_empty());
            assert_eq!(found.file_offset, 0x400);
        }
        // Keys below 0x20 keep this URL printable.
        assert!((16..128).contains(&printable), "{printable}");
    }

    #[test]
    fn short_xor_string_is_found_with_key_evidence() {
        // 12 bytes: too short for any entropy threshold, and no class.
        let plain = b"cmd.exe /c d";
        assert_eq!(plain.len(), 12);
        let cipher = xor(plain, 0x37);
        assert!(one(&cipher, &[]).found.is_empty());
        let immediates = [
            KeyEvidence {
                instruction_rva: 0x1010,
                value: 0x37,
            },
            KeyEvidence {
                instruction_rva: 0x1020,
                value: 0x99,
            },
            KeyEvidence {
                instruction_rva: 0x1030,
                value: 0,
            },
        ];
        let result = one(&cipher, &immediates);
        assert_eq!(result.found.len(), 1, "{:?}", result.coverage);
        let found = &result.found[0];
        assert_eq!(found.output, plain);
        assert_eq!(steps(found), ["xor key=37"]);
        assert_eq!(found.key_evidence, [immediates[0]]);
        assert!(found.classes.is_empty());
    }

    #[test]
    fn sign_extended_and_negated_immediates_are_evidence() {
        let plain = b"net user admin";
        let sub = KeyEvidence {
            instruction_rva: 0x2000,
            value: 0xffff_fff3,
        };
        // The encoder added 0x0d, so the decoder subtracts it: delta 0xf3,
        // and `sub al, 0x0d` or `add eax, 0xfffffff3` are both evidence.
        let cipher: Vec<u8> = plain.iter().map(|b| b.wrapping_add(0x0d)).collect();
        let result = one(&cipher, &[sub]);
        assert_eq!(result.found.len(), 1, "{:?}", result.coverage);
        assert_eq!(steps(&result.found[0]), ["add_sub delta=f3"]);
        assert_eq!(result.found[0].key_evidence, [sub]);
        let negated = KeyEvidence {
            instruction_rva: 0x2004,
            value: 0x0d,
        };
        assert_eq!(one(&cipher, &[negated]).found[0].key_evidence, [negated]);

        let rotated: Vec<u8> = plain.iter().map(|b| b.rotate_right(3)).collect();
        let rol = KeyEvidence {
            instruction_rva: 0x2008,
            value: 3,
        };
        let result = one(&rotated, &[rol]);
        assert_eq!(steps(&result.found[0]), ["rotate_byte bits=3"]);
        assert_eq!(result.found[0].key_evidence, [rol]);

        assert_eq!(byte_of(0xffff_ffff_ffff_ff80), Some(0x80));
        assert_eq!(byte_of(0xff80), Some(0x80));
        assert_eq!(byte_of(0x7f), Some(0x7f));
        assert_eq!(byte_of(0xff7f), None);
        assert_eq!(byte_of(0x1234), None);
    }

    #[test]
    fn encoded_forms_are_recovered() {
        let config = b"C:\\ProgramData\\svc\\config.dat";
        // Base64 of plaintext.
        let result = one(&base64(URL), &[]);
        assert_eq!(steps(&result.found[0]), ["base64 alphabet=standard"]);
        assert_eq!(result.found[0].output, URL);
        // Hex of plaintext (also a valid Base64 run; hex is tried first).
        let hexed: Vec<u8> = config
            .iter()
            .flat_map(|b| format!("{b:02x}").into_bytes())
            .collect();
        let result = one(&hexed, &[]);
        assert_eq!(steps(&result.found[0]), ["hex"]);
        assert_eq!(result.found[0].output, config);
        // Base64 then XOR, and XOR then Base64.
        let result = one(&base64(&xor(URL, 0xa5)), &[]);
        assert_eq!(
            steps(&result.found[0]),
            ["base64 alphabet=standard", "xor key=a5"]
        );
        let result = one(&xor(&base64(config), 0x91), &[]);
        assert_eq!(
            steps(&result.found[0]),
            ["xor key=91", "base64 alphabet=standard"]
        );
        assert_eq!(result.found[0].output, config);
        // Three steps: hex, Base64, XOR.
        let three: Vec<u8> = base64(&xor(URL, 0x42))
            .iter()
            .flat_map(|b| format!("{b:02X}").into_bytes())
            .collect();
        let result = one(&three, &[]);
        assert_eq!(
            steps(&result.found[0]),
            ["hex", "base64 alphabet=standard", "xor key=42"]
        );
        assert_eq!(result.found[0].output, URL);
        // URL-safe Base64 (the bytes hold `-` and `_`).
        let binary_url = [URL, &[0xfb, 0xff, 0xbf][..]].concat();
        let url_safe: Vec<u8> = base64(&binary_url)
            .iter()
            .map(|&b| match b {
                b'+' => b'-',
                b'/' => b'_',
                other => other,
            })
            .collect();
        assert!(url_safe.contains(&b'_'));
        let result = one(&url_safe, &[]);
        assert_eq!(steps(&result.found[0]), ["base64 alphabet=url_safe"]);
        assert_eq!(result.found[0].output, binary_url);
    }

    #[test]
    fn custom_alphabet_needs_to_be_given() {
        let mut symbols = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        symbols.reverse();
        let encoded = encode_base64(&symbols, URL);
        let plain = one(&encoded, &[]);
        assert!(
            plain.found.iter().all(|f| f.output != URL),
            "{:?}",
            plain.found
        );
        let options = Options {
            alphabets: vec![CustomAlphabet::new(&symbols).unwrap()],
            ..Options::default()
        };
        let result = run(
            &[Candidate {
                file_offset: 0,
                bytes: &encoded,
                immediates: &[],
            }],
            &options,
        );
        assert_eq!(result.found.len(), 1);
        assert_eq!(result.found[0].output, URL);
        assert!(steps(&result.found[0])[0].starts_with("base64 alphabet=custom:2f2b39"));
    }

    const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    /// 39 bytes: Base64 of it has no padding, so every alphabet reads it.
    const URL39: &[u8] = b"http://update.example.org/gate.php?id=1";

    /// The standard alphabet rotated left by `by`: a valid alphabet that
    /// reads the same symbols but decodes them to other bytes.
    fn rotated(by: usize) -> CustomAlphabet {
        let mut symbols = *STANDARD;
        symbols.rotate_left(by);
        CustomAlphabet::new(&symbols).unwrap()
    }

    /// Value `v` is the standard symbol of `5v mod 64`. Unlike a reversed
    /// alphabet (which standard Base64 then XOR 0xff undoes), no standard or
    /// rotated decoding followed by a byte transform reads it.
    fn scrambled() -> CustomAlphabet {
        let symbols: Vec<u8> = (0..64).map(|v| STANDARD[v * 5 % 64]).collect();
        CustomAlphabet::new(&symbols).unwrap()
    }

    fn with_alphabets(bytes: &[u8], alphabets: Vec<CustomAlphabet>, max_trials: u32) -> Search {
        run(
            &[Candidate {
                file_offset: 0,
                bytes,
                immediates: &[],
            }],
            &Options {
                alphabets,
                limits: Limits {
                    max_trials,
                    ..Limits::DEFAULT
                },
                ..Options::default()
            },
        )
    }

    #[test]
    fn custom_alphabets_are_capped_and_counted() {
        let target = scrambled();
        let encoded = encode_base64(target.symbols(), URL39);
        let decoys: Vec<CustomAlphabet> = (1..=MAX_CUSTOM_ALPHABETS).map(rotated).collect();
        // A copy of the standard alphabet and a duplicate take no slot, so
        // the target in the last slot is tried.
        let mut alphabets = vec![CustomAlphabet::new(STANDARD).unwrap(), decoys[0]];
        alphabets.extend_from_slice(&decoys[..MAX_CUSTOM_ALPHABETS - 1]);
        alphabets.push(target);
        let result = with_alphabets(&encoded, alphabets, MAX_TRIALS);
        assert_eq!(result.coverage.alphabets_omitted, 0);
        assert_eq!(result.found.len(), 1);
        assert_eq!(result.found[0].output, URL39);
        // Past the cap, the target is counted and never tried.
        let mut alphabets = decoys.clone();
        alphabets.extend([target, decoys[2]]);
        let result = with_alphabets(&encoded, alphabets, MAX_TRIALS);
        assert_eq!(result.coverage.alphabets_omitted, 2);
        assert!(
            result.found.iter().all(|f| f.output != URL39),
            "{:?}",
            result.found
        );
    }

    #[test]
    fn custom_alphabet_checks_are_charged_to_the_trial_budget() {
        let target = scrambled();
        let encoded = encode_base64(target.symbols(), URL39);
        let mut alphabets: Vec<CustomAlphabet> = (1..=8).map(rotated).collect();
        alphabets.push(target);
        // Checking the nine alphabets takes nine trials and decoding as
        // standard Base64 the tenth: none is left for the target's decoding.
        let result = with_alphabets(&encoded, alphabets.clone(), 10);
        assert!(result.found.is_empty(), "{:?}", result.found);
        assert_eq!(result.coverage.trials, 10);
        assert_eq!(result.coverage.trial_limit, 1);
        // With the checks paid for, the target is found.
        let result = with_alphabets(&encoded, alphabets, 20);
        assert_eq!(result.found.len(), 1);
        assert_eq!(result.found[0].output, URL39);
        // A span holding a byte no alphabet contains is not checked: the
        // same trials are spent with and without alphabets.
        let cipher = xor(URL39, 0xf3);
        let bare = with_alphabets(&cipher, Vec::new(), 64);
        let alphabets = (1..=MAX_CUSTOM_ALPHABETS).map(rotated).collect();
        let checked = with_alphabets(&cipher, alphabets, 64);
        assert_eq!(bare.coverage.trial_limit, 1);
        assert_eq!(checked.coverage.trials, bare.coverage.trials);
        assert_eq!(checked.coverage.trial_limit, 1);
    }

    fn long_plain() -> Vec<u8> {
        let mut plain = Vec::new();
        plain.extend_from_slice(b"POST /api/v2/beacon HTTP/1.1 Host: c2.example.net ");
        plain.extend_from_slice(b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) ");
        plain.extend_from_slice(b"http://c2.example.net/api/v2/upload?session=7f3a9c ");
        plain
    }

    #[test]
    fn rolling_and_chained_forms_on_long_spans() {
        let plain = long_plain();
        assert!(plain.len() >= MULTI_BYTE_MIN_BYTES);
        for (seed, step) in [(0x10u8, 1i8), (0xc3, -1), (0x5a, 3), (0x00, -4)] {
            let cipher: Vec<u8> = plain
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ seed.wrapping_add((i as u8).wrapping_mul(step.cast_unsigned())))
                .collect();
            assert!(entropy_millibits(&cipher) >= MULTI_BYTE_MIN_ENTROPY_MILLIBITS);
            let result = one(&cipher, &[]);
            assert_eq!(
                result.found.len(),
                1,
                "{seed:02x} {step}: {:?}",
                result.coverage
            );
            assert_eq!(
                steps(&result.found[0]),
                [format!("xor_rolling seed={seed:02x},step={step}")]
            );
            assert_eq!(result.found[0].output, plain);
            assert!(result.coverage.screened_out > 0);
        }

        // Chained: c[i] = p[i] ^ c[i - 1], with iv 0x6b given as immediate.
        let mut previous = 0x6bu8;
        let cipher: Vec<u8> = plain
            .iter()
            .map(|b| {
                previous ^= b;
                previous
            })
            .collect();
        let iv = KeyEvidence {
            instruction_rva: 0x3000,
            value: 0x6b,
        };
        let result = one(&cipher, &[iv]);
        assert_eq!(steps(&result.found[0]), ["xor_chained iv=6b"]);
        assert_eq!(result.found[0].output, plain);
        assert_eq!(result.found[0].key_evidence, [iv]);
        // Without the iv, only the first byte is lost and the rest is found.
        let result = one(&cipher, &[]);
        assert_eq!(steps(&result.found[0]), ["xor_chained iv=00"]);
        assert_eq!(result.found[0].output[1..], plain[1..]);

        // A short span gets no multi-byte trials at all.
        let short = &cipher[..40];
        let result = one(short, &[iv]);
        assert!(
            result
                .found
                .iter()
                .all(|f| !steps(f)[0].starts_with("xor_chained"))
        );
        assert_eq!(result.coverage.multi_byte_skipped, 1);
    }

    #[test]
    fn utf16_plaintext_is_found() {
        let wide: Vec<u8> = "https://example.com/a"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let result = one(&xor(&wide, 0x3c), &[]);
        assert_eq!(result.found.len(), 1, "{:?}", result.coverage);
        assert_eq!(steps(&result.found[0]), ["xor key=3c"]);
        assert_eq!(result.found[0].strings[0].encoding, Encoding::Utf16Le);
    }

    const DEFLATE_DECOY: &str = concat!(
        "ed8d410ac2301045af320790145b570571e11114dc743334d364309d84c968f5f6068f216e3e1ffe",
        "fbbc6b2498b32c1c1e8ac659a0923e4901a56ea4e461638b8090b81ae405487cc92c5677d0b2b198",
        "5a45f130e35a9083007b12e38549ab83eb5ff0fb826856c6aea3575b13b9aca10b68e44a2c27f6c7",
        "7d3f1cbeeff338dd587cdeea747957a375e8a73ba9501a7ae753fa00",
    );

    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn random_and_deflate_decoys_are_rejected() {
        let deflate = from_hex(DEFLATE_DECOY);
        assert_eq!(deflate.len(), 148);
        let mut spans = vec![deflate.clone(), base64(&deflate)];
        for (i, size) in [12usize, 16, 24, 31, 48, 64, 100, 256, 1024, 4096]
            .into_iter()
            .enumerate()
        {
            for seed in 0..4u64 {
                spans.push(random_bytes(
                    size,
                    0x9e37_79b9_7f4a_7c15 ^ (seed << 8 | i as u64),
                ));
            }
        }
        let immediates = [
            KeyEvidence {
                instruction_rva: 0x1000,
                value: 0x5a,
            },
            KeyEvidence {
                instruction_rva: 0x1004,
                value: 0xffff_ffff_ffff_ffa7,
            },
        ];
        let candidates: Vec<Candidate<'_>> = spans
            .iter()
            .enumerate()
            .map(|(i, bytes)| Candidate {
                file_offset: i * 0x1000,
                bytes,
                immediates: &immediates,
            })
            .collect();
        let result = run(&candidates, &Options::default());
        assert!(result.found.is_empty(), "{:?}", result.found);
        assert_eq!(result.coverage.candidates, spans.len() as u64);
        assert!(result.coverage.trials > 500 * spans.len() as u64);
    }

    #[test]
    fn plain_text_and_size_filters_are_counted() {
        let text = b"just an ordinary string";
        let short = b"abc";
        let long = vec![0x41u8; MAX_CANDIDATE_BYTES + 1];
        let cipher = xor(URL, 0x21);
        let candidates = [
            Candidate {
                file_offset: 0,
                bytes: text,
                immediates: &[],
            },
            Candidate {
                file_offset: 1,
                bytes: short,
                immediates: &[],
            },
            Candidate {
                file_offset: 2,
                bytes: &long,
                immediates: &[],
            },
            Candidate {
                file_offset: 3,
                bytes: &cipher,
                immediates: &[],
            },
        ];
        let result = run(&candidates, &Options::default());
        assert_eq!(result.coverage.already_text, 1);
        assert_eq!(result.coverage.too_short, 1);
        assert_eq!(result.coverage.too_long, 1);
        assert_eq!(result.coverage.candidates, 2);
        assert_eq!(result.found.len(), 1);
        assert_eq!(result.found[0].candidate, 3);
        assert_eq!(result.coverage.version, SEARCH_VERSION);
    }

    #[test]
    fn budgets_are_counted() {
        let ciphers: Vec<Vec<u8>> = (0..5u8).map(|k| xor(URL, 0xf0 + k)).collect();
        let candidates: Vec<Candidate<'_>> = ciphers
            .iter()
            .enumerate()
            .map(|(i, bytes)| Candidate {
                file_offset: 100 - i,
                bytes,
                immediates: &[],
            })
            .collect();
        // Candidate limit.
        let options = Options {
            limits: Limits {
                max_candidates: 3,
                ..Limits::DEFAULT
            },
            ..Options::default()
        };
        let result = run(&candidates, &options);
        assert_eq!(result.coverage.omitted_by_limit, 2);
        assert_eq!(result.found.len(), 3);
        // Sorted by file offset, not by input order.
        let offsets: Vec<usize> = result.found.iter().map(|f| f.file_offset).collect();
        assert_eq!(offsets, [98, 99, 100]);
        // Trial limit: keys 0xf0.. lie past 200 trials.
        let options = Options {
            limits: Limits {
                max_trials: 200,
                ..Limits::DEFAULT
            },
            ..Options::default()
        };
        let result = run(&candidates, &options);
        assert!(result.found.is_empty());
        assert_eq!(result.coverage.trial_limit, 5);
        assert_eq!(result.coverage.trials, 5 * 200);
        // Total output limit: room for two outputs.
        let options = Options {
            limits: Limits {
                max_total_output: URL.len() * 2,
                ..Limits::DEFAULT
            },
            ..Options::default()
        };
        let result = run(&candidates, &options);
        assert_eq!(result.found.len(), 2);
        assert_eq!(result.coverage.output_limit, 3);
        assert_eq!(result.coverage.found, 2);
    }

    #[test]
    fn cancellation_stops_the_search() {
        let cipher = xor(URL, 0x77);
        let cancelled = || true;
        let error = search(
            &[Candidate {
                file_offset: 0,
                bytes: &cipher,
                immediates: &[],
            }],
            &Options::default(),
            &mut classify,
            Cancellation::new(&cancelled),
        );
        assert!(error.is_err());
    }

    #[test]
    fn results_are_deterministic() {
        let plain = long_plain();
        let spans = [
            xor(URL, 0x93),
            base64(&xor(&plain, 0x99)),
            random_bytes(300, 7),
            xor(&plain, 0x80),
        ];
        let candidates: Vec<Candidate<'_>> = spans
            .iter()
            .enumerate()
            .map(|(i, bytes)| Candidate {
                file_offset: i,
                bytes,
                immediates: &[],
            })
            .collect();
        let first = run(&candidates, &Options::default());
        let second = run(&candidates, &Options::default());
        assert_eq!(first, second);
        assert_eq!(first.found.len(), 3);
        // XOR 0x80 equals add 0x80; the XOR reading is reported.
        assert_eq!(steps(&first.found[2]), ["xor key=80"]);
    }

    #[test]
    fn mutations_never_panic() {
        let seed = xor(b"http://a.example/x?q=1", 0x5a);
        let immediates = [KeyEvidence {
            instruction_rva: 0x10,
            value: 0x5a,
        }];
        let mut state = 0xfeed_face_cafe_beefu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let options = Options {
            limits: Limits {
                max_trials: 128,
                ..Limits::DEFAULT
            },
            ..Options::default()
        };
        let mut found = 0usize;
        for _ in 0..4_096 {
            let mut input = seed.clone();
            for _ in 0..1 + next() % 3 {
                let r = next();
                let at = (r as usize) % (input.len() + 1);
                match r >> 61 {
                    0..=3 if !input.is_empty() => {
                        let i = at.min(input.len() - 1);
                        input[i] = (r >> 24) as u8;
                    }
                    4 | 5 => input.insert(at, (r >> 32) as u8),
                    _ => input.truncate(at),
                }
            }
            let result = run(
                &[Candidate {
                    file_offset: 0,
                    bytes: &input,
                    immediates: &immediates,
                }],
                &options,
            );
            for f in &result.found {
                assert_eq!(
                    f.chain.apply(&input, &transform::Limits::DEFAULT).unwrap(),
                    f.output
                );
                assert!(f.text_bytes * 100 >= f.output.len() * ACCEPT_PERCENT);
            }
            found += result.found.len();
        }
        assert!(found > 0);
    }

    #[test]
    fn gate_and_entropy() {
        assert!(gate(b"plain ascii text"));
        assert!(!gate(&random_bytes(256, 3)));
        assert_eq!(entropy_millibits(&[]), 0);
        assert_eq!(entropy_millibits(&[7; 100]), 0);
        assert_eq!(entropy_millibits(&[0, 1, 0, 1]), 1000);
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(entropy_millibits(&all), 8000);
    }
}
