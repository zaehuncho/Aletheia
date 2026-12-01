# T10 — Binary Diffing & Variant Triage

Master-plan rows that bind this spec (`README.md`, "Shared contracts" and "Where specs disagree"): C1, C3, C5, C7, C9, C12, C13, C14, C15, C16, C17, C19, C20, C22, C24, C26, C27, C28, C29, C30, C31, C32, C34, C41, C42; D3, D14, D15, D21, D28, D33; decisions A2, A15, A16, A18, B13, S1; and "Operating constraints". Where this file and `README.md` disagree, `README.md` wins.

## 1. Outcome

An analyst can give Aletheia two builds of a program and get a deterministic, budgeted function correspondence. Every pair names the signals that produced it (anchors, call-graph context, IR, CFG, imports, strings, constants, bytes), with its similarity, confidence class, and runner-up, and the whole result carries a program-level similarity and coverage. For a patch, changed functions are ranked by security relevance, and the added check, widened compare, or new free is linked to instruction addresses on both sides. The per-function relevance signals are published under their own schema so T20 (Attack Surface, Vulnerability Research, Kernel & Firmware Targets) can combine them with reachability. Names, comments, signatures, and bookmarks carry to a new build as a reviewable migration plan whose accepted items go through the edit-proposal queue. A persistent index of saved samples answers "where have I seen this function", and batch mode clusters a directory of variants with edge evidence and the "family core" functions all members share. The CLI emits JSON, the Rust API returns the same results, and BinExport2 output is available for BinDiff. An analyst can also ask the saved index for functions by meaning ("where the HTTP request is built"). That search is off by default and uses a local embedding model; each hit lists the strings, APIs, and callees that made it match (M15).

Definition of done:

- One Rust matcher in `aletheia_core::similarity` serves the CLI, the Python bindings (T14), and the desktop (T15). The TypeScript matcher and `aletheia/diff.py` are no longer the source of truth.
- Functions with effects IR v1 does not model (rotates, `adc`/`sbb`, `rep` string ops, anything else that lifts to `Operation::Unknown`), partial traversals, or more than 256 instructions still match on the signal families they support, and the report lists those families.
- Leaf functions that have no `.pdata` entry are still found (see "Function set").
- Per-stage precision and recall, with name/export/PDB anchors disabled, are measured on this track's patch fixtures (M3) and on the T17 corpus by T10's scorer (M14), and published per release through T17's release data and the T16 claims ledger (per master plan C29, C34).
- Commands are first-word subcommands on T14's router: `aletheia diff`, `aletheia migrate-project`, `aletheia index add|query|compact`, and `aletheia batch --similarity` (per master plan C27, D15). Each has a documented schema, limits, and exit codes 0/1/2/3, as today.
- `aletheia_core::binexport` output decodes under field numbers parsed from the vendored `.proto`, not only under Aletheia's own reader. T14 wires it to `aletheia export --format binexport` with a coverage sidecar (per master plan C26, D14). Opening exports in BinDiff is a recorded operator workflow.
- Semantic function search runs only when the analyst configures a local embedding provider and asks for it. Sample text goes only to that provider, and every hit shows its evidence (M15).
- `docs/limits.md` says what similarity scores, relevance ranks, relevance signals, and semantic-search ranks do and do not mean.

## 2. Current state

### Verified by reading (2026-11-26; Codex is editing `ir/` and `lib.rs` and owns the app, so re-read before editing)

- **Function fingerprints (Rust core).** `rust/aletheia-core/src/fingerprints.rs` defines `fingerprints::index(snapshot, rvas, cancel) -> Index` and rejects any machine other than `0x8664`. Limits: `SCHEMA_VERSION = 1`, `MAX_FUNCTIONS = 64` per call, `MAX_INSTRUCTIONS = 256`, and private `MAX_GRAPH_EDGES = 512`.
  - Each `Fingerprint` holds `ir_sha256`, `cfg_sha256`, two sorted multisets, and `operations`/`blocks`/`edges` counts. `ir_features` are 16-hex truncated SHA-256 of normalized operations (NOPs dropped) and adjacent pairs within a block. `cfg_features` hash `(terminator kind, indegree, outdegree)` node shapes and per-arm edge shapes; blocks are numbered from entry in successor order.
  - The private `from_view` skips a function **entirely**, with an `OmissionReason` (`UnmappedEntry`, `DecodeFailed`, `PartialTraversal`, `UnsupportedEffects`, `IncompleteGraph`, `FeatureLimit`), if the entry is unmapped, decoding fails, the traversal is incomplete or has invalid instructions, any op is `Operation::Unknown`, a successor is unresolved or outside the traversal, or the edge limit is exceeded.
  - `normalize()` recursively removes the keys `va`, `target_va`, `fallthrough_va`, `return_va`, and `direct_target`, and drops `displacement` from addresses with no base and no index. Immediates are kept.
  - The traversal comes from `AnalysisSnapshot::fingerprint_function` (`pub(crate)`): `disassemble_inner(addr, count, follow_calls = false)` then `lift_view`. `disassemble_inner` clamps `count` to `MAX_INSTRUCTION_COUNT = 10_000` and runs `switches::recover`, so recovered jump tables become `Function::successors` cases.
- **What that normalization erases (read, not run).** Direct callee identity is gone: `Call { target: Target::Direct { va } }` loses `va`. `ir/win64.rs::address()` lifts every RIP-relative operand as `Address { base: None, index: None, displacement: <absolute VA> }`, so `normalize()` makes every IAT call `call [rip+slot]` identical and every `lea reg, [rip+string]` identical. v1 therefore has no import, string, or call-graph signal.
- **The same signals survive in the traversal.** `analysis::DisasmView.instructions` are `disasm::Instruction`s with `bytes`, `target` (direct branch/call VA), `is_direct_near_call`, and `data_target` (RIP-relative or absolute data VA). They do not keep operand byte offsets. Masking needs a re-decode with iced-x86's `Decoder::get_constant_offsets`; no code in the repo calls it (grep).
- **Unmodeled ops.** `ir/win64.rs` now models scalar SSE (`ScalarMove`, `ScalarArithmetic`), packed SSE moves (`movaps`/`movups`/`movdqa`/`movdqu` → `CopyXmm`/`LoadXmm`/`StoreXmm`), VEX packed moves (`vex_packed_move`), and AVX scalar and packed arithmetic. Rotates, `adc`/`sbb`, and `rep` string ops have no arm (grep `ir/win64.rs`) and lift to `Operation::Unknown`. Under contract C1 those classes arrive only in `ir2` (T13-M3), after the v1 freeze.
- **The matcher runs in the frontend, not the core.**
  - `rust/aletheia-app/src/functionSimilarity.ts` scores pairs as `0.7·J(ir) + 0.3·J(cfg)` over multisets, capped at 0.99 unless both hashes match, and ignores functions with fewer than 2 operations. `similarFunctions` keeps mutual best matches with `scoreFloor = 0.80` and `leadRequired = 0.05` on both sides. It also provides `findFunctionOccurrences` and `indexSavedProject` (batches of `fingerprintScanLimit = 64`). Limits: `maxIndexedProjects = 8`, `maxIndexedFunctionsPerProject = 512`.
  - `projectMatching.ts` `matchProjects` pairs by same SHA-256 and RVA, or by saved names and exports that are unique on both sides.
  - Tests: `rust/aletheia-app/tests/functionSimilarity.test.mjs` (4 tests, one of them the async batch loader) and `projectMatching.test.mjs` (3 tests).
  - Because none of this is in Rust, the CLI, batch mode, and Python bindings cannot diff.
- **Desktop wiring.** Tauri command `function_fingerprints_at` (`src-tauri/src/lib.rs`) → `snapshot::Snapshot::function_fingerprints`. On Windows (non-test) that goes through `static_worker::function_fingerprints`, which sends `Operation::FunctionFingerprints` to the restricted static worker; its handler calls `Input::function_fingerprints` → `fingerprints::index`. Recovered and fixture inputs are refused. Worker replies are capped at `MAX_RESPONSE` (32 MiB).
  - `ProjectComparison.tsx` scans the first 64 unmatched candidates per side, in RVA order. `ProjectOccurrences.tsx` keeps its collection in memory for the session only.
  - `FunctionComparison.tsx` with `comparisonRows.ts` shows an LCS pseudocode text diff capped at `MAX_COMPARISON_LINES = 1200`.
  - Migration is **Apply name**: one function at a time, copying the comparison project's saved name onto the base after explicit acceptance.
- **Python diff.** `aletheia/diff.py` provides `pair_functions`, `diff_projects`, and `render`. It matches in this order: name, `signatures.identify_known_libraries_in_pe`, SHA-256 of raw bytes re-read from the project's binary on disk, then a greedy Hamming score on `(blocks, xref_in, xref_out)`. The output is a `difflib` pseudocode diff. It reads Python `Project` objects, not native `.aletheia` files. Tests: `tests/test_diff.py`.
- **Projects.** `rust/aletheia-core/src/project.rs` defines `Project` (schema 1, `MAX_PROJECT_BYTES = 3 MiB`) with `function_names` (≤ 4096, C identifiers ≤ 128 bytes), `function_comments` (≤ 256), `function_signatures` (≤ 256, checked by `valid_signature`), `call_references` (≤ 8192), `function_visits`, `recovered_artifacts`, and `bookmarks` (≤ 128; `Bookmark::Code { entry_rva, instruction_rva }` or `Bookmark::Hex { file_offset }`). `Project::validate` rejects duplicate RVAs per kind. `Project::bind(snapshot, cancel)` checks the SHA-256, then `SampleChecks::validate` requires annotation, visit, and code-bookmark RVAs to be file-backed code, hex bookmarks to be inside the file, and each call reference to equal `direct_near_call_target_rva(site)`. Saved paths are metadata and must be absolute; the core never reopens them.
- **CLI.** `cli.rs::run` peeks `--pack-recovered` and `--write-vm-fixture` before `cli/args.rs::parse_args`, which accepts exactly one positional sample. There is no subcommand dispatch yet; T14-P4 seeds the router. Exit codes: 0 ok, 1 stage/read failure or truncated batch, 2 bad arguments or disallowed destination, 3 output failure. `cli/publish.rs` `Publication` writes a same-directory temporary file and **hard-links** it to a destination that must not exist (no-clobber); it never replaces a file.
- **Batch CLI.** `cli/batch.rs` runs `run` → `discover` (does not follow links; skips reparse points) → `write_envelope` → `analyze_entry`, which reads bytes with `read_bounded_no_follow` and moves them into `cli::report::analyze_bytes`. That builds its own `AnalysisSnapshot`, so a per-file sketch needs either a copy of the bytes or a split of `analyze_bytes`.
  - The envelope is streamed with `BATCH_SCHEMA_VERSION = 1`: a head, a `files` array, and a fixed tail. Each item is admitted only if the tail still fits (`tail_bytes` reserve).
  - `Limits`: default 256 files, 4096 scan entries, 64 MiB of report; max 4096 files. Nothing is aggregated across files.
  - `ReportMode` in `cli/report.rs` is `Code | PeMetadata | PeTriage | LibraryFunctions | PdbSymbols`.
- **Function set.** `pe::function_catalog::FunctionCatalog.candidates` come from `Entry`, `Export`, `TlsCallback`, `GuardCf`, and `ExceptionRange` sources only. Call targets are not added, so leaf functions without unwind data are missing unless the desktop has traversed into them.
- **File-level signals that already exist.**
  - `pe/metadata/fingerprints.rs` produces `ImportFingerprint` (`aletheia-import-set-v1`; `docs/native-analysis.md` calls it a clustering heuristic), `ToolchainHints`, and `RichHeader`. Import evidence is capped at `MAX_IMPORT_EVIDENCE = 4096`.
  - `pe::metadata::Report` has `relocations: Vec<Relocation>` (`tables.rs`), `delay_imports` (`DelayImport.slot: Option<Span>`), and `import_fingerprint`, whose `ImportEvidence.slot_rva` maps an IAT slot to its import. `pe::resolve_import_slots` (`pub(crate)`, `pe.rs`) is the fallback contract C22 names until T02's `ResolutionSet` lands.
  - `library_functions::Report.matches` lists `LibraryFunction { name, body, body_sha256, … }` for exact MSVC CRT/UCRT/STL bodies, usable now as anchors and as an exclusion mask.
  - `triage::evidence::Reference` attributes data references to a `function_rva`, bounded by `MAX_ROOTS = 512` and `MAX_INSTRUCTIONS = 32_768`.
  - PDB: `AnalysisSnapshot::pdb_public_symbols` → `PublicSymbols.functions[{rva, symbols}]` (externals only), and `debug_types(addr, pdb)` → `Report.source_lines` (C13 line ranges for one procedure).
- **What does not exist.** `src/similarity/` and `src/binexport/`. No dominator analysis in `rust/aletheia-core/src` (grep `dominat`, `idom`: none); the Python reference has `aletheia/dataflow.py::dominators` and `aletheia/structuring.py::immediate_post_dominators`. No TLSH, ssdeep, MinHash, BinExport, or BinDiff code. `protobuf 3.7.2` is in `rust/Cargo.lock` only as a dependency of optional `yara-x`.
- **Test patterns.**
  - `src-tauri/tests/static_worker.rs` hand-builds a PE: moving a function and rebasing the image keep both hashes; editing an immediate keeps the CFG hash and changes the IR hash.
  - `rust/aletheia-core/tests/cli.rs` has a synthetic `pe(code)` builder (one `.text`, no imports).
  - `rust/aletheia-core/tests/ir_msvc.rs` is cfg-gated to Windows MSVC, and every test is `#[ignore = "requires the MSVC x64 …"]`. `build_fixture` compiles with `/GS- /Zl` and links `/DLL /NOENTRY /NODEFAULTLIB` (optional `/Z7` + `/DEBUG:FULL`), so fixture code has no CRT: no `memcpy`, `malloc`, or `free` unless import libraries are passed in its `libraries` argument.
  - `rust/test-support/` holds only `mutations.rs`. T01-P0's `pe_builder.rs` and T17-P3's `msvc.rs` (both wave 0, Set A) are not written yet.

### Not verified

- Whether `AnalysisSnapshot` is `Sync`. Likely: Tauri state shares `Arc<workspace::Session>` holding `Snapshot { local: Input::Pe(AnalysisSnapshot) }`. Not compiled. No thread-pool crate is a dependency; parallelism is not needed before M3.
- The v1 skip rate on real MSVC binaries. I found no measurement in the docs.
- How often MSVC `/O2` switch tables still leave `successors.unresolved` set after `switches::recover`.
- Whether T01-P0's builder can place an exception directory. Its spec lists headers, sections, imports, exports, a resource, an overlay, and a security directory.

## 3. Gap to best-in-class

These comparisons come from my knowledge of the tools, not re-checked in this session.

- **Matching two builds.** Ghidra Version Tracking has correlators for exact bytes, instructions, and mnemonics, symbol names, data and function references, and implied matches. IDA relies on the BinDiff and Diaphora plugins. Binary Ninja relies on BinExport/BinDiff and on WARP function GUIDs. BinDiff (open source since 2023) runs many staged steps, including call-graph propagation, and reports an overall similarity and confidence. Aletheia has name, export, and SHA+RVA matching plus a single Jaccard step over at most 64 small functions, in TypeScript.
- **Annotation migration.** Version Tracking applies names, comments, signatures, and data types. Aletheia applies one name at a time.
- **Corpus search.** Ghidra BSim runs LSH over p-code feature vectors, stores them in H2, PostgreSQL, or Elasticsearch, and scales to millions of functions. IDA has Lumina; commercial code-reuse databases such as Intezer exist. Aletheia holds 8 projects in memory for one session.
- **Variant clustering.** Analysts use imphash, TLSH, ssdeep, vhash, and YARA, all outside the disassembler. Aletheia has an import-set fingerprint and no clustering.
- **Patch triage.** BinDiff and Version Tracking do not rank changes by security relevance. Diaphora has some fix-pattern heuristics (extent not verified), and ghidriff gives readable patch diffs. Beyond that, triage is manual reading.

**Where Aletheia can be clearly better:**

1. Each pair carries per-signal evidence, a runner-up, and coverage. BinDiff mostly gives numbers.
2. It runs headless and emits deterministic JSON with budgets and exit codes. No disassembler front end or database server is needed.
3. Rules over the IR rank changes by security relevance, each linked to instructions on both sides, and the same signals feed T20's reachability-aware triage.
4. T03's validated pass manager normalizes obfuscated variants so they match their plain builds.
5. Clustering is built into directory triage, and family-core functions feed YARA candidates through T11.

**Where it is far behind:** coverage (v1 skips every function with a rotate, `adc`/`sbb`, `rep`, unresolved control flow, or more than 256 instructions, and patches often land there); architecture (x64 PE only); matching maturity (one fuzzy step against BinDiff's years of tuning); scale (about 4096 functions in memory against BSim's millions); UI (no side-by-side flow graphs, no call-graph view).

## 4. Design

### Architecture

```
sample bytes ─► AnalysisSnapshot (existing, immutable; restricted worker on desktop)
                  │ fingerprint_function (DisasmView + ir::Function) · pe_metadata · library_functions / identify · function_catalog
                  ▼
        similarity::features ──► FeatureIndex (scheme aletheia-fn-features-v2; v3 adds the ir2 path, M13)
            │                     │                              │
            ▼                     ▼                              ▼
  similarity::matcher     similarity::index              batch --similarity
  anchors→propagate→LSH   generations: seg+bands+feat    ProgramSketch per file → cluster
            ├─► similarity::delta     block alignment, T04 dominators ─► relevance rules ─► RelevanceSignals ─► T20
            ├─► similarity::semantic  evidence document ─► T14 assist provider (kind embed) ─► .sem vectors in the index ─► query hits with evidence
            ├─► similarity::migrate   MigrationPlan ─► aletheia-edit-proposals (T14 edits.rs) ─► accepted into a new project
            └─► binexport             bounded protobuf codec, BinExport2 writer/reader (T14 adds the export command)
```

### Module placement

New modules under `rust/aletheia-core/src/similarity/`:

| File | Contents |
|---|---|
| `mod.rs` | Module declarations and `MatchResult`/`PairMatch` (P1). Feature types live in `features.rs` so P1 and P2 do not both edit `mod.rs` bodies |
| `evidence.rs` | `SignalEvidence`, `Stage`, `Confidence`, coverage and `stopped_by` types |
| `features.rs` | `extract(snapshot, rvas, &FeatureBudgets, cancel) -> FeatureIndex`, `FunctionFeatures`, and (M13) the one `ir2` adapter for the `Ir` family (per master plan C1) |
| `minhash.rs` | Fixed-seed MinHash, `(a·x+b) mod (2^61−1)` over u64 hashes, plus LSH banding |
| `matcher.rs` | `match_programs(&dyn ProgramView, &dyn ProgramView, &MatchOptions, &MatchBudgets, cancel) -> MatchResult` and `find_occurrences` |
| `delta.rs` | `diff_pair -> FunctionDelta`. Dominators come from T04's `decompile/cfg.rs` (T04-P2); T10 adds no dominator code (per master plan C7, D3) |
| `relevance.rs` | Rule table `relevance-rules-v1`, `rank_relevance`, and `signals -> RelevanceSignals` (the T20 seam) |
| `migrate.rs` | `plan`, `to_proposals`, and the accept-and-publish path over T14's `edits.rs` |
| `index.rs` | Persistent similarity index |
| `semantic.rs` | `document(snapshot, rva) -> FunctionDocument`, the embed client over T14's provider, `.sem` read/write, `search` (M15) |
| `cluster.rs` | Variant clustering |

Also new: `rust/aletheia-core/src/binexport/{mod,wire,writer,reader}.rs` (T10 owns the module; T14 owns the export command and coverage sidecar, per master plan C26, D14), `cli/diff.rs`, and `cli/similarity.rs`.

Modified:

- `cli.rs` and `cli/args.rs`. Each T10 milestone registers one subcommand (`diff`, `migrate-project`, `index`) or one `batch` flag (`--similarity`) on T14's router with its own flags, as one wiring change, landed one at a time (per master plan C27). Argument errors exit 2. Many tracks edit these files.
- `cli/batch.rs` (M8 only; T14-M8 also edits it for `--jobs`/`--cache`).
- `fingerprints.rs`: make `operation_hash`, `feature_hash`, `digest`, and `from_view` `pub(crate)`, and give `from_view` an edge-limit parameter that `index` calls with 512. v1 output stays byte-identical. T07-P4's `call_effects` is not populated inside `lift_view` (C20), so v1 hashes do not move.

### Data structures

```rust
pub struct FunctionFeatures {
    pub rva: u32, pub size_bytes: u32, pub instructions: u32, pub blocks: u32,
    pub partial: bool,                                  // traversal stopped at a budget
    pub families: BTreeMap<Family, FamilyFeatures>,     // only families that could be computed
    pub omitted: Vec<(Family, OmissionReason)>,
    pub exact: ExactHashes,                             // masked_bytes sha256, ir+cfg (v1-compatible), mnemonics
    pub callees: Vec<CalleeRef>,                        // Direct{site_rva, rva} | Import{site_rva, library, symbol, grade}, call-site order
}
pub enum Family { Ir, Cfg, Mnemonic, MaskedBytes, Imports, Strings, Constants }
pub struct FamilyFeatures { pub hashes: Vec<u64> /* sorted multiset */, pub minhash: [u32; 16] }

pub struct PairMatch {
    pub base_rva: u32, pub comparison_rva: u32,
    pub status: Status, pub moved: bool,               // Unchanged | Modified
    pub confidence: Confidence,                         // Exact | Strong | Weak
    pub similarity: f32,                                // over families present on both sides
    pub stage: Stage,                                   // Identity | Anchor(kind) | Propagation{via} | Fuzzy
    pub evidence: Vec<SignalEvidence>,                  // {family,shared,total,weight} | {anchor,value}
    pub runner_up: Option<(u32, f32)>,
}
```

`MatchResult` carries `schema_version`, `feature_scheme`, `normalizer` (`none` or a T03 `PipelineSpec` hash), `options` (which anchors were enabled), `pairs`, `ambiguous` (up to 4 candidates each), `added`, `removed`, `program_similarity` (instruction-weighted share of matched-and-unchanged code, BinDiff-style), per-side coverage, `lineage` (the C12 derivation linking the two inputs, when a lineage graph is supplied; evidence only, never a match signal), and `diagnostics`.

**Function set.** A `ProgramView` featurizes `function_catalog` candidates plus the direct near-call targets found while featurizing them, closed transitively within the program function budget. Without this, `/O2` leaf helpers with no `.pdata` entry are invisible. T13's `program::Program` supplies the whole-program implementation later.

| Family | Contents |
|---|---|
| `Ir`, `Cfg` | The v1 normalization via `from_view`. Present only when the whole function is modeled and within 512 edges; otherwise omitted with the v1 `OmissionReason`. M13 adds an `ir2` path (scheme v3) for the classes C1 allows only in `ir2` |
| `Mnemonic` | Opcode plus operand-kind n-grams (n = 1–3) from a re-decode. Covers every instruction the decoder accepts, including those v1 lifts to `Unknown` |
| `MaskedBytes` | Instruction bytes with rel32 targets, RIP displacements, and relocated bytes masked using `get_constant_offsets` and `Report.relocations`. Serves as a WARP-style anchor. The masking helper is shared with T11-P4 YARA masks |
| `Imports` | `library!symbol` for each `data_target` that equals an import or delay-import slot, plus call-order 2-grams. Names come from T02's `ResolutionSet::by_slot` once T02-M1 lands, and from `pe::resolve_import_slots` and `ImportEvidence.slot_rva` until then (per master plan C22, D33). Partial when import evidence hit its 4096 cap |
| `Strings` | ASCII/UTF-16 literals at `data_target` or relocated targets in file-backed data, each read up to 256 bytes. T18 (String Recovery & Generated Annotations) will own string extraction; when its records land, this family reads them under a new scheme id |
| `Constants` | Immediates other than 0, ±1, small stack offsets, and powers of two ≤ 16 |

### Matching stages

Each stage sees only functions that are still unmatched, and every match is one-to-one. `MatchOptions.anchors` is `All` (default) or `StructuralOnly`, which disables name, export, and PDB anchors so evaluations exercise stages 3–4.

1. **Identity.** Same SHA-256 → pair by RVA.
2. **Unique anchors.** Each must be unique on both sides: analyst name (from an optional bound project per side), export name, PDB public from an identity-matched PDB, library identification name, masked-byte SHA-256, IR+CFG hash, string-set hash (at least 2 strings), and import-sequence hash (at least 2 imports, each graded `Declared` or `Proved` by T02; lower grades count only in the scored `Imports` family, consistent with C22).
3. **Call-graph propagation.** A worklist of matched pairs drives this stage. A pair's unmatched callees and callers are matched when they are unique among neighbors by exact hash, or by call-site position with similarity ≥ 0.6 and a 0.1 lead. This is how small helpers match safely. Rounds are bounded.
4. **Fuzzy.** LSH generates candidates, scored by weighted Jaccard. Default weights: ir 0.35, cfg 0.15, imports 0.20, strings 0.15, constants 0.10, mnemonic 0.05, renormalized over families both sides have. A pair is accepted on mutual best with a lead. Stage 3 then runs again.

Confidence classes:

- `Exact`: identity, or a byte-level anchor (masked bytes, IR+CFG). Name, export, PDB, and library anchors are `Strong` unless masked bytes also agree, because a name can follow different code.
- `Strong`: name-type anchors, propagated pairs, or fuzzy ≥ 0.90 with a 0.10 lead.
- `Weak`: fuzzy ≥ 0.80 with a 0.05 lead.

Anything else goes to `ambiguous` and is never paired by the matcher. Weights and thresholds are part of the scheme and are tuned on P3 and T17 data; changing them bumps the scheme id. A pair is `Unchanged` when its masked bytes or its IR+CFG hashes are equal, and `Modified` otherwise.

### Patch relevance

`diff_pair` aligns basic blocks by equal normalized-op hash, then by CFG position from entry. It emits added, removed, and changed blocks with instruction spans on both sides, and IR deltas: `Branch` conditions, compare signedness (`Condition::Less` vs `Below` families), constants, memory widths and `Address.scale`, and calls with import names.

Rules in `relevance-rules-v1`, each reported with base and comparison spans:

- **R1.** A new branch block dominates a matched block that writes memory or calls a memory or string routine.
- **R2.** A compare switched between signed and unsigned (`jl`↔`jb`).
- **R3.** An added overflow or bound check before arithmetic that feeds a size, index, or call argument (a new branch on CF/OF, or a new compare against a constant). Calls to imported `*_s` or `StringCch*` routines count only when not inlined; intsafe and strsafe helpers are usually inline, so the rule keys on the check, not the name.
- **R4.** A free or release call was added, or a pointer slot is now stored as 0 after such a call.
- **R5.** An access width or stride changed.
- **R6.** A new early return of a `STATUS_*` or `E_*` constant.
- **R7.** Interlocked or lock calls were added.

Rule weights add up to a ranking score. The report labels the ranking as review prioritization, not a vulnerability verdict. T09 can later refine R1 with taint from entry points (`taint::static_flow`, C3); T10 keeps no term type of its own. Kernel-mode names (`ExFreePoolWithTag`, `ObfDereferenceObject`, `ProbeForRead`/`ProbeForWrite`) join R3 and R4 in `relevance-rules-v2` when T20 supplies `.sys` fixtures.

**Relevance signals (seam for T20).** `relevance::signals(&FunctionDelta, &SignalContext) -> RelevanceSignals`, serialized as `aletheia-relevance-signals` v1, one record per `Modified` pair:

- pair RVAs, confidence, stage, and `inputs_partial`;
- rule hits `{rule, weight, base_spans, comparison_spans}`;
- added, removed, and changed block counts and instruction counts;
- added and removed callees by `library!symbol` with T02 grade, and changed compare, constant, and width deltas;
- `executed` per changed block when the analyst supplies a trace of the comparison build: T10 reads an `.altrace` (C9) or drcov file through T08's `trace::Reader` and `trace::overlay::executed` (T08-M2). The trace comes from wherever the analyst ran the build under T08: the built-in disposable sandbox by default, their own VM, or this machine as a warned, not-recommended choice. T10 never runs anything to get it.

T20 joins these records with attack-surface reachability (exports, RPC and COM entry points, IOCTL and driver dispatch) and owns any reachability-weighted ranking. T10's own `rank_relevance` does not weight by reachability. Signals are additive within v1; a removed or renamed field bumps the schema id.

### Annotation migration

`plan(base_project, base_snapshot, target_snapshot, target_project?, &MatchResult) -> MigrationPlan`. The base sample is supplied explicitly; `base_project.sample_path` is never opened. `base_project` must `bind` to `base_snapshot` first. Each item has a kind (`Name`, `Comment`, `Signature`, `Bookmark`, later `Type` from T06), source and target RVAs, the value, the pair it came from with that pair's confidence, and a status: `Selected`, `NeedsReview`, or `Rejected{reason}`.

Conflicts are never resolved silently. A conflict is any of:

- the target already has an analyst name, comment, or signature of the same kind (a higher source under C16 is never overwritten)
- a signature fails `valid_signature`
- a signature's arity differs from the target's recovered incoming-argument evidence (`ir::frame` today, T07 later)
- the result would exceed a `Project` item limit or `MAX_PROJECT_BYTES`

Code bookmarks move with their function; an `instruction_rva` moves only when the instruction maps uniquely within an aligned block whose normalized op is identical. Hex bookmarks move only when the offset lies inside such an aligned block's bytes; otherwise `Rejected{unmappable_hex_bookmark}`. `call_references` are rebuilt from the target's featurized direct calls (each passes `SampleChecks`). `function_visits` are dropped (a traversal cache). `recovered_artifacts` stay with the base. Generated annotations (T18) are re-derived on the target, never migrated. `Type` items (T06-M5) use T06's canonical structural type key (C17).

Writing goes through the edit-proposal queue (per master plan C14):

1. The plan JSON is always written.
2. `to_proposals` turns `Selected` and `NeedsReview` items into `aletheia-edit-proposals` v1 entries in the target project's sidecar (T14 `edits.rs`), each with the pair and its evidence as rationale and at most 32 evidence RVAs. Only `Selected` items are preselected. The sidecar caps at 1,024 proposals; a larger migration writes them in confidence-then-RVA order and reports `stopped_by: proposal_limit`.
3. `--apply-confidence exact|strong --out NEW` accepts the preselected proposals at or above that class in the same run through `edits::apply` and writes NEW with the no-clobber writer. It must pass `Project::from_bytes` (which runs `validate`) and `Project::bind` against the target. For a target without a project, NEW starts as a fresh project for the target's canonical absolute path and SHA-256. For a schema-2 target (T11-M1), acceptance appends journal ops (C13).

No input file is modified, and an existing NEW path exits 2. Weak pairs are never preselected. Applying them is allowed but not recommended: `--apply-confidence weak` requires `--include-weak-pairs`, whose help and report text say a weak pair can carry an annotation to the wrong function (per master plan "Operating constraints", analyst flexibility). M5 adds two contract items to T14's sidecar in one hunk agreed with T14: a `migration` proposer kind and a `bookmark` proposal kind (schema-1 `bookmarks`, T11's `Bookmark` journal op).

### Similarity index

The index is a log-structured directory, `<name>.aletheia-simindex/`. Nothing in it is ever rewritten (per master plan D28 and A2: T10 keeps custom files; T13 may add a `db` adapter later under C15). Each add writes one generation as new files with `Publication` (no-clobber hard link), ending with `gNNNNNN.manifest.json`. A reader uses the highest-numbered generation whose manifest and listed files verify, and reports any later incomplete generation as `incomplete_generation`.

| File | Contents |
|---|---|
| `gNNNNNN.manifest.json` | `schema_version: 1`, `feature_scheme`, `normalizer` (`none` or a T03 `PipelineSpec` hash), MinHash parameters, the previous generation's manifest SHA-256, its samples (SHA-256, byte length, display-only path hint, coverage, optional bound-project names), and the SHA-256 of each file it wrote |
| `gNNNNNN.seg` | Fixed 88-byte records: sample index u16, flags u8, size class u8, rva u32, masked hash u64, IR hash u64, 16 MinHash u32 values |
| `gNNNNNN.bands` | Sorted `(band u8, hash u32, record u32)` entries, searched by bounded binary search |
| `gNNNNNN.feat` | Full masked-byte SHA-256, analyst name if any, and varint-delta family hash sets, used to confirm and re-score candidates |

- A query searches every generation. Compaction writes a new merged generation and leaves old files for the analyst to delete.
- By default, identified library functions and functions under 5 operations are not indexed.
- A bucket over 256 postings is truncated and reported as `saturated`.
- If the manifest's scheme or normalizer differs from the engine's, the index reports `stale` and needs a reindex.
- 64-bit hashes in `.seg` only nominate candidates. A result is `exact` only after the full SHA-256 in `.feat` agrees.
- Semantic vectors (M15) sit beside the similarity files as an optional `gNNNNNN.sem` per generation, listed in the same manifest with its SHA-256. Existing readers ignore a manifest entry kind they do not know, so v1 indexes stay valid.
- Consumers: T05-M13's suggestion-only fuzzy tier, and T20 variant hunting (find code like a known-vulnerable function). Indexes are shared only through T11 exchange bundles (T11-M7), an explicit analyst action.

### Variant clustering (batch)

In `aletheia batch --similarity`, `analyze_entry` also builds a `ProgramSketch` from the same bytes (a copy taken before `analyze_bytes`, or a split of `analyze_bytes` that returns the snapshot): the file's SHA-256 and import-set-v1, the Rich product/build multiset, MinHash sketches of its export names, strings, and function set, and up to 8192 exact function hashes.

After the last file, `cluster.rs`:

1. Drops hashes found in more than 50% of files or identified as library code: T05's `identify::Report::library_mask()` once T05-M3 lands, `library_functions::Report.matches` until then (C24).
2. Finds candidate pairs by LSH on the filtered function sets, plus pairs with an equal import set or Rich header.
3. Accepts an edge when the exact Jaccard of the filtered hash sets is at least 0.5 and the pair shares at least 3 non-library functions.
4. Runs union-find (single linkage).
5. Reports members, medoid, edges with evidence (including a C12 lineage derivation when one links the two files), and `bridge` flags on edges whose removal would split a cluster (Tarjan bridges).
6. Reports `family_core`: hashes present in at least 90% of a cluster's members and in no other cluster, with one RVA per member.

The cluster section is written after `files` and before the tail. Its byte reserve (`--max-cluster-bytes`, default 8 MiB, within `max_report_bytes`) is subtracted before items stream; overflow truncates clusters with a `cluster_byte_limit` truncation. Family labels come only from analyst `SampleLabel{family}` journal ops (T11-M1) on indexed samples, shown as "nearest labeled neighbor" with evidence. A similarity run writes `batch_schema_version: 2`; default runs stay at 1.

### Semantic function search (M15)

`aletheia index add --semantic` and `aletheia index query --semantic "TEXT"` find functions by meaning. Off by default: with no `aletheia-assist-providers` entry chosen for embedding, both exit 2 with `no_provider` and start nothing.

- **Evidence document.** `semantic::document` builds one text per function from what the static path already finds: string literals (M2's `Strings` source), imported `library!symbol` names, and names of direct callees (analyst, PDB, or library-identification names; unnamed callees are listed as `sub_<rva>`). The function's own name is left out, so search works on stripped builds and a name cannot decide the result. Limits: 32 items and 2 KiB per document. Scheme id `aletheia-fn-semdoc-v1`.
- **Embedding.** The client sends documents, in batches of at most 64, to T14's assisted-annotation provider as a new request kind `embed` in `aletheia-assist-request` (a coordination request to T14, below). The response is one vector per text, at most 1,024 dimensions. Vectors are stored quantized to i8 with a per-vector scale in `gNNNNNN.sem`, next to `.seg`. The manifest records the provider-reported model id, the dimension, and the document scheme. A different model, dimension, or scheme reports `semantic_stale`; the similarity part of the index still works.
- **Query.** The query text is embedded with the same provider, and the search is a bounded brute-force cosine scan over `.sem` (at most 262,144 vectors per index). For the top 20 hits, the client embeds each document item on its own and shows the five items closest to the query, plus any items that share a token with the query. That is the evidence. Each hit also shows the cosine score, the model id, and the label **heuristic** (C4). Ties break by sample SHA-256, then RVA, so equal vectors give equal output.
- **Where text goes.** A `command` provider (a local process the analyst configured) or an `http` provider on loopback receives document text. Any other `http` provider is allowed but not recommended: it needs T11's `aletheia-net` preview that lists the exact texts, a per-request confirmation, and a log line, and the help text says the sample's strings and API names leave the machine. Provider keys follow T14's rules. Nothing is sent by `index add` unless `--semantic` is present, and an index written without it has no `.sem`.
- **Not a matcher.** Semantic scores never enter `match_programs`, anchors, clustering, or `RelevanceSignals`.

### BinExport2

The x64 PE writer emits meta information; a call graph with normal, library, and imported vertices; flow graphs, basic blocks, instructions, and mnemonics; a minimal operand/expression tree; and string and data references. BinExport2 cannot express partial results, so T14-M10 writes per-function coverage to the `*.binexport-coverage.json` sidecar and wires the writer to `aletheia export --format binexport` (per master plan C26). The reader loads Ghidra, IDA, or Binary Ninja exports as a `ProgramView`. From a foreign export it computes `Cfg`, `Mnemonic`, `MaskedBytes`, `Imports`, and `Strings` from flow graphs, raw instruction bytes, vertex types, and string references, and `Ir` only by re-lifting raw bytes, with coverage saying which. The wire codec is hand-written. Field numbers come from a vendored `binexport2.proto`; I have not verified them.

### Seams

Offered (all `Serialize`, for T14 Python/MCP, T15 UI, and T11 sharing):

- `match_programs`, `find_occurrences`, `diff_pair`, `rank_relevance`, `relevance::signals`, `migrate::{plan, to_proposals}`, `SimilarityIndex::{open, add, query}`, and `cluster::{sketch, cluster}`.
- `FunctionDelta` → T09 (taint on changed blocks) and T15 (side-by-side views drawn with `graph_drawing::layered`, C32).
- `RelevanceSignals` (`aletheia-relevance-signals` v1) → T20.
- `ProgramView` → T15's proximity view. T19 (Managed, Script & Embedded Code) owns IL-level diffing of managed assemblies and may implement `ProgramView` over IL methods to reuse the matcher; T10 has no milestone for it.
- `aletheia_core::binexport` → T14-M10.
- `semantic::{document, search}` → T14 (Python and MCP read-only query) and T15 (a search box in M12's saved-project view; no milestone yet).

Consumed:

- T14: `assist.rs` provider plumbing and the `aletheia-assist-providers` file (T14-M16), plus a new `embed` request kind. T11: `aletheia-net` (T11-M9) for non-local `http` providers.

- T03: `AnalysisSnapshot::deobfuscate(addr, count, &PipelineSpec, cancel)` with a `ProvedOnly` pipeline as the normalizer (per master plan C5). `FeatureBudgets.normalizer: Option<PipelineSpec>`; features made under different pipelines are never compared.
- T04: `decompile/cfg.rs` dominators (T04-P2, C7); `ast::structural_hash` (T04-M13, C19) as a later family.
- T02: `ResolutionSet::by_slot` (T02-M1, C22). T05: `identify::Report::library_mask()` (C24). T06: canonical type key (C17).
- T08: `trace::Reader`, `trace::overlay::executed` (C9). T11: `intel::yara_gen` and `PatternSource` (T11-P4), `SampleLabel` (T11-M1), exchange bundles (T11-M7).
- T13: `program::Program` with its `.alrec` adapter (T13-M7) and `ir2` (T13-M3) through one adapter (C1). T01: lineage (C12), static unpack (T01-M10), and `test_pe_builder` (T01-P0, C30).
- T14: router (T14-P4, C27) and `edits.rs` (T14-P2/M2, C14). T15: worker protocol v2 (T15-M3, C28), view registry (T15-M5), evidence panel (T15-M9). T17: truth, scorer framework, fuzz inventory, and `msvc.rs` (C29, C30).
- T20: x64 `.sys` drivers and UEFI PE modules are ordinary PE inputs here; driver-specific rules and fixtures come from T20.

### Budgets and diagnostics

Every budget has a default, a minimum, and a maximum, as `cli::batch::Limits` does.

| Area | Defaults |
|---|---|
| Featurization | 4096 instructions and 2048 edges per function (the traversal itself caps at 10,000); 65,536 functions and 8M instructions per program |
| Matcher | 4M scored pairs; 16 propagation rounds |
| Delta | 4096 blocks per pair; top 200 relevance entries |
| Migration | 1,024 proposals per sidecar (T14's cap) |
| Index | 10,000 samples; 256 postings per bucket |
| Semantic | 32 items and 2 KiB per document; 64 texts per provider call; 1,024 dimensions; 262,144 vectors per index; at most 2,000 provider calls per `add` run |
| Batch | 256 MiB of sketches; 8 MiB cluster section |

Each result reports `coverage` (total, featurized, partial, omitted by reason, per family), `complete`, and `stopped_by: [{budget, limit, at}]`. A pair, relevance entry, or signal record built from partial input is marked `inputs_partial: true`. Cancellation goes through the existing `Cancellation`.

### Security for hostile input

- **Parsing.** All byte parsing uses the existing bounded decoder and snapshot. On the desktop, similarity work runs in the restricted static worker (replies capped at `MAX_RESPONSE`).
- **Execution.** This track never launches a sample. Its only dynamic input is a trace file the analyst names (see "Relevance signals"). T10's MSVC fixtures are Tier A and may run natively under decision S1, but T10's tests only read them. M11 reads Tier B (packed) variants statically and never executes them, so the Tier B host opt-in (`--tier-b-on-host`, C30) does not apply. If an analyst wants a trace of a packed build for M4, they record it under T08 in the places and order of C42 and hand T10 the file.
- **Network.** None from the matcher, index, or batch paths; `aletheia-core` stays network-free (C31). The only outbound path in this track is M15's embed call, covered in "Semantic function search": off by default, local providers first, and any non-local `http` provider goes through `aletheia-net` with a preview and confirmation. Provider responses are untrusted: size, dimension, count, and finite-value checks come before anything is stored, and a malformed response yields `embed.response.malformed` and no `.sem`.
- **Index, BinExport, trace, and proposal files are untrusted.** Sizes are checked and per-file SHA-256s are compared with the manifest before anything is read. The protobuf decoder caps message size (256 MiB), repeated counts, and nesting depth (expressions: 32), and checks every cross-index. Traces go through T08's bounded reader and proposals through T14's validator. `simindex` and `binexport` fuzz targets are listed in T17's `rust/fuzz/targets.json`.
- **Paths.** Manifest, project, and export paths are display-only and are never opened unless the analyst names them on the command line, as `project.rs` treats saved locations.
- **Complexity attacks.** Bucket caps, pair budgets, and round limits bound huge buckets and repeated bodies. When a limit stops work, the report says so.
- **Collisions.** Exact anchors use full SHA-256. 64-bit hashes feed only scored families and candidate generation and never prove a match alone.
- **Cluster poisoning.** Document-frequency filtering, the library mask, the shared-function minimum, and `bridge` flags limit it.
- **Determinism.** Iteration is sorted and seeds are fixed, so identical inputs give byte-identical JSON.

### Rejected alternatives

- **Learned embeddings (Asm2Vec, jTrans) as a matcher.** No byte-level explanation, trained models, hard to bound. M15 does not change this: its embeddings cover evidence text (strings, APIs, callee names), come from the analyst's own model, are used only for search, and never decide a pair.
- **Shipping a model.** No model weights go in the repository or release. The analyst brings the provider, and its license is theirs to check.
- **A BSim-style database server.** It conflicts with offline, single-binary use.
- **SQLite or redb for the index.** Custom files per D28; a T13 adapter may follow.

## 5. Milestones

| id | deliverable | acceptance check | depends on | size |
|---|---|---|---|---|
| T10-M1 | Rust matcher (identity, anchors, v1 fuzzy) and `aletheia diff` JSON | `cargo test -p aletheia-core --lib similarity::` reproduces the 6 synchronous cases in `functionSimilarity.test.mjs` and `projectMatching.test.mjs`. `tests/cli.rs` builds two PEs with `pe()`: a ≥ 20-op function moved by 0x40 pairs at `anchor:ir_cfg` with `status: unchanged`; a copy with one immediate changed pairs at `fuzzy`, `modified`, similarity in (0.80, 1). Two runs are byte-identical; `--out` naming either input exits 2 | P1, T14-P4 | M |
| T10-M2 | Feature scheme v2 with per-family coverage and call-target closure; diff uses it | P2 tests pass. A golden of `fingerprints::index` over the P2 test PE, committed before the `fingerprints.rs` edit, stays byte-identical. A leaf function reached only by a direct call (no `.pdata`) appears in coverage. `Imports` uses the C22 fallback until T02-M1 lands | M1, P2 | M |
| T10-M3 | Call-graph propagation, LSH, confidence classes, evaluation harness | `tests/similarity_msvc.rs` (`--ignored`, MSVC host) on the P3 pair at /O2 with `StructuralOnly`: every manifest pair is found, no `Exact` or `Strong` pair is wrong, and `added`/`removed` equal the manifest. Precision and recall per stage are printed as JSON; corpus scoring is M14 | M2, P3; soft: T17-M2, T17-M3 (cross-flag variant pairs and PDB truth for weight tuning), T13-M10 (whole-program function set at scale) | M |
| T10-M4 | `FunctionDelta`, relevance ranking, and `RelevanceSignals` in diff output | P3 pair: `parse_record` (R1), `read_chunk` (R2), and `release_item` (R4) are the top 3. Each entry's comparison span intersects the `debug_types(...).source_lines` range of a manifest-listed changed line. No `unchanged` pair has a relevance entry or signal record. Each `Modified` pair's `RelevanceSignals` round-trips under `aletheia-relevance-signals` v1. A trace built with T08's test writer that covers one changed block of `parse_record` marks exactly that block `executed: true` | M3, T04-P2, T08-M2 | M |
| T10-M5 | `aletheia migrate-project OLD.aletheia --from BASE --to TARGET [--apply-confidence exact\|strong\|weak [--include-weak-pairs] --out NEW]`, through edit proposals | From P3 v1 with 6 names, 2 comments, 1 signature, 1 code bookmark, and 1 hex bookmark: the plan lists the expected statuses; the target sidecar holds one pending proposal per `Selected` or `NeedsReview` item and passes T14's validator; a name collision with a pre-existing target name is `NeedsReview` and not preselected; with `--apply-confidence strong`, NEW passes `from_bytes` and `bind` against v2; OLD and both samples hash the same before and after; an existing NEW path exits 2; `weak` without `--include-weak-pairs` exits 2 and names the flag | M3, T14-M2 | M |
| T10-M6 | Desktop comparison and migration review on the native matcher | A protocol-v2 worker operation `MatchPrograms` (agreed with Codex, per master plan C28) and a Tauri command return `MatchResult`. `static_worker.rs` gets a test over the existing moved/edited sample asserting stage, evidence, and runner-up. The views register through T15's view registry and list pair evidence in its evidence panel. Frontend tests render a recorded `MatchResult` and `MigrationPlan`; accepting items writes proposals and applies them through `edits.rs` after one confirmation. The Windows walkthrough on the P3 pair is recorded in the implementation checklist with pair counts. `function_fingerprints_at` stays for one release | M4, M5, T14-M2, T15-M3, T15-M5, T15-M9 | M |
| T10-M7 | Persistent index and code-reuse query (`aletheia index add\|query\|compact`) | Index P3 v1, P3 v2, and an unrelated fixture. Querying v1 `parse_record` returns its v2 occurrence with evidence and nothing from the unrelated sample. One flipped `.seg` byte gives an integrity diagnostic; a changed scheme id reports `stale`; deleting the newest manifest falls back to the previous generation. A `simindex` target is listed in `rust/fuzz/targets.json` | M2, T17-M6 | M |
| T10-M8 | `aletheia batch --similarity` with family core | P8 builds seven known-source DLLs (A1–A3, B1–B2, C, D). They cluster as {A1,A2,A3}, {B1,B2}, {C}, {D}. A's family core equals the manifest list. `--max-files 2` gives a `file_limit` truncation and exit 1. A tiny `--max-cluster-bytes` gives `cluster_byte_limit`. Two runs are byte-identical | M2, M7, P8; soft: T05-M3 (library mask) | M |
| T10-M9 | BinExport2 writer and reader | Writer output decodes in a test that reads field numbers from the vendored `.proto` text, not from the codec's constants. Every block and instruction index is valid; call-graph edges equal the direct calls found. Malformed-wire regressions return errors. A `binexport` target is listed in `rust/fuzz/targets.json`. Opening two exports in BinDiff is recorded in the checklist, using T14-M10's command once it exists and a test-written file before that | P4, M2, T17-M6 | M |
| T10-M10 | Family labels and family-core YARA candidates | Family-core spans of A1 go through T11's `intel::yara_gen::generate`. The rule matches A1–A3 under the `yara-rules` feature and none of B, C, D, or the P3 pair. With A1 labeled `SampleLabel{family}` in a schema-2 project, A2 and A3 report A1 as nearest labeled neighbor with edge evidence | M8, T11-P4, T11-M1 | M |
| T10-M11 | Normalized matching for obfuscated and unpacked variants | On T17-M8 `obfgen` plain vs. obfuscated variants, pair recall is reported with and without a `ProvedOnly` T03 pipeline as normalizer; features under different pipelines are never compared. The T01-M10 static unpack of a T17-M9 `upx --lzma` variant (T01 decodes only LZMA statically, per master plan B16) clusters with its plain twin, and the edge carries the lineage derivation when a lineage graph is supplied. A synthetic `.alrec` holding the plain build's code pairs with it through T13-M7's adapter. Nothing is executed | M3, M8, T01-M10, T03-M1, T13-M7, T17-M8, T17-M9 | L |
| T10-M12 | Desktop "Find Function in Saved Projects" on the persistent index | A protocol-v2 worker operation (agreed with Codex) opens and queries an index the analyst chooses, replacing the 8-project session collection. A frontend test renders a recorded query result; the 8-project cap and the `maxIndexedFunctionsPerProject` limit are gone from the code path | M7, T15-M3, T15-M5, T15-M9 | S |
| T10-M13 | `Ir` family and IR deltas on `ir2` (scheme `aletheia-fn-features-v3`), through one adapter (per master plan C1) | Byte-array functions using `rep movsb`, `rol`, and `adc` carry `Ir` under v3 and omit it under v2. Selecting v2 reproduces M2's golden byte for byte. `diff_pair` IR deltas for R2 and R5 come from the same adapter. An index written under v2 reports `stale` to a v3 query. v3 becomes the default only when M3's P3 numbers are no worse than v2 | M2, T13-M3; soft: T13-M4 (packed SIMD in `ir2`) | M |
| T10-M14 | Pairing scorer `score/t10_pairing.rs` on T17's framework (per master plan C29) | The scorer is in T17's `REGISTRY`. On `msvc-od` vs `msvc-o2` corpus variant pairs with `StructuralOnly`, it reports per-stage and per-confidence precision and recall against PDB-name truth, with `ambiguous` counted as abstentions. A self-test with one swapped pair gives exactly one `fp` case carrying both RVAs. A baseline row exists for T17's gate | M3, T17-M3, T17-M4; soft: T17-M5 (gate), T17-M13 (release data) | S |
| T10-M15 | Semantic function search: `aletheia index add --semantic` and `aletheia index query --semantic "TEXT"` over `.sem` vectors from a local embedding provider (T14's assist provider, request kind `embed`); every hit lists the evidence items that matched | `cargo test -p aletheia-core --lib similarity::semantic::` and `tests/semantic_search.rs`, both using a fake `command` provider (a test helper that records stdin and returns deterministic 256-dimension hashed bag-of-words vectors). (1) With no provider configured, both subcommands exit 2 with `no_provider` and start nothing, and a plain `index add` writes no `.sem`. (2) On a `test_pe_builder` PE (T01-P0) with three functions whose strings and imports are known (one with `"GET %s HTTP/1.1"` and `send`, one with `CreateFileW` and `"config.ini"`, one with a CRC table constant), the query "where the HTTP request is built" returns the first function at rank 1 and its evidence lists the `GET` string and `ws2_32!send`. (3) The recorded provider request matches the schema, wraps strings as `untrusted_text`, contains no path and no function name, and has at most 64 texts. (4) Oversized, wrong-dimension, and NaN responses are rejected with `embed.response.malformed` and leave no `.sem`. (5) One flipped `.sem` byte gives an integrity diagnostic; a fake provider reporting another model id gives `semantic_stale` while `index query` without `--semantic` still works. (6) Two runs are byte-identical. (7) A non-loopback `http` provider with a denying `Confirm` opens zero connections (T11-M9's mock pattern). (8) Ignored MSVC test on P9: each manifest query (at least 8) puts the function with the listed purpose in the top 3 for at least 75% of queries, with evidence naming one of the manifest's expected strings, APIs, or callees. The rate is printed as JSON, and no threshold is claimed beyond this fixture | M2, M7, P9, T14-M16; soft: T01-P0 (builder), T11-M9 (confirmation path) | M |

Waves under the master plan's method: M1 1; M2 2; M3, M7, M9, M13 3; M4, M5, M8 4; M6, M10, M12, M14 5; M15 5 (T14-M16 is wave 4); M11 6. The master plan's wave 5 already lists M6 and M12, floored by T15-M9 (wave 4). M6 cannot go earlier because M4 and M5 are wave 4. The master plan's wave list and track count (14) do not yet include M15.

## 6. First work packages

Module lines in `lib.rs` go through the coordinator's module-line ledger; `similarity/mod.rs` is created by whichever of P1 and P2 lands first.

**T10-P1: native matcher on v1 fingerprints.**

- **Goal:** port the semantics of `matchProjects`, `similarFunctions`, and `findFunctionOccurrences` into `aletheia_core::similarity::matcher`. It returns `MatchResult` and `PairMatch` with evidence, ambiguity, a pair budget, and `stopped_by`. It takes two `fingerprints::Index` values plus identity data (SHA-256 and name/export maps), so it needs no new featurization.
- **Files:** create `rust/aletheia-core/src/similarity/mod.rs`, `matcher.rs`, and `evidence.rs`; one ledger line `pub mod similarity;`.
- **Tests:**
  - The 6 synchronous cases in `functionSimilarity.test.mjs` and `projectMatching.test.mjs`, ported as Rust literals: exact and repeated features, ties, dissimilar and short functions, schema mismatch, tied occurrences with suppressed name offers, snapshot identity precedence, unique names/exports across moved code, duplicate and competing identities. The async `indexSavedProject` batching test stays in the frontend.
  - Determinism: shuffled input produces the same `serde_json` bytes.
  - A budget stop reports `stopped_by` and `complete: false`.
- **Must not touch:** `fingerprints.rs`, `analysis.rs`, `cli.rs`, `cli/*`, `aletheia/diff.py`, or anything under `rust/aletheia-app`.
- **Parallel:** yes.

**T10-P2: multi-signal function features (scheme v2).**

- **Goal:** `similarity::features::extract` with the seven families, degrade-not-skip behavior, per-family omissions, and call-target closure. Callees, import slots, and string targets come from `DisasmView` `target`/`data_target`; masks from an iced-x86 re-decode plus `pe::metadata::Report.relocations`; import names from `pe::resolve_import_slots`, `ImportEvidence.slot_rva`, and delay imports (the C22 fallback).
- **Files:**
  - Create `similarity/features.rs` (all feature types live here).
  - Build test PEs with T01-P0's shared `test_pe_builder` (per master plan C30): `.text`, `.rdata`, a `.pdata` entry for some functions, and a two-import directory. Only if it cannot place an exception directory, write a private `#[cfg(test)]` `similarity/test_pe.rs` copied from `tests/cli.rs::pe()` and report the gap to T01.
  - In `fingerprints.rs`, make `operation_hash`, `feature_hash`, `digest`, and `from_view` `pub(crate)` and add the edge-limit parameter. Commit the v1 golden test first, in the same package.
  - Add `pub mod features;` to `similarity/mod.rs`.
- **Tests:**
  - A `rep movsb` function keeps `mnemonic` and `masked_bytes`, with `ir` omitted as `unsupported_effects`. (`movaps` no longer qualifies; v1 lifts it to `LoadXmm`/`CopyXmm`.)
  - Two bodies that differ only in which IAT slot they call get different `imports`.
  - A moved function's masked hash is unchanged.
  - A 300-instruction function is featurized; v1 skips it as `partial_traversal`.
  - A leaf reached only by a direct call is featurized.
  - The v1 golden for `fingerprints::index` is byte-identical.
- **Must not touch:** `analysis.rs` (call `fingerprint_function` with a larger count), `cli.rs`, `cli/*`, `rust/test-support/*`, or `rust/aletheia-app`.
- **Parallel:** yes, with P1. Shared files: `lib.rs` and `similarity/mod.rs` (one line each). P2 alone edits `fingerprints.rs`; T07-P4 must not change `lift_view`.

**T10-P3: patch-diff ground-truth fixtures.**

- **Goal:** a benign known-source C pair plus a manifest of expected correspondence and relevance, for M3–M5. Every function is non-`static` (so it appears in PDB publics) and `__declspec(noinline)`, and nothing is exported, so export anchors cannot do the matching. The code has no CRT: copies use a local `copy_bytes` helper, and allocation uses `HeapAlloc`/`HeapFree` from `kernel32.lib` (real IAT calls; `kernel32` is on T17's Tier A import allowlist, so the pair can later join the corpus). v2 differs from v1 in these ways:
  - a bounds check before `copy_bytes` in `parse_record`
  - a signed-to-unsigned compare in `read_chunk`
  - the pointer slot set to `NULL` after `HeapFree` in `release_item`
  - a new function, `validate_header`; `legacy_path` removed
  - `MAX_ITEMS` changed from 64 to 32
  - reordered definitions, so RVAs move; four helpers unchanged
- **Files:** create `rust/aletheia-core/tests/fixtures/diff/patch_v1.c`, `patch_v2.c`, `patch.expected.json` (pairs by name, changed source lines, expected rules), and `rust/aletheia-core/tests/similarity_msvc.rs`.
- **Tests:** `similarity_msvc.rs` uses the same cfg gate and `#[ignore = "requires the MSVC x64 C++ compiler and linker"]` as `ir_msvc.rs`. It builds both sources at /O2 with `/Z7` PDBs, checks that every manifest name resolves through `pdb_public_symbols`, and checks that each changed line has a `debug_types(...).source_lines` range. The tests read the DLLs and do not load them.
- **Must not touch:** `ir_msvc.rs`, existing fixtures, or `rust/test-support`. Use T17-P3's `test-support/msvc.rs` when it exists, otherwise a private copy of `msvc_x64_cl` and `build_fixture`; never create `msvc_fixture.rs`; `ir_msvc.rs` moves only at T17-M14 (per master plan C30, D21).
- **Parallel:** yes.

**T10-P4: BinExport2 wire codec and writer skeleton.**

- **Precondition:** the owner confirms D14. The master plan already follows this spec's ownership: T10 owns `aletheia_core::binexport`, and T14 adds the export command and coverage sidecar on top (C26). The master plan schedules P4 in wave 1 for that reason.
- **Goal:** a bounded protobuf encoder and decoder (varint, fixed64, length-delimited; byte, count, and depth caps), plus a writer for meta, instructions, mnemonics, basic blocks, flow graphs, and direct-call call-graph vertices built from `DisasmView`s.
- **Files:** create `rust/aletheia-core/src/binexport/{mod,wire,writer}.rs`. Vendor `rust/aletheia-core/data/binexport/binexport2.proto` with its upstream license header. One ledger line in `lib.rs`.
- **Tests:**
  - Wire round-trips.
  - Writer output decodes with every index in range, using field numbers parsed from the vendored `.proto` text by a small test-only parser.
  - Malformed input returns errors without panics or large allocations: truncated varint, length overflow, excessive nesting, duplicate singular field.
- **Must not touch:** `THIRD_PARTY_NOTICES.md` (notice edits go through T16; report the needed line), `cli.rs`, `cli/*`, or `rust/aletheia-app`.
- **Parallel:** yes, once D14 is confirmed.

**T10-P8 (fixtures for M8, can start now): variant families.** Three benign C sources built with `/O2` and `-D` variants into A1–A3, B1–B2, C, and D in a cfg-gated, ignored test, plus a manifest of expected clusters and family core. Same constraints as P3. Files: `tests/fixtures/variants/*.c`, `variants.expected.json`, and `tests/similarity_variants_msvc.rs`. Parallel: yes.

**T10-P9 (fixtures for M15, can start now): known-purpose functions.** One benign C program built with `/O2 /Z7` and no CRT (same constraints as P3), with about 12 non-exported, `noinline` functions of distinct purposes, for example `build_request` (a `"GET %s HTTP/1.1"` format string and a `send` call), `parse_header`, `crc32_update`, `xor_decode`, `open_config` (`CreateFileW`, `"config.ini"`), `write_log`, and `registry_read`. `semantic.expected.json` lists, per function name (resolved through `pdb_public_symbols`), its purpose, at least 8 natural-language queries with the expected function, and the strings, APIs, and callees the evidence must name. Files: `tests/fixtures/semantic/*.c`, `semantic.expected.json`, `tests/semantic_msvc.rs` (cfg-gated and ignored like P3). It may later join T17's corpus as a Tier A entry with this manifest as truth. Parallel: yes.

## 7. Risks and open decisions

**Risks:**

- **Small-function false matches** (thunks, CRT, getters). Mitigations: uniqueness anchors, the library mask, a minimum operation count, and propagation rather than fuzzy matching for tiny bodies. Ambiguous cases are reported, not forced into pairs, and precision is measured per class.
- **Optimizer variance** (inlining, block reordering, /O1 vs /O2). Measure on T17 cross-flag pairs (M14), tune on a held-out split, and publish recall as measured. The P3 fixture pins `noinline`, so it understates real inlining effects.
- **Relevance rules overfitting synthetic fixtures.** Label the output as prioritization. Add T17 pairs built from open-source projects before and after public CVE fix commits (benign, known source), and track the rank of the fixed function. Relevance recall on stripped binaries is unknown.
- **MSVC-only acceptance.** M3–M5, M8, M10, and M11 need MSVC. Their tests are ignored without it; T17-M1's `msvc-fixtures` job runs `-- --ignored` on hosted `windows-2025` (whether that image has the VC tools is unverified).
- **IR v1 freeze.** After T13-M3, rotates, `adc`/`sbb`, and `rep` reach the `Ir` family and R2/R5 deltas only through M13 (C1). Until then they are covered by `Mnemonic` and `MaskedBytes` only.
- **SHA-256 per feature may be slow at scale.** Featurization at 65,536 functions is unbenchmarked. Benchmark with T17-M10, and swap the hash under a new scheme id if needed.
- **Drift between three engines.** Rust becomes the source of truth at M1/M6, and `diff.py` is frozen with its tests (master plan A15).
- **Proposal cap.** T14's sidecar holds 1,024 proposals; large migrations take several accept rounds.
- **Shared CLI files.** Many tracks edit `cli.rs`, `cli/args.rs`, and `cli/batch.rs`. Each T10 milestone that touches them lands as one small wiring change.
- **Semantic search quality is model-dependent and unmeasured.** The fake provider proves plumbing, not usefulness. M15 reports a hit rate on P9 only. Stripped functions with no strings, imports, or named callees have an empty document and cannot be found. A sample's strings can be written to steer retrieval, so hits are labeled heuristic and show their evidence for the analyst to judge.
- **Provider drift.** Changing the model invalidates `.sem`, so a re-embed costs up to 2,000 provider calls per run; the cap and `semantic_stale` make that visible.
- **Unverified numbers.** Nothing in this spec was compiled or run; thresholds, the v1 skip rate, and BinExport2 field numbers are unmeasured or unchecked.

**Decisions for the project owner** (tracked in the master plan as A18 and B13 unless marked settled):

1. Drop the TypeScript matcher? Recommendation: yes at M6, keeping `function_fingerprints_at` for one release (B13).
2. Index storage: custom segment files or T13's database? Recommendation: custom append-only files, which are portable, easy to share via T11, never rewritten, and expose less hostile-input surface. The plan follows this (D28, A2); a T13 adapter can follow (A18).
3. Import BinDiff `.BinDiff` results (SQLite)? Recommendation: defer; ship BinExport2 first, then decide on optional `rusqlite` (A18).
4. Hand-written protobuf codec, or `protobuf`/`prost`? Recommendation: hand-written; no default-build dependency, and limits are enforced in the decoder (A18).
5. Single or average linkage? Recommendation: single linkage with `bridge` flags and the shared-function minimum; average linkage is O(n²) memory at 4096 files (B13).
6. Preselect `Exact` migrations? Recommendation: yes in the plan and the sidecar; writing a project stays one explicit action, and weak pairs need the named opt-in flag (B13).
7. File-level fuzzy hashes (TLSH)? Recommendation: later, under T11, after a license check. Never ssdeep (B13; T11 decision 11 says libfuzzy is LGPL, not verified).
8. Persist features inside `.aletheia` projects (3 MiB cap)? Recommendation: no; use the index or a sidecar keyed by sample SHA-256 (B13).
9. **Settled:** BinExport2 ownership. T10 owns `aletheia_core::binexport` (codec, writer, reader); T14 owns the export command and coverage sidecar, and its Python decode test is a second oracle (per master plan D14, C26). The owner still confirms D14 before P4.
10. **Settled:** command spelling. First-word subcommands on T14's router, with no T10 leading flags (per master plan C27, D15, A16).

11. Embedding evidence: strings, API names, and callee names only (this plan), or also decompiled pseudocode? Recommendation: stay with the three; pseudocode is larger, depends on T04, and sends more of the sample to the provider. Revisit after P9 numbers exist.

**Coordination (not owner decisions):** M15 asks T14 (T14-M16 owner) for an `embed` request kind and response in `aletheia-assist-request`/`-response` v1, with the same provider file and key rules, and for a loopback-HTTP allowance already requested there. M5 asks T14 (C14 owner) for the `migration` proposer kind and the `bookmark` proposal kind. M6 and M12 add protocol-v2 worker operations, agreed with Codex first (C28). T20's spec confirms the `aletheia-relevance-signals` v1 fields when it is written.

## 8. Dependencies and licenses

M1–M15 need no new crate. MinHash, LSH, the protobuf codec, bridges, union-find, and the quantized cosine scan are written in-house. M15 ships no model: the analyst supplies the local embedding model or server, and its license is theirs (not verified here). Dominators come from T04, normalization from T03, and `ir2` from T13.

| Dependency | Use | License | Verified |
|---|---|---|---|
| sha2 0.10.9 (already a core dependency) | feature and anchor hashes | MIT OR Apache-2.0 | yes, `license` in the local registry's `sha2-0.10.9/Cargo.toml`; version in `rust/Cargo.lock` |
| serde, serde_json | schemas | Apache-2.0 OR MIT | yes (`THIRD_PARTY_NOTICES.md`) |
| iced-x86 1.21.0 (`decoder` feature already enabled) | `get_constant_offsets` for masking | MIT | yes (`THIRD_PARTY_NOTICES.md`) |
| yara-x 1.24.0, optional `yara-rules` | M10 acceptance | BSD-3-Clause | yes (`THIRD_PARTY_NOTICES.md`) |
| `binexport2.proto` (google/binexport), vendored text | field numbers | Apache-2.0 | not verified |
| BinDiff | operator interop check only; not linked | Apache-2.0 | not verified |
| protobuf 3.7.2 (in lockfile via yara-x) | alternative codec (decision 4) | MIT | yes, local registry `protobuf-3.7.2/Cargo.toml` |
| rusqlite and bundled SQLite | only if decision 3 requires them | MIT; public domain | not verified |
| TLSH | possible later (decision 7) | Apache-2.0 or BSD-3-Clause | not verified |
| ssdeep/libfuzzy | excluded | LGPL per T11 (copyleft) | not verified |
| Diaphora, ghidriff | ideas only, no code | copyleft (Diaphora AGPL per T14; ghidriff not verified) | — |
| Ghidra BSim, Version Tracking | ideas only, no code | Apache-2.0 | not verified |
