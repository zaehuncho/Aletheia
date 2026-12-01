# T11 — Collaborative Workflow & Threat-Intel Integration

## 1. Outcome

Two or more analysts can work on the same sample on separate machines without a server. Each annotation, and each analyst edit to the program model (function starts and bounds, code and data definitions), keeps its own history and attribution. Merging two project files is deterministic and lists every conflicting name, comment, signature, or overlapping definition with both values and both authors. A team can exchange work, including type libraries, as an offline bundle, through git (with an Aletheia merge driver), or through an optional self-hosted sync server that has no endpoint for sample bytes. The same project produces intelligence that another tool can use: indicators of compromise (IOCs) with the byte and instruction evidence behind each one, a STIX 2.1 graph and a MISP event, ATT&CK and MBC mappings that cite their evidence, YARA rules generated from selected code and checked against the sample and a goodware set, typed configuration extractions, and a case report that links each statement to an address. Nothing leaves the machine unless the analyst starts an action that sends it. Each such action shows exactly what will be sent and writes an entry to a local egress log.

Definition of done:

- Project schema 2 stores a per-annotation operation journal. Merging is commutative, associative, and idempotent on fixtures (below the size caps). Schema-1 projects still open. This is the single schema-2 bump, owned by T11 (per master plan C13, D11, A3).
- Journal kinds exist for analyst edits to the program model (create or delete a function, set bounds, define or undefine code and data, typed data at an address), consumed by T13-M11 and T15.
- Concurrent edits are shown as conflicts and are never resolved silently. Resolving one is an attributed operation.
- T14's proposal queue (`edits.rs`) records reviewer, decision, and reason. Proposals travel with bundles and sync (per master plan C14).
- `aletheia-exchange` bundles carry journals, proposals, and team libraries (YARA packs, T05 signatures, T06 type libraries, T02 API-hash specs, extractor descriptions) with a content digest.
- The core exports STIX 2.1 (SDO/SCO graph plus a provenance extension) and MISP JSON, both deterministic, with MD5, SHA-1, SHA-256, and a pefile-compatible imphash. Both pass their validators. STIX and MISP inputs can be imported as read-only intel context.
- Generated YARA rules compile in YARA-X, hit the source sample at the selected spans, and report goodware false positives.
- Sigma rules are generated from observed behavior (a T08 trace and its API timeline). Each rule condition names the trace event behind it, and a rule is never built from static evidence alone.
- The `label` journal kind and proposal-to-op bridges for T14's `program.*` proposal kinds exist, so imported labels, bounds, and data definitions are reviewed and then attributed like any other edit.
- An IOC precision and recall scorer runs in T17's corpus harness against declared `iocs` truth.
- Hash-only lookups to VirusTotal, MalwareBazaar, MISP, and OpenCTI, and the network transport for symbol-server PDB fetches (T05-M14 builds the request side), run only through `aletheia-net`. A preview and a confirmation come before every request. `aletheia-core` keeps no network code, enforced by a CI guard (per master plan C31).
- Configuration extractors use a declarative format with no code execution, under budgets. Every field is linked to bytes.
- Case reports render as Markdown, self-contained HTML, and JSON, with each statement linked to its evidence.

Operating rules from the master plan (owner decisions, 2026-11-26), as they apply here:

- **Warn and ask, do not forbid.** Risky T11 actions are off by default, labeled not recommended, and need a confirmation or flag that names the risk: plain HTTP to a non-loopback provider, a plaintext non-loopback sync bind, lookup results in shared outputs, IOC values in lookups, skipping goodware validation. Refusals are kept only for the hard blockers: the sample file is never modified; nothing leaves the machine without an explicit analyst action for that request; hosted CI does not execute binaries carrying a third-party runtime stub.
- **No execution in T11.** T11 runs no sample. It accepts runtime evidence from any T08 provider (built-in sandbox, the analyst's VM, or this machine) and records the provider class in provenance, so a report can say where a behavior was observed.
- **Fixtures.** Every T11 fixture is Tier A (benign, built from in-repo source) and is parsed or scanned, never executed. T11 has no Tier B fixture.

## 2. Current state

### Verified by reading (2026-11-26)

- **Native project format.** `rust/aletheia-core/src/project.rs`: `FORMAT = "aletheia-native-project"`, `SCHEMA_VERSION = 1`, `MAX_PROJECT_BYTES = 3 MiB`.
  - `Project` holds flat vectors keyed by RVA: `function_names: Vec<FunctionName>`, `function_comments`, `function_signatures`, `call_references`, `function_visits`, `recovered_artifacts` (absolute path plus SHA-256), and `bookmarks: Vec<Bookmark>` (`Code{entry_rva, instruction_rva}` or `Hex{file_offset}`). It has no field for function starts, bounds, or code and data definitions.
  - Items have no IDs, authors, timestamps, or history. Every struct is `#[serde(deny_unknown_fields)]`, and `validate` requires `schema_version == 1` exactly, so an older build rejects any added field or a newer version.
  - `Project::validate` enforces caps (4,096 names, 256 comments of at most 1,024 bytes, 256 signatures, 8,192 call references, 4,096 visits, 128 bookmarks), sorting, and uniqueness by RVA. Comment validation is inline in `validate`, not a reusable function. `is_identifier(name, max_bytes)` and `valid_signature` are public.
  - `Project::bind` checks the SHA-256; `SampleChecks::validate` then checks that each annotation RVA is file-backed code (`AnalysisSnapshot::has_file_backed_code_at`), that each call reference decodes to its target, and that hex bookmarks lie in the file. It stops at the first failure and returns a `String`, so per-op rejection must call `has_file_backed_code_at` directly.
- **Snapshot layout.** `AnalysisSnapshot` (`analysis.rs`) exposes `pe: pe::PeInfo` (whose `sections: Vec<pe::Section{vaddr, vsize, raw_ptr, raw_size, executable, …}>` have `contains_rva`) and `function_catalog` publicly; `file_backed_code_at` is private. It also gained `format()` and `portable_images()` for ELF and Mach-O.
- **Desktop save and export paths.** `rust/aletheia-app/src-tauri/src/lib.rs` `save_project` receives flat arrays over IPC, and so does the newer `export_project_annotations` (`annotation_export.rs`: x64dbg `.dd64`/`.dd32` and IDA JSON). Both build a fresh `Project::new` through `project::from_session` (`src-tauri/src/project.rs`); nothing from the previously saved file is merged in. A save writes a temporary file and then replaces a valid project for the same sample hash (`docs/native-analysis.md` "Native desktop projects").
  - `permitted_ipc` caps `save_project` and `export_project_annotations` at 3 MiB + 128 KiB, `export_stix_evidence` at `MAX_STIX_BYTES` (3 MiB) + 128 KiB, and every other command at 128 KiB.
- **Undo history.** A React-state stack of whole `Annotations` snapshots (`App.tsx`, `MAX_ANNOTATION_HISTORY = 100`). Reopening starts a new history.
- **Review precedents.**
  - `src-tauri/src/backend_annotations.rs` `Report::read` validates an `aletheia-backend-annotations` v1 report (from `tools/ghidra_export/ExportAletheiaAnnotations.java`) against the sample hash, machine, and RVAs.
  - The "Apply name" flow (`ProjectOccurrences.tsx`, `aletheia_core::fingerprints::{Fingerprint, index}`, `SCHEMA_VERSION = 1`) suggests names from saved projects and never applies them silently. The collection is in memory, capped by `functionSimilarity.ts` `maxIndexedProjects = 8`.
  - T14 §4.4 defines `rust/aletheia-core/src/edits.rs` with an `aletheia-edit-proposals` v1 sidecar (1,024 proposals, 1 MiB, local IDs such as `p-0017`, `base` values, `edits::apply(&mut Project, ids)`) and reserves `decision` for T11.
- **Not yet present.** `journal.rs`, `intel.rs`, and `edits.rs` do not exist in `rust/aletheia-core/src` (directory listing).
- **STIX export lives in the frontend.**
  - The PE Triage pane (`PeTriage.tsx`) holds the **Export STIX…** button and the YARA-X category ("Choose rule file…", `YaraFindings`). `App.tsx` calls `buildStixBundle` (`evidenceExport.ts`) and then `export_stix_evidence`.
  - `buildStixBundle` emits one `file` SCO and always 7 `note` objects. The file ID comes from `fileId`: UUIDv5 under the STIX SCO namespace over `JSON.stringify({hashes, name})` with SHA-256 only, falling back to a random ID when `crypto.subtle` is missing. Each note's `content` is an opaque `aletheia-evidence` v1 JSON string (`strings`, `regular_imports`, `delay_imports`, `built_in_signatures`, `yara_x`, `capa`, `behavior`) capped at 160 KiB of whole records (`noteRecordBudget`). Note and bundle IDs are random UUIDv4 and `created` is the current time, so two exports differ.
  - The bundle has no `identity`, `indicator`, `malware-analysis`, `attack-pattern`, `relationship`, or network SCOs. MISP and OpenCTI will not parse note content.
  - `src-tauri/src/lib.rs` `stix_bytes` requires `objects[0]` to be the file with the pinned hash and size, then 1–7 notes that each reference only that file. `export_stix_evidence` writes through `file_access::write_new`, so no file is overwritten. `evidenceExport.test.mjs` checks that a planted `dumped: "C:\\private"` path is absent. The core and CLI have no STIX code (grep).
- **MISP export does not exist.** A grep for `misp` finds only ROADMAP.md, the checklist, and this plan.
- **YARA-X.** `rust/aletheia-core/src/triage/yara.rs` `inspect` (crate-private, feature `yara-rules`) is exposed as `AnalysisSnapshot::yara_rules(source, cancel)`, which scans only the snapshot's own bytes and requires a valid PE. Limits: `MAX_SOURCE_BYTES = 256 KiB`, includes disabled, a 5 s scan timeout, reporting caps of 128 rules, 64 locations per rule, 2,048 in total; each call recompiles. Hits are located through `triage::evidence::Index::locate_pattern`, which is `pub(super)`. On the desktop the scan runs in the AppContainer worker. Nothing generates rules.
- **capa.** `triage/capa.rs` `import_report` validates a report produced by `aletheia/capabilities.py` (`flare-capa==10.0.0`) against the pinned bytes. `FunctionMatch.attack` and `.mbc` are strings in capa's `Tactic::Technique [ID]` form (for example `Execution::User Execution [T1204]` in `tests/test_capabilities.py`). No IDs are parsed, there is no catalog, and Aletheia produces no mapping of its own.
- **IOC inputs exist, but no classification.**
  - `triage/strings.rs` `FoundString {encoding, span, text, preview_truncated, evidence: References}`: printable-ASCII runs (0x20–0x7e) in ASCII and UTF-16LE, at most 8,192 strings. `text` is cut at 256 characters, so a full value must be re-read from `span` with `AnalysisSnapshot::file_bytes`.
  - `triage/evidence.rs` finds code references with a bounded scan (`MAX_ROOTS = 512`, `MAX_INSTRUCTIONS = 32_768`, at most 8 references per hit, coverage in `ReferenceScan`). A string without a recorded reference may lie outside that coverage.
  - `ir/strings.rs` `RecoveredString` covers modeled stack and decoder strings.
  - `pe::metadata::Report` has `import_fingerprint` (scheme `aletheia-import-set-v1`, SHA-256, not imphash), `relocations` (scan capped at `MAX_RELOC_SLOTS = 8,192`), `resources`, `authenticode`, and `overlay`. `codeview_identity()` returns the RSDS record (`pe::codeview::Rsds{guid, age, name, …}`).
  - `pe::resolve_import_slots` (`pub(crate)`) and `win32_api::prototype(machine, library, symbol)` are the API-evidence sources today.
  - No code classifies URLs, domains, IPs, or registry keys. The Rust code computes only SHA-256 for samples; no MD5, SHA-1, imphash, TLSH, or ssdeep exists (grep).
- **Network code.** No HTTP client in `aletheia-core/Cargo.toml` or `src-tauri/Cargo.toml`; a grep of core and app sources for `reqwest`, `ureq`, `hyper`, `TcpStream`, and `UdpSocket` finds nothing. `Cargo.lock` has `reqwest 0.13.3` only under `tauri`, with no TLS crate locked. The app CSP is `connect-src ipc: http://ipc.localhost`.
  - The static worker is the same executable started with `--static-worker` (`src-tauri/src/main.rs`) in an AppContainer with `CapabilityCount: 0` (`static_worker/windows.rs`). Linking a crate into the app also links it into the worker; isolation comes from the token.
  - The Python engine has egress: `aletheia/pdb.py` `fetch_pdb` downloads `<server>/<pdb>/<GUID><age>/<pdb>` from `msdl.microsoft.com` with `urllib`. `resolve_module_symbols` calls it; both are exported from `aletheia/__init__.py`; no CLI caller was found.
  - `debug_types` rejects a PDB whose GUID or age differs from the sample's RSDS (`debug_types::Error::IdentityMismatch`).
- **Python legacy project.** `aletheia/project.py` (schema 1, 64 MiB bound) has `Comment`/`Label` dataclasses and no history.
- **Fixture harness.** `rust/aletheia-core/tests/ir_msvc.rs` is gated to Windows MSVC, marks tests `#[ignore = "requires the MSVC x64 C++ compiler and linker"]`, and builds `tests/fixtures/*.c|.asm` with `build_fixture` (`/DLL /NOENTRY /NODEFAULTLIB /Zl`) and `msvc_x64_cl` (`ALETHEIA_TEST_CL` overrides). `tests/cli.rs` has a synthetic `pe(code)` builder.

### Not verified

- Whether the current desktop STIX export still passes the OASIS validator (the checklist records two strict-mode passes).
- Whether YARA-X 1.24.0's `pe` module exposes `imphash()` in this feature set.
- STIX 2.1 details, from memory: `extension-definition` requires `created_by_ref`; `malware-analysis` needs `result` or `analysis_sco_refs`; a `file` ID uses one hash in a fixed preference order (the `stix2` library prefers MD5, then SHA-1, then SHA-256); SDO IDs SHOULD be UUIDv4, which strict validation may enforce.
- Current VirusTotal v3, MalwareBazaar, MISP `restSearch`, and OpenCTI GraphQL shapes, rate limits, and terms. Recorded fixtures are captured when M9 starts.
- Licenses for MITRE ATT&CK data, MBC, and the IANA TLD list (§8).
- T18, T19, and T20 have no spec file in `docs/suite-plan` yet; this spec names them only.

## 3. Gap to best-in-class

| Capability | Ghidra | IDA Pro | Binary Ninja | Specialist tools | Aletheia today |
|---|---|---|---|---|---|
| Multi-user projects | Ghidra Server: check-out/check-in, version history, merge manager for listing, symbol, and type conflicts | IDA Teams vault with IDB merge; Lumina | Enterprise server collaboration with merge | — | Single-writer file, no history, no merge |
| Shared knowledge | BSim, `.gdt` type archives, Version Tracking | FLIRT `.sig`, TIL, Lumina | Type archives, WARP | — | In-memory 8-project fingerprint lookup; compiled-in MSVC catalog |
| Program-model edits | Listing: create/clear function, set body, define data | Same | Same | — | None persisted |
| Threat-intel exchange | Community scripts | VirusTotal plugin, capa explorer | capa backend, plugins | MISP, OpenCTI, VT Intelligence | STIX bundle of opaque notes; no MISP; no lookups |
| ATT&CK/MBC | Via capa | Via capa | Via capa | capa | capa tag passthrough |
| YARA from code | Scripts | Plugins such as mkYARA | Plugins | yarGen | YARA-X evaluation only |
| Config extraction | — | — | — | CAPE parsers, DC3-MWCP, malduck, MACO | None |
| IOCs | — | — | — | pestudio, FLOSS, sandbox reports | Unclassified strings |

(Competitor rows are from public documentation and memory, not re-checked.)

**Where Aletheia can be clearly better:** provenance on every IOC, technique, YARA pattern, and config field, kept in STIX through a registered extension; merge without a server (plain JSON journals over USB or git); privacy by construction (no network code in the analysis crate, one egress crate with preview and log); YARA rules validated against the sample and goodware before they are offered; config extractors that run no code, unlike CAPE, MWCP, and malduck Python modules.

**Where Aletheia is far behind:** no history, merge, or server; a small project format (3 MiB, 4,096 names, 256 comments); no persisted program-model edits; no type or signature sharing (T05/T06 formats are still specs); similarity over 8 in-memory projects against BSim's corpus scale; no MISP, classified IOCs, hash diversity, or lookups; no family config extractors, and Aletheia should not try to match CAPE or MWCP family coverage in-tree (§7).

## 4. Design

### 4.1 Architecture

```text
 analyst desktop / CLI                               peers
 ┌──────────────────────────────────────────┐
 │ UI (T15) ── edits ─► journal (core) ◄────┼── merge ◄── .aletheia / .aletheia-exchange (USB, mail, git driver)
 │ edits.rs (T14) ── accept/reject ─┘       │
 │ intel (core, runs in worker on desktop): │
 │   ioc, stix, misp, attack, yara_gen,     │
 │   config, report, lookup (build/parse)   │
 │ broker ── aletheia-net (only egress) ────┼──► VT / MalwareBazaar / MISP / OpenCTI (hash only), symbol server
 │                                └─────────┼──► aletheia-sync (optional, ops only, no sample bytes)
 └──────────────────────────────────────────┘
```

Module placement:

- `rust/aletheia-core/src/journal.rs` plus `journal/{key.rs, merge.rs, canonical.rs, kinds.rs, program.rs}` (new). Pure data, no I/O. Structural checks need no snapshot; target checks take an `&AnalysisSnapshot`.
- `rust/aletheia-core/src/project.rs` (existing, shared with T01, T04, T06, T14). Adds a schema-2 reader and writer. `Project` keeps its public v1 vectors as the materialized view, so existing callers compile unchanged.
- `rust/aletheia-core/src/exchange.rs` (new). `aletheia-exchange` bundles and team-library containers. Bundles are JSON identified by `format`; they are not C10's `ALBD` (T08's guest bundle) and need no 4-byte prefix.
- `rust/aletheia-core/src/intel.rs` plus `intel/{ioc.rs, ioc/classify.rs, hashes.rs, stix.rs, stix/ids.rs, misp.rs, attack.rs, yara_gen.rs, sigma.rs, config.rs, report.rs, lookup.rs}` (new). `lookup.rs` only builds queries and parses responses.
- `rust/aletheia-net/` (new workspace member, edits `rust/Cargo.toml`). The single outbound HTTP client, with an egress gate and a log, used by the desktop broker and the CLI.
- `rust/aletheia-sync/` (new workspace member, binary). An optional append-only operation store.
- Desktop intel stages that read sample bytes are new static-worker `Operation`s. They follow C28: they land on T15-M3's protocol v2 and are agreed with Codex first (per master plan C28 and Operating constraints).

### 4.2 Annotation journal (the merge model)

```rust
pub struct ActorId([u8; 16]);                 // random, generated once per profile; JSON hex
pub struct OpId { actor: ActorId, seq: u32 } // JSON "<hex>:<seq>"
pub struct Op {
    id: OpId,
    lamport: u64,                // > every parent's lamport; the only ordering input
    parents: Vec<OpId>,          // heads of the same key the author saw; ≤ 8
    key: AnnotationKey,          // FunctionName{rva} | FunctionComment{rva} | FunctionSignature{rva}
                                 // | Bookmark(Bookmark) | SampleLabel{kind: family|tag} | Actor{id}
                                 // | Ext{kind: String, target: Target}
                                 // Target = Rva(u32) | FileOffset(u32) | Function{rva, anchor: Option<VarAnchor>} | Name(String)
    value: Option<AnnotationValue>, // None = tombstone
    origin: Origin,              // Manual | Undo{of} | Import{tool, report_sha256}
                                 // | Accepted{proposal_id, proposer} | Resolve | Legacy
    confidence: Option<Confidence>, // verified | likely | guess (analyst-set)
    wall_time: Option<String>,   // RFC 3339, display only, never ordered on
    signature: Option<String>,   // ed25519 over canonical bytes (M13)
}
```

- **State per key.** Each key is a multi-value register. The heads are the ops on that key that no other op lists, directly or transitively, as a parent. One head, or several heads with byte-identical values, is not a conflict. With differing heads the key is in conflict: the UI shows the deterministic winner (largest `(lamport, actor)`), flagged as conflicted, and lists all head values with their actors. A `Resolve` op whose parents are all the heads clears the conflict.
- **Actors are ops.** Display names live in `Actor{id}` ops, so a renamed analyst merges like any other key. Only the actor itself may write its `Actor` key.
- **Sample labels.** `SampleLabel` holds analyst family and tag labels, read by T10 (M10) and the STIX `malware` SDO.
- **Merge.** Set union of ops by `OpId`, then rematerialize. The same `OpId` with different bytes is rejected as `Equivocation`. An op whose `lamport` is not greater than each parent's (`lamport_order`), or is more than 2^32 above its largest parent's lamport (above 0 when it has no parents; `lamport_jump`), stays stored but inactive, which also rules out cycles without a graph search; both checks read only the op and its parents, so merge stays a set union and order-independent. A new op takes one more than the largest active lamport, but at most its largest parent's plus 2^32 (`MAX_LAMPORT_STEP`), so one hostile op at a huge lamport cannot exhaust the clock or block any key (decided 2026-11-28 after the T11-M1 review; active lamports are at most MAX_OPS x 2^32 = 2^49). Dangling parents are checked over the union, so the result does not depend on merge order. Sequence numbers: the next op of an actor takes one more than that actor's watermark, the highest sequence number seen in any input op of a load, merge, or apply, stored or rejected, so a rejected id is never reused within a session; the watermark is not saved in the schema-2 envelope, so after a reopen it is the highest stored id unless the caller restores it from the actor's local profile (`Merged::raise_seq_watermark`).
- **Undo.** Undo appends an inverse op; history is never rewritten. The app's in-memory undo stack still covers unsaved edits. On save, each net change becomes one op (`journal::diff_into_ops(previous, current, actor)`).
- **Observations are not annotations.** `call_references`, `function_visits`, and `recovered_artifacts` paths move to a `local` section that is never journaled or exported. T01's lineage graph also lives in `local`; bundles carry its nodes by hash and derivation, never by path (per master plan C12).
- **Ext kinds.** Other tracks add kinds as `Ext{kind}` entries in the compile-time table `journal::kinds::KNOWN` (per master plan C13, D11), not by runtime registration. Each entry names its owner track and has a value validator, a per-value byte cap, a total cap, and view caps (per master plan A4, D12): 4 KiB per value by default, `type.def` up to 64 KiB per value, and 4 MiB for all `type.*` values together, inside the 16 MiB file cap. The families are T04 `ast.*` (AST edits keyed by `Function{rva, anchor}` with C18's `VarAnchor`, instead of a separate `function_ast_edits` section), T06 `type.*`, T07 `abi.*` overrides, T15 `address_comment`, T05 identification decisions, and T11's own `label` (M20) and `program.*` (below). Values never hold a C17 `TypeRef{library, id}`, which is project-local; they reference types by T06's canonical structural key.
- **Unknown kinds.** A kind from a newer client is kept opaque (raw JSON up to 64 KiB per value and 1 MiB in total), counted in diagnostics, and round-tripped. Past those caps the op is rejected as `opaque_too_large`, never truncated. The envelope stays `deny_unknown_fields`.
- **Addresses.** Keys use RVAs (file offsets for hex bookmarks) plus the sample SHA-256, which survive rebasing (per master plan C13, D13). T13's `event` table stores these ops unchanged, its `annotation(pid, addr, kind)` table holds the materialized view, and T13 defines no second event schema (per master plan C15).

**Program-model edits (`program.*`, M16).** Kinds for T13 (re-analysis, C16 `User` source) and T15 (listing commands). Validators live in `journal/program.rs` and check targets against `AnalysisSnapshot.pe.sections`.

- `program.function`, key `Rva(entry)`, value `{state: defined|deleted}`. `defined` adds a function start the catalog lacks and needs `has_file_backed_code_at(entry)`; `deleted` removes one analysis found and needs only an RVA inside a section. A tombstone means "no analyst opinion" and returns the entry to analysis.
- `program.bounds`, key `Rva(entry)`, value `{chunks: [{start_rva, end_rva}]}`: sorted, non-overlapping, at most 64 chunks, each inside the file-backed part of one executable section.
- `program.unit`, key `Rva(start)`, value one of `Code` (disassemble from here), `Data{ty, count}`, `String{encoding: ascii|utf16le|utf8, len}`, or `Undefined{len}`. `ty` is a built-in primitive (`u8`–`u64`, `i8`–`i64`, `f32`, `f64`, `ptr32`, `ptr64`) or `Named{canonical_key}`, which T06's validator checks once T06-M5 lands and which stays flagged as unchecked before that. `count` ≤ 65,536, and the unit must fit in one section's `vsize`. `Code` needs file-backed executable bytes; data and strings may lie in a section's virtual tail (`.bss`).
- One key per start RVA means two analysts defining code and data at the same address is an ordinary key conflict. Overlaps between units at different starts are **range conflicts**: materialization lists them in `MergeReport.range_conflicts` with both keys and actors, consumers apply the deterministic winner flagged as conflicted, and the analyst resolves one by editing or tombstoning a side. Nothing is resolved silently.
- T06's `type.global` (by RVA) records the same fact as `program.unit Data{Named}`. T11 proposes that `type.global` become that case, with T06's validator (cross-track item for T06). Until T06 agrees, a disagreeing `type.global` and `program.unit` at one RVA are reported as a range conflict.
- No-return and convention are T07 `abi.*` overrides (per master plan C13); T11 adds no second key. T07-M13 includes the no-return override that T13-M11's and T15-M17's "set no-return" edit uses.
- **D40.** These three kinds are the authoritative program-model kinds. T13 §4.10's `program.noreturn`, `program.code`, and `program.data` and its 16-chunk cap are superseded: T13-M16's `db::edit` emits `program.function`, `program.bounds` (64 chunks), and `program.unit`, and T13-M16 waits on T11-M16.
- Until M21 lands, imported foreign bounds or data definitions stay pending as `unsupported_kind` in T14. M21 supplies the `program.*` translation T14 adds as proposal kinds (A28), on M16's validators.
- View caps: 16,384 `program.function`, 4,096 `program.bounds`, 65,536 `program.unit`. Schema 1 has no home for them (see **Save as schema 1** below).
- **`label` (M20).** `Ext{kind: "label"}`, key `Rva(addr)`, value `{name}`: a name for a non-function address (a data item, a jump target, a table). `name` passes `project::is_identifier` (at most 256 bytes); the RVA lies inside a section (file-backed or virtual tail); 4 KiB per value, 16,384 in view. One label per RVA, so two analysts naming one address is an ordinary key conflict. A label never creates a function; that is `program.function`. T15's listing (T15-M17) reads labels, and T14's `label` proposals become `Accepted` ops through it.
- **Proposal bridge (M21).** T14 owns the `program.*` proposal kinds (A28); T11 owns the validators they call. `journal::program::from_proposal` turns an accepted proposal payload into the M16 op after the same target checks, and a payload that fails returns the typed reason that M16's validators give.

Project schema 2:

```json
{"format":"aletheia-native-project","schema_version":2,"sample_path":"C:\\…","sample_sha256":"…",
 "journal":[{"id":"9f…:1","lamport":1,"parents":[],"key":{"kind":"actor","id":"9f…"},
             "value":{"display_name":"analyst-a"},"origin":{"kind":"manual"}},
            {"id":"9f…:2","lamport":2,"parents":[],"key":{"kind":"function_name","rva":4104},
             "value":{"name":"ReviewedAlpha"},"origin":{"kind":"manual"}}],
 "local":{"call_references":[],"function_visits":[],"recovered_artifacts":[]}}
```

- `journal` is sorted by `(lamport, id)` and saved one op per line, inside the `.aletheia` file (per master plan A3). Git's `union` driver is not safe for a JSON array, so M1 ships `aletheia project merge-driver %O %A %B` for `.gitattributes` (`*.aletheia merge=aletheia`). The driver merges structurally; RVA checks happen on the next open.
- A schema-1 project loads as `Legacy` ops from a synthetic actor. **Save as schema 1** is an explicit export for older builds that drops history. When the view holds kinds or counts v1 cannot store (`Ext` kinds, `program.*`, more than v1's caps), it lists each dropped kind and count and proceeds only after a confirmation (`--drop-unsupported` in the CLI). It never drops silently.

Budgets:

- 16 MiB per file and 131,072 ops (the byte cap usually binds first, at roughly 60,000 typical ops). 256 actors. 8 parents per op. Per-value caps per kind (A4).
- View caps per kind. Until M6, schema-2 view caps for v1 kinds equal v1's, because `save_project` still sends whole arrays under its 3 MiB IPC cap. M6 raises them (16,384 names, 4,096 comments) once the broker holds the journal.
- Causal checks run per key in O(ops · parents) and check cancellation every 4,096 ops. Exceeding a cap is a typed error, never truncation.

`MergeReport` contains `added`, `duplicate`, `rejected: Vec<(OpId, Reason)>`, `conflicts: Vec<Conflict{key, heads: Vec<(ActorId, Value)>}>`, `range_conflicts`, and `opaque_kinds`.

**Broker-held journal (M6).** Because of the `permitted_ipc` caps, the broker, not the webview, owns the journal after M6, and the app sends only edit deltas. This is one joint change with T15, hosted by T11-M6 (per master plan D27) and agreed with Codex first. T15's edit commands (`edit.rename`, `edit.retype`, `edit.comment`, T15 §4.3) produce ops through it, and `save_project` and `export_project_annotations` read the broker's journal instead of IPC arrays.

**Rejected alternatives.** A general JSON CRDT (Automerge or Yrs): it merges text character by character, so two concurrent renames would become a garbage identifier; its binary change format is harder to bound as hostile input; it is a large dependency. Ghidra-style exclusive check-out: blocks parallel and offline work. Plain git over v1 files: textual conflict markers inside JSON.

### 4.3 Review workflow and exchange

- **Review on T14's proposals.** T11 adds `decision{reviewer: ActorId, decided_lamport, reason}` to T14's proposal records as a T14 schema revision. An accept becomes an `Accepted{proposal_id, proposer}` op whose parents include the proposed op when known, so attribution names both people and a later merge of the same op raises no false conflict.
- **Replacing `edits::apply`.** For schema-2 projects, accepting a proposal appends ops; it does not write the `Project` vectors that T14-M2's `apply(&mut Project, ids)` edits (per master plan C14).
- **Proposal identity.** T14's IDs are local sequence numbers. In bundles and sync they travel as `<actor hex>/<local id>`, so two analysts' `p-0017` never collide.
- **Team policy.** An optional local `aletheia-workspace.json` can set `review_required_for: ["function_name", …]`; edits from an imported bundle then land as proposals. Only the sync server can enforce it across a team (§4.6).
- **Exchange bundles.** `exchange.rs` defines `aletheia-exchange` v1:
  - `samples: [{sha256, journal, proposals, lineage_nodes}]` and `libraries: [{kind: yara|signatures|types|api_hash_specs|extractors, name, version, source, entries}]`, under a `digest` (SHA-256 over canonical bytes).
  - Caps, checked before allocation: 64 MiB per bundle, 64 samples, 32 libraries, 8 MiB per library.
  - A bundle has no `sample_path`, `local` section, or paths. Lookup results are excluded by default (§4.5).
  - Import defaults to **review** mode (incoming ops become proposals). A review import that would exceed T14's 1,024-proposal cap fails with a typed error naming the count, so the analyst can choose **merge** mode or import per sample.
  - Entry schemas belong to T05 (signatures, per master plan C33), T06 (types), and T02 (hash specs). T11 owns the container, versioning (name plus increasing version), digest, and signatures. An imported library is inactive until the analyst enables it.
- **Type libraries (M17).** A `types` library entry is T06's `types` library JSON (`types::SCHEMA_VERSION = 1`, T06 §4 "Public seams"), keyed by canonical structural key; this is the equivalent of a Ghidra `.gdt` archive. Projects keep journaling only analyst types and `type.library` identities (per master plan A5); a team library is the artifact that carries the types themselves. `source` records the identity a library was derived from (PDB GUID/age, header SHA-256, or `analyst`), and the export preview shows it, because a header-derived library carries that header's terms. Applying a library type to a project writes one `type.library` identity and the `type.def` ops it needs, attributed to the analyst who applied it. A data-only registry pack type for type libraries (like C33's `signature-pack`) is a cross-track item for T14 and T16.

### 4.4 Threat intel in the core

All intel stages that read sample bytes are core functions and run in the AppContainer worker on the desktop.

**IOC extraction.** `intel::ioc::extract(&AnalysisSnapshot, &IocInputs, &IocBudget, Cancellation) -> IocReport`.

- `IocInputs` is the triage report plus optional PE metadata, modeled strings, YARA and capa reports, T08 behavior events, config extractions, and T18's recovered strings when they exist.
- Kinds: `url`, `domain`, `ipv4`, `ipv6`, `email`, `registry_key`, `file_path` (including NT forms such as `\Device\…`), `named_pipe`, `mutex_candidate`, `pdb_path` (from `codeview_identity`), and `hash_literal`.
- **Ownership with new tracks.** String recovery depth, and the GUID, PEM, and format-string classes of ROADMAP "Classify strings", belong to T18; master plan G1 named T11 as interim owner only until T18 existed. T19 supplies CLR `#US` and script-layer strings as T18/T19 inputs. T20's attack-surface inventory (pipes, RPC, COM, window classes, driver devices) reuses `ioc::classify` for pipe, registry, and device-path values: T11 owns the classifier, T20 the inventory.
- Values are re-read from the full `span` with `file_bytes`, never from the 256-character preview. Each IOC has a normalized value, a defanged display, and `provenance: Vec<Provenance{source, span, references, function_rva}>` (at most 8, plus a total).
- Context tags: `referenced_by_code`, `no_reference_found` (within the reported `ReferenceScan` coverage, not proof of non-use), `in_manifest`, `in_version_info`, `in_certificate`, `in_overlay`, `in_library_function` (T05, C24), `reserved_range` (RFC 1918, 5737, 3849, 2606), and `observed_at_runtime{provider}` (T08; provider class sandbox, analyst VM, or host).
- Values are tagged and ranked, never dropped. Classification is syntactic. A token ending in `.dll`, `.exe`, `.sys`, or `.pdb` is a file name unless a scheme precedes it, because some TLDs (`.zip`, `.mov`) are also extensions. Per `docs/limits.md`, the heuristic's evidence, false positives, and false negatives go into the docs.
- Budget: 8,192 IOCs. The coverage block repeats the input coverage, so a partial string or reference scan is visible.
- **Scorer (M22).** `score/t11_ioc.rs` in T17's `aletheia-corpus` implements `Scorer` over each program manifest's declared `iocs`. A true positive is an extracted IOC whose `(kind, normalized value)` equals a declared one; a false positive is an extracted IOC with no declared match and no `reserved_range`-only exemption; a false negative is a declared IOC not extracted. It reports precision and recall per kind and overall, plus a span check (the bytes at the reported span decode to the value). A decoy tagged `no_reference_found` is scored like any other IOC. T17 owns the framework and the `REGISTRY` line; T11 owns the scorer file.

**Sample hashes.** `intel::hashes` computes MD5, SHA-1, and a pefile-compatible imphash (lowercase module stem plus function name, with pefile's ordinal-name tables for `ws2_32`, `wsock32`, and `oleaut32`) from the bounded import walk, and reports `incomplete` when the walk was truncated.

**STIX 2.1.** `intel::stix::build(&ExportInput, &StixOptions) -> Bundle` replaces `buildStixBundle`.

- Objects: a `file` SCO (SHA-256, optional MD5 and SHA-1, size, an optional redactable name; its ID follows the STIX hash preference order, so adding MD5 or redacting the name changes it); a fixed `identity` SDO for Aletheia, the extension definition's `created_by_ref`; a `malware-analysis` SDO (product `aletheia`, version, `sample_ref`, `analysis_sco_refs`, `result: unknown` unless the analyst sets it); one SCO per IOC kind STIX supports (`url`, `domain-name`, `ipv4-addr`, `ipv6-addr`, `email-addr`, `windows-registry-key`, `mutex`, `file`); `indicator` SDOs only for IOCs the analyst promotes; a `malware` SDO only from a `SampleLabel{family}`; `attack-pattern` and `relationship` objects; an optional TLP `marking-definition`, defaulting to TLP:AMBER (per master plan B14). The legacy `aletheia-evidence` v1 notes stay behind `--legacy-notes`.
- Provenance travels in a property extension, `extension-definition--<fixed uuid>` named `aletheia-provenance` v1, with spans, RVAs, and instruction text.
- IDs: SCO IDs are UUIDv5 over the RFC 8785 canonical form of their ID-contributing properties (port of `fileId`). SDO and bundle IDs are derived from `(sample_sha256, kind, normalized value)`; if strict validation rejects UUIDv5 for SDOs, the derived bytes get version-4 bits. `created`/`modified`/`valid_from` come from options, so the same input yields byte-identical output.
- `Bundle::validate_for(sha256, size)` generalizes `stix_bytes`: the pinned file SCO must match and every `*_ref` must resolve inside the bundle. Cap 16 MiB, with `omitted_by_export` counts.

**MISP.** `intel::misp::build_event` produces MISP core-format JSON with `published: false`, `distribution: 0` (B14), deterministic UUIDs, and `timestamp` from options. Contents: `file`, `pe`, and `pe-section` objects and attributes (`sha256`, `md5`, `sha1`, `imphash`, `filename`, `url`, `domain`, `ip-dst`, `mutex`, `regkey`, `pdb`, `yara`). ATT&CK tags use `misp-galaxy:mitre-attack-pattern`. Each attribute's `comment` carries provenance, as `rva=0x1008 off=0x408 fn=0x1008`.

**Import.** `intel::stix::import` and `intel::misp::import` parse bundles and events into `IntelContext` records (labels, families, techniques, hashes, sightings) linked to the open sample by hash. Imports never change annotations. Patterns are displayed, not evaluated, and Aletheia does not fetch URLs in `external_references`; they are shown as text. Caps: 16 MiB, 50,000 objects, 4 KiB per string, the default serde_json recursion limit.

**ATT&CK and MBC mapping.** `intel::attack::map(&Evidence) -> Vec<TechniqueClaim{id, catalog_version, basis: CapaRule|ApiEvidence|Behavior, evidence, strength: present_in_code|observed_at_runtime}>`.

- Sources: capa tags (IDs parsed from the trailing `[T…]`/`[E…]`, checked against the ID grammar), a versioned table from API evidence to technique, and T08 runtime events from any provider. API evidence comes from T02's `ResolutionSet` with its grade, falling back to `pe::resolve_import_slots` and `win32_api` until T02-M1 (per master plan C22).
- A string alone never produces a claim. Catalog names for Aletheia's own claims come from a pinned catalog whose packaging is §7 Q2 (master plan L2).

**YARA generation.** `intel::yara_gen::generate(&AnalysisSnapshot, Selection, &YaraGenInputs, &YaraGenOptions, Cancellation) -> GeneratedRule {text, patterns: Vec<PatternSource{hex, span, instructions}>, warnings}`.

- `Selection` is `Function{entry_rva, max_instructions}` (from `disassemble_function`) or `Range{rva, len}`. `YaraGenInputs` carries the relocated RVAs from `pe_metadata().relocations` and the image range, so unit tests can supply them. Selections cover native x86/x64 code; rules over IL or script bodies are a T19 item.
- Instructions are re-decoded with iced-x86 `Decoder::get_constant_offsets`. Wildcards replace rel8 and rel32 branch displacements, RIP-relative displacements, immediates and displacements covered by a relocation, and absolute values inside the image range. When the relocation scan hit its 8,192-slot cap, the last rule applies to every immediate and a warning says so. Leading and trailing wildcards are trimmed. Opcodes, ModRM bytes, and small immediates stay literal. Referenced IOC strings can be added as `ascii wide` text patterns.
- Rule text: meta `sample_sha256`, `generator = "aletheia-yara-gen/1"`, `author` (actor display name); a sanitized comment per pattern with its RVA and instruction text; identifiers checked with `project::is_identifier` plus a YARA keyword denylist.
- Validation (feature `yara-rules`) runs through `AnalysisSnapshot::yara_rules`: the rule must compile and hit every selected span. A goodware directory chosen by the analyst is scanned file by file, each as its own snapshot; non-PE files are skipped and counted. On the desktop the scan is a background-lane job under protocol v2 (T15-M3, C28), one request per batch within the per-request budget, with progress and cancel in the Jobs view. Skipping goodware validation is allowed and is labeled in the rule's meta and the UI.
- Budgets: up to 16 patterns per rule, 12–256 bytes each with at least 8 fixed bytes; up to 512 instructions per selection; a goodware scan of at most 10,000 files and 4 GiB in 120 s, reported as partial when cut.
- Seam for T10-M10: `PatternSource` lists are comparable across samples. A later milestone (M14) emits capa rule drafts.

**Sigma generation (M19).** `intel::sigma::generate(&Trace, &SigmaSelection, &SigmaOptions) -> Vec<GeneratedSigma {yaml, evidence: Vec<ConditionEvidence>, warnings}>`, in `intel/sigma.rs`. It reads T08's `trace::Trace` (`.altrace` v1, `ApiCall`/`ApiReturn` events) through `trace::timeline::build`, so it works on a trace from any T08 provider.

- Mapping. A curated, versioned table maps decoded API calls to Sigma logsource categories and fields: file creation or write (`file_event`, `TargetFilename`), registry set (`registry_set`, `TargetObject`, `Details`), process creation (`process_creation`, `Image`, `CommandLine`), and module load (`image_load`, `ImageLoaded`). A call with no mapping is listed in `warnings` as unmapped, never forced into a rule.
- Conditions. A condition is built only from an `ApiCall` whose `ApiReturn` was captured and succeeded. Values come from decoded arguments. Volatile parts of a path (user profile, temp directory, a random run suffix) become wildcards through the same normalizer as `ioc::classify`, and the rule says so in a comment. Values equal to the sample's own file name are marked, not dropped.
- Evidence. Every condition has an id (`sel_1`, `sel_2`, …). `evidence` maps each id to `{seq, call_id, api, caller_rva, decoded_args, provider_class}`, and the YAML carries the same as a comment above the condition. Without `seq`, a condition is not emitted. A rule whose conditions all come from one provider class says which (sandbox, analyst VM, or this machine), and a rule never claims more than "observed in this run".
- Rule text. `title`, a deterministic `id` (UUIDv5 from the sample SHA-256 and the sorted condition set), `status: experimental`, `description` stating the trace hash and provider class, `logsource`, `detection` with a `condition` joining the selections with `and`, `falsepositives` (a fixed text noting that the behavior is from a single run), `level: informational`, and `tags` of `attack.tNNNN` only when an M8 technique claim cites the same events. The YAML is written by a bounded writer (no YAML library); all values are single-quoted with escaping, and control and bidi characters are escaped.
- Budgets: at most 16 conditions per rule, 8 rules per trace, 4 KiB per value, a 512 KiB output. Exceeding one is a typed error, not truncation.
- Output is deterministic: the same trace and options give byte-identical bytes. The generator reads a trace; it does not run anything. A rule is never uploaded or sent; sharing it is an exchange-bundle library entry (M7) the analyst starts.

**Configuration extractors.** `intel::config` defines `aletheia-config-extractor` v1 descriptions: a pipeline `locate` → `decode` → `parse`.

- `locate`: a byte pattern, a resource name, an export, or a YARA rule (with `yara-rules`). `decode`: `xor_const`, `xor_rolling`, `add_sub`, `rc4{key: span|hex}`, and `base64` in-tree, plus T01's bounded `payload::decode` for zlib, deflate, and LZNT1; at most 8 steps. T18's bounded string decoders and these steps should share one implementation; whichever lands first hosts it (cross-track item). `parse`: `cstrings`, `length_prefixed`, `delimited`, or `struct{fields: [(name, offset, type)]}`.
- Output: `ConfigReport{fields: Vec<Field{name, ty: endpoint|key|campaign_id|interval|flag|text|bytes, value, spans, transforms}>}`.
- Descriptions run no code. Native extractors arrive through T14's WebAssembly plugin API; an analyst who wants a CAPE, MWCP, or malduck Python parser runs it as an explicit T14 script (master plan A16).
- Budgets: 64 extractors per run, 2 s and 64 MiB of decoded output each (and T01's 256:1 ratio cap), 1,024 fields. Inputs are the pinned sample and T01 lineage artifacts; T19 is the consumer for managed-code configurations.

**Case reports.** `intel::report::render(&CaseInput, Format::{Markdown, Html, Json})` implements ROADMAP "Generate an analysis report from bookmarks, findings, and annotations".

- Inputs: bookmarks, annotations with history and authors, IOCs, technique claims, YARA rules, configurations, T05's component inventory (`identify::components::to_cyclonedx`; T05's Rust `Location` paths may hold user names and are redacted by default), and the analyst's notes. Lookup results appear only when the analyst includes them (§4.5).
- Each statement carries an `aletheia://<sha256>/rva/<hex>` anchor (a link format, not a registered protocol handler) and its evidence span.
- The HTML is one self-contained file with a strict meta CSP and no scripts or remote resources. All text is escaped. IOCs are defanged by default. Byte snippets are capped at 32 bytes and can be turned off (B14).

### 4.5 Lookups and the egress gate

```rust
pub struct EgressPreview { provider, method, host, path, fields: Vec<(String,String)>, data: Vec<DataClass> }
pub enum DataClass { SampleHash, IocValue, Annotations, PdbIdentity }
pub fn send(req: Prepared, confirm: &dyn Confirm, log: &EgressLog) -> Result<Response, NetError>
```

- **Providers.** VirusTotal v3 file lookup, MalwareBazaar `get_info`, MISP `attributes/restSearch`, OpenCTI GraphQL observable search, and a symbol server (M18). `intel::lookup` builds each query and parses each response.
- **Hash-only by default.** Only `SampleHash` is enabled by default. `IocValue` needs a separate per-request confirmation; `Annotations` goes only to a configured sync server; `PdbIdentity` (PDB name, GUID, age) goes only to a configured symbol server. Sample upload is not implemented; if added, it is a new data class, off by default, with its own confirmation.
- **Nothing leaves without the analyst.** No background lookup, no retry on reopen. The CLI requires `--confirm-egress`.
- **Transport.** HTTPS by default. Plain HTTP to loopback is allowed (tests, local instances). Plain HTTP to another host (for example a lab MISP) is a per-provider setting, off by default and labeled not recommended, whose confirmation says that the hash, the API key, and the response travel in cleartext.
- **Batching and rate.** At most 100 hashes per confirmation, one request each under a per-provider rate limit (exact limits not verified), with progress and cancellation.
- **Keys.** API keys live in Windows Credential Manager (`windows-sys` `Win32_Security_Credentials`). The CLI reads a key from an environment variable the analyst names, not from argv (visible to other local processes). Keys are never stored in projects or bundles and are redacted from the preview and the log.
- **Limits.** 15 s per-request timeout and a 2 MiB response cap by default, strict response structs. A provider may declare larger limits in its descriptor; the `symbol-server` provider declares 128 MiB and 120 s (accepting T05-M14's ask), and nothing else changes. Response text is rendered only as text.
- **Cache and terms.** Results go to a local `aletheia-intel-cache` v1 with provider and time. Provider terms can forbid redistribution, so lookup results are excluded from bundles, STIX, MISP, and case reports by default. The analyst may include them in one export with a confirmation that names the provider and its terms (not recommended). Sync carries only ops and proposals, so it never holds them.
- **Egress log.** Local JSONL with time, provider, host, path (which contains the hash for VirusTotal), field names, and data classes.
- **Isolation.** The broker sends requests, so the CSP does not change. The worker runs without network capability, and `aletheia-net` returns `NetError::WorkerMode` if initialized in `--static-worker` mode, so a worker bug cannot become egress. This is process architecture, not a limit on the analyst.
- **One egress path.** C31's consumers use this crate: lookups, the symbol-server PDB fetch (M18, master plan G3), and T14-M12's registry fetch. The Python `aletheia/pdb.py` fetch stays outside it, as part of the frozen Python reference (A15), and is documented as such.
- **Symbol-server transport (M18; split with T05-M14 per G3, D39 still open for the owner).** M18 is the opt-in network side: a `symbol-server` provider in `aletheia-net` that sends a request path it is given, with the preview (PDB name, GUID, age: `PdbIdentity`), the confirmation, the egress log line, the larger limits above, and a local symbol cache in the user profile (never beside the sample). It writes a blob to the cache only after a caller-supplied verifier accepts it. T05-M14 is the request side: it builds `<server>/<pdb>/<GUID><age>/<pdb>` from `codeview_identity()`, supplies the `debug_types` identity check as the verifier, and publishes the publics as `Imported`; it depends on M18. `.pd_` CAB and `file.ptr` answers are reported unsupported. Off by default. The CLI belongs to T05-M14 (`--symbol-server URL --confirm-egress`).
- **CI guard.** A test parses `cargo metadata` and fails if `aletheia-core` depends on an HTTP, TLS, or socket crate, and a grep fails on `std::net` or `Win32_Networking` in core sources.

### 4.6 Optional sync server

`aletheia-sync` is an append-only store keyed by `(workspace, sample_sha256, op_id)`.

- **API:** `POST /v1/w/{ws}/s/{sha256}/ops` takes an exchange-bundle body and returns `{accepted, duplicate, rejected}`; `GET …/ops?after=<seq>` returns new ops; `GET /v1/w/{ws}/s` answers "has my team seen this hash"; `GET /v1/w/{ws}/libraries/{name}/{version}` returns a team library.
- **No merge logic on the server.** Clients merge with `journal::merge`. The server has no sample, so it checks only the envelope and caps, with 4 MiB per push.
- **Storage.** The same backend as T13's database, behind `db::Store` (per master plan A2, D29; redb is recommended), not a separate SQLite store.
- **Auth.** Each actor has a bearer token, stored hashed. The server rejects any op whose `actor` is not the token's actor and can enforce review policy per workspace.
- **Transport.** Loopback by default. A non-loopback bind needs `--behind-tls-proxy` (recommended; the docs give a reverse-proxy setup, so the server has no TLS dependency) or `--plaintext-non-loopback`, labeled not recommended, which logs at start that bearer tokens and annotation text travel in cleartext. With neither flag it refuses to start and names both.
- **What it holds.** No sample bytes or paths. It does hold annotation text, which is sensitive, and the docs say so.

### 4.7 Hostile-input rules (all formats)

- Peer projects, bundles, STIX and MISP inputs, provider responses, PDBs from a symbol server, extractor descriptions, and team libraries are untrusted.
- Size, count, and depth caps are checked before allocation. Envelopes are `deny_unknown_fields`.
- Every key target is checked against the bound snapshot: `has_file_backed_code_at` for annotations and `program.function{defined}`, section ranges from `AnalysisSnapshot.pe.sections` for `program.*` units and bounds, file length for hex bookmarks. Names go through `is_identifier`, comments through the extracted comment validator.
- Lamport-order violations (including cycles), dangling parents, and `OpId` equivocation are rejected. Wall times are never used for ordering. Unsigned ops display "claimed attribution".
- Exports never contain local paths. The `evidenceExport.test.mjs` check that `dumped: "C:\\private"` is absent is extended to every exporter and to bundles.

## 5. Milestones

All MSVC-fixture checks follow `tests/ir_msvc.rs` (Windows-MSVC gated, `#[ignore]`, run with `-- --ignored`) and use T17's `test-support/msvc.rs` once it exists, otherwise a private copy (per master plan C30). Each also has an in-memory synthetic-PE test that runs on every `cargo test`.

**Desktop rule.** Under the master plan's method, partner desktop milestones that add a view follow T15-M5 (view registry) and T15-M9 (evidence adapters). M3, M4, and M6 add no view: they extend existing panes and controls (the PE Triage pane, the Assembly and Hex selections, the existing rename and comment controls and function list), so they depend only on T15-M3 (protocol v2 for new worker operations, C28) and, for M4's command, T15-M1. Every new view or dialog (IOC list, export options, rule editor, lookup preview, egress-log viewer) belongs to M15. Every change under `rust/aletheia-app` is agreed with Codex first.

| id | deliverable | acceptance check (fixture-based) | depends on | size |
|---|---|---|---|---|
| T11-M1 | Journal plus project schema 2 in `project.rs`; `aletheia project log\|merge\|conflicts\|merge-driver` | `cargo test -p aletheia-core --test journal`. `tests/fixtures/journal/{base,a,b}.aletheia` are schema-2 projects over the synthetic PE built in-test. merge(a,b) and merge(b,a) are byte-identical, merge(a,a)=a, and both match `merged.expected.json`. RVA 0x1008 lists `ReviewedAlpha`/A and `check_count`/B as a conflict. Disjoint comments both survive; equal concurrent names are not a conflict. A v1 file loads as `Legacy`. A journal op with an RVA outside file-backed code is rejected with a typed reason. A stub `KNOWN` entry with a 64 KiB cap accepts a 64 KiB value and rejects 64 KiB + 1; an unknown kind with a 65 KiB value is rejected as `opaque_too_large` and a 2 KiB one round-trips. Save as schema 1 with an `Ext` op lists the dropped kind and refuses without `--drop-unsupported`. `merge-driver` on the three files writes the merged file and exits 0 | P1, T14-M1 (subcommand dispatch) | M |
| T11-M2 | Classified IOCs with provenance; `aletheia intel iocs` | `--test ioc_msvc -- --ignored` builds `tests/fixtures/intel_iocs.c`: 12 IOCs, each returned by its own exported function (a code `lea`), one exported-data decoy with no code reference, and only reserved network values (RFC 2606/5737/3849, as T17's manifest rule requires). Kinds, values, and tags match `intel_iocs.expected.json` exactly. For each IOC the bytes at the span decode to the value, and the reported instruction decodes (iced) to a `lea` targeting the string's RVA | P2 | M |
| T11-M3 | Core STIX 2.1 graph plus MISP event; MD5/SHA-1/imphash; CLI export; desktop export routed through the core inside the existing PE Triage pane (no new view) | Two runs give byte-identical output. `uv run --extra intel-verify python tools/intel/validate_exports.py` (new extra in `pyproject.toml` and `uv.lock`) runs the OASIS validator in strict mode, recomputes the `file` ID with `stix2`, loads the MISP event with PyMISP against the bundled templates, and compares MD5, SHA-1, and imphash with pefile on the M2 and M4 fixtures. No path strings appear. The legacy notes match the TS fixture payloads. Frontend and `src-tauri` tests: the existing **Export STIX…** button and a new **Export MISP…** button beside it produce the CLI's bytes for the mocked analysis with B14 defaults, and `export_stix_evidence` no longer accepts a webview-built bundle, so its 3 MiB IPC exception is removed | M2, P3, T15-M3 (worker operation, C28) | M |
| T11-M4 | YARA rule from a selection plus validation; desktop command on the existing Assembly and Hex selections (no new view) | `--test yara_gen_msvc --features yara-rules -- --ignored`. A rule from `intel_yara_gen.c` build A compiles, hits A at the function's span, hits build B (`/DSHIFT` adds a leading function; separate scratch directory), and misses `ir_integer.c`, `ir_switch.c`, and `ir_calls.c` used as goodware. Frontend: the command on a selected function shows the rule and its hits in the PE Triage pane's existing YARA-X list; saving writes a new file through `file_access::write_new` | P4, T15-M1 (command registry), T15-M3 | M |
| T11-M5 | Review attribution on T14 proposals; review-mode import of a peer schema-2 project | An accepted proposal yields an `Accepted` op naming proposer and reviewer. A rejected one keeps its reason. Review-mode import of `tests/fixtures/journal/b.aletheia` into `a` creates one proposal per incoming net change and no ops; importing 1,025 changes fails with the cap error | M1, T14-M2 | S |
| T11-M6 | Desktop journal: per-annotation history and conflict badges on the existing rename and comment controls and function list; v2 save through a broker-held journal (one joint change with T15, per master plan D27) | `src-tauri` unit test: save, reopen, history shows 3 ops for one RVA; `export_project_annotations` exports from the broker journal. The frontend test renders the conflict from M1's fixture. Delta IPC stays under 128 KiB for 100 edits. Schema-2 view caps rise to 16,384 names and 4,096 comments | M1, T15-M3 | M |
| T11-M7 | `aletheia-exchange` bundles plus team libraries (YARA packs first) | Export then import restores identical journals. A changed digest is rejected. A bundle has no `local` section or path and, by default, no lookup result. Two analysts' `p-0001` proposals both survive. An enabled YARA pack runs on open and links hits; a disabled one does not run. A bundle over 64 MiB fails before allocation. T05 and T02 entry kinds follow when those formats land; T06 types are M17 | M1, M5 | M |
| T11-M8 | ATT&CK/MBC technique claims with evidence; STIX `attack-pattern`/`relationship`; MISP galaxy tags | A capa report fixture with `Execution::User Execution [T1204]` and `[E1059]` (the shape in `src-tauri/tests/static_worker.rs`) plus an API-evidence fixture: every claim cites a rule or API with RVAs (API evidence through `pe::resolve_import_slots` until T02-M1, C22). A string-only fixture yields zero claims. Runtime claims, tagged with their T08 provider, are added when T08-M4 events exist | M3, §7 Q2 (L2) | M |
| T11-M9 | `aletheia-net` and `aletheia intel lookup`: hash-only lookups with preview, confirmation, egress log | Tests run a `std::net::TcpListener` mock on 127.0.0.1 with recorded responses for the EICAR test-file hash. A denying `Confirm` leaves the mock with zero connections. Each send writes one log line with the key redacted. Malformed, oversize, and slow responses are rejected. A non-loopback `http://` provider is refused without its warned setting. Worker-mode init returns `WorkerMode`. The `cargo metadata` and `std::net` guards pass | §7 Q3 (A13) | M |
| T11-M10 | STIX/MISP import as intel context | The M3 exports round-trip into context. A hostile corpus (deep nesting, 50,001 objects, a 5 KiB string, a foreign hash) is rejected or ignored with a diagnostic | M3 | S |
| T11-M11 | Declarative config extractors plus 2 bundled descriptions | `tests/fixtures/intel_config.c` embeds an XOR-then-base64 block and an RC4 block holding `https://c2.example.invalid/` endpoints. The fields match the expected values with spans. A description that exceeds its budget reports partial output | M2, T01-M4 (`payload::decode`) | L |
| T11-M12 | Case report (MD/HTML/JSON) | A golden-file test on the M2 and M4 fixtures covers the HTML. It has no `<script>` and no external URLs, its IOCs are defanged, and every statement anchor resolves to an RVA in the fixture | M2, M3, M4, M8 | M |
| T11-M13 | `aletheia-sync` server, client sync, ed25519 op signing | An in-process test with two clients and one server on 127.0.0.1 gives the same conflict set as M1's offline merge. A forged actor is rejected (403). Replaying a push is idempotent. A tampered signed op shows `invalid signature`. A non-loopback bind with neither `--behind-tls-proxy` nor `--plaintext-non-loopback` refuses to start; with the latter it starts and logs the cleartext warning | M1, M7, M9, A2 (backend) | L |
| T11-M14 | capa rule draft from a selected function | The draft parses with the pinned capa 10.0.0 (`--extra capabilities`) and matches its own fixture function | M4 | S |
| T11-M15 | Desktop intel view (registered through T15's `ViewDescriptor`): IOC list, export option dialog for M3's buttons (TLP, distribution, name redaction), lookup preview and confirmation, egress-log viewer | Frontend tests: the preview lists every field `EgressPreview` holds; cancel sends nothing; the export dialog defaults to TLP:AMBER, `distribution: 0`, `published: false`; selecting an IOC moves the location bus to its instruction. Wave 5 under the master plan's method (it sat in wave 6 when "T15" was read as T15-M10); it cannot go earlier because M3 and T15-M9 are wave 4 | M2, M3, M9, T15-M5, T15-M9 | M |
| T11-M16 | Program-model edit kinds `program.function`, `program.bounds`, `program.unit` in `kinds::KNOWN`, with range-conflict detection (§4.2). Authoritative per D40: T13-M16's `db::edit` emits these kinds and waits on this milestone. Consumers: T13-M11 and T15-M17's listing and program-model edit commands | `cargo test -p aletheia-core --test journal program_` on an in-test PE with `.text` and a `.data` section whose `vsize` exceeds `raw_size`: `program.function{defined}` at a `.text` RVA validates and at a `.data` RVA fails with `not_code`; `Data{u32, count: 4}` in `.data`'s virtual tail validates and `Code` there fails; a `program.bounds` chunk crossing a section end fails; two actors' overlapping units at different starts appear in `range_conflicts` with both actors while merge(a,b)=merge(b,a) still holds; a tombstone returns the entry to "no analyst opinion"; Save as schema 1 lists the dropped `program.*` counts | M1 | M |
| T11-M17 | T06 type libraries in exchange bundles and as team libraries (§4.3) | `cargo test -p aletheia-core --test exchange types_`: T06-M5's `win_subset.h` library exported from project A as a `types` entry and imported beside project B over a different synthetic PE yields the same canonical keys. A changed digest is rejected. An entry over T06's caps or with a dangling member type fails with a typed error. The library stays inactive until enabled; applying one record writes one `type.library` identity and one `type.def` op attributed to the applying analyst | M7, T06-M5 | S |
| T11-M18 | Opt-in network transport for symbol-server fetches: the `symbol-server` provider in `aletheia-net` (per-provider 128 MiB and 120 s limits, preview with `PdbIdentity`, confirmation, egress log, local symbol cache with a caller-supplied verifier). T05-M14 is the request side and depends on this (per master plan G3; D39 owner decision pending) | Mock `TcpListener` on 127.0.0.1 serving `/<pdb>/<GUID><age>/<pdb>`: the default configuration makes zero connections and reports `symbol_server.disabled`; a denying `Confirm` makes zero connections; a truncated blob fails with a typed error; a 3 MiB body is accepted from this provider and refused from a default one; one egress log line per request. With a verifier that rejects, nothing is cached; with one that accepts, the blob lands in the user-profile cache, never beside the sample. The MSVC-gated variant serves the PDB of `ir_pdb_arrays.c` with `debug_types`' identity check as the verifier, and a PDB with a different GUID fails with `IdentityMismatch` and is not cached | M9 | S |
| T11-M19 | Sigma rule generation from observed behavior (§4.4): `intel::sigma::generate` over a T08 trace and its API timeline, with the event behind each condition; `aletheia intel sigma <trace>` | `cargo test -p aletheia-core --test sigma_gen`. A trace assembled in the test with T08-M1's writer holds a created file, a registry value set, a process creation, a failed call, and an unmapped API call (all calls are recorded fixture events; nothing runs). Output has one rule per mapped category; the failed and unmapped calls yield no condition and one warning each; every condition id has an evidence entry whose `seq` and `call_id` name an event in the trace and whose decoded argument equals the condition value; a temp-path value is wildcarded; the same trace gives byte-identical output; a condition with no event fails the generator's self-check; 17 conditions return a typed error. `tools/intel/validate_sigma.py` (PyYAML, in the `intel-verify` extra) parses each rule and checks the required Sigma fields, the id format, and that every `condition` expression names defined selections | T08-M1, T08-M4 | M |
| T11-M20 | `label` journal kind (§4.2) in `kinds::KNOWN`, shown through the listing and imported through T14 `label` proposals | `cargo test -p aletheia-core --test journal label_`: a label at a `.text` RVA and one in `.data`'s virtual tail validate; one outside every section and a name with a space fail with typed reasons; two analysts' labels at one RVA appear as an ordinary conflict while merge(a,b)=merge(b,a); a 4 KiB + 1 value is rejected; Save as schema 1 lists the dropped `label` count. With T14-M2, accepting a `label` proposal appends an `Accepted` op naming proposer and reviewer instead of `unsupported_kind` | M1, M5, M16, T14-M2 | S |
| T11-M21 | Proposal-to-op bridge for T14's `program.*` proposal kinds, on M16's validators (A28) | `cargo test -p aletheia-core --test journal proposal_program_`: a recorded Ghidra-backend report fixture with two function bounds and one data definition becomes three pending proposals (no ops). Accepting each yields an `Accepted` op of kind `program.bounds` or `program.unit` with proposer and reviewer. A bounds chunk crossing a section end and a `Code` unit in `.bss` are rejected with M16's reasons and stay pending. Accepting the same proposal on two machines and merging raises no conflict | M5, M16, T14-M2 | S |
| T11-M22 | IOC precision and recall scorer in the T17 harness (§4.4 **Scorer**); T17 accepts the file and the `REGISTRY` line | `cargo test -p aletheia-corpus score::t11_ioc` on synthetic scorecards: truth of 10 IOCs with 8 returned, 1 of them unmatched, gives P = 7/8 and R = 7/10 overall and the hand-computed per-kind values; a wrong span fails the span check; a changed normalization changes the scorer `version`. On the M2 fixture added as a corpus program with its declared `iocs`, `aletheia-corpus score` (T17-M4) reports P = R = 1.0 for the 12 IOCs, and the decoy is counted | M2, T17-M2, T17-M4 | M |

## 6. First work packages

All four use only existing code and add no CLI flags; CLI wiring waits for T14-M1's subcommand dispatch. Shared files: `rust/aletheia-core/src/lib.rs` (which Codex also edits) gets one `pub mod` line from P1 (`journal`) and one from whichever of P2–P4 lands first (`intel`), through the master plan's module-line ledger. Each of P2–P4 creates `src/intel.rs` if it is absent and otherwise adds one line. Re-read each shared file just before editing it.

**T11-P1 — Annotation journal core.**

- **Goal:** `journal` types (§4.2, including `Target`), canonical serialization, structural validation (caps, lamport order, dangling parents, equivocation, identifier and comment checks), fold to a materialized view equal to the v1 `Project` vectors, merge with `MergeReport`, per-key `history(key)`, conflicts (equal-value heads collapse), and `kinds::KNOWN` with per-kind value, total, and view caps (A4) and the opaque-kind caps. `program.*` kinds and range conflicts are M16. `diff_into_ops` is included if time allows; otherwise it moves to M1.
- **Files:** create `rust/aletheia-core/src/journal.rs`, `journal/{key.rs, merge.rs, canonical.rs, kinds.rs}`, and `rust/aletheia-core/tests/journal.rs`. Modify `lib.rs` (+1 line). In `project.rs`, make one behavior-preserving extraction of `pub fn valid_comment(&str) -> bool` out of `Project::validate`; T14-P2 calls it and therefore runs after P1 (master plan Set F2). `project.rs` is shared with T01, T04, T06, and T14, whose first packages leave it untouched.
- **Tests and fixtures:** algebra over 200 seeded pseudo-random op sets, with no proptest dependency (commutative, associative, idempotent); conflict, equal-value concurrency, delete-versus-edit, resolve, and actor rename; five structural rejections (lamport-order violation, dangling parent, equivocation, oversize, bad identifier); a per-kind cap test with a stub `KNOWN` entry. The unbacked-RVA case needs a snapshot and belongs to M1. JSON fixtures under `rust/aletheia-core/tests/fixtures/journal/`.
- **Do not touch:** the `Project` struct, schema, or `FORMAT`/`SCHEMA_VERSION` (M1); `cli/*`; `rust/aletheia-app/**`.
- **Parallel:** yes.

**T11-P2 — IOC extraction with provenance.**

- **Goal:** `intel::ioc::extract` over `triage::Report` plus optional `pe::metadata::Report` and `codeview_identity`: kinds, full-span re-reads through `file_bytes`, normalization, defanging, span-based context tags, the reserved-range table, budgets, and a coverage passthrough. `IocInputs` keeps an optional slot for T18 strings, unused for now. Adds an "IOC classification" subsection to `docs/native-analysis.md` (a file other tracks also edit) with evidence, false positives, and false negatives.
- **Files:** create `src/intel.rs` (if absent), `intel/ioc.rs`, `intel/ioc/classify.rs`, `rust/aletheia-core/tests/ioc_msvc.rs` (Windows-MSVC gated, `#[ignore]`, using `test-support/msvc.rs` if it exists, otherwise a local copy of `build_fixture`; do not edit `ir_msvc.rs`), `tests/fixtures/intel_iocs.c`, and `tests/fixtures/intel_iocs.expected.json`. Modify `lib.rs` (+1 line if first).
- **Tests:** a classification table with more than 60 cases, including `kernel32.dll`, `a.zip`, `http://x.zip`, IPv6 compression, UTF-16 registry paths, `\Device\…` paths, a manifest `schemas.microsoft.com` URL tagged `in_manifest`, and a string longer than 256 characters whose full value is recovered; an in-memory synthetic PE whose `lea` references a string (runs everywhere); the MSVC fixture (§5 M2).
- **Do not touch:** the scanning behavior of `triage/strings.rs` and `triage/evidence.rs` (consume them only), `triage.rs` exports, and the app.
- **Parallel:** yes.

**T11-P3 — STIX 2.1 builder in the core.**

- **Goal:** port `buildStixBundle` into `intel::stix` with unchanged `aletheia-evidence` v1 note payloads and whole-row truncation at 160 KiB; hand-rolled UUIDv5 over `sha1`, deterministic IDs, and `created` from options; the fixed `identity` SDO, the `malware-analysis` SDO (`result: unknown`), and the `aletheia-provenance` `extension-definition`, used by the notes; `Bundle::validate_for`, generalizing `stix_bytes` (the app keeps its own `stix_bytes` until M3).
- **Files:** create `src/intel.rs` (if absent), `intel/stix.rs`, `intel/stix/ids.rs`, `tests/fixtures/stix/evidence_input.json` (the data in `rust/aletheia-app/tests/evidenceExport.test.mjs`), and `tests/fixtures/stix/expected_payloads.json`. Modify `intel.rs` (+1), `lib.rs` (+1 if first), `rust/aletheia-core/Cargo.toml` (+ `sha1 = "0.11"`, already in `Cargo.lock` via yara-x), and `rust/Cargo.lock`; the Cargo files are shared with T09-P2 and T17-P2 (master plan Wave 0 conflicts).
- **Tests:** byte-identical output across runs; with SHA-256 only, the `file--` ID equals the TS `fileId` value for the fixture, pinned once; the hash, size, and dangling-ref rejections, ported from `stix_export_requires_the_pinned_hash_size_and_note_reference`; whole-row truncation at 160 KiB.
- **Do not touch:** `evidenceExport.ts`, `src-tauri/src/lib.rs` (the switch is M3), and `pyproject.toml`.
- **Parallel:** yes.

**T11-P4 — YARA generation from code.**

- **Goal:** `intel::yara_gen::generate` (§4.4), plus `validate_against_sample` behind `yara-rules`, using `AnalysisSnapshot::yara_rules`. Goodware directory scanning is M4.
- **Files:** create `src/intel.rs` (if absent), `intel/yara_gen.rs`, `rust/aletheia-core/tests/yara_gen_msvc.rs` (gated and `#[ignore]` like `ir_msvc.rs`), and `tests/fixtures/intel_yara_gen.c`. Modify `intel.rs` (+1) and `lib.rs` (+1 if first).
- **Tests:** unit tests on hand-assembled bytes with `YaraGenInputs` supplied directly (`call rel32`, `lea rax,[rip+d]`, `mov rax, imm64` with a relocation, a `jcc rel8`), where the mask must equal the expected `??` positions; comment sanitization (`*/` in instruction text), keyword identifiers, edge-wildcard trimming, and budget errors; the MSVC A/B match and the three non-matching fixtures.
- **Do not touch:** `triage/yara.rs`, `disasm.rs`, `Cargo.toml` features, and the app.
- **Parallel:** yes. P4 unlocks T10-M10.

## 7. Risks and open decisions

**Risks:**

- **History growth past the IPC and file caps.** Mitigation: 16 MiB and 131k-op caps, an explicit `project compact` that keeps the latest value per key plus an attributed checkpoint op, and the broker-held journal from M6.
- **View caps bind with several analysts** (review concern): 256 comments and 4,096 names are small for a team. Mitigation: per-kind view caps in `kinds::KNOWN`, raised at M6 once IPC is a delta; Save as schema 1 lists what v1 cannot hold; T13's database lifts the file cap later.
- **Analysts expect "merge" to combine names.** Mitigation: a conflict list with both values and authors, and no automatic text merging.
- **Program-model edits fight auto-analysis.** Mitigation: they are C16 `User` source, which analysis never overwrites; overlaps are range conflicts, never silent; T13-M11 re-queues affected items per op.
- **Forged attribution before M13.** Mitigation: labels say "claimed". The server enforces attribution. Signatures are optional, trust-on-first-use per actor.
- **IOC false positives** (CRL and OCSP URLs, manifest schemas, library strings). Mitigation: span-based context tags, T05 library tagging, and the IOC P/R scorer (T17 §4.5, built by M22) on manifests whose IOCs use `.invalid`, `example.*`, or RFC 5737 values.
- **STIX strictness.** Deterministic SDO IDs or the `file` hash order may fail the strict validator. Mitigation: M3 runs it and `stix2` on every fixture; the v4-bits fallback in §4.4.
- **Provider API drift and terms.** For example, the VirusTotal public API forbids commercial use. Mitigation: providers behind a trait, recorded fixtures, terms shown in provider settings, lookup results excluded from shared outputs by default.
- **Operational security.** A hash lookup tells the provider, and anyone watching it, that someone holds this sample; a PDB fetch tells the symbol server the same about the module. Mitigation: the confirmation text says so, and every provider is disabled until configured.
- **Generated YARA is brittle across compilers.** Mitigation: wildcarding by relocation and operand, the A/B shift test, and goodware validation before export, which the analyst may skip explicitly.
- **Goodware throughput through the worker is unproven** (10,000 files in 120 s). Mitigation: background-lane batches with partial results, measured at M4.
- **Schema-2 contention.** T01, T04, T05, T06, T07, T13, T14, and T15 all add project data. Mitigation: T11 owns the one bump; others add `Ext` kinds or `local` sections (C13, A3).
- **T13 replaces JSON storage with a database.** Mitigation: the journal is storage-agnostic (ops are rows in T13's `event` table, C15), and the exchange format stays JSON.

**Decisions for the project owner** (the master plan's id is in brackets; none is decided yet):

1. **Project history inside `.aletheia` or in a sidecar?** [A3] Recommendation: inside the file, one op per line. A sidecar can be lost when a file is copied.
2. **How should ATT&CK and MBC catalogs ship?** [L2] ATT&CK terms are a MITRE license with an attribution requirement, not an OSI license. Recommendation: a build-time ID→name table from a pinned ATT&CK release with MITRE's notice in `THIRD_PARTY_NOTICES.md` (through T16), once the owner accepts those terms; otherwise IDs only, with a catalog the analyst imports.
3. **Ship `aletheia-net` in release builds, and on which HTTP stack?** [A13] Recommendation: yes, behind a cargo feature `intel-lookups`, inert until a provider is configured, on WinHTTP through the existing `windows-sys` dependency; reqwest with native-tls only if a non-Windows CLI needs lookups.
4. **Sync server before or after offline bundles?** [B14] Recommendation: after. Prove the merge model on files and git first (M1, M7); M13 ships the server as experimental.
5. **Should exchange require signatures?** [B14] Recommendation: optional, unless a workspace policy requires them.
6. **Family config extractors for real malware in-tree?** [B14] Recommendation: no. Ship the framework plus benign synthetic fixtures; a separate community pack can reference real samples by hash only.
7. **Default TLP and MISP distribution?** [B14] Recommendation: TLP:AMBER, `distribution: 0`, `published: false`, always shown in the export dialog.
8. **Actor identity?** [B14] Recommendation: a random local ID stored once in the user profile, plus a display name. No email by default.
9. **Byte snippets in case reports?** [B14] Recommendation: at most 32 bytes per statement, with a per-report switch to omit them, because snippets can contain keys.
10. **Collaboration for legacy Python projects?** [A15] Recommendation: no, only a one-way converter to schema-2 native projects.
11. **Fuzzy hashes?** [B13] Recommendation: TLSH later, after a license check of a Rust implementation; never ssdeep (libfuzzy is LGPL).
12. **Who builds the symbol-server PDB fetch?** [G3, D39] Recommendation: split. T11-M18 builds the `aletheia-net` transport, egress, and cache; T05-M14 builds the CodeView request, identity check, and `Imported` publics and depends on M18. Off by default with a confirmation per request. The owner has not decided.
13. **Sigma from a single run.** Recommendation: emit rules as `status: experimental`, `level: informational`, with the provider class and trace hash in the description, since one run proves only that behavior was observed once.

## 8. Dependencies and licenses

| dependency | use | license | verified |
|---|---|---|---|
| serde, serde_json, thiserror, sha2 0.10.9 | existing | MIT OR Apache-2.0 | existing deps, not re-checked |
| iced-x86 1.21 | `get_constant_offsets` for YARA masks (existing) | MIT | yes: local registry `Cargo.toml`; `Decoder::get_constant_offsets` in `src/decoder.rs` |
| yara-x 1.24.0 (optional) | rule validation (existing) | BSD-3-Clause | per `THIRD_PARTY_NOTICES.md` |
| sha1 0.11.0 | UUIDv5, SHA-1 file hash | MIT OR Apache-2.0 | yes: local registry; in `Cargo.lock` only through optional yara-x, so it becomes a new default-build dependency; uses `digest` 0.11 while `sha2` 0.10.9 uses 0.10 (both locked) |
| md-5 0.11.0 | MD5 file hash for MISP and VirusTotal | MIT OR Apache-2.0 | yes: local registry; in `Cargo.lock` only through yara-x |
| uuid `v5` (not recommended) | STIX IDs | Apache-2.0 OR MIT | locked 1.20.0 has no `sha1_smol`; enabling `v5` adds it (license not verified). Hand-rolled UUIDv5 over `sha1` instead |
| T01 `payload::decode` (miniz_oxide 0.9.1 underneath) | zlib, deflate, LZNT1 in extractors | MIT OR Zlib OR Apache-2.0 | yes per T01 §8 and local registry; T11 adds no compression dependency |
| windows-sys 0.59 `Win32_Security_Credentials`, `Win32_Networking_WinHttp` | API key storage; HTTPS for lookups and PDB fetch (A13) | MIT OR Apache-2.0 | existing dep; both features present in the local 0.59.0 `Cargo.toml` |
| reqwest 0.13 + native-tls/schannel (alternative) | HTTPS client using the OS trust store | MIT OR Apache-2.0 (reqwest); native-tls and schannel not verified | reqwest is in `Cargo.lock` through tauri with no TLS crate locked |
| ed25519-dalek 2 (M13) | op signatures | BSD-3-Clause | not verified; not in the local registry |
| axum, tokio (aletheia-sync) | sync server | MIT, MIT | tokio 1.53.1 verified MIT in the local registry; axum not verified (not in the local registry) |
| T13's store backend, redb recommended (aletheia-sync) | sync storage (A2, D29) | MIT OR Apache-2.0, from memory | not verified; T13 tracks it. rusqlite is withdrawn as the default backend |
| OASIS stix2-validator, stix2, PyMISP, pefile | verification scripts only (`intel-verify` extra), not shipped | BSD-3-Clause (stix2-validator, stix2), BSD-2-Clause (PyMISP), MIT (pefile), from memory | not verified |
| MISP, OpenCTI | external test targets in a VM or container; not linked or shipped | AGPL-3.0 (MISP), Apache-2.0 (OpenCTI) | not verified; use as a network client does not bind Aletheia's license |
| MITRE ATT&CK data | technique names | MITRE terms of use (royalty-free, attribution) | not verified; decision L2 |
| MBC | behavior names | not verified | decision L2 |
| IANA TLD list | optional domain plausibility flag | not verified | deferred; P2 is syntactic only |

M16–M18 and M20–M22 add no dependency. M19 adds none to the shipped build (the Sigma YAML is written by a bounded writer); its verification script `tools/intel/validate_sigma.py` uses PyYAML (MIT, from memory, not verified) in the `intel-verify` extra, not shipped. pySigma is LGPL-2.1 (from memory, not verified) and is not used. No GPL or LGPL code is ported. mkYARA, malduck, and yarGen are cited only as prior art; their licenses were not checked.
