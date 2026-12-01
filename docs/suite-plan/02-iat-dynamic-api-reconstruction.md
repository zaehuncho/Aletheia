# T02 — Import Address Table (IAT) & Dynamic API Reconstruction

## 1. Outcome

An analyst can open a plain, packed, or API-hiding Windows x64 PE (later PE32) and see, at every
call site, which API the code calls. Each name carries a grade (declared, proved, emulated,
observed, matched, or analyst) and links to the bytes and instructions it came from. Names cover
delay-loaded imports, import thunks, forwarded and API-set imports, IAT slots in dynamic captures
(including redirected and stolen-prologue stubs), export-name hash resolvers,
`GetProcAddress`/`LdrGetProcedureAddress` chains, PEB-walk resolvers, and direct or indirect
syscall stubs named for a stated Windows build. Prototypes from the resolved name reach the
pseudocode, other tracks' type and stack analysis, and the import plan that T01's PE rebuild
writes into a new artifact linked to the original sample. Ambiguous and unresolved sites stay
visible with a reason.

Definition of done:
- On the T17 ground-truth corpus (`msvc-exe-o2` programs and T17-M9's UPX variants), T02 names at
  least 95% of API call sites in plain and UPX builds and at least 90% in the hashed-resolver,
  `GetProcAddress`, and syscall-stub builds, scored by T02's own `score/t02_api.rs` on T17-M4's
  framework (per master plan C29; built by T02-M15). No name graded declared, proved, emulated, or observed is
  wrong. Every miss is listed with its status.
- A capture of the UPX canary taken at its OEP (T01-M1) recovers the unpacked program's IAT, not
  only the stub's. The import plan lists the same module/function set as the raw canary, after
  alias and forwarder normalization.
- A rebuilt artifact parses in Aletheia's PE reader and in `dumpbin /imports` (and
  `llvm-readobj --coff-imports` when installed). The sample and capture files are never modified.
- Syscall names carry the build table they came from (file SHA-256, version). An unknown build
  gives a candidate list, never a single guessed name.
- Every technique has explicit budgets, partial-result diagnostics, and malformed-input
  regressions. T02 itself never runs sample code natively; it reads bytes, captures, and traces
  (from T01/T08 runs placed as §5 states) and emulates only in the IR interpreter.

## 2. Current state

### Verified by reading (2026-11-26; code is cited by function because lines move, see 7)

Static PE path:
- `rust/aletheia-core/src/pe.rs`: `visit_imports` walks regular import descriptors for PE32 and
  PE32+ (`MAX_IMPORT_DLLS = 4096`, `MAX_THUNKS = 100_000`). `resolve_import_slots` maps wanted IAT
  slot RVAs to `(library, symbol)`, with ordinals as `#N`. `loader_owned_pointer_range` returns
  the loader-written IAT range and returns `None` whenever a delay-import directory exists.
  `indirect.rs` (`pointer`) then refuses every pointer slot, so an image with delay imports gets
  no pointer-slot proofs at all (`docs/native-analysis.md` states the same limit).
- `pe/metadata/delay.rs`: `DelayModule { library, iat_rva, lookup_rva, entries, .. }` and
  `DelayImport { lookup, slot: Option<Span>, symbol: ImportSymbol }`, limits 256 descriptors and
  8,192 slots. `read` is `pub(super)` and runs only inside `pe::metadata::inspect`, which
  `AnalysisSnapshot::pe_metadata` re-runs in full on every call. The report reaches the desktop
  Metadata view (`rust/aletheia-app/src/PeMetadata.tsx`) and the `delay_imports` evidence note
  (`evidenceExport.ts`), but no code maps delay slots to call sites. `pe/metadata/exports.rs`:
  `Export { ordinal, names, target_rva, kind, target, forwarder }`, cap 4,096 entries and names.
- `references.rs`: `import_slots` and `collect` attach `ReferenceDetail::Import { library, symbol,
  prototype, demangled }` only when an instruction's `data_target` is a regular IAT slot. A direct
  call to an import thunk (`call sub_x` with `sub_x: jmp [__imp_X]`) gets `detail: None`.
  The variant is also built in `recovered.rs` (`Snapshot::disassemble`) and two `analysis.rs`
  tests. The only thunk follower is `pe/seh.rs::handler_import` (`endbr64`/`jmp rel` hops to
  `jmp [rip+slot]`, `MAX_THUNK_INSTRUCTIONS = 4`, regular slots, exception handlers only).
- `win32_api.rs`: `prototype(machine, library, symbol)` does an exact `library\tsymbol` lookup in
  `data/win32/imports.tsv` (Win32 metadata 71.0.45-preview; `provenance.json`: 18,319 keys,
  18,357 variants). By grep, `VirtualAlloc` exists only under `kernel32`, `kernelbase` has 6 rows,
  `api-ms-*` 293, and `ntdll` 72 with no `NtAllocateVirtualMemory`/`NtProtectVirtualMemory`. So
  `KERNELBASE.dll!VirtualAlloc`, most `api-ms-*` imports, and most native APIs stay untyped.
  `ImportCall { source, slot_va, library, symbol, prototype, symbolic_arguments }` lives here.
- `decompile/native.rs`: `inspect_import_calls` types only `Operation::Call` with
  `Target::Indirect { Location::Memory { base: None, index: None, displacement } }` whose
  displacement is a key in `ImportSlots` (`BTreeMap<u64, (String, String, Prototype)>`).
  `analysis.rs::decompile_and_prepare_ir` builds that map from `references::import_slots` over
  call instructions, drops imports without a prototype, and calls `render_with_imports`.
- `indirect.rs::discover` proves single in-image indirect targets (`MAX_TARGETS = 128`,
  `MAX_STEPS = 64`). `ir/calls.rs` `proven_constant` follows 16 definitions through register
  moves and immediate AND/OR/XOR, not memory loads.
- `ir/win64.rs`: `location` rejects FS/GS memory operands (`mov rax, gs:[60h]` lifts to
  `Operation::Unknown`); by grep there is no `rol`/`ror` case and shifts lift only with an imm8
  count, so a ROR13 hash loop is also `Unknown`.
- `ir/evaluate.rs`: every run is capped at `MAX_STEPS = 100_000`, 1 MiB, 64 explicit regions, call
  depth 8. `Machine::map_memory`, `set_register`, and `run` (stops at any call) are public;
  `run_to_calls` (helpers plus `observe`) is `pub(super)`. `ir/strings.rs` `RecoveredString
  { argument (1-based), .. }` reports stack-built strings at calls (`argument: 2` = a proc name).
- `pe/metadata/tables.rs::LoadConfig` has `guard_flags`, `guard_function_count`, and
  `guard_function_table`, but no Guard CF check or dispatch function pointer. T05-P4 adds
  `guard_check_function_pointer` and `guard_dispatch_function_pointer`; T02-M7 consumes them
  (per master plan D10, C24).

Recovered-capture path:
- `unpack/capture/imports.rs::collect` (`pub(in crate::unpack)`) captures the main image's
  declared IAT directory, or `FirstThunk` ranges from at most 128 descriptors (PE32+ headers
  only). It captures headers and up to 128 KiB of export directory per image (512 KiB total), only
  for images that contain an observed slot target. Module names come from the export directory
  `Name`, with `"Loaded image at {base:#x}"` as fallback. Lookup entries only size ranges;
  hint/name bytes are not kept.
- `recovered/imports.rs`: `Reconstruction::observe` and `read_module_exports` give
  `Status::{MissingSlotBytes, Null, OutsideReportedModules, ExportEvidenceUnavailable,
  NoExactExport, AmbiguousExport, ExactExport}` with `slot_source`, `export_entry_source`, and
  `export_name_source` spans. Forwarder RVAs are skipped. A slot is `AmbiguousExport` when two EAT
  entries share its RVA or one entry has two different names. The `recovered.rs` test
  `reconstructs_captured_slots_and_links_exact_export_evidence_to_the_call` asserts
  `AmbiguousExport` for two nameless ordinals at one address.
- `recovered.rs`: `Snapshot::disassemble` attaches `ReferenceDetail::RecoveredImport`, or `Import
  { prototype: None }`. `Snapshot::decompile` calls `decompile::native::render`, which always
  passes `imports: None` (the visible `None` argument is the MBA report), so captured imports are
  never typed. Manifest structs use `deny_unknown_fields`; `MAGIC` is `ALTR\x01\r\n\0`; limits
  1,024 slots, 128 modules, 256 mappings, 256 KiB manifest, 16 MiB payload. X86 manifests are
  accepted.
- Canaries (`docs/implementation-checklist.md`, "Verify both known-source canaries"): raw 90 slot
  candidates and 78 exact exports; UPX descriptor fallback, 10 of 12; five loaded images each. The
  canary is Rust (`test-corpus/canary/src/main.rs`); a byte search of both EXEs (not an import
  parse) finds nine import DLL names, including `ntdll.dll` and `NtWriteFile`. Inference, not
  verified: most raw misses are the `Null` terminators of nine descriptor blocks inside the
  declared IAT, plus `NtWriteFile` ambiguous through its `Zw` alias; the 12 UPX slots are the
  stub's own table, captured at the stub (T01 records RVA `0x20071`, not OEP `0x125cc`).

Dynamic, Python, desktop, shared pieces:
- `unpack.rs` breaks only on `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, and
  `NtCreateThreadEx` (found with `resolve_export`). The native engine has no general API trace.
- `aletheia/imports.py`: `parse_exports` (last alias name wins), `resolve_imports`,
  `classify_api`; `rebuild_import_directory` raises `NotImplementedError`. `aletheia/behavior.py`
  `BehaviorMonitor` records `GetProcAddress`/`LdrGetProcedureAddress` names or ordinals and
  `ret_addr` at entry, not the returned pointer. T02 adds no Python parity.
- `rust/aletheia-app/src/App.tsx` types `ReferenceDetail` as a union on `kind` and labels rows by
  `kind`. An extra optional field on `kind: "import"` does not change rendering; a new `kind` gets
  no label.
- Not there yet: `src/api*`, `data/ntapi/` (T08-P4), and in `rust/test-support/` (which holds only
  `mutations.rs`) T17-P3's `msvc.rs` and T01-P0's `pe_builder.rs`. `tests/ir_msvc.rs` defines
  `msvc_x64_cl`, `build_fixture`, and `build_masm_fixture`; no x86 compiler helper exists (T17-P6 plans
`msvc_x86_cl`).

### Not verified
- Evaluator throughput (steps per second), which drives the emulation budgets in 4.6.
- Real ntdll export counts per build against the 4,096-entry `exports.rs` cap.
- Whether `/DELAYLOAD` and `/guard:cf` link under the test helper's `/NODEFAULTLIB /NOENTRY`
  without CRT objects (M1, M7 fixtures).
- How Ghidra, IDA, and Binary Ninja behave here. Section 3 is from knowledge, not tested.

## 3. Gap to best-in-class

| Capability | Ghidra / IDA / Binary Ninja | Specialists | Aletheia today |
|---|---|---|---|
| Regular and delay imports at call sites, import thunks | All three name them and apply type libraries by name (from knowledge) | n/a | Regular only. Delay parsed for the Metadata view but unnamed at calls; thunks unnamed |
| Type coverage for native and API-set imports | Large Windows type archives (IDA `mssdk`/`ntapi`, Ghidra `.gdt`, Binja type libraries) | phnt headers | Win32 metadata exact key only; no Nt* natives |
| IAT search and rebuild from a dump | None built in | Scylla, ImpREC, pe-sieve `/imp` | Declared or descriptor IAT only. No search, no rebuild |
| API hashing | Plugins: FLARE `shellcode_hashes`, OALabs HashDB (online), emulator scripts | HashDB; capa detects but does not name | None |
| Resolver emulation | Ghidra p-code emulator scripts; flare-emu (Unicorn) | Speakeasy | Interpreter without rotates or FS/GS; T08 plans the environment |
| Syscall stubs | Manual, with j00ru tables | SysWhispers tables, scripts | None |
| Evidence and grade per name | None | None | Spans and statuses for captured slots |

Aletheia could be clearly better at: a grade plus byte and instruction evidence on every API name;
running the sample's own hash routine offline over Aletheia's IR (no GPL emulator, no network),
which handles custom and seeded hashes; one pipeline from capture to normalized IAT to rebuilt
table to typed pseudocode (analysts now chain x64dbg, Scylla, and IDA); and syscall names that
state their build table. It is far behind on type-library breadth (no native prototypes or
ordinal maps), IAT autosearch and protector redirection, a native dynamic API trace, and 32-bit:
the IR, pseudocode typing, and capture are x64-only, while PE32 import walking, X86 `.alrec` slot
reading, and the Win32 catalog already accept x86.

## 4. Design

### 4.1 Model

Every technique produces `ApiResolution` records keyed by a **locus**: the place where an API
value lives or is used. Every consumer reads one `ResolutionSet` instead of separate import maps.

```rust
// rust/aletheia-core/src/api.rs (new)
pub const SCHEMA_VERSION: u32 = 1;
pub enum Locus { Slot { va: u64 }, StackSlot { function_va: u64, entry_offset: i64 },
                 CallSite { va: u64 }, Stub { va: u64 } }
pub struct ApiRef { pub module: String, pub symbol: ApiSymbol, // Name(String) | Ordinal(u16)
                    pub observed_as: Option<String>,             // exact text as imported/captured
                    pub contract: Option<String>,                // api-ms-… when imported via an API set
                    pub aliases: Vec<String>, pub forwarded_from: Vec<(String, String)> }
pub enum Grade { Declared, Proved, Emulated, Observed, Matched, Analyst }
pub enum Technique { ImportTable, DelayImport, ImportThunk, CapturedSlot, ExportHash { spec: String },
                     ResolverEmulation, ProcAddress, DirectSyscall { number: u32 },
                     IndirectSyscall { number: u32 }, RedirectStub, StolenPrologue, Observed { run: String } }
pub struct ApiResolution { pub locus: Locus, pub candidates: Vec<ApiRef>, // >1 means ambiguous
                           pub technique: Technique, pub grade: Grade, pub evidence: Vec<Evidence>,
                           pub prototype: Option<win32_api::Prototype> }
pub struct Evidence { pub role: String, pub source: Option<ir::Source>, pub spans: Vec<Span> }
pub struct ResolutionSet { pub schema_version: u32, pub resolutions: Vec<ApiResolution>,
                           pub unresolved: Vec<Unresolved>, pub budget: BudgetReport }
```

Rules: a name never upgrades its grade on its own. A `Matched` hash hit is a candidate comment
until structural or emulation evidence, or the analyst, confirms it, and never renames a function
automatically (per master plan C22, B4). More than one candidate means the site is ambiguous and
lists all of them; same-RVA export aliases name the same code, so they are one candidate with
`aliases`. `Grade` is a naming-confidence grade, separate from the C4 claim labels (per master
plan C4). In T13's source precedence (per master plan C16), an analyst name is User, a `Declared`
name Imported, and every other grade Analysis; a T02 name never overwrites a higher source.

### 4.2 Placement

New `rust/aletheia-core/src/api/` (root `api.rs`; `pub mod api;` in `lib.rs` through the
module-line ledger):

| Module | Job |
|---|---|
| `api/thunks.rs` | Import thunks (`jmp [slot]`, ≤ 4 hops via `jmp rel`/`endbr64`, modeled on `seh::handler_import`, which can later delegate here), delay-load slots, register-indirect loads from slots, Guard CF dispatch with `rax` from a slot. T02 resolves import thunks; T05 tags them and names ILT entries; T07 owns `this`-adjust thunks (per master plan C24, D9) |
| `api/exports.rs` | One export reader over a `ByteView` trait (file image or captured `recovered::imports::Memory`) with alias sets and forwarder strings; later replaces the logic duplicated in `recovered/imports.rs` and `pe/metadata/exports.rs` |
| `api/catalog.rs` | Name normalization (API-set contract to unique catalog symbol, kernelbase/ntdll fallbacks, Nt/Zw preference, forwarder reverse index, corpus ordinal maps); prototypes from `win32_api::prototype`, then T08's `native_api::prototype`, the one native table, to which T02 appends rows (per master plan C23, D16) |
| `api/apiset.rs` | API-set schema v6 parser (v2/v4 later) over an analyst-supplied `apisetschema.dll` or captured `PEB.ApiSetMap` bytes (M14) |
| `api/corpus.rs` | System corpus: export names, ordinals, forwarders, and syscall numbers per module build, generated from DLLs the analyst supplies, plus Win32 metadata names |
| `api/hash.rs`, `api/hash/specs.rs` | Parameterized hash specs and a lazily built index (spec to hash to names); matches immediates and data tables |
| `api/resolver.rs` | Role tagging of the PEB/LDR/export walk (TEB, PEB, `PEB_LDR_DATA`, list entry, `DllBase`, NT headers, export directory, name/ordinal/function arrays) |
| `api/emulate.rs` | Adapter only: runs an identified hash routine over a mapped name buffer, and runs full resolvers through T08's `emulate::run_region` with corpus export tables in the `EnvSpec`. It builds no TEB/PEB model of its own |
| `api/procaddress.rs` | `GetProcAddress`, `LdrGetProcedureAddress(Ex)`, `GetModuleHandle*`, `LoadLibrary*` chains; stores to globals or stack become dynamic slots |
| `api/syscall.rs` | Direct stubs (`mov r10,rcx; mov eax,imm32; syscall`), jumps to a `syscall; ret` gadget, Hell's/Halo's-Gate reads (`[fn+4] == 0xB8`), named from a corpus table |
| `api/stubs.rs` | Captured-slot stubs: follow `push/ret` (via T03's `ComputedTransfer`), `mov reg,imm; jmp reg`, `jmp [abs]`, and xor-decoded pointers until control enters a module; detect stolen prologues against the captured export's first bytes; report emulated stubs that never enter a module |
| `api/iat_search.rs` | Scylla-style search in captures: cluster `call/jmp [m]` operands into pointer arrays that point into modules or stubs |
| `api/rebuild.rs` | `ImportTablePlan` (module groups, declared names, ordinals, slot RVAs) and its implementation of T01's `ImportEncoder` trait, which `rebuild_pe(…, &dyn ImportEncoder, …)` takes (T01 §4.5). The `.alimp` section writing stays in T01's `payload/rebuild.rs` helpers (per master plan C25) |

Changes to existing code: `references.rs` and `inspect_import_calls` read the `ResolutionSet` by
locus; `ImportSlots` becomes a view over it. `pe/metadata/delay.rs` gains a `pub(crate)` slot map
(no third import parser). T05-P4, not T02, adds the Guard CF fields to `LoadConfig` (D10).
`loader_owned_pointer_range` later returns regular and delay IAT ranges (M1; touches `indirect.rs`
and `ir/strings.rs` callers). `recovered/imports.rs` keeps `Status` and gains optional `aliases`
and `forwarded_from`. Capture additions (ILT, hint/name, declared-module exports, stub pages) land
in `unpack/capture/imports.rs` in M9 (T01 §4.2) as optional `ALTR\x01` fields (4.5). T02 registers
`auto::Pass`es once T13-M10's scheduler exists (per master plan C15); no T02 milestone covers it.

```
 PE bytes ─┐                 ┌ thunks / delay / register-indirect ┐
 .alrec ───┼─> locus scan ───┼ exports + catalog (alias, fwd, API set)┼─> ResolutionSet ─┬> references.rs, decompile/native.rs
 trace ────┤  (call sites,   ├ hash match ─> resolver tag ─> emulate┤   (locus, candidates,├> T06 types, T07 conventions, T09 taint
 corpus ───┘   slots, stubs) ├ procaddress chains / syscalls        ┤    grade, evidence)  ├> T10 features, T11 intel, T14 API
                             └ stubs / IAT search (captures)        ┘                      └> rebuild::plan ─> T01 rebuild_pe
```

### 4.3 Technique notes

- **Hash specs.** Each spec is `{family, width, init, final_xor, case (as-is/upper/lower),
  encoding (ASCII/UTF-16LE), include_nul, combine (module hash + function hash, as in Metasploit's
  block_api)}`. Families: ROR/ROL with add or xor (any rotate count), CRC32 (reflected and
  normal), FNV-1 and FNV-1a (32/64), djb2 (add and xor), sdbm, Jenkins one-at-a-time, Murmur3-32,
  and x65599, implemented in-house from public definitions. A hit needs two or more immediates in
  one function or data table that match the same spec, or one match plus resolver evidence.
- **Emulation.** Region emulation needs no VM and is tried before any dynamic run (per master plan
  Operating constraints). A hash-routine run needs only a stack and a mapped name buffer, which
  today's public `Machine::map_memory` and `run` support for ops v1 lifts (add, xor, imul, imm8
  shifts, movzx); ROR/ROL routines run on `ir2::eval` after T13-M3, since new instruction classes
  land only in `ir2` (per master plan C1). A full resolver run uses T08's environment (TEB at the
  GS base, PEB, LDR lists, synthetic exports, `GetProcAddress` stubs; T08-M9 on `ir2::eval`, D5),
  with T02's corpus export tables in `EnvSpec`. T02 adds no evaluator hook (C2), and the
  environment never copies host memory. A custom hash runs once per corpus name, and the outputs
  are compared with the site's immediates.
- **Procaddress chains.** `lpProcName` comes from `proven_constant` plus file strings,
  `RecoveredString { argument: 2 }`, decoded strings from T18 when it provides them, or an ordinal
  `< 0x10000` (named `module!#N`, typed only with a corpus). The module comes from the string
  argument of a `GetModuleHandle*`/`LoadLibrary*` result. The returned `rax` is followed to its
  stores. A `mov [rip+g], rax` creates `Locus::Slot { va: g }` (grade `Proved`), and every
  `call [g]`, `mov rax,[g]; call rax`, or Guard CF dispatch with `rax` from `[g]` is then named.
- **Forwarders.** The captured slot target (`ntdll!RtlAllocateHeap`) is matched against forwarder
  strings in captured `kernel32`/`kernelbase` export directories. The declared name
  (`kernel32!HeapAlloc`) becomes primary (per master plan B10), the final target goes in
  `forwarded_from`, and chains are followed to depth 4. Today a forwarding module's exports are
  captured only when some slot points into it; M9's declared-module export capture closes that gap.

### 4.4 Public seams

- `api::resolve_static(&AnalysisSnapshot, entry_va, &Budgets, Cancellation) -> ResolutionSet` (T04, T06, T07, T09, T14)
- `api::resolve_recovered(&recovered::Snapshot, entry_va, &Budgets, Cancellation) -> ResolutionSet` (T01, T15)
- `ResolutionSet::by_slot(slot_va) -> Option<&ApiResolution>`: the one import view; T04's `Context::import(slot_va)` and T05's `ImportMap` are this call (per master plan D33)
- `api::catalog::prototype(machine, &ApiRef) -> Option<Prototype>` (T06, T07: x86 stdcall callee-pop needs the argument count; T09 sinks)
- `api::name_call_target(va) -> Option<&ApiResolution>` for code that computes a call target: T12 VM exits, T03 stack-computed targets, T08 trace events
- `api::hash::{specs(), Index::lookup(spec, value)}` and `api::corpus::Corpus::load(path)` (T11 shares specs and corpora, T05 resolver signatures)
- `api::rebuild::plan(&ResolutionSet, &Reconstruction) -> ImportTablePlan`, passed to T01's `rebuild_pe` as its `ImportEncoder` in place of the default ExactExport encoder
- `api::events::ResolutionEvent { seq, tid, api, caller_va, module_base, request: Name | Ordinal, returned_va }`: the payload T08's `.altrace` v1 carries for loader APIs (per master plan C9)

Until T02-M1 lands, consumers (C22 adds T10, T11, T12, T15) fall back to
`pe::resolve_import_slots`. T02 supplies prototypes and parameter annotations, not side-effect
models; the "API model" T09 needs still has no owner (master plan Review status).

New tracks (T02 holds none of their work):
- **T18** String Recovery & Generated Annotations supplies decoded strings that M7 accepts as proc
  names, and consumes `api::catalog` for API one-liners (master plan G2; T02 writes no summary
  text) and M5's TEB/PEB role tags for named-field annotations.
- **T19** Managed, Script & Embedded Code consumes `api::catalog::prototype` for P/Invoke and
  script-level Win32 calls. T02 parses no CLR metadata and no scripts.
- **T20** Attack Surface, VR, Kernel & Firmware consumes `ResolutionSet` for attack-surface
  listings and M1 naming of driver imports (`ntoskrnl.exe`, `hal.dll`); M4's generator reads any
  PE's exports. T02 plans no kernel prototypes (WDK metadata license unverified, A14).

### 4.5 Schema and versioning

`ResolutionSet.schema_version = 1`, with additive optional fields only. A breaking change bumps
the version, and readers reject versions they do not know. Corpus files are JSON with
`schema_version`, source file SHA-256, `FileVersion`, machine, generator version, and any export
truncation. Syscall tables are keyed by (module SHA-256, version). T02 adds no sniffed binary
format, so it registers no C10 prefix.

Capture data (per master plan C11, D4, A7; T01 owns `.alrec`): T02's fields are optional
`serde(default)` manifest fields under `ALTR\x01`, on the reader T01-M5 extends. Manifest structs
use `deny_unknown_fields`, so a build whose reader predates a field rejects files carrying it as
"invalid manifest", as T01 §4.5 documents; files without the fields still load. Only T01 bumps the
magic to `ALTR\x02`, and only for a required field or a changed meaning. Analyst confirmations and
overrides persist as T11 journal `Ext` kinds (M12); derived resolutions are recomputed.

### 4.6 Budgets (constants in each module, reported in `BudgetReport`)

| Technique | Limit |
|---|---|
| Thunk hops / thunks per request | 4 / 4,096 |
| Hash specs / corpus names / index memory | 256 / 65,536 / 16 MiB, built lazily per spec |
| Immediates considered per function | 4,096 |
| Hash-routine emulation | 4,096 steps per name, 20 M steps per request |
| Full resolver emulation | ≤ 100,000 steps per run (the evaluator's `MAX_STEPS`); memory and regions per T08's environment `Limits` (about 8 MiB, 16 regions) |
| Procaddress chains | 128 sites per function, 64 backward definitions per argument |
| Stub following | 64 IR steps, 4 nested stubs, 1,024 stubs per capture |
| Forwarder chain depth / API-set entries | 4 / 4,096 contracts × 16 values |
| Extra capture bytes (ILT, hint/name, stub pages, declared-module exports) | 1 MiB, inside the payload, mapping, and 256 KiB manifest caps (T01-M5 raises the first two) |

### 4.7 Diagnostics

Each unresolved locus reports one of these: `NoCandidate`, `Ambiguous { n }`,
`BudgetExhausted { technique, used }`, `UnsupportedOperation { va, mnemonic }` (from the
evaluator), `ModelAssumption { field }` (the resolver read a TEB or PEB field that is not
modeled), `BuildUnknown`, `StubUnfollowed { reason }` (including `emulated` for a stub that never
enters a module), `ModuleIdentityMismatch` (the export name says `kernel32` but the captured
module path is not System32), or one of the existing capture statuses. The pseudocode shows
unresolved calls with a one-line reason.

### 4.8 Security for hostile input

All export, API-set, and corpus data is untrusted: `checked_add`, size caps, `clean_text` names,
and loop and depth limits on forwarders. T02 runs sample code only in the IR interpreter against
synthetic memory; a write into decoded code stops emulation. The corpus generator parses DLL bytes
and never loads them. Nothing leaves the machine: `aletheia-core` stays network-free (per master
plan C31), and online hash lookup is not planned (A13). Crafted hash collisions only add
candidates. A packer can plant a fake export table, so module identity also records the run-side
module path and image size when T08 or T01 provides them.

### 4.9 Rejected alternative

A bundled CPU emulator with a Windows environment (Speakeasy-style) was rejected: Unicorn and
Qiling are GPLv2, Speakeasy needs Unicorn, and it would be a second semantics outside the IR
evidence and translation validation; T08's environment over the same evaluator is the one model.
`GetProcAddress` tracing alone covers only executed paths and needs a dynamic run (M10).

## 5. Milestones

**Where dynamic acceptance runs** (owner decisions 2026-11-26, master plan Operating
constraints). T02 never launches a process. A *dynamic run* is a T01/T08 run placed in this
order: (a) the built-in disposable sandbox, the default (Windows Sandbox provider, T08-M8; the
QEMU/KVM provider with an analyst-supplied image elsewhere, T08-M16); (b) the
analyst's own VM with snapshot revert; (c) this machine, only as an explicit, warned,
not-recommended choice. The UPX canary is Tier B: a host run needs a developer opt-in flag that
warns; default local runs and hosted CI skip it and record the skip. The raw canary and in-repo
fixtures carry no third-party stub; Tier A fixture DLLs run natively as `ir_msvc.rs` does.
MSVC-gated tests are `#[ignore]` and report a skip without the toolchain. The `t02` scorer (§1)
is T02-M15; it needs T17-M4's framework (wave 4), so it lands in wave 5.

| id | Deliverable | Acceptance check | Depends on | Size |
|---|---|---|---|---|
| T02-M1 | Static naming breadth: delay-load slots, import thunks, register-indirect slot loads, API-set and kernelbase prototype fallback; then delay images regain pointer proofs outside delay IAT ranges | `tests/api_static.rs` builds `tests/fixtures/api_delay_thunks.c` at `/Od` and `/O2`, linking `user32.lib` with `/DELAYLOAD:user32.dll` and `kernel32.lib` normally; the fixture defines a never-run `__delayLoadHelper2`, so neither `delayimp.lib` nor the CRT is needed (not yet tried). References and `import_calls` show `MessageBoxW` at `call [delay slot]` with binding `delay`, a non-`dllimport` `GetTickCount` call with binding `thunk` and the thunk VA, and the `__imp_load_MessageBoxW` load thunk is not named as the API. Unit tests type `KERNELBASE.dll!VirtualAlloc`. An existing `tests/ir_msvc.rs` indirect-target fixture relinked with one delay import still proves its pointer-slot target | — (P1 waits on Codex for `analysis.rs` and `decompile/native.rs`) | M |
| T02-M2 | Capture normalization: alias sets, forwarder reverse index, ordinal names | Unit tests in `recovered/imports.rs`: an `NtClose`/`ZwClose` same-RVA pair gives `ExactExport` `NtClose` with alias `ZwClose`; one entry with two names gives a primary and an alias; two nameless ordinals stay `AmbiguousExport`; a captured kernel32 forwarder `NTDLL.RtlAllocateHeap` maps an ntdll target to `HeapAlloc` with `forwarded_from`; forwarder cycles and 257-byte names are rejected. A dynamic run of the raw canary: every non-`Null` slot is `ExactExport` or listed with its status | — (forwarders on live captures also need M9's declared-module export capture; T01-M5 captures only the main image and allocations) | M |
| T02-M3 | Typed calls in recovered snapshots | A synthetic `.alrec` with `call [slot]`, `r9d = 0x30`, and the slot resolving to captured `USER32.dll!MessageBoxW`: `Snapshot::decompile` returns `import_calls[0]` with the Win32 prototype and `MB_ICONEXCLAMATION` | — (T02-P6 delivers it in wave 0, Set E1, so M3 can move from wave 2 to wave 1, per master plan Known gaps; its `recovered.rs` overlap with T02-P1 and T07-P4 orders landings only) | S |
| T02-M4 | System corpus and hash catalog matching as candidate comments in References and pseudocode; static ordinal imports named from a loaded corpus | `tests/api_hash.rs` on `tests/fixtures/api_hash_resolver.asm` (a `/NOENTRY` DLL never run): three functions each hold two hashes of one spec (ROR13 module+function, FNV-1a, CRC32), a fourth holds one lone constant equal to a catalog hash. Exactly three `Matched` clusters with their specs; no hit for the lone constant. A hand-written corpus mapping `ws2_32.dll` ordinal 23 to `socket` names a synthetic PE's `ws2_32.dll!#23` import | — (decision L1 sets which tables ship, not this check) | M |
| T02-M5 | Resolver role tagging; calls through a tagged resolver upgraded from `Matched` to `Proved`. T18 consumes the TEB/PEB role tags | The M4 fixture's three functions call one PEB-walk resolver: the resolver's evidence lists the `gs:[60h]`, `PEB.Ldr`, and export-directory instruction sources, and the three call sites show `Proved` names in pseudocode | M4; T13-M3 FS/GS in `ir2` (decision A1), or tagging over iced-decoded instructions | M |
| T02-M6 | Hash-routine and full-resolver emulation for custom and seeded hashes (`Emulated`) | `tests/fixtures/api_hash_custom.asm` has a seeded FNV-style hash (v1-lifted ops only) and a seeded ROR hash, neither in the catalog: the catalog finds 0; hash-routine emulation names the FNV sites on v1 now and the ROR sites on `ir2::eval` after T13-M3 (per master plan C1); a full resolver run under T08's environment names all sites; `BudgetReport` stays within 4.6 | M5, T08-M9 (on `ir2::eval`, D5), T13-M3 (rotates); A14 for the native prototype source | L |
| T02-M7 | `GetProcAddress`/`LdrGetProcedureAddress` chains and dynamic slots, including Guard CF dispatch through T05-P4's `LoadConfig.guard_dispatch_function_pointer`; loader and memory APIs that T08-P4 lacks (for example `LdrGetProcedureAddress(Ex)`, `LdrGetDllHandle`) appended to `data/ntapi/prototypes.tsv` (per master plan C23, D16) | `tests/fixtures/api_procaddress.c` at `/Od`, `/O2`, and `/O2 /guard:cf` (the fixture supplies `__guard_dispatch_icall_fptr` and `_load_config_used` if the `/NODEFAULTLIB` link needs them; not yet tried): literal and stack-built name requests give typed `import_calls` with binding `dynamic_slot`, grade `Proved`; an ordinal request is named `user32.dll!#N`; each Guard CF site is named through the dispatch slot T05-P4 reports; `native_api::prototype` returns each appended row | M1; T05-P4 (Guard CF fields, D10); T08-P4 (native table) | M |
| T02-M8 | Syscall stubs named per build | `tests/fixtures/api_syscall_ntdll.asm` (synthetic ntdll exporting `Nt*` stubs) generates a table. `tests/fixtures/api_syscall_stubs.asm` direct, indirect, and Hell's-Gate sites are named with build `fixture`; with no table loaded, each site lists candidates and `BuildUnknown` | M4 (corpus); decision L1 for shipped tables | M |
| T02-M9 | Capture IAT completeness: autosearch, ILT/hint-name capture, declared-module export capture, stub pages, redirect and stolen-prologue following, emulated-stub diagnostics. New capture data is optional manifest fields under `ALTR\x01` (per master plan C11, D4) | Synthetic capture tests for `push imm; ret`, `mov reg, imm; jmp reg`, `jmp [abs]`, an xor-decoded pointer, a two-instruction stolen prologue, and a stub that returns a constant without entering a module (`StubUnfollowed { emulated }`). A manifest with the new fields loads; a manifest without them still loads. Dynamic run (Tier B, see above): the UPX canary captured at OEP `0x125cc` resolves at least 95% of the raw canary's non-null exact exports after normalization | M2; T01-M1 (OEP), T01-M5 (`MainImage`, optional-field reader); T03-M4 (`ComputedTransfer`); T08-M8 for the dynamic run (T08-M16 on non-Windows hosts) | L |
| T02-M10 | Dynamic resolution events joined to static slots (`Observed`) | Dynamic run of the M7 source built as an EXE (in-repo source, not Tier B): each `GetProcAddress` event (name or ordinal, returned VA, caller) matches the source, and the join names each global slot `Observed` | M7; T08-M1 (`.altrace`, C9), T08-M4 (API monitor), T08-M8 (providers) | M |
| T02-M11 | Import-table plan for T01's PE rebuild | From M9's UPX canary capture file (the test itself executes nothing), `rebuild_pe` with `ImportTablePlan` as its `ImportEncoder` writes a new artifact linked to the capture as a T01 lineage node (C12). Aletheia's PE metadata and `dumpbin /imports` (and `llvm-readobj --coff-imports` when installed) list the raw canary's import set after normalization; the capture's SHA-256 is unchanged | M9, T01-M6 | M |
| T02-M12 | Analyst accept, reject, and rename as T11 journal `Ext` kinds (`api.*`, keyed by RVA plus sample SHA-256, per master plan C13, D13); per-project hash specs and corpora; API listing as one `analyze` modifier flag (proposed `--apis`) with one optional report field (C27); annotation export; STIX notes | Project round trip: accept one `Matched` name, reject one, rename one; reanalysis keeps all three with grades. The `analyze` listing prints every locus with grade, technique, and status as JSON. T14-M1's annotation export and T11-M3's STIX export carry the accepted names. Sharing specs and corpora in exchange bundles waits on T11-M7's deferred T02 entry kind (master plan Known gaps 8) and is not part of this check | M1; T11-M1 (journal), T11-M3 (STIX), T14-M1 (export), T15-M5/M9 (desktop view). With these named the latest is wave 4, so M12 can move from wave 6 to wave 5 (per master plan Known gaps) | M |
| T02-M13 | PE32 and WOW64: `fs:[30h]` PEB offsets, stdcall argument counts, `Wow64Transition` syscalls | x86 builds of the M1, M4, and M7 fixtures pass the same assertions (X86 `.alrec` slot reading already exists) | T13-M5 (x86 through `ir2`), T07-M9 (x86 conventions); T17-P6 (`msvc_x86_cl` for in-test builds), T17-M17 (x86-32 corpus recipes, for scoring) | M |
| T02-M15 | The T02 scorer: `score/t02_api.rs` in the T17 harness, API call-site naming P/R and wrong-name count, registered in `REGISTRY` (per master plan C29); corpus programs for the plain, `GetProcAddress`, hashed-resolver, and syscall-stub variants | Scorer self-tests on synthetic `EngineOutput` against a hand-written truth of N `api_calls`: naming N−1 sites gives recall (N−1)/N; a wrong name graded `Proved` gives one `fp` case and a nonzero `wrong_graded` count, while the same wrong name graded `Matched` does not; a site with two candidates is `abstain`, counted apart from `fn`; each unresolved site carries its `Unresolved` reason in `note`. On the benign `msvc-exe-o2` program, plain build (Tier A, never executed; the program is a corpus recipe, not a Tier B stub), recall is at least 95% and `wrong_graded` is 0. The hashed, `GetProcAddress`, and syscall variants score from the same scorer as M4, M7, and M8 land (each at least 90%). UPX variants score only with T17-M9 and M9's capture; without them the metric reads `skip` with its reason. With `CI=true` the Tier B variants record `TierBSkipped{hosted_ci}` | M1; T17-M3 (`api_calls` truth), T17-M4 (framework, wave 4); T17-M2 for the recipes | M |
| T02-M14 | API-set schema resolution: References show the host module beside the declared contract; captured host-module slots link back to the contract | Unit tests on a hand-built v6 schema blob: `api-ms-win-core-synch-l1-2-0` maps to `kernelbase.dll`, an importer-specific exception entry applies, and truncated, overlapping, and oversized blobs are rejected with diagnostics. With an analyst-supplied schema, the raw canary's `api-ms-win-core-synch-l1-2-0.dll` imports show their host | — | M |

## 6. First work packages

P2–P6 are wave-0 packages (master plan Set E1). P1 is gated to wave 1: it touches `analysis.rs`
and `decompile/native.rs`, so it starts after Codex agrees and lands as one wiring change (per
master plan Operating constraints). `pub mod api;` goes through the module-line ledger; the first
T02 package to land (P3 or P4) creates `src/api.rs`. Same-file regions: `win32_api.rs` (P1 the
`ImportCall` struct, P5 `prototype()` and a private index); `recovered.rs` (P1 one `binding:
None`, P6 `Snapshot::decompile`, which calls `render_with_imports`, whose signature P1 keeps). No
package touches `tests/ir_msvc.rs`, `rust/aletheia-app`, `unpack/`, or `pe/seh.rs`. New
MSVC-gated tests use T17-P3's `rust/test-support/msvc.rs` once it lands, otherwise a private copy
of `msvc_x64_cl`, `build_fixture`, and `build_masm_fixture`; nobody creates `msvc_fixture.rs`
(per master plan C30). Hand-built PEs use T01-P0's `pe_builder.rs` once it lands. T04, T06, T07,
and T08 also edit `analysis.rs`, `decompile/native.rs`, or `win32_api.rs`; landing order is agreed.

**T02-P1: Delay-load and import-thunk naming at static call sites** (part of M1; wave 1)
- Goal: name `call [delay_slot]` and direct `call thunk` where the thunk reaches
  `jmp [iat|delay slot]` in at most 4 hops, in References and pseudocode.
- Files: in `pe/metadata/delay.rs` and `pe/metadata.rs`, add a `pub(crate)` delay slot map over
  the existing `read` (no new parser, and no full `pe_metadata` call per request). Create
  `src/api/thunks.rs`. In `references.rs`, merge delay and thunk details and add
  `#[serde(default, skip_serializing_if = "Option::is_none")] binding: Option<ImportBinding>` to
  `ReferenceDetail::Import`. In `analysis.rs`, change only the import-map block in
  `decompile_and_prepare_ir` and the two test constructors. In `decompile/native.rs`, extend
  `inspect_import_calls` to `Target::Direct { va }` when `va` is a known thunk. In `win32_api.rs`,
  add an optional `binding` to `ImportCall`. In `recovered.rs`, add `binding: None` only.
- Tests: unit tests in `api/thunks.rs` over hand-built PE bytes (delay descriptor, thunk chains,
  a 5-hop chain that stops, a thunk into a writable non-IAT global that is not named), plus
  `tests/api_static.rs` with `tests/fixtures/api_delay_thunks.c` as in M1. P1's build adds linker
  arguments, which `build_fixture` lacks.
- Conflicts: T05-P3 (`pe/metadata.rs`), T02-P5 and T02-P6 (regions above). T05-M2 consumes the
  thunk map.
- Size: large (master plan Review status). If it must split, P1 keeps the delay map, `thunks.rs`,
  and `references.rs`; the Codex-gated wiring becomes a new package with the next free id.
- Not in P1: the `loader_owned_pointer_range` change, which alters `indirect.rs` and
  `ir/strings.rs` behavior and gets its own package.
- Do not touch: `recovered/`, `unpack/`, `indirect.rs`, `pe/seh.rs`.

**T02-P2: Export aliases and forwarder reverse index for captured slots** (part of M2)
- Goal: when the EAT entries or names at one RVA include at least one name, return `ExactExport`
  with a primary name (catalog-known name, then `Nt` over `Zw`, then the lowest ordinal's name)
  and the rest in `aliases`. Nameless ordinal pairs stay `AmbiguousExport`, which keeps the
  existing `recovered.rs` test valid. Map final targets back through forwarder strings in captured
  export directories into `forwarded_from`.
- Files: only `rust/aletheia-core/src/recovered/imports.rs` (`read_module_exports`, and
  `Observation` gains two optional serde-default fields; it has no `deny_unknown_fields`).
- Tests: the M2 unit cases, using that file's synthetic module builders.
- Do not touch: `unpack/capture/imports.rs` (the capture side is M9's, on T01-M5's optional-field
  reader) or `recovered.rs`.

**T02-P3: Hash spec registry, index, and immediate matcher** (part of M4, library and test)
- Goal: `api::hash` with the families in 4.3, a lazily built index over the Win32 metadata names
  plus a hand-written module-name list, and `scan_function(&AnalysisSnapshot, entry_rva, budgets)
  -> Vec<HashHit>` with the clustering rule. Until P4's corpus exists, names absent from Win32
  metadata (most `Nt*`, `Ldr*`, `Rtl*`) cannot match.
- Files: create `src/api.rs` if P4 has not, `src/api/hash.rs`, `src/api/hash/specs.rs`,
  `rust/aletheia-core/data/api/modules.txt`, `tests/api_hash.rs`, and
  `tests/fixtures/api_hash_resolver.asm` laid out as in M4.
- Test vectors: a second naive implementation in the test module, plus one published value per
  family, for example block_api's `0x0726774C` for `kernel32.dll!LoadLibraryA` (not re-checked in
  this session).
- Do not touch: `references.rs`, `decompile/`, `analysis.rs` (wiring comes after P1 lands).

**T02-P4: System corpus generator and loader** (foundation for M4 and M8)
- Goal: `api::corpus` reads DLLs the analyst supplies through `AnalysisSnapshot::pe_metadata`
  exports, parsing bytes only. It emits JSON with names, ordinals, forwarders, and `Nt*`/`Zw*`
  syscall numbers read from `4C 8B D1 B8 imm32` at each export's `target` span, with SHA-256 and
  version provenance. A module that hits the 4,096-export cap is marked truncated.
- Files: create `src/api.rs` if P3 has not, `src/api/corpus.rs`,
  `rust/aletheia-core/examples/api_corpus.rs`, `tests/api_corpus.rs`, and
  `tests/fixtures/api_syscall_ntdll.asm` (a synthetic stand-in, not a Microsoft binary).
- Do not touch: `pe/metadata/exports.rs` (read its public types only) or `cli/`.

**T02-P5: Catalog normalization for API-set and host-module names** (part of M1)
- Goal: when the exact key misses in `win32_api::prototype`, fall back for
  `api-ms-*`/`ext-ms-*`/`kernelbase` libraries to a unique-symbol lookup across the catalog. The
  secondary index is built once, and the variants must agree. Record the matched row in a new
  optional `Prototype.catalog_library` field (`#[serde(default)]`; T08-P4 must set it if it builds
  `Prototype` literals).
- Files: modify only `rust/aletheia-core/src/win32_api.rs` (`prototype()` and the index).
- Tests: unit tests for `api-ms-win-core-memory-l1-1-0!VirtualAlloc`,
  `KERNELBASE.dll!VirtualAlloc`, and a symbol with conflicting variants (stays `None`). Existing
  tests stay unchanged.
- Conflicts: T02-P1 (`ImportCall` struct), T08-P4 (`Prototype` literals).
- Do not touch: `data/win32/*` (generated files) or `tools/win32_metadata`.

**T02-P6: Typed calls in recovered snapshots** (M3)
- Goal: `Snapshot::decompile` builds an `ImportSlots` map from `ExactExport` observations and
  manifest `imports.entries` that have a Win32 prototype, and calls
  `decompile::native::render_with_imports` with empty stack states, so captured imports get
  declarations and symbolic arguments.
- Files: only `rust/aletheia-core/src/recovered.rs` (`Snapshot::decompile` and its tests).
- Tests: the M3 case, built like `x64_reconstruction_fixture`, plus a slot whose observation is
  not `ExactExport` and stays untyped.
- Conflicts: T02-P1 (`binding: None`), T07-P4 (`call_effects` field init).
- Do not touch: `recovered/imports.rs` (P2), `decompile/` (P1).

## 7. Risks and open decisions

Technical risks:
- **False hash hits.** With about 18k names and 200 specs, a random 32-bit immediate matches some
  (name, spec) pair with probability about 8×10⁻⁴; a binary with 10k immediates gives several
  false hits. Mitigation: the clustering rule, `Matched` shown as candidate comments only, and a
  structural or emulation upgrade.
- **Emulation cost.** Running a hash routine on 65k names can exceed budgets. Mitigation: catalog
  specs first, filter by the module hash, cache by function-bytes hash, and measure evaluator
  throughput before fixing the 4.6 numbers (placeholders until then).
- **IR coverage and migration.** v1 lifts no rotates and no FS/GS, and T13 freezes v1 after
  T13-M3, adding FS/GS only in `ir2` (decision A1, contract C1). M5 and M6 target `ir2` and T08's
  environment; T02 adds nothing to `ir::evaluate` itself. If T13 slips, M5 tags resolvers over
  iced-decoded instructions, as `seh::handler_import` does, and M6 covers only v1-lifted hash
  routines.
- **Capture timing and growth.** The UPX acceptance needs a capture at the real OEP (T01-M1);
  today's happens at the stub. Stub pages and extra export directories compete for the mapping
  cap; a separate 1 MiB sub-budget gives priority to declared-module exports, then stubs, then ILT.
- **Anti-emulation and self-modifying stubs** (rdtsc, cpuid, SEH, rewrite-after-capture) stop with
  `UnsupportedOperation`, and the dynamic fallback in M10 applies. T01's multi-stage timeline
  addresses later rewrites.
- **Thunk false positives** (`jmp [writable global]`). Only slots inside the regular or delay IAT
  count as imports. Anything else goes to `procaddress.rs` and needs proof.
- **Moving code.** Codex edits this checkout (`ir/win64.rs` shifted about 35 lines during the first
  review); packages name functions, not lines, re-read files before editing, and rebase on landing.

Decisions (master plan ids govern; T02's numbers kept for reference):
1. Ship tables derived from Microsoft DLLs (names, ordinals, syscall numbers)? Open, master plan
   L1 ★. Rec.: not at first; ship the generator and Win32 metadata names (MIT); analysts build
   per-build tables from their own DLLs. Blocks shipped data for M4 and M8, not their checks.
2. Online hash lookup (HashDB)? A13: no; export unresolved hashes. A later lookup would go only
   through T11's `aletheia-net` (C31) with a preview and an explicit analyst action per request.
3. Primary name for a forwarded import: the declared name, final target second (B10).
4. Native API prototypes: settled (C23, D16, A14). One T08-P4 table in `data/ntapi/`; T02 reads it
   through `api::catalog` and appends the loader and memory APIs resolvers use (M7). phnt or WDK
   metadata only after a verified license.
5. Capture format: settled (A7, D4, C11). Optional fields under `ALTR\x01`; T01 owns any bump.
6. Auto-rename on `Matched` hits? No (B4, C22); rename at `Proved`, `Emulated`, `Observed`, or
   analyst accept.

## 8. Dependencies and licenses

| Dependency | Use | License | Verified |
|---|---|---|---|
| Microsoft Win32 metadata (existing derived tables) | Prototypes, enums, name corpus | MIT | Yes, `THIRD_PARTY_NOTICES.md` |
| iced-x86 (existing) | Decoding for thunk, stub, and syscall recognition | MIT | Yes, `THIRD_PARTY_NOTICES.md` |
| serde, serde_json (existing) | Schema | Apache-2.0 OR MIT | Yes, `THIRD_PARTY_NOTICES.md` |
| sha2 0.10, memchr 2 (existing in `aletheia-core/Cargo.toml`) | Provenance hashes, byte search | sha2 MIT OR Apache-2.0; memchr Unlicense OR MIT | Not listed by name in the notices (its generic permissive clause covers them; T16 owns notice edits); licenses from memory |
| No new crates for M1–M14 | Hash families, API-set parser, and plan written in-house | — | — |
| T08 `emulate` and `native_api`, T17 `test-support/msvc.rs`, T01 `test-support/pe_builder.rs` (this repository) | Resolver environment, native prototypes, test helpers | MIT | Planned, not built |
| System Informer `phnt` headers (only if T08 adopts them) | Native API prototypes | Believed MIT | Not verified |
| MSVC `dumpbin`, LLVM `llvm-readobj` (external test tools, not shipped) | M11 cross-check | MSVC already required by fixture tests; LLVM Apache-2.0 WITH LLVM-exception | Not verified this session |
| FLARE `shellcode_hashes`, OALabs HashDB, j00ru syscall tables | Reference reading only; not vendored | Not verified | No |
| Unicorn, Qiling, Speakeasy, Scylla | Rejected; not used | GPLv2 (Unicorn, Qiling); Speakeasy MIT but needs Unicorn; Scylla GPLv3 | From memory, not verified |
