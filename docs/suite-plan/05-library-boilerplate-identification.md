# T05 — Library & Boilerplate Identification (Signature Matching)

## 1. Outcome

An analyst opens a statically linked Windows PE and sees code split into user code, named library
and runtime functions with a component and version (for example "zlib 1.3.1" or "MSVC CRT
14.44.35207 /MT"), compiler scaffolding, and unknown code. Library, runtime, and scaffolding groups
collapse with one control. Every name links to the matched bytes, the masked relocation fields, the
references checked against the signature, and the set's provenance (input hashes, recipe,
generator version). The CLI and Rust API return the same identifications, a component inventory,
and a CycloneDX export. Anyone can rebuild a set reproducibly from `.lib`, `.a`, `.rlib`, or PE+PDB
inputs. Names from strings, framework metadata, or similarity stay proposals until accepted (4.13).

Definition of done:
- Relocation-masked schema-2 format, generator, and matcher with alias sets and reference
  verification; code whose references contradict its signature is never hidden automatically.
- Bundled MSVC x64/x86 `/MT` and `/MD` sets for at least three toolsets; community packs for zlib,
  SQLite, OpenSSL, curl, compiled Boost, Rust `std`, and the MinGW-w64 runtime.
- Boilerplate anchors: security cookie, `__chkstk`, CFG slots and thunks, incremental thunks,
  exception handlers, the CRT chain to `main`/`wmain`/`WinMain`/`DllMain`, Rust `lang_start` → `main`.
- A component inventory with version evidence (Go modules, Rust crates, DLLs, MSVC toolset, static
  libraries); CycloneDX 1.5 output validates against the vendored schema.
- Names from assert, log, and panic strings and from COM, MFC/ATL, Qt 5/6, Delphi/C++Builder, all
  through the one name-proposal pipeline (4.13).
- Opt-in symbol-server PDB fetch, split with T11 (master plan G3): T05-M14 builds the request from
  the CodeView GUID and age and verifies the fetched PDB (identity, bounded readers); the opt-in
  transport, confirmation, egress log, and cache are T11-M18 on `aletheia-net` (C31). No default
  server, one confirmation per request.
- A component inventory (library, version, evidence) behind a frozen record type that T20 reads for
  its vulnerable-component report and T11 reads for CycloneDX (T05-M17).
- RC4, TEA/XTEA, and custom XOR-stream structures recognized beyond constants, with key, IV, and
  buffer operand links and a claim label (per master plan C4).
- On T17 corpus variants (truth from T17-M3, scored by `score/t05_library.rs` under T17-M4) at
  least 99.5% of hide-eligible labels agree with the PDB; recall reported per component and
  toolset; `docs/limits.md` states what stays unmatched.

## 2. Current state

Verified by reading (paths under `rust/aletheia-core/src/` unless stated):

| Area | State |
|---|---|
| Matcher | `library_functions.rs`: `inspect(snapshot, raw, cancel)` loads `data/msvc-library-fingerprints.json` via `include_str!`; `catalog()` accepts only schema 1, machine `0x8664`, tuples `(head, len, sha256, name, archive_index, archive_offset)`, and rejects the file if any length is outside 32..=4096. Candidates: `function_catalog.candidates` plus direct near-call targets from `triage::evidence::scan` (`MAX_ROOTS = 512`, `MAX_INSTRUCTIONS = 32_768`). Key: first 8 bytes of SHA-256 over the first `HEAD_BYTES = 32` bytes. `match_body()` needs the full-body SHA-256, an end equal to the `.pdata` end when a range starts at the RVA, and no end past the next range; candidates inside another range are skipped. Different names give `Match::Ambiguous` (counted, not reported). x64 only, `MAX_BODY_BYTES = 4096`, `MAX_REPORTED_MATCHES = 4096`, one synthetic unit test. |
| Generator | `tools/build_library_fingerprints.py` keeps COMDAT code sections with zero relocations, no `NRELOC_OVFL`, 32–4096 bytes, at least 12 distinct byte values. Anything referencing another section is excluded, and so is every non-COMDAT section (assembly objects; which CRT routines those are is not verified). Archives sort by lowercase basename, rows by tuple; it writes `output` plus an optional `--mirror`. `tools/release_check.py` requires the `aletheia/data/` and `rust/aletheia-core/data/` copies to be byte-identical; `pyproject.toml` package-data lists only that file. |
| Catalog | 825 records from `libcmt`, `libcpmt`, `libucrt`, `libvcruntime` (toolset 14.44.35207, SDK 10.0.26100.0), generated locally, not in CI, with alias collisions already (`boost::math::legendre_next<double>`/`<long double>`, `format_string_parser<char>`/`<wchar_t>` `::length`). The checklist records 16 matches and 26 ambiguities on each of two `/MT` fixtures and zero under `/MD`. |
| Names, RTTI | `symbols.rs` `demangle()` (MSVC, Rust v0/legacy, `MAX_NAME_BYTES = 512`); `msvc_rtti.rs` (relocation-backed `VirtualTable`/`BaseClass`/`VirtualSlot` from `&report.relocations`). |
| Load config | `pe/metadata/tables.rs`: `LoadConfig` has `security_cookie_rva`, `guard_flags`, `guard_function_count`, `guard_function_table`, but not GuardCFCheckFunctionPointer (x64 `0x70`, x86 `0x48`) or GuardCFDispatchFunctionPointer (x64 `0x78`, x86 `0x4C`), offsets consistent with the existing cookie (88/60) and table (128/80) ones. `relocations()` stops at `MAX_RELOC_SLOTS = 8192` with a warning, so relocation-backed readers see at most 8,192 slots. |
| Go | `pe/metadata/go_symbols.rs`: `pclntab` for Go 1.16/1.18/1.20+ (names, entry/end RVAs, file:line); scans `MAX_FUNCTIONS = 262_144` but reports `MAX_REPORTED_FUNCTIONS = 8192`; `pc_value` reads only the first pcfile/pcln value; `pcsp` is not decoded. `go_build_info.rs` `GoBuildInfo`: version, `main_module`, `dependencies` (with `replacement`), settings. Go names reach only the Metadata panel (`PeMetadata.tsx` `goFunctionRows`), not the function list. |
| Rich, imports, unwind | `pe/metadata/fingerprints.rs`: `RichHeader { entries: Vec<RichEntry { product_id, build: u16, count }> }`, `LinkerHint`, `ImportFingerprint` with `ImportEvidence { slot_rva: Option<u32>, symbol }` capped at `MAX_IMPORT_EVIDENCE = 4096`. The full static slot map is `pe::resolve_import_slots` (`pub(crate)`, bounded by `MAX_THUNKS = 100_000`), wrapped by `references::import_slots`; delay imports (`delay.rs`) are not slot-mapped. `pe/unwind.rs` `Info` has `handler_rva`; chained entries return `Error::Chained`; `seh::handler_import` follows a handler to an import thunk. |
| Strings, similarity, Python | `triage/strings.rs` (`MAX_STRINGS = 8192`, referencing instructions), `triage/capa.rs`; `fingerprints.rs` (IR/CFG similarity, 64 functions per call, skips `Operation::Unknown`) is not used for libraries. `aletheia/signatures.py` `identify_known_libraries()` (schema 1, no `.pdata` rule) serves `project.py:495` and `diff.py:242`; `StructuralSignature` is Python-only. |
| PDBs and egress | `pe/codeview.rs` `read()` returns `Rsds { guid, age, name, … }`; embedded paths are labels, never paths to open. `debug_types.rs` `open_matched` rejects a PDB whose GUID or linker age differs (`Error::IdentityMismatch`); input is capped at `MAX_PDB_BYTES` (128 MiB). `debug_types/publics.rs` returns `PublicSymbols { identity, pdb_sha256, … }`, capped at `MAX_PUBLIC_RECORDS = 16_384` with a warning. The CLI reads only local PDBs (`--pdb`, `--pdb-symbols`); `aletheia-core` has no network code (no `std::net`, socket, or HTTP crate found). Python `aletheia/pdb.py` `fetch_pdb` GETs `<server>/<pdb>/<GUID><age>/<pdb>`, `msdl.microsoft.com` by default, with no confirmation, into `SymbolCache` (`%LOCALAPPDATA%/Aletheia/symbols`). |
| Crypto | `triage/signatures.rs` `scan()` finds four 16-byte constant prefixes (`aes_sbox`, `md5_sha1_init`, `sha256_k_le`/`_be`), AES-NI instructions, and one 12-instruction `chacha_quarter_round_shape`, at most 1,024 hits each for bytes and code. Nothing recognizes RC4, TEA, or XOR streams; no hit links a key operand. `ir::evaluate::Machine` (`map_memory(base, bytes, writable)`, `set_register`, `run(function, max_steps)`) already runs call sites for `ir/strings.rs`; `ir/calls.rs` `CallSite.arguments[]` (`Argument { position, register, value, callee_uses, minimum_object_size }`) reports `ValueOrigin::Constant { bits, definition }` beside `Forwarded`, `ForwardedRegister`, `Computed`, `Merged`, `Unknown`; `proven_constant` is `pub(crate)`. |
| Desktop | `functionCatalog.ts` `withLibraryFunctions()` merges by `body.rva`; the TS `LibraryFunction` type is hand-written. `App.tsx` `functionNames` applies library < public PDB < analyst and drops the name when an RVA has several PDB publics. `hideLibraries` is unpersisted `useState(false)` and filters before the search query, so hidden matches are not searchable (the selected one stays visible). `LibraryDetails` shows body, archive hash and offset, call-site bytes. `project.rs`: schema 1, `deny_unknown_fields`, no hide state. |
| Absent | Qt, Delphi, MFC/ATL maps, COM GUID naming, assert/panic strings, `cargo auditable`, inventories (searches for `staticMetaObject`, `TPF0`, `panicked at`, `dep-v0`, `AFX_MSGMAP`, `CLSID_` found nothing). `tools/win32_metadata/Program.cs` reads only the module MVID; it emits no GUIDs. |
| CycloneDX | Release SBOMs come from `cargo cyclonedx`/`npm sbom` (`release.yml`); `tools/prepare_release_assets.py` checks only `bomFormat`, `specVersion == "1.5"`, and references. The checklist's schema validation used an external tool; no schema or validator is in the repo. |
| CI | `ci.yml` (`windows-latest`) runs `cargo test --workspace --all-targets --locked`, clippy, and pytest after `pip install -e ".[dev]"`. All 55 `tests/ir_msvc.rs` tests are `#[ignore]` (the count was 43 earlier; Codex is adding tests; panic without MSVC), so CI never runs MSVC-built fixtures; `build_fixture` links `/NOENTRY /NODEFAULTLIB`. |

Re-read on 2026-11-26 against the checkout (Codex is editing `ir.rs`, `ir/win64.rs`, `ir/calls*`,
`ir/frame*`, `decompile*` today): the matcher constants, `library_functions.rs`'s single unit test,
`LoadConfig` fields, `MAX_RELOC_SLOTS`, `ValueOrigin`, `Machine`, and `resolve_import_slots` match
the table above; only the `ir_msvc.rs` count changed. T05 code reads `ir/calls.rs` and `ir/evaluate.rs`
only through `CallSite`, `ValueOrigin`, and `Machine`, so M15/M16 re-read them before starting.

Not verified: real-binary match counts (checklist only); that Rich `build` equals the toolset patch
(35207); that MSVC x64 jump tables sit inside the function's COMDAT.

## 3. Gap to best-in-class

| Tool | What it has (public documentation; not re-verified in this session) |
|---|---|
| IDA Pro | FLIRT: 32-byte relocation-wildcard prefix, CRC16 tail, length, referenced names in a trie; collisions resolved by hand (`.exc`). Large bundled collection; startup signatures find `main`. Lumina cloud metadata. |
| Ghidra | Function ID (`.fidb`): full and specific hashes over operand-masked instructions, parent/child relations break ties. Bundled Visual Studio databases; building one is manual. BSim. RTTI and Go analyzers. |
| Binary Ninja | SigKit (FLIRT-like trie with callee constraints), WARP (function GUIDs from masked blocks). Licenses not verified. |
| Specialists | Detect It Easy (compiler/packer ID). capa (FLIRT to skip library code). IDR (Delphi). `go version -m`, `cargo auditable`, syft (SBOM). cve-bin-tool (GPL-3.0; comparison only). |

Clearly better is possible on (1) **evidence** (bytes, mask, reference checks, alternatives,
provenance; FLIRT returns a bare name), (2) an **open reproducible corpus**, hash-only so proprietary
runtimes ship without code bytes, (3) **verified hiding** that closes the "relocated call patched
to payload" hole, (4) **inventory and SBOM** from the same evidence, (5) rebased T01 dumps. Far
behind on: one toolset, x64, relocation-free COMDATs, nothing under `/MD`, no x86/ARM64/ELF/Mach-O,
no fuzzy tier, no collision resolution or `main` detection, no framework metadata, no community,
no cipher structure beyond constants, no symbol-server fetch outside Python.

## 4. Design

### 4.1 Architecture and placement

```
 sets -> catalog -> matcher (prefix keys, masked SHA-256) -> resolve (refs, aliases) --+
 boilerplate (load config, unwind handlers, entry chain); namers; hints; ciphers ------+-> Report
 Report -> names (4.13: T13, T04 callee(), T15, T18) | components -> CycloneDX (T11) | library mask
```

New modules under `rust/aletheia-core/src/`: `identify.rs` (`run()`, `Report`),
`identify/{catalog,matcher,resolve,names,components,hints,ciphers,symbol_server}.rs`,
`identify/namers/{com,mfc_atl,qt,delphi}.rs`, `boilerplate.rs`, `pe/metadata/rust_panic.rs`; the
generator `src/bin/aletheia-sigtool/{main,archive,coff,emit}.rs` (auto-discovered beside
`src/bin/aletheia.rs`; documented commands already pass `--bin aletheia`); data in
`data/signatures/*.json`. `symbol_server.rs` only builds requests and checks responses; the
transport is T11's `aletheia-net`, so core stays network-free (per master plan C31).
`library_functions.rs` becomes a compatibility projection of `identify::Report` (current JSON
fields stay, new ones optional, the TS type keeps working). `identify` is a T13 `auto::Pass` (per
master plan C15) writing `Source::Signature` (C16 precedence, 4.13).

### 4.2 Signature set format (schema 2)

Canonical JSON: sorted keys and records, deterministic bytes, `deny_unknown_fields`.

```json
{"format":"aletheia-signatures","schema":2,"set":{"id":"msvc-x64-14.44.35207-md",
  "component":"msvc-crt","version":"14.44.35207","kind":"runtime","machine":34404,
  "toolchain":{"compiler":"msvc","build":35207,"flags":["/MD"]},"license":"LicenseRef-msvc-runtime",
  "mask_source":"coff_relocations","generator":{"name":"aletheia-sigtool","version":"0.3.0","sha256":"…"},
  "inputs":[{"name":"msvcrt.lib","sha256":"…"}],"recipe":"recipes/msvc.ps1",
  "version_markers":[{"before":"deflate ","token":"dotted","after":" Copyright"}]},
 "names":["__scrt_common_main_seh","main","…"],"signatures":[{"len":179,"prefix":16,
  "key":"01a98fe698518bf9","hash":"<32 hex>","mask":[[17,"rel32",1,"code"],[42,"rel32",null,"data"]],
  "names":[1],"src":[[0,14197319]]}]}
```

- **`mask`**: `[offset, kind, target name index | null, class]`. AMD64 `addr64` (8 bytes), `addr32`,
  `addr32nb`, `rel32`, `rel32+1`..`rel32+5`, `secrel`, `section` (2 bytes); I386 `dir32`, `dir32nb`,
  `rel32`, `secrel`, `section`. `ABSOLUTE` is ignored; other types drop the signature (counted).
  Class: `code`, `data`, `import` (`__imp_`), `unknown`. ARM64 adds a bit mask in M12.
- **`hash`**: first 16 bytes (hex) of SHA-256 over the body with masked bytes set to `0x00`.
  **`prefix`** is the largest of {32, 24, 16, 8} that is at most `len` and ends before the first
  masked byte; **`key`** = first 8 bytes of SHA-256 over it. With no mask-free 8-byte prefix,
  `prefix: 0` keys on the masked first `min(len, 32)` bytes. `prefix: 32`, empty mask = the v1 key.
- **Aliases**: identical `(len, mask, hash)` rows merge into one `names` list; `src` lists
  `(input index, file offset)`. **v1** converts in memory to `prefix: 32`, empty mask, digest
  compared on its first 16 bytes; duplicate v1 rows become alias sets.
- **Versioning**: unknown `format`/`schema` is rejected; schema 2 grows by optional fields only.
  Packs are a data-only `signature-pack` variant of T14's `aletheia-plugin.json` with no wasm
  SHA-256 (per master plan C33). T05 owns the catalog schema, T11 the exchange containers, T16 the
  registry index (agreed with T14 before T14-M12).

### 4.3 Matching

1. Per candidate, read up to 32 file-backed bytes in one executable section (existing `body_span`,
   `pe::codeview::mapped_offset`). Compute 4 prefix keys, plus one masked-head key per distinct head
   mask for `prefix: 0` sets (`MAX_SHORT_HEAD_MASKS`).
2. Verify at most `MAX_VERIFY_PER_CANDIDATE` hits: existing end rules (`.pdata` end, next range, one
   section, no overlap), then the masked hash over `len`. Two shapes the current rule rejects are
   counted, not guessed: a body running past its first `.pdata` range through chained unwind
   entries (`skipped.chained_range` until T07 follows chains), and a COMDAT whose trailing
   jump-table data lies past the `.pdata` end (accepted only if the signature records the code
   length; M1 decides from `libfix`).
3. Group per start: one signature and name → `Unique`; several names or signatures of one component
   → `AliasSet` (hide-eligible); several components → `ComponentAmbiguous`.

For v2 matches the compatibility `body_sha256` is the SHA-256 of the sample's matched bytes.

### 4.4 Reference verification and collisions (`identify/resolve.rs`)

For each mask entry of a matched body, decode the sample's field (`rel32+k` → `field_va + 4 + k +
disp`) and classify the target against the import slot map (`pe::resolve_import_slots` until
T02-M1, then T02's `ResolutionSet::by_slot` and `name_call_target`, adding delay slots and thunks;
per master plan C22, D33), same-pass identifications, and the recorded target name: `Confirmed`,
`Contradicted`, or `Unresolved`. An import target confirms only when T02 grades its name
`Declared`, `Proved`, or `Analyst`; `Emulated`, `Observed`, and `Matched` leave it `Unresolved`.
- A **contradicted** code or import reference, or a data reference landing in an executable or
  writable section where read-only data is expected, sets `ReferencesDiffer`: the name stays with a
  warning and is never hide-eligible (4.12). The analyst may still collapse it by hand after a
  "not recommended" warning, and the row keeps its badge (owner decision in the master plan's
  Operating constraints). Alias names whose recorded targets disagree drop.
- **Reference-derived names**: a code reference to an unmatched function (too short, or another
  body) names it from the signature, basis `ReferenceDerived`, not hidden by default (the FID and
  SigKit parent/child idea). Up to `MAX_RESOLUTION_ROUNDS = 4` rounds.
- Data references give labels such as `__security_cookie` and library globals for T06.

### 4.5 Boilerplate anchors (`boilerplate.rs`, x64 MSVC first, then x86)

| Role | Anchor and check |
|---|---|
| `__security_cookie` | `LoadConfig.security_cookie_rva` |
| `StackCookieCheck` / `Init` | Check: entry `cmp rcx, [rip+cookie]` then a conditional branch; caller prologue/epilogue (`mov rax,[rip+cookie]; xor rax,rsp; mov [rsp+n],rax` … `xor rcx,rsp; call check`) become `CookieSetup`/`CookieCheck` spans. Init: stores to the cookie RVA, called from the entry chain. |
| CFG slots and thunks | New `LoadConfig.guard_check_function_pointer`/`guard_dispatch_function_pointer` (T05-P4 adds them, T02-M7 consumes them, per master plan D10); the slot's file-backed initial value names `_guard_check_icall_nop`/`_guard_dispatch_icall_nop`; `call [rip+slot]` sites become `CfgCheck`/`CfgDispatchCall` spans (target in `rcx`/`rax`, `ecx` on x86). |
| `StackProbe` (`__chkstk`) | At least 2 call sites `mov eax, imm32 (>= 0x1000); call P; sub rsp, rax`, or a signature. T07 consumes it. |
| Exception handlers | `unwind::Info.handler_rva` targets: `__C_specific_handler`, `__GSHandlerCheck[_SEH/_EH4]`, `__CxxFrameHandler3/4`, by signature or via `seh::handler_import`. |
| Import / incremental thunks | T02 resolves import thunks (`api/thunks.rs`); boilerplate only tags them `Scaffolding{ImportThunk}`. ILT runs of 5-byte `E9 rel32` each become `ilt_<target name>`. T07 owns `this`-adjust thunks (per master plan C24, D9). |
| CRT entry chain | Entry → `*CRTStartup` (cookie init, jump) → `__scrt_common_main_seh`. User `main`/`wmain`/`WinMain` is the direct call whose arguments come from `__p___argc`/`__p___argv`/`_get_initial_narrow_environment` (imports under `/MD`, signatures under `/MT`) and whose result flows to `exit`, via `ir/calls.rs` argument evidence. DLLs: `_DllMainCRTStartup` → `dllmain_dispatch` → `DllMain`. |
| Rust entry | C `main` calls `std::rt::lang_start`; its function-pointer argument is the crate `main`. |
| No-return helpers | `__report_gsfailure`, `__fastfail` wrappers (T07) |

Output: `Identification { basis: Anchored, kind: Boilerplate(role) }` and `ScaffoldingSpan {
function_rva, kind, instructions: Vec<Span> }` for T04 folding. The same engine matches packer
entry stubs (`kind: "entry_stub"` sets, built statically from T17-M9's Tier B variants and never
executed), a soft OEP signal for T01. Kernel entry chains (`GsDriverEntry` → `DriverEntry`) and
WDK static libraries are not planned; T20 owns driver targets and may request them as sets.

### 4.6 Metadata namers and string hints

- **Go**: `runtime.*`, `internal/*`, and std (no dot in the first path element, `vendor/…`
  included) → `Runtime`; module prefixes from `GoBuildInfo.dependencies` → `Library{module@version}`
  (replacement noted); main module → user. Needs an iterator over all scanned functions, not the
  8,192 reported rows. `pcsp` decoding is new work in `go_symbols.rs`, exposed as T07's `SpOracle`.
- **Rust**: `pe/metadata/rust_panic.rs` reads `core::panic::Location` (relocation-backed `(ptr,
  len)` to a UTF-8 `.rs` path in read-only data, line, column; both field orders validated; one
  fixture per rustc layout). `/rustc/<40 hex>/library/<crate>/` gives the toolchain commit,
  `.cargo/registry/src/<index>-<hash>/<crate>-<semver>/` gives `crate@version`, `cargo auditable`
  `.dep-v0` is zlib-inflated under a 1 MiB cap, and demangled symbols classify crates. General Go
  and Rust pointer-plus-length strings are T18's; this reader takes only `Location` records.
- **COM**: extend `tools/win32_metadata/Program.cs` to emit interface `Guid` attributes and
  `CLSID_*` constants (Win32 metadata, MIT). Code-referenced 16-byte values that match are named
  `IID_*`/`CLSID_*`; `CoCreateInstance` arguments link the interface for T06. T20 consumes these
  names and the ATL maps below for its COM attack-surface inventory.
- **MFC/ATL**: `AFX_MSGMAP { pfnGetBaseMap, lpEntries }`, entries `{nMessage, nCode, nID, nLastID,
  nSig, pfn}` (32 bytes x64, 24 x86, zero-terminated, relocation-backed `pfn`) → `OnWmPaint`-style
  names, class from the RTTI vtable whose slot returns the map; ATL `_ATL_OBJMAP_ENTRY` and
  `_ATL_INTMAP_ENTRY` → COM class and interface maps.
- **Qt 5/6**: `QMetaObject` records validated by revision ranges per major version give class,
  signal, slot, property names; `static_metacall` switch cases (`switches.rs`) map indices to code;
  `Qt5Core`/`Qt6Core` imports give the major version.
- **Delphi/C++Builder**: VMTs by self-pointer validation, class-name ShortString, parent chain;
  published method tables give name → code; `TPF0` DFM resources in `RT_RCDATA` give component and
  event names (`Button1Click`); per-version field offsets, checked by fixtures.
- **String hints** (`identify/hints.rs`): `_wassert`/`_assert` arguments (message, file, line) as IR
  call-evidence constants; logging calls with an identifier-shaped `__FUNCTION__` argument; Rust
  `Location` references at `core::panicking::*` calls. They read `triage/strings.rs` now and T18's
  recovered strings once T18 lands.

Framework namers name **user** code (`kind: FrameworkMethod`), never hide-eligible. Both they and
string hints feed 4.13 as pending proposals. T05 names Go, Rust, and Delphi code but recovers no
runtime types; no track owns that yet (master plan Known gaps 6).

### 4.7 Component inventory and versions (`identify/components.rs`)

`Component { id, name, kind: StaticLibrary|Runtime|Toolchain|Framework|DynamicImport, version:
Option<VersionClaim{value, exact}>, evidence, functions_identified, set: Option<SetRef>, coverage:
{set_functions, matched, discriminating} }`. Version sources, strongest first: (1) Go build info
and `cargo auditable` (exact); (2) Rust registry paths and rustc commit via a bundled table with
provenance; (3) function-set discrimination across versioned sets, ties as a range; (4) markers in
a restricted grammar (literal `before`, token `dotted`/`hex40`/`date`, literal `after`) scanned with
`memchr::memmem`, never a regex from a set file; (5) Rich `build` → MSVC toolset, with "toolset X
has no loaded signature set"; (6) a DLL-name table (`libcrypto-3-x64.dll`, `Qt6Core.dll`, …).
`to_cyclonedx(&Inventory, sample_sha256) -> serde_json::Value` emits CycloneDX 1.5: the sample as
metadata component with its hash, `purl` where known (`pkg:golang`, `pkg:cargo`, `pkg:generic`),
`evidence.identity.methods` with a documented technique and confidence per basis, and
`evidence.occurrences` with RVAs. Schema validation is new (section 2): M4 vendors the schema and
validates a golden output with `jsonschema` in pytest. Managed assemblies (.NET references,
ReadyToRun, NativeAOT), embedded Python, and scripts are T19's; components T19 reports enter
`inventory` as one more evidence source.

**Seam for T20 and T11 (M17).** `components::records(&Inventory) -> Vec<ComponentRecord>` with
`ComponentRecord { library: String, version: Option<VersionClaim>, evidence: Vec<EvidenceRef>, purl:
Option<String>, kind }` and `EvidenceRef { source, span: Option<Span>, claim }` (`source`: `GoBuildInfo`,
`CargoAuditable`, `RegistryPath`, `SetDiscrimination`, `Marker`, `RichBuild`, `DllName`, `Managed`;
`claim` per C4). Order is deterministic (library, version, first evidence offset); an unknown version
is `null`, never guessed; `--components --json` serializes the same list with `schema: 1`. T20's
vulnerable-component report matches `library` plus `version` (and `exact`) against advisories; T05
does no advisory lookup, ships no advisory data, and the inventory leaves the machine only through an
analyst action (T11 export or lookup). T20 lists no milestone for that report yet (Known gaps), so the
record type is the contract, and `to_cyclonedx` is built on it, not beside it.

### 4.8 Signature sources, packs, and the community repository

- **`aletheia-sigtool build`**: COFF `.lib`/`.obj` COMDATs (`/Gy` is implied by `/O2`); non-COMDAT
  code sections split at function symbols only when every body is determined, else dropped and
  counted; GNU `.a` and `.rlib` with COFF members, split the same way; `--from-pe X.exe --pdb X.pdb`
  with PDB bounds and decoded masks (out-of-body `rel32`/RIP targets plus base-relocated bytes,
  `mask_source: decoded`). Short-import members are skipped. Output is byte-deterministic for any
  input order. `--emit-v1` reproduces today's catalog (COMDAT-only, Python ordering).
- **Trust**: `bundled` (in this repository, reproducible from recorded input hashes and recipe
  wherever the inputs exist) and `reproduced` (pack CI regenerated it byte for byte) are
  hide-eligible; `contributed` (no reproducible recipe, e.g. licensed Delphi) and `local` are not,
  unless the analyst trusts the set through a confirmation that names the risk ("hides code on
  signatures nobody reproduced; not recommended").
- **Community repository** (`aletheia-signatures`, governance T16): `sets/<component>/<version>/
  <target>/<flags>/{manifest, catalog, recipe}`; recipes pin a vcpkg baseline and triplet
  (`x64-windows-static`, `-static-md`) or toolchain; CI rebuilds changed sets and diffs bytes; the
  index pins pack SHA-256s, fetched only by explicit `aletheia plugin install` (T14-M12, through
  T11's `aletheia-net`, per master plan C31). Bundled ≤ 8 MiB per set.

### 4.9 Presentation contract (implemented by T15)

- **Classification** `User`, `Library{component}`, `Runtime{component}`, `Scaffolding{role}`, or
  `Unknown`, with `basis` and `hide_eligible`, grouped with counts (ROADMAP progress item). Before
  M3 groups stay visible; after, hide-eligible ones collapse by default, never removed. Unlike
  today's filter, search covers collapsed functions with a badge; selecting one reveals it.
- **Pseudocode** shows name and component via T04's `callee(va) -> CalleeInfo{name, prototype,
  noreturn, library}`. **Evidence panel**: set id, trust, inputs, bytes with masked fields
  highlighted, reference table (offset, kind, expected, observed, outcome), aliases, runner-ups.
- **Persistence**: `accept`, `reject: not library`, and collapse state are T11 journal `Ext` kinds
  (`ident.decision`, `ident.collapse`, `ident.name_reject`) in `journal::kinds::KNOWN`, keyed by
  RVA plus sample SHA-256 with the signature id in the value, stored through T13's database
  `event` table (per master plan C13, C15, D11). No interim project field. A rejection wins.
- **Names** come from the one resolver in 4.13.

### 4.10 Public seams

- `identify::run(&AnalysisSnapshot, raw: &[u8], &Options{sets, functions?, imports?, tiers,
  budget}, Cancellation) -> Result<Report, Cancelled>`; `Report::{identification(rva),
  is_hide_eligible(rva), scaffolding(function_rva), library_mask()}` for T01 (entry-stub OEP hint),
  T03, T04 (folding), T07, T10, T11, T12 (per master plan C24).
- `catalog::SetCollection::{bundled(), add(bytes, Origin) -> SetStatus}` (T14, T16);
  `names::{resolve(&NameInputs) -> NameTable, propose(Candidate)}` (T14, T15, T18, T19, later T13);
  `components::{inventory, records, to_cyclonedx}` (T11, T20; `records` is the M17 seam); `boilerplate::Report` `StackProbe` and
  no-return roles (T07); `ciphers::Report` (T04-M11, T09, T11, T18); an `AbiOracle` from
  component+symbol to a prototype via T06; `go_symbols` `pcsp` as `SpOracle` (T07).
- Consumed (milestone ids in section 5): T02 `ResolutionSet::by_slot` (C22), T13 `auto::Pass`
  (C15), T11 journal (C13) and T11-M18's `aletheia-net` symbol-server provider (C31), T14 proposals (C14), T04-P2 loop forest (C7),
  T01 recovered snapshots, T10 fingerprint index (unchanged by `call_effects`, C20), T17 (C29, C30).

### 4.11 Budgets (defaults; each exhaustion is counted in `coverage`)

| Item | Budget |
|---|---|
| Set file / loaded sets / signatures / names per set / name length | 64 MiB / 64 / 4,000,000 / 1,000,000 / 512 bytes |
| Body length | 16–16,384 bytes; under 32 needs a confirmed reference; at least 12 distinct and 16 unmasked bytes |
| Mask entries / aliases / short-head masks / verifications per candidate | 512 / 64 / 4,096 / 64 |
| Hashed bytes per run / resolution rounds / reported identifications | 512 MiB / 4 / 65,536 |
| Marker hits / `.dep-v0` inflate | 64 per marker / 1 MiB output, 100:1 ratio |
| Framework parsers / Rust `Location` | 1,024 Qt meta-objects, 4,096 MFC entries, 2,048 Delphi VMTs / 65,536 scanned, 8,192 reported, 4,096-byte paths |
| Name alternatives per RVA / pending proposals per run | 4 (C16) / 16,384 |
| Symbol fetch | 1 request per confirmation; response ≤ 128 MiB (`MAX_PDB_BYTES`); 120 s |
| Cipher loops per run / evaluator steps per test / test inputs | 4,096 / 65,536 / 8 |

### 4.12 Diagnostics and security

- **`Coverage`**: `candidates`, `tested`, `skipped{not_file_backed, overlap, inside_other_range,
  head_unavailable, chained_range}`, `verify_budget_hits`, `alias_sets`, `component_ambiguous`,
  `references_differ`, `omitted_by_limit`, `unindexed_signatures`, `sets[]{id, sha256, trust,
  status}`, `missing_toolset_sets[]`, `reference_scan`, `names{applied, pending, suppressed}`,
  `ciphers{loops, labeled, tested, budget_hits}`, `symbol_fetch{previewed, declined, mismatched,
  oversize, unsupported}`. A full run never implies the rest is user code.
- **Hostile input**: samples are read as file-backed spans with checked arithmetic, no unbounded
  inflate, nothing executes; Rust `Location` paths may hold user names, so T11 treats them as
  sensitive. Sets get strict schema and size caps, in-`len` non-overlapping masks, printable names,
  no regex or code, and pack hashes verified before load (signing follows T14). A fetched PDB is
  read only by the bounded `debug_types` readers, after the identity check.
- **Hide-by-mislabel**: a mask cannot see relocated fields, so an attacker could redirect a CRT
  helper's `call` to a payload and hope it is hidden. Reference verification (4.4) blocks automatic
  hiding; hidden groups always show counts; a hidden function hit by a capa rule is surfaced.

### 4.13 Name proposals: one pipeline

M3 builds one pipeline in `identify/names.rs`; M4, M8 to M11, and M13 to M16 feed it, and T18
uses it for string-derived names.
- **Sources** emit `names::Candidate { rva, name, source, basis, evidence, strength, origin }`.
  Applied bases: `Imported` (Go `pclntab` and Rust symbols from M4, a fetched PDB from M14), then
  `Exact`, `AliasSet`, `Anchored`, `ReferenceDerived` (M1–M3) as `Signature`. Pending bases:
  `FrameworkMetadata` (M9–M11), `StringHint` (M8), `StringDerived` (T18), `CipherRole` (M15, M16),
  `Fuzzy` (M13).
- **Scoring** (`names::resolve`): C16 source (`User > Imported > Signature > Analysis > Default`),
  then basis in that order, then `strength` (confirmed references and unmasked bytes, validated
  records, independent agreeing strings), then name bytes. Four alternatives per RVA are kept (per
  master plan C16); several PDB publics at one RVA (ICF) form an alias set; a pending basis never
  displaces an applied name.
- **Evidence**: byte and instruction spans plus the string, record, or set behind the name, and a
  C4 claim label. No span, no candidate.
- **Review**: pending candidates go to T14's `aletheia-edit-proposals` sidecar (per master plan
  C14) and T15's review panel. Accepting appends a journal op (C13) and the name becomes `User`; a
  rejection is journaled as `ident.name_reject` on `(rva, name, basis)` and not proposed again.

T18 submits names only through `names::propose`, with spans to the string and its referencing
instruction, and never writes names directly; T19 may use the same seam. The resolver serves CLI,
MCP, and desktop (replacing `App.tsx` `functionNames`) and moves under T13's database.

### 4.14 Symbol-server PDB fetch (M14)

Split with T11 as master plan G3 recommends (D39 stays open until the owner confirms).

- **T11-M18 owns the network side**: the `symbol-server` provider on `aletheia-net`, the
  confirmation (a risky action: off by default, labeled as revealing which build is analyzed, one
  explicit confirmation per request), the egress log, the `.part` file, the 128 MiB and 120 s
  limits, the local symbol cache, and the CLI (`aletheia intel symbols <sample> --confirm-egress`).
  No default server: the analyst names one in user settings, never in a project or bundle. HTTPS
  only.
- **T05-M14 owns the request and match side**, in `identify/symbol_server.rs`, which is pure and
  does no I/O: `request(&Rsds) -> Result<SymbolRequest, RequestError>` builds
  `<name>/<GUID as 32 uppercase hex><age as hex>/<name>` from `pe::codeview::read`'s `Rsds`, the
  layout of `aletheia/pdb.py` `RSDSInfo.key()` and `SymbolCache`, with the RSDS name reduced to its
  last component and hostile names refused; `verify(&SymbolRequest, bytes_path) ->
  Result<VerifiedPdb, Error>` runs `debug_types` `open_matched` (GUID, linker age, machine) and
  reads `PublicSymbols` with its `pdb_sha256`. T11-M18 calls `request` before sending and `verify`
  before caching, so the cache never holds an unverified PDB. Verified publics enter 4.13 as
  `Imported`; types use the existing `--pdb` path. The project records `pdb_sha256` and identity;
  the cache path goes only in T11's `local` section (C13).
- Python `fetch_pdb` stays outside `aletheia-net` with its default server (T11 §4.5);
  `docs/limits.md` says so. If the owner instead keeps all of it in T11, M14 is withdrawn and
  `request`/`verify` move into T11-M18 unchanged.

### 4.15 Cipher structures beyond constants (M15, M16)

`identify/ciphers.rs` adds loop-level recognizers over v1 IR (C1; one `ir2` adapter later) on
T04-P2's loop forest (per master plan C7), beyond `triage/signatures.rs`'s constants and ChaCha
shape: RC4 KSA (a 256-iteration identity fill, then `j = (j + S[i] + K[i mod n]) & 0xff` with a
swap) and PRGA (swap, then `S[(S[i] + S[j]) & 0xff]` XORed into a buffer); TEA and XTEA (32 cycles
or unrolled, `sum` stepping by `0x9E3779B9` or down from `0xC6EF3720`, shifts by 4 and 5, key
words by constant index or by `sum & 3` and `(sum >> 11) & 3`); and, in M16, XOR streams that store
`buf[i] ^ k` with `k` from a key array at `i mod n`, a rolling register (affine or xorshift update),
or the previous output byte (whose initial value is the IV). A hit is `Identification { basis:
Structural, kind: Cipher { algorithm, role } }` with `CipherOperands { key, iv, state, buffer,
length }`; each `OperandLink` holds the reading instructions, the location (parameter, stack slot,
global, register), and per direct caller the `ir/calls.rs` `ValueOrigin::Constant` resolved to a
file span. A shape match is **heuristic**; it is **tested on N inputs** (C4) when the whole function
lifts and `ir::evaluate::Machine` matches an in-test reference on 8 seeded inputs. Hits are never
hide-eligible; role names are pending proposals (4.13). T04-M11 renders them, T11 config
extractors read key and IV links (B14's 32-byte export cap applies), T18 uses XOR-stream links for
string decoding, and T09 may prove them. Master plan G4 recommends a T04 idiom pass instead
(decision 6). Vectorized XOR loops at `/O2` are recognized only where the lifter models their
vector operations (T13-M4 for `ir2`); the rest are counted, not guessed.

### 4.16 Rejected alternatives

**FLIRT `.pat`/`.sig` as the native format**: literal code bytes (blocks redistributing proprietary
runtimes), hand-resolved collisions, no component, version, or provenance; `.pat` import stays a
user-local loader (M13). **IR similarity as the primary matcher**: lower precision for a feature
that hides code, and `fingerprints.rs` skips unknown effects (much of OpenSSL's vector code); it
stays a suggestion-only tier fed by T10.

## 5. Milestones

MSVC-built tests are `cfg`-gated and `#[ignore]`d, build in scratch directories, commit no binaries,
and run with `-- --ignored`; they use `rust/test-support/msvc.rs` (T17-P3) when it exists, otherwise
a private copy modeled on `ir_msvc.rs`, and nobody creates `msvc_fixture.rs` (per master plan C30).
CI runs only synthetic tests. T05 tests analyze fixtures and never execute them, so the Tier A/B
execution rules do not restrict them. Ground truth: PDB publics (`pdb_public_symbols`) plus DBI
section contributions (`pdb` 0.8.0 `section_contributions()`), as T17-M3 records them.

| Id | Deliverable | Acceptance check | Depends on | Size |
|---|---|---|---|---|
| T05-M1 | Schema 2, masked matcher, `aletheia-sigtool`, bundled MSVC x64 14.44 `/MT` and `/MD` sets (adds static members of `msvcrt.lib`, `vcruntime.lib`, `msvcprt.lib`). Python reads schema 2 (masked matcher in `signatures.py`; `pyproject.toml` package-data and `release_check.py` cover `data/signatures/*.json`; the `release_check.py` edit lands in an agreed order with T16-P1). | `tests/identify_msvc.rs` (ignored): compile `libfix.c` `/O2 /Zl` into `libfix.lib` (12 functions with `rel32` calls, RIP data, a `switch` jump table, an identical-body pair, a 12-byte wrapper), run `CARGO_BIN_EXE_aletheia-sigtool`, link `app_a` (`/MT`) and `app_b` (`/MD`, reversed object order) with `/DEBUG /OPT:REF,ICF`. Every libfix function of at least 16 bytes is identified at its PDB RVA in both (the folded pair as one alias set holding both names); zero labels disagree with PDB publics. CRT labels in `app_a` exceed the `--emit-v1` catalog's count on the same file; in `app_b` they cover every function whose DBI contribution is a static `msvcrt.lib`/`vcruntime.lib` object and that passes the size minimums. `pytest tests/test_signatures.py` and `release_check.py` pass. | P1, P2 | M |
| T05-M2 | Boilerplate anchors, CRT chain to `main`/`DllMain`, exception-handler roles, ILT thunks, scaffolding spans in `--library-functions` JSON | `tests/boilerplate_msvc.rs` (ignored): `boilerplate.c` with two functions holding 8 KiB locals and one function-pointer call, built `/GS /guard:cf` as `/MT`, `/MD`, `/INCREMENTAL`, and DLL, plus a `/DYNAMICBASE:NO` build without `/guard:cf`. Each role's RVA and `main`/`DllMain` equal the PDB public; each ILT entry's target equals its PDB public; CFG spans equal the `call [slot]` sites inside PDB-bounded functions. Results are identical when the PDB is not given to the analysis. | P4, M1; T02-P1 (thunk tags) | M |
| T05-M3 | Reference verification, alias narrowing, reference-derived names, the 4.13 pipeline and `names::resolve`, classification counts | A temp copy of `app_a` with one CRT helper's `rel32` patched to a user function reports `ReferencesDiffer`, `hide_eligible=false`. `app_a` calling `std::legendre` for `double` and `long double` keeps the `legendre_next` alias set. libfix's 12-byte wrapper is `ReferenceDerived` from its caller. Resolver unit tests cover each precedence step, the several-publics case, and a pending basis that does not displace an applied name; a frontend test (app tree, agreed with Codex first) asserts `functionNames` equals the resolver JSON for a recorded fixture. | M1; T02-M1 (optional, C22) | M |
| T05-M4 | Inventory (Go, Rust, DLLs, Rich, markers); Go classification over all scanned functions; `pcsp`; Rust `lang_start` main; `--components` CycloneDX 1.5; relocation index for these readers no longer capped at 8,192 slots | Synthetic: `.dep-v0`, registry paths, Go classification, `pcsp` deltas. `ALETHEIA_TEST_GO`-gated (Go and rustc builds come from T17-P7's `go_build`/`rustc_build` in-test, and from T17-M21's recipes with `components[]` truth for corpus scoring): a Go fixture with two `replace`d local modules lists both with required version, replacement, and function counts; in every fixture function the decoded `pcsp` value changes exactly by the immediates of the decoded `SUBQ`/`ADDQ $n, SP` (and `PUSHQ`/`POPQ BP`) instructions. A `rustc -O` fixture's `Location` lines match the source, its `/rustc` commit equals `rustc -vV`, and its user `main` is named. A Rust test renders a synthetic PE (Go build info plus `.dep-v0`) and compares bytes with the committed `tests/goldens/components.cdx.json`; pytest validates that golden against the vendored `bom-1.5.schema.json`. | P3, M1; T17-P7 (Go and rustc builders), T17-M21 (scoring) | M |
| T05-M5 | Desktop grouping, collapse-by-default, search over collapsed functions, evidence panel, decisions persisted as journal `ident.*` kinds (4.9) | Frontend tests: groups and counts; a collapsed function found by search with a badge; a rejection persisted across reopen. Recorded Windows walkthrough on `app_a`. App-tree work is agreed with Codex first. | M3; T15-M5, T15-M9 (view registry, evidence adapters), T11-M1 (journal kinds), T13-M9 (database) | M |
| T05-M6 | Packs: zlib, SQLite, OpenSSL, curl, compiled Boost, Rust `std` (3 versions each), MinGW-w64 CRT/libgcc/libstdc++; version discrimination; `score/t05_library.rs` | Corpus programs for two zlib and two SQLite versions, fetched by pinned commit and SHA-256 through T17's `build --fetch` (an owner-approved networked step) and built with the `msvc-o2-mt` recipe; T17-M26 supplies those programs, their recipes, and DBI-contribution truth, so M6 adds none (OpenSSL, curl, Boost, and Rust `std` still need entries M6 brings under T17's formats). The inventory picks each version and lists discriminating functions or markers. `score/t05_library.rs` (C29) reports hide-eligible precision against T17-M3 truth (`functions[].library` from DBI contributions) of at least 99.5%; recall recorded per component. | M1, M3, M4; T17-M3 (truth v1), T17-M4 (scorer framework), T17-M26 (zlib and SQLite corpus) | L |
| T05-M7 | Community repository, reproducible CI, trust levels, local sets from `.lib` and PE+PDB | A local pack installs; a pack with one changed byte is refused as that pack and loads only as a `local` set after a warning (it names, never hides); an unreproduced pack names but does not hide unless the analyst confirms trust; CI regenerates one pack byte for byte. | M1, M6; T14-M12, T16-M9 (in that order, per master plan D30) | M |
| T05-M8 | Assert, log, and panic string hints as pending proposals (4.13) | An `assert` fixture yields `fixture.c:12` on the right function, linked to call and string spans; a Rust fixture yields file:line hints; the name table is unchanged until a proposal is accepted. | M3, M4; T14-M2 | M |
| T05-M9 | COM GUID table (Win32 metadata generator extension), GUID naming, MFC/ATL maps | `CoCreateInstance(CLSID_ShellLink, IID_IShellLinkW)` names both GUIDs; the table records its winmd SHA-256; synthetic message-map PEs pass; an env-gated MFC fixture names its handlers. T20 consumes the names and maps. | M3; T06 (optional) | M |
| T05-M10 | Qt 5/6 meta-objects | Synthetic Qt5 and Qt6 records pass; `ALETHEIA_TEST_QT`-gated fixture slots map to code. | M3 | M |
| T05-M11 | Delphi/C++Builder VMT and DFM handlers | Synthetic DFM and VMT pass; `ALETHEIA_TEST_DELPHI`-gated `Button1Click` resolves. | M3; T07-M9 (x86) | L |
| T05-M12 | x86 and ARM64 PE sets (bit-granular ARM64 masks) | x86 `libfix` repeats the M1 assertions; x86 `cl` comes from T17-P6's `msvc_x86_cl` (no private locator), with corpus scoring on T17-M17's `msvc-x86-*` variants. ARM64 synthetic `BRANCH26` and `PAGEBASE_REL21` masks match; a real ARM64 build uses T17-P6/P7 and T17-M20. | M1; T13-M5; T17-P6 (builders), T17-M17 and T17-M20 (corpus scoring) | L |
| T05-M13 | Fuzzy tier via T10, `.pat` importer | A `/O1` rebuild of `libfix` is suggested but not hidden; a `.pat` fixture loads locally and is refused for bundling. | M3; T10-M7 | M |
| T05-M14 | Request and match side of the opt-in symbol-server fetch (4.14), no I/O: `symbol_server::request(&Rsds)` from CodeView GUID and age, `verify` of the fetched PDB through `open_matched` (GUID, linker age, machine) and `PublicSymbols`, verified publics into 4.13 as `Imported`, `symbol_fetch` counters in `Coverage`. T11-M18 supplies transport, confirmation, egress log, cache, limits (128 MiB, 120 s; `.pd_` CAB and `file.ptr` answers reported unsupported) and the CLI, and calls `request` and `verify` | Core unit tests, no network: the path for the `pe/metadata/tests.rs` RSDS record matches `RSDSInfo.key()`'s layout; hostile names (`..`, separators, control characters, 256 bytes, empty) are refused; a PDB with a different GUID or age fails `verify` with `IdentityMismatch` and yields no names; a truncated or oversize file fails with a typed error; a matching PDB yields `Imported` candidates that outrank a `Signature` name for the same RVA. Ignored MSVC test: a `/DEBUG` fixture's PDB passed to `verify` gives the same `PublicSymbols` (same `pdb_sha256`) as `--pdb-symbols` on the local file. With T11-M18 landed: its mock serves that PDB, the default configuration and a denying `Confirm` make zero connections, and `aletheia-core` still passes T11's `std::net` guard. | M3; T11-M18 | S |
| T05-M15 | Cipher structures beyond constants: RC4 KSA and PRGA, TEA and XTEA (encrypt and decrypt), with key, IV/state, and buffer links and C4 labels (4.15) | `tests/ciphers_msvc.rs` (ignored): `tests/fixtures/ciphers.c` built `/O1` and `/O2` as a Tier A DLL; each cipher function is labeled at its PDB RVA with algorithm and role; key and buffer links name the right parameter and, at each direct caller with a constant key, that key's `.rdata` span; fully lifted functions are `tested on 8 inputs` against the in-test reference. A near-miss suite (altered delta, shift 3 for 4, 255-entry state, missing swap) gets no label. Synthetic IR tests cover each recognizer and the step budget. | M3; T04-P2 (loop forest); T14-M2 (role-name proposals) | M |
| T05-M16 | Custom XOR keystream loops: repeating-key, rolling-register (affine or xorshift), and output-chained streams, with key, seed/IV, buffer, and length links | `ciphers.c` gains three XOR streams; each is labeled with its stream kind, its key or seed operand, and, for the chained form, its IV; the first 16 bytes of each fixture's constant ciphertext decoded through `ir::evaluate::Machine` equal the source plaintext. A `memcpy` loop and an XOR-accumulate checksum get no label. T18 consumes the links. | M15 | M |
| T05-M17 | Component-inventory seam for T20 and T11 (4.7): `ComponentRecord`/`EvidenceRef`, `components::records`, `schema: 1` JSON from `--components --json`, `to_cyclonedx` rebuilt on the records; the seam is documented in `docs/native-analysis.md` | Rust tests on synthetic PEs (Go build info plus `.dep-v0` plus a Rich header plus a `Qt6Core.dll` import): `records` equals the committed `tests/goldens/component_records.json` byte for byte; two runs and a reordered input give identical order; a component with no version evidence has `version: null`; every record has at least one `EvidenceRef` with a C4 claim, and a span where the source is a file region; `to_cyclonedx` still matches M4's golden. A source-level test asserts `components.rs` imports no network module and holds no advisory data. | M4 | S |

## 6. First work packages

Builds follow the master plan's build rules (own `CARGO_TARGET_DIR`, serialized, scoped runs), and
`lib.rs` module lines go through its module-line ledger, not hand merges.

**T05-P1: Schema-2 loader and relocation-masked matcher.** *Parallel: yes (one ledger `lib.rs` line).*
- Goal: load v1 and v2 sets, index by prefix keys, verify masked bodies, merge aliases. Matches gain
  optional `set_id`, `masked_bytes`, `basis`; the report gains an optional `alias_sets` list. Alias
  sets stay out of `matches` (still counted in `ambiguous_candidates`) until M5 can show them, so the
  desktop never displays a guessed name.
- Files: create `src/identify.rs` (declares only `catalog`, `matcher`), `identify/catalog.rs`,
  `identify/matcher.rs`; modify `library_functions.rs` (delegate; bundled v1 data stays in use; keep
  `match_body`/`Signature` as thin wrappers or port the existing test's five assertions with the
  same meaning) and `lib.rs` (one `pub mod identify;`). Do not touch `rust/aletheia-app/**`, both
  catalog copies, `aletheia/**`, `tools/**`, `analysis.rs`, `project.rs`, `pe/**`, `triage/**`,
  `Cargo.toml`.
- Tests: bundled v1 loads, duplicate rows become alias sets; each hostile set (unknown field, schema
  3, wrong machine, mask past `len`, overlapping masks, `len` 20000, a control character in a name,
  65 aliases) gives a distinct `SetStatus`; on a synthetic PE one body with `E8 rel32` and
  `48 8D 05 disp32` at two RVAs with different field bytes matches one v2 signature at both; a
  flipped unmasked byte does not; each prefix class 8/16/24/32 and `prefix: 0` matches;
  verify-budget exhaustion is counted.

**T05-P2: `aletheia-sigtool` generator.** *Parallel: yes.*
- Goal: a deterministic COFF archive/object reader with hand-written bounds checks (the `lib.rs` "no
  external PE parser crates" pillar): COMDAT code sections with relocations and `NRELOC_OVFL`,
  symbol-split non-COMDAT code sections (4.8), AMD64/I386 relocation types to mask kinds, target
  names and classes, alias merging, 4.2 JSON. `--emit-v1` uses the Python generator's ordering
  (archives by lowercase basename, rows by tuple, compact ASCII JSON plus newline).
- Files: create `src/bin/aletheia-sigtool/{main,archive,coff,emit}.rs` only; Cargo auto-discovers
  it. Do not touch `lib.rs`, `Cargo.toml`, `identify/**`, data files,
  `tools/build_library_fingerprints.py`, `rust/aletheia-app/**`. The masked-hash rule is restated
  (a bin sees only the public API); M1 moves it into `identify::catalog` and cross-checks.
- Tests (`cargo test -p aletheia-core --bin aletheia-sigtool`, synthetic object builder): COMDAT with
  `REL32`/`ADDR32NB`/`ADDR64`; identical-body alias; non-COMDAT section with two function symbols
  (two bodies in v2, none with `--emit-v1`); short-import member skipped; `NRELOC_OVFL`; reversed
  input order gives identical bytes; hostile inputs (truncated header, size beyond file, string
  offset out of range, symbol-count overflow, relocation outside the member). An ignored MSVC test
  checks `--emit-v1` on installed 14.44.35207 archives reproduces the bundled catalog byte for
  byte, printing a skip when that toolset is absent.

**T05-P3: Rust panic `Location` and crate path metadata.** *Parallel: yes.*
- Goal: `pe/metadata/rust_panic.rs` reads relocation-backed `Location` records (4.6) and groups them
  into rustc commits, `crate@version` entries, and local paths, exposed as
  `pe::metadata::Report.rust_panics: Option<RustPanics>` (visible via `--pe-metadata`). It takes
  `&report.relocations` like `msvc_rtti::read`; when that scan hit its 8,192-slot cap it reports a
  partial result with a warning (M4 lifts the cap). Budgets per 4.11, omissions counted.
- Files: create `src/pe/metadata/rust_panic.rs` with in-module tests; modify `pe/metadata.rs`
  (module, re-export, field, call in `inspect` after `relocations`; T02-P1 also edits it, the second
  to land rebases). Do not touch `pe/metadata/tests.rs`, `tables.rs`, `lib.rs`, `Cargo.toml`,
  `identify/**`, the app.
- Tests: a synthetic image with `.rdata` strings, `Location` records, `DIR64` relocations; negatives
  for non-UTF-8 text, a path not ending in `.rs`, an oversize length, a pointer into an executable
  or writable section, a duplicate relocation, line 0, and a capped relocation scan reported as
  partial. Optional ignored `tests/rust_panic_fixture.rs` compiles
  `tests/fixtures/rust_panic/main.rs` with `rustc -O` and checks line numbers and the commit.

**T05-P4: CFG pointer fields and boilerplate anchors.** *Parallel: yes (one ledger `lib.rs` line).*
- Goal: add `guard_check_function_pointer` and `guard_dispatch_function_pointer` (slot RVA and span)
  to `LoadConfig` with `serde(default, skip_serializing_if)`; this package owns the fields and
  T02-M7 consumes them (per master plan D10). Create `boilerplate.rs` with
  `recognize(&AnalysisSnapshot, raw, Cancellation) -> Result<Report, Cancelled>` for the cookie,
  cookie check and init, CFG slots and nop targets, `__chkstk` by call-site shape, and
  exception-handler roles from `unwind::Info.handler_rva`, with spans, coverage, and warnings;
  `LoadConfig` comes from `snapshot.pe_metadata()`. Thunk tags, the CRT chain, ILT, and CLI wiring
  wait for M2.
- Files: modify `pe/metadata/tables.rs`, `pe/metadata/tests.rs` (x64 `0x70`/`0x78`, x86
  `0x48`/`0x4C`; a declared size too small for the fields gives `None` without a warning; a slot
  outside the image warns), and `lib.rs` (one line). Create `src/boilerplate.rs` with synthetic
  byte-sequence tests, and `tests/boilerplate_msvc.rs` plus `tests/fixtures/boilerplate.c` (ignored;
  CRT-linking builds through `rust/test-support/msvc.rs` once T17-P3 lands, else a private copy
  modeled on `ir_msvc.rs`, per C30), checking roles against `pdb_public_symbols`. Do not touch
  `identify/**`, `library_functions.rs`, `cli/**`, `analysis.rs`, the app.

Documentation (`docs/native-analysis.md`, `docs/limits.md`, the checklist) changes in each
milestone's integration package, not in P1–P4.

## 7. Risks and open decisions

Risks:
- **False positives**: under 32 bytes needs a confirmed reference; entropy and unmasked minimums;
  aliases reported, not forced; precision measured on T17. **Drift** (toolset, flags, LTCG/LTO/PGO):
  per-toolset sets, Rich-based missing-set diagnostics, per-component coverage, "component present
  (marker), functions unmatched". Rust generics and inlined `std` are monomorphized into user crates
  and never match `.rlib` bodies. **Body-end rules** (4.3) may suppress matches; M1 measures this.
- **Hostile sets**: fuzz the loader with the `rust/test-support/mutations.rs` pattern;
  hide-by-mislabel per 4.12. **Layout churn** (Rust `Location`, Qt, Delphi): version-gated
  validators refuse unknown layouts, one fixture per version.
- **Python parity**: M1 changes `signatures.py`, `pyproject.toml`, `release_check.py` together;
  anything Rust-only goes in `docs/limits.md`. **Memory and size**: about 40 bytes per record plus a
  mask arena, measured in M6 (binary cache keyed by set SHA-256 only if a 1M-record load exceeds
  1 s); `include_str!` sets grow the CLI and desktop binaries.
- **CI coverage**: MSVC, Go, Qt, Delphi fixtures are ignored or env-gated, so CI proves only
  synthetic logic; multi-toolset bundled sets need side-by-side MSVC toolsets (not verified on
  `windows-latest`). Go without `pclntab` (garble) gets no names; Go runtime packs are deferred.
- **Truth recipes**: T17 now plans them (`msvc_x86_cl` in P6 and M17 for M12, Go and rustc in P7
  and M21 for M4, zlib and SQLite in M26 for M6). Left for T05: OpenSSL, curl, Boost, and Rust `std`
  corpus entries in M6, which it brings under T17's formats.
- **Symbol fetch**: the request reveals which build is analyzed (the preview says so); Microsoft's
  symbol-server terms are not verified. **Cipher false positives** on copy, checksum, and
  permutation loops: the M15/M16 near-miss suites gate them, and shape-only hits stay heuristic.

Decisions for the project owner (master plan ids in parentheses):

| # | Question | Recommendation |
|---|---|---|
| 1 | Redistribute hash-only catalogs from Microsoft (and Embarcadero) libraries? (L1) | Keep MSVC bundled, as today, after a short legal check; Delphi community-only; never code bytes |
| 2 | Retire `build_library_fingerprints.py`? (A21) | Yes, once `--emit-v1` reproduces it byte for byte |
| 3 | Default hide policy (B7); repository and signing (A21) | Collapse, never remove; `bundled`/`reproduced` sets with verified references only; from M3; the analyst may override per function or set after a warning. A separate `aletheia-signatures` repo under the project organization, signed with T14's plugin scheme |
| 4 | Name precedence | Settled by master plan C16 and D6: one resolver in core, then T13; toolchain symbols, Go `pclntab` included, are `Imported` above `Signature`; T07 reorders its `Basis` |
| 5 | IDA `.sig`? WARP? Bundled cap? (A21) | No `.sig`; `.pat` text only, local. Evaluate WARP after M3 once its license and spec are known. 8 MiB per bundled set; larger sets ship as packs |
| 6 | Owners of symbol-server fetch and cipher recognition? (G3, G4) | Split G3 as the master plan recommends: T11-M18 owns the provider, confirmation, egress, cache, and CLI; T05-M14 owns the request, the identity check, and the `Imported` names, and depends on T11-M18. T05 keeps M15/M16 with T04-M11 rendering. If the owner puts all of G3 in T11, M14 is marked withdrawn and its `request`/`verify` move into T11-M18; if G4 goes to T04, M15/M16 are withdrawn |

## 8. Dependencies and licenses

New crates for M1–M3: none. In the tree already (licenses verified in local registry manifests):
`sha2` 0.10.9 (MIT OR Apache-2.0), `iced-x86` 1.21.0 (MIT), `memchr` 2.8.3 (Unlicense OR MIT),
`pdb` 0.8.0 (MIT OR Apache-2.0; ground truth, `--from-pe`), `demangler` 0.2.0 (MIT OR Apache-2.0),
`rustc-demangle` 0.1.28 (MIT/Apache-2.0), `object` 0.39.1 (Apache-2.0 OR MIT; unused). For M4:
`miniz_oxide` 0.8.9 (MIT OR Zlib OR Apache-2.0, verified) for the bounded zlib inflate, locked today
only through the app's `png`, so a new direct `aletheia-core/Cargo.toml` dependency (`flate2`
1.1.10, MIT OR Apache-2.0, verified, not needed); `regex` 1.13.2 (MIT OR Apache-2.0, verified)
deliberately unused for set markers; Python `jsonschema` 4.26.0 (MIT, verified from installed
metadata; its dependencies `referencing`, `rpds-py`, `jsonschema-specifications`, `attrs` not
verified) in the `test` and `dev` extras (CI installs `.[dev]`). Pack signing: `ed25519-dalek`
(BSD-3-Clause per T14; not verified), only if T14 adopts it. M14–M17 add no crate to core; the
HTTP stack for M14's fetch is T11-M18's (WinHTTP through `windows-sys`, master plan A13). RC4, TEA, and XTEA reference
implementations are written in the tests (published, unpatented algorithms per general knowledge,
not verified); `ciphers.c` is project-authored MIT source. Data: Win32 metadata (MIT, existing
provenance); vcpkg as a recipe tool (MIT; not verified); the vendored CycloneDX 1.5 schema and its
referenced schemas (Apache-2.0; not verified).

Hashed libraries (general knowledge, not verified; each manifest records an SPDX id): zlib (Zlib),
OpenSSL 3 (Apache-2.0), SQLite (public domain), curl (curl, MIT-style), Boost (BSL-1.0), Rust `std`
(MIT OR Apache-2.0), Go (BSD-3-Clause), MinGW-w64 runtime (mixed ZPL/public domain), libgcc and
libstdc++ (GPL-3.0 with the GCC Runtime Library Exception; hashes only, community pack, decision 1),
MSVC runtime and Delphi RTL (proprietary, decision 1). Comparison tools only, never dependencies:
IDA and Binary Ninja (proprietary), Ghidra (Apache-2.0), capa (Apache-2.0 per
`THIRD_PARTY_NOTICES.md`), Detect It Easy, lancelot-flirt, SigKit, WARP, IDR (licenses not
verified), cve-bin-tool (GPL-3.0; cannot be linked).
