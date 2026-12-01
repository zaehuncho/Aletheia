# T18 — String Recovery & Generated Annotations

## 1. Outcome

An analyst opens a Windows PE and gets one string report covering every form the program stores or
builds text in: literals in any common encoding, length-prefixed and pointer-plus-length strings,
the CLR `#US` heap, string and message resources, stack, vector, and `std::string` buffers, and
decoder output. Each item links to its bytes, the instructions that reference or build it, and its
derivation, with one C4 claim label. Decoded strings name decoder, call site, caller, and arguments,
and come from evaluating the lifted IR, never from running the sample. Pseudocode shows decoded
text, names for `NTSTATUS`, `HRESULT`, Win32 error, window-message, and IOCTL constants on operands
whose type is proven, PEB/TEB/`KUSER_SHARED_DATA` field names on proven accesses, and a one-line API
summary. Names suggested by strings go to T05 as proposals only.

Definition of done:
- `aletheia.strings` v1 (`analyze --strings`, Rust API): ASCII, UTF-8, UTF-16LE/BE, UTF-32LE/BE,
  length-prefixed, Go and Rust slices, `#US` with `ldstr` links, `RT_STRING`, `RT_MESSAGETABLE`,
  MUI companions, proven `LoadString`/`FormatMessage` IDs; `--pe-triage` stays byte-identical.
- Bounded XOR, add/sub, Base64, and hex search, shared with T11's extractors; FLOSS-style decoders
  run at every call site (IR v1, then T08 region emulation on `ir2`); strings copied in 16- and
  32-byte vector moves on v1 (which already lifts those moves), packed-integer builders after
  T13-M4, heap-backed `std::string` after M9.
- Classification, deterministic ranking, and a `printf` parser for T07 and T06; annotations only on
  a typing basis, through T04 `Context::annotation`; names through T05 `names::propose`.
- A decoding workbench engine (§4.12): bounded pure transforms, saved and exportable recipes
  applied to any byte range with a preview, results as new linked artifacts or annotations (never a
  write to the sample), a selected sample routine run as a labeled-emulated transform, and
  structure templates over T06 types that feed T11's configuration extractors. The view is T15's.
- `score/t18_strings.rs` publishes per-form recall on T17-M22's string corpus; no wrong plaintext
  among non-heuristic decoded strings on the fixtures; `docs/limits.md` lists what stays
  unrecovered.

## 2. Current state

Verified by reading (2026-11-26; Codex is editing `ir.rs`, `ir/win64.rs`, `ir/evaluate.rs`,
`ir/frame.rs`, `ir/calls*`, `decompile.rs`, `decompile/native.rs`, and `lib.rs`):
- `rust/aletheia-core/src/triage/strings.rs` `scan`: whole-file passes for ASCII `0x20..=0x7e` and
  UTF-16LE units with that low byte and a zero high byte; `MIN_LENGTH = 4`, `MAX_STRINGS = 8192`,
  256-character previews. Tab, CR, LF, and non-ASCII end a run, so UTF-8, non-Latin UTF-16,
  UTF-16BE, and UTF-32 text is invisible. References come from `triage/evidence.rs`
  `Index::references` (8 per hit; 512 roots, 32,768 instructions); `Index`, `new`, `span`, and
  `references` are `pub(super)`. `references.rs` `string_at` gives 4–128 ASCII/UTF-16LE units.
- `ir/strings.rs` `recover` (`--recover-strings`, `decompile.rs` `string_recovery`): Win64 v1 IR,
  no SEH/C++ EH; `Machine::strict()` via `run_to_calls` with helpers admitted by `analysis.rs`
  `string_model_accepts_helper`; 2,048 steps; a 4 KiB stack at two placements that must agree; 32
  read-only pages seeded. It reads only bytes written in the run (`written_byte`), ASCII or
  UTF-16LE, through RCX–R9 pointers into the stack; heap, global, and returned buffers are out of
  scope. It already runs local decoder helpers: `run_to_calls` enters every admitted helper and
  reports strings at later call visits (`additional_calls`), so `ir_string_helpers.asm`'s
  `decode_string` (single-byte XOR over a `.const` blob into the caller's stack buffer) is decoded
  today, for the one selected function. Its page seeder `referenced_data` ignores `LoadXmm` and
  `LoadVector` operands, so a 16-byte load from `.rdata` is not seeded. Fixtures: `ir_strings.asm`,
  `ir_string_helpers.asm` (ignored tests in `tests/ir_msvc.rs`).
- `ir/evaluate.rs`: `MAX_STEPS = 100_000`, 1 MiB and 64 regions, call depth 8, 32 call visits;
  `map_memory` and `run` are `pub`, `run_to_calls`, `map_stack`, `known_register`, `written_byte`,
  `CallVisit` are `pub(super)`. Only regions created by `map_stack` track per-byte write origins;
  `map_memory` regions have none, so `written_byte` cannot see writes to global or heap pages.
  `Machine` is not `Clone`; `run_to_calls` observes every call and stops at the first non-helper
  call. v1 already lifts and evaluates 16- and 32-byte vector moves (`LoadXmm`/`StoreXmm`, VEX
  `LoadVector`/`StoreVector` with `VectorWidth::W256`) with per-byte origins, and the
  `pxor`/`vpxor` self-zeroing idiom; it has no packed integer arithmetic and no rotates.
  `ir/win64.rs` returns `None` for FS/GS memory operands, so `gs:[60h]` is `Unknown` in v1.
- `win32_api.rs`: `prototype()` over `data/win32/imports.tsv` (18,319 keys); `associated_enum()`
  over `enums.tsv` (1,072 enums that import parameters use; `tools/win32_metadata/Program.cs` keeps
  only `usedEnums`). `WIN32_ERROR` is present; `NTSTATUS` and `HRESULT` keys are not, and `WM_*`
  and `IOCTL_*` are not enums. `imports.tsv` rows hold architecture, method token, convention,
  return type, parameters, and variadic, but no namespace. There are no `ntdll` rows for
  `NtCreateFile` or `NtDeviceIoControlFile` (looked up). Metadata 71.0.45-preview.
  `decompile/native.rs` names enum-keyed import arguments proven by `ir::calls::proven_constant`
  (register arguments) or `Accesses::outgoing_slice` (stack arguments) as `symbolic_arguments`
  (x64 only).
- `pe/metadata/resources.rs` decodes only `RT_VERSION` and `RT_MANIFEST`; `RT_STRING` (6) and
  `RT_MESSAGETABLE` (11) are listed with payload spans; the walk stops at `MAX_ENTRIES = 4096`. No
  MUI handling. `pe/metadata/clr.rs` lists streams with spans (`#US` located, not decoded);
  `clr/listing.rs` reads `#~`, `#Strings`, `#Blob`, `#GUID`; no IL decoder (T03-M10 plans
  `clr/il.rs`; T19-P1 plans `clr/view.rs` with `#US` reads and spans). `tables.rs` relocations stop
  at `MAX_RELOC_SLOTS = 8192`.
- The desktop reads `pe_triage` strings in `rust/aletheia-app/src/PeTriage.tsx` (`encoding:
  "ascii" | "utf16_le"`, `preview_truncated`, references) and renders `string_recovery` in
  `App.tsx` through `StringEvidence`, so both shapes are app contracts.
- No XOR/Base64/hex decoding, format parser, slice reader, or `std::string` recognizer exists in
  `src/` (searched). `aletheia/extract.py` is the frozen ASCII/UTF-16LE reference (A15). Nothing in
  `aletheia-core/src` or `aletheia/` decompresses or decrypts: `aletheia-core/Cargo.toml` lists no
  inflate, cipher, or Base64 crate, and `rust/Cargo.lock` holds `flate2` 1.1.10, `miniz_oxide`, and
  `base64` only transitively (no `aes`, `chacha`, or `rc4` entry); T05-M15 recognizes RC4 but
  implements nothing. Planned, not present: T01-M4 `payload::decode` (deflate, zlib, gzip, LZNT1,
  LZMA; aPLib at chosen offsets; T01 leaves XOR, Base64, and hex to T18), T01-P2's
  `payload::lineage` types, T11-M11's `decode` steps, T06-P1's `TypeStore`. Other specs reserve
  seams for T18: T04 `Context::{data_string, annotation}`; T05 `names::propose`
  (`StringDerived`) and M15/M16; T06 (uses T18's format parser); T07 (non-literal formats); T08-M9
  `emulate::run_region`; T10 (Strings family under a new scheme id); T11 `IocInputs` and M11 decode
  steps; T13 `auto::Pass`; T14 `get_strings`; T15 (strings search scope, M10 view hosting); T17-M22
  (string corpus, `strings[]` truth); T19 (`MetadataView::user_string`, `managed::eval::call`);
  T20 (consumes `annotate::ioctl::decode` and `device_types.tsv`, T20 §4.7); T02-M7.

Not verified: that Win32 metadata carries `NTSTATUS` and `HRESULT` constants typed as such
(general knowledge: yes, in `Apis` classes), while `WM_*` and `IOCTL_*` are untyped `uint32`
constants a generator must select by name prefix and namespace; base relocations on Go string
headers; `rc.exe`/`mc.exe` on CI images (T17-M22 assumes the SDK provides them); v1 evaluator
throughput.

## 3. Gap to best-in-class

| Tool | What it has (public documentation; not re-verified in this session) |
|---|---|
| Ghidra | ASCII/UTF-8/16/32 and Pascal string search scored by a trigram model; no decoding; equates and Windows type archives (PEB, TEB) applied by hand; newer Go analysis. |
| IDA Pro | C, Pascal, UTF-16/32, Delphi string types; `MACRO_NTSTATUS`/`HRESULT`/`WM` enums applied by hand; typed `_PEB`/`_TEB` in Hex-Rays; decoding only by scripts (flare-emu, FLOSS import). |
| Binary Ninja | UTF-8/16/32 strings, derived and constructed-string recognizers in recent versions, type libraries; emulation by plugins. |
| Specialists | FLOSS (stack, tight, decoded strings by emulating scored decoders from each caller; Go and Rust strings), StringSifter (learned ranking), GoReSym, de4dot (.NET), CyberChef/xorsearch/bbcrack (transform brute force), err.exe, MagNumDB, WinDbg `!error`/`!peb`, Resource Hacker. |

Clearly better is possible on (1) **provenance** (decoder, site, caller, arguments, input spans,
model, label on every decoded string), (2) **one semantics** (decoders run on the IR the decompiler
shows), (3) **annotations on proof**, not by hand, (4) **visible ranking**, and (5) **one flow** into
pseudocode, names, APIs, IOCs, and YARA; (6) **a recipe workbench** (CyberChef-style chains) whose
inputs are sample byte ranges, whose steps include the sample's own decoder under emulation, and
whose results are linked artifacts with provenance. Far behind today: printable ASCII and UTF-16LE,
8,192 rows, Win64 v1 stack strings and helper-decoded output for one selected function, no decoder
discovery or transform search, no analyst-driven decoding, no Go/Rust/CLR/resource strings, Win32
enums only.

## 4. Design

### 4.1 Architecture and placement

```text
 raw bytes, PE metadata, relocs + code, referenced data, IR v1 / ir2
   -> scan + prefixed | resources, MUI, #US | Go/Rust slices | transform search | decoders
   -> place (spans, refs, library mask, flags) -> classify -> rank -> strings::Report
 prototypes, families, proven constants, segment bases -> annotate -> AnnotationReport
 consumers: T04 Context, T05 names::propose, T02-M7, T10, T11, T14, T15, T20
```

New code in `rust/aletheia-core/src/`: `strings.rs` (`run`, `Report`, `SCHEMA_VERSION`) with
`strings/{model, encoding, scan, image, prefixed, slices, clr_us, resources, transform, search,
classify, rank, format, lookup, emulated}.rs`, `strings/transform/{block, stream, compress}.rs`,
`strings/workbench/{recipe, emufn, template}.rs` (§4.12), and `strings/decoders/{features,
discover}.rs`;
`ir/strings/callsite.rs`, declared from `ir/strings.rs` (not on Codex's list; T02-M1 changes its
`loader_owned_pointer_range` callers, so M8 and that change do not run together) so it can use the
`pub(super)` evaluator items without a new hook (C2); `annotate.rs` with `annotate/{codes, ioctl,
messages, families, constants, ntfields, summaries, place}.rs`. `clr_us.rs` is an adapter over
T19-P1's `MetadataView::user_string`; T18 writes no second `#US` reader. `annotate/ioctl.rs` holds
the one `CTL_CODE` decoder, which T20 consumes and does not duplicate (T20 §4.7). Data:
`data/strings/format_families.tsv`, `data/annotate/{param_families, device_types, summaries}.tsv`,
generated `data/win32/constants.tsv`, `data/nt/fields.tsv` (offered to T08). Wiring (C27):
`analyze --strings` adds an optional `strings` field (M1), `analyze --annotate` a per-function
`annotations` field (M11); each is one wiring change in `cli/args.rs` and `cli/report.rs`, checked
with Codex first (Operating constraints). Under T13 both are `auto::Pass`es writing `data_item` and `fact`
rows at Analysis precedence (C15, C16). `triage::Report` and `ir::strings::Report` keep their
shapes (the app and T09-M8 read them).

### 4.2 Report schema (`aletheia.strings` v1)

```rust
pub struct StringItem { id: StringId /* SHA-256 of (form tag, primary span, encoding), 16 hex */,
    text: String, units: u32, truncated: bool, encoding: Encoding /* Ascii | Utf8 | Utf16Le |
    Utf16Be | Utf32Le | Utf32Be | CodePage(u16) */, form: Form, bytes: Vec<Span>,
    references: References, claim: Claim, classes: Vec<Class>, rank: Rank /* score, factors */,
    flags: Flags /* in_library, in_overlay, in_resource, display_spoofing, sensitive */ }
pub enum Form { Literal, LengthPrefixed { kind }, Slice { lang, pair: PairEvidence },
    ClrUserString { heap_offset, ldstr: Vec<IlSite> }, Resource { kind, id, language, module },
    Stack { call, writes }, StdString { layout, object }, Transformed { chain, key_evidence },
    Decoded { decoder_rva, call_site, caller_rva, args: Vec<ArgValue>, model, stubs, stopped } }
```

`Report { schema, sample_sha256, items, coverage }` sorts by (offset or modeled VA, form, encoding),
so output is byte-deterministic. Unknown `schema` is refused; v1 grows only by `serde(default)`
fields; the TS type comes from T14's published schemas. C4 labels describe derivation (`references`
shows use): literal, prefixed, resource, and `#US` text is **proved** (bounded decode); a slice is
**proved** from one relocated pair or adjacent arguments at one call, else **heuristic**;
transformed text is always **heuristic**; stack, `std::string`, and decoded text is **proved**
(method: concrete IR evaluation, model id) only if every input byte is file-backed or a proven
constant, no stub returned a modeled value, and both placements agree (master plan A27). When a
T08 stub supplied a value, the label is **tested on N emulated runs** naming the model version
and the stubs; when placements disagree or write origins are missing it is **heuristic** with the
reason. Analyst-chosen input bytes (§4.12) are never "proved". A T08 `.altrace` the analyst recorded from a live or replay run (not an `ir-emulator`
trace, which T08 never labels observed) with matching writes adds **observed on N runs**. For
scoring, `Form` maps onto T17 truth `strings[].storage`: `Literal` → `literal`; `Resource` →
`resource` or `message_table`; `Stack` → `stack`, or `vector` when its writes include a 16- or
32-byte store; `Transformed` and `Decoded` → `decoded` with `encoding.layers`; `ClrUserString` →
T17's `managed` `#US` truth. `LengthPrefixed`, `Slice`, and `StdString` have no T17 value yet (M15).

### 4.3 Static forms

- **Scan** (`scan.rs`, `encoding.rs`): per file region (headers, sections, overlay), never across
  regions. UTF-8 needs well-formed sequences and one multi-byte sequence; UTF-16/32 need valid,
  paired, aligned code points and one script plus Common/Inherited per run, so random words do not
  form CJK noise. Minimum 4 code points (3 for Han, kana, Hangul); overlaps keep the longest hit.
- **Prefixed** (`prefixed.rs`): `u8`/`u16`/`u32` lengths with exactly that many units, only when
  referenced; Delphi `ShortString`/`AnsiString`/`UnicodeString` literal headers from layout data.
- **Slices** (`slices.rs`): relocation-backed (pointer, length) pairs whose target is valid UTF-8 for
  exactly `length` bytes inside one read-only section; and code-side, a read-only address and an
  immediate length in adjacent argument positions at one call (Win64 RCX/RDX, RDX/R8, R8/R9; Go
  ABIInternal, any two consecutive registers of T07 §4's RAX, RBX, RCX, RDI, RSI, R8–R11) or
  adjacent 8-byte stores. Gated by `go_symbols`, T05-P3's Rust evidence, or demangled Rust
  symbols; ungated, only relocated pairs count. Proven slices partition a Go blob; gaps are
  counted, not guessed. `slices.rs` reads the base-relocation directory itself under §4.10's
  65,536-pair budget, because `pe/metadata/tables.rs` stops at 8,192 slots and a Go PIE can carry
  more; it does not edit `tables.rs` (T05-P4's file).
- **CLR `#US`** (`clr_us.rs`): ECMA-335 II.24.2.4 entries read through T19-P1's
  `MetadataView::user_string` (with spans), not a second heap reader; with T03-M10's decoder, each
  `ldstr` (0x72, token `0x70xxxxxx`) links the entry to method and offset.
- **Resources** (`resources.rs`): `RT_STRING` blocks (16 counted UTF-16LE strings; ID = (block −
  1) × 16 + index) and `RT_MESSAGETABLE` entries (Unicode, UTF-8, or ANSI; CP1252 and 65001 decoded,
  other pages kept as bytes) from spans `pe/metadata/resources.rs` lists, leaving its decode set
  alone. An analyst-chosen `.mui` file is read the same way and matched by `RT_MUI` checksum (a
  mismatch is reported; the analyst may still use it). `LoadStringA/W` and `FormatMessage` IDs
  resolve when proven constant and the handle is proven own (`__ImageBase`, `GetModuleHandle(NULL)`,
  `DllMain`'s first parameter); otherwise the item says "assumes own module" and is heuristic.

### 4.4 Transform search (`transform.rs`, `search.rs`)

`TransformChain` has at most 3 steps: `Xor{key}`, `XorRolling{seed, step}`, `XorChained{iv}`,
`AddSub{delta}`, `RotateByte`, `Base64{Standard | UrlSafe | Custom(span)}`, `Hex`, and `Rc4{key}`,
which is applied only with a T05-M15 key link or an analyst key, never searched. `apply` is pure
with output caps and accepts chains up to T11's 8-step limit; T18's own search composes at most 3.
T11-M11's decode steps call it (T11 §4.4: whichever lands first hosts it; T18-P3 is wave 0).
Candidates are code-referenced spans of 6 to 4,096 bytes that §4.3's rules reject as text, or
Base64 or hex runs. Entropy is not a gate: single-byte XOR, add, and rotate preserve the byte
histogram, and a span shorter than 23 bytes cannot reach 4.5 bits/byte, so window entropy only
orders candidates and gates the multi-byte forms (rolling and chained) on spans of 64 bytes or
more. All 255 XOR and add keys, rolling steps ±1..±4, the chained form, Base64, and hex are tried
under a budget. A result is kept only if §4.3 rules accept ≥ 90% of the span as
≥ 6 code points and it has a class hit or a key that is an immediate in the referencing function
(`key_evidence`). A custom Base64 alphabet needs a referenced 64-byte printable permutation.

### 4.5 Decoder discovery and call-site decoding

**Scoring** (`decoders/features.rs`, `DECODER_SCORE_VERSION`), per non-library function (T05
mask; the analyst can include library code): a natural loop (T04-P2) in which a loaded value is
combined with a non-self operand by XOR, add, sub, not, rotate, or shift and stored; a key load
indexed by `i mod n` or `i & mask`; a pointer argument constant into non-text file data; writes
through a pointer parameter or returned pointer; call-site count; small size; few non-library
callees; a T05-M15/M16 cipher match (strong; its key operands become arguments); optionally a
T13-M18 IR-shape hit (a ROL-13 or XOR step). The top `MAX_DECODERS` by integer weight run.

**Per call site** (`ir/strings/callsite.rs` on v1, `strings/emulated.rs` on `ir2`): (1) evaluate
the caller from entry with `run_to_calls`, the decoder and its local callees as helpers, as
`recover` does: the visit at the decoder call records the argument registers, and the next visit
(or the caller's return) gives the output state; callers with SEH or C++ EH are skipped, as in
`recover`. If the caller stops first, run the decoder alone as the root with arguments from
`calls::proven_constant`, later from T09-M4a `enumerate_values` (at most 4 values, one record
each). (2) Seed read-only and writable data pages from file bytes (model only), including pages
that vector loads read. On v1 only `map_stack` regions record write origins, so an argument buffer
with a proven constant length is placed inside an enlarged model stack region (scratch ≤ 64 KiB
above the entry RSP), which needs no evaluator change. A decoder that writes a global in place, or
returns a pointer to static data, is detected on v1 only by diffing the page against its file
bytes and is labeled heuristic (reason `no write origins`); `ir2` (M9) or a C2 evaluator change
routed through T03 makes it exact. (3) Run the decoder, group written bytes into ranges, read
strings from them and from a returned pointer, confirm across both placements, and record
`Decoded`. Input spans come from pointer arguments into file data; exact read sets come from `ir2`
`STEP` records (C9).

Stops are counted by reason (`UnknownOperation{mnemonic}`, `UnmodeledCall`, `StepBudget`,
`MemoryBudget`, `Divergent`, `NoWrites`, `NotText`, `NoWriteOrigins`). v1 covers the integer
subset plus vector moves; rotates, FS/GS, heap and loader stubs, and packed-integer SIMD loops use
`ir2` (T13-M3, T13-M4, T08-M9). Region emulation needs no VM and is tried first (owner decision 2);
when it is not enough, the item points to T08's options (built-in sandbox by default, the analyst's
VM, this machine as the warned choice). T18 never starts a dynamic run itself; a trace the analyst
records there upgrades the label (§4.2).

### 4.6 Vector-built and `std::string` strings

v1 already turns `movups`/`movdqu`/`vmovdqu` stores of constant chunks loaded from `.rdata` into
written bytes with origins (§2), so §4.5 recovers chunk-copied stack strings on v1 once the seeder
includes vector-load pages; unterminated copies are read by the destination length the next call
receives (a proven constant), not by a terminator. Strings built with packed integer arithmetic
(`pxor` against a key vector, `pshufb`, `paddb`) need T13-M4's `ir2` port. `std::basic_string`
comes from a fixture-pinned layout table (MSVC x64 release, `_ITERATOR_DEBUG_LEVEL=0`: `_Mysize`
+16, `_Myres` +24, inline when `_Myres` is 15 or 7, else a heap pointer at +0; debug iterator builds
add a proxy pointer at +0 and shift every field by 8; libstdc++ `{ptr, size, buf[16]}`), read as
`_Mysize` units when the object's address is passed to a call. Short (inline) strings work on v1;
long ones allocate through `operator new` and need M9's heap stubs: a static CRT reaches T08's
`HeapAlloc` stub, while a UCRT `malloc` import is not in T08 §4.8's stub list, so T18 asks T08 for
a `malloc`/`free` stub (cross-track item). T05's inventory picks the layout; without it,
disagreement gives nothing.

### 4.7 Classification, ranking, and format strings

- **Classes** (`classify.rs`): T11's `intel::ioc::classify` kinds, called, not copied, plus guid,
  pem_block, format_string, user_agent, command_line, wmi_query, environment_variable, api_name,
  source_path, base64_blob, hex_blob, error_message. Hand-written and syntactic; no regex from data.
- **Rank** (`rank.rs`, `RANK_VERSION`): shown integer factors (code-referenced +, library-only −,
  decoded/stack/slice +, class weight, resource or version-info −, character quality, length); ties
  by offset; analyst marks (M16) override.
- **Formats** (`format.rs`): MSVC `printf`/`wprintf` grammar (flags, `*` width and precision,
  `h hh l ll L I I32 I64 z j t w`, conversions `d i u o x X c C s S Z p n e E f F g G a A`, `%%`)
  into `FormatSpec { args: Vec<VarArg>, diagnostics }` (`Int{bits, signed}`, `Float64`, `Pointer`,
  `Str{wide}`, `CountedStr`, `Width`, `Precision`), with the wide `%s`/`%S` swap and `wsprintf`'s
  missing floats. `format_families.tsv` maps callees (imports, T05 names such as a COMDAT `printf`,
  UCRT `__stdio_common_v*`) to format index, dialect, and variadic or `va_list`. The format comes
  from a literal, decoded string, or resource; T07 keeps per-site counts, T06 takes the types.

### 4.8 Generated annotations (`annotate`)

Each annotation has an anchor (`Operand{instruction_rva, operand}`, `Argument{call_rva, position}`,
`Call{call_rva}`), kind, text, **basis**, evidence `Source`s, and a C4 claim. Bases:
`ParameterType` (prototype type `NTSTATUS`, `HRESULT`, `WIN32_ERROR`); `ParameterFamily` (a
`param_families.tsv` row: `SendMessageW` `Msg`, `DeviceIoControl` `dwIoControlCode`, `SetLastError`
`dwErrCode`, `NtDeviceIoControlFile` `IoControlCode`); `ResultCompare` (an immediate compared or
tested against a family-typed call result or `GetLastError`'s, by `flow::Ssa` def-use);
`SegmentBase`; `FixedAddress`; `RoleTag` (T02-M5); and `Untyped`, off by default and heuristic.
- **Status codes**: names from `constants.tsv`, which an extension of `Program.cs` emits from
  metadata constants typed `NTSTATUS`, `HRESULT`, `WIN32_ERROR`, and the untyped `WM_*` and
  `IOCTL_*` groups selected by name prefix and namespace, with provenance; the same extension
  emits a method-token-to-namespace table for API summaries. Native return types come from
  T08-P4's `native_api`; T08-P4's about 40 rows do not list `NtCreateFile` or
  `NtDeviceIoControlFile`, so M11 appends those rows with public `Zw*` citations, as C23 allows.
  Unnamed values decode by layout (severity, facility including `FACILITY_NTWIN32`, code,
  `HRESULT_FROM_WIN32`/`_NT`). Every name
  of a value is listed. **Window messages** below `WM_USER` are named; `WM_USER+n` and `WM_APP+n`
  stay numeric unless a constant class string passed to `CreateWindowEx` reaches the call; 0xC000+
  links to its `RegisterWindowMessage` string. **IOCTL** values get a unique name where one exists
  and always the `CTL_CODE(DeviceType, Function, Method, Access)` decode; T20 calls
  `annotate::ioctl::decode` and reads `device_types.tsv` and keeps no decoder of its own (T20 §4.7).
- **NT fields**: `gs:`/`fs:` displacement reads from decoded instructions (proved by decoding; no
  `ir2` needed); `KUSER_SHARED_DATA` reads at constant addresses `0x7FFE0000..0x7FFE1000`; one-hop
  chains (TEB to PEB, PEB to `Ldr`, `ProcessParameters`, `ProcessHeap`) by `ir2` def-use after
  T13-M3; longer `Ldr` walks from T02-M5 tags. `data/nt/fields.tsv` rows `(arch, structure, offset,
  width, field, source)` include T08 §4.8's pinned offsets (TEB +0x08, +0x10, +0x30, +0x60; PEB
  +0x02, +0x10, +0x18, +0xBC on x64), and a T18 test asserts those rows equal T08 §4.8's table;
  T08-M9 reading the same file is a cross-track agreement, not a T18 check. Documented `winternl.h`
  fields in T06-P2's `types.tsv` (`PEB`, `TEB`, from MIT metadata) cross-check the subset they
  cover. Unknown offsets render `TEB+0x…`.
- **API summaries**: a generated line per catalog API (namespace category from M11's
  token-to-namespace table, since `imports.tsv` has no namespace; parameters; return) and an
  original curated sentence for reviewed common APIs, each marked with its source; prototypes come
  from T02's `api::catalog::prototype` after T02-M1, `win32_api::prototype` before; call names and
  grades stay T02's (`ResolutionSet`, `pe::resolve_import_slots` until T02-M1). **Placement**: T07
  `CallSiteAbi.args` after T07-M5, until then Win64 registers and home slots as in `native.rs`.
  T04's `Context::annotation(va, operand)` covers `Operand` anchors (RVA plus image base);
  `Argument` and `Call` anchors need a defaulted `Context` method agreed with T04 (cross-track
  item), and until then render as the call's operand-0 annotation.

### 4.9 Outbound flows and public seams

- **Names**: `names::propose(Candidate{basis: StringDerived})` when a function is the only referencer
  of a string shaped `ident: …`, `[ident] …`, `ident() failed`, or `Class::Method` (`ident` ≥ 4
  characters, not an API symbol), with string and reference spans. T05-M8's hints stay T05's:
  strings T05-M8 consumes (`_assert`/`_wassert` arguments, identifier-shaped `__FUNCTION__`
  arguments of logging calls, Rust `Location` records) are skipped, so one string never yields
  both a `StringHint` and a `StringDerived` proposal.
- **Others**: T02-M7 reads `lookup::decoded_argument(call_site, position)`; T11 fills `IocInputs`;
  T10 reads items under a new scheme id; T14 `get_strings` switches from `pe_triage`; T04 maps items
  to `DataString` and renders decoded strings as annotations.
- Seams: `strings::run(&AnalysisSnapshot, raw, &Options, Cancellation) -> Result<Report,
  Cancelled>`; `Report::{item, at_va, referenced_by}`; `lookup::{data_string, decoded_argument}`;
  `transform::apply` (T11-M11); `format::{parse, family}` (T04, T06, T07); `annotate::run`;
  `annotate::Provider` for `Context::annotation`; `codes::name`, `ioctl::decode` (T20),
  `ntfields::field`.
- Consumed: `triage::evidence::Index` (`pub(crate)` from P2), `calls::proven_constant`, `flow::Ssa`,
  `win32_api`, T02 `ResolutionSet` and `api::catalog`, T03-M10, T04-P2/P5, T05 `identify::Report`
  and `ciphers::Report`, T06-P2 `types.tsv`, T07 `CallSiteAbi`, T08 `emulate::run_region` and
  `native_api`, T09 `enumerate_values`, T11 `classify`, T13 (`auto::Pass`, optional M18 shape
  index), T14, T17 (M4 scorer framework, M22 corpus), T19 `MetadataView::user_string` and
  `managed::eval::call`.

### 4.10 Budgets, diagnostics, hostile input

| Item | Budget (each exhaustion counted) |
|---|---|
| Items / stored text / preview / resource strings / message entries | 65,536 / 4,096 units / 256 / 65,536 / 65,536 |
| Prefixed and slice candidates / relocation pairs / code-pair instructions / resource text | 262,144 / 65,536 / 262,144 / 4 MiB |
| Transform candidates / bytes each / trials each / total output | 4,096 / 4,096 / 1,024 / 16 MiB |
| Functions scored / decoders / sites each / steps per run / per image / written bytes per run | 65,536 / 64 / 32 / 65,536 / 8,000,000 / 64 KiB |
| Workbench (§4.12): input per transform / output per transform / decompression ratio / steps per recipe / recipe file / preview / emulated run steps | 16 MiB / 64 MiB / 256:1 (T01's cap) / 8 / 256 KiB / 4 KiB / 65,536 |

`Coverage` counts bytes scanned per region and encoding, results kept and dropped by rule,
`omitted_by_limit`, the reference-scan coverage used (so "no reference" is scoped), transform
trials, decoders run and stopped by reason, undecoded code pages, slice and `#US` rejections, and
annotations refused for missing basis; a complete run never implies no other strings exist.
Hostile input: file-backed spans with checked arithmetic; lengths and offsets validated before
allocation; decoders run only on modeled memory, and the sample file is never written. Text goes
through T04-P5 escaping; bidirectional overrides, zero-width, and mixed-script confusables set
`display_spoofing`; paths and user names set `sensitive` for T11's export rules. The desktop runs
T18 in T15's static worker.

### 4.11 Rejected alternative

**Run FLOSS (vivisect) as a subprocess and import its output.** It gives mature heuristics fast
(Apache-2.0 is compatible), but it emulates x86 with its own semantics and memory model, so decoded
strings would not link to the IR, evidence, or validator the suite uses, could disagree with
Aletheia's evaluator on the same function, and would put a Python runtime in the core path that A15
freezes. FLOSS stays a T17 comparison baseline. Also rejected: a learned ranker (opaque, needs a
malware training corpus) and naming untyped constants by default.

### 4.12 Decoding workbench engine

The analyst-driven counterpart of §4.4: the analyst picks the bytes and the steps. Engine only; the
view is T15's (mounted through T15-M10's `ViewDescriptor`, commands exposed by T14), and nothing
here touches `rust/aletheia-app`.

- **Transform library** (`transform.rs` plus `transform/{block, stream, compress}.rs`). Every
  transform is `fn(&[u8], &Params, &Limits) -> Result<Vec<u8>, TransformError>`: pure, no I/O, no
  clock, input never mutated, output capped by §4.10's workbench row, errors typed (bad key length,
  bad padding, ratio limit, truncated input), never a panic. The set: XOR with a repeating key,
  rolling key (`seed`, `step`), and chained form; add and sub; rotate per byte; RC4; AES-128/192/256
  in ECB, CBC, and CTR (PKCS#7 optional; key and IV from a span, hex, or the analyst); ChaCha20
  (RFC 8439); Base64 and hex with custom alphabets (padding and whitespace leniency reported);
  zlib, raw deflate, and gzip; LZNT1; aPLib; LZMA (alone). The compression steps call T01-M4's
  `payload::decode` with its ratio limit; T18 writes no second decompressor, and until T01-M4 lands
  those steps return `Unavailable`. The rest is hand-written from public specifications (§8), shared
  with T11-M11 as C35 requires, and §4.4's `TransformChain` stays a subset of it.
- **Recipes** (`workbench/recipe.rs`). `Recipe { schema: "aletheia.recipe/1", name, revision: u32,
  steps: Vec<Step{transform, params}>, notes }`, at most 8 steps (C35's limit). Keys and IVs are
  sample spans, literals, or analyst-entered; a literal key is stored in the recipe, and export says
  so. Recipes live in the project as journal kind `recipe.def` (a new `Ext` kind through T11's
  `kinds::KNOWN`, C13; cross-track item) and export to a `.alrecipe` JSON file only on an explicit
  analyst action. Import validates schema, step count, and sizes and rejects unknown transforms;
  `revision` only grows. `recipe::preview(recipe, selection)` stores nothing and returns, per step,
  the output length, SHA-256, the first 4 KiB as hex and as text under §4.3's rules, and the
  diagnostic of a failed step. A `selection` is a file range, a VA range, a T01 lineage artifact
  and range, or an item of a `strings::Report`. `recipe::commit` stores the result either as (1) a
  new `ArtifactNode` (`ArtifactKind::Derived`, `Method::External{track: "T18", method: "recipe"}`,
  `SourceRef` with `file_range` or `va_range` on the parent) whose bytes go to T11's `local` store,
  so it can be carved, scanned by `strings::run`, or opened as a session, or (2) an annotation on
  the source address (journal kind `recipe.apply`: recipe hash, revision, range, output SHA-256,
  text ≤ 256 characters). Both are labeled **tested on 1 input**: the engine proves the bytes equal
  the chain's output, not that they are the program's plaintext. The sample file is never written,
  and a commit whose target is the sample's own path is refused.
- **Sample function as transform** (`workbench/emufn.rs`). A step `SampleFunction{entry_rva, args,
  in, out}` runs one routine of the loaded sample through T08's `emulate::run_region` on `ir2`
  (owner decision 2: region emulation first, no VM). The analyst picks the entry, the argument
  layout (input pointer, length, output pointer, key pointer), and the input bytes; the convention
  comes from T07's `CallSiteAbi` after T07-M5, Win64 registers before. The result carries output
  bytes, return value, stubs used, and stop reasons (§4.5). The label is **tested on 1 emulated
  run** with model version and stubs (A27), shown as "emulated" in every view, never "proved"
  (the input is analyst-chosen) and never "observed". On an unmodeled call the result says so and
  points to T08's options (built-in sandbox, the analyst's VM, this machine as the warned choice);
  T18 starts no dynamic run. A recipe with this step records the sample SHA-256 and refuses to run
  against another sample. It needs T08's `EnvSpec` to accept seeded data regions and argument
  registers (cross-track item; `EnvSpec`'s fields are not listed in T08's text).
- **Structure templates** (`workbench/template.rs`). `Template { schema: "aletheia.template/1",
  name, endian, fields: Vec<Field{name, ty: TypeRef, offset | follows, count | len_from,
  text: Option<Encoding>}> }` parses a decoded blob into `ParsedBlob { fields: Vec<ParsedField{
  name, ty, span, value, diagnostics}> }`. Types resolve and lay out through T06's
  `TypeStore::{resolve, layout}`, so a template may name an analyst or header-imported struct
  instead of listing fields. Spans are blob offsets and map back to the sample range only when
  every recipe step preserves positions. Output feeds T11 as a `parse.struct` fragment of an
  `aletheia-config-extractor` description (`(name, offset, type)` triples, T11 §4.4) and as
  `ConfigReport` `Field` rows (`ty` from the analyst's tag: endpoint, key, campaign_id, interval,
  flag, text, bytes). Reads are bounds-checked, a length field past the blob is a diagnostic, and a
  template runs no code.
- **Reuse.** No transform exists in the repo (§2). T05-M15/M16 key links pre-fill a recipe step,
  and a §4.4 `search` hit converts to a one-step recipe.

## 5. Milestones

MSVC tests follow `ir_msvc.rs` (`#[ignore]`, Tier A DLLs from in-repo source, T17-P1's job, C30);
Go, Rust, .NET fixtures are env-gated (`ALETHEIA_TEST_GO`, `_RUSTC`, `_DOTNET`, else `NOT RUN`);
encoded data comes from plaintext JSON at test time; IOCs use `.invalid`, `example.*`, RFC 5737.
Every T18 fixture is Tier A (in-repo source, no packer or third-party stub), and most are only
analyzed, never run. A Tier B fixture, if one is ever added, follows owner decision 3: it runs only
under an explicit developer opt-in flag that warns, and default runs and hosted CI skip it and
record the skip. T18's fixtures prove each milestone; T17-M22's generated corpus scores the track
(M15).

| Id | Deliverable | Acceptance check on benign fixtures | Depends on | Size |
|---|---|---|---|---|
| T18-M1 | Report v1, all §4.3 scan encodings, placement, `analyze --strings` (one wiring change, checked with Codex) | `tests/strings_msvc.rs`: `strings/forms.c` (`/utf-8`) exports ASCII, `u8` Cyrillic and CJK, `L` with a surrogate pair, `u`, `U` literals, UTF-16BE and UTF-32BE arrays, and a seeded random decoy; each literal is reported once with the right encoding, span, and referencing instruction (PDB RVA); the decoy gives nothing. `--pe-triage` JSON equals a golden taken before the change. | P1, P2; T14-P4 | M |
| T18-M2 | Length-prefixed forms, `#US` items read through T19's `MetadataView`, `ldstr` links | Synthetic cases per prefix kind and Delphi layout, with truncation and oversize negatives. `_DOTNET`: `strings/dotnet/Program.cs` gives its 6 literals at their heap offsets and, with T03-M10, each linked to its method and IL offset. `clr_us.rs` contains no heap parser (review check). | M1; T19-P1; T03-M10 (links only) | M |
| T18-M3 | Go and Rust slices | Synthetic PEs: relocated and adjacent-argument pairs are recovered; a pair overrunning its section and two overlapping pairs are rejected; a PE with 10,000 base relocations recovers a relocated pair past slot 8,192. Gated `strings/go/main.go` and `strings/rust/main.rs` (`rustc -O`): 8 literals each, in calls and a static table, recovered exactly, none running into a neighbor. | M1; T05-P3 (optional) | M |
| T18-M4 | Transform search with key evidence | `strings/encoded.plain.json` (8 plaintexts, one per transform) generates `encoded.c`; each blob decodes with its transform and key, 5 with `key_evidence`; a 12-byte single-byte-XOR string (too short for any entropy threshold) is found; seeded random and deflate decoys give nothing; over every `ir_msvc.rs` fixture DLL zero items are accepted. | M1, P3 | M |
| T18-M5 | Classification and ranking | 80+ table cases. On T11's `intel_iocs.c` DLL its 12 IOCs rank in the top 20, above its unreferenced data decoy; on a T01-P0 synthetic PE, version-resource strings rank below every code-referenced string; with T05-M3, strings in masked library code rank below user-code strings; two runs are byte-identical; every rank lists factors. | M1; T11-M2; T05-M3 (optional) | M |
| T18-M6 | Format parser, families, per-site formats | Table tests for every conversion and modifier, `*`, `%%`, `%n`, invalid input, the wide swap. `strings/printf.c` (`sprintf`, `swprintf`, `_snprintf`, `wsprintfW`, inline UCRT `printf` at `/O2`): per-site argument classes equal the source table, also for a `LoadString` format after M7. | M1, P4 | M |
| T18-M7 | String and message tables, MUI, `LoadString`/`FormatMessage` | `strings/resources.{rc,mc,c}` built with `rc` and `mc`: every entry decoded with ID and language; each `LoadStringW(hInst, IDS_*, …)` and `FormatMessageW` site shows its text with basis `__ImageBase`; a synthetic `.mui` pair resolves, a bad checksum is reported; resource mutations never panic. | M1 | M |
| T18-M8 | Decoder discovery and per-site decoding on IR v1 | `strings/decoders.c` at `/Od` and `/O1` (single-byte XOR, rolling add, key-array XOR, custom Base64, each `__declspec(noinline)` and writing a caller stack buffer), each called from 3 sites: every plaintext recovered at every site with decoder and call-site RVAs equal to the PDB, labeled proved; a fifth decoder that decodes a `.data` blob in place is reported heuristic with reason `no write origins`; a checksum loop yields nothing; a native Tier A call of each export returns the same plaintext; `ir_string_helpers.asm` results unchanged. | M1, M4; T04-P2. File conflict: T02-M1 (`ir/strings.rs` callers) | L |
| T18-M9 | Decoders on T08 region emulation (`ir2`): rotates, heap and loader stubs, cipher keys, `enumerate_values`, trace confirmation | `strings/decoders_ir2.c`: a ROL-13 decoder, an RC4 decoder with a constant key, and a decoder returning a `HeapAlloc` buffer are recovered at every site with the stubs named, the `HeapAlloc` item labeled "tested on N emulated runs" and the other two "proved" (A27); a hand-assembled live (not `ir-emulator`) `.altrace` with matching `STEP` writes upgrades one item to observed on 1 run. | M8; T08-M9, T13-M3; T05-M15, T09-M4a (optional) | M |
| T18-M10 | Vector-built and `std::string` strings | `strings/vector.cpp` `/O2 /arch:AVX2`: 6 strings copied by 16/32-byte moves recovered on v1 with their writes; 2 strings built with `pxor` against a key vector recovered after T13-M4 (before it, a counted `UnknownOperation{pxor}` stop); 4 `std::string`/`std::wstring` literals, the short ones on v1 and the long ones through M9's heap stubs; a libstdc++ synthetic case passes; a layout mismatch gives nothing. | M8 (chunk copies, short strings), M9 (long strings); T13-M4 (packed-integer cases only) | M |
| T18-M11 | Constant families: `constants.tsv` and token-to-namespace generator extension, bases, decoders, `analyze --annotate` (one wiring change, checked with Codex), T04 provider in `analysis.rs`'s `Context` (coordinated with Codex); `NtCreateFile` and `NtDeviceIoControlFile` rows appended to `data/ntapi/prototypes.tsv` if absent (C23) | `annotate/constants.c` (analyzed only): `NtCreateFile` result vs `STATUS_OBJECT_NAME_NOT_FOUND`, `CoCreateInstance` vs `E_NOINTERFACE`, `GetLastError() == ERROR_ALREADY_EXISTS`, `SendMessageW(h, WM_SETTEXT, …)`, `DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, …)`, a custom `CTL_CODE(0x8000, 0x801, …)`: each annotated with exact name and basis; `0xC0000022` as a loop bound is not. The table records the winmd SHA-256, and regenerated `imports.tsv` and `enums.tsv` keep their SHA-256. Comment tokens checked once T04-M5 lands. | P5; T08-P4; T06-P2 (lands first in `Program.cs`); T04-M5 (render check). File conflicts: T05-M9 (`Program.cs`), T02-M7 (`prototypes.tsv` appends) | M |
| T18-M12 | PEB, TEB, `KUSER_SHARED_DATA` fields; creates `data/nt/fields.tsv` (T08 §4.8 says M11 creates it; M12 waits on T13-M3, so T08's text needs correcting) | `annotate/ntfields.c`: `__readgsqword(0x60)`, `NtCurrentTeb()->ProcessEnvironmentBlock`, `->BeingDebugged`, `->NtGlobalFlag`, `->Ldr`, `NtMajorVersion` and `TickCountMultiplier` reads are named; an unknown TEB offset renders `TEB+0x…`; a T18 test asserts the x64 rows equal T08 §4.8's pinned offsets; the x86 `fs:` build repeats the fixture after T13-M5. | M11; T13-M3; T02-M5 (optional); T13-M5 (x86 case only) | M |
| T18-M13 | API one-line summaries | Every call in `ir_win32_arguments.c` has a summary with its source and a namespace category from M11's table; `tools/annotation_check.py` with `tests/test_annotation_check.py` (pytest): each curated row names a catalog symbol, ≤ 100 characters, no URL. | M11; T02-M1 | S |
| T18-M14 | Name proposals; decoded proc names to T02-M7; T11 `IocInputs` | `strings/names.c`: 5 functions with self-naming log strings give exactly 5 pending `StringDerived` proposals with spans; a shared string, `"CreateFileW failed"`, and a `__FUNCTION__` argument T05-M8 uses give none; names unchanged until accepted. T02-M7's fixture names a `GetProcAddress` target from an M8-decoded string. `intel::ioc::extract` with T18 strings in `IocInputs` reports an M8-decoded `https://…example.invalid/` IOC with its decoder and call site. | M5, M8; T05-M3, T14-M2, T02-M7, T11-M2 | M |
| T18-M15 | `score/t18_strings.rs` on T17 truth `strings[].storage`, baseline | Recall per storage and encoding, decoded precision, precision@20 on `program.json` IOCs; self-tests on synthetic truth (one missing item, one wrong plaintext) give the expected numbers; baseline over T17-M22's programs committed through T17's gate. `Form` maps onto T17's `storage` values (§4.2); `slice`, `length_prefixed`, and `std_string` are proposed to T17 as new values, scored as `literal`/`stack` until T17 adds them. | M8; T17-M4; T17-M22 (baseline only: T17-M22's own recall check uses this scorer, so the scorer and self-tests land first) | M |
| T18-M16 | Database passes; journal kinds `str.mark`, `annot.reject` | `analyze --db` stores the same items as `--strings`; a rename re-runs no string pass; marks and rejections survive reopen and T11's merge test. | M1, M11; T13-M10, T11-M1 | S |
| T18-M17 | Workbench Strings view and annotation tokens (T15 registry, evidence panel) | Frontend tests on recorded reports: filter by form and class, sort by rank, jump to the reference, evidence shows transform or decoder and site; a decoded string is a pseudocode token. Recorded Windows walkthrough. Agreed with Codex first. The view mounts through T15-M10's `ViewDescriptor`. | M16; T15-M5, T15-M7, T15-M9, T15-M10 | M |
| T18-M18 | Managed decryptor discovery, call-site evaluation, and presentation on `managed::eval::call` (T03-M10's evaluator plus the one `managed::eval` object model, built by whichever of T18-M18 and T19-M6 starts first, the other track reviewing; T19 decision 11) | `_DOTNET`: in `strings/dotnet/Decoders.cs`, `string Decode(int)` over a field-RVA byte array and a `char[]` XOR decoder are selected by scoring with no hint, while a look-alike checksum method is not; each plaintext appears at each call site as a `Decoded` item with method token and IL offset; an unmodeled call stops with a diagnostic naming the method. T19-M6's `cs_strings` check is not repeated here. | M2; T03-M10; T19-P1; T19-M6 if it starts first | L |
| T18-M19 | Workbench transform library (§4.12): XOR (repeating, rolling, chained), add/sub, rotate, RC4, AES-128/192/256 ECB/CBC/CTR, ChaCha20, Base64 and hex with custom alphabets, and compression steps (zlib, deflate, gzip, LZNT1, aPLib, LZMA) delegated to T01-M4; every transform pure with `Limits` | `cargo test -p aletheia-core --lib strings::transform` on public known-answer vectors written into the test (FIPS 197 AES, RFC 8439 ChaCha20, RFC 6229 RC4, RFC 4648 Base64) plus seeded round trips for every other transform; each transform at its input and output cap, one byte past each cap, a wrong key length, bad PKCS#7 padding, a bad alphabet, and a truncated input returns the typed error; compression steps decode T01-M4's test vectors and stop at the 256:1 ratio limit; 4,096 byte mutations without a panic; the input slice is unchanged (compared by SHA-256); T11-M11's `xor_const`, `rc4`, and `base64` steps produce the same bytes through this code (T11-M11 test, once both land). | P3; T01-M4 (compression steps only) | M |
| T18-M20 | Recipes: `aletheia.recipe/1`, preview, commit as a linked artifact or annotation, `.alrecipe` export and import, journal kinds `recipe.def` and `recipe.apply`, `aletheia recipe preview\|commit\|export\|import` (one wiring change on T14-P4's router, checked with Codex) | `tests/recipe.rs` on a T01-P0 PE holding a benign blob (plaintext JSON at test time, encoded XOR then Base64): a recipe over its file range previews the plaintext with per-step lengths and hashes and stores nothing; commit as an artifact gives a `Derived` node whose parent `SourceRef` is that range and whose SHA-256 equals the plaintext's, and `strings::run` on it finds the plaintext; commit as an annotation survives project reopen; export then import gives a byte-identical recipe with `revision` kept; a 9-step recipe, an unknown transform, a 256 KiB + 1 file, and a downgraded revision are rejected; a commit targeting the sample's path is refused and the sample's SHA-256 is unchanged; the label reads "tested on 1 input". | M19, P1; T01-P2; T11-P1; T14-P4 | M |
| T18-M21 | Sample function as transform: `SampleFunction` recipe step over `emulate::run_region`, labeled emulated | `strings/decoders_ir2.c` (M9's fixture) and `strings/decoders.c` (M8's): for the ROL-13 decoder, the RC4 decoder with a constant key, and the single-byte XOR decoder, a recipe step with analyst-chosen input bytes returns the same bytes as a native Tier A call of the export on those bytes (the existing `ir_msvc.rs` method); the `HeapAlloc` decoder lists its stubs; a decoder that reaches an unmodeled call stops with a typed result and the T08 options text, and starts no run; a 65,536-step budget stop is counted; the label is "tested on 1 emulated run" with the model version in every result (never "proved" or "observed", asserted); applying a recipe to a PE with a different SHA-256 is refused. Needs T08's `EnvSpec` data-region seeding (cross-track). | M20, M9; T08-M9; T07-M5 (convention, optional) | M |
| T18-M22 | Structure templates over T06 types: `aletheia.template/1`, blob parser, export to T11's `parse.struct` fragment and `ConfigReport` fields | `tests/template.rs`: a blob generated at test time from plaintext JSON (`u32` version, `u16` port, `char host[32]`, `u8 key[16]`, a length-prefixed string) is XOR-decoded by a recipe and parsed to the expected named fields with blob spans; a template naming a T06 `type.def` struct gives the same fields as the hand-listed one; a length field past the blob, a field past the end, and a bad count give diagnostics, never a panic; over `intel_config.c` (T11-M11's fixture) the exported fragment drives T11's extractor to the same `ConfigReport` fields and values as T11's bundled description; 4,096 byte mutations without a panic. | M20; T06-P1; T11-M11 | M |

## 6. First work packages

None of P1–P5 touches `triage/strings.rs`, `triage.rs`, `references.rs`, `ir/**`, `cli/**`,
`analysis.rs`, `decompile/**`, `win32_api.rs`, `tools/win32_metadata/**`, `data/win32/**`,
`rust/aletheia-app/**`, or `aletheia/**`. The first of P1, P3, and P4 to land creates the
`strings.rs` root; the others, and P2, add one line. P1, P3, P4, and P5 can start now; P2 waits for
P1 and T01-P0 (Set A). Docs change in milestone integration steps.

**T18-P1: Encodings and region scanner.** *Parallel: yes.*
- Goal: `strings::model` (§4.2, `SCHEMA_VERSION = 1`), `encoding.rs` validators for every §4.3
  encoding with a bounded script table, and `scan.rs` over `(region, &[u8])` lists with budgets,
  overlap resolution, and coverage. Pure: no PE parsing; the model reuses only
  `pe::metadata::Span` and `triage::References`, and `IlSite` is T18's own `{method_token,
  il_offset}` pair, so nothing waits on T03-M10. Files: create `src/strings.rs`,
  `src/strings/{model,encoding,scan}.rs`; `pub mod strings;` through the module-line ledger.
- Tests: per-encoding tables (overlong, lone surrogate, BOM, misaligned BE, mixed script, CJK
  minimum), every code point through the UTF-16/32 validators, no cross-region hits, counted budget
  stops, 4,096 byte mutations without panic, deterministic order.

**T18-P2: Image placement and references.** *Parallel: no (after P1 and T01-P0).*
- Goal: `strings/image.rs` splits the file into tagged regions (headers, sections, overlay, resource
  payloads), maps hits to `Span`s and references through `triage::evidence::Index`, and exposes
  `strings::run`. No CLI wiring (M1 does it).
- Files: create `src/strings/image.rs`, `tests/strings_image.rs`; modify `src/triage/evidence.rs`
  only to make `Index`, `Index::new`, `span`, and `references` `pub(crate)` (`evidence` is already
  `pub(crate) mod` and `scan`/`CodeScan` already `pub(crate)`); scanning behavior unchanged, as
  T11-P2 requires. Not `triage.rs`. Conflicts: none among first packages.
- Tests: PEs from T01-P0's `rust/test-support/pe_builder.rs` with strings in a section, the overlay,
  and a resource, one referenced by a `lea`: exact spans, tags, references; `pe_triage` unchanged.

**T18-P3: Bounded transforms and search.** *Parallel: yes.*
- Goal: `transform.rs` (`TransformChain`, capped `apply`, strict Base64 and hex, custom alphabets)
  and `search.rs` (filters, trial enumeration under §4.10, acceptance, `key_evidence` from a given
  immediate list). T11-M11 calls this code.
- Files: create `src/strings/{transform,search}.rs`. Not `intel/**` or `payload/**`. `apply`
  accepts chains up to 8 steps (T11-M11's limit); `search` composes at most 3.
- Tests: seeded round trips; every single-byte key recovers a plaintext; random and deflate decoys
  rejected; bad Base64 padding, length, and alphabet refused; caps counted; 4,096 mutations.

**T18-P4: `printf` parser and families table.** *Parallel: yes.*
- Goal: `format.rs` per §4.7 and `format_families.tsv` with its own bounded sorted-row loader.
- Files: create `src/strings/format.rs`, `rust/aletheia-core/data/strings/format_families.tsv`. Not
  `win32_api.rs` (T02-P5 edits it) or `abi/**`.
- Tests: every conversion and modifier in both dialects, `*` ordering, `%n`, invalid specs with
  diagnostics, the 64-conversion cap; each row naming a Win32 import resolves through
  `win32_api::prototype` with matching `variadic`.

**T18-P5: Status-code, IOCTL, and message decoders; parameter families.** *Parallel: yes.*
- Goal: `annotate.rs` (§4.8 types), `annotate/codes.rs` (`HRESULT`/`NTSTATUS` fields, `_FROM_WIN32`
  and `_FROM_NT`, Win32 error names via `win32_api::associated_enum` on `WIN32_ERROR`),
  `annotate/{ioctl,messages}.rs`, `data/annotate/{param_families,device_types}.tsv`.
- Files: create those; `pub mod annotate;` through the ledger. Not `tools/win32_metadata/**`
  (T05-M9 and T06-P2 edit `Program.cs` first), `data/win32/**`, `data/ntapi/**`, or
  `win32_api.rs`. `annotate/ioctl.rs` is the one `CTL_CODE` decoder; T20 consumes it and keeps
  none of its own (T20 §4.7).
- Tests: bit layouts with boundaries and `FACILITY_NTWIN32`; `ERROR_ACCESS_DENIED` (5) named via the
  enum; each Win32 family row matches a prototype's parameter name and position; `Nt*` rows checked
  against T08-P4's table if present, else skipped with a message; malformed rows rejected.

## 7. Risks and open decisions

Risks:
- **Noise** from UTF-8, UTF-16, and transform search: script grouping, acceptance rules, the M4
  negative control, precision measured in M15. Thresholds are guesses until then.
- **Lifter coverage bounds decoding** (no v1 rotates, FS/GS, or packed integer ops; `/O2`
  vectorizes byte loops): stops are counted by mnemonic; full coverage waits on T13-M3, T13-M4,
  T08-M9. **Write origins**: v1 records them only in `map_stack` regions, so M8 places scratch
  buffers inside the model stack and labels in-place global decoding heuristic; making it exact on
  v1 would be an `ir/evaluate.rs` change through C2, which T18 does not plan. **Evaluator cost**
  across many sites is unmeasured; T17-M10 times M8 before the desktop runs decoders by default.
- **Sparse typing** until T07-M5 and T06; `WM_USER`-range and shared IOCTL values stay ambiguous.
- **Generator contention**: `Program.cs` is edited by T05-M9, T06-P2, then T18-M11, and needs the
  .NET 8 SDK and pinned winmd (T06-P2's blocker). **Layout drift** (Delphi, `std::string` debug and
  release, Go relocations): version-gated tables, one fixture per layout, unknown layouts refused.
- **Cross-track agreements needed**: transform code and the 8-step chain limit (T11); NT field
  table and a `malloc`/`free` stub (T08); `NtCreateFile`/`NtDeviceIoControlFile` rows in
  `data/ntapi/prototypes.tsv` (T08, C23); new `strings[].storage` values `slice`,
  `length_prefixed`, `std_string` (T17); `Argument` and `Call` annotation anchors in `Context`
  (T04); the `managed::eval` object model (T19 decision 11). The single `CTL_CODE` decoder is
  already agreed: T20 §4.7 consumes `annotate::ioctl::decode` and `device_types.tsv`. Workbench
  (§4.12): journal kinds `recipe.def` and `recipe.apply` in C13's list (T11); seeded data regions
  and argument registers in `EnvSpec` (T08); a recipe/decoding view on T15-M10's `ViewDescriptor`
  and the T14 commands (T15, T14, Codex for the app tree); T11-M11 calling M19's transforms.
- **Workbench risks.** Hand-written AES and ChaCha20 can be subtly wrong: public known-answer
  vectors are the check, with no constant-time claim. A recipe result is reproducible, not proved
  meaningful; the label says so. Exported literal keys can identify a sample family; export warns.
  M21 inherits §4.5's coverage limits and needs T08-M9, so it lands last.

Decisions for the project owner (recommendation first):
1. **Emulation label (settled by master plan A27, D48).** No new label. **Proved** (method
   "concrete IR evaluation, model vN") only under the §4.2 preconditions; **tested on N emulated
   runs** naming model version and stubs when a stub supplied a value or the input bytes are the
   analyst's (§4.12); **observed** only for real runs.
2. **Summary text.** Generated lines plus original curated sentences; Microsoft documentation text
   would bring a non-MIT license (not verified) and a network fetch.
3. **Defaults.** CLI `--strings` runs decoders at default budgets; the desktop offers decoder runs
   as an explicit action and turns them on by default after T17-M10 timings; untyped constant
   naming is off by default and available as a labeled heuristic toggle. **Report size**: 65,536
   items, paged on the desktop.
4. **Managed decryption (M18).** Revised to match T19 decision 11: one object model in
   `managed::eval` (`Heap`, `bcl`, `call`) on T03-M10's call stop, built by whichever of T18-M18
   and T19-M6 starts first, with the other track reviewing; T18 keeps decryptor discovery,
   call-site evaluation, and presentation. The earlier text (T03 adds an IL stub surface and T18
   supplies array and `string` stubs) is withdrawn.
5. **Tables.** A hand-kept NT field subset cited per row and constants generated from MIT metadata;
   none built from Microsoft binaries (L1).

## 8. Dependencies and licenses

New crates: none; Base64, hex, XOR, UTF validation, the script table, and CP1252 are hand-written,
and so are the workbench's RC4, AES, and ChaCha20, from FIPS 197, RFC 8439, RFC 4648, and the public
RC4 description (specifications, no code copied; test vectors from FIPS 197, RFC 8439, RFC 6229).
The Cargo.lock check found no `aes`, `chacha`, or `rc4` crate; adding one would need its license
verified in the local registry first. Compression (zlib, deflate, gzip, LZNT1, aPLib, LZMA) is
T01-M4's code and licenses (T01 §8: `miniz_oxide` in the lock; `lzma-rs` or an in-tree decoder, not
verified; aPLib decoder in-tree, license of the format not verified); T18 adds none.
In the tree, versions from `rust/Cargo.lock` and licenses verified in local registry manifests:
`memchr` 2.8.3 (Unlicense OR MIT), `sha2` 0.10.9, `serde` 1.0.229, `serde_json` 1.0.154 (MIT OR
Apache-2.0), `iced-x86` 1.21.0 (MIT).
Not adopted: `base64` 0.22.1/0.23.1 (MIT OR Apache-2.0, verified; transitive only); `encoding_rs`
(not in the local registry, license not verified). Data: Win32 metadata 71.0.45-preview (MIT per
existing provenance, not re-verified); T08-P4's `data/ntapi/`; NT offsets as cited facts; curated
summaries written in-repo (MIT). Not verified (general knowledge): fixture tools, local only, MSVC
`cl`/`ml64`/`rc`/`mc` (proprietary, already required), Go (BSD-3-Clause), `rustc` (MIT OR
Apache-2.0), .NET SDK (MIT); comparison tools, never linked, FLOSS, StringSifter, CyberChef, Ghidra
(Apache-2.0), GoReSym (MIT), de4dot (GPL-3.0), IDA Pro and Binary Ninja (proprietary), xorsearch,
bbcrack, err.exe, MagNumDB (terms unknown).
