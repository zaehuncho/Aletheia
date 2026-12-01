# Ordinary-code corpus freeze `ordinary-v1`

**Accepted by Codex on 2026-11-28.** Corpus WP5 prepared the record. The
review verified the source locks and reproduced the build and truth
artifacts from a clean root. The record's `status` and `status_note`
document the manual acceptance. The generator writes a proposal on every
regeneration. See [acceptance evidence](EVIDENCE.md).

## Files

| Path | What it is |
|---|---|
| `ordinary-v1.json` | The freeze record, format `aletheia.freeze` v1 (`rust/aletheia-corpus/src/freeze.rs`) |
| `ordinary-v1/truth/<program>@<recipe>.json` | Truth of each of the 38 variants, format `aletheia.truth` v1: `functions[]` (identities) and, from extractor version 2, `globals[]` (declared mutable objects) and `pointer_slots[]` (see "Declared mutable objects and pointer slots") |

The checked-in record and truth files were written by extractor version 2 (`functions[]`, `globals[]`,
`pointer_slots[]`), regenerated twice from clean build roots with byte-identical results; see
`EVIDENCE.md`.

The record holds:

- `manifest_sha256` of the loaded corpus (every `program.json` and recipe), the toolchain id (MSVC
  19.44.35228 / link 14.44.35228.0, toolset 14.44.35207, SDK 10.0.26100.0, and the SHA-256 of `cl.exe`,
  `c1.dll`, `c2.dll`, `link.exe`, `vcruntime.lib`, `ucrt.lib`) and its digest `172b267a…e167`, the build
  driver version (1), and the identity extractor version (2);
- the SHA-256 of the two recipes `msvc-od-ord` and `msvc-o2-ord`;
- per program: the `selection.json` hash (12 vendored programs; the 7 gap programs have none, because
  design section 2 rule 1 selects every function of their files), the `inputs.json` hash (WP7 plans), and
  the **lock**: every file under `test-corpus/programs/<id>/` and `test-corpus/vendor/<id>/` (wrappers,
  `exports.c`, shim headers, vendored upstream files, `UPSTREAM.json`, licence texts, `selection.json`)
  with size and SHA-256; 314 files in all;
- per variant: the DLL, `.text`, `/MAP`, export-table, and truth SHA-256s, the build input digest, the
  `selection.json` and `inputs.json` hashes, the identity count, the line-check counts, the recorded
  imports, and three informational lists that are never in the denominator: static procedures of corpus
  objects, global procedures of corpus objects that are not exported (forwarders and the `os_or_locale`
  exclusions, such as inih `ini_parse`), and the C runtime import thunks;
- totals: 19 programs, 38 variants, 235 identities, 470 scored rows.

PDB bytes are not frozen: in all 38 variants the two clean builds give different PDB bytes and the
same DLL, MAP, and truth bytes.

## Identities

The identity key is `(program id, export name)` from `program.json`. No T17-M3 truth extractor exists
yet, so WP5 implements the design's MAP-plus-PDB minimum (`rust/aletheia-corpus/src/identity.rs`, with
its own bounded MSF/PDB reader `identity/pdb.rs` and `/MAP` reader `identity/map.rs`; neither is
aletheia-core code, so the truth does not pass through the engine it scores). Per export the PDB gives
the name, RVA, and chunks (`S_GPROC32` length plus any `S_SEPCODE` blocks; none occur in v1), and the
extractor refuses the variant unless all of these hold:

1. the DLL exports the name exactly once, at the PDB RVA;
2. the PDB has exactly one global procedure of that name, in a module whose object is one of the
   program's compiled sources (a match only in a library module is refused);
3. the `/MAP` "Publics by Value" table lists it exactly once, as a function, from the same `.obj`; its
   `Rva+Base` minus the preferred load address, and its `section:offset` through the PE section table,
   both equal the PDB RVA; the preferred load address is the PE image base. The `Lib:Object` column is
   what separates corpus objects from the CRT import thunks (`vcruntime:VCRUNTIME140.dll`,
   `ucrt:api-ms-win-crt-*-l1-1-0.dll`);
4. every chunk lies inside `.text`, every `.pdata` entry starting inside a chunk ends inside it, and no
   two identities share an RVA;
5. the line-table entry at the function's first byte names the declared file: its normalized path ends
   with the declared repository path, and its SHA-256 file checksum equals the hash of the repository
   file; its line lies in the definition header, from the declared line to the first `{` at or after it.
   At `/Od` that is required. At `/O2` a first line inside the body is accepted as `approximate` when
   every line entry of the function in that file is at or after the declared line.

Result on the current tree: 470 of 470 rows pass every check; all 470 first lines are in the header
(340 with the `{` on the next line, 86 on the same line, 44 after a two-line signature), so no row needed
the `/O2` approximation; all 470 file checksums are SHA-256 and equal the repository files. Truth items
are `exact` with source `pdb`: the RVA and chunks are exact at both levels; only a line mapping could be
approximate, and that is recorded in the record's `lines_*` counts, not in the truth.

## Declared mutable objects and pointer slots (extractor version 2)

Codex's condition for the first accepted baseline (CODEX-REVIEW.md, bus #481, item 3): the truth itself
declares the module data a function may read or write and every image-address slot, so the native oracle
(WP6) compares declared objects pointer-aware instead of hashing whole writable sections. The identity
extractor writes, per variant (`rust/aletheia-corpus/src/identity.rs`, its readers `identity/image.rs`
for the PE section flags and base relocation table, `identity/tpi.rs` for the TPI type stream,
`identity/pdb.rs` for data symbols and the global symbol stream, `identity/map.rs` for the MAP section
group table; none is aletheia-core code):

- **`globals[]`**: every data object of the image's writable data sections, by RVA, as
  `{name, rva, size, section, origin, object, aliases, pointer_fields, confidence, source}`. A PDB data
  symbol (`S_GDATA32`/`S_LDATA32` of any module stream or of the global symbol stream; a function-local
  static is `function::name`) gives the name, the RVA, the exact size from its TPI type, and the offsets
  of the address-sized pointers the type declares (`pointer_fields`, through structures, unions, and
  arrays): `exact`, source `pdb`. A MAP data symbol of a writable section with no PDB symbol (a string
  literal `$SG...`, a runtime variable) is an object too, sized to the next object or the end of its MAP
  group (`.data`, `.bss`): `approximate`, source `map`. `origin` is `corpus` (a PDB symbol of a corpus
  object), `literal`, `compiler`, `crt` (a runtime library member, or a runtime support variable the
  compiler emits into a corpus object, such as `__isa_available`), or `linker`; `object` is the MAP
  `Lib:Object` input.
- **`pointer_slots[]`**: every `IMAGE_REL_BASED_DIR64` slot of the base relocation table, in writable or
  read-only data, as `{rva, size: 8, target_rva, section, writable, target_section, object, origin}`:
  `target_rva` is the slot's preferred-base value minus the image base, `object` the declared object
  holding the slot (a typed read-only object such as `z_errmsg` is named too, though only writable
  objects are in `globals[]`). Source `base_relocations`, `exact`.

The extractor refuses the variant (each its own `IdentityError` code) unless: every PDB data object has a
MAP data symbol at its RVA from its own module's object, with both MAP address forms equal; symbols at one
RVA agree on the size; every object lies inside its section and its MAP group and writable objects do not
overlap; every pointer field lies inside its object; every relocation is `DIR64` (or padding), lies in a
data section's initialized bytes (a relocation in code is refused), names an address inside the image,
and, inside a PDB-typed object, sits at one of its pointer fields without crossing the object's end.
Hostile DLL, PDB, TPI, and MAP inputs give typed errors within a time budget (`tests/objects.rs`).

Result on the current tree (`tests/objects.rs` `ordinary_variants_give_checked_data_truth`, fresh builds
in two cache roots, identical data truth): 79 objects and 24 pointer slots in the 38 variants; every
object and slot lies inside its section and the slots are exactly the relocation table, checked by an
independent header reader in the test:

| Program (variants) | `globals[]` | `pointer_slots[]` |
|---|---|---|
| `ord_musl_prng` (both) | `__seed48` (14), `init` (128), `n`, `i`, `j`, `lock` (4), `x` (8, `pointer_fields` `[0]`), `seed` (8), `musl_seed48::p` (6), all `corpus` | `x` in `.data` (to `init + 4`) and `__random_lockptr` in `.rdata` (to `lock`) |
| `ord_musl_search` (both) | `htab` (16, `pointer_fields` `[0]`: the `hcreate` table pointer, null until `hcreate`) | none |
| `ord_musl_string` (both) | `musl_strtok::p` (8, `pointer_fields` `[0]`, null until `strtok`) | none |
| `ord_gap_calls`, `ord_gap_records` (`/O2`) | `__isa_available` (alias `__isa_available_default`, 4), `crt` | none |
| `ord_inih` (`/Od`) | 7 string literals, `literal` | none |
| `ord_zlib_inflate` (`/Od`) | 48 string literals, `literal` | the 10 entries of `z_errmsg` in `.rdata` (to the literals in `.data`) |
| `ord_zlib_inflate` (`/O2`) | none (the literals are in `.rdata`) | the 10 entries of `z_errmsg` (to `.rdata`) |
| the other 25 variants | none | none |

The runtime libraries contribute no data object: `vcruntime.lib` and `ucrt.lib` give only import thunks
and IAT entries, which lie in `.text` and `.rdata` and hold no relocated slot.

## Reproducing and checking

```text
set ALETHEIA_CORPUS_DIR=<empty scratch directory>
cargo test -p aletheia-corpus --locked --offline --test freeze ordinary_identities_and_freeze -- --ignored
```

builds every `-ord` variant in two cache roots, extracts and cross-checks both builds, requires
byte-identical truth, writes `<cache>/frozen/ordinary-v1.json`, the truth files, and per-variant
extraction reports (`<cache>/reports/`), and matches the generated fields and truth
against the checked-in files. The two manual review fields carry the acceptance. The test executes
no built DLL. Without a build, `checked_in_freeze_record_matches_the_sources` (same test file) re-hashes the
manifests, recipes, locks, selections, plans, and truth files and fails on any drift, naming each path.
On a host with MSVC, the test also checks the local toolchain identity.
A scorer must refuse to run when `FreezeRecord::check_sources` reports a difference or the toolchain id
differs (design section 5).

## Freeze review checks

1. **Resolved (truth-objects package): all 12 `selection.json` files are `final`.** The 66 entries that
   were `pending_shim` are resolved against the WP4 build: 60 are `ok` (compiled at `/Od` and `/O2`
   through their wrappers, objects in both variants' PDBs) and 6 are `not_built` (`drand48.c`,
   `bcmp.c`, `index.c`, `rindex.c`, `strerror_r.c`, `strsignal.c`: no wrapper, because every external
   definition in them is excluded as `floating_point`, `forwarder`, or `os_or_locale`); `lsearch.c` and
   `explicit_bzero.c` stay compile exclusions; no selected or excluded function moved. The counts are
   exact (169 selected, 36 excluded; per family, reason, and file status). `tests/selection.rs` fails
   when a selection and its `program.json` disagree; `tests/objects.rs`
   `ordinary_variants_give_checked_data_truth` checks them against the built DLLs and PDBs. Their hashes
   changed, so the record was regenerated with the acceptance run above (`EVIDENCE.md`).
2. Two of the 235 identities have no oracle plan and stay in the denominator as unvalidated:
   `ord_gap_calls` `fold_i32` and `ord_musl_search` `musl___tsearch_balance` (`oracle: false`).
   `ord_musl_search` `musl_hsearch` now has a plan (162 cases); every other identity has at least one
   planned case.
3. Family and size: 235 identities against the design's estimate of 229; the design's share rules are
   checked by `tests/ordinary.rs`, not repeated here.

## Codex's pre-freeze conditions (CODEX-REVIEW.md, "Before freeze")

These are the proposals WP6 (native oracle) and WP8 (scorer) implement. None of them changes a frozen
file; they define how the frozen DLLs and plans are compared.

### 1. Mutable module data: declared objects and relocation-aware ranges

No whole writable-section hash is compared. The module's mutable state is compared as the list of
**declared mutable objects** in each variant's truth, `globals[]` (section "Declared mutable objects and
pointer slots" above: names, RVAs, exact PDB sizes, `pointer_fields`, origins, and the `pointer_slots[]`
inside them). For v1 that is `ord_musl_prng`'s nine `rand`/`random`/`rand48` objects, `ord_musl_search`'s
`htab`, `ord_musl_string`'s `musl_strtok::p`, the `crt` variable `__isa_available` of two `/O2` builds
(nothing initializes it under `/NOENTRY`, so it stays zero), and the string literals of the `/Od` builds
of `ord_inih` and `ord_zlib_inflate` (in `.data` because the recipes do not pass `/GF`; correct code
never writes them).

Comparison after each case, on both sides: every `globals[]` object's bytes, where each offset in its
`pointer_fields` (the declared pointers, which include every relocated slot inside a typed object) is
compared after classification (next section) and every other byte raw; a `map`-sourced object (literal or
runtime variable) has no pointer fields and compares raw. Every byte of the writable sections that is in
no object (alignment padding) must still equal the module baseline; a write there is
`diverge{module_data}` ("undeclared write"). Pages the IAT interposition (D2) or the loader touch are
outside the writable data sections (the IAT is in `.rdata` in every v1 MAP that has imports) and are never
compared.

### 2. Pointer classes, unmatched targets, and module baselines

A pointer-typed value (a return, an argument to a callback or import, a declared pointer slot, or a word
the plan's `relocs` marks as a pointer) is classified on each side as one of: `null`; `arena+off` (the
1 MiB plan arena at the fixed base, which both children map at the same address, so these also compare
raw); `heap#n+off` (allocation `n` of the interposed allocator, which lives inside the arena); `module+rva`
for data of the original image (in the recompiled child: of the hash-verified copy); `code:identity` for
an address of a corpus function (in the recompiled child the recompiled function of the same identity, so
`qsort`'s comparator argument in `ord_gap_crt` compares by identity, not address); `stack#k+d` (a
pointer into the calling thread's stack: see below); and `unmatched`. Equality is per class and offset.
(Corrected by corpus WP6: the module does not get one base in both children. Two child processes that load
the same hash-checked DLL in sequence were measured at different load bases, so an arena word that holds an
address inside the loaded fixture image, such as the message pointer zlib stores in `z_stream.msg`, is
written to the arena diff in its preferred-base form, `preferred base + rva`; the record holds no load base.
Arena and heap addresses still compare raw.)
`unmatched` (a pointer into none of these regions, on either side) never compares equal and never fails
silently: the case is `oracle_unavailable{unmatched_pointer}` when it occurs natively (a plan or oracle
limit, counted as unvalidated) and `diverge{field}` when it occurs only in the recompiled run. Integers
are never classified by value: only declared pointer kinds, `pointer_fields`, and `pointer_slots[]` are.

**How the stack class relates to section 5** (Codex, bus #481). The native and recompiled functions have
different frames, so a stack pointer is never compared by its absolute address, nor by its offset from
the stack pointer at the call, nor from the function's entry stack pointer: none of these is the same
across the two frames, and the earlier `stack+off` row (offset from the stack pointer at the call) is
withdrawn. What is compared, within one call of a corpus function, is (a) the bytes behind each stack
pointer over the oracle-defined extent of section 5, and (b) the alias relationships between the stack
pointers that call passes to imports and callbacks: each is numbered `stack#k+d`, where `k` is the
caller buffer in order of first appearance (a pointer joins buffer `k` when it falls inside the extents
already seen for `k`, else it starts buffer `k + 1`) and `d` its byte offset from that buffer's lowest
seen address. Equal `(k, d)` and equal extent bytes on both sides are equality; inih's handler, for
example, gets `name` and `value` inside one buffer (`line[200]`, same `k`, offsets that must match) and
`section` inside another (`section[50]`). Which buffer is "first" depends only on the event order, which
both sides must already share.
(Corrected by corpus WP6: the `name`/`value` example holds for `ini_parse_stream` only. There the
harness reader receives `line` first with its extent `num`, so `name` and `value` fall inside buffer `k`.
`ini_parse_string` and `ini_parse_string_length` fill `line` through inih's own static reader, which is
not an event, so the only extents seen are each string through its NUL, and `name` and `value` start
buffers of their own. The relationship between them is then not compared for those two exports. A wider
extent cannot be assumed: in a multi-line continuation call, `name` is `prev_name[50]`, a separate array
whose distance from `line` depends on the frame, so it would give false divergences. `value`'s bytes and
the buffer numbering across calls are still compared.)

The **module baseline** is explicit and comes from the truth: before the first case each child records,
as the baseline record (`module_baseline` in the oracle output, with its SHA-256), every `globals[]`
object's bytes and the rest of the writable sections, computed from the frozen DLL bytes (zero past a
section's raw data, as for `.bss`) with every `pointer_slots[]` slot rebased by the difference between
the base the image actually got and its preferred base, and then classified (`module+target_rva`). Both
children's baselines must be equal after classification (for example `x` in `ord_musl_prng` is
`module+rva(init+4)` in both); otherwise the program is `oracle_unavailable{baseline}`. Read-only slots
are never compared (the section is read-only), but they classify what a function loads from them:
`__random_lockptr` is `module+rva(lock)`, and each `z_errmsg` entry is `module+rva` of its message.
Objects a case does not touch are reported as `unchanged` against the previous record rather than
re-listed.

### 3. Equivalent initialization of the copied module

In the recompiled child the original DLL is loaded once more, from the same hash-checked file, by the
same loader call as in the native child. The v1 DLLs have no entry point (`/NOENTRY`) and no TLS
directory (checked by the WP4 driver), so loading runs no corpus code; their only load-time work is base
relocation and import binding, the same in both children. The recompiled functions reach module data only
through the `load_uN`/`store_uN` hooks, which translate original-image addresses into the copy. Then: (a)
both baselines are compared as in section 2 before any case; (b) cases run in plan order in one child per
program on both sides, so `rand`, `random`, `rand48`, `strtok`, and `hsearch` state evolves through the
same sequence; (c) the copy's code is never called by the recompiled child, so a stray call into it shows
up as an `unmatched` code pointer or a fault, not as a silent pass.

### 4. Negative oracle tests WP6 must add

Each is a hand-written stand-in DLL (built from in-repo C by the WP4 driver, never Aletheia output) run
against a frozen native record, with the expected outcome:

| Test | Stand-in change | Expected |
|---|---|---|
| wrong memory | `memchr`-like routine that also writes one byte of an out-buffer, then one into the 0xA5 guard gap | `diverge{memory}` for both, with the byte offset |
| wrong callback order | `qsort`-like routine with the same result calling the comparator in another order, then with one extra call | `diverge{events}` at the first differing event |
| wrong callback argument | the same calls with a different element pointer | `diverge{events}` |
| mismatched module state | `rand` stand-in whose seed update differs by one; another that writes an undeclared `.data` byte | `diverge{module_data}` (declared, then undeclared write) |
| wrong baseline | copy loaded with one declared object patched before the first case | `oracle_unavailable{baseline}` |
| wrong import event | `strdup` stand-in calling `malloc(len)` instead of `malloc(len + 1)` | `diverge{events}` |
| stack extent | handler stand-in passing a different string in the stack buffer at the same offset | `diverge{events}` (section 5) |
| stack alias | handler stand-in passing the same `name` and `value` strings, but from two different stack buffers instead of one | `diverge{events}` (section 2, `stack#k+d`) |
| fault | stand-in that reads past its buffer into an unmapped page | `diverge{fault}` |
| positive controls | the native DLL against itself; the `/Od` build of each program against its `/O2` build; a stand-in that replaces a `memcpy` import by a loop | `validated` (no false divergence; intrinsic-family imports compare by memory effect) |

### 5. Stack-buffer extents for imports and callbacks

When a call event (import or harness callback) receives a stack pointer, its bytes are compared
over an oracle-defined extent, before the call for inputs and after it for outputs; the address itself
compares only as the `stack#k+d` alias relationship of section 2, never by its placement in the frame.
Extents for the v1 import allowlist (`UCRT_IMPORT_ALLOWLIST` in
`build/msvc.rs`):

| Import | Extent |
|---|---|
| `memcpy`, `memmove`, `memset`, `memcmp` | `n` bytes of each buffer argument |
| `strlen`, `strcmp`, `strchr` | each string through its NUL (at most 64 KiB, else `oracle_unavailable{stack_extent}`) |
| `qsort`, `bsearch` | `nmemb * size` bytes of the array, and `size` bytes of the `bsearch` key |
| `malloc`, `calloc`, `realloc`, `free` | no buffer; `realloc` and `free` arguments are `heap#n` pointers |
| `isdigit`, `isspace`, `tolower`, `toupper`, `abs`, `_rotl`, `_rotl64`, `_byteswap_*` | integers only |
| harness `record` callback | each pointer argument as a NUL-terminated string (inih's handler gets `section`, `name`, and `value` inside its stack `line[200]` and `section[50]` buffers) |
| harness `reader` callback | the bytes the reader wrote into the destination, through their NUL, after the call (inih's stack `line` buffer); `num` is the destination's extent for the `stack#k+d` alias relationship. (Corrected by corpus WP6: the bytes past the reader's NUL are the caller's uninitialized stack, which differs between the native and the recompiled frame, so "the `num` bytes" cannot be compared.) |
| comparators (`compare_u32`, `compare_bytes`) | the element size of each argument |

Intrinsic-family imports (`mem*`, `str*`, `_rotl*`, `_byteswap_*`, `abs`) are not compared as events at
all, because MSVC adds or removes them when it compiles the emitted C (for example musl's `qsort`
`cycle` copies into its stack `tmp[256]` through `memcpy`, and the `/O2` musl string build imports
`memset`, which the `/Od` build does not); their effect is covered by the function's memory comparison.
An import or callback that receives a stack pointer and is not in this table makes the case
`oracle_unavailable{stack_extent}`.

### 6. The 70-image instruction-semantics suite

It has **no native input plans** in this sense. Its evidence today is (a) seeded paired runs of the AST
interpreter against the IR evaluator (`analyze --validate N`, inputs drawn from a seed when the test
runs) and (b) native `ctypes` runs in `rust/aletheia-core/tests/ir_msvc.rs` (44 scripts) whose inputs
are generated by the test code into a scratch `native-inputs.json`, for part of its 1,106 functions. None
of these is a frozen `aletheia.inputs` plan, and the suite has no freeze record. So it is not promised
"validated, tested on N inputs" status: it is reported as its own row with its own evidence label (design
section 5, "never pooled") until it gets frozen per-export plans run by the WP6 native runner and its own
freeze record.

## What changes the freeze

Any change to a locked file, a manifest, a recipe, a plan, a selection, the toolchain, the build driver
version, or the extractor version makes `check_sources` (or the scorer's toolchain check) fail. Such a
change is corpus v2 with a new proposal and a new baseline, never an edit of this record.
