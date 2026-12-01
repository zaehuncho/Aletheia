# Ordinary-code corpus input plans (corpus WP7)

`<program id>/inputs.json` (format `aletheia.inputs` v1) is the oracle input plan of each of the 19
ordinary-code programs (design section 4.1). The plans were written from the corpus sources, the upstream
contracts, and each gap routine's "Input domain" comment only: no decompiler, no Aletheia analysis, and no
DLL was run to make them. Native execution of the plans is WP6.

| | |
|---|---|
| Programs | 19 (12 vendored, 7 gap) |
| Planned exports | 233 of the 235 in the manifests (2 unplanned, below) |
| Cases | 15,367 (10,319 boundary, 5,048 deterministic); 1 to 256 per export |
| Generator | `tools/generate.rs` (+ `gap.rs`, `musl.rs`, `zlib.rs`, `others.rs`), `std` only |
| Checks | `rust/aletheia-corpus/tests/ordinary_plans.rs`, `tools/layout_probe.c` |

## Cases and seeds

- **Boundary** cases are written by hand per export: the setcc pilot's 32-bit, narrow, and wide edge values
  for integers; buffer lengths 0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 4095; unaligned starts 1 to
  7; needles at the start, the end, and absent; bytes 0x7f, 0x80, 0xff; overlapping moves; and the zlib
  stream kinds (stored, fixed, dynamic, dictionary, truncated, corrupt; zlib, gzip, and raw wrappers).
- **Deterministic** cases (usually 32 per export) are drawn from splitmix64 seeded with the first eight bytes,
  big-endian, of SHA-256 over `program/export`, expanded once by the generator and stored. The export's
  `seed` field records that value; the reader checks it. Nothing is generated when a plan is read or scored.
- Ids are `bNNN` (boundary) and `dNNN` (deterministic), in plan order.

## Record relocations

A `record` argument (a by-value aggregate; Win64 passes a pointer to the caller's copy) may carry `relocs`:
`{"kind": "record", "hex": "...", "relocs": [{"at": 0, "target": "keys", "offset": 5}]}` writes the 8-byte
little-endian address of block `keys` + 5 into the record's own bytes at byte 0, after the blocks are placed
and before the call, the same way a block relocation writes into a block. The reader requires `at` to be a
multiple of 8 with all 8 bytes inside the record, no two sites of one record to overlap, the target block to
exist, and `offset` to be at most its length; each failure has its own `InputsProblem` code
(`reloc_misaligned`, `out_of_bounds`, `record_reloc_overlap`, `unknown_block`). The form is additive: a
record without `relocs` reads and writes exactly as before, and every other plan is unchanged byte for byte.
Only `musl_hsearch` uses it (its `ENTRY { char *key; void *data; }`).

## Regenerating

```text
rustc --edition 2024 -O test-corpus/plans/tools/generate.rs -o <scratch>/generate.exe
<scratch>/generate.exe <repository root> --check    # every file matches, byte for byte
<scratch>/generate.exe <repository root> --write    # rewrite them
<scratch>/generate.exe <scratch dir> --dump-streams # every stored deflate stream, for another inflater
```

`cargo test -p aletheia-corpus --test ordinary_plans` includes the generator as a module, expands every plan
twice, and requires both expansions and the files on disk to be identical.

## What the crate test checks

- Every plan loads with the WP3 reader and passes `InputPlan::check_against` with its `program.json`
  (`test-corpus/programs/<id>/`, or `pending/` while WP4 has not moved it); every oracle export has a plan
  unless listed below; seeds equal the reader's `derived_seed`.
- Independently of the reader: every pointer, relocation (block and record), callback, and reader block
  resolves and is in bounds, record relocation sites are 8-aligned and do not overlap, and every layout fits
  the 1 MiB arena.
- 101 per-export rule lists over every case: each gap routine's sizing parameters fit the memory supplied,
  strings are NUL-terminated, records fit their stride, `find_sorted_u32` input is sorted, lists are
  acyclic and NULL-terminated (and the inserted node is not in the list), tree links form a tree, grid
  heights and widths match their arrays; musl copies that must not overlap use separate blocks, ctype gets
  EOF or an unsigned char, abs and div get representable results, comparators match the element width.
- musl `hsearch`: plan order is `hcreate`, `hsearch`, `hdestroy`; every case's first block is the same key pool;
  keys are relocated, NUL-terminated strings; the action is FIND or ENTER; an ENTER that stores its key uses
  a pool key; data is NULL or a pool pointer; the walk sees found and absent FINDs, new and present ENTERs,
  and at least two table resizes; and it fails on a broken case (a stored probe key, a changed pool, an
  unterminated or NULL key, an unknown action, `hdestroy` first).
- API-reachable states: musl trees satisfy musl's AVL invariants and search order; rxi maps have correct
  hashes, buckets, value pointers, and counts; rxi vectors are consistent; musl's random state pointer always
  lands in the current case; and no zlib case reaches `ZALLOC` or `ZFREE` (below).
- Negative checks: an unsorted array, a cyclic list, and an unterminated string each fail their rule.
- The generator's SHA-256 and splitmix64 match published values; its port of `inflate_table` reproduces
  zlib's own `inffixed.h` tables.

`tools/layout_probe.c` asserts, with `static_assert` against the vendored headers and the gap sources,
every struct offset and enum value the generator writes (MSVC 19.44 x64, compile only; it compiled clean,
and a deliberately wrong offset fails it). Every stored deflate stream (`--dump-streams`) was decoded by
Python's zlib 1.3.1, an independent inflater: the valid ones give exactly their data, the corrupt ones fail
with the intended error, and the dictionary stream decodes with its dictionary (the WP7 evidence folder,
outside the repository, holds the probe log and the stream check).

## Execution model these plans assume (requirements on WP6)

1. One oracle child per program runs the exports in plan order and each export's cases in order. Module
   state (musl's `rand`, `random`, `rand48`, `strtok`, and `hsearch` table; nothing else here) carries from
   one case to the next. Plan order is `program.json` order except in `ord_musl_prng`, where `random`
   runs before `initstate` and `setstate` is last (see musl prng below), and in `ord_musl_search`, where
   `hsearch` runs between `hcreate` and `hdestroy` (see musl search below).
2. The arena is one allocation at one base for the whole run; each case's blocks are written at the
   offsets `Case::layout` gives before the call, then block and record relocations are applied. A record
   argument's bytes (with its relocations) are the caller's copy the harness passes the address of.
3. Heap allocations from the interposed allocator (D2) live until freed, across cases, and never overlap
   the block region. Allocation failure returns NULL (`hcreate` of a huge size relies on it). Requests
   are small: apart from those deliberate failures, no program's plan asks for more than about 100 KiB
   in total, even if frees are never reused.
4. Harness callbacks: `compare_u32` and `compare_bytes` define total orders and ignore a third argument
   (`__qsort_r`'s comparator takes `(a, b, arg)`); `record` returns its `returns` value (0 when absent) and
   also serves void callbacks (`twalk`, `tdestroy`); `reader` hands out its block's bytes in order, with
   fgets semantics for inih's `ini_reader` (at most `num - 1` bytes, stopping after a newline,
   NUL-terminated, NULL at the end) and `in_func` semantics for zlib's `inflateBack` (sets `*buf` into the
   block and returns a count, 0 at the end). The callback kind does not say which; the export does.

## Why every case is defined behaviour in C, by family

**Gap routines (`ord_gap_*`).** Each case keeps the routine's Input domain comment: every parameter that
sizes or indexes a buffer stays within the block it describes (blocks are at least the size `program.json`
declares); strings, table records, and field records are NUL-terminated within their memory (records within
their stride); `find_sorted_u32` gets values sorted as `uint32_t`; list arguments are acyclic,
NULL-terminated, and built with relocations; tree nodes are linked so no node has two parents or is its own
descendant; grid heights and widths equal the array lengths (NULL row or cell pointers only with a zero
count); `copy_block`'s restrict pointers and `rect_intersect`'s result and argument copies are separate
blocks; `quicksort_i32` keeps `high <= 255` and `low >= 0` whenever `low < high`; Ackermann budgets are at
most 100,000 calls. Every other integer parameter is in domain over its whole range, as each source states.
The routines' arithmetic is unsigned or widened where it could overflow (WP2 and its follow-up fixed the two
undefined-behaviour bugs found then).

**musl string (`ord_musl_string`).** Strings are NUL-terminated inside their blocks; `n` never exceeds the
bytes after a pointer that the function may read or write (`strnlen` and `strndup` may get an unterminated
array of exactly `n` bytes, which C permits; `memchr` stops at the first match, C17 7.24.5.1). Functions the
standard forbids to copy between overlapping objects (`memcpy`, `mempcpy`, `memccpy`, `strcpy`, `stpcpy`,
`strncpy`, `stpncpy`, `strcat`, `strncat`, `strlcpy`, `swab`) get separate blocks; only `memmove` and
`bcopy` overlap. Destinations have room for the result. `strtok` always gets a non-NULL string (continuing
would use a pointer into an earlier case); `strtok_r` and `strsep` continue only through a pointer into the
same case's string. `swab` with an odd or negative count is POSIX-specified (nothing, or the last byte
untouched).

**musl ctype (`ord_musl_ctype`).** `is*`, `tolower`, `toupper` get EOF or an unsigned char value (C17
7.4p1): EOF and every byte value except 0xfe, which musl treats exactly as the rest of 0x80 to 0xff (the
256-case limit). `isascii` and `toascii` are defined for every int (POSIX) and get edge values.

**musl stdlib (`ord_musl_stdlib`).** `abs` and kin never get the most negative value; `div` and kin never a
zero divisor or a most-negative / -1 quotient. `atoi`, `atol` (32-bit `long` on Windows), and `atoll` get
strings whose values are representable (C17 7.22.1.2) and contain no byte above 0x7f (musl passes plain
`char` to `isspace`). `qsort`, `__qsort_r`, and `bsearch` get the harness comparators matching the element
width; `bsearch` arrays are sorted by that comparator.

**musl search (`ord_musl_search`).** Trees are built by an exact port of musl's `tsearch` insertion, so
shapes and heights are ones the API produces; keys are `uint32_t` compared by `compare_u32`. `tsearch` of an
absent key allocates its node from the heap and rebalances plan nodes in place, which is defined. `tdelete`
only gets absent keys and `tdestroy` only the empty tree, since freeing a plan node (not a heap block) would
be undefined. `insque` and `remque` get linear and circular lists. `hcreate` runs first, and its last case
(`hcreate(32)`) leaves a live table; `hsearch` runs on it, and `hdestroy` frees it after (a second `hdestroy`
gets the NULL table, which musl checks). `hsearch(ENTRY item, ACTION action)` follows musl's contract: the
table exists, `action` is `FIND` (0) or `ENTER` (1), and `item.key` points at a NUL-terminated string (record
relocation at byte 0); `item.data` is NULL or a relocated pointer and is only stored, never read. The table
keeps the key pointers of entered items, so every `hsearch` case passes the same key pool as its first block,
the same bytes at the same arena offset: a key stored by an earlier case still names the same string when
later cases compare it with `strcmp` or rehash it on resize. A key copied into a case's own `probe` block (a
different address, the same bytes) is only looked up, or entered while already present (musl then returns
the existing entry and stores nothing). The pool holds the empty key, `keyhash` collisions (`Aa`/`BB` and
their four-byte combinations), bytes 0x7f, 0x80, 0xff, a 255-byte key, interior pointers into `abc`, and enough
keys to pass `used > mask - mask/4` twice from 32 entries (growing to 64, then 128); allocation never fails
here. The crate test re-walks the cases with its own model of the table.

**musl prng (`ord_musl_prng`).** All arithmetic is unsigned. `initstate` and `setstate` leave musl's static
state pointer on the state the case passed; each such case has two 288-byte slots at the same arena offsets
and passes the slot the pointer does not refer to, so the old header both functions write (`x[-1]`) lands in
memory of the current case. `setstate` only gets states musl's `initstate` and `random` produce (a valid
`n`, `i`, `j`); `random` runs before them.

**zlib (`ord_zlib_inflate`, built with Z_SOLO).** States are ones the API produces (as `inflateInit2_` and
`inflateReset` leave them, at a header or block boundary, or at a mode reached by `inflate`), laid out for
MSVC x64 (`z_stream` 88 bytes, `gz_header` 72, `inflate_state` 7152; `layout_probe.c`). Every state already
has its window (a block of at least `1 << wbits` bytes, 32 KiB when the header chooses), so `inflate` and
`inflateSetDictionary` never allocate. Z_SOLO has no default allocator and `inflateStateCheck` requires
non-null `zalloc` and `zfree`; the input format cannot point a block field at a harness callback, so those
fields point at 8-byte sentinel blocks. That is an implementation-defined pointer representation (MSVC x64
pointers are flat 64-bit addresses with no trap representations) that zlib only compares with NULL: no case
reaches `ZALLOC` or `ZFREE`, because `inflateEnd`, `inflateCopy`, `inflateInit_`, `inflateInit2_`,
`inflateBackInit_`, and `inflateBackEnd` only get inputs their checks refuse first, and `inflateReset2` only
keeps a window whose bits do not change (the crate test checks each of these). Should a sentinel ever be
called, the arena is not executable and the case faults, which design section 4.1 makes a plan bug caught at
freeze. `inflate_table` gets lengths in 0..15 (0..7 and 19 symbols for code-length codes), at most 288
literal/length or 32 distance symbols, a 852-entry output table, and a 320-entry work area, as inftrees.h
documents. `inflate_fast` gets its documented entry state (mode LEN, `avail_in >= 6`, `avail_out >= 258`,
`start >= avail_out`, `bits < 8`), with decoding tables built by a port of `inflate_table` (checked against
`inffixed.h`). `crc32_combine64` and `crc32_combine_gen64` get non-negative lengths (a negative one never
terminates), `zError` codes -6 to 2, and `zmemcpy` separate blocks.

**xxHash (`ord_xxhash`).** Streaming states come from an exact port of `XXH32`/`XXH64` reset and update, so
`update`, `digest`, and `copyState` see reachable states. A NULL input is only passed with length 0.
`freeState` only gets NULL (a state from `createState` does not outlive its case; a plan block is not a heap
block); `createState` allocates from the interposed heap.

**SipHash (`ord_siphash`).** Keys have the documented 16 or 8 bytes, outputs room for 16, and `outlen` is one
of the two documented values (8 or 16; 4 or 8 for `halfsiphash`). Inputs are never NULL.

**jsmn (`ord_jsmn`).** Every `jsmn_parse` gets a freshly initialized parser, a text block of at least `len`
bytes, and NULL tokens or an array of `num_tokens` 16-byte tokens; jsmn bounds every access by `len`, the
first NUL, and `num_tokens`.

**inih (`ord_inih`).** Texts are NUL-terminated (`ini_parse_string_length`'s length never passes the block);
lines longer than `INI_MAX_LINE` exercise the documented truncation; the handler returns 1 or 0; `user` is
NULL or a block.

**rxi map and vec (`ord_rxi_map`, `ord_rxi_vec`).** Maps are built by an exact port of `map_set_` and
`map_remove_` (bucket order, resizes, node layout); vectors are consistent (`length <= capacity`, data holds
`capacity` elements, NULL data only with capacity 0). No case makes rxi `realloc` or `free` a block the plan
supplies: `map_set_` adds a new key only while `nnodes < nbuckets` or to the empty map, `map_remove_` only
gets absent keys, `map_deinit_` and `vec_compact_` only the empty structure, and vector growth only happens
from NULL data. Indexes and ranges stay within `length`, as each macro in `vec.h` guarantees.

## Exports without a plan

| Export | Reason |
|---|---|
| `ord_musl_search/musl___tsearch_balance` | `program.json` marks it oracle false (design section 4.5) |
| `ord_gap_calls/fold_i32` | `program.json` marks it oracle false (its `step` parameter is declared as an integer, not a callback) |

The list is `UNPLANNED` in `tools/generate.rs`; the crate test fails if any other oracle export has no plan.
