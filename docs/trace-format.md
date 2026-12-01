# `.altrace` trace format, version 1

`.altrace` is the one file format for dynamic evidence in Aletheia. The
debug-API probe, the region emulator, and the drcov and TTD importers write
it; every consumer reads it through `trace::Reader::open`. This document is
the byte-level contract. The implementation is `rust/aletheia-core/src/trace/`
and the source of the design is T08 §4.3 of the suite plan.

Status: the types, writer, reader, budgets and diagnostics exist (T08-P1). No
producer writes traces yet, and there is no `analyze --trace-dump` flag yet;
`cargo run -p aletheia-core --example trace_dump -- FILE` prints a trace.

## Layout

All integers are little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic `ALTT 01 0D 0A 00` (`"ALTT\x01\r\n\0"`) |
| 8 | 4 | Header length *H*, at most 262,144 (256 KiB) |
| 12 | *H* | Header, UTF-8 JSON |
| 12 + *H* | ... | Chunks, then one `END ` chunk |

Byte 4 of the magic is the format generation (1). The CR LF NUL tail catches
text-mode transfers. Readers sniff only the first four bytes (`ALTT`), as
`recovered::is_artifact` does for `ALTR`.

### Chunks

| Size | Field |
|---|---|
| 4 | Tag, four ASCII bytes |
| 4 | Flags |
| 4 | Payload length *L* |
| 4 | CRC-32 |
| *L* | Payload |

- The CRC is CRC-32 as zlib and PNG compute it (reflected polynomial
  `0xEDB88320`, initial value and final XOR `0xFFFFFFFF`). It covers the tag,
  flags and length fields, then the payload. Check value:
  `crc32("123456789") = 0xCBF43926`.
- Flag bit 0 marks a chunk **critical**. Bits 1 to 31 are reserved and must
  be zero. A reader that does not know a tag rejects the chunk when it is
  critical and skips it with a diagnostic when it is not. A reader that knows
  a tag decodes it whatever its flags.
- *L* is at most 16 MiB, and at most 256 KiB for `END `.
- A file holds at most 65,536 chunks, `END ` included. Writers do not emit
  more; a reader reads any further chunks and their records but leaves them
  out of its chunk table (see [Budgets](#budgets)).
- The writer keeps one buffer per kind and closes a chunk before its payload
  would pass 1 MiB, on `flush`, and on `finish`. `finish` emits the open
  buffers in the order `MODS THRD EVNT COVR STEP BLOB INST DIAG`, then `END `.
  The output is a deterministic function of the records and their order. A
  kind may appear in several chunks; readers concatenate them.

| Tag | Flags (v1) | Encoding | Content |
|---|---|---|---|
| `MODS` | critical | JSON lines | Loaded modules |
| `THRD` | critical | JSON lines | Threads |
| `EVNT` | critical | JSON lines | Events |
| `COVR` | critical | binary | Executed blocks |
| `STEP` | non-critical | binary | Executed instructions with register and memory effects |
| `BLOB` | non-critical | binary | Content-addressed bytes |
| `INST` | non-critical | JSON lines | Every instrumentation write into the target |
| `DIAG` | non-critical | JSON lines | What the producer could not record |
| `END ` | critical | JSON | Totals, coverage statement, digest |

JSON-lines payloads hold one compact JSON object per line, each ended by
`\n`. A line is at most 64 KiB.

## Value encodings

- **Addresses and raw values** (`va`, `base`, `raw`, `ret`, `teb`, `dr7`,
  `old`/`new` of PEB fields and register overrides) are strings: `0x`
  followed by 1 to 16 hex digits. Writers emit lowercase without leading
  zeros. This keeps values above 2^53 intact in JSON readers that use
  doubles. Sizes, counts, ids, NTSTATUS codes and protections are numbers.
- **Digests** are 64 lowercase hex digits of SHA-256.
- **`Loc`** is `{"va": hex, "module": u16?, "rva": u32?}`; `module` indexes
  `MODS`. Fields marked `?` are omitted when absent.
- **Open enums.** String-valued enums (`backend`, `isolation`, `machine`,
  `cloak`, `disposition`, `op`, `rw`, `breakpoint`, `reason`, `budget`,
  `evidence`) read an unknown value as `Other(value)`, so a newer minor
  version still loads. `Other` values obey the string limit.
- **Strings** that came from the target or a provider (paths, names, decoded
  arguments, environment fields) are untrusted. Consumers print them as JSON
  or with control characters escaped.

## Header

```json
{"schema":{"major":1,"minor":0},
 "producer":{"name":"...","version":"...","backend":"debug-api"},
 "subject":{"sha256":"...","name":"...","size":4096,"machine":"x64"},
 "environment":{"windows_build":"26100","provider":"manual","isolation":"analyst-vm",
                "accelerator":"...","snapshot_label":"..."},
 "budgets":{"steps":200000,"events":1000000,"wall_clock_ms":30000},
 "cloak":"basic"}
```

`backend` is one of `debug-api`, `ir-emulator`, `drcov-import`, `ttd-import`,
`hv`. `isolation` is `disposable-sandbox`, `analyst-vm` or `this-machine`.
`machine` is `x86`, `x64` or `arm64`. `cloak` is `off`, `basic` or
`standard`. `subject`, `environment`, `budgets` and `cloak` may be omitted;
every field inside them is optional. `budgets` records what the producer was
configured with; readers do not take their limits from it. Writers write
schema `1.0`; this writer refuses a header that names another.

The header has no CRC of its own (T08 §4.3). A change to it that keeps the
JSON valid and within its limits is caught only by the `END ` digest, so in a
trace without `END ` it goes unnoticed.

## Records

### `MODS`

`{"index":u16, "base":hex, "size":u64, "path":str?, "timestamp":u32?,
"size_of_image":u32?, "checksum":u32?, "header_sha256":digest?,
"file_sha256":digest?, "evidence":[...]?}`

`index` is unique in the trace. `path` is what the target reported.
`evidence` names how the module was matched to an analyzed image:
`header_sha256`, `file_sha256`, `timestamp_size`, `reported_path` (at most 8).
`Trace::coverage(sha)` selects modules by `file_sha256`.

### `THRD`

`{"tid":u32, "start":Loc?, "teb":hex?, "created_seq":u64?, "exited_seq":u64?}`

### `EVNT`

Every event is `{"seq":u64, "tid":u32?, "kind":"...", ...}`. `seq` is the
debugger-serialized order; guest ticks are advisory. The kinds and their
fields:

| Kind | Fields |
|---|---|
| `ProcessStart` | `pid`, `module`?, `entry`: Loc? |
| `ModuleLoad`, `ModuleUnload` | `module` |
| `ThreadStart` | `start`: Loc? |
| `ThreadExit` | `exit_code`? |
| `Exception` | `code` (u32), `va`: Loc, `first_chance`, `disposition` (`passed`, `handled`) |
| `ApiCall` | `call_id`, `parent_call_id`?, `api` `{library, symbol}`, `args` [Arg], `caller`: Loc |
| `ApiReturn` | `call_id`, `ret`: hex, `out_args` [Arg] |
| `MemoryOp` | `op` (`alloc`, `free`, `protect`, `write`, `map`, `unmap`), `pid`, `base`: hex, `size`, `old`?, `new`? (protections) |
| `MemoryAccess` | `va`: hex, `size`, `rw` (`read`, `write`, `execute`), `pc`: Loc |
| `ChildProcess` | `pid`, `parent_pid`, `path`? |
| `BreakpointHit` | `id`, `breakpoint` (`software`, `hardware`, `page`), `va`: Loc, `access`?, `fault_va`: hex? |
| `Capture` | `artifact_sha256` |
| `Stop` | `reason` (`initial`, `breakpoint`, `step`, `exception`, `module_load`, `thread_event`, `exited`, `budget`, `timeout`, `cancelled`, `target_lost`), `exit_code`?, `budget` (`steps`, `events`, `wall_clock`)? |

An Arg is `{"name", "ty", "raw": hex, "decoded": str?, "blob": digest?,
"size": u64?, "handle_of": u64?}`: `decoded` is bounded text (a string, flag
or enum names), `blob` names a `BLOB` preview of a buffer whose full length is
`size`, and `handle_of` is the `call_id` whose return created the handle. A
call has at most 64 arguments.

A kind the reader does not know decodes to `EventKind::Unknown { kind }` and
its other fields are dropped. A writer refuses to write an `Unknown` record.

### `INST`

`{"seq":u64, "tid":u32?, "kind":"...", ...}` with kinds `Int3` (`va`: Loc,
`set`, `original_sha256`?), `DebugRegisters` (`dr0` to `dr3`, `dr7`: hex),
`PageProtection` (`base`: hex, `size`, `old`, `new`), `PebField` (`field`,
`offset`, `old`, `new`: hex), `RegisterOverride` (`reg`: register id, `old`,
`new`: hex), and `MemoryWrite` (`va`: Loc, `size`, `original_sha256`,
`new_sha256`). Unknown kinds decode to `Unknown`.

### `DIAG`

`{"seq":u64?, "tid":u32?, "kind":"...", ...}` with kinds `LostEvents`
(`count`, `reason`), `HookFailed` (`api`?, `va`: Loc?, `reason`),
`UnreadableArgument` (`call_id`, `name`, `address`: hex?), `Unreturned`
(`call_id`, `reason`) and `Note` (`code`, `message`). Unknown kinds decode to
`Unknown`.

### `COVR`

A payload of 12-byte records `module u16 | rva u32 | size u16 | hits u32`,
strictly ascending by `(module, rva)` across all `COVR` chunks. `size` and
`hits` are at least 1; one-shot block breakpoints record 1 hit.

### `STEP`

A payload of records `body_len u16 | body`:

| Field | Size |
|---|---|
| seq | u64 |
| tid | u32 |
| va | u64 |
| insn_len | u8, 1 to 15 |
| insn | insn_len bytes: the instruction bytes, not a hash (master plan D47) |
| reg_count | u8, at most 64 |
| reg_count times: reg | u16 register id |
| width | u8, 1 to 64 |
| value | width bytes, little-endian |
| mem_count | u8, at most 32 |
| mem_count times: addr | u64 |
| rw | u8: 0 read, 1 write, 2 execute |
| size | u8, 1 to 64 |
| value | size bytes |

Bytes after `value` of the last access and before `body_len` ends are a newer
minor version's extension; readers ignore them. A record is at most 6,696
bytes with its length field.

Register ids (x86-64): 0 to 15 are `rax rcx rdx rbx rsp rbp rsi rdi r8` to
`r15`; 16 `rip`; 17 `rflags`; 18 to 23 `es cs ss ds fs gs`; 24 `fs_base`;
25 `gs_base`; 32 to 63 `xmm0` to `xmm31`; 64 to 71 `k0` to `k7`; 72 to 79
`st0` to `st7` (10-byte values); 80 `mxcsr`. A 32-bit register uses its 64-bit
parent's id with a 4-byte value; a 32- or 64-byte value on an `xmm` id is the
YMM or ZMM register. Ids 0x100 to 0x1FF are reserved for AArch64. Readers keep
ids they do not know.

### `BLOB`

A payload of records `sha256 [32] | len u32 | bytes [len]`. The digest is the
SHA-256 of the bytes; a record whose bytes do not match, or that repeats a
digest, is skipped with a diagnostic. Buffer arguments reference blobs by
digest (`Arg.blob`).

### `END `

```json
{"totals":{"modules":1,"threads":1,"events":6,"coverage":2,"steps":1,"blobs":1,
           "instrumentation":2,"diagnostics":1},
 "statement":{"event_kinds":["ApiCall"],"all_threads":true,"threads":[],"modules":[0],
              "drops":[{"what":"events","count":3,"reason":"writer limit"}],
              "budget_stops":[{"budget":"steps","seq":200001}],
              "notes":["direct syscalls bypass API hooks"]},
 "sha256":"..."}
```

`sha256` covers every byte of the file before the `END ` chunk header.
`totals` counts the records the writer wrote. The coverage statement lists
the event kinds recorded completely, for which threads and modules, what was
dropped, which budgets stopped the run, and known blind spots; each list holds
at most 4,096 entries. The writer adds its own drops to `drops` with reason
`writer limit`.

## Budgets

The writer and the reader enforce these on their own; the reader never takes
them from the header (master plan C9). A caller may lower any of them; only
the file size and the decoded-memory budget may be raised, to their hard
caps.

| Budget | Default | Source |
|---|---|---|
| File | 512 MiB (hard cap 2 GiB) | T08 §4.3 |
| Header | 256 KiB | T08 §4.3 |
| Modules, threads | 4,096 each | T08 §4.3 |
| Events | 1,000,000 | T08 §4.3 |
| One JSON line | 64 KiB | T08 §4.3 (events of at most 64 KiB) |
| Short strings | 520 bytes | T08 §4.3 |
| Decoded argument text | 2,048 bytes | T08 §4.3 (`UNICODE_STRING` 2 KiB) |
| One blob / all blobs | 4 KiB / 64 MiB | T08 §4.3 |
| Distinct blobs | 262,144 | Chosen here: 64 MiB of 256-byte previews |
| Coverage records | 4,000,000 | T08 §4.3 |
| Step records | 1,000,000 | T08 §4.3 |
| `INST` records, `DIAG` records | 1,000,000 each | Chosen here, matching events |
| Chunk payload | 16 MiB (`END ` 256 KiB) | Chosen here |
| Chunks per file, `END ` included | 65,536 | Chosen here: 1 MiB chunks need about 2,200 at the 2 GiB cap; the rest is room for `flush` |
| Decoded records | 1 GiB (hard cap 4 GiB) | Chosen here; bounds reader memory, not a property of the file |

The decoded-records budget bounds the memory a reader holds, which JSON
lines could otherwise make several times the file size: a 32-byte argument
such as `{"name":"","ty":"","raw":"0x0"}` decodes to about 150 bytes. Before
the reader stores a record it charges the record's decoded size, the inline
size of its type plus the bytes of the strings and lists it owns, and a
record that does not fit is dropped. Lengths are counted, not spare capacity
or allocator overhead, so the memory in use can reach about twice the figure
through list growth. `Trace::decoded_bytes()` reports the figure. The measure
depends on this implementation's types, so other writers need not track it.
This writer charges every record the same way, so what it writes loads in
full under the same limits.

The writer drops a record over a count, file, chunk or decoded-records
budget, returns `WriteError::Limit`, and states the drop. It reserves room
for `END ` when it checks the file budget, and one chunk for each open
buffer plus one for `END ` when it checks the chunk budget, so `flush` and
`finish` never pass it. A record that fails a field check (a string over its
limit, an instruction of 0 or 16 bytes, unsorted coverage) is rejected with
`WriteError::Field` or `WriteError::Invalid`.

## Reading damaged traces

These are errors (`TraceError`), because there is no trace without a header: a
bad magic, an unsupported generation or schema major, a file over the file
budget, a truncated, oversize or malformed header, and a header string over
its limit.

Damage after the header ends reading at the last good chunk. Every record of
the chunks before it is kept, and `Trace::completeness()` says why reading
stopped:

- `Complete`: `END ` was read and its digest matched.
- `Truncated { last_good_chunk }`: the file ends before `END `, at a chunk
  boundary or inside a chunk.
- `Corrupt { last_good_chunk, error }` with a typed `ChunkError`:
  `CrcMismatch`, `OversizeLength`, `UnknownCritical`, `ReservedFlags`,
  `MalformedEnd` or `DigestMismatch`.

`last_good_chunk` is the zero-based index of the last accepted chunk, or
`None`. Inside a chunk whose CRC holds, a malformed record (bad JSON, a known
kind with missing fields, a string over its limit, an out-of-order coverage
record, a step with a bad length, a blob whose digest does not match) is
skipped and reported as a `MalformedRecord` diagnostic with its ordinal in the
chunk. Records over a reader budget are dropped and reported once per budget
as `LimitReached`. Chunks past the chunk budget are still read and their
records kept, but `Trace::chunks()` lists only the first 65,536; their
`LimitReached` counts the chunks left out. Other diagnostics:
`NewerMinorVersion`, `UnknownChunkSkipped`, `TotalsMismatch` (the `END `
totals differ from the records kept), `TrailingBytes` after `END `. At most
1,000 diagnostics are kept; the rest are counted in `Suppressed`.

## Versioning

- The generation byte changes only for a layout change of the preamble or
  chunk framing. Readers reject other generations.
- `schema.major` changes for any change an old reader would misread. Readers
  reject other majors.
- `schema.minor` adds optional JSON fields, new tagged kinds, new open-enum
  values, new non-critical chunks, and trailing bytes in `STEP` bodies. Old
  readers ignore unknown fields, decode unknown kinds and values as
  `Unknown` and `Other`, skip unknown non-critical chunks, and report
  `NewerMinorVersion`.
- A new chunk that an old reader must not skip is critical, and old readers
  reject the trace from that chunk on.

## Format prefix registry

Every sniffed binary format in Aletheia has a distinct four-byte prefix
(master plan C10). The registry is the test
`trace::tests::format_prefixes_are_registered_and_distinct`; a new format adds
its prefix there.

| Prefix | Format |
|---|---|
| `ALTR` | `.alrec` recovered artifact |
| `ALVM` | Fixture VM program |
| `ALTH` | Static worker frames (desktop app; v2 is `ALTH\x02`) |
| `ALTT` | `.altrace` trace |
| `ALBD` | `.albundle` run bundle (T08-M8) |

## Golden

`rust/aletheia-core/tests/fixtures/trace/golden_v1.altrace` (2,769 bytes) is
assembled by hand in `make_golden_v1.py` next to it, with zlib's CRC-32 and
hashlib's SHA-256. The Rust tests assemble the same bytes again with the
in-tree CRC, check that the reader returns exactly the expected records and
that the writer reproduces the file byte for byte, truncate it at every
offset, flip each CRC byte, and run 5,000 byte mutations. Record kinds the
golden does not hold are pinned in `trace::event` tests, one hand-written
JSON line per kind that the encoder must produce and the decoder must read.
