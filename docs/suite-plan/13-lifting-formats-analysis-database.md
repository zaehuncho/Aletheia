# T13 — Lifting Breadth, Formats & Whole-Program Analysis Database

## 1. Outcome

An analyst opens a 32- or 64-bit x86 PE, an ELF or Mach-O file for x86 or AArch64, or a raw shellcode blob with a chosen architecture, base, and entry, alone or together with the DLLs it imports or the payload it loads. One background auto-analysis then discovers functions, blocks, cross-references, strings, and call edges across every program in the project, within stated budgets. The results land in a persistent, versioned analysis database. Reopening that database takes seconds. The analyst edits the program model (functions, bounds, code, data, typed data), and an edit re-analyzes only what it invalidates. Every instruction lifts into one architecture-neutral IR (schema 2) that covers integer, floating-point, SSE/AVX, x87, `rep` string, and segment-relative code. Each instruction carries its semantic provenance (exact, SLEIGH-derived, declared intrinsic, or unknown), coverage is reported per function and per program, and expressions can be searched by IR shape. Binaries with 100k+ functions stay inside documented memory and time ceilings.

Definition of done:
- `ir2` lifts x86-64, x86-32, and AArch64 so that the known-source function bodies of the compiler fixture set contain no `Unknown` general-purpose integer instruction. System instructions (`cpuid`, `xgetbv`, `rdtsc`, `int`, `syscall`) are declared intrinsics. FP, SIMD, and x87 kernels agree bit for bit with native execution of the same known-source fixtures.
- The `program` loaders cover PE, ELF, Mach-O (thin and selected universal slice), raw blobs, `.alrec` recovered artifacts (T01), and minidumps (T08's reader). They produce one memory map, seeds, symbols, and import bindings, each under explicit limits and mutation tests.
- `aletheia analyze <sample> --db <file>` (T14's router) runs resumable whole-program analysis. Two runs, a 1-thread and an 8-thread run, or an interrupted run that is resumed, produce an identical logical database digest, provided no run stopped on a wall-clock budget.
- The database has versioned schemas, migrations with fixtures, a user layer that auto-analysis never overwrites, lossless import and export of `.aletheia` v1 projects, a program-model edit API whose edits are T11 journal ops, multi-program projects with imports resolved into other members, and an IR-shape index.
- Byte patching is T03-M14's (G6; T13-M19 is withdrawn). T13 only re-analyzes a patched copy as a linked member (4.13); the sample is never modified (D35).
- `ir2` has a dataflow layer (T13-M20, the counterpart of `ir/flow.rs` `Ssa`) so adapters need no private def-use pass.
- On a pinned large known-source build and a 100k-function synthetic PE, the targets in section 4.7 are met and tracked by T17's harness.
- The build-or-adopt decision for architecture breadth is recorded. The SLEIGH tier-2 path, if the owner approves it (A11), sits behind a feature flag with its own oracle tests.

Master-plan rows that bind this track: C1, C3, C7, C8, C11–C17, C20–C22, C27, C28, C30, C31; D5–D8, D13, D28, D29, D31, D35, D40, D41; decisions A1 ★, A2, A9–A11, A17, A20, B8, G6, P9, S1. Where this file and `README.md` disagree, `README.md` wins.

## 2. Current state

**Verified by reading** (2026-11-26, files re-opened after Codex's morning edits; Codex keeps editing `ir.rs`, `ir/win64*`, `ir/evaluate*`, `ir/frame.rs`, and `ir/calls*`, so every list is a snapshot)

- **IR v1** (`rust/aletheia-core/src/ir.rs`, `SCHEMA_VERSION = 1`). `ir::Function` holds one `Operation` per decoded instruction, keyed by `Source { va, rva, byte_len }`, plus `warnings`, `jump_tables`, and `indirect_targets`. Operand types are x86-specific: `Gpr`, `RegisterPart`, an x86 `Address`, `FlagEffects`, `Condition`. Vector state is `Xmm` (XMM0–XMM31), `VectorWidth`, and `MaskRegister` (K0–K7). There are no temporaries, no x87 state, and one effect per instruction.
- **v1 has grown well past scalar SSE.** Besides integer ops and `ScalarArithmetic`/`ScalarCompare`/conversions, `Operation` now has `ScalarSqrt`, VEX scalar forms (`AvxScalarArithmetic`, `AvxScalarSqrt`, `MergeAvxScalar`, `LoadAvxScalar`), packed float (`AvxPackedArithmetic`, `AvxPackedSqrt`), `FusedMultiplyAdd`, `FloatMaskCompare`, `PackedConvert`, `WidenF16`/`NarrowF16`, `EstimateFloat`, `EvexPackedUnsigned`, `MoveMask`, and 128/256-bit moves and zeroing (`CopyVector`, `LoadVector`, `StoreVector`, `ZeroVector`, `ZeroVectorUpper`, `ZeroVectors`). Newer variants: `BitsToXmm`, `XmmToBits`, `CopyLow64BitsXmm`, `IntegerToHalf`, `HalfToInteger`, `PackedHalfInteger`. New files: `ir/win64/evex.rs`, `ir/win64/fp16.rs`, `ir/evaluate/evex.rs`, `ir/evaluate/estimate.rs`. Matching fixtures exist (61 `tests/fixtures/ir_*` sources, including `ir_avx_*.asm`, `ir_fma3.asm`, `ir_f16c.asm`, `ir_fp_masks.asm`, `ir_float_estimates.asm`, `ir_packed_*.asm`, `ir_evex_unsigned.asm`, `ir_fp16_integer.s`). `tests/ir_msvc.rs` has 55 `#[ignore]` tests; `tests/ir_evex_unsigned.rs` and `tests/ir_fp16_integer.rs` are one test each; `ir/evaluate.rs` has 35 unit tests.
  - `ir/evaluate/scalar.rs` (1,024 lines) is a hand-written soft-float: four rounding modes, DAZ/FTZ, signed zeros, NaN payloads, sticky flags, sqrt, fused multiply-add, packed and mask compares, F16 and unsigned conversions. `Machine` has `mxcsr` and `EvalError::InvalidMxcsr`. Native-match evidence is out of tree, not re-verified.
- **x64 lifter** (`ir/win64.rs`: `lift_function`, `lift_decoded`, `lift`). `lift_decoded` re-decodes each `disasm::Instruction` with iced in 64-bit mode only.
  - Integer: `nop`, `mov/movzx/movsx/movsxd`, `lea`, `add/sub/and/or/xor`, `inc/dec`, `cmp/test`, `mul/imul`, `cbw/cwd/cdq/cqo`, `div/idiv`, `btc`, `not`, `shl/shr/sar` by imm8, `setcc`, `push/pop` of a 64-bit register, `jmp`/`call`, `ret`, `jcc`, `cmovcc` (not 8-bit).
  - SIMD: legacy and VEX scalar SSE (moves, arithmetic, sqrt, min/max, compares, conversions), `ldmxcsr/stmxcsr`, VEX 128/256-bit packed float arithmetic and moves, zeroing idioms, FMA (when CPUID reports it), F16C, estimates, some EVEX unsigned conversions and mask compares.
  - Still `Operation::Unknown { mnemonic, direct_target }`: `neg`, `adc/sbb`, rotates, shifts by `cl`, `xchg`, `bt/bts/btr`, `bswap`, `leave`, `push imm`, `movs/stos`, x87, packed integer SIMD, and anything with a `lock`/`xacquire`/`xrelease` prefix. `location`, `scalar_location`, and `packed_location` reject FS/GS memory operands.
- **Consumers of v1.** 30 files under `src/` match `Operation::`; without `ir.rs`, `ir/win64.rs`, and its `evex.rs` and `fp16.rs`, 26 consumers remain: `ir/flow.rs`, `ir/frame.rs` (+`frame/aggregate.rs`), `ir/calls.rs` (+`calls/{duplicate,graph,scalar,stack}.rs`), `ir/simplify*` (dispatchers incl. `dispatcher/table.rs`, MBA), `ir/strings.rs`, `ir/evaluate*`, `decompile/native*` (`short_circuit`, `switch_loop`, `terminal_switch`), `switches*`, `indirect.rs`, `fingerprints.rs`, `pe/unwind.rs`, `analysis.rs`, `fixture_vm.rs`.
- **v1 dataflow** (`ir/flow.rs`, `pub(crate)`). `Layout::new(&Function, Cancellation)` gives successors, predecessors, and `straight` ranges per instruction index. `Ssa::build` and `Ssa::build_with_opaque_calls` give per-instruction `Definition::{Entry, Write(i), Phi(i)}` for the 16 GPRs plus one flags slot only, with a phi identity at every join of more than one predecessor. There is no XMM, stack-slot, or memory tracking. `ir/calls.rs` (`CallSite`, `Argument`, `value_origin`, `proven_constant`) and `ir/frame.rs` build on it, so T18's call-site decoder and T20's `arg_stores` cannot move to `ir2` until `ir2` has an equivalent (T13-M20). `Unknown` is pessimistic: `frame.rs` sets `uncertain_stack = true`, and `evaluate.rs` returns `EvalError::Unsupported`. Evaluator budgets: `MAX_STEPS` 100,000, `MAX_MEMORY_BYTES` 1 MiB, `MAX_MEMORY_REGIONS` 64.
- **ARM64** (`arm64.rs`: `analyze`, `effect`; `arm64/lift.rs`: `Effect`). A second, separate effect IR for integer moves, ALU, NZCV, `csel/cset`, loads and stores, branches, calls, returns; unsupported encodings become `Effect::Unsupported`. Only the desktop's `arm64_pane.rs` displays it. `AnalysisSnapshot::analyze_arm64` requires PE machine `0xaa64`, and `pe::x64_function_table` returns empty for other machines, so ARM64 PEs get no `.pdata` seeds.
- **Disassembly** (`disasm.rs`). Private `walk_regions` serves `InstructionSet::{X86(bits), Arm64}` over `CodeRegion` slices with `DisassemblyLimits` (no `stop_at` field yet) and `DisassemblyDiagnostics`. Each `disasm::Instruction` owns `mnemonic: String`, `op_str: String`, and `bytes: Vec<u8>`; traversal state is a `BTreeMap<u64, Instruction>`. `build_cfg_with_leaders` builds blocks; `compute_xrefs` gives per-traversal xrefs.
- **Orchestration** (`analysis.rs`). `AnalysisSnapshot` owns `raw`, a lazy SHA-256, `format`, `pe: pe::PeInfo`, `portable_images`, the verdict, `x64_function_table`, and `function_catalog`. Limits: `MAX_INSTRUCTION_COUNT` 10,000, `MAX_MAPPED_CODE_BYTES` (`mapped_regions`), `MAX_PE_BYTES` 128 MiB. `instruction_bitness` accepts machines `0x14c` and `0x8664`; `lift_ir_cancellable` returns `AnalysisError::UnsupportedIrMachine` for a parsed PE whose machine is not `0x8664`. Each request re-disassembles; on the desktop each worker request rebuilds engine state (`docs/native-analysis.md`).
- **ELF/Mach-O** (`image.rs`, `image/elf.rs`, `image/macho.rs`). `Image` exposes format, kind, architecture, address bits, byte order, entry, segments, `file_span_at`, `address_at`. Limits: 8,192 commands, 1,024 segments, 32 slices. ELF accepts only `ET_EXEC`/`ET_DYN` and reads no section headers; Mach-O accepts `MH_EXECUTE`/`MH_DYLIB`/`MH_BUNDLE`, entry from `LC_MAIN` only. No symbols, relocations, imports, unwind data, or disassembly path.
- **Recovered artifacts** (`recovered.rs`, T01). `.alrec` = `Manifest { machine, entry_va, mappings (≤ 256, MAX_MAPPINGS), imports (≤ 1,024, MAX_IMPORTS) }` plus a payload; `Snapshot::{metadata, captured_file_bytes, disassemble, analyze_ir, decompile}`; `recovered::encode`. The raw loader reuses this explicit-mapping model.
- **PE seeds and exports.** `pe/function_catalog.rs`: `FunctionSource::{Entry, Export, TlsCallback, GuardCf, ExceptionRange}`, caps 32,768 exports, 4,096 TLS callbacks, 65,536 Guard CF entries; `MAX_X64_FUNCTION_RECORDS` 65,536 in `pe.rs`. `pe/metadata/exports.rs` reports `ExportKind::{Code, Data, Forwarder, Unbacked}`; `pe::resolve_import_slots` and `references::import_slots` are `pub(crate)`.
- **Project** (`project.rs`, `SCHEMA_VERSION = 1`). `validate` requires an exact version. Annotations are keyed by `u32` RVA, except `Bookmark::Hex { file_offset }`. Limits: 3 MiB, 4,096 names, 256 comments, 256 signatures, 8,192 call references, 4,096 visits, 128 bookmarks, 16 recovered artifacts. `sample_path` and `recovered_artifacts` hold host paths, which T11 moves to `local`.
- **CLI** (`cli.rs`, `cli/args.rs`): a hand-written flag parser, no subcommands yet (T14-P4 seeds the router). `src/symbols.rs` is the demangler, unrelated to the planned `image::symbols`.
- **Tests.** `tests/ir_msvc.rs` is `#[ignore]` and needs MSVC (vswhere or `ALETHEIA_TEST_CL`) plus native fixture execution. `tests/arm64_semantics.rs` checks ARM64 effects structurally; the Unicorn comparison was out of tree. `rust/test-support/mutations.rs` is pulled in with `#[path]`.
- **Other.** `Cancellation<'a>` wraps an optional `&dyn Fn() -> bool`, with no progress or resume. The desktop worker (`static_worker.rs`) has `MAX_REQUEST` 2 MiB and `MAX_RESPONSE` 32 MiB; its AppContainer job is 512 MiB, 15 s CPU, 30 s wall. `fingerprints.rs` caps 64 functions and 256 instructions.
- **Dependencies** (`aletheia-core/Cargo.toml`). iced-x86 1.21 with `decoder`, `instr_info`, and formatters (no `encoder`), `exarmo-aarch64 =0.4.0`, `object =0.39.1` (`read_core`, `elf`, `macho`). gimli 0.33.0 and memmap2 0.9.12 are in the local registry and in `Cargo.lock` only through optional `yara-rules`. In local `object` 0.39.1, `read::elf` symbols/relocations/dynamic and `read::macho` function starts, exports trie, and `dyld_info` compile under the enabled features; there is no parser for dyld bind opcodes, chained fixups, or `__unwind_info`.

**Not verified**
- The share of `Unknown` on real compiler output (T13-P1 adds the census).
- Memory use of a 10,000-instruction request.
- Whether redb or SQLite resists deliberately crafted database files.

## 3. Gap to best-in-class

| Area | Ghidra | IDA Pro | Binary Ninja | Aletheia today |
|---|---|---|---|---|
| ISA breadth | SLEIGH, about 30 families into p-code | Many processor modules; decompilers for major ones are paid | x86, ARM/Thumb, AArch64, MIPS, PPC, RISC-V, others to LLIL | x86-64 integer subset plus growing SIMD in v1; a separate ARM64 integer IR |
| FP, SIMD, x87 | p-code float; many SIMD ops opaque pcodeops | Microcode float; SIMD as intrinsics | IL float; SIMD intrinsics | Scalar SSE, VEX scalar, 128/256-bit packed float, FMA, F16C in v1 with exact MXCSR; x87 and packed integer `Unknown` |
| Formats | PE, ELF, Mach-O, COFF, raw, Intel HEX, DEX, firmware | Broad | Broad | PE in depth; ELF/Mach-O mapping only; `.alrec` captures; no bare raw input |
| Whole-program analysis | Prioritized analyzers that re-run on change | Queue-based auto-analysis | Parallel per-function analysis | Per-request traversal only |
| Database | Versioned program DB, transactions, undo, multi-user server | `.i64`, incremental saves | `.bndb`, snapshots | 3 MiB JSON with caps, no migration, no program-model edits, one program |
| Scale | Slow on 100 MB+ binaries (JVM) | Strong | Strong | Hard caps (10,000 instructions per request, 65,536 `.pdata`, 4,096 names) |

B2R2 (MIT) and Ghidra's SLEIGH (Apache-2.0, also via pypcode and icicle-emu) offer breadth; angr/VEX and remill offer lifting depth; rizin offers RzIL and loaders. Published differential testing of lifters keeps finding semantic bugs in widely used IRs, which is the gap Aletheia's validation culture targets.

**Where Aletheia can be clearly better:** per-instruction semantic provenance and coverage numbers; lifters validated against native execution of known-source fixtures (`tests/ir_msvc.rs` today, ARM64 in-repo at M6); an open, versioned database usable from a free headless CLI; a reproducible database digest; parsing in a sandboxed worker by default; parallel Rust passes.

**Where it is far behind:** ISA count (about 30 vs 1.5); ELF/Mach-O symbols, relocations, unwind; any whole-program, incremental, or multi-program analysis; any persistent database or program-model edit; IR-shape search; byte patching; x87 and packed-integer semantics; any 32-bit IR. Tier-1 parity on x86 and AArch64 is achievable; long-tail ISA parity is realistic only by adopting SLEIGH (4.3).

## 4. Design

```text
pinned bytes (SHA-256) ─► program::Loader {Pe, Elf, MachO, Raw, Alrec, Minidump, plugin(T14)} ─► program::Program
                                                                                  (MemoryMap, ArchId, seeds, symbols, bindings, unwind)
                           arch::Arch {X86{32,64}, AArch64, Sleigh(spec)} ─ decode ─► arch::Decoded (compact, no heap)
                                                                           └ lift ─► ir2::Function (schema 2)
auto::Scheduler ── passes: seeds, discover, cfg, xrefs, data/strings, callgraph, coverage, link, shape, [T02 T05 T06 T07 T03 T18 ...]
      │ deltas (deterministic, ordered batches)
      ▼
db::Database (ACID single file, revisions, 1..256 programs) ── ReadTxn@rev ──► CLI/headless (T14) · workbench (T15) · diff (T10) · sync (T11)
      └ user layer = T11 journal ops (incl. db::edit program-model edits); never overwritten by analysis
```

### 4.1 IR schema 2 (`rust/aletheia-core/src/ir2.rs`, `src/ir2/`)

- **Shape.** p-code-shaped so SLEIGH output maps mechanically, plus evidence-specific parts.
  - `Function { schema_version: 2, arch: ArchId, entry_va, insns: Vec<InsnRecord>, ops: Vec<Op>, coverage: Coverage, warnings }`.
  - `InsnRecord { source: Source, origin: SourceOrigin, ops: Range<u32>, semantics: Semantics, idiom: Option<Idiom> }`. `SourceOrigin` is `Native`, `Recovered { artifact_sha256 }` (T01), or `Bytecode { vm_id, offset }` (T12). `Semantics` is `Exact`, `Sleigh { spec }`, `Intrinsic`, or `Unknown`.
  - `Var { space: Space, offset: u64, size: u16 }`; `Space` is `Register`, `Ram(SpaceId)`, `Temp`, or `Const`. Sizes 1–64 bytes (up to ZMM). Each `Ram` space declares its byte order in `Arch`. Tests assert `size_of::<Var>() <= 16` and `size_of::<Op>() <= 72`.
  - `Op { opcode, out: Option<Var>, inputs: [Var; ≤3] }`. Opcodes: data (`Copy`, `Load`, `Store`); control (`Branch`, `CBranch`, `BranchInd`, `Call`, `CallInd`, `Return`); integer (arithmetic and logic with explicit `IntCarry`, `IntSCarry`, `IntSBorrow`, shifts, rotates, `ZExt`/`SExt`, `Piece`/`Subpiece`, comparisons, `PopCount`/`Lzcount`); float (`FloatAdd`, `FloatSub`, `FloatMul`, `FloatDiv`, `FloatSqrt`, `FloatNeg`, `FloatAbs`, `FloatFma`, compares, `FloatNan`, `Int2Float`, `Float2Float`, `Float2Int { rounding }`); vector (`Lane { op, lane_bytes }`, `Shuffle { pattern }`, `Broadcast`, `Extract`, `Insert`, `Mask { k }` for AVX-512 write masks), not scalarized; effects (`Intrinsic { id }` with an `IntrinsicSpec` of reads, writes, memory, and control; `Undefined`, an evaluator error, never guessed; `Unknown { clobbers }`).
- **Flags are lazy for hand lifters.** `Flags { kind: Add|Sub|Logic|Shift|…, width, a, b, result }` defines a flags var; `Cond { cc, flags }` and `FlagBit { flag, flags }` read it. SLEIGH lifts write flag registers explicitly; `ir2::cond::condition_of` accepts both.
- **Machine state.** FS/GS are `fs_base`/`gs_base` registers and a segment override computes `seg_base + ea`; in 32-bit mode CS/DS/ES/SS are flat by a declared `Arch` assumption. `rep` string instructions are a micro-loop with relative op targets plus `Idiom::RepString { op, elem, uses_df }` (T04-M11 renders it). x87 has eight 10-byte `st` slots and `fpu_top`; a per-function TOP normalization resolves `ST(i)` when TOP is consistent on all paths, else the instruction is `Unknown` with `X87TopUnknown`. `lock` operations lift exactly with `Idiom::Atomic`.
- **Unknown carries a clobber set** from iced's `InstructionInfoFactory` (`instr_info` is enabled), so `Unknown` no longer forces "stack uncertain" when RSP and memory are provably untouched.
- **Evaluator** (`ir2/eval.rs`). v1's budgets and error style. Floats never use host `f32`/`f64` arithmetic. The FP core is the existing `ir/evaluate/scalar.rs` soft-float, moved to a shared module, not rewritten; it already has sqrt, FMA, compares, and conversions, and gains FPCR (Arm) and an 80-bit x87 format. `Machine` exposes T08-M9's hooks: segment bases, an external-call handler, and a `Limits` struct (about 16 regions and 8 MiB, `MAX_*` defaults unchanged). `ir2::eval` interprets IR and never executes native code, so it is the region-emulation path the master plan tries before any VM.
- **Validation** (`ir2/validate.rs`). Every op has a source; temps are defined before use within their instruction; sizes are consistent; spaces are legal; op targets are in range; at most 64 ops per instruction.
- **Migration (per master plan C1, D5, A1).**
  - v1 changes stay additive (optional side tables such as `jump_tables` and T07's `call_effects`; no `ir::SCHEMA_VERSION` bump). Every v1 addition gets an `ir2` parity entry.
  - The master plan words the cutover two ways: D5 and A1 say v1 grows until T13-M2 parity; C1 sets the v1 freeze at T13-M3. Until the owner settles A1, T13 lands every new instruction class in `ir2` from M2 on, and no new class enters v1 after M3. The owner confirms the freeze point with Codex before M2 starts (Operating constraints).
  - M2 parity covers integer, scalar SSE, and MXCSR. v1's vector operations present when M2 lands (VEX/EVEX packed, FMA, F16C, estimates, masks) are ported at M4 under the same parity suite.
  - v1 is retired when the last consumer has ported (Q3 → A1).
- **Consumer adapters (per master plan C1).** Each consumer ports through exactly one adapter. The table names the T13 milestone each adapter depends on.

| Consumer | Adapter | Its milestone | Depends on (T13) | Breadth it then gains |
|---|---|---|---|---|
| T03 | `PassTarget` for `ir2::Function`; `StmtKind` gains an `ir2` variant (C8) | T03-M12 | T13-M2, T13-M3 | M5 x86-32, M6 AArch64 |
| T04 | `decompile/lower.rs` ported to `ir2` | none yet (master plan Known gap 1) | T13-M3 (v1 freeze) | M4 SIMD/FP, M5 x86-32 (then the x86 lightweight renderer can go, A20), M6 AArch64, M7 ELF/Mach-O/raw |
| T06 | `FactSource` over `ir2` | none yet (Known gap 1) | T13-M3 | M4 packed SIMD and conversions, M5 x87 |
| T07 | `abi::effects` from `ir2` (its `AbiEffect` runs on iced today); `abi/regs.rs` maps onto `arch::RegisterFile` (C21) | none (T07 §4 "later onto `ir2`") | T13-M3; register model T13-P2 | M5 (T07-M9 rendering), M6 (T07-M11), M7/M8 (T07-M10) |
| T08 | `emulate` on `ir2::eval` (per D5) | T08-M9 | T13-M3 (FS/GS bases, rotates, shift-by-CL, `rep movs/stos`, `Machine` hooks) | — |
| T09 | `sym::ir2` adapter | none (T09 decision 10) | T13-M2; T13-M3 for the integer classes | M6 AArch64 (one adapter per C1, so no separate `sym::arm64`) |
| T12 | `devirt/lower.rs` `ir2` path (`Var::Temp`, multi-op `InsnRecord`, `SourceOrigin::Bytecode`) | none for the `ir2` path; T12-M10 needs T13-M3 (rol/ror, bswap, pushfq, neg) | T13-M2 | rendering waits on T04's port |

  Every adapter that needs def-use (T04, T06, T18's call-site decoder, T20's `arg_stores`) uses T13-M20's `ir2/flow.rs` and does not write a private pass; until it lands they stay on v1 `flow::Ssa`.

  T02-M5/M6 use T13-M2/M3 (rotates, FS/GS); T02-M13 and T05-M12 use T13-M5. T05 fingerprints and T10 stay on v1's `lift_view`, which `call_effects` does not change (C20). When T04's `ir2` milestone exists, T13-M4/M5/M6/M7 acceptance adds a rendered-pseudocode check on the same fixtures (Known gap 1); until then they are accepted on `ir2::eval`.

**Rejected: extending v1 for every target.** In-place growth works for x64-only additions, as Codex's SIMD work shows. It does not work for AArch64, x86-32, SLEIGH, or multi-op instructions: `Gpr`, `Address`, `Condition`, and `RegisterPart::Low32` are x64-only and there are no temporaries. ARM64 already needed its own `Effect` enum, and SLEIGH p-code cannot be expressed in v1.

### 4.2 Arch layer (`src/arch.rs`, `src/arch/{x86,aarch64,registers,sleigh}.rs`)

```rust
pub trait Arch: Sync {
    fn id(&self) -> ArchId;
    fn registers(&self) -> &RegisterFile;                  // names, offsets, sizes, aliases, roles (sp, pc, flags)
    fn decode(&self, bytes: &[u8], va: u64) -> Result<Decoded, DecodeError>; // ≤ 32-byte flow summary, no heap
    fn flow(&self, d: &Decoded) -> Flow;                    // branch kind, direct targets, data target
    fn render(&self, bytes: &[u8], va: u64, syntax: Syntax) -> String;       // re-decodes; views only
    fn lift(&self, bytes: &[u8], va: u64, sink: &mut OpSink) -> LiftOutcome; // re-decodes from bytes
}
```

- `Decoded` is length, flow kind, and targets. An iced `Instruction` exceeds 32 bytes, so `lift` and `render` re-decode from pinned bytes, as `lift_decoded` does.
- x86 (iced) covers modes 32 and 64; 16-bit mode is out of scope. AArch64 uses exarmo; `arm64/lift.rs` effects are ported onto `OpSink`.
- `RegisterFile` is the one register model (per master plan C21, D8). T07's `abi/regs.rs` stays `pub(crate)` and maps onto it; T09 maps registers to bit-vector terms. No second `Arch` enum.
- `disasm::Instruction` stays as a view type; whole-program work never materializes it.
- T13 owns `ir.rs` and `disasm.rs` for review (per master plan C20). Two additive hunks land in `disasm.rs` with T13 review: T07-M8's `stop_at` on `DisassemblyLimits` and T03-P3's `pub mod conflicts;` (module-line ledger). No T13 first package edits either file.

### 4.3 Build-or-adopt for architecture breadth (decision A11)

| Tier | ISAs | Source of semantics | Why |
|---|---|---|---|
| 1 | x86-64, x86-32, AArch64 | Hand-written lifters, differentially tested against native execution or a test-only emulator | Most samples; precision and evidence are the product |
| 2 | ARM32/Thumb-2, RISC-V, MIPS, PowerPC, then on demand (order per A11) | Ghidra SLEIGH specs run by a pure-Rust runtime behind feature `sleigh`, p-code translated to `ir2` | About 30 families at low cost; every op labeled `Semantics::Sleigh` |
| Fallback | Tier-1 instructions without a hand lift | The SLEIGH path when enabled, else `Unknown { clobbers }` | Coverage now, precision later |

Specs are compiled at build time from vendored, pinned, hash-checked files, never loaded from a project, sample, or runtime path. SLEIGH is also a third oracle for tier 1. Rejected: SLEIGH for every ISA (Ghidra's x86 spec leaves many SIMD and system instructions opaque); linking C++ `libsla` (a C++ decoder in front of hostile bytes); hand-writing every ISA. Tier 2 serves T20's firmware targets.

### 4.4 Program model and loaders (`src/program.rs`, `src/program/{pe,portable,raw,recovered,minidump}.rs`; `src/image/{symbols,eh_frame}.rs`)

- **`Program`.** `{ sample_sha256, format, arch, address_bits, byte_order, image_base, map: MemoryMap, seeds, symbols, bindings: Vec<ImportBinding>, exports, unwind, diagnostics }`. `MemoryMap` is a sorted, non-overlapping list of `MappedRange { va, size, file: Option<FileSpan>, perms, origin }`, with `origin` `PeSection(i)`, `ElfLoad(i)`, `MachOSegment(i)`, `Raw`, `Recovered(sha)`, or `Dump(module)`. `map.bytes(va, len)` borrows the pinned bytes, so whole-program paths never copy sections and the `mapped_regions` budget does not apply. `image_base` is the PE `ImageBase`, the lowest ELF `PT_LOAD` vaddr, the Mach-O `__TEXT` vmaddr, the raw `base`, or the dump module base; RVA means VA minus `image_base` for every format (4.5).
- **PE adapter.** Wraps `PeInfo`, `function_catalog`, `x64_function_table`, `references::import_slots`, and `pe/metadata/exports.rs`; the PE parser is not rewritten. It adds ARM64 `.pdata` (8-byte records) and reads `.pdata` and Guard CF through new limit-parameterized readers; `pe::x64_function_table` keeps its cap for the interactive path.
- **ELF.** `symtab`/`dynsym` `STT_FUNC`, `JUMP_SLOT`/`GLOB_DAT` bindings, `DT_NEEDED`, `DT_INIT_ARRAY`/`FINI_ARRAY`. PLT stubs bind to GOT slots by decoding each stub's indirect jump, never by assumed stub size. `.eh_frame_hdr`/`.eh_frame` FDE ranges via gimli; DWARF types are T06's.
- **Mach-O.** `LC_SYMTAB`/`LC_DYSYMTAB`, `LC_FUNCTION_STARTS`, `LC_LOAD_DYLIB`, and the exports trie through `object`; `LC_DYLD_INFO` bind opcodes, `LC_DYLD_CHAINED_FIXUPS`, and `__unwind_info` through hand-written bounded decoders; `__stubs`/`__la_symbol_ptr`, `__mod_init_func`. Objective-C and Swift metadata and `objc_msgSend` resolution are T06-M15's; T13 supplies the binds and section bytes it reads.
- **Raw.** `RawSpec { arch, base, entries, file_range }` (x86-32, x86-64, AArch64; tier-2 ISAs with M14). Mapped read+execute with validated arithmetic, under `recovered::Manifest` rules. No entry means the analyst picks one; nothing is guessed.
- **Recovered and dumps.** `program/recovered.rs` adapts `recovered::Snapshot` through `metadata()` and `captured_file_bytes` and tolerates optional `.alrec` fields under `ALTR\x01` (per master plan C11). `program/minidump.rs` adapts T08's `minidump::MemoryImage` (T08-P3/M7): per-module ranges, CodeView identities, origin `Dump(module)`. Opening a dump as a project target is T13's (M15).
- **Limits.** 1M symbols, 4M relocations, 1M FDEs, 1M function starts per image; over a cap gives a truncated prefix plus a warning.
- **`AnalysisSnapshot` keeps its API.** It gains `program()` (a `OnceLock`) and routes `disassemble_*` and `lift_ir2` through `Program`; the PE regression suite stays green with unchanged output. That `analysis.rs` hunk lands alone, after checking with Codex (Operating constraints).
- **Plugin seam.** `trait Loader { fn load(&self, bytes, cancel) -> Result<Program, LoadError> }` serves T14 loader plugins, T01's container inputs, T19's managed and embedded formats, and T20's firmware formats.

### 4.5 Analysis database (`src/db.rs`, `src/db/{schema,codec,store,migrate,project_v1,events,edit,shape}.rs`)

- **Store.** A single file of ACID, MVCC key-value tables: one writer, many readers. Backend per decision A2 (recommended redb), behind a narrow `db::Store` trait with an in-memory backend for tests. T10 keeps its custom index files and may get an adapter later (per master plan D28); T11's sync server prefers the same backend (D29).
- **Records.** Hand-written, fixed-layout little-endian codecs with a per-table record version and a bound on every length.
- **Tables** (key → value).
  - `meta`: magic `aletheia-db`, `schema_major`, `schema_minor`, engine version.
  - `program(id)` → sha256, format, arch, `RawSpec`, `role` (4.11), and `parent`, a T01 lineage node id (artifact SHA-256; per master plan C12).
  - `segment(pid, va)`; `function(pid, entry)` → status (`Complete`/`Partial(reason)`/`Failed`), size, block count, seed-source bitset, pass versions.
  - `block(pid, start)` → end, instruction count, terminator, inline successors. Instructions are re-decoded, not stored; `insn_exception(pid, va)` records overlapping or data-in-code cases.
  - `xref_from(pid, from, to, kind)`, `xref_to(pid, to, from, kind)`, both range-scannable; `symbol(pid, va, source)`, `binding(pid, slot)`, `data_item(pid, va)`.
  - `type(id)`: an opaque T06 blob; references use T06's `TypeRef {library, id}` (C17).
  - `fact(pass, pid, key)` → `{pass_version, input_digest, payload ≤ 64 KiB}`, used by other tracks' passes (T09's summary cache among them, C15).
  - `annotation(pid, addr, kind)`, where `addr` is an RVA or, for hex bookmarks, a file offset, scoped by the program's SHA-256 (per master plan D13, C13). `event(seq)` stores T11's `journal::Op` rows unchanged (C13, C15); T13 defines no second event schema. Together these form the user layer.
  - `local(key)`: host paths (`sample_path`, recovered-artifact and member paths, visits) and the T01 lineage graph (C12). Never exported, digested, or shared.
  - `work_queue`, `coverage(pid, segment)`, `log(seq)` (a 100,000-entry ring). Sections 4.11–4.12 add `program_link`, `resolved_binding`, `xref_ext_from`/`xref_ext_to`, and `shape`.
- **The sample is not embedded.** Each program is named by SHA-256 and re-decoded from its pinned bytes, so opening needs the identity-matched files.
- **Digest.** SHA-256 of a canonical dump of the derived and user layers in key order, programs ordered by SHA-256. It excludes `log`, `local`, `work_queue`, timestamps, and run ids, and is never a hash of the store file.
- **Revisions version the analysis, not the bytes.** Each commit increments `revision`; every read runs on a `ReadTxn` at one revision; results carry `(sample sha256, revision)`.
- **Precedence (per master plan C16, D6).** `User > Imported (PDB, DWARF, exports, Win32 metadata, Go pclntab, Rust symbols) > Signature (T05) > Analysis > Default`. A lower source never replaces a higher one; it is kept as one of up to four alternatives, so T05's "never apply silently" holds. T07 maps `Basis` onto this order.
- **Versioning.** A different `schema_major` refuses to open. Migration copies the file and migrates the copy, with one fixture test per step in `db/migrate/`. `schema_minor` changes are additive. Derived facts are cache: a pass version change re-queues them. Only the user layer needs migrations.
- **Interchange.** `.aletheia` v1 JSON is imported and exported losslessly and stays the reviewable interchange format (A10). An export that would exceed a v1 cap refuses with a typed diagnostic naming the cap, or writes T11's schema 2; it never truncates. The JSON Lines dump and load are forms of T14's `export` and `import` subcommands (`--format db-jsonl`), not a new `db` subcommand (per master plan C27).
- **Pending proposals** stay in T14's sidecar; the database is their later home (C14, A17), with no milestone yet.

### 4.6 Whole-program auto-analysis (`src/auto.rs`, `src/auto/{scheduler,budget,progress,passes/*}.rs`)

```rust
pub trait Pass: Sync {
    fn id(&self) -> PassId; fn version(&self) -> u32; fn priority(&self) -> u8;
    fn reads(&self) -> &'static [Table]; fn writes(&self) -> &'static [Table];
    fn run(&self, cx: &PassContext<'_>, item: WorkItem, out: &mut Delta) -> Outcome; // Complete | Partial(Reason) | Failed(Error)
}
```

- **Scheduling.** Workers run items against a `ReadTxn` (`std::thread::scope` first, rayon optional). One committer merges `Delta`s in (priority, program SHA-256, address) order every 4,096 items; a 500 ms timer may flush early. A pass's output is a function of its declared inputs (`input_digest`), and the scheduler iterates to a fixpoint, so batch boundaries, thread count, and commit timing do not change the final state. A delta that adds a function, block, or xref enqueues the passes that read those tables. Budgets stored in results count work units, never time.
- **Checkpoints.** The commit is the checkpoint; `auto::run(db, budget, cancel, progress)` resumes from `work_queue`.
- **Default T13 passes.** (1) Seeds from all loader sources. (2) Discovery: direct call targets, plus prologue and pointer scans that are on by default, labeled low-confidence, and never override metadata or user edits (B8). (3) CFG with shared blocks; tail-call detection and iterated noreturn propagation run T07's classifiers in T13's files (per master plan C20, D7); overlapping decodings come from T03's `disasm::conflicts::find_conflicts`; dominators and loops come from T04's `decompile/cfg.rs` (C7). (4) Code and data xrefs. (5) Basic data items and strings, reusing `references`; string recovery depth is T18's. (6) Call graph. (7) Lift coverage. (8) Link (4.11). (9) Shape index, off by default (4.12).
- **Other tracks' passes** register through the same trait: T02 imports, T05 signatures, T07 conventions and frames, T06 types, T09 summaries, T03 opt-in deobfuscation, T18 strings and annotations, T20 attack-surface listing, and lazily T04 pseudocode.
- **Incremental re-analysis.** An analyst edit (4.10, plus rename and retype) appends a journal op and re-queues exactly the invalidated items. Facts are keyed by `input_digest`, so unchanged inputs are cache hits.

| Budget (defaults, configurable) | Value | On exhaustion |
|---|---|---|
| Functions per program | 1,000,000 | Discovery stops with `FunctionLimit`; existing functions kept |
| Instructions / blocks per function | 200,000 / 50,000 | `Partial(InstructionLimit / BlockLimit)` |
| `ir2` ops per instruction / per function | 64 / 1,000,000 (about 72 MB, inside the 256 MiB lift cache) | Instruction `Unknown(LiftExpansion)` / `Partial` |
| Xrefs per project (in-program plus cross-program) | 50,000,000 | Xref pass stops with `XrefLimit` |
| Per-item wall time | 2 s | Nothing stored; re-queued once at low priority; a second timeout leaves it queued and the run ends `Incomplete(TimeBudget)`, outside the digest guarantee |
| Memory ceiling | 2 GiB | Commit, then pause (resumable) |
| Interactive single-function requests | Existing 1–10,000 instructions | Existing diagnostics; served from the DB when one is open |

### 4.7 Scale and performance targets (measured by T17-M10's harness, not yet achieved)

| Metric | Target | Reference input |
|---|---|---|
| Seeds + discovery + CFG + xrefs | ≤ 60 s wall time, 8 threads | T17's `gen/large_pe.rs` 100k-function x64 PE (about 30 MiB code) |
| Full default pipeline | ≤ 10 min | LLVM tool from a pinned tag, x64 `/O2`, PDB truth |
| Peak RSS, auto-analysis | ≤ 2 GiB | Both |
| Database size (derived facts, without `shape`) | ≤ 8 × mapped code bytes | Both |
| Reopen to function list | ≤ 2 s, no recomputation | 100k functions |
| Function view (≤ 2,000 instructions), decode + lift + render | p95 ≤ 100 ms | Both |
| `xrefs_to`, paged at 10k | p95 ≤ 10 ms | Both |
| Decode + lift throughput | Measured in M2; goal ≥ 5 M x86-64 instructions/s/core | Both |
| Input size | Headless 1 GiB; desktop stays at 128 MiB until T15 qualifies more (A9) | — |

- **Mapping large inputs.** A memory map is not a pinned snapshot (`memmap2::Mmap::map` is `unsafe` for that reason). On Windows, map only a handle opened without `FILE_SHARE_WRITE`/`FILE_SHARE_DELETE`, then hash the mapping. Elsewhere read into owned memory.
- **Traversal state.** `Decoded` records, block-level persistence, and a two-bit-per-byte ownership map replace the `BTreeMap<u64, disasm::Instruction>` (a 64 MiB section needs a 16 MiB map).
- **Caching.** Lifted `ir2` lives in a bounded 256 MiB LRU, not persisted; summaries persist through `fact`.
- **Scale fixture cost.** A pinned LLVM build probably needs tens of GiB (not measured). T17 builds it under `D:/Aletheia-build/`, never on the system drive, and caches only the linked tool and PDB.

### 4.8 Diagnostics for partial results

- **Per function:** status and reason (`InstructionLimit`, `DecodeError`, `OverlappingCode`, `UnresolvedIndirect`, `TimeBudget`, `MemoryBudget`, `X87TopUnknown`) plus a semantic histogram (Exact, Sleigh, Intrinsic, Unknown).
- **Per program:** code, data, and unknown bytes per segment; queue state; counts of capped tables; unresolved imports by reason; members `Unavailable`.
- **"Complete"** means the queue drained within budgets, not that all code was found. A paused job is distinct from a finished one.

### 4.9 Security and execution

- **Hostile input.** Every count and offset is checked before allocation. New parsers join `rust/test-support/mutations.rs` (≥ 2,048 cases each for ELF, Mach-O, and raw). Overlapping instructions and mid-instruction jumps are recorded, not trusted. Amplification (1M `.pdata` rows at the same bytes, endless jump tables) is bounded by the budgets.
- **Received databases (per master plan C15).** The store opens only files this installation created; neither redb nor SQLite is trusted against crafted files (not verified). A received database is imported through the bounded JSON Lines decoder or T11's exchange bundle into a fresh local store, so every received database stays usable. Local opens validate `meta`, bound every decode, and refuse an unknown major version; a store error or panic is contained by the worker. Facts from a different engine identity are marked foreign and recomputed before display; T11 shares the event log, not facts. On the desktop the broker opens the file and passes a handle to the worker (T15, `static_worker.rs`).
- **T13 never executes a sample.** Loading, lifting, auto-analysis, the shape index, and patching are static, and `ir2::eval` interprets IR. Running samples is T08's, in the master plan's order: the built-in disposable sandbox by default, then the analyst's own VM, then this machine only as an explicit, warned, not-recommended choice.
- **Fixtures (decision S1).** Tier A fixtures built from in-repo source run natively, as `tests/ir_msvc.rs` does. T13 plans no Tier B fixtures; one added later runs on a host only behind an explicit developer opt-in flag that warns, and default local runs and hosted CI skip it and record the skip.
- **Hard rules.** The sample file is never modified (patches are new artifacts, 4.13). `aletheia-core` stays network-free (C31); nothing leaves the machine.

### 4.10 Program-model edits (`src/db/edit.rs`)

Analysts change the program model through one API (master plan Known gap 3).

```rust
pub enum ProgramEdit {
    CreateFunction { entry: Rva, name: Option<String> },
    DeleteFunction { entry: Rva },
    SetFunctionBounds { entry: Rva, chunks: Vec<Range<Rva>> },   // ≤ 16, sorted, disjoint
    SetNoReturn { entry: Rva, noreturn: bool },                  // T07-M13's `abi.*` override, not a `program.*` kind
    DefineCode { at: Rva },
    UndefineCode { range: Range<Rva> },
    DefineData { at: Rva, spec: DataSpec },  // Scalar | Pointer | String{encoding, len} | Array{elem, count ≤ 65,536} | Type(TypeRef)
    UndefineData { range: Range<Rva> },
    Clear { kind: EditKind, at: Rva },                           // drop the user override; analysis decides again
}
pub fn apply(txn: &mut WriteTxn, program: ProgramId, edit: &ProgramEdit, opts: &EditOptions, actor: ActorId)
    -> Result<EditReport, EditError>;  // EditReport { op: OpId, invalidated: Vec<WorkItem>, replaced: Vec<ItemId>, warnings }
```

- **Validation.** Addresses must be mapped in the program's `MemoryMap`. Code in a non-executable range is allowed with a warning. `Type(TypeRef)` needs the type in T06's store (C17); until T06-M5, only built-in scalars, pointers, strings, and arrays of them.
- **Conflicts ask, they do not refuse.** An edit over analysis-sourced items replaces them (User precedence). An edit over another user item returns `EditError::Overlaps { items }` with no change; resubmitting with `opts.replace = items` applies it and records the replaced items in the same op.
- **Journal kinds (per master plan C13).** Each applied edit appends one T11 `journal::Op` to `event`, key `Ext{kind, target}` with the RVA in that program, scoped by the program's SHA-256 (4.11). The kinds and their validators are T11-M16's (D40); T13 emits them and defines none, and `db::edit` waits on T11-M16. T11's validator also checks each edit against the bound snapshot, so `apply` and the journal agree on what is mappable.

| Edit | T11 kind (T11-M16) | Target | Value | `Clear` |
|---|---|---|---|---|
| `CreateFunction` / `DeleteFunction` | `program.function` | entry RVA | `{state: defined \| deleted}` | tombstone, back to analysis |
| `SetFunctionBounds` | `program.bounds` | entry RVA | `{chunks: [{start_rva, end_rva}]}`, sorted, disjoint, ≤ 64 (T11's cap; T13's earlier 16 is dropped) | tombstone |
| `DefineCode` | `program.unit` | start RVA | `Code` | tombstone |
| `DefineData` | `program.unit` | start RVA | `Data{ty, count ≤ 65,536}` or `String{encoding: ascii \| utf16le \| utf8, len}` | tombstone |
| `UndefineCode` / `UndefineData` | `program.unit` | start RVA | `Undefined{len}` | tombstone |
| `SetNoReturn` | `abi.*` no-return override (T07-M13) | entry RVA | bool | T07 classifier result |

  `ty` is a built-in primitive or `Named{canonical_key}`; T11 flags `Named` unchecked until T06-M5. T06's `type.global` records the same fact as `Data{Named}` (T11's proposal to T06), and a disagreement at one RVA is a `range_conflicts` entry, not a T13 error. `program.unit` has no architecture-mode field, so x86-32 code inside an x64 image has no edit until T11 adds one (a request to T11, not planned). View caps are T11's (16,384 `program.function`, 4,096 `program.bounds`, 65,536 `program.unit`). Delete writes `deleted`, so an export or `.pdata` seed cannot bring the function back; `Clear` restores analysis' view. Names and types stay T11's `FunctionName` and T06's `type.*` kinds. Undo is T11's inverse op. Workbench and CLI edits by the analyst apply directly; edits from scripts, plugins, assistants, and foreign tools are proposals (C14) and call `apply` only when accepted.
- **Invalidation.** `apply` computes the re-run set from table reads, not by running passes:
  - Function create, delete, or bounds: that function's CFG item, the owners of blocks it gains or loses, its callers (`xref_to`) for call-graph and summary passes, and facts whose `input_digest` covered it.
  - Define or undefine code: owners of overlapping blocks, discovery at the start, xref items from a removed range, and replaced data items. Traversal skips user `not_code` ranges through T07-M8's `DisassemblyLimits::stop_at` (C20).
  - Define or undefine data: owners of overlapping blocks; pointer fields add data xrefs; function-pointer fields enqueue discovery with seed source `TypedData`. Typed globals feed T06-M7.
  - No-return: the callers' CFG items, transitively within scheduler budgets.

### 4.11 Multi-binary projects (`src/program/link.rs`, `src/auto/passes/link.rs`)

- **Members.** A database holds up to 256 programs. `program.role` is `Main`, `Module` (a DLL, shared object, or dylib another member imports), `Payload` (derived from a member, with its lineage node in `parent`), or `DumpModule` (M15). `program_link(pid, pid2, kind)` records `Imports{module}`, `Loads{lineage node}`, and `InDump`. Members are added and removed through T14's `project` subcommand (C27) and the facade; their host paths live in `local`.
- **Imports resolved to the other program.** The link pass maps each `binding(pid, slot)` to a member: PE by DLL name (case-insensitive), after T02's API-set resolution when present (C22); ELF by `DT_NEEDED` soname; Mach-O by `LC_LOAD_DYLIB` install name. It looks the symbol up in that member's exports (PE by name or ordinal, ELF `dynsym` with version, Mach-O exports trie) and follows PE forwarders (`ExportKind::Forwarder`) across members, at most 8 hops. The result is `resolved_binding(pid, slot) → (pid2, va2, hops)`. T02 still names the API (C22); T13 only binds the slot to a real address. An unresolved binding keeps the name-only view with `UnresolvedImport { module, reason: NotInProject | NoExport | ForwarderCycle | ForwarderLimit }`.
- **Cross-program references.** `xref_ext_from(pid, from, pid2, to, kind)` and `xref_ext_to(pid2, to, pid, from, kind)`, range-scannable. Sources: calls and jumps through a resolved slot, PLT stub, or `__stubs` entry; data references to resolved `GLOB_DAT` slots; and loader-to-payload transfers. A loader VA maps into a payload only through an explicit placement: `.alrec` manifest VAs or a T08 trace's module-load record, carried as a lineage `SourceRef.va_range` (C12). No placement is inferred from address arithmetic.
- **Analysis across members.** The scheduler treats resolved bindings as call edges, so summary passes (T07-M7 noreturn and clobbers, T09 summaries) flow from an export to its callers in other members, and a changed export summary re-queues them.
- **Identity.** Each member is pinned by SHA-256. A member whose bytes are missing opens as `Unavailable`: its rows stay read-only and references into it show unresolved. T11's project schema 2 has one `sample_sha256`, so journal ops need a per-op program identity or a member list (Q11, a request to T11).
- **Budgets.** 256 members, 4M resolved bindings, cross-program xrefs inside the project xref budget, forwarder chains ≤ 8.

### 4.12 IR-shape index (`src/db/shape.rs`, `src/auto/passes/shape.rs`)

- **Purpose.** Find expressions by shape across the project, for example an FNV step `mul(xor(_, _), 0x01000193)`, a hash step `add(rol32(_, 13), _)`, or `add(xor($x, $y), mul(2, and($x, $y)))` (ROADMAP "Reverse-engineering workbench breadth"). T15-M4's reserved `IrShape` query kind and T15-M19's search pane are the front end (D41): T13-M18 owns the index, pattern syntax, and query, and T15-M19 adds no second index pass.
- **Trees.** Per block, the pass builds expression trees from `ir2` data flow. A root is an op whose output is stored, feeds a branch, is a call argument, or is live out; operands follow temp and register definitions within the block. Bounds: depth 6, 32 nodes per tree, 16 indexed subtrees per instruction.
- **Keys.** Each indexed subtree gets a `shape` hash (opcodes and sizes, commutative children sorted, leaves collapsed to `Leaf{size}`) and an `exact` hash (also leaf kinds and constants). The hash is an in-tree FNV-1a 64 over a canonical encoding, never `std`'s `DefaultHasher`, whose algorithm can change between Rust releases. Rows are `shape(pid, kind, hash, va)`, range-scannable by hash.
- **Not a term layer.** Shapes are lookup keys over `ir2`; nothing is rewritten or evaluated, so C3's single term layer (T09's `crate::sym`) is unaffected. Semantic-equivalence queries (MBA-equal forms) go to T09.
- **Queries.** A bounded hand-written parser (≤ 4 KiB, depth ≤ 8) reads opcodes, sizes, `_` wildcards, `$x` captures that must bind one var, and constants. The largest wildcard-free subtree picks candidates by hash; each candidate is verified by re-lifting its function and matching structurally. Hits are `Hit { program, function_entry, va, insn_range, bindings }`, linked to instructions, paged at 10k, with a 1M-step verification budget and `complete: false` on exhaustion.
- **Cost.** Off by default; built on first query or with an `analyze` flag (C27; Q12). Its rows are excluded from the 8× size target and measured separately in M12.

### 4.13 Byte patching (withdrawn here; per master plan D35, G6)

T03-M14 owns `PatchList`, the single-instruction assembler, the writer, and the PE checksum and certificate helpers (C25); T15-M18 binds to it. T13-M19 is withdrawn, and `src/patch*` and the iced `encoder` and `op_code_info` features are not T13's. What T13 keeps:

- The patched copy is a T01 lineage node (`ArtifactKind::Derived`, C12) and joins the project as a `Payload` member with the original as `parent` (4.11), then is analyzed like any member. The sample is never modified.
- Patch lists are analyst content; their journal kind (`patch.bytes`) is T03-M14's request to T11 (A25). The written copy's path lives in `local`.
- x86-32 assembler coverage that M19 would have added is a later T03 milestone (G6), not T13's.

## 5. Milestones

| ID | Deliverable | Acceptance check | Depends on | Size |
|---|---|---|---|---|
| T13-M0 | Build-or-adopt decision record for architecture breadth (A11) | A reviewed record lists each candidate SLEIGH runtime crate with its LICENSE file and commit, the Ghidra processor directories to vendor with their notices, and measured spec compile time and size; ends go or no-go. No code | One owner-approved networked step (Operating constraints) | S |
| T13-M1 | Lift-coverage census: `analyze --lift-coverage` (C27) counts lifted vs `Unknown` by mnemonic and ISA extension. Recursive from every `function_catalog` seed; linear-sweep counts separate and labeled "may decode data". x64 via `ir::lift_decoded`, ARM64 PE via `arm64::effect`, PE32 reports `NoLifter` | `cargo test -p aletheia-core --test lift_coverage` on a hand-built PE with a known mix (SSE, AVX, x87, `rep movsb`, `gs:[0x60]`, `lock cmpxchg`, `neg`, `setcc`): extension, prefix, and segment counts exact; each verdict equals `ir::lift_decoded(..).is_some()`, so v1 growth cannot break it. Plus a CLI JSON shape test. T17-M16 consumes `Census` | — | S |
| T13-M2 | `ir2` model, x86-64 lift at v1 parity for integer, scalar SSE, and MXCSR; `ir2` evaluator; `analyze --ir2` | `--test ir2_parity` (no compiler): a byte-array corpus with at least one encoding per in-scope v1 `Operation` variant and width; v1 `Machine::run` and `ir2::eval` agree on GPRs, XMM, flags, MXCSR, memory, and errors over 256 seeded states each. An `#[ignore]` sweep repeats it over the MSVC `tests/fixtures/ir_*` builds. Existing `ir_msvc` tests unchanged | P2; A1 confirmed with Codex | M |
| T13-M3 | x86-64 integer completion (v1-present ops are covered by M2): `neg`, `adc/sbb`, rotates, shifts by `cl`, `shld/shrd`, `xchg`, `cmpxchg`/`lock`, `bt*`, `bswap`, `bsf/bsr/lzcnt/tzcnt/popcnt`, `leave`, `push imm/mem`, `pushfq/popfq`, `rep` strings, FS/GS; system intrinsics; `Unknown { clobbers }`; `Machine` hooks for T08-M9. v1 freeze (C1) | New `ir2_integer_ext.c`, `ir2_rep_strings.asm`, `ir2_segments.asm` (Tier A, `#[ignore]`, run natively, using T17's `rust/test-support/msvc.rs` when it exists, else a private copy, per C30) agree with native on 512 inputs. The M1 census over exported known-source bodies of all MSVC `/O2` fixtures shows 0 integer `Unknown`; whole-image counts reported per mnemonic | M2 | M |
| T13-M4 | Port v1's vector operations present at M2 (VEX scalar, 128/256-bit packed float, FMA, F16C, estimates, EVEX unsigned conversions, mask compares) and the soft-float to `ir2` under the parity suite; then add packed integer SIMD, shuffles, broadcasts, inserts, and extracts. AVX-512 beyond what v1 lifts is out of scope | The existing `ir_avx_*`, `ir_fma3`, `ir_f16c`, `ir_fp_masks`, `ir_float_estimates`, `ir_packed_*`, and `ir_evex_unsigned` fixtures give identical v1 and `ir2` results. A new `ir2_float.c` (MSVC `/O2 /arch:AVX2`) agrees bit for bit with native on 512 inputs including ±0, NaN payloads, ±Inf, denormals, under round-to-nearest and toward-zero, DAZ/FTZ on and off. Hosts without AVX2 (or AVX-512 for EVEX cases) record a skip | M3 | L |
| T13-M5 | x87 with TOP normalization; x86-32 through `ir2` (PE32) | 32-bit known-source fixture EXEs (`/arch:IA32`, Tier A, run under WOW64) match `ir2::eval` on 512 inputs. A crafted inconsistent-TOP fixture reports `X87TopUnknown`. `--ir2` works on PE32. Fixtures come from T17-M17's x86-32 MSVC recipes and 32-bit oracle child; until it lands, M5 uses a private x86 `cl` locator under C30 | M3; T17-M17; T07-M9 for 32-bit conventions in the frame pass (soft) | M |
| T13-M6 | AArch64 into `ir2` (port plus `madd/msub`, bitfield ops, `extr`, `csinc/csinv/csneg`, `ccmp`, `udiv/sdiv`, `clz`, `rev`, exclusives, scalar FP); ARM64 `.pdata` seeds | In-repo, no emulator: the canary's 8 recorded Unicorn input-to-output cases are committed and `ir2::eval` reproduces them; `arm64/ir2_integer.s` and `ir2_fp.s` are checked the same way, with values regenerated by a `tools/` script that calls Unicorn as an external tool. A byte-array ARM64 PE with a hand-built `.pdata` yields exactly its function starts | M2 | M |
| T13-M7 | `program` model; raw blobs; `.alrec` adapter; disassembly and `ir2` for ELF, Mach-O, raw (x86-32/64, AArch64); `analyze --raw --arch --base --entry` | `--test program_loaders`: hand-built ELF64 x86-64, ELF64 AArch64, a Mach-O arm64 slice, and a raw blob decode and lift from entry to exact addresses and bytes. For hand-built PEs, executable ranges equal `mapped_regions` and the entry traversal equals `disassemble_function`. An `.alrec` from `recovered::encode` maps exactly its manifest | M2 (lift only) | M |
| T13-M8 | ELF/Mach-O depth: symbols, PLT/GOT and stub bindings, binds and chained fixups, relocations, FDE / `LC_FUNCTION_STARTS` / `__unwind_info` seeds, init arrays, `DT_NEEDED`/`LC_LOAD_DYLIB`, exports | GNU ld, LLD, and `ld64.lld` known-source fixtures (the last with and without `-fixup_chains`) agree with `readelf -Ws -r`, `llvm-objdump --macho --bind --lazy-bind --chained-fixups`, and `llvm-dwarfdump --eh-frame` on every record; tests report NOT RUN when a linker is absent. Fixtures come from T17-M18 (ELF via clang and gcc) and T17-M19 (Mach-O via `ld64.lld`, with and without `-fixup_chains`). 2,048 mutations per format, no panic | M7; T17-M18, T17-M19 | M |
| T13-M9 | Analysis DB v1: schema, store, revisions, precedence, event log, `.aletheia` v1 import and export, JSON Lines dump and load | `--test db_roundtrip`: projects round-trip to canonical-identical JSON; an over-cap export is refused with its diagnostic; fault injection between commits leaves the last revision readable; 1,024 mutations of a dump are refused without panic; a major-version mismatch is refused | P5, A2 | M |
| T13-M10 | Headless whole-program auto-analysis library (`auto::run`; `db` queries for functions, `xrefs_to`, callers), exposed as `aletheia analyze --db` | On an MSVC `/O2` x64 fixture with a full PDB, function-start recall and precision ≥ 99% against distinct `S_*PROC32` addresses (ICF-folded symbols count once), scored by T17's scorer. A 1-thread and an 8-thread run, two runs, and a killed-and-resumed run give one digest. Tests call the library | M7, M9, T17-M3/M4 (truth, scorers), T14-P4/M1 (router, CLI only) | L |
| T13-M11 | Incremental re-analysis on analyst edits | Each pass counts its runs. For a fixture and a scripted sequence of every M16 edit kind plus rename and retype, the re-run items equal M16's reported invalidation set for each edit, and the final digest equals a from-scratch run over the same journal | M10, M16 | M |
| T13-M12 | Scale: section 4.7 targets with memory ceilings enforced | T17-M10's harness records wall time, peak RSS, DB size, and shape-index size for `gen/large_pe` and the pinned LLVM build. Regressions use T17's rule (> 15% and > 3 × MAD), gated only on the dedicated runner on `main`; hosted runs are informational (P9) | M10, T17-M10 | L |
| T13-M13 | Workbench on the DB: progress, a 100k-function list, incoming xrefs from the DB instead of the 128-traversal history, through an auto-analysis worker job class (A9) | T15's desktop regression opens the 100k DB; xrefs-to an import renders in < 200 ms; an edit persists through the event log. The job class is a protocol v2 change agreed with Codex (C28) | M10, T15-M3, T15-M5/M9 | M |
| T13-M14 | SLEIGH tier 2 (feature `sleigh`): ARM32/Thumb-2 and RISC-V64 first; x86 fallback with provenance | Cross-compiled known-source ELF fixtures (T17-M18 recipes where they cover the target ISA; otherwise a private cross-compile step) agree with a test-only emulator on 256 inputs; the default build without the feature is byte-identical in output | M0, M7, A11, T17-M18 (soft) | L |
| T13-M15 | Minidump targets: `program/minidump.rs` over T08's `MemoryImage` | A synthetic dump from T08's test writer yields per-module `Program`s whose ranges, bytes, and CodeView identities equal the writer's input; a PE module inside the dump gets the same seeds as the same PE from disk | M7, T08-M7 | S |
| T13-M16 | Program-model edit API (`db::edit`, 4.10): create and delete functions, bounds, no-return, define and undefine code and data, typed data; emits T11-M16's `program.*` kinds; invalidation sets | `--test db_edit` on a database filled by a test writer: each edit kind yields the expected user-layer rows, one journal op with the 4.10 table's T11-M16 kind, target, and value (and T07-M13's `abi.*` op for no-return), and a hand-listed invalidation set. A `not_code` range stops traversal through `stop_at`. An overlap returns `Overlaps` with no change; resubmitting with `replace` applies it. Undo restores the prior digest. Ops round-trip through T11's canonical form and a schema-2 export. A script edit lands only as a proposal | M9, T11-M16 (journal kinds, D40; implies T11-M1), T07-M8 (`DisassemblyLimits::stop_at` for `not_code`), T07-M13 (no-return override; soft, the other kinds do not need it), T06-P1 | M |
| T13-M17 | Multi-binary projects (4.11): members, import and forwarder resolution into other members, cross-program xrefs and summaries, loader-to-payload placement | Tier A MSVC fixture, never executed: an EXE and two DLLs. Every call through an import slot resolves to the export's address per the DLL's PDB publics; a forwarder from one DLL to the other resolves in two hops; removing a DLL reports `NotInProject`; `xrefs_to` a DLL export lists the EXE call sites; a `noreturn` export removes its EXE callers' fallthrough. An `.alrec` payload placed by its manifest gets the loader's transfer as a cross-program xref. An ELF executable and `.so` resolve PLT calls to `dynsym`. A byte-patched copy of the EXE (written by the test) added with the original as `parent` is analyzed as a `Payload` member and the sample's SHA-256 is unchanged. Two member orders give one digest | M8, M10, T01-M2, T11-M1 (plus Q11) | L |
| T13-M18 | IR-shape index, pattern syntax, and query (4.12); the one index for IR-shape search (D41), with T15-M19 as its search-pane front end | `--test ir_shape` on byte-array functions: patterns for an FNV step, a ROL-13 step, and `(x^y)+2*(x&y)` return exactly the expected VAs; a near-miss constant is excluded by the exact pattern and included with a constant wildcard; 1- and 8-thread indexes give one digest; a 1-step budget gives `complete: false`; 1,024 mutated patterns are rejected without panic | M3, M10 | M |
| T13-M19 | **Withdrawn (G6, D35).** The byte-patch core and assembler are T03-M14's; the row and id stay. Its acceptance (stale patch, confirmed cross-section patch, checksum, lineage node) is T03-M14's; the member-add check is in M17 | none | M (not counted) |
| T13-M20 | `ir2` dataflow layer (`ir2/flow.rs`), the counterpart of `ir/flow.rs` `Layout` and `Ssa`: a CFG over `ir2::Function` ops (op-target edges inside an instruction, branch edges between), per-op reaching definitions and phi identities for every `Var` in `Register` and `Temp` space (not only GPRs and flags, so XMM and `st` slots are covered), sub-register alias handling from `RegisterFile`, an opaque-call mode like `build_with_opaque_calls`, and `defs_of(op)`, `uses_of(def)`, and `reaching(at, var)` queries. Memory is not versioned. Every `ir2` adapter that needs def-use (T04, T06, T18's call-site decoder, T20's `arg_stores`) uses it instead of a private pass | `cargo test -p aletheia-core --test ir2_flow` on byte-array functions lifted by M2/M3: (1) on the `ir_integer`, `ir_loop_controls`, and `ir_short_circuit` bodies, the partition of reads by defining write or phi equals v1 `flow::Ssa` for every GPR and the flags at every instruction; (2) a 32-bit write to `eax` is a full definition of `rax` and an 8-bit write is a partial one that keeps the old definition live; (3) a diamond gets a phi only for variables written on one arm; (4) a loop gets a header phi; (5) a `Temp` defined and used inside one multi-op instruction (a `rep movs` micro-loop) resolves within that instruction; (6) an XMM scalar write and a later read resolve; (7) results are identical across two runs and across a shuffled block order of the builder's input; (8) `Cancellation` stops a 100k-op function. No fixture is executed | M3 (P2, M2 transitively) | M |

## 6. First work packages

All five can start now and run in parallel. The master plan puts P2 and P5 in Wave 0 Set B and P1, P3, P4 in Set C. T13 is on Codex's side of the checkout: re-read every file just before editing it.

- **Shared files.** `pub mod` lines in `lib.rs` (P1, P3, P5 one each; P2 two: `ir2`, `arch`) and `image.rs` (P4) go through the module-line ledger: the coordinator appends them in one serialized step.
- **Forbidden files.** `rust/aletheia-app/**`, `src/ir.rs`, `src/ir/**` (Codex), `src/analysis.rs`, `src/disasm.rs`, `src/recovered.rs` (T01), `src/project.rs`, `Cargo.toml`, `Cargo.lock`.
- **Fixtures** are generated in tests or written as byte arrays; no committed binaries.
- **Builds** follow the master plan: own `CARGO_TARGET_DIR` under `D:/Aletheia-build/<agent>/`, one `cargo`, `npm`, `pytest`, or MSVC fixture build at a time per agent (Codex and Claude may each build), a reduced job count, scoped runs (`cargo test -p aletheia-core --test <file>`).

- **T13-P1 — Lift-coverage census (T13-M1).**
  - Create `src/lift_coverage.rs` with a `Census` type that T03's `UnknownEffects` histogram and T17-M16 reuse.
  - Recursive traversal from every `function_catalog` seed through `AnalysisSnapshot::mapped_regions(selected, MAX_MAPPED_CODE_BYTES)` and `instruction_bitness` (both `pub(crate)`) with explicit `DisassemblyLimits`; a separate labeled linear sweep.
  - x64 classifies with `ir::lift_decoded`, never a copied mnemonic list, because Codex keeps extending it. ARM64 PE uses `arm64::effect`; PE32 reports `NoLifter` (`lift_decoded` decodes in 64-bit mode only). Extensions and prefixes via iced `cpuid_features()`, `has_rep_prefix()`, `memory_segment()`, `has_lock_prefix()`.
  - Modify `src/cli/args.rs` and `src/cli/report.rs`: one `analyze` flag, one usage line, one optional field (C27). T14-P4 lands first in `cli/args.rs`; T04, T06, T07, T08, T09, and T12 edit the same files later. Rebase, never merge by hand.
  - Tests: `tests/lift_coverage.rs` with a hand-built PE built like `tests/arm64_semantics.rs::fixture`; bytes next to their assembly in comments, cross-checked with iced.
- **T13-P2 — `ir2` data model and validation, no lifter.**
  - Create `src/ir2.rs`, `src/ir2/{op,var,validate}.rs`, `src/arch.rs`, `src/arch/registers.rs`. Register files for x86-64, x86-32, and AArch64 are data (names, offsets, sizes, aliases, roles, `Ram` byte order); this is the canonical register model (C21).
  - Tests: `tests/ir2_model.rs`: valid functions; each `validate` defect (temp before definition, size mismatch, > 64 ops per instruction, illegal space, op without a source); a serde round trip preserving `u64`; alias overlap (`eax ⊂ rax`, `w0 ⊂ x0`); the `size_of` targets.
- **T13-P3 — Program model, raw loader, `.alrec` adapter, generic disassembly.**
  - Create `src/program.rs`, `src/program/{pe,portable,raw,recovered}.rs`. Read `image::Image` through its getters, `recovered::Snapshot` through `metadata()` and `captured_file_bytes`, `PeInfo` through the public `AnalysisSnapshot::pe` field and `file_bytes`; call `disasm::disassemble_regions_cancellable` and `disassemble_arm64_regions` (both `pub(crate)`).
  - Tests: `tests/program_loaders.rs`, with ELF and Mach-O builders copied from `tests/portable_images.rs` (not edited), raw x86-64 and AArch64 blobs, and the M7 PE and `.alrec` equivalence checks. Do not touch `src/image*` (P4).
- **T13-P4 — ELF/Mach-O symbols and function seeds.**
  - Create `src/image/symbols.rs` (distinct from the top-level demangler `src/symbols.rs`), re-parsing headers through `object`'s `read::elf` and `read::macho`. `elf.rs` and `macho.rs` stay untouched; do not add fields to `Image`, whose derived `Serialize`/`PartialEq` output the app's `PortableMetadata` and `tests/portable_images.rs` depend on.
  - Entry point `symbols::read(bytes, &Image, Limits, Cancellation) -> SymbolTable`: symtab/dynsym `STT_FUNC`, `LC_SYMTAB`, `LC_FUNCTION_STARTS`, with section 4.4 caps.
  - Tests: `tests/portable_symbols.rs` with new builders that write section headers and a symbol table, plus 2,048 mutations. Do not touch `src/program/*` (P3).
- **T13-P5 — DB logical schema, codecs, in-memory `Store`, `.aletheia` v1 import and export.**
  - Create `src/db.rs`, `src/db/{schema,codec,store,memory,project_v1}.rs`, using `project::Project` through its public API only.
  - Annotations keep v1's RVA and file-offset keys (D13). `sample_path` and recovered-artifact paths go to `local`. Event rows wait for T11-P1's `journal::Op`; until then P5 stores v1 records only.
  - Tests: `tests/db_project_v1.rs`: round trip for annotated projects (both bookmark kinds), decode bounds under 1,024 mutations, refusal of an over-cap export, rejection of a major-version mismatch. No new dependency until A2 is decided.

## 7. Risks and open decisions

**Risks**
- **Several effect representations coexist** (v1, `arm64::Effect`, `ir2`, T07's `AbiEffect`, T09's adapters) while v1 grows in place. Mitigation: A1's freeze, a parity entry per v1 addition, the parity suite in CI, and retirement once T04 and T07 have ported.
- **v1's vector growth enlarges M4.** Every v1 SIMD class Codex adds before M2 becomes M4 parity work. Mitigation: M2 parity stays integer-only plus scalar SSE; split M4 into port and new coverage if it passes one L.
- **FP and SIMD semantics are subtle** (NaN payloads, DAZ/FTZ, rounding, x87 precision). Mitigation: explicit modeling, bit-for-bit native tests, `Undefined` instead of guesses.
- **SLEIGH runtime maturity and spec errors.** Mitigation: feature gate, pinned versions, emulator oracles, `Semantics::Sleigh` labels.
- **Storage format churn** (redb changed format across majors). Mitigation: `db::Store`, a pinned version, the JSON Lines escape hatch.
- **Sandbox limits** (512 MiB, 15 s CPU). Mitigation: a separate auto-analysis job class with commit checkpoints (A9, T15-M3, C28).
- **Parallel nondeterminism**, also across members. Mitigation: ordered merge by (priority, program SHA-256, address), input-digest outputs, work-unit budgets, the 1-vs-8-thread digest test, member-order digest test.
- **Shape-index size.** Mitigation: off by default, per-instruction caps, size measured in M12.
- **Mapped inputs changing underneath.** Mitigation: deny-write handles and post-map hashing on Windows; owned reads elsewhere.
- **Oracle licensing.** Unicorn (GPL-2.0) stays a test-only external tool, never linked or shipped.
- **Fixture supply.** T17-M17 (x86-32 MSVC), M18 (ELF), M19 (Mach-O), and M20 (ARM64) supply recipes; until each lands, M5, M8, and M14 carry toolchain-gated builders that report NOT RUN.

**Open decisions** (master-plan ids in brackets)
- **Q1 [A2]. Storage backend: redb or SQLite (rusqlite, bundled)?** Rec.: redb (pure Rust, no C toolchain). Foreign stores are never opened, so hostile-file robustness does not decide it. Users get query access through T14's API and the JSON Lines dump.
- **Q2 [A11]. Adopt Ghidra SLEIGH specs through a pure-Rust runtime?** Rec.: yes, behind `sleigh`, after each runtime and processor license is verified; never C++ `libsla`.
- **Q3 [A1]. Retire IR v1 once all consumers port?** Rec.: yes; v1 is an output format only.
- **Q4 [A9]. Auto-analysis worker job class (2 GiB, no CPU cap, per-job wall clock, commit checkpoints)?** Rec.: yes; interactive jobs keep today's limits.
- **Q5 [A10]. Keep `.aletheia` v1 JSON beside the database?** Rec.: yes, as interchange; its caps apply to export only.
- **Q6 [B8]. Discovery heuristics on by default?** Rec.: yes, labeled low-confidence, never overriding metadata or user edits.
- **Q7 [A11]. Tier-2 order?** Rec.: ARM32/Thumb-2, RISC-V, MIPS, PowerPC.
- **Q8 [A9]. Headless input cap?** Rec.: 1 GiB in the CLI under the 4.7 mapping rules; desktop stays at 128 MiB.
- **Q9 [A1 ★]. When does v1 stop growing?** Rec.: as in 4.1; the owner reconciles C1 (freeze at M3) with D5 (after M2 parity) and confirms with Codex before M2.
- **Q10 [D31, resolved].** The CIL decoder is T03-M10's, outside `ir2`; T19 consumes it.
- **Q11 (new, with T11). Journal identity in multi-program projects.** Rec.: an optional `program: Sha256` on each op, defaulting to the project's `sample_sha256`, so schema-2 single-program projects are unchanged.
- **Q12 (new). Shape index default.** Rec.: off; built on first query or with an `analyze` flag.

## 8. Dependencies and licenses

Apache-2.0 components are accepted alongside MIT (`exarmo-aarch64`). `THIRD_PARTY_NOTICES.md` entries go through T16.

| Component | Use | License | Verified |
|---|---|---|---|
| iced-x86 1.21.0 (existing) | x86 decode, `instr_info` clobber sets | MIT | Yes: `THIRD_PARTY_NOTICES.md`; local registry `iced-x86-1.21.0/Cargo.toml` |
| iced-x86 `encoder` + `op_code_info` features | Not T13's: the assembler moved to T03-M14 with M19 withdrawn | MIT (same crate) | Yes: both listed in the local registry `Cargo.toml` |
| exarmo-aarch64 0.4.0 (existing) | A64 decode | Apache-2.0 | Yes: local registry `Cargo.toml` |
| object 0.39.1 (existing) | ELF/Mach-O symbols, relocations, function starts, exports trie | Apache-2.0 OR MIT | Yes: local registry `Cargo.toml` and `src/read/{elf,macho}` |
| gimli 0.33.0 (lock only via `yara-rules`; becomes a default dependency) | `.eh_frame` FDEs; later DWARF for T06 | MIT OR Apache-2.0 | Yes: local registry. Joins the mutation harness |
| memmap2 0.9.12 (lock only via yara-x) | Headless mapping of large inputs (Windows deny-write handles only) | MIT OR Apache-2.0 | Yes: local registry |
| In-tree soft-float (`ir/evaluate/scalar.rs`) | f32/f64/F16 with MXCSR; extended to 80-bit x87 and FPCR | MIT (project) | Yes: read in this session |
| redb (new, A2) | Database store | MIT OR Apache-2.0 | Not verified; not in the local registry |
| rusqlite + bundled SQLite (A2 alternative) | Database store | MIT / public domain | Not verified; not in the local registry |
| rayon (optional) | Parallel passes | MIT OR Apache-2.0 | Not verified; not in the local registry |
| Pure-Rust SLEIGH runtime (for example icicle-emu's crates; A11) | Tier-2 lifting | Not verified | Not verified |
| Ghidra SLEIGH processor specs (vendored, pinned) | Tier-2 semantics data | Apache-2.0 (Ghidra) | Not verified per processor |
| rustc_apfloat (fallback if the soft-float fails 80-bit x87 tests) | x87 extended precision | Apache-2.0 WITH LLVM-exception | Not verified |
| Unicorn / QEMU user mode (test-only, external) | ARM64 and tier-2 oracles | GPL-2.0 | Not verified; never linked or distributed |
| Ghidra 12.1.2 headless (existing external tool, `tools/ghidra_export`) | Comparison oracle | Apache-2.0 | Not verified this session |
| LLVM tool source (pinned tag) | Benign known-source scale fixture | Apache-2.0 WITH LLVM-exception | Not verified |

**Seams this track provides** (producing milestone → consumers)
- `ir2` and `ir2::eval::Machine` hooks (M2/M3): T03-M12, T04, T06, T07, T08-M9, T09, T12-M10, T02-M5/M6 (4.1 table). x86-32 (M5): T02-M13, T05-M12. AArch64 (M6): T07-M11.
- `arch::{Arch, RegisterFile}` (P2; C21): T07, T09. `lift_coverage::Census` (M1): T03, T17-M16.
- `program::{Program, MemoryMap, Loader, RawSpec}` (P3/M7/M8): T01 (container inputs), T02, T06-M9, T07-M10, T08, T10 (`ProgramView`, T10-M11), T14 (loader plugins), T15, T17-M15, T19, T20.
- `db::{Database, ReadTxn, WriteTxn, Revision}` and precedence (P5/M9; C15, C16): T02, T03, T05 (T05-M5), T06, T07, T09 (summary cache), T10 (adapter, D28), T11 (event log), T14, T15.
- `auto::{Pass, Scheduler, Budget, Outcome}` (M10): T02, T03, T05, T06 (T06-M7), T07, T09, T18, T19, T20, T14 plugins.
- `db::edit` (M16): T14 (facade; proposals), T15-M17 (listing and edit commands), T06. Multi-binary (M17): T02, T07, T09, T10, T20. Shape index (M18): T15-M4 `IrShape`, T15-M19 (D41), T03, T09, T18, T20. `ir2` dataflow (M20): T04, T06, T18, T20. Patching is T03-M14's (M19 withdrawn).

**Seams this track consumes**
- T03's `disasm::conflicts` (T03-P3); T04's dominators (T04-P2, C7); T07's classifiers and `stop_at` (C20, T07-M8); T06's `TypeRef` (T06-P1, C17).
- T08's `minidump::MemoryImage` (T08-P3/M7); T01's lineage (T01-P2/M2, C12), `.alrec` (C11), and PE writer helpers (T01-P5, C25); T02's `ResolutionSet` for API sets (C22).
- T11's `journal::Op` and `kinds::KNOWN` (T11-P1/M1, C13), plus per-op program identity (Q11).
- T14's router (T14-P4/M1, C27); T15's protocol v2 (T15-M3, C28); T17's truth and scorers (T17-M3/M4), `gen/large_pe.rs` and harness (T17-M10), `rust/test-support/msvc.rs` (T17-P3, C30).

**Neighboring tracks T18–T20.** T13 keeps its milestones; these tracks own or consume the related work.
- **T18 String Recovery & Generated Annotations** owns string recovery depth and generated annotations (status-code names, PEB/TEB fields, API one-liners). T13's pass 5 stays basic. T18 registers its decoders and annotators as `auto::Pass`es writing `data_item` and `fact` rows at Analysis precedence, and uses M4 (vector-built strings), M18 (decoder shapes), and `ir2::eval` through T08-M9 for FLOSS-style decoding.
- **T19 Managed, Script & Embedded Code** owns C# from IL (on T03-M10's decoder), Python bytecode, scripts, WebAssembly, ReadyToRun and NativeAOT mapping, and mixed-mode assemblies. It reaches T13 through the `Loader` seam and project members (M17); a `SourceOrigin` variant it needs to lower into `ir2` is an `ir2` schema change that T13 reviews.
- **T20 Attack Surface, Vulnerability Research, Kernel & Firmware Targets** owns kernel-driver triage, firmware, UEFI, and attack-surface listing. Kernel `.sys` files load through the PE path; firmware through `RawSpec` and tier 2 (M14, A11 order); TE images or firmware volumes come as T20 loaders through the `Loader` seam. T20 consumes `program` exports and bindings, M17, and M18.
