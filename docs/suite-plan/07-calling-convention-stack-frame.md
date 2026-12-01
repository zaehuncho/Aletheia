# T07 — Calling Convention & Stack Frame Recovery

Ids such as C20, D37, A20, B6, P9, and S1 name rows of the master plan, `docs/suite-plan/README.md`. Where this spec was changed to match one, the text says "per master plan".

## 1. Outcome

For every analyzed function, an analyst sees a signature that states its convention, its parameters (location, width, and class: integer, pointer, float, vector, `this`, hidden return pointer), its return locations, its stack purge, the registers it clobbers and preserves, whether it returns, and its memory effect. Each fact names its basis (analyst, PDB/DWARF, platform metadata, runtime metadata, library signature, unwind, inferred, or assumed default) and links to the instructions and bytes behind it. The stack pointer is known at every instruction where it can be determined. That includes `__chkstk` frames, realigned frames, chained unwind and cold chunks, leaf functions without unwind data, x86 `stdcall` purges, frame-pointer epilogues (`leave`, `mov rsp, rbp`), and functions that use SSE/AVX. Calls render with argument expressions, `noreturn` calls end their paths, tail calls and thunks name the real target, and hot/cold chunks render as one body. Summaries are computed bottom-up over the whole program within a budget, and they are cached. T03, T04, T06, T09, and T13 consume one versioned `FunctionAbi` contract (master plan C20).

Definition of done:
- `aletheia analyze <pe> --abi` (per master plan C27; the bare `aletheia <pe> --abi` form stays as an alias for one release, A16) and the desktop signature pane show `FunctionAbi` for Win64, x86 (`cdecl`/`stdcall`/`fastcall`/`thiscall`/`vectorcall`), System V AMD64, AArch64 (Windows and AAPCS64), and Go ABIInternal on amd64/arm64.
- T07's scorer (`score/t07_abi.rs` in T17-M4's framework, absorbing P5) compares recovered conventions, parameter counts and widths, return presence, purge, and `noreturn` against PDB/DWARF truth on known-source fixtures. Gates follow master plan P9 (recommendation, still open): no regression from the published P5 baseline (tolerance 0 for counts, 0.5 points for rates over at least 200 items), plus must-hold invariants (`stdcall` purge exact on every fixture, no false `noreturn`). The targets, parameter count exact on at least 95% of observable parameters for x64 `/Od` and 90% for `/O2`, stay informational until met once. A parameter is unobservable when the callee never reads it and no caller sets it; those are counted separately. Any public figure goes through T16's claims ledger (C34).
- The stack pointer is known on at least 99% of reachable instructions in non-obfuscated corpus functions. Every unknown carries a coded diagnostic and its location.
- The corpus has no fallthrough edge after a call proven `noreturn`, and no false `noreturn`.
- The same input, options, and budgets give byte-identical JSON. Malformed-input regressions cover unwind cycles, chain-depth overflow, huge allocations, recursion depth, and CFI/pcsp varint overflow.

## 2. Current state

Re-verified by reading at about 15:10 on 2026-11-26, against the checkout as Codex left it. File times seen then: `analysis.rs` 14:59, `ir/win64.rs` 14:34, `ir.rs` 14:32, `ir/evaluate.rs` 14:24, `ir/frame.rs` and `decompile/native.rs` 14:23, `ir/flow.rs` 14:22, `ir/calls.rs` 14:11. Codex is still editing the Win64 IR and calling-convention evidence, so re-read every file a package touches just before editing it (master plan Operating constraints).

**Already done or partly done in code** (the plan builds on these and does not redo them):
- Win64 integer register arguments, scalar XMM0–XMM3 arguments and result width, stack arguments (callee and caller side), observed RAX result width, and per-function call-site summaries (`Analysis.call_functions`). This is the evidence M5 consumes. M5 is partly done below the `FunctionAbi` layer only. There is no `FunctionAbi` type, no `ConventionId`, and no `abi::assign`.
- Win64 caller-side float-to-GPR duplication at calls (`calls::DuplicatedScalarArgument`, `ir/calls/duplicate.rs`, rendered as a `duplicated register bits` comment by `native.rs`). This is the caller-side half of the Win64 variadic signal, and M5's variadic inference starts from it.
- Nothing of M1–M4, M6–M15 or P1–P5 exists: no `src/abi*`, no `data/abi/`, no `call_effects`, no probe handling in `ir/frame.rs`, no `for_entry_chained` in `pe/unwind.rs` (last changed 2026-11-25), and no `abi_*` fixture or test.

- **Frame dataflow.** `rust/aletheia-core/src/ir/frame.rs`: `recover(function, metadata, cancel) -> Result<(Analysis, Vec<StackState>), Cancelled>`.
  - `follow(function, cancel)` is a worklist over `State { stack_alias: [StackAlias; 16], may_incoming, must_incoming, xmm_may_incoming, xmm_must_incoming, xmm0_writes, origins }` with a budget of `instructions.len() * 16`. It does not see the unwind metadata. `StackAlias::{Unrelated, Possible, Exact(i64)}` tracks each GPR relative to entry RSP. Push, pop, and `add`/`sub` by a 64-bit-width immediate shift the offset. Every other write weakens it to `Possible`, so `sub rsp, rax` (the `__chkstk` pattern) and `and rsp, -N` lose RSP. Joins weaken unequal aliases silently.
  - `Evidence::stack` classifies slots as `StackRegion::{Local, SavedRegister, ReturnAddress, RegisterHome, IncomingArgument, Unclassified}`: `[0,8)` is the return address, 8–39 are homes, 40 and up are incoming arguments. `WIN64_HOME_BYTES = 32` is reserved at each call. `ARG_REGS = RCX, RDX, R8, R9`, `VOLATILE_REGS`, and `WIN64_HOME_BYTES` are also imported by `ir/frame/aggregate.rs` (argument, pointer, indexed, and stack layouts: T06 seeds).
  - **Scalar XMM evidence exists** (ROADMAP "Calling conventions beyond Win64 integers", two ticked sub-items). `Analysis.scalar_arguments: Vec<ScalarArgument>` records positional XMM0–XMM3 reads (`ScalarArgument { position, register, width: ScalarWidth, source, incoming }`, 32 or 64 bits only), `scalar_result` the XMM0 width agreed on all returns, and `pub(crate) confirmed_scalar_argument` filters them. `ir/calls/scalar.rs` adds `calls::ScalarArgument`/`ScalarValueOrigin` (forwarded, copied, memory, prior call result, merged), and `frame::scalar_result_through_calls` carries widths through wrappers. No vector-width (`__m128`/`__m256`) argument is recorded.
  - At a `Call`, RSP is unchanged (caller cleanup assumed). Volatile GPRs are weakened, and `must_incoming` and `xmm_must_incoming` are cleared.
  - `compare_prologue` checks UNWIND_INFO v1 `Push`/`Allocate`/`SetFrame`/`SaveInteger` against the decoded prologue. `SaveVector` and `MachineFrame` give `Incomplete`, and so does any `Call` inside the prologue, so `__chkstk` functions never match.
  - Results are `UnwindReport::{NoRecord, Unavailable, Matched, Incomplete, Conflict}`, `partial`, and free-text `warnings`.
- **Local call evidence.** `ir/calls.rs`:
  - `CallSite { source, target_va, target_rva, arguments, scalar_arguments, stack_arguments, observed_result, observed_scalar_result }`, with `ValueOrigin::{Forwarded, ForwardedRegister, Constant, Computed, Merged, Unknown}`. `Analysis.call_sites` holds the analyzed function's own sites. `Analysis.call_functions: Vec<CallFunction { entry_va, entry_rva, call_sites }>` holds the same for each local callee reached.
  - Parameters come only from the callee's `IncomingBits::All` uses. The caller side supplies each argument's origin, and `add_forwarded_use` adds a forwarded entry register to the caller's own arguments. Caller-side setup alone never creates a parameter.
  - `observed_result` is `Option<ObservedResult { width, writes, returns }>`: the RAX write width (32 or 64) that agrees across all returns, including results forwarded from calls, with the writing and returning instructions as evidence. `calls::observed_result` computes it.
  - `ir/calls/duplicate.rs` proves, per call, that an XMM argument lane and its Win64 GPR twin carry the same bits (`DuplicatedScalarArgument { call, position, xmm, gpr, width, transfers }`, stored in `Analysis.duplicated_scalar_arguments`).
  - Limits: `MAX_SITES` 128, `MAX_CALLEES` 16, `CALLEE_INSTRUCTIONS` 160, `MAX_DEFINITION_EDGES` 128.
- **Stack arguments.** `ir/calls/stack.rs`: callee-side `incoming_arguments` (at most 32 slices) and caller-side `Accesses::outgoing_slice`, which requires entry-relative RSP ≡ 8 mod 16 at the call. `reaching` is bounded by `MAX_EDGES` 256.
- **Call graph.** `ir/calls/graph.rs`: `Graph::summarize` works bottom-up and drops recursive edges (`reaches`) with a warning. `summarize_callee` is plain Rust recursion, bounded only by the 16-callee limit.
- **Callee discovery.** `analysis.rs`:
  - `local_call_graph` is a breadth-first search over at most 16 callees, rebuilt for every view. Nothing is cached.
  - `local_callee` rejects a callee with an incomplete traversal, invalid or overlapping instructions, no `Return`, or a `partial` frame. That excludes every `noreturn` callee and every callee with an unlifted instruction.
  - `frame_for` reads unwind data through `pe::unwind::for_entry`. `lift_view` is shared by `lift_ir_cancellable`, `decompile_and_prepare_ir`, and `fingerprint_function` (T05 and T10 fingerprints), and fills `jump_tables`, `indirect_targets`, `seh`, and `cxx_eh` after `ir::lift_function`.
- **IR control flow.** `ir.rs::Function::successors`:
  - A `Call` always falls through to `return_va`. `Operation::Unknown` has no successors and sets `unresolved`, so an unlifted instruction ends the path and makes the frame `partial`.
  - `win64.rs::lift` (64-bit decoder only; `lift_ir_cancellable` rejects machines other than `0x8664`) now lifts, through Codex's landing work: scalar SSE and VEX-128 moves and arithmetic (`ScalarArithmetic`, `AvxScalarArithmetic`, sqrt, min/max, `comis*`/`ucomis*`); scalar and packed `cvt*`; 128-bit `movaps`/`movups`/`movdqa`/`movdqu` and `xorps`/`pxor` zeroing; VEX packed float arithmetic at 128 and 256 bits (`AvxPackedArithmetic`), FMA (`FusedMultiplyAdd`), `rcp`/`rsqrt`, `vzeroupper`/`vzeroall`; `kmov*` (`ir/win64/evex.rs::move_mask`) and EVEX unsigned converts (`packed_unsigned`); `LDMXCSR`/`STMXCSR`; and integer `setcc`, `cmovcc`, register `not`, `imul`/`idiv`/`div`, and shifts by an immediate. Still `Unknown`: legacy (non-VEX) packed arithmetic such as `addps`, x87, FS/GS operands, string instructions, lock-prefixed instructions, and integer forms such as `leave`, `neg`, `adc`/`sbb`, `xchg`, `push imm`, shifts by `cl`, rotates, `bt`, `int3`, `ud2`, `hlt`, and `int n`.
  - `ir::Function` is built by struct literal only in `ir/win64.rs::lift_function` and once in `fixture_vm.rs` (in `lift`). `recovered.rs` no longer builds one. Existing additive side tables: `jump_tables`, `indirect_targets`, `shortcut_reads`, `seh`, `cxx_eh`. `ir::SCHEMA_VERSION` is 1.
- `Return { stack_adjust }` is lifted. The frame pass ignores it. `ir/evaluate.rs` adds `8 + stack_adjust` at the outermost return and rejects a non-zero value in a nested callee (`EvalError::ReturnFrame`). `decompile/native.rs` prints `/* ret pops N extra bytes */`.
- **SSA.** `ir/flow.rs::define` clobbers RAX, RCX, RDX, R8–R11 and the flags at every call (Win64 set), or everything under `Ssa::build_with_opaque_calls`. XMM registers are not in SSA. `scalar.rs` walks predecessors instead.
- **Other SP trackers.** `switches/stack.rs` keeps an exact RSP for stack-backed switch proofs (frame ≤ 256 bytes, ≤ 256 instructions), and `ir/evaluate.rs` tracks RSP concretely.
- **Unwind decoding.** `pe/unwind.rs::for_entry`/`decode` handles v1 only, including `SaveVector` (opcodes 8/9) and `MachineFrame`. It returns `Error::Chained` for `UNW_FLAG_CHAININFO` and `Error::Version` for v2/v3. `pe.rs::x64_function_table` reads at most 65,536 records, for machine `0x8664` only, so ARM64 `.pdata` is not parsed.
- **Thunks.** `pe/seh.rs::handler_import` follows at most 4 instructions (`jmp rel`, `endbr64`) to a `jmp [rip+slot]` import, for SEH handlers only. T02 plans the general `api/thunks.rs`.
- **Traversal.** `disasm.rs` schedules a direct `jmp` target inside the current function, so tail-called bodies merge into the caller. Decoding continues after every call and does not stop at `int3`, so bytes after a `noreturn` call, often padding and then the next function, enter the view.
- **Rendering.** `decompile/native.rs::signature` prints positions 1–4 as `uintN_t argK` (GPR uses), `float`/`double` (confirmed XMM reads), `struct argK_layout *` (argument layouts), or `unknown_t` for holes. Stack parameters are missing from the declaration. The return type is the `observed_result` width, else `scalar_result`, else `void`. `direct_call` adds register, XMM, stack, and result evidence comments to call lines. T04 keeps `native.rs` only behind `Renderer::Legacy` until T04-M2 parity and removes it a release later (master plan D37).
- **Win32 prototypes.** `win32_api::prototype(machine, ..)` covers `0x14c` and `0x8664`. `Prototype.variadic` is rendered by `declaration()` on import-call lines, enum keys name constants, and `calling_convention` is stored but not used by any ABI logic.
- **Import names.** `references::import_slots` wraps `pe::resolve_import_slots`, the fallback the master plan names until T02's `ResolutionSet::by_slot` lands (C22).
- **PDB signatures.** `debug_types/tpi.rs::Signature::read` sets `abi_known` only when the combined call-type and function-attribute word is 0 (near C, no `CxxReturnUdt` or constructor bits), `this` is unadjusted, and the return is direct. `read_arguments_cancellable` returns compound parameters only (records by value or through an x64 pointer). Scalar parameters and the total count are not exposed. The `pdb` 0.8.0 crate, already a dependency, exposes `ProcedureType`, `MemberFunctionType`, and `FunctionAttributes::{calling_convention, cxx_return_udt}` (read in the local registry source).
- **Project schema.** `project.rs::FunctionSignature { rva, return_type, parameters }` is `deny_unknown_fields`, the loader refuses any `schema_version` other than 1, and types are a fixed scalar list plus pointers. Project schema 2 is T11's annotation journal (C13).
- **ARM64.** `arm64/lift.rs` has a separate `Effect` model (`Load`/`Store` with `Address::Base { writeback }`, a `Call` that writes X30, `Return { register }`, `Unsupported`). There is no frame or argument analysis.
- **x86.** The `decompile.rs` lightweight renderer emits `void func_<rva>(void)` with no stack tracking.
- **Go.** `pe/metadata/go_symbols.rs` recovers `pclntab` names and entry/end RVAs (Go 1.16, 1.18, 1.20+). It does not decode `pcsp`.
- **Python engine.** `aletheia/decompile.py::recover_signature` is Win64 only. `aletheia/dataflow.py::_frame_stability` drops `rsp` or `rbp` tracking function-wide when that base is unstable.
- **iced-x86.** 1.21.0 (MIT) is built with `instr_info`. `InstructionInfoFactory`, `used_registers`, `used_memory`, and `Instruction::stack_pointer_increment` exist in the vendored source and are unused by aletheia-core. `stack_pointer_increment` covers implicit stack operations only (push/pop/call/ret/enter) and returns 0 for `leave`. Explicit `sub rsp, imm` is not included.
- **Fixtures and harness.** `tests/fixtures/ir_calls.c`, `ir_stack_calls.c` (six-argument `mix_stack`), `ir_call_chain.c`, `ir_integer.c`, `ir_win32_arguments.c`, `ir_member_record.cpp`. Goldens live beside them (`tests/fixtures/ir_structured.golden.c`). `tests/ir_msvc.rs` (55 `#[test]` functions by count; `ir/frame.rs` has 11 unit tests and `analysis.rs` 55) is gated to Windows MSVC x86_64. Every `ir_msvc.rs` test is `#[ignore]` and panics if MSVC is missing (`ALETHEIA_TEST_CL` overrides). `build_fixture` compiles with `/GS- /Zl` and links `/NOENTRY /NODEFAULTLIB`, so a CRT import or `__chkstk` needs explicit libraries; existing tests already link `vcruntime.lib`, `msvcrt.lib`, `ucrt.lib`, and `kernel32.lib`. `build_masm_fixture` covers ml64. There is no x86 compiler helper (`msvc_x64_cl` finds Hostx64/x64 only). `rust/test-support/` holds only `mutations.rs`; T17-P3's `msvc.rs` and `corpus.rs` do not exist yet. No `abi_*` test exists. `tests/parity_notepad.rs` is a Rust/Python parser parity test on synthetic bytes, not a corpus.
- **CLI.** `--ir` emits `win64_frame` (`cli/report.rs`). There is no `--abi`.

Not verified:
- Which MSVC flags emit UNWIND_INFO v2.
- Whether `__chkstk` resolves with `/NODEFAULTLIB` plus `msvcrt.lib`/`vcruntime.lib`.
- Whether `tools/win32_metadata/Program.cs` can export `DoesNotReturn` (a grep found no reference).
- How x64 PDBs record member-function call types.
- Whether ARM64 cross tools, clang/gcc for ELF, and the Go toolchain are installed on the build host.
- The final shape of Codex's in-flight lifting and call work.

Main findings:
1. Unlifted instructions still end paths. `leave` epilogues, legacy packed arithmetic, x87, and the integer forms listed above keep many `/O2` frames partial. Packed and VEX operations now lift, but argument evidence records only 32/64-bit scalar XMM widths.
2. Argument evidence is callee-side, limited to 16 callees, and recomputed for every view.
3. Every call is assumed to return, and tail jumps are merged into the caller's body.

## 3. Gap to best-in-class

The competitor details below come from public documentation. They were not re-verified in this session.

- **Ghidra.** Prototype models come from compiler specs (`.cspec`), with per-function custom storage. Its analyzers include Decompiler Parameter ID, Stack (x86 purge), Non-Returning Functions (Known and Discovered), Shared Return Calls (tail calls), and Call-Fixup (`__chkstk`-style helpers). Thunks are first-class, and Go ABIInternal is supported in 11.x. Weaknesses: parameter ID at `-O2` is often wrong, it never explains a chosen prototype, and listing and decompiler stack depths can disagree.
- **IDA Pro / Hex-Rays.** The reference for custom conventions: `__usercall`/`__userpurge` with `@<reg>` locations, `__spoils<>`, and manual SP change points (Alt-K). It also has function chunks (tails), `noreturn` propagation, FLIRT plus TIL prototypes, and Go support. Weakness: custom conventions must be typed in by hand.
- **Binary Ninja.** Per-platform convention objects with per-function and per-call-site overrides, `noreturn` propagation, tail-call heuristics, thunk inlining, and per-function stack adjustment.
- **Specialist tools.** `dumpbin /unwindinfo`, `llvm-readobj --unwind`, and `readelf --debug-dump=frames` for unwind data; GoReSym and similar for `pclntab`. Signature work is done by hand.

Where Aletheia can be clearly better:
1. **Explained, multi-source facts.** Every fact shows its evidence and source precedence, and disagreements are reported instead of hidden.
2. **Independent cross-checks.** Unwind, CFI, and Go `pcsp` are checked against the decoded stack pointer and published as agreed, conflict, or oracle-only. `compare_prologue` already does this for v1 unwind.
3. **Inferred custom conventions.** Input, output, and purge sets come from dataflow, so a custom convention is reported without the analyst writing `__usercall`.
4. **Budgeted, deterministic, scored.** Summaries are deterministic and budgeted, so agents (T14) can consume them, and they are scored against PDB/DWARF ground truth in CI (T17-M4/M5).

Where Aletheia is far behind:
- No x86-32, System V, ARM64, or vector-width argument support. Win64 scalar XMM0–XMM3 floats are covered.
- Calls always return, and there is no tail-call, thunk, or chunk model.
- No whole-program summaries, no analyst SP or convention overrides, and signature editing is limited to scalar and pointer types.
- No `printf`-format-driven variadic argument count, and no type libraries beyond Win32 metadata.

## 4. Design

**Architecture.** A new `abi` layer sits between lifting and rendering. It runs on an architecture-neutral per-instruction effect vector, so it does not wait for T13's `ir2`. Per master plan C1 and D5, v1 grows only until T13-M2 parity; after T13-M3, new instruction classes land only in `ir2`, and T07 ports through one adapter, `abi::effects` over `ir2` (T07-M15). The fixture-proven Win64 path in `ir/frame.rs`, `ir/calls*`, and `ir/calls/scalar.rs` stays authoritative until differential tests show parity (P1, M5, M15); its retirement follows T13's v1 retirement. T13 plans `Unknown { clobbers }` from `InstructionInfoFactory` and `arch::RegisterFile` (T13-P2, `src/arch/registers.rs`). T07 therefore keeps one iced-info helper that T13 can adopt, and `abi/regs.rs` stays `pub(crate)` and maps onto T13's register file instead of defining a second `Arch` enum (per master plan C21, D8). Managed (CLR IL) conventions belong to T19 (Managed, Script & Embedded Code); T07 covers the native code in those images and in C/C++, Go, and Delphi binaries.

```
 ir2 (M15) / iced instr_info / ir::Operation / arm64::Effect --> abi::effects (AbiEffect per insn)
 unwind v1/v2/chain, ARM64 xdata, ELF CFI, Go pcsp --> SpOracle ---+
                                                                    v
 abi::sp (SP solver: deltas, probes, alignment, purge equations) --> SpTrace
                                                                    v
 abi::infer (callee reads, caller defs, convention scoring) --> FunctionAbi (per function)
 PDB / DWARF / Win32 md / pclntab / T02 / T05 / T06 / journal --> AbiOracle -^
 abi::summary (SCC bottom-up, cache) --> call_effects on ir::Function --> T03/T04/T06/T09/T13
```

**Module placement.** All under `rust/aletheia-core/src/`.

| Module | Status | Contents |
|---|---|---|
| `abi.rs` | new | Public API, `ABI_SCHEMA_VERSION`, module declarations. |
| `abi/regs.rs` | new | `RegId(u16)` and `RegSet(u128)`: x64 16 GPRs, XMM/YMM0–15 (ZMM folded), flags, ST0; x86 8 GPRs, XMM0–7, ST0–7; AArch64 X0–X30, SP, V0–V31, NZCV. `pub(crate)`; re-keyed onto T13 `arch::registers` at M15. |
| `abi/convention.rs` | new | `ConventionId` (the one enum T06's `FunctionType` stores) and static `Convention` tables from the public ABI documents: argument registers by class, position rule (shared slots for Win64/vectorcall, independent sequences for SysV/AAPCS64/Go), shadow space, red zone, alignment, cleanup, return registers, callee-saved set, `this` register, hidden-return register (X8 on AArch64; RDX after `this` for MSVC x64 member functions), and variadic rule (Win64 duplicates floats into GPRs, SysV passes the vector count in AL, Windows ARM64 uses GPRs only, Apple ARM64 puts variadics on the stack). Covered: Win64, x64 vectorcall (XMM0–5, HVAs), x86 cdecl/stdcall/fastcall/thiscall/vectorcall, Delphi `register`, GCC `regparm`, SysV AMD64, AAPCS64 and its Windows and Apple variants, Go ABIInternal amd64 (RAX, RBX, RCX, RDI, RSI, R8–R11 / X0–X14, R14 = g, X15 = zero) and arm64 (R0–R15 / F0–F15), Go ABI0, and `Custom(ObservedConvention)`. |
| `abi/assign.rs` | new | `assign(ConventionId, &[ParamType], ret) -> Vec<ArgLocation>`: declared types to storage. T06 asked for this; the PDB scorer and `AbiOracle` use it. |
| `abi/effects.rs` | new | `AbiEffect { reads, writes, may_writes, sp: SpEffect, stack: [StackRef; ≤4], mem_write_unknown, flow }`. Lifted x64 comes from `ir::Operation` (from `ir2` after M15); other x86/x64 from iced `InstructionInfoFactory`. `stack_pointer_increment` supplies implicit push/pop/enter deltas only. Explicit RSP writes (`add`/`sub rsp, imm`, `and rsp, imm`, `lea rsp, [r+k]`, `mov rsp, r`) are read from operands, `leave` is `SP := FP + w` followed by a pop, and `call` is net 0 plus the callee purge (iced's −8 is only the return-address push). AArch64 comes from `arm64::Effect`, including pre/post-index writeback. |
| `abi/sp.rs` | new | SP solver; see below. |
| `abi/infer.rs` | new | Parameter, return, variadic, `this`, and hidden-pointer inference, and convention scoring. |
| `abi/summary.rs` | new | `FunctionAbi`, `SummaryStore`, and the SCC scheduler. |
| `abi/cfg.rs` | new | Classifies `noreturn` calls, tail calls, `this`-adjust thunks, and chunks. Import and ILT thunks come from T02/T05. |
| `abi/noreturn.rs` | new | Seed list loaded from `data/abi/noreturn.tsv` (DLL, name, evidence note). |
| `pe/unwind.rs` | extend | Chained unwind and v2 `UWOP_EPILOG` codes. `SaveVector` is already decoded; its consumption belongs in `ir/frame.rs` and `abi::sp`. |
| `pe/arm64_unwind.rs` | new | ARM64 `.xdata` codes and packed `.pdata` unwind. The `.pdata` range reader is shared with T13-M6 seeds. |
| `image/cfi.rs` | new | `.eh_frame`/`.debug_frame` via gimli. |

The Go `pcsp` oracle is supplied by T05 (T05-M4, extending `pe/metadata/go_symbols.rs`) through the `SpOracle` trait.

**Facts and schema.** Every inferred value is wrapped in a `Fact<T>`, so it carries its basis, evidence, and any conflicts.

```rust
pub struct Fact<T> { pub value: Option<T>, pub basis: Basis, pub evidence: Vec<Evidence>, pub conflicts: Vec<Conflict> }
pub enum Basis { Analyst, Pdb, Dwarf, PlatformMetadata, RuntimeMetadata, LibrarySignature, Unwind, Must, May, Default }
pub struct FunctionAbi {
    pub schema_version: u32, pub entry_va: u64, pub body_hash: [u8; 32],   // sha256 (sha2, existing) of traversed bytes + chunk ranges
    pub convention: Fact<ConventionId>, pub alternatives: Vec<(ConventionId, i32)>, // at most 4 (C16)
    pub params: Vec<Param>, pub returns: Vec<ReturnValue>, pub variadic: Fact<bool>,
    pub stack_purge: Fact<u32>, pub clobbers: Fact<RegSet>, pub preserved: Vec<SavedRegister>,
    pub noreturn: Fact<bool>, pub memory: Fact<MemoryEffect>,               // Pure | ArgMemOnly{read,write} | Global | Unknown
    pub shape: FunctionShape,                                               // Body | Thunk{target, this_adjust} | StackProbe | Wrapper
    pub chunks: Vec<Chunk>, pub frame: FrameSummary, pub status: Status, pub diagnostics: Vec<Diagnostic>,
}
pub struct Param { pub index: u16, pub location: ArgLocation /* Reg | RegPair | Stack{entry_offset,size} | Split */,
                   pub bits: u16, pub class: ParamClass /* Int|Pointer|Float|Vector{lanes}|This|HiddenReturn|Unknown */,
                   pub callee_uses: Vec<Source>, pub caller_defs: u32, pub fact: Basis }
pub struct CallSiteAbi { pub site: Source, pub target: CallTarget, pub convention: ConventionId,
                         pub args: Vec<ArgBinding /* param, location, ValueOrigin, setup_insns */>,
                         pub results: Vec<(RegId, bool /* read before redefinition */)>, pub purge: Fact<u32>, pub effect: CallEffectKind }
```

- **Source precedence** (per master plan C16 and D6). Analyst > PDB/DWARF > platform metadata > runtime metadata (Go `pclntab`) > library signature (T05) > unwind > inferred `Must` > inferred `May` > `Default`. In T13's database classes: Analyst is User; PDB, DWARF, platform metadata, and runtime metadata are Imported; library signature is Signature; unwind, `Must`, and `May` are Analysis; `Default` is Default. A lower source never overwrites a higher one. It is still evaluated, disagreement is recorded in `conflicts`, and at most four alternatives are kept.
- **Analyst overrides are never refused.** An override that contradicts proven evidence (for example `noreturn` on a function with a reachable `ret`) is applied at `Basis::Analyst`, labeled, and its conflict shown. This follows the owner's "warn, do not forbid" rule.
- **Claim labels.** Where the UI shows a T07 fact as a claim it uses the C4 label set: inferred `Must`/`May` facts are **heuristic**; imported and analyst facts show their source; oracle disagreement is a conflict, not a label.
- **Versioning.** `ABI_SCHEMA_VERSION` starts at 1, independent of `ir::SCHEMA_VERSION`. New fields use `#[serde(default)]`. `win64_frame` stays unchanged for at least one release beside the new `function_abi` key (emitted by `analyze --ir`, or alone by `analyze --abi`). The v1 `call_effects` side table is additive, does not bump `ir::SCHEMA_VERSION`, and gets an `ir2` parity entry (per master plan C1).

**SP solver (`abi/sp.rs`).**
- **Lattice.** `SpValue::{Exact(i64), Aligned { below: i64, align: u32 }, Unknown(reason)}`, relative to entry SP. A frame-base map records which registers hold `entry + k` or `aligned + k`.
- **Joins.** Unequal predecessor values give `Unknown` plus a `sp.join_conflict` diagnostic listing both predecessor VAs. The existing pass weakens silently instead.
- **Probes.** `mov eax, imm; call P; sub rsp, rax` is a delta of `-imm` when `P` is a `StackProbe`. A callee is a probe if T05's `boilerplate::Report` names it (C24), if a bounded structural check passes (leaf, at most 64 instructions, no net SP change, writes only through its own page-touch loop), or if unwind `Allocate == imm` ends at the `sub`. x86 `_chkstk`/`_alloca_probe` apply `SP -= EAX` themselves.
- **Realignment.** `and rsp, -N` gives `Aligned`. RSP-relative accesses then belong to an aligned region, and frame-pointer accesses stay entry-relative.
- **Frame-pointer restores.** `mov rsp, R`, `lea rsp, [R+k]`, and `leave` are exact when `R` is in the frame-base map. This covers MSVC x86 `/Od`, GCC `-O0`, and alloca epilogues.
- **Unknown purges.** Each call with an unknown purge gets a variable `p_c`. Joins and returns add linear equations (predecessors agree; SP at `ret N` is `+N` before the pop). Fraction-free integer elimination with checked `i128`, at most 64 variables and 256 equations. This is a bounded integer matrix, not a symbolic term type; T07 keeps no term type of its own (per master plan C3). A local callee's `ret N`, its summary, or a Win32 x86 prototype's argument size fixes `p_c` directly. Unresolved variables fall back to the convention default with `Basis::Default`, and every solution is shown.
- **Oracles.** Where an oracle states the CFA for an instruction, agreement upgrades the fact to `Unwind`, disagreement is a conflict, and a solver unknown adopts the oracle value. Oracle rows: x64 prologues and v2 epilogs, DWARF CFI rows, Go `pcsp` ranges, ARM64 `.xdata`.
- **Pivots.** `mov rsp, X`, `xchg rsp, X`, and `pop rsp` with `X` not a known frame base give `Unknown(sp.pivot)`. T03 normalizes obfuscated `push`/`ret` and `call`/`pop` idioms; this track only reports them.

**Inference (`abi/infer.rs`).**
- **Callee side.** Registers read before written on any path (`May`) and on all paths (`Must`), generalizing `may_incoming`/`must_incoming` and the existing XMM masks to `RegSet`. Widths come from operand sizes (`movss` 32, `movsd` 64, `movaps` 128, `vmovaps ymm` 256). Incoming stack reads come from `SpTrace` plus the convention's shadow space and red zone.
- **Caller side.** At every call to the target, collect registers whose reaching definitions are not read before the call and not live after it, plus stores into the outgoing area at `[sp, sp + N)`. Liveness comes from T03's `ir::liveness::Liveness` when it lands, and from a bounded local pass until then. A parameter beyond what the callee uses requires two agreeing callers, or one caller plus a positional neighbor that the callee does use.
- **Convention scoring.** Candidates are filtered by format, architecture, and runtime detection from T05 (Go, Delphi). Each candidate is scored on inputs being a subset of its argument registers, callee-saved registers preserved, purge matching (`stdcall`: `ret 4·slots`), `this` fit (ECX read before written; vtable dispatch per T06), and return registers written on all returns. Ties are kept as `alternatives`. With no consistent candidate the result is `Custom { inputs, outputs, purge }`, whose outputs are registers written on all returns and read by some caller before redefinition.
- **Hidden return pointer.** RCX in and RAX = entry RCX on every return, with stores through that pointer; for MSVC x64 member functions the pointer is RDX after `this`. SysV uses RDI/RAX, AArch64 X8, x86 the first stack argument. Corroboration: a caller passes the address of a local and reads it afterward, or the PDB `cxx_return_udt` bit. Visible positions shift accordingly.
- **Variadic functions.** Callee side: Win64 spills all four registers to their homes and takes the home area's address; SysV builds the register save area gated by AL. Caller side: AL set before the call (SysV) or floats duplicated into GPRs (Win64). For `printf`-family callees (imports, `win32_api::Prototype.variadic`, or T05), literal format strings give a per-site argument count, which T04 consumes. Format strings that are not literals (decoded, `LoadString`, or built at run time) come from T18 (String Recovery & Generated Annotations), which owns string recovery; T07 keeps the per-site count logic.
- **Return values.** RAX or EAX:EDX, XMM0/XMM1, x87 ST0, X0/X1, V0–V3 (HFAs), and Go multi-result registers. Written on all paths and read by some caller is `Must`. Callee-side only is `May`, because it may be scratch left in a `void` function.

**Summaries (`abi/summary.rs`).**
- **Scheduling.** The call graph comes from T13's program database when available, else from `pe::function_catalog` plus direct and proven indirect targets. An iterative Tarjan SCC pass (no recursion over sample-controlled depth) orders functions callees first. Under T13-M10's scheduler this runs as the registered "T07 conventions and frames" `auto::Pass` (C15).
- **Within an SCC.** Parameter sets are unioned to a fixpoint. `noreturn` is a greatest fixpoint: assumed only if every path ends in a terminator or a call to a `noreturn` function or SCC member, and retracted when a reachable `ret` is found. At most 8 rounds; beyond that, recursive edges are cut with a diagnostic, as today.
- **Clobbers.** Registers written on some path and not restored (verified save/restore pairing), plus callees' clobbers. External or unknown callees clobber the convention's volatile set. `flow::define` and `frame::State::after` switch from their hard-coded sets to `CallSiteAbi` clobbers once summaries exist.
- **Memory effect.** `Pure`: stores only to its own frame, calls only `Pure` callees, loads only from arguments or read-only data. `ArgMemOnly`: stores only through argument-derived pointers. Otherwise `Global` or `Unknown`. An annotation for T04 and T09, never a license to delete calls.
- **`noreturn` seeds.** Exact symbol names with case-insensitive DLL names, including API-set and CRT DLLs (`api-ms-win-crt-runtime-l1-1-0.dll`, `ucrtbase.dll`, `msvcrt.dll`, `vcruntime140.dll`; reuse `pe/seh.rs::c_runtime`):
  - kernel32/kernelbase: `ExitProcess`, `ExitThread`, `FatalExit`, `FatalAppExitA/W`, `FreeLibraryAndExitThread`, `RaiseFailFastException`;
  - ntdll: `RtlExitUserProcess`, `RtlExitUserThread`, `RtlRaiseStatus`;
  - CRTs: `exit`, `_exit`, `_Exit`, `quick_exit`, `abort`, `_invalid_parameter_noinfo_noreturn`, `_invoke_watson`, `terminate`, `__std_terminate`, `_CxxThrowException`, `longjmp`;
  - libc: `__stack_chk_fail`, `__assert_fail`, `__cxa_throw`, `__cxa_rethrow`, `pthread_exit`;
  - Go: `runtime.throw`, `runtime.fatalpanic`, `runtime.gopanic`.

  `NtTerminateProcess` and `TerminateProcess` are excluded because they return for other processes. Terminators: `int 0x29` (`__fastfail`), `ud2`, `hlt`, and `int3` only when the next byte is outside the function's unwind range or is more `int3` padding (`__debugbreak()` continues). T05-identified static helpers (`__report_gsfailure`) also count. Seeds match declared imports and T02 names graded `Proved`; a lower-graded name (for example a `Matched` hash) gives only a `May` fact and cuts no path, in the spirit of C22. Kernel-mode rows (bug-check routines) and firmware targets are T20's (Attack Surface, Vulnerability Research, Kernel & Firmware Targets) to add and verify in the same TSV.
- **Cache.** Keyed by `(entry_rva, body_hash, ABI_SCHEMA_VERSION, options_hash)`, in memory per immutable `AnalysisSnapshot` and persisted through T13's database (T13-M9, C15). An analyst edit dirties the function and its transitive callers.

**CFG hooks (`abi/cfg.rs`).** `ir::Function` gains an additive side table `call_effects: Vec<CallEffect>`, like `jump_tables` and `indirect_targets`. `CallEffect { va, kind, evidence }`, where `kind` is `NoReturn`, `Terminator`, `TailCall { target }`, `Thunk { target, this_adjust }`, `ChunkJump { chunk }`, or `Purge { bytes }`. `Function::successors` consults it: `NoReturn`, `Terminator`, and `TailCall` have no successors and do not set `unresolved`. It is never populated inside `lift_view`, so T05 and T10 fingerprints do not change (C20).
- **Tail calls.** A `jmp` is a tail call only when its target has independent function-start evidence (exception-directory start, export, call target elsewhere, symbol), SP is `Exact(0)`, callee-saved registers are restored, and the target is outside the function's range and chained chunks.
- **Chunks.** Chained UNWIND_INFO links a cold range to its primary record; ELF uses `.cold` symbols and `DW_AT_ranges`; ARM64 `.pdata` uses fragments.
- **Thunks** (per master plan C24, D9). A body that is only `jmp [rip+slot]`, `jmp rel32`, `mov rax, [slot]; jmp rax`, `add/sub/lea rcx, K; jmp T`, an ILT entry, or a Go `.abi0` wrapper. T02 resolves import thunks (`api/thunks.rs`), T05 tags them and names ILT entries, and T07 owns `this`-adjust thunks and every thunk's ABI effect.
- **Ownership** (per master plan C20, D7). T07 owns the classifiers and evidence in `abi/`. T13 owns `ir.rs` and `disasm.rs`, runs the classifiers as its CFG pass, and reviews T07's additive hunks: `call_effects` in `ir.rs` and a `stop_at` set in `disasm::DisassemblyLimits` that keeps tail-call targets and post-`noreturn` bytes out of the caller's traversal.

**Public seams.**
- `abi::function_abi(snapshot, entry_va, &AbiBudget, cancel) -> Result<FunctionAbi, AnalysisError>` and `abi::call_site_abi(...)`.
- `abi::assign(convention, params, ret) -> Vec<ArgLocation>` (T06, T02 prototypes, the scorer).
- `SpTrace::at(index) -> SpValue` (T03 stack height, T09).
- `trait AbiOracle { fn prototype(&self, target: CallTarget) -> Option<ExternalPrototype> }` for T02 `api::catalog::prototype`, T05 signatures, T06 type libraries, PDB/DWARF, and journal overrides.
- `trait SpOracle { fn cfa(&self, va: u64) -> Option<i64> }` for T05 `pcsp` and image CFI. T09's `summarize_region` may supply stack deltas for obfuscated callees.
- Consumers (per master plan C20): T03 (stack height), T04 (`Context::abi`), T06 (seeds, `assign`), T09 (call havoc, narrowed by `call_effects` and `CallSiteAbi` clobbers), T13 (CFG pass), T14 (agents), T15 (signature pane). Newer consumers: T18 places generated annotations (status codes, IOCTL names) on call arguments through `CallSiteAbi.args`; T20 builds harness skeletons and driver dispatch signatures from `FunctionAbi`.

**Contract with T04** (per master plan C19 and D37). T04 owns the renderer. T07 supplies `FunctionAbi` through T04's `Context::abi`, implemented in `analysis.rs`, and does not edit `decompile/native.rs`. Declarations come from `params`, with `this` and the hidden return pointer resolved. Calls render as `target(args)` from `ArgBinding`, with `setup_insns` moved to the AST's `elided` list as `Folded`; this replaces T04-M5's local binding. `results` drives `x = f(...)`, `call_effects` ends paths, and `Basis::Default` facts render as "assumed".

**Contract with T06.** `Param.class`/`bits`, `This`, `HiddenReturn`, and `FrameSummary.slots` (region and extent) are type seeds. Slot facts are keyed by T04's `VarAnchor`, anchored to original instruction RVAs, never IR indices (per master plan C18). T06 returns refined types through `AbiOracle` for exactly one extra bounded round, and stores `ConventionId` in `FunctionType`; T06-P1 ships a placeholder with the same serialized names until M5 (per master plan C17).

**Budgets.** Defaults are configurable, and each emits a coded diagnostic when hit. Program-level limits defer to T13's scheduler budgets when run there.

| Item | Default limit |
|---|---|
| SP worklist | `16 × instructions` steps |
| Function body for ABI work | 4,096 instructions plus at most 16 chunks (traversal limits stay T13's) |
| Call sites per function | 512 |
| Program (standalone mode) | 100,000 functions and 1,000,000 call edges |
| SCC fixpoint | 8 rounds |
| Unwind chain | depth 32, with a visited set |
| CFI per FDE | 64 KiB of instructions and 4,096 rows |
| `pcsp` | 1 MiB per function |
| Deadline | the existing `Cancellation` |

**Diagnostics.** `Diagnostic { code: &'static str, at: Option<Source>, detail: String }`, for example `sp.join_conflict`, `sp.pivot`, `sp.purge_unsolved`, `unwind.chain_cycle`, `abi.convention_ambiguous`, `abi.param_unobservable`, and `summary.scc_budget`. They are mirrored into the existing `warnings` strings. A partial `FunctionAbi` keeps every proven fact, and each missing fact has `value: None` plus a reason.

**Security and execution.** Unwind chains, CFI, and `pcsp` use checked arithmetic, explicit depth and visited limits, and varint length caps. `RegSet` has a fixed size. No Rust recursion depends on sample-controlled depth; `graph.rs::summarize_callee` becomes an explicit stack in the whole-program version. Huge `Allocate` values saturate to `Unknown` instead of creating giant slot maps. All reads come from the immutable snapshot; T07 never modifies the sample file, never executes it, and makes no network calls (`aletheia-core` stays network-free, C31). That is a property of these passes, not a limit on the analyst: dynamic work is T08's, offered as the built-in disposable sandbox by default, then the analyst's own VM, then this machine as an explicit, warned, not-recommended choice.

**Rejected alternatives.**
- *Extending `ir/frame.rs` in place for each ABI.* It is hard-wired to `ir::Operation`, Win64 registers, and "Unknown ends the path", and would wait on T13's x86, ARM64, and SIMD lifting. The effect-vector layer runs today and is checked differentially against `frame.rs`.
- *Porting Ghidra `.cspec` models.* Apache-2.0 would be compatible, but `.cspec` files encode allocation rules without evidence and need a p-code-oriented interpreter.

## 5. Milestones

Test rules for every milestone:
- MSVC-built tests follow the `ir_msvc.rs` pattern: Windows MSVC cfg gate, `#[ignore = "requires ..."]`, sources compiled into a scratch directory at test time, no committed binaries. They include T17-P3's `rust/test-support/msvc.rs` through `#[path]` when it exists, otherwise a private copy; nobody creates `msvc_fixture.rs`, and `ir_msvc.rs` is not edited (it migrates at T17-M14) (per master plan C30).
- Non-MSVC toolchains (clang/gcc, ARM64 cross tools, Go) are found through `rust/test-support/corpus.rs::require_tool`, which prints `NOT RUN` when a tool is missing. T17 now plans the recipes and truth that M9–M12 need: T17-P6 (x86-32 and ARM64 MSVC locators), T17-P7 (non-MSVC build helpers), T17-M17 (x86-32), T17-M18 (DWARF truth, including `cfi[]` rows, and ELF recipes), T17-M20 (ARM64), T17-M21 (Go). None has landed, so M9–M12 build their own known-source fixtures at test time and read truth in test code (PDB through `pdb`, DWARF through gimli), and move onto those recipes when they land.
- Every check is static: it builds Tier A fixtures from in-repo source and analyzes their bytes without loading or calling them. A check that later needs execution follows the master plan: Tier A natively (decision S1); Tier B (packed, protected, or third-party stub) only behind an explicit developer opt-in flag that warns, and skipped with a recorded reason by default and in hosted CI.

| id | deliverable | acceptance check | depends on | size |
|---|---|---|---|---|
| T07-M1 | `abi::effects` + `abi::sp`: SP trace for x64/x86 through SSE/AVX, probes, realignment, and frame-pointer restores; `analyze --abi` JSON (one flag and one optional field in `cli/args.rs`/`cli/report.rs`, shared with T13-P1, T04, T08, and T14; lands alone after checking with Codex, per master plan C27) | `tests/abi_sp.rs` on every function of `ir_stack_calls.c`, `ir_integer.c`, and new `abi_vector_args.c` at `/Od` and `/O2`: SP known at every reachable instruction; for functions with an UNWIND_INFO record, SP at prologue end equals −(8·pushes + allocations); SP is 0 before every `ret`. An in-crate unit test asserts `SpTrace` equals `frame::recover`'s `StackState.rsp` wherever the latter is `Some` (that type is `pub(crate)`) | — | M |
| T07-M2 | `__chkstk` frames verified in `win64_frame` | `tests/abi_frame_msvc.rs` on `abi_large_frame.c` (16 KiB and 64 KiB locals, touched through a non-inlined helper so `/O2` keeps them and emits no SSE or `rep` zeroing), `/Od` and `/O2`: `UnwindReport::Matched`, `partial == false`, the probe-allocated slots are `Local`; a mismatched-`imm` unit test stays `Conflict` | — | S |
| T07-M3 | `noreturn` imports and terminators end paths (`call_effects`, with its `ir2` parity entry, per master plan C1) | `tests/abi_noreturn_msvc.rs` on `abi_noreturn.c` linked with `kernel32.lib` and `ucrt.lib` (`ExitProcess`, `abort`, `__fastfail`): no IR successor after each call or `int 0x29`, `frame.partial == false`, the bytes after the call reported as an unreachable range, a `__debugbreak()` function keeps its fallthrough, and T05/T10 fingerprint tests are unchanged | — | S |
| T07-M4 | Chained and v2 unwind; cold chunks associated with their parent | Unit tests on a synthetic PE with a hot body, a cold chunk, and a chained record: the chunk is linked, and SP at the cold entry equals the parent's post-prologue depth. Mutations (cycle, self-chain, depth 33, truncation at every byte) give coded diagnostics without panics | P3 | M |
| T07-M5 | Win64 `FunctionAbi` built on the existing evidence (integer, scalar XMM, stack-argument, `ObservedResult`, and `DuplicatedScalarArgument` data already in `ir/frame.rs` and `ir/calls*`, which are not rebuilt): packed and VEX XMM/YMM widths, `__m128`, vectorcall XMM4–5 and HVAs, hidden return, variadic classification (starting from the duplicated-lane proof), `this`, and a stack-parameter declaration; Win64 `abi::assign`; PDB scorer; `ConventionId` replaces T06's placeholder (per master plan C17) | `tests/abi_ground_truth.rs` on `abi_signatures.c`/`.cpp` with PDBs: a per-function expectation table (parameter count, each location, sret, variadic, `this`) passes for every listed function, and the aggregate score does not fall below the P5 ratchet | M1, M2, P5 | M |
| T07-M6 | Pseudocode uses call bindings and complete declarations through the AST renderer: `analysis.rs` implements T04's `Context::abi` from `FunctionAbi` (per master plan D37) | New AST golden `tests/fixtures/ast_abi_calls.golden.c` (T04's C dialect, AST renderer): `mix_stack(input, 1, 2, 3, 42, 0x123456789abcdef0)`, the consumed `rcx =` setup moves sit in `elided` as `Folded` and are absent from the C text, and stack parameters appear in the declaration. Legacy `native.rs` output and its goldens are unchanged | M5, T04-M5 (call rendering; T04 owns the renderer, C19) | S |
| T07-M7 | Whole-program SCC summaries (clobbers, memory effect, `noreturn` propagation) with a cache | Over the T07 fixture DLLs and T17-M10's generated 100,000-function PE (`gen/large_pe`): the run finishes inside the budget, two runs give identical JSON, a local `die()` wrapper becomes `noreturn` so its callers lose the fallthrough, and a recursive pair converges within 8 rounds | M3, M5, T17-M10; T13-M9 database optional (cache persistence); runs under T13-M10's scheduler when present | L |
| T07-M8 | Tail calls and `this`-adjust thunks; traversal stop set | `abi_tailcalls.asm` (ml64, linked with `kernel32.lib`): a post-epilogue tail `jmp`, an ILT-style thunk, a `this`-adjust thunk, and an import thunk are each classified, and the tail-called body is absent from the caller's view | M1, T02-M1 (import thunks, `api/thunks.rs`), the `stop_at` hunk in T13's `disasm.rs` with T13 review (C20); rendering `return target(args)` goes through T04-M5 and `Context::abi` | M |
| T07-M9 | x86-32 conventions with purge solving | `abi_x86.cpp` built with a new `msvc_x86_cl` helper (Hostx64/x86; a private copy until T17 adds it to `test-support/msvc.rs`, which copies only `msvc_x64_cl`), `/O2` without `/GL`, with PDB read through the `pdb` crate: the CodeView call type matches on at least 95% of non-inlined procedures, and every `stdcall` purge is exact | M1, M7; soft: T17-M17 and T17-P6 (x86-32 recipes, until then a private `msvc_x86_cl`); x86 rendering waits for T13-M5 (A20) | L |
| T07-M10 | System V AMD64 with ELF CFI oracle | `tests/abi_sysv.rs` on a new known-source `tests/fixtures/abi_sysv.c` built at test time with clang and gcc at `-O0` and `-O2`, with `-g` (`NOT RUN` without them): SP agrees with every CFI row, and convention and parameter scores against the DWARF formals (read through gimli) match at the M5 ratchet. Results report through `score/t07_abi.rs` | M5, T13-M7/M8 (ELF functions), T17-M4 (scorer framework); soft: T17-M18 and T17-P7 (DWARF truth with `cfi[]` rows, ELF recipes) | M |
| T07-M11 | AArch64 (Windows `.pdata`/`.xdata` and AAPCS64, Apple variadics) | Known-source ARM64 PE (MSVC ARM64 cross tools) and ELF (clang `--target=aarch64-linux-gnu -g`) fixtures built at test time, `NOT RUN` without the toolchains, with PDB or DWARF: SP agrees with every unwind row, and parameter scores meet the M5 ratchet | M1, T13-M6 (`.pdata`, arm64 pipeline); soft: T17-M20 and T17-P6 (ARM64 recipes) | L |
| T07-M12 | Go ABIInternal (amd64/arm64) using the `pcsp` oracle | In-repo Go source built at test time with the Go toolchain (`GOOS=windows GOARCH=amd64` and linux/arm64, with DWARF; `NOT RUN` without it): SP agrees with `pcsp` at every instruction its table covers, and parameter counts match the DWARF formals | M1, M5, T05-M4 (`pcsp`); soft: T17-M21 (Go recipes and DWARF truth) | M |
| T07-M13 | Custom and obfuscated conventions; analyst convention, parameter-location, SP-adjust, and `noreturn` overrides as `abi.*` journal kinds (per master plan C13, D11) | `abi_custom.asm` helper with RBX/R10 inputs and an R11 output reports `Custom` with exact sets. Override kinds are registered in `journal::kinds::KNOWN` with validators and caps, keyed by RVA plus sample SHA-256. They survive a round trip through `journal::merge`, reanalysis applies them at `Basis::Analyst`, an override that contradicts proven evidence is applied with its conflict shown, and a schema-1 project still opens. Core tests only; the UI is M14 | M7, T11-M1 (journal and `Ext` kinds), T03-M1 (pass manager) | M |
| T07-M14 | Desktop signature pane shows `FunctionAbi` facts with basis, conflicts, and evidence links | T15's desktop regression on the M5 fixture: each parameter row links to its use and setup instructions, `Basis::Default` shows "assumed", inferred facts carry the **heuristic** label, and an override round-trips through M13. App-tree changes need Codex's agreement | M5, M13, T15-M5 (view registry), T15-M9 (evidence panel), hosted through T15-M10's view-contract kit | S |
| T07-M15 | `abi::effects` over `ir2`, T07's C1 port: `AbiEffect` from `ir2::Function` with registers keyed by `arch::RegisterFile`, and `abi/regs.rs` re-keyed onto `arch::registers`; for x64, `ir2` becomes the first effect source, with iced `instr_info` for what `ir2` leaves `Unknown { clobbers }` | `tests/abi_ir2_parity.rs` (no compiler) over T13-M2's parity byte corpus: for every instruction both IRs lift, the two `AbiEffect`s are equal; for forms only `ir2` lifts (T13-M3's `leave`, `push imm`, `neg`, `xchg`, rotates), reads, writes, and SP deltas equal iced's `InstructionInfoFactory` sets plus T07's explicit-RSP decoding; `Unknown { clobbers }` becomes `may_writes`. An ignored MSVC sweep over the `ir_*` and `abi_*` fixtures gives identical `SpTrace` and Win64 `FunctionAbi` JSON from either source, so `ir/frame.rs` can stop being authoritative when T13 retires v1 | M1, M5, T13-P2 (`arch::RegisterFile`), T13-M3 (v1 freeze, integer completion) | M |

## 6. First work packages

Rules for all five (master plan Operating constraints and Wave 0 rules):
- Build with your own `CARGO_TARGET_DIR` on D: (for example `D:/Aletheia-build/<agent>/`, never the shared `rust/target`, deleted after the package lands), one `cargo` or MSVC build at a time per agent, scoped to `cargo test -p aletheia-core --lib abi` or one `--test` file, with a reduced job count. No commits, branches, or network. Report every file touched.
- `pub mod abi;` in `src/lib.rs` goes through the coordinator's module-line ledger. `src/abi.rs` is a track root: the first T07 package to land creates it, and later ones add one line.
- P2 (`ir/frame.rs`) and P4 (`ir.rs`, `analysis.rs`, `ir/win64.rs`) are wave-1 gated packages because Codex is editing those files. Start them only after that work lands, re-read the files, and rebase rather than merge by hand. P4 changes core snapshot APIs, so it lands alone after checking with Codex, with T13 reviewing the `ir.rs` hunk (C20).
- No package touches `rust/aletheia-app`, `disasm.rs`, `decompile/*`, `ir/flow.rs`, `ir/evaluate.rs`, `tests/ir_msvc.rs`, `Cargo.toml`, or `Cargo.lock`. Only P4 touches `ir/win64.rs`, for one field initializer.
- MSVC helpers follow the §5 rule: `rust/test-support/msvc.rs` if T17-P3 has landed, otherwise a private copy of `msvc_x64_cl` and `build_fixture`.

**T07-P1 — Effect vector and SP trace (read-only).**
- **Goal.** Build `AbiEffect` from `disasm::Instruction` bytes through iced `InstructionInfoFactory` and `stack_pointer_increment` (64- and 32-bit decoders). Add explicit RSP arithmetic, `leave`, frame-base restores, and `call` as net 0. Solve `SpTrace`: deltas, the probe triple, `and rsp`, `ret N`, and join conflicts.
- **Files.** Create `src/abi.rs` (or add lines if P4 created it), `src/abi/regs.rs`, `src/abi/effects.rs`, and `src/abi/sp.rs`. Keep `regs.rs` `pub(crate)`; it maps onto T13-P2's `src/arch/registers.rs` at M15.
- **Tests.**
  - Unit tests on hand-assembled bytes: push/pop, `sub rsp, imm`, the probe triple, `and rsp, -32`, `leave`, `mov rsp, rbp`, x86 `ret 8`, a conflicting join, and an SSE body.
  - An in-crate differential test against `ir::frame::recover` stack states on the existing `ir_*` byte tests.
  - `tests/abi_sp.rs` (`#[ignore]`, MSVC) on `ir_stack_calls.c`, `ir_integer.c`, and new `tests/fixtures/abi_vector_args.c`, checking SP against `frame.unwind` `Matched` depths and `frame.stack_slots` offsets.
- **Do not touch.** `ir.rs`, `ir/frame.rs`, `analysis.rs`, `cli/*`.
- **Parallel.** Yes. Set C in the master plan's wave 0.

**T07-P2 — `__chkstk` probe frames in the Win64 frame pass.**
- **Goal.** Treat `mov eax, imm32; call T; sub rsp, rax` as an exact `-imm` when unwind `Allocate` equals `imm` and ends at the `sub`. `follow` has no metadata today, so `recover` computes a per-instruction probe override from `metadata` and passes it in. `compare_prologue` accepts that one call inside the prologue and nothing else. Keep `ARG_REGS`, `VOLATILE_REGS`, and `WIN64_HOME_BYTES` unchanged, because `frame/aggregate.rs` imports them.
- **Files.** `src/ir/frame.rs` only.
- **Tests.**
  - Unit tests with synthetic IR and `unwind::Info`: matching, a mismatched `imm`, a missing record, and a second call in the prologue (still `Incomplete`).
  - New fixture `tests/fixtures/abi_large_frame.c` (16 KiB and 64 KiB locals; see M2), linked with `msvcrt.lib`/`vcruntime.lib` as existing tests do. If `__chkstk` does not resolve that way (not verified), add a small known-source ml64 probe of the same shape.
  - New `tests/abi_frame_msvc.rs` (`/Od`, `/O2`) asserting `Matched`, `partial == false`, and `Local` slots. Existing `ir_msvc.rs` frame expectations are unchanged.
- **Do not touch.** `pe/unwind.rs` (P3) and `ir.rs` (P4).
- **Parallel.** Yes, after Codex's `frame.rs` work lands. No other T07 package edits `ir/frame.rs`.

**T07-P3 — Chained and v2 unwind decoding API.**
- **Goal.** Add `pub(crate) fn for_entry_chained(...) -> Result<Option<UnwindChain>, Error>` returning `{ primary: Info, links: Vec<Info> }`, with depth 32 and a visited-RVA set. Decode v2 `UWOP_EPILOG` into `Info.epilogs`, an additive field with `#[serde(default, skip_serializing_if = "Vec::is_empty")]`, because `Info` is serialized inside `win64_frame`. v2 is accepted only by the new function, and `for_entry` keeps its behavior, so `frame.rs` is unaffected until M4.
- **Files.** `src/pe/unwind.rs` only. T08-M10 later adds an in-memory `pub(crate)` decode entry to the same file; do not run beside it.
- **Tests.** Unit tests in the existing `mod tests` with synthetic buffers: a valid two-link chain, a cycle and a self-chain, depth 33, truncation at every byte of a chained `RUNTIME_FUNCTION`, a v2 epilog count past the code array, a parent that is not a recorded function, and unchanged `win64_frame` JSON for a v1 record.
- **Do not touch.** `pe.rs` and `ir/frame.rs`.
- **Parallel.** Yes.

**T07-P4 — `noreturn` seeds and the `call_effects` side table.**
- **Goal.**
  - Add the `CallEffect` types in `src/abi/cfg.rs`, plus `src/abi/noreturn.rs` and `data/abi/noreturn.tsv`.
  - In `ir.rs`, add the field `call_effects` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`, no `ir::SCHEMA_VERSION` bump) and make `successors` honor `NoReturn` and `Terminator` (no successors, `unresolved = false`). Give T13 the matching `ir2` parity entry (C1).
  - In `analysis.rs`, populate the table in `lift_ir_cancellable` and `decompile_and_prepare_ir` after `lift_view`, from `references::import_slots` (exact names, case-insensitive DLLs; the C22 fallback until T02-M1's `ResolutionSet::by_slot`) and from `ud2`/`int 0x29`/`hlt`. Do not populate it inside `lift_view`: `fingerprint_function` shares it, and its features read `successors`, so T05 and T10 fingerprints would change.
- **Files.**
  - Create `src/abi/cfg.rs`, `src/abi/noreturn.rs`, and `data/abi/noreturn.tsv`. Add a module line to `src/abi.rs`, or create it if P1 has not landed.
  - Modify `src/ir.rs` and `src/analysis.rs`, which are shared with T13, T03, and T04. Both edits are additive hunks.
  - Add `call_effects: Vec::new()` to the `ir::Function` literals: `src/ir/win64.rs::lift_function` and the one in `src/fixture_vm.rs`. Re-grep for `Function {` first. `recovered.rs` had a literal earlier on 2026-11-26 and has none now, although the master plan still lists T02-P6 as a `recovered.rs` conflict.
- **Tests.**
  - Unit tests for `successors`.
  - Fixture `tests/fixtures/abi_noreturn.c`, and `tests/abi_noreturn_msvc.rs` with the M3 checks.
  - Confirm that the existing `ir_msvc.rs`, fixture-VM, simplify, and fingerprint tests are unchanged.
- **Do not touch.** `ir/frame.rs`, `pe/unwind.rs`, `disasm.rs`, and `decompile/native.rs`.
- **Parallel.** Yes within T07. Sequence the `ir.rs`/`analysis.rs` hunks with Codex, T13, and T03.

**T07-P5 — PDB ground-truth scorer (baseline ratchet).**
- **Goal.** Build fixtures with a spread of signatures: 0–8 integer parameters; `float`/`double`/`__m128`; a struct larger than 8 bytes by value (passed by reference on Win64); a struct return (hidden pointer); a variadic function (`va_start` needs no CRT on x64); unused parameters; a member function, including one returning a struct; and a `__vectorcall` function. `debug_types` exposes compound parameters only, so the test reads each procedure's full `ProcedureType`/`MemberFunctionType` (count, argument list, `calling_convention`, `cxx_return_udt`) with the `pdb` 0.8 crate directly. It maps the declared types to Win64 positions in test code, compares them with `analyze_ir(..).frame` (`arguments`, `scalar_arguments`, `IncomingArgument` slots) and caller `call_sites`, prints a score table, and asserts today's numbers as a ratchet.
- **Files.** Create `tests/abi_ground_truth.rs`, `tests/fixtures/abi_signatures.c`, and `tests/fixtures/abi_signatures.cpp`.
- **Do not touch.** Any `src` file.
- **Parallel.** Yes. T17-M4 later absorbs the scorer as `score/t07_abi.rs`, and M5 swaps in `abi::assign`.

## 7. Risks and open decisions

Risks:
- **The SP paths disagree.** `abi::sp`, `ir/frame.rs`, and `switches/stack.rs` may differ. Mitigation: `frame.rs` remains authoritative, P1, M5, and M15 add differential tests, and replacement happens only at zero disagreement.
- **False `noreturn` truncates real code**, which is worse than a missed one. Mitigations: exact seeds; only declared or `Proved` names cut paths; any reachable `ret` vetoes; `Must`-level evidence; the narrow `int3` rule; bytes after the call kept as an unreachable range; analyst override.
- **Tail-call misclassification** merges or splits functions. Mitigation: independent function-start evidence and `Exact(0)` SP are required, and chained unwind and chunk membership take precedence.
- **Caller-side evidence overcounts parameters.** Mitigation: exclude registers live after the call, require consensus, and rank callee `Must` reads above inferred caller bases.
- **iced `instr_info` limits.** Implicit operands (`rep movs`, `cpuid`, `xsave`) are trusted from iced. Unresolved memory writes are opaque. `stack_pointer_increment` omits explicit RSP arithmetic and `leave`, which `abi::effects` decodes itself.
- **Moving target.** Codex's v1 lifting and call evidence grew through 2026-11-26 (packed, VEX, EVEX, FMA, convert forms, `ObservedResult`, `DuplicatedScalarArgument`), so a stale package would duplicate it. The §2 "already done" list was checked at about 15:10 and can age within hours. Mitigation: re-read the listed files before each package, take `ir::Operation` wherever v1 lifts, build on `ScalarArgument`/`ScalarValueOrigin`/`ObservedResult`, and mark a milestone done in this table only after its acceptance test exists and passes.
- **No non-MSVC truth or toolchains yet.** T17 plans recipes and truth for x86-32, ELF, ARM64, and Go (P6, P7, M17, M18, M20, M21) but none has landed, and the cross toolchains may be missing. Mitigation: M9–M12 carry their own known-source fixtures with `NOT RUN` skips and move to the T17 recipes when they land.
- **Whole-program cost.** Mitigation: SCC ordering, `body_hash` caching, budgets, and incremental invalidation.
- **IR churn shared with T03, T04, T13, and Codex.** Mitigation: additive side tables only, the ABI schema kept separate from the IR schema, and one `ir2` adapter (M15).

Decisions settled by the master plan (not open here):
1. Ownership of `noreturn` propagation, tail-call detection, `call_effects`, and `stop_at`: T07 owns the classifiers and evidence in `abi/`; T13 owns the files, runs the classifiers as its CFG pass, and reviews T07's additive hunks (per master plan C20, D7).
4. Analyst overrides: no T07 change to `project.rs::FunctionSignature`. Overrides are `abi.*` `Ext` kinds in T11's journal (project schema 2), at M13 (per master plan C13, D11; owner decision A3 is still open on ownership and history).
9. Register model and precedence: T13's `arch::RegisterFile` (C21, D8) and T13's precedence (C16). `Basis` is reordered so Go `pclntab` ranks above library signatures (D6).

Decisions still open, now tracked in the master plan (recommendations unchanged):
2. Assume the platform default convention when evidence is absent? B6: yes for rendering, labeled "assumed", never propagated as `Must`.
3. Build x86-32 conventions before T13 routes x86 through `ir2`? A20: yes, on `AbiEffect`; keep the x86 lightweight renderer until T13-M5.
5. Hand-maintained `noreturn` list or one generated from Win32 metadata `DoesNotReturn`? A20: a hand-maintained TSV now, plus a generator cross-check once `tools/win32_metadata` is shown to expose the attribute (not verified).
6. Who parses Go `pcsp`? A20: T05 (T05-M4); T07 consumes it through `SpOracle`/`AbiOracle`.
7. Make gimli a direct dependency? A20: yes, `read` feature only, at M10. Today it is locked only through optional paths (0.33.0 via wasmtime under `yara-rules`, 0.32.3 via `walrus`), so this adds it to default builds.
8. Release bar for the §1 accuracy targets? P9: no-regress gates from the P5 baseline plus must-hold invariants; the targets stay informational until met once.

## 8. Dependencies and licenses

| Dependency | Use | License | Verified |
|---|---|---|---|
| iced-x86 1.21.0 (existing, `instr_info` enabled) | `InstructionInfoFactory`, `stack_pointer_increment` | MIT | yes: local registry `Cargo.toml`, `THIRD_PARTY_NOTICES.md` |
| object 0.39.1 (existing; `read_core`, `elf`, `macho`) | ELF/Mach-O sections (`.eh_frame`, `__unwind_info`). PE and ARM64 `.pdata` use Aletheia's own `pe.rs` | Apache-2.0 OR MIT | yes: local registry `Cargo.toml` |
| exarmo-aarch64 0.4.0 (existing) | A64 decoding behind `arm64::Effect` | Apache-2.0 (single license, permissive, already listed in notices) | yes: local registry `Cargo.toml` |
| pdb 0.8.0 (existing) | Ground-truth signatures (`ProcedureType`, `FunctionAttributes`) | MIT OR Apache-2.0 | yes: local registry `Cargo.toml` and source |
| sha2 0.10.9 (existing) | `body_hash` | MIT OR Apache-2.0 | yes: local registry `Cargo.toml` (missing from `THIRD_PARTY_NOTICES.md`; T16 fixes notices) |
| gimli 0.33.0 (new direct at M10; locked today only through optional paths) | CFI oracle and DWARF ground truth | MIT OR Apache-2.0 | yes: local registry `Cargo.toml` |

Notice edits to `THIRD_PARTY_NOTICES.md`, including gimli's at M10, go through T16 (master plan Operating constraints).

Specifications are implemented from public documents, and no code is copied:
- Microsoft x64 calling convention and x64 exception handling;
- Microsoft x86 argument passing conventions and `cvinfo.h` `CV_call_e`;
- the System V AMD64 psABI;
- Arm AAPCS64, Windows ARM64 ABI, and Apple ARM64 documentation;
- Go's internal ABI specification (`abi-internal.md`, in the BSD-3-Clause Go repository).

Fixture toolchains are used only at test time and are never redistributed: MSVC `cl`/`ml64`/`link` with Windows SDK import libraries (already used), clang/gcc, and the Go toolchain (BSD-3-Clause). No Ghidra `.cspec` data or IDA type libraries are used.
