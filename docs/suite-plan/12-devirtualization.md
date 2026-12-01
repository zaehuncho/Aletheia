# T12 — General Devirtualization

## 1. Outcome

An analyst opens a Windows x64 PE, or a T01 recovered snapshot, that contains a function protected by a bytecode VM Aletheia has no description for. Aletheia locates the VM entry and dispatcher. It names the virtual instruction pointer (VIP), virtual stack pointer (VSP), context base, and key registers, each linked to the instructions that justify it. It summarizes and clusters every handler, derives the bytecode decoder and opcode map from those summaries, recovers the virtual CFG, and renders cleaned pseudocode linked to bytecode offsets and handler addresses. Every claim carries one label from the suite's single set (per master plan C4): proved (rewrite, exhaustive, or SMT, naming the method), tested on N inputs with the seed, observed on N runs with stated coverage, heuristic (template names only), or rejected with a counterexample. Every result also lists what was not recovered. The recovered structure is saved as a versioned VM description and handler cache, so the next sample from the same protector build reuses it after a fresh check. Across analysts, that cache can be published as a versioned, content-addressed handler knowledge pack keyed by protector and version, with provenance on every entry, a review step, and digest and signature checks on import (T12-M18, M19; section 4.13). Packs need ongoing maintenance as protectors change, and only knowledge derived from the analyst's own known-source programs or from public research goes into a shared pack. Optionally, the lifted function can be re-emitted as x64 in a new linked artifact.

Behavior is checked by IR emulation by default. The analyst may also run the original or the re-emitted code natively. That is off by default, labeled "not recommended", and needs a confirmation that names the risk (§4.10, owner decisions of 2026-11-26).

Definition of done
- The ROADMAP "General devirtualization" acceptance passes in the T17-P1 `msvc-fixtures` CI job on ladder rungs 1a–1h (section 5). For each rung: VM structure is recovered with no built-in description; pseudocode meets the T12-M7 metric (no vstack, CTX, or TEMP memory accesses, and rendered statement lines at most 2× the plain build's); and the lifted IR agrees with the plain export on at least 256 generated inputs. Rung DLLs and their plain twins are Tier A fixtures, so the tests call them natively (per master plan S1).
- If the owner accepts master plan L4, at least three Tigress Virtualize configurations are measured locally and the metrics are published. Tigress is never a CI gate, and its outputs are Tier B (§4.10).
- Every stage has explicit budgets, a `stop_reason`, and typed diagnostics. Partial results are rendered, not discarded.
- Mutation suites run without panics and within budget: description JSON (M1), locate input bytes (P4), bytecode and handler-table bytes in an in-memory copy of the image (M6), and cache entries (M9).
- `docs/limits.md`, which has no devirtualization entry today, states the claim labels and the remaining gaps. Coverage of commercial protectors is measured and published, never promised. Any claim about VMProtect is limited to the demo build and version actually tested (section 5, T12-M13).

Stated limits. Every report says "recovered with this coverage and this evidence" and never claims completeness. `docs/limits.md` repeats this list, and the report carries the matching diagnostics (4.9):
- **Unreached paths.** Trace-based recovery covers the paths it executed or flipped to (T12-M11, T12-M17). A virtual branch whose other side was not reached is listed with the reason: no solver, solver unknown within budget, path or time budget, or proved infeasible.
- **Nothing fixed to specialize against.** If the bytecode's decryption depends on program input, or on data fetched at run time (a key read from a file, the network, or a timer), the interpreter has no fixed program. The tool reports `BytecodeDependsOnInput` and recovers only what a single observed run shows, labeled observed.
- **Opaque predicates the solver cannot decide in budget.** Both sides stay in the CFG, marked undecided. Neither side is dropped on a guess.
- **Nested virtual machines.** They are handled by repeating the process on the inner VM, at multiplied cost, capped at depth 2 (4.10). Deeper nesting reports `NestedVm`.
- **The result is behaviorally equivalent code.** It carries no original names, types, or source structure. Equivalence is proved, tested on N inputs, or observed on N runs, as labeled per claim.

## 2. Current state

### Verified by reading (re-read 2026-11-26; Codex is editing this checkout)

- **Fixture VM (`rust/aletheia-core/src/fixture_vm.rs`, 888 lines).** A standalone `.alvm` container, not a native interpreter. `HEADER = b"ALVM\x01\r\n\0"` (the `ALVM` prefix is registered under master plan C10), `INSTRUCTION_BYTES = 4`, `MAX_INSTRUCTIONS = 1024`, `MAX_STEPS = 10_000`.
  - `Program::parse` strips the header and requires 1 to 1,024 complete records.
  - The private `decode` is a hard-coded `match` on opcodes `0x10..=0x17` and `0x20..=0x23` that produces the private enum `Decoded`. The private `Program::lift` maps one record to one `ir::Instruction` with `Source { va: offset, rva: None, byte_len: 4 }`.
  - VM registers r0–r3 become `REGISTERS = [Gpr::Rax, Rcx, Rdx, R8]` with `RegisterPart::Low32`. Slots are absolute memory at `SLOT_BASE = 0x10000`, and `RETURN_SLOT = 0x20000` models the caller boundary.
  - Undecodable records lift as `Operation::Unknown`, and `Diagnostic::{UnsupportedOpcode, InvalidOperands, UnresolvedEdge}` (`#[serde(tag = "kind")]`) records the offset.
  - Public surface: `is_artifact`, `Program::{parse, analyze, metadata, disassemble, run}`, `run_lifted`, `reference_fixture`, and the `Evidence`, `Listing`, `Input`, `Output`, and `Metadata` types. `Program::run` is the reference interpreter. `run_lifted` runs the IR in `ir::evaluate::Machine::default()`, which is non-strict, with GPRs defaulting to zero; it sets RCX and RDX and maps the slots and return slot.
  - **Four** unit tests: 512-input equivalence of return, slots, and step count against a high-level reference; register copy with a taken and untaken branch; malformed records, edges, cancellation, and step budget; and 1,536 byte mutations (3 seeds × 2 passes × 256) with paired trap classes. `tests/cli.rs` (the `--write-vm-fixture` test that asserts `report["fixture_vm"]`) and the desktop test `rust/aletheia-app/src-tauri/tests/static_worker.rs::desktop_worker_analyzes_fixture_vm_offsets_and_pseudocode` also depend on the format.
  - Consequence for T12: code outside the module can reach the decoder only through `Program::parse` plus `analyze` (listing, typed diagnostics, and IR operations are all public).
- **Report path.** `cli/report.rs::analyze_bytes` checks `fixture_vm::is_artifact`. Non-`Code` modes are refused ("This report requires an original Windows PE."), and simplification flags add a stage error, "Pseudocode simplification requires a native Windows x64 PE.". `report_fixture_vm` refuses a nonzero address or a PDB, then fills `Report.fixture_vm: Option<fixture_vm::Evidence>`, `decompiled`, and `ir` on request. `decompile/native.rs::render_fixture_vm` (`pub(crate)`) recovers a frame with `frame::recover(function, Ok(None), …)` and calls `render_with_inputs("fixture_vm", …)` with no original instructions, imports, or MBA report, labeled "Fixture input registers". `cli.rs` has `--write-vm-fixture`.
- **Desktop path.** `rust/aletheia-app/src-tauri/src/snapshot.rs` has the variant `FixtureVm(Vec<u8>, fixture_vm::Metadata)`, `fixture_program`, and the same simplification refusal. `App.tsx` shows the format version, instruction count, and code bytes, and a "Fixture VM" status pill. Verified by grep, not by running.
- **Shared IR (`ir.rs`).** `SCHEMA_VERSION = 1`. `Function` is a flat `Vec<Instruction { source, operation }>` plus `jump_tables`, `indirect_targets`, `shortcut_reads`, `seh`, and `cxx_eh`. `Location` is a `Register { parent: Gpr, part }` or `Memory { address, width }`, and `Address` base and index are `Gpr` only. There are no temporaries and no expression trees, and every operation has one `Source`. `Operation` now has `SetCondition` and many scalar and packed SSE/AVX variants, but no negate, rotate, add-with-carry, exchange, or flags-register variant.
- **Win64 lifter (`ir/win64.rs`, plus `ir/win64/evex.rs` for vector forms).** `ir.rs` re-exports `pub(crate) use win64::{lift_decoded, lift_function}`. The public route is `AnalysisSnapshot::lift_ir(addr, count)` in `analysis.rs`.
  - Supported integer subset: nop, mov/movzx/movsx/movsxd, lea, add/sub/and/or/xor, inc/dec, cmp/test, mul/imul (one, two, and three operands), div/idiv, cbw–cqo, btc and `not` with a register destination, shl/shr/sar by imm8, push/pop of 64-bit registers, jmp/call (direct or `rm64`), jcc, ret and `ret imm16`, cmovcc, setcc with an 8-bit destination (`Operation::SetCondition`), and scalar and packed SSE/AVX forms.
  - Everything else becomes `Unknown`, including rol/ror, neg, adc/sbb, bswap, xchg, pushfq/popfq, shifts by `cl`, push imm/mem, memory `not`, lock/xacquire/xrelease prefixes, and FS/GS operands (the `ir/win64.rs` match arms have none of those mnemonics, and FS/GS memory operands are rejected). VM handlers lean heavily on exactly these. After T13-M3 they land only in `ir2` (per master plan C1).
- **Disassembly (`disasm.rs`).** `disassemble_recursive(_bounded)` follows direct calls and jumps and stops at returns and indirect terminators. `DisassemblyLimits::default()` is 100,000 instructions, 200,000 decode attempts, and 50,000 work items. Threaded-VM handlers are therefore not reached from the VM entry; they must be seeded from a handler table or from next-handler terms.
- **Evaluator (`ir/evaluate.rs`).** `MAX_STEPS = 100_000`, `MAX_MEMORY_BYTES = 1 MiB`, `MAX_MEMORY_REGIONS = 64`, call depth 8. `Machine` now also models XMM/YMM/ZMM and mask registers. `index_instructions` requires unique non-overlapping `source.va`, `byte_len` in 1..=15, and at most `analysis::MAX_INSTRUCTION_COUNT` (10,000) instructions.
  - `Machine::run(self, function, max_steps)` is the only public entry point. It runs from `entry_va` to the matching `ret` (RSP and the saved return slot are checked, otherwise `ReturnFrame`). Without a helper model, any call stops with `Unsupported`. An indirect jump runs only through a verified jump-table case or an `IndirectTarget`.
  - There is no mode that stops at an unresolved indirect transfer or at a VA set and returns the state. **So one handler, dispatch to dispatch, cannot be run in the evaluator today**, and neither can a `push reg; ret` dispatch. `Machine::strict()`, `run_to_first_call`, and `run_to_calls` are `pub(super)`. The hook surface that fixes this is T03-P2b's (per master plan C2).
- **SSA (`ir/flow.rs`, `pub(crate)`).** `Layout` and `Ssa` track the 16 GPRs and one flags column (`Definition::{Entry, Write, Phi}`). There is no memory SSA.
- **Deobfuscation passes.** `ir/simplify.rs::opaque_predicates` (`MAX_PROOF_DEPTH = 12`), `ir/simplify/dispatcher.rs::dispatchers` (`MAX_CASES = 32`), and `ir/simplify/mba.rs::mixed_boolean_arithmetic` (10 fixed `MbaRule` identities, `MAX_DEPTH = 8`). Each writes a separate simplified `Function` and cites original `Source`s. There is no pass manager.
- **Symbolic terms exist only in Python.** `aletheia/symexec.py` says in its header that it is not a solver and has no DIV/IDIV or ROL/ROR terms. The Rust engine has no term layer, no SMT backend, and no execution-trace format: `rust/aletheia-core/src/` has no `sym.rs`, `trace.rs`, or `devirt.rs`.
- **Static worker job (`src-tauri/src/static_worker/windows.rs::job`).** AppContainer job with `WALL_LIMIT_MS = 30_000`, a per-process CPU limit (15 s), a process memory limit (512 MiB), and `ActiveProcessLimit = 1`. The worker cannot start a solver child inside its own job. This is the static worker, not the disposable dynamic sandbox of §4.10.
- **iced-x86 1.21.0** (`rust/Cargo.lock`) is MIT (registry `Cargo.toml`, `THIRD_PARTY_NOTICES.md`). `aletheia-core/Cargo.toml` enables `std, decoder, instr_info, gas, intel, nasm, masm`. The registry manifest defines `encoder = []` and `block_encoder = ["encoder"]`; neither is enabled.
- **Test fixtures.** `tests/ir_msvc.rs` (now over 10,000 lines) builds known-source C and MASM fixtures as `/DLL /NOENTRY` (cl from `ALETHEIA_TEST_CL` or vswhere, then ml64 and link) and calls exports through Python `ctypes` (`ALETHEIA_PYTHON`). Hard negatives for VM location exist in `tests/fixtures/`: `ir_loop_switch.asm` (a jump-table switch in a loop with no fetch pointer), `ir_dispatchers.asm` and `ir_table_dispatchers.asm` (state dispatchers), `ir_switch.c`, `ir_nested_switch.c`, `ir_mapped_switch.c`, `ir_strings.asm` and `ir_string_helpers.asm` (byte-fetch loops without indirect dispatch), and `ir_indirect.asm`. `rust/test-support/` holds only `mutations.rs`, available to unit tests as `crate::test_mutations`; neither T17's `msvc.rs` nor any `msvc_fixture.rs` exists.
- **Sibling specs and master-plan rulings (documents, not code).**
  - T09, at `crate::sym` (per master plan D1): terms and `canonical_hash` (T09-M1), `prove_equivalent` (T09-M2), an SMT-LIB2 subprocess with Z3 by default (T09-M3), `enumerate_values` and `resolve_indirect` (T09-M4, per master plan C3), `summarize_region` with `StopSet::DispatchTo` and canonical handler classes (T09-M7), trace slicing and taint (T09-M8). The `sym` `ir2` adapter (T09 decision 10) is T09-M12.
  - T03: `ir::deobf::PassManager::offer_rewrite` (T03-M1, C5), `ir::evaluate::differential::{compare, InputPlan}` (T03-P2a, C6), the single `pub(crate)` evaluator hook surface (T03-P2b, per master plan C2 and D2), `ir::simplify::linear_mba::simplify` (T03-P4), `ir::graph` (T03-M5, C8), a `PassTarget` for `ir2` that names T12's output (T03-M12), and the derived-artifact writer `pe::rewrite::write_derived` with the iced encoder features (T03-M9, on the shared PE writer of C25).
  - T13: `ir2` (`Var::Temp`, multi-op `InsnRecord`, `SourceOrigin::Bytecode { vm_id, offset }`) and `ir2::eval` at T13-M2; integer completion at T13-M3, after which new instruction classes land only in `ir2` (C1). T04-M15 renders `ir2` (the x86-64 `ir2` adapter in T04's `lower.rs`, `cfg.rs`, `vars.rs`, and `eval.rs`).
  - T08: `.altrace` v1 includes the non-critical `STEP` chunk with register and memory deltas (per master plan C9; T08-P1 encodes it, the `ir-emulator` backend writes it, T08-M15 records it by range stepping). `emulate::run_region` (T08-M9) emulates and never executes. Providers: Windows Sandbox, VMware, Hyper-V, manual, and the this-machine provider behind a risk acknowledgment (all T08-M8), VirtualBox (T08 §4), and a QEMU/KVM provider with an analyst-supplied Windows image, which is the built-in sandbox on Linux and macOS hosts (T08-M16). All are planned, none built.
  - T17: owns the VM truth schema (`truth.vm`, per master plan D24 and C29), the shared MSVC helper `rust/test-support/msvc.rs` (T17-P3, per C30 and D21), the corpus oracles `NativeFixtureOracle`, `IrOracle`, and `GuestOracle` built on T12's `Oracle` trait (C6, D20), and the devirtualization scorer (T17-M11).

### Not verified

- Whether `switches` recovers a `JumpTable` for an MSVC `/O2` interpreter switch inside its fetch loop, and whether the current evaluator could then run rung 1a with its bytecode mapped.
- Whether MSVC `/O2` keeps a C interpreter inside the current lifter subset. `neg` is a likely escape (`setcc` now lifts).
- The desktop walkthrough results in `implementation-checklist.md` §5. I read them but did not re-run them.
- Whether Lethe (named in the ROADMAP corpus item) has a virtualization mode.
- Tigress license terms, and whether its direct and indirect dispatch output, which relies on computed `goto` (a GCC extension), builds with MSVC. Behavior of the specialist tools in section 3 comes from public descriptions only.
- Whether T08's `emulate::run_region` will follow computed indirect jumps into image code. The T08-M9 row does not say.

## 3. Gap to best-in-class

| Capability | Ghidra | IDA Pro | Binary Ninja | Specialist tools | Aletheia today |
| --- | --- | --- | --- | --- | --- |
| Find VM entry and dispatcher | Manual | Manual or plugins | Manual or plugins | VMHunt-style trace boundary detection; protector-specific scripts | None |
| Handler semantics | Manual; P-code emulator for experiments | Microcode API plugins | LLIL/MLIL plugins | Triton or Miasm symbolic execution; Syntia/Xyntia synthesis; NoVmp/VTIL pattern lifting for VMProtect 3 | None |
| Lift a known ISA | Hand-written SLEIGH processor module, then full decompiler | Processor module | Architecture plugin lifting to LLIL | VTIL, LLVM-based lifters (Mergen, Titan) | Hard-coded ALVM v1 only |
| Behavior verification | None built in | None built in | None built in | Ad hoc | Fixture interpreter vs IR, 512 inputs plus mutations |
| Per-claim evidence and partial results | Not per claim | Not per claim | Not per claim | Rarely | Yes (project convention) |

No code from these tools is used. Several are copyleft (licenses not verified this session), so they are studied from papers and public documentation only.

Aletheia can be clearly better in four places:
- It can recover VM structure without a description, as one pipeline with evidence links, instead of a script per protector version.
- Every claim is labeled proved, tested, or observed, with counts. Specialist tools print a result with no confidence.
- VM descriptions and handler caches are data that can be reused and shared, and they are checked before every reuse.
- The bytecode listing, handler, and pseudocode views are linked in one project. Ghidra users today maintain a separate SLEIGH module and a separate program for the bytecode.

It is far behind in five places:
1. There is no symbolic layer or solver in Rust, and the Win64 lifter lacks the instruction semantics that handlers use.
2. IR schema 1 cannot hold several operations per source or temporaries (T13's `ir2` will).
3. The evaluator cannot run a code region that ends in a computed jump, so it cannot check a single handler or run a threaded interpreter.
4. There is no trace pipeline.
5. Nothing handles a real protector. Matching VTIL/NoVmp-level coverage of a specific commercial VM is years of targeted work. Ghidra's decompiler is still well ahead on general pseudocode quality, which is T04's gap.

## 4. Design

### 4.1 Pipeline

```
 PE / .alrec (T01) ── disasm + Win64 IR (v1; ir2 after T13-M3) ──┐
                                                                 v
 [locate] VmCandidate: entry, dispatcher, form (switch | threaded | chained)
    v
 [roles]  Roles: vip, vsp?, ctx_base?, keys[], handler_table?   (ranked, with evidence)
    v
 [handlers] seed from table or next-handler terms; per handler: sym::summarize_region
    v       (StopSet::DispatchTo, T09) => Summary          \-> unsummarized list
 [cluster] sym::canonical_hash + I/O fingerprint => SemanticClass (sym::prove_equivalent)
    v
 [decode + vcfg] worklist over (vip, key state): fetch terms evaluated concretely,
    v            successors from sym::enumerate_values(vip') => VirtualCfg of VInsn
 [compose] per virtual block: compose instantiated summaries => BlockSummary
    v      (vstack cells -> values, ctx slots tracked, flags as terms)
 [map + clean] ctx slot -> native register at entry/exit; MBA/flag collapse (T03)
    v          every rewrite offered through ir::deobf::PassManager::offer_rewrite
 [lower] BlockSummary -> ir::Function (schema 1) or ir2::Function (M15) + Provenance -> T04
    v
 [compare] lifted IR vs Oracle: fixture | image emulation (T08, default) | trace (T08)
    v                            (a native recording reaches compare as a trace; opt-in, 4.10)
 [persist] VmDescription v1 + HandlerCache v1 in the project     [optional] emit x64 artifact
```

A trace-assisted path bypasses the static summaries. It takes a T08 trace with `STEP` records (per-instruction register and memory deltas, a `.altrace` v1 chunk per master plan C9) and slices it on bytecode and input dependence (T09 `slice::trace_backward`, `taint::trace`). Each dispatch iteration becomes a concrete handler segment, and those segments feed the same `compose` stage, labeled observed.

### 4.2 Module placement

New module `rust/aletheia-core/src/devirt.rs` with submodules under `src/devirt/`:

| File | Responsibility |
| --- | --- |
| `description.rs` | `VmDescription` schema v1, validation with JSON-pointer diagnostics, and the built-in ALVM v1 description |
| `bytecode.rs` | Table-driven decoder and lifter for described ISAs (fixed or variable length, opcode map, operand fields and transforms, semantics templates) |
| `locate.rs` | Dispatcher and entry candidates |
| `roles.rs` | Role identification |
| `handlers.rs` | Handler discovery from tables or next-handler terms |
| `summary.rs` | `Summary` and `BlockSummary`; composition |
| `cluster.rs` | Semantic classes and template labels |
| `vcfg.rs` | Virtual CFG |
| `lower.rs` | Lowering to `ir::Function`, and to `ir2::Function` from M15 (T12's one `ir2` adapter, per master plan C1), plus `Provenance` |
| `compare.rs` | `Oracle` trait, `OraclePlan`, `BehaviorReport` |
| `cache.rs` | Handler cache |
| `pack.rs`, `pack/{format,review,trust}.rs` | Handler knowledge packs: format, build, import, review flow, trust store (4.13; M18, M19) |
| `trace.rs` | Trace segments (M11) |
| `synth.rs` | Bounded synthesis fallback (M16) |
| `explore.rs` | Concolic path exploration and path merging (M17) |
| `emit_x64.rs` | Re-emission (M14) |

`fixture_vm.rs` stays unchanged. It is the independent oracle for the description-driven lifter, so it must not become a client of `description` and `bytecode` (see 4.11). Handler summarization uses T09's `crate::sym`. T12 contributes flag-bit, rotate, extract, and concat helpers inside `sym` where they are missing and keeps no second term type (per master plan C3).

### 4.3 Core types (sketch)

```rust
pub enum DispatchForm { CentralSwitch, Threaded, Chained }
pub struct Roles { vip: Located, vsp: Option<Located>, ctx_base: Option<Located>,
                   keys: Vec<Located>, table: Option<HandlerTable>, evidence: Vec<ir::Source> }
pub struct Summary {                      // effect of one handler, entry dispatch to next dispatch
    vip_next: TermId, vsp_next: Option<TermId>, key_next: Vec<TermId>,
    stack_reads: Vec<(i64, Width)>, stack_writes: Vec<(i64 /*vsp-relative*/, TermId)>,
    ctx_writes: Vec<(TermId /*slot index*/, TermId)>, other_writes: Vec<(TermId, TermId)>,
    next_handler: TermId, exit: Option<VmExit>, paths: u8, claim: Claim, sources: Vec<ir::Source> }
pub enum Claim { Proved(sym::ProofMethod), Tested { inputs: u32, seed: u64 },
                 Observed { runs: u32, covered_edges: u32, total_edges: u32 } }  // no floats: M9 round-trips
pub struct VInsn { offset: u32, len: u16, handler: u64, class: ClassId, operands: Vec<u64>, key_in: Vec<u64> }
pub struct Provenance { entries: Vec<ProvenanceEntry> } // ir_va range -> (bytecode offset, len, handler_va, class)
pub struct LiftedFunction { ir: ir::Function, provenance: Provenance, vcfg: VirtualCfg,
                            diagnostics: Vec<Diagnostic>, stop_reason: Option<StopReason> }
```

`TermId`, `sym::ProofMethod`, and the pool come from T09; the names follow T09 §4.2 and §4.4. `Claim` maps onto T03's `Validation` (per master plan C4 and D22): `Proved` to `Validation::Proved`, `Tested` to `Validation::Tested`, and `Observed` becomes a `Validation` variant. Template labels (4.5 Cluster) are shown as heuristic, and a `Divergence` counterexample is shown as rejected. T12 adds no label of its own.

### 4.4 Holding devirtualized code in the shared IR

The evaluator and `Layout` key instructions by `source.va`, require `byte_len` of 1–15, and allow one operation per address. A virtual instruction usually lowers to several operations. The plan works in two steps:
- **Schema 1, available now.** Lowering assigns dense synthetic addresses: virtual instruction *i* gets the range `[base_i, base_i + n_i)`, with each operation at `byte_len = 1` so linear fallthrough holds. `Provenance` maps each range back to its bytecode offset and handler. Temporaries are modeled memory cells in a synthetic `TEMP` region, and residual context slots live in a `CTX` region, following the fixture VM's `SLOT_BASE` precedent. `decompiled.source_locations` are translated through `Provenance` before display. A description whose records each lower to one operation (ALVM v1) keeps the identity mapping (va = offset). TEMP cells render as memory until T04-M4 variable recovery removes them; the master plan assumes that route for the M7 metric.
- **`ir2`, at T12-M15.** `lower.rs` gains an `ir2` path after T13-M3 (per master plan C1 and its critical-path note): one `InsnRecord` per virtual instruction with `SourceOrigin::Bytecode { vm_id, offset }`, multi-op bodies, and `Var::Temp` for temporaries. The schema-1 path stays behind a version check. `ir2` output reaches pseudocode through T04-M15's `ir2` renderer.

### 4.5 Stage algorithms (brief)

- **Locate.** Score indirect transfers (`jmp reg`, `jmp [base+idx*8]`, `push reg; ret`, and computed jumps at handler tails) that have high fan-out or reach many distinct code addresses. Require a fetch, a load through a register R, and an advance of R by a constant or operand size on every path back to the transfer. Add context-save evidence at the entry: a run of pushes of most GPRs, or flags saved. Functions that T05 identifies as library code (C24) are demoted, not dropped. Legitimate interpreters (a byte tokenizer with `switch (*p++)`) are real candidates; they are reported as "interpreter candidate", never as protection. A candidate inside a script runtime (Lua, AutoIt, and similar) is handed to T19 (Managed, Script & Embedded Code), which owns script-layer decoding; T12 reports it and does not decode the script bytecode.
- **Roles.** VIP is the advancing fetch base. VSP is the base register of the handler memory accesses whose updates are ±2/4/8 and balance across push-like and pop-like handlers. The context base is the base whose displacement comes from a fetched operand. Keys are registers updated from fetched bytes and used to transform later fetches. Each role carries ranked candidates. When the top two candidates are close, the result is `AmbiguousRole`.
- **Handlers.** Seed handler VAs from the table read through the image (bounds-checked) or from `next_handler` terms, because recursive disassembly stops at the dispatch. Disassemble and lift each seed, then call `sym::summarize_region` with `StopSet::DispatchTo` and role-named inputs (`vip`, `vsp`, `vm_ctx`, per T09 §4.8). Bytecode is a read-only region that becomes concrete once the VIP is known. Unroll at most 8 paths and at most 2,048 native instructions. If a loop or an `Unknown` operation blocks the summary, the handler is reported as unsummarized with the exact instruction. Handlers that use instructions only `ir2` lifts (rotates, `bswap`, `pushfq`, `neg`) are lifted through T13's `ir2` lifter and summarized through T09's `sym` `ir2` adapter (M10).
- **Cluster.** Group summaries by `canonical_hash`, then by outputs on 64 random states. `sym::prove_equivalent` confirms each class at the strongest tier available. Templates (`vadd`, `vnor`, `vnand`, `vshl`, `vpush_ctx`, `vpop_ctx`, `vload`, `vstore`, `vjmp`, `vjcc`, `vexit`, `vcall_native`) supply labels only. Lifting always uses the summary itself.
- **Decode and vCFG.** Bytecode is never decoded by a decoder written per protector. Each step evaluates the dispatcher fetch terms and the handler's operand-fetch and key-update terms concretely. The opcode map is read from the image's handler table through the transform term. Virtual branch successors come from `sym::enumerate_values(vip_next, k = 4)` (T09-M4) over the composed block summary; without a solver, condition bits are enumerated when `vip_next` reduces to an `ite`. A key state that differs at a join splits the state; past the budget it produces `KeyStateConflict`.
- **Compose and clean.**
  - Composing summaries inside a virtual block turns vstack traffic into values, because VSP offsets are concrete per block. Only live-out cells remain.
  - Context slots map to native registers by summarizing the VM entry (push order, then `vpop_ctx` order) and the VM exit, which is the inverse. A VM exit that calls native code and re-enters (rung 1h) is lowered as a native call between two virtual regions; its target is named through T02's `ResolutionSet` (C22), falling back to `pe::resolve_import_slots` until T02-M1.
  - NOR/NAND flag logic and `pushfq`-masked flag bits collapse through T03's `linear_mba::simplify` and flag terms.
  - Every rewrite is offered through `ir::deobf::PassManager::offer_rewrite` (T03, C5). A rewrite that fails validation is rejected and reported. Cleanup that needs block duplication uses T03's `ir::graph` once T03-M5 lands (C8).

### 4.6 Public seams

- **T14 (CLI, Python, agents) and T15 (desktop VM panel)** call:
  - `devirt::locate(instructions: &[disasm::Instruction], functions: &[ir::Function], limits, cancel) -> LocateReport`, plus an adapter over `DisasmView`.
  - `devirt::recover(image: &dyn ImageView, candidate: &VmCandidate, budgets: &Budgets, cache: Option<&HandlerCache>, cancel) -> Recovery`. `ImageView` is a new, small read-only trait (bounded reads by VA and mapped ranges). It is implemented over `image::Image::file_span_at` via `AnalysisSnapshot`, over `recovered::Snapshot`, and later over T13's `program::MemoryMap`.
  - T15 draws the vCFG with core `graph_drawing` (C32).
- **Users who supply a known ISA** call `devirt::lift_with_description(bytes: &[u8], desc: &VmDescription, entry: u32, budgets, cancel) -> LiftedFunction`. This is the Aletheia equivalent of writing a SLEIGH module, but as data.
- **T08 and T17** use `devirt::compare(lifted: &LiftedFunction, oracle: &mut dyn Oracle, plan: &OraclePlan, budgets) -> BehaviorReport`. T12 owns the `Oracle` trait (per master plan C6 and D20). T12's oracles are `FixtureOracle`, `ImageOracle` (wrapping T08's `emulate::run_region`), and `TraceOracle`. T17 implements `NativeFixtureOracle`, `IrOracle`, and `GuestOracle` on the same trait for the corpus and adds no third trait. When both sides are IR, `compare` delegates the run to T03's `ir::evaluate::differential::compare`; `OraclePlan` covers the oracle-specific inputs now and adopts T03's `InputPlan` when it lands. A native comparison for an analyst's sample is a `TraceOracle` over a native T08 recording (4.10), not a separate oracle.
- **T10 and T11** read `VmDescription::fingerprint()` and the handler-class hashes as VM-build features for variant triage and intel sharing. These contain no sample bytes beyond the handler hashes.
- **T14** distributes knowledge packs as a registry pack kind (T14-M20, a request from T12) and adds the `pack` subcommand arm to the CLI router (C27) for T12-M19's flow. T12 owns `devirt::pack::{build, import, review, verify}`; T14 owns the transport.
- **T19** owns managed-code (IL) virtualizers and script runtimes (decision 7, 4.5 Locate). It may reuse the description format; T12 adds no IL path.
- **CLI (per master plan C27).** `aletheia analyze --devirt [--vm-description FILE]` adds the optional `Report.devirt: Option<devirt::Report>` (shared file `cli/report.rs`). Later milestones add keys inside `Report.devirt`, not new top-level fields. Each wiring change adds one flag, lands alone, and is agreed with Codex first (master plan Operating constraints). The existing `fixture_vm` key and the `.alvm` refusals stay unchanged.

### 4.7 Schemas and versioning

- **`VmDescription`** has `"format": "aletheia.vm-description"` and `"version": 1`, and uses `deny_unknown_fields`.
  - Sections: `isa` (record framing, opcode extraction, operand fields and transforms, key schedule, and per-opcode `semantics`), `state` (roles, register and slot binding, widths), `dispatch` (form, table VA, entry width, transform), `handlers[]` (VA, SHA-256 of normalized bytes, class, summary), `origin` (sample SHA-256, image base, Aletheia version, `builtin | static | trace | mixed`), and `validation` (claim per handler).
  - `semantics` has two forms. A `template` is a short list of IR-shaped operations over operand fields (used by hand-written and built-in descriptions such as ALVM v1, before T09 lands). A `summary` is a T09 term DAG (used by derived descriptions). A description may not mix forms within one opcode.
  - Terms are serialized as a hash-consed DAG of node ids (T09 DAG JSON), never as nested JSON. Opcode maps and handler lists are arrays checked for duplicates, never JSON objects, because `serde_json` keeps the last duplicate key silently.
  - Validation parses to `serde_json::Value` under the size cap, walks it with a path stack to produce `DescriptionError { pointer: "/isa/opcodes/3/operands/1", reason }`, then converts to typed structs. No new crate is needed.
  - Serialization is canonical (struct field order, sorted arrays, hex strings for constants), so a description round-trips byte for byte.
- **`HandlerCache`** is JSON Lines with `version: 1`. The key is the SHA-256 of the normalized handler bytes (RIP-relative displacements and relocated immediates masked), the role binding, the lifter version, and T09's semantics and rewrite versions. An entry is reused only after a fresh check: re-summarize and compare `canonical_hash`, or, once T03-P2b's stop set exists (C2), run the native handler in the evaluator on 16 random states.
- **Rung truth** is emitted in the fields of T17's `truth.vm` section (entry, dispatcher, roles, handler classes, bytecode listing), not as a second schema (per master plan D24 and C29). T17-M11 imports and validates it.
- Descriptions, caches, and truth are JSON, so no new 4-byte sniffed prefix is needed (C10).
- **Version handling.** An unknown major version is refused. A newer minor version is read when its added fields are absent.

### 4.8 Budgets (defaults; hard caps in parentheses)

| Stage | Limits |
| --- | --- |
| Locate | Existing `DisassemblyLimits`; 16 candidates (64) |
| Handlers | 1,024 handlers (4,096); 2,048 instructions per path; 8 paths; 4,096 term nodes per output (16,384); SMT 200 ms per query, 20 s total (inside T09's caps) |
| vCFG | 8,192 virtual instructions (32,768); 4 key states per VIP; 256 successor queries |
| Lowering | `MAX_INSTRUCTION_COUNT` = 10,000 IR instructions (evaluator cap) |
| Compare | 256 inputs (4,096); `evaluate::MAX_STEPS`; 1 MiB modeled memory. Native recordings: T08 `JobSpec` wall clock and trace reader limits |
| Description | 4 MiB; 65,536 opcode-map entries; JSON depth 64 |
| Cache | 64 MiB; 65,536 entries |
| Synthesis (M16) | 64 sampled inputs by default (1,024); expression size 12 nodes (24); 2 s per target, 60 s per function; SMT inside T09's caps |
| Exploration (M17) | 64 paths (1,024); 10 re-traces per virtual branch (32); 300 s wall clock per function; each re-trace inside T08's job limits |
| Pack (M18, M19) | 64 MiB and 65,536 entries per pack (same as the cache); 16 packs imported at once; 8 revisions kept per pack id; provenance text 2 KiB per entry; trust store 256 keys |

The desktop runs one stage per worker job, to stay inside the 30 s / 512 MiB job, and resumes from saved stage results. Saved stage results, descriptions, and caches live in T13's analysis database (C15), which lands at T13-M9, well before T12-M9 (decision 9). The CLI can raise defaults up to the hard caps.

### 4.9 Diagnostics and partial results

`devirt::Diagnostic` is tagged like `fixture_vm::Diagnostic` (`#[serde(tag = "kind", rename_all = "snake_case")]`). Its variants:

- `NoCandidate`, `AmbiguousRole{role, candidates}`
- `UnsummarizedHandler{va, at, reason}`, `UnresolvedDispatch{va}`
- `UnknownOpcode{vip, opcode}`, `UnresolvedVirtualEdge{vip, reason}`, `KeyStateConflict{vip}`
- `SelfModifyingBytecode{vip, writer}`, `NestedVm{vip, inner_entry}`, `VmExitUnmapped{vip, slot}`, `UnbalancedVStack{vip, delta}`
- `RewriteRejected{pass, at}`, `CacheEntryInvalid{key}`, `DescriptionInvalid{pointer, reason}`
- `BudgetExhausted{stage, limit}`, `OracleUnavailable{oracle, reason}` (no provider configured, risk confirmation not given, recording without `STEP` records)
- `Divergence{input, first_vinsn: Option<u32>, expected, actual}`. `first_vinsn` is `None` until T03-P2b's step observer exists (M8).
- `SynthesisFailed{target, reason}` (M16), `UnflippedBranch{vip, reason}` where `reason` is `no_solver`, `solver_unknown`, `infeasible`, or `budget` (M17), and `BytecodeDependsOnInput{vip}` (M17).

The lifter always emits whatever was recovered. An unknown virtual instruction lowers to `Operation::Unknown` at its synthetic address, exactly as the fixture VM does today, and the CFG stops there.

### 4.10 Hostile input and execution

- **Attacker-controlled data.** Bytecode, handler tables, transform terms, descriptions, and caches are all treated as attacker-controlled.
  - Every image read goes through `ImageView` and is bounds-checked against mapped ranges.
  - Every walk carries a step, depth, and node budget, and is iterative.
  - Hash-consing plus node caps stops MBA-driven term blowup.
- **Execution (owner decisions 1 and 2, master plan Operating constraints).** Static recovery executes nothing. Comparison uses IR emulation by default: `FixtureOracle`, `ImageOracle` over T08-M9, and `TraceOracle` over T08's IR-emulator backend. Running sample code natively (the original interpreter for M8, a trace recording for M11, the re-emitted artifact for M14) is an analyst opt-in: off by default, labeled "not recommended". It produces a T08 recording of the VM entry and exit (range step tracing, T08-M15), which `TraceOracle` replays through the lifted IR, so results are labeled observed on N runs. The report names the oracle and where it ran. Places to run, in the order offered:
  1. The built-in disposable sandbox, the one-click default: T08-M8's Windows Sandbox provider on Windows. Other hosts use T08-M16's QEMU/KVM provider with an analyst-supplied Windows image.
  2. The analyst's own VM (VMware, Hyper-V, VirtualBox) with snapshot revert (T08 providers).
  3. This machine, through T08's `dynamic::win` engine (T08-M3), only with a flag or confirmation that names the risk ("runs sample code on this machine"). It is never selected implicitly. The desktop's host-side Dynamic pane is this option and stays (master plan S2).
- **What is refused.** Only hard blockers: writing to the original sample file (rewrites are new linked artifacts), sending anything off the machine without an explicit analyst action, and executing binaries that carry a third-party runtime stub in hosted CI for this repository.
- **Fixtures (owner decision 3, master plan S1).** Rung 1a–1h DLLs and plain twins are Tier A: built in the same run from in-repo source as `/DLL /NOENTRY`, importing only allowlisted Microsoft runtime DLLs, with no TLS, and called natively as `ir_msvc.rs` does. Tigress outputs (M12) and commercial-protector outputs (M13) are Tier B: compared by IR emulation; a developer may call them natively on a host only with an explicit opt-in flag that prints a warning (named in T17's test support, C30). Default local runs and hosted CI skip them and record the skip.
- **Solver isolation.** The solver is T09's separate SMT-LIB2 process with per-query limits, used only when configured. The desktop static worker's job allows one active process (`ActiveProcessLimit = 1`), so the desktop gets SMT through a broker-side solver in its own job after T14-M13 and T15-M3 (per master plan A12 and C28). Until then the desktop runs with no solver and labels results "tested".
- **Descriptions and caches are data.** They contain no executable code. Imported ones are validated, size-capped, and re-checked before use. Sharing one with another party is an explicit analyst action (T11 exchange bundles, or a knowledge pack through T14's registry, 4.13); nothing is sent automatically.
- **When emulation is defeated.** Trace-assisted lifting (M11) and path exploration (M17) use IR emulation first. If the sample defeats it, they call T08's `escalate::run` with a goal of "N dispatch iterations with `STEP` records" (T08-M21; a soft consumer, nothing here waits on it). The ladder moves to the sandbox, then the analyst's VM, never to this machine without the acknowledgment above. A trace from the experimental `hv` layer carries no `STEP` records, so it cannot feed `taint::trace`; the ladder then repeats the run debugger-observed and says so.
- **Nesting.** Nested VM recovery is capped at depth 2.
- **Re-emission.** It writes a new artifact through T03-M9's writer (on the shared PE writer, C25), recorded as an `aletheia.lineage/1` node through `Method::External` (C12) and linked by SHA-256. It never modifies the sample. Running the artifact natively is the opt-in above.

### 4.11 Rejected alternatives

- **Per-protector devirtualizers, in the style of NoVmp and VTIL for VMProtect 3.** They break with each protector release and cannot meet the "no built-in description" acceptance. Protector-specific knowledge can still enter as a `VmDescription`.
- **LLVM-based lifting, in the style of Mergen and Titan.** LLVM's license (Apache-2.0 WITH LLVM-exception) is permissive. It was rejected because its optimizer discards per-value provenance, which breaks the evidence convention, and it adds a very large native build on Windows.
- **Trace-only recovery as the primary path.** It covers executed paths only. It is kept as the M11 fallback.
- **Rewriting `fixture_vm.rs` onto the description engine.** It would remove the only independent oracle for the description lifter and touch a verified prototype that the CLI and desktop tests pin. It stays as is.

### 4.12 Partial evaluation: the protector-agnostic route

A virtualized function is an interpreter running fixed bytecode. Recovering the original is partial evaluation of that interpreter with respect to that bytecode: everything that depends only on the bytecode, the keys, and the VM's own bookkeeping (VIP, VSP, context slots) is interpretation overhead and is computed away, and what remains depends on the function's real inputs and is the original's behavior. This needs no knowledge of the protector. Knowing the VM's structure (dispatcher, handler table, 4.5) is an accelerator: it decodes all bytecode statically, including paths no input has taken. The structure-free route below is the fallback when the structure is unknown or roles come back ambiguous. Both routes end in the same `compose`, `lower`, and `compare` stages.

| Step | What it does | Delivered by |
| --- | --- | --- |
| 1. Trace | Trace the protected function in the sandbox, the IR emulator, a VM, or the hypervisor | T12-M11, on T08's `.altrace` traces (T08-M1, M9; native recordings by the 4.10 opt-in, T08-M8, M15) |
| 2. Taint | Taint from the function's real inputs. Instructions that depend only on bytecode, keys, and VM bookkeeping fold away | T12-M11, on T09-M8 (`taint::trace`, trace slicing). The static counterpart is T12-M5 and M7, where vstack traffic becomes values |
| 3. Lift and simplify | Lift the input-dependent remainder and simplify it with the shared passes | T12-M7 (composition, flag collapse, `PassManager`), then T12-M6 and M15 for lowering. Fragments the simplifier cannot reduce go to T12-M16 |
| 4. All paths | Solve for inputs that take the other side of each input-dependent virtual branch, re-trace, and merge the paths into one CFG | Not covered before M16 and M17. M11 reports "executed paths only". M6 builds a vCFG, but statically from handler summaries and a known structure. T12-M17 delivers the flip, re-trace, and merge loop on T09-M9 |
| 5. Check | Compare the result with the original on generated inputs, or with the solver | T12-M8 (`compare`, `OraclePlan`, `BehaviorReport`), with `prove_equivalent` (T09-M2) for classes in M5 and for synthesized expressions in M16 |

M16 and M17 add no new stage. M16 plugs into step 3 through `offer_rewrite`, so a synthesized expression is accepted only as a validated rewrite. M17 wraps steps 1, 2, and 4 in a budgeted loop and reports its coverage.

### 4.13 Handler knowledge packs (`devirt/pack.rs`; M18, M19)

T12-M9 already stores a description and a handler cache per project. A knowledge pack turns that into
something an analyst can hand to another analyst, and keeps the checks that make handing it over safe. Owner
decision 2026-11-27: a shared, updatable, per-protector knowledge base.

- **Format** `aletheia.handler-pack`, version 1, canonical JSON (the same canonical rules as 4.7). Header:
  `protector { id, name }`, `protector_version` (free text the author asserts, such as the demo build
  and version tested), `build_hint` (optional text), `revision` (monotonic u32), `supersedes` (digests),
  `created` (UTC date), `tool_version`. Entries: the cache key (normalized handler SHA-256, role binding, lifter
  version, T09 semantics and rewrite versions), the semantic class, the `summary` as a T09 DAG, the
  `claim`, and `provenance { source_class, source_ref, sample_sha256 }`. `source_class` has exactly two
  allowed values: `own_known_source` (the analyst built the program from source they hold and
  `source_ref` is the source-manifest hash) and `public_research` (`source_ref` is a citation: a URL, DOI, or
  paper id). Anything else is rejected.
- **Content addressing.** The pack's id is the SHA-256 of its canonical bytes. A pack never changes; a new
  revision is a new pack that lists the old digest in `supersedes`.
- **Keyed by protector and version, matched by content.** The protector and version are labels for
  selecting and reporting. A handler matches only by its normalized-bytes hash, so a pack for one build
  does not apply to another build unless the same handler bytes occur there. The report says which pack
  and which entries hit. There is no fuzzy matching.
- **A hit is a hint, never a result.** Pack entries enter as a read-only layer under the handler cache and
  are re-checked on every use exactly like cache hits (4.7): re-summarize and compare `canonical_hash`, or run the
  handler in the evaluator on 16 random states once C2's stop set exists. A failed check is
  `CacheEntryInvalid`, the entry is re-summarized, and the pack entry is reported as stale.
- **Import** (M18) verifies the digest, the schema, the caps, and provenance completeness before
  anything is added. A digest mismatch imports nothing. **Signatures** (M19) are ed25519 over the digest,
  verified with T11-M13's primitive against a local trust store of publisher keys; a key enters the
  store only by an explicit analyst action that shows its fingerprint. Outcomes: `signed (trusted key)`,
  `signed (key not trusted)`, `unsigned`, `bad signature`. A bad signature is refused. The other two import only
  after a confirmation that says the source is unverified; entries are re-checked on use either way.
- **Review and contribution flow** (M19): `draft`, `proposed`, `reviewed`, `accepted` or `rejected`.
  A contribution is a pack that supersedes the current revision. `review` produces a report with the
  schema and digest checks, the provenance check, a diff of added, changed, and removed entry keys (every changed entry
  re-checked in the evaluator or by re-summarizing), and the reviewer's decision. Accepting a revision
  appends a changelog entry and signs it. Review checks that the provenance fields are present and well
  formed. It cannot prove that a claimed `source_ref` is true, and the report says "attested, not verified".
- **Build.** `pack::build` takes a description and cache from a recovery on one of the analyst's own
  programs and requires either `--own-manifest FILE` (a list of source-hash entries the analyst supplies; the description's
  `origin.sample_sha256` must be listed) or `--public-ref CITATION`. Without either, it refuses.
  A pack made from a commercial protector's output on someone else's program is not a valid input and
  is not accepted into any shared pack.
- **Distribution.** Local files and T11 exchange bundles work with no further change. The registry
  distribution is a data-only pack kind in T14's registry (T14-M20), inert until enabled, with the T16 index
  revision agreed first (as for A34). Nothing is bundled with the product. Master plan L5 ("never ship
  built-in descriptions for commercial protectors") still holds: a pack is installed by an analyst and
  comes from analysts and public research, not from Aletheia's releases.
- **Maintenance, stated plainly.** Protectors change their handlers with each release. A pack is a
  record of what was seen in the builds it came from. Entries go stale, and some protectors randomize
  handlers per build so a pack will hit little or nothing. Keeping a shared pack useful needs people to
  rebuild and review it as new versions appear. The plan schedules the mechanism, not the maintenance.
  `docs/limits.md` repeats this, and a pack's hit rate on the analyst's sample is always shown.

## 5. Milestones

Each milestone also updates `docs/native-analysis.md` and `docs/limits.md` for what it ships. "Native" in an acceptance check means a Tier A fixture called in the test (S1) unless it says otherwise.

| Id | Deliverable | Acceptance check | Depends on | Size |
| --- | --- | --- | --- | --- |
| T12-M1 | `VmDescription` v1, table-driven decoder and lifter with `Provenance`, built-in ALVM v1 description, `lift_with_description`, and the `analyze --devirt --vm-description FILE` wiring with the optional `Report.devirt` field (per master plan C27; lands alone after checking with Codex) | The four `fixture_vm` unit tests, `tests/cli.rs`, and the desktop `static_worker.rs` fixture test pass with `fixture_vm.rs` unchanged. `reference_fixture()` lifted through the built-in description gives the same `ir::Function` as `Program::analyze`. A variant made by re-encoding `reference_fixture()` with a test-side permuted opcode table and 2-byte register-only records, lifted only through its description, matches `Program::run` on the original for the 512 inputs of the existing test, and 1,536 byte mutations of the variant never panic. At least 200 structured invalid descriptions across at least 8 classes (missing field, unknown field, wrong type, out-of-range width, duplicate opcode, overlapping operand fields, size cap, depth cap) are each rejected with the expected JSON pointer, and 1,024 random byte mutations of the JSON never panic | P1, P2 | M |
| T12-M2 | Ladder rung 1 native fixtures (Tier A): 1a central-switch register VM (C, MSVC `/O2`), 1b threaded stack VM (MASM, handler table), 1c rolling-key operands. Each ships a generated truth file in `truth.vm` shape and a known-source plain twin. `devirt::compare` with `FixtureOracle` | `tests/devirt_msvc.rs` builds the DLLs and checks interpreted against plain exports through `ctypes` on 256 inputs each. Every interpreter function and every handler (VAs from the `/MAP` file) lifts through `AnalysisSnapshot::lift_ir` with zero `Operation::Unknown`. Truth files deserialize with `deny_unknown_fields` into T17's truth types if T17-P2 has landed, otherwise into a test-side struct with the `truth.vm` fields, and their handler VAs fall inside the mapped `.text`. `compare` reproduces the fixture_vm 512-input result | P2, P3, P5; T17-P2 truth types (soft, per master plan D24) | M |
| T12-M3 | `devirt::locate`, with report key `devirt.candidates` inside `Report.devirt` | The top-ranked candidate's dispatcher VA, entry VA, and form equal the truth for 1a–1c. Zero candidates for every export of the DLLs built from `ir_loop_switch.asm`, `ir_dispatchers.asm`, `ir_table_dispatchers.asm`, `ir_switch.c`, `ir_nested_switch.c`, `ir_mapped_switch.c`, `ir_strings.asm`, `ir_string_helpers.asm`, and `ir_indirect.asm` | P4, M2 | M |
| T12-M4 | Roles and handler enumeration, with ranked evidence | VIP, VSP, context base, and key registers equal the truth wherever the truth defines them, for 1a–1c, and the enumerated handler VA set equals the truth set. A new 1b variant with a second pointer advanced in lockstep yields `AmbiguousRole` naming both registers | M3, T13 (current lifter subset suffices for rung 1) | M |
| T12-M5 | Handler summaries and clustering, on T09's `summarize_region` | Every rung-1 handler is summarized. Each summary, evaluated with T09's term evaluator on 64 seeded random VM states, equals a Rust reference for its truth class. Classes equal the truth classes, the duplicated 1b handlers share one class, and `prove_equivalent` gives each class at least `Tested{64}`. A cross-check that runs each native handler in the evaluator is added once T03-P2b's stop set exists (per master plan C2, D2) | M4, T09-M1, T09-M7; T03-P2b for the cross-check only | L |
| T12-M6 | Derived decoding, vCFG, and the first lift with no description: pseudocode linked to bytecode offsets | The decoded stream (offset, length, class, operands) and vCFG edges equal the truth listing for 1a–1c. Lifted IR run with `Machine::run` matches the plain export via `ctypes` on 256 inputs. `Recovery.description.origin` is `static` and no description file was supplied. 512 byte mutations of the bytecode and handler table in an in-memory copy of the image finish within budget without panic and yield typed diagnostics | M5, T09-M4 (`enumerate_values`, per master plan C3) | L |
| T12-M7 | Block composition, context-to-register mapping, flag collapse, under translation validation | 1b and 1c pseudocode has no vstack, CTX, or TEMP memory accesses and reads the Win64 argument registers by name. Rendered statement lines (lines with a source location) are at most 2× the plain build's. A seeded faulty rewrite is rejected by the pass manager with a counterexample | M6, T03-M1 (pass manager), T03-P4 (`linear_mba`), T04-M4 (variables; the route the master plan assumes for schema-1 lowering. The `ir2` route renders through T04-M15 and is exercised by M15) | L |
| T12-M8 | `ImageOracle`: compare against the original interpreter by IR emulation (the default). Native comparison as an opt-in `TraceOracle` over a T08 recording (4.10) | 256 agreeing inputs for 1a–1c against the emulated DLL interpreter. A summary corrupted in the test (one flipped operator) reports the first diverging input and, with T03-P2b's step observer, the first diverging virtual instruction. The 1a–1c interpreter exports called natively on the same 256 inputs agree with `ImageOracle`. A guest-gated run in the built-in sandbox records 1a and agrees, or reports a skip where no provider is configured. Asking for a run on this machine without the risk-naming flag stops and names the flag; with no provider configured, the report keeps the emulation result and records `OracleUnavailable` | M6, T08-M9 (`run_region` following computed jumps into lifted image code), T03-P2b (step observer, per master plan C2); native opt-in only: T08-M8 (providers), T08-M15 (range step tracing) | M |
| T12-M9 | Description export and import, plus the handler cache, stored in T13's database (decision 9). This is the single-analyst layer; sharing across analysts, with versions, provenance, and verification, is M18 and M19 | A second build with the same VM seed and new bytecode recovers with zero new summaries, and every cache hit is re-checked. Two virtualized functions in one DLL share one description. A tampered cache entry is detected and re-summarized. 1,024 byte mutations of a cache file never panic. Description JSON round-trips byte for byte | M6, T13-M9 | M |
| T12-M10 | Rungs 1d–1h: 1d per-build random opcode maps; 1e junk and MBA handlers using rol/ror/bswap/pushfq; 1f handler chaining; 1g nested VM (depth 2); 1h VM exit to a native call and re-entry | M6 and M7 acceptance on each rung with 3 build seeds. 1e handlers lift through T13's `ir2` lifter and summarize through T09's `sym` `ir2` adapter. 1g recovers both levels or reports `NestedVm` with the inner entry. 1h lowers the native call as a `Call` with its arguments mapped from context slots and its target named through T02's resolver (C22) | M7, M15, T13-M3 (rol/ror/bswap/pushfq/neg exist only in `ir2`, per master plan C1), T09-M12 (`sym` `ir2` adapter), T03-M12 (pass manager on `ir2`) | L |
| T12-M11 | Trace-assisted lifting | On 1f with static summaries disabled, 8 traces from T08's IR-emulator backend are sliced and lifted. The report says "executed paths only" with edge coverage, agrees with the plain export on those inputs, and lists the untouched edges. One documented run in the built-in sandbox repeats it (manual) | M6, T08-M1 (`.altrace` v1 with `STEP`, per master plan C9), T08-M9, T09-M8 (trace slicing) | L |
| T12-M12 | Tigress Virtualize rung: switch, direct, and indirect dispatch; operand encoding; nested configurations, on known-source programs (only if the owner accepts master plan L4) | A per-configuration metrics table (roles, handlers, vCFG recall, agreement on 256 inputs by IR emulation) is published in docs, with every failure diagnosed. Tigress outputs are Tier B: native calls only behind the developer opt-in flag, otherwise skipped with the skip recorded. Build tool for computed-goto output: clang-cl or MinGW-w64, local only. Sources, scripts, and hashes are committed, never outputs | M10, T17-M4 and T17-M11 (scorers), master plan L4 | L |
| T12-M13 | Rung for protectors applied to the analyst's own known-source programs: a local-only harness that outputs metrics only. Target ladder, in the order they become available: the purpose-built rungs 1a–1h (Tier A); Lethe, the owner's own protector, if its selected-function virtualization is used (its Daedalus VM; T17-M34); the Tigress rung (M12, the academic virtualizer, kept); then commercial protectors, of which the VMProtect Demo installed on the development machine is the first available locally (T17-M35) | Runs end to end on a locally supplied protected and plain pair with a source-hash manifest, comparing by IR emulation; native runs follow 4.10. Without a plain twin it still runs recovery, computes no metrics, and says why. Commits nothing binary. Published metrics follow master plan L5 and the licence check of owner decision 2026-11-26 (T17 section 4.15). A claim about VMProtect names the demo build and version tested, its recorded SHA-256, and covers no other build; it is never worded as a claim about VMProtect in general. Until T17-M35's first fixture records what the demo does to a program, the demo's behavior is not verified | M12, T17-M11; T17-M34 and T17-M35 (soft: they supply the local pairs) | M |
| T12-M14 | Optional x64 re-emission as a new linked PE artifact | Re-emitted 1a–1c functions agree with the plain exports on 256 inputs in the IR emulator (the default check). The 1a–1c artifacts derive in the same run from Tier A fixtures and keep `/NOENTRY`, the import list, and no TLS, so the test also calls them natively on the same inputs (S1). Native runs of any other re-emitted artifact are the opt-in of 4.10 (sandbox by default, the analyst's VM, or this machine with the risk-naming confirmation). The original's SHA-256 is unchanged, and the artifact is a lineage node (C12) | M8, T03-M9 (writer and the iced `encoder`/`block_encoder` features, enabled once there, per master plan C25) | L |
| T12-M15 | `ir2` lowering adapter (T12's one `ir2` port, per master plan C1): `lower.rs` emits `ir2::Function` with one `InsnRecord` per virtual instruction, `SourceOrigin::Bytecode { vm_id, offset }`, multi-op bodies, and `Var::Temp` for temporaries, beside schema 1 | For 1a–1c, the `ir2` lowering run in `ir2::eval` agrees with the schema-1 lowering run in `Machine::run` and with the plain export on 256 inputs. Every `InsnRecord` origin equals its `Provenance` entry, no TEMP memory region remains, and T13's `ir2` validator accepts every lowered function. Schema-1 output and tests are unchanged. This output is what T03-M12 feeds through the pass manager | M6, T13-M2 (`ir2` model and `ir2::eval`), T13-M3 (v1 freeze) | M |
| T12-M16 | Bounded synthesis fallback for handlers or trace fragments the simplifier cannot reduce (`devirt/synth.rs`). It samples input/output behavior of the fragment through the IR interpreter (`Machine::run`, or `ir2::eval` once M15 exists), enumerates candidate expressions over a bounded bit-vector grammar (and, or, xor, not, neg, add, sub, shifts and rotates by constants, constants drawn from the samples) up to the size bound, and offers the smallest candidate through `PassManager::offer_rewrite`. It is accepted when `sym::prove_equivalent` proves it; without a solver it is labeled "tested on N inputs" with the seed, never proved. It has per-target and per-function budgets, a `SynthesisFailed` report (samples taken, grammar size, candidates tried, stop reason), and no output beyond the grammar | Benign Tier A fixtures with known source: handlers (C, MSVC `/O2`) that compute x+y as `(x ^ y) + 2 * (x & y)`, x^y as `(x \| y) - (x & y)`, and a rotate-by-constant spelled with shifts and or, each built from known MBA identities (T03's `MbaRule` set). A test-side reference lists the expected expression. For each: synthesis returns an expression equal to the expected one up to commutativity, proved `Exhaustive` at 8 bits and, with Z3 configured, `Smt` at 64 bits, otherwise `Tested{N}` at 64. A planted wrong candidate is refused with a counterexample. A target outside the grammar (a 64-entry table lookup) yields `SynthesisFailed` and is never guessed. The same seed gives the same result. Exceeding the node, time, or sample budget stops with `BudgetExhausted{stage:"synth"}` and the original fragment is kept | M5, T09-M1 (term evaluator), T09-M2 (`prove_equivalent`), T03-M1 (`offer_rewrite`); T09-M3 (solver tier, soft); T17-P3 (MSVC fixture helper); T17-M11 (fixture truth, soft) | M |
| T12-M17 | Concolic path exploration at input-dependent virtual branches, with path merging into one vCFG (`devirt/explore.rs`). It traces from a seed input (M11), identifies virtual branches that depend on the function's input (T09-M8 taint), solves for an input that takes the other side (T09-M9), re-traces by emulation (T08-M9), and merges the segments by (VIP, key state) into a `VirtualCfg`. It detects loops when a virtual instruction pointer is revisited with an equal or subsumed state, and stops unrolling there. The report states coverage: paths found, branches flipped, and every branch whose other side was not reached with its reason (`UnflippedBranch`). Bytecode whose decryption depends on input is reported as `BytecodeDependsOnInput` and not specialized. The report never says "complete" | On Tier A known-source fixtures: (a) a 1b-style VM with three input-dependent virtual branches and 6 reachable paths, seeded with one input. Exploration with a solver finds all 6, the merged vCFG edges equal the truth listing, and the lifted IR agrees with the plain export on 256 inputs that include every path. (b) A bytecode loop with an input-dependent bound: the revisited VIP is detected, the loop is a back edge, and the path count stays under budget. (c) A branch guarded by an opaque predicate (known infeasible side): with a solver the other side is `infeasible`, without one it is `no_solver`, and the other side is never added silently. (d) A VM with 10 independent branches under a 64-path budget stops with `BudgetExhausted`, lists the unflipped branches, and still lowers what it found. (e) A bytecode that is decrypted with a key read from the function's argument: `BytecodeDependsOnInput`, no path merging across keys. Every run is by IR emulation (4.10); no native run is needed | M6, M11, T09-M9 (concolic flip), T09-M4a (`enumerate_values`), T08-M9 (re-trace by emulation); T09-M3 (solver tier, soft; without it all unflipped branches report `no_solver`); T17-M11 (scorer, soft) | L |
| T12-M18 | Handler knowledge pack v1 (4.13): `aletheia.handler-pack` format, `pack::build` from a description and cache with required own-program manifest or public citation, content-addressed digest and revisions, `pack::import` with digest, schema, cap, and provenance checks, and the read-only cache layer with re-check on every hit | Two builds of a Tier A rung-1 fixture (1d, random opcode maps) with different seeds, A and B. A pack built from A's recovery with an `--own-manifest` listing A's program hash: importing it into a recovery of B gives zero new summaries for every handler whose normalized bytes occur in both builds, each hit re-checked and labeled `from pack <digest prefix>`, and a normal miss for every handler whose bytes differ. The report shows the pack hit rate. The pack's id equals the SHA-256 of its canonical bytes and the JSON round-trips byte for byte. A pack built with neither `--own-manifest` nor `--public-ref`, a manifest that does not list the description's `origin.sample_sha256`, an entry with `source_class` outside the two allowed values, and an entry with no `source_ref` are each refused, naming the entry. A flipped byte in one entry is refused by the digest, with nothing imported. A pack whose digest was recomputed after one entry's summary was altered passes the digest, and that entry then fails its re-check, is reported `CacheEntryInvalid`, and is re-summarized and never used. A pack for `protector_version` X is not applied to a recovery the analyst selected Y for unless the analyst names it, and the report states the match basis (content only). Over-cap packs and 1,024 byte mutations are rejected without a panic. `docs/limits.md` gets the staleness and per-build randomization statement | M9, T13-M9 | M |
| T12-M19 | Pack review and contribution flow, trust store, and signature verification on import (4.13): `pack::review`, revisions with `supersedes` and a changelog, ed25519 verification over the digest through T11-M13's primitive, a local never-exported trust store with a revocation list, and the `pack` subcommand arm (a request to T14, C27; lands alone after checking with Codex) | With keys generated in the test: a three-revision history of one pack where revision 2 adds two entries and changes one, and `review` outputs a diff equal to a golden (added, changed, and removed keys, every changed entry re-checked) and the schema, digest, and provenance results. Import outcomes: signed by a trusted key is `trusted`; signed by an unknown key and an unsigned pack each import only after the confirmation callback says yes (a test callback that says no imports nothing), and are labeled unverified; a bad signature, a signature over a different digest, and a key on the revocation list are refused. Adding a key to the trust store needs the callback with the shown fingerprint. The trust store serializes with no private key and is never part of an exchange bundle. An accepted revision with an entry that fails its review re-check is not accepted. A pack proposed with an entry whose `source_class` is `third_party_sample` is rejected. `review` prints "attested, not verified" for the provenance result. Nothing is sent over the network by any step (C31). 1,024 mutations of the pack, signature, and trust-store files never panic | M18, T11-M13 (signing primitive) | M |

## 6. First work packages

P1–P4 can start now and run in parallel. P5 follows P3. Builds follow the master plan's rules: each agent uses its own `CARGO_TARGET_DIR`, builds are serialized per agent (Codex and Claude each build in their own target directory on D:), and runs are scoped (`cargo test -p aletheia-core --lib devirt`, or one `--test` file). None of the packages may touch:
- `rust/aletheia-app/**`
- `src/ir/**` (T03, T09, and T13 change it; Codex is building in this checkout). Add no IR variants and no evaluator hooks.
- `src/fixture_vm.rs`, `src/decompile/**`, `src/analysis.rs`, `src/cli/**`, and `tests/ir_msvc.rs`
- `rust/test-support/**` (T17 and T01 own its shared files; P3 only includes `msvc.rs` by `#[path]` if it exists)
- `Cargo.toml`. No new dependencies.
- `docs/native-analysis.md` and `docs/implementation-checklist.md`. Record proposed changes in the package summary instead.

Shared edits follow the master plan's module-line ledger: the `pub mod devirt;` line in `src/lib.rs` is appended by the coordinator in one serialized landing step. `src/devirt.rs` is a track root: whichever of P1, P2, and P4 lands first creates it, and the others add one `pub mod` line each. P3 and P5 add no Rust module.

**T12-P1 — VM description schema v1, table-driven decoder, and the ALVM v1 built-in.**
- Goal: `VmDescription` types and validation (bounds, `deny_unknown_fields`, record framing, opcode-map array with duplicate check, operand fields, register and slot binding) with JSON-pointer `DescriptionError`s as in 4.7. A decoder in `bytecode.rs` that turns bytes into listing records (offset, length, mnemonic, operand text) and decode diagnostics. ALVM v1 as a built-in description. IR lifting from `template` semantics is M1's remaining step, not this package.
- Files: create `src/devirt.rs` (if absent), `src/devirt/description.rs`, `src/devirt/bytecode.rs`, `tests/fixtures/devirt/alvm_v1.description.json`; the `lib.rs` line goes through the ledger.
- Tests: for every opcode byte 0–255 with 64 seeded operand triples each, decode a one-record container through the built-in description and through the public `fixture_vm::Program::parse` plus `analyze`; mnemonic, operand text, and `UnsupportedOpcode`/`InvalidOperands` must match (`UnresolvedEdge` is a whole-program check and is compared in M1). Canonical round-trip serialization. The structured invalid-description suite from M1 (at least 200 cases, 8 classes, expected pointer each). 1,024 byte mutations of the JSON through `crate::test_mutations` with no panic.
- Fixture: `tests/fixtures/devirt/alvm_v1.description.json`, generated from the built-in and checked equal to it.
- Parallel: yes.

**T12-P2 — Behavior-comparison seam.**
- Goal: `devirt::compare` with the `Oracle` trait T12 owns (per master plan C6), an `OraclePlan` (edge values plus a seeded LCG, re-implemented from the private generator in the `fixture_vm` tests), and a `BehaviorReport` with agreement counts, paired trap classes, and the first divergence. `FixtureOracle` over the public `fixture_vm::Program::run` and `run_lifted`. Keep the trait small and documented, because T17 implements `NativeFixtureOracle`, `IrOracle`, and `GuestOracle` on it (D20).
- Files: `src/devirt/compare.rs` (and the `devirt.rs` line as above).
- Tests: the 512 inputs of the existing test agree through the seam. The 3 seeds × 2 passes × 256 mutations give, for every accepted container, the same paired outcome class as the existing test's pairing rules, with zero `Divergence`. A copy of the lifted reference IR with one `Alu::Add` changed to `Alu::Subtract` yields `Divergence` with the first diverging input index and expected and actual outputs, and `first_vinsn: None`.
- Do not edit `evaluate.rs`. The strict constructor, stop set, and step observer M5 and M8 need belong to T03-P2b's single `pub(crate)` hook surface (per master plan C2 and D2). Record in the summary the exact shape T12 needs, so T03-P2b can include it. Do not name the plan type `InputPlan` (T03-P2a owns that name); `OraclePlan` adopts it later.
- Parallel: yes.

**T12-P3 — Rung 1a fixture, generator, and MSVC harness.**
- Goal: a benign C central-switch register VM (1a) built with `/O2`, with a plain twin of the same function exported from the same DLL. Tier A build rules (S1): `/DLL /NOENTRY`, imports only from the allowlisted Microsoft runtime DLLs, no TLS. A small Python generator assembles the bytecode into a generated include file and emits a truth file with the fields of T17's `truth.vm` section (roles, opcode map, listing, vCFG, source function, and handler labels resolved through the link `/MAP` file), per master plan D24.
- Files: `tests/fixtures/devirt/avm_r.c`, `tests/fixtures/devirt/gen_avm.py`, generated `*.inc` and `*.truth.json` (written to the test's scratch directory, never committed), and `tests/devirt_msvc.rs`. Build helpers: if T17-P3's `rust/test-support/msvc.rs` has landed, include it with `#[path]`; otherwise keep a private copy of the build helpers inside `tests/devirt_msvc.rs`. Do not create any shared helper file; nobody creates `msvc_fixture.rs` (per master plan C30 and D21).
- Tests: MSVC-gated tests are `#[ignore]`, run with `-- --ignored`, and print an explicit `NOT RUN` skip when the toolchain is absent. Interpreted and plain exports agree through `ctypes` on 256 inputs. The interpreter function lifts through `AnalysisSnapshot::lift_ir` with zero `Unknown`; if MSVC emits an unsupported instruction (likely `neg`), change the C source and record which, never the lifter. The truth file deserializes into a test-side struct with `deny_unknown_fields`. The generator runs with `ALETHEIA_PYTHON -I`.
- Parallel: yes.

**T12-P4 — Structural VM locate (no symbolic layer).**
- Goal: `devirt::locate` over `disasm::Instruction` lists, the Win64 IR (`ir::lift_function`, `pub(crate)`), and `ir::flow::{Layout, Ssa}` (`pub(crate)`). It scores fan-out, the fetch-advance-dispatch cycle, and entry context saves, and returns `VmCandidate` with evidence `Source`s, a form, and a score.
- Files: `src/devirt/locate.rs` (and the module line).
- Tests: hand-encoded x64 byte arrays decoded with `disasm::disassemble_recursive`, covering threaded `jmp [rbx+rax*8]` dispatch, a central jump-table dispatch, and `push reg; ret` dispatch. Negatives: a jump-table switch on a loop counter (shape of `ir_loop_switch.asm`), a memcpy loop, a byte-fetch loop without indirect dispatch. A `switch (*p++)` tokenizer shape is reported as an interpreter candidate. 512 byte mutations of each positive through `crate::test_mutations` finish with no panic and inside `DisassemblyLimits`. `push reg; ret` must be recognized from the `Push` + `Return` pair, because the evaluator cannot follow it.
- Parallel: yes. M3's acceptance on real DLLs comes after P3 and P5.

**T12-P5 — Rungs 1b and 1c (after P3).**
- Goal: a MASM threaded stack VM (1b: `movzx eax, byte ptr [rsi]; inc rsi; jmp qword ptr [rbx+rax*8]`, with duplicated handlers) and 1c (1b plus operands `imm ^ key` and `key = key*33 + imm`), using only instructions the current lifter supports. Plain twins in C. Same Tier A build rules as P3.
- Files: `tests/fixtures/devirt/avm_s.asm`, `avm_k.asm`, plain twin sources, and extensions to `gen_avm.py` and `tests/devirt_msvc.rs` (both owned by P3, so this package runs after it).
- Tests: as in P3, plus every handler VA from the `/MAP` file lifts with zero `Unknown`.
- Parallel: no, sequential after P3.

## 7. Risks and open decisions

Risks and mitigations
- **The shared IR cannot hold devirtualized code** (one operation per `Source.va`, `byte_len` ≤ 15, no temporaries, 10,000-instruction cap). Mitigation: synthetic addresses plus `Provenance` on schema 1 (4.4), then `ir2` at M15. Functions over the cap lower in part, with `BudgetExhausted{stage:"lower"}`.
- **`ir2` consumers are late.** T09-M12 (`sym` `ir2` adapter) and T04-M15 (`ir2` renderer) both wait on T13-M3. Without the first, rung 1e cannot be summarized; without the second, `ir2`-only lowered results do not render. Mitigation: 1e handlers' simplified terms lower to schema 1 where they fit.
- **The evaluator cannot run a handler or a threaded interpreter** (no stop-at-indirect mode; `Machine::run` requires the matching `ret`). Mitigation: M5 checks summaries against truth semantics through T09's term evaluator, and the native cross-check waits for T03-P2b's hooks (C2). M8 waits for T08's `run_region` to follow computed jumps.
- **Gaps in lifter coverage turn handlers into `Unknown`.** Mitigation: rung-1 fixtures stay inside the current subset (checked by P3/P5 tests), and rung 1e onward waits on T13-M3. An unsummarized handler names the instruction that blocked it.
- **Term explosion from MBA and junk inside handlers.** Mitigation: hash-consing, node caps, canonical rewrites, and composition by block rather than by function. For what canonical rewrites cannot reduce, T12-M16 is a bounded synthesis fallback, accepted only when proved or labeled tested on N inputs.
- **Structure-free recovery gives partial coverage.** It sees only the paths it executed or flipped to (4.12). Mitigation: T12-M17 reports paths found and every unflipped branch with its reason, and the stated limits in section 1 forbid any completeness claim. The structured route (M6) stays the primary one when roles are found.
- **Desktop job limits.** Mitigation: staged requests with results stored in T13's database; the CLI and headless mode get larger explicit budgets. The solver cannot run inside the worker job (4.10).
- **Native runs are over-trusted or chosen by accident.** Mitigation: off by default, a confirmation that names the risk, never selected implicitly, the report names the oracle and where it ran, and native results are labeled observed, not proved.
- **False positives from legitimate interpreters** (regex engines, Lua, emulators, tokenizers). They are real VMs, so the report says "interpreter candidate" and never labels them as protectors. Script runtimes go to T19.
- **Overlap with T09-M7.** T09 delivers dispatch-to-dispatch region summaries and hash grouping; T12-M5 adds only VM semantics on top (VIP/VSP/context roles, vstack offsets, classes). Neither track should implement the other's part.
- **Corpus licensing.** Mitigation: commit only known-source inputs, build scripts, and hashes. Keep Tigress and commercial outputs local, and publish metrics.
- **Knowledge packs go stale, or help little.** Protectors change handlers per release and some randomize them per build. Mitigation: match by content only, re-check every hit, show the hit rate, and state that a shared pack needs ongoing review and rebuilding by people. The plan schedules the mechanism, not that work.
- **A shared pack carries something it should not.** Mitigation: build requires an own-program manifest or a public citation; `source_class` has two allowed values; review reports provenance as "attested, not verified" because Aletheia cannot check a claim about where knowledge came from. A reviewer's attention is the control, and the report says so.

Decisions (status against the master plan)
1. **Lowering target.** Resolved by master plan C1 and A1 (A1 still needs the owner to confirm the freeze point with Codex): schema 1 now; the `ir2` port of `lower.rs` is T12-M15, after T13-M3; T12-M7 relies on T04-M4, not on `ir2`.
2. **Term layer.** Resolved by D1: `crate::sym`. T12 keeps no second term type.
3. **Tigress as an optional local fixture tool.** Open as master plan L4. Recommendation: yes, local only, never in CI; commit sources, scripts, and hashes, never outputs. The in-house generator (P3, P5, M10) covers CI.
4. **Built-in descriptions for commercial protectors.** Open as master plan L5. Recommendation: never ship them; publish metrics only where the protector's license allows. Users derive descriptions locally from their own builds. Owner decision 2026-11-26 permits the VMProtect Demo, Lethe, and free packers as local fixture sources (T17 section 4.15); it does not decide publication, which still needs the licence check.
5. **`--devirt` as a flag.** Resolved by C27: an `analyze` modifier flag, not a new mode.
6. **Order of x64 re-emission.** Recommendation: last (M14), only as a linked artifact and only after M8, because emitted code is the easiest output to over-trust. Running it natively is the warned opt-in of 4.10.
7. **Managed-code (IL) virtualizers.** Out of T12, as the ROADMAP says. They belong to T19 (Managed, Script & Embedded Code), which builds on T03-M10's IL decoder.
8. **Owner of the `evaluate.rs` hooks.** Resolved by C2 and D2: T03 owns one `pub(crate)` surface (call-event resume, step observer, stop set, strict constructor), landed by T03-P2b and shaped for T09 and T12. T12-M5's native cross-check and T12-M8 wait on it.
9. **Where descriptions, caches, and stage results live.** Recommendation: T13's analysis database (C15, from T13-M9). They are re-derivable analysis results, not analyst annotations, so they need no T11 journal kind. Agree with T13 before M9.
10. **Shared handler knowledge packs (master plan A39; owner request 2026-11-27).** Recommendation: build the mechanism (M18, M19) and the registry kind (T14-M20), ship no pack with the product, and read L5 as "Aletheia's releases carry no commercial-protector knowledge"; analysts and public research supply packs. Who maintains a shared pack, and where it is hosted, is the owner's to decide and is not planned.

## 8. Dependencies and licenses

| Dependency | Use | License | Verified |
| --- | --- | --- | --- |
| iced-x86 1.21.0 (existing) | Decoding today. The `encoder` and `block_encoder` features for M14, enabled once by T03-M9 (C25) | MIT | Yes: local registry `Cargo.toml` (license and feature list) and `THIRD_PARTY_NOTICES.md` |
| serde, serde_json, thiserror (existing) | Schemas and diagnostics | Apache-2.0 OR MIT | Yes: `THIRD_PARTY_NOTICES.md` |
| sha2 0.10.9 (existing) | Handler and description hashes | MIT OR Apache-2.0 | Yes: local registry `Cargo.toml`. Missing from `THIRD_PARTY_NOTICES.md`; T16 adds it |
| Solver (owned by T09: Z3 binary by default, external process, optional) | Class confirmation and successor enumeration | Z3: MIT | Not by me: T09 §8 records Z3 MIT from upstream `LICENSE.txt`. T09 rejects linking Bitwuzla (GMP and MPFR). T12 adds no solver dependency |
| T08 providers: Windows Sandbox, VMware, Hyper-V, VirtualBox (optional, analyst-installed) | Native-run opt-in (M8, M11, M14) | Windows component or analyst-licensed products; not linked or redistributed | Not applicable; T08 owns them |
| MSVC cl, ml64, link (test tool, existing) | Building rung-1 fixtures | Proprietary toolchain, not redistributed | Already used by `ir_msvc.rs` |
| Python with `ctypes` (test tool, existing) | Fixture generator and native ground truth for Tier A fixtures | PSF | Already used by `ir_msvc.rs` |
| clang-cl or MinGW-w64 (optional local test tool) | Building Tigress computed-goto output for M12 | Not linked or redistributed | No |
| Tigress (optional local tool) | Rung M12 (master plan L4) | Not open source; free for non-commercial use per public description | No |
| Lethe (owner's own tool) | Rung M13, before commercial protectors, if selected-function virtualization is used (T17-M34) | Owner's project; root `LICENSE` is Apache-2.0 (T17 section 8) | Modes read from its docs only; not run |
| VMProtect Demo (installed locally, analyst-owned) | Rung M13, first commercial target (T17-M35) | Demo licence terms not read; no licence file seen in its folder | Not verified; not run. Claims limited to the demo build tested |
| Other commercial protectors (analyst-owned) | Rung M13 (master plan L5) | Analyst's own license; outputs never committed | Not applicable |

T12 adds no runtime dependency and makes no `Cargo.toml` change in any milestone. M14 uses the iced features T03-M9 enables.
