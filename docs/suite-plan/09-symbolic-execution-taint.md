# T09 — Symbolic Execution & Taint Analysis

## 1. Outcome

An analyst selects a block, path, region, VM handler, or function in a Windows x64 sample. Aletheia returns a
symbolic summary that gives every output register, flag, stack slot, and memory write as a term over named inputs,
each linked to the instructions that produced it. A reachability question has one of three answers:
- **Reached**, with a concrete input that `ir::evaluate::Machine` replayed to that block.
- **Unreachable**, naming its proof method and its assumptions.
- **Unknown**, naming the budget or modeling gap that stopped the search.

The analyst can mark sources (an argument, an API output buffer, the bytecode bytes in a recorded run), see which
branches, memory operations, and API arguments depend on them, statically or over a trace, and slice backward from
any value. T03, T04, T06, T07, T10, and T12 call the same layer to validate rewrites, summarize handlers, resolve
indirect targets, and check bounds; T18 and T20 consume taint, slices, and reach (section 4.12).

Definition of done:
- `aletheia_core::sym` provides terms, verdicts, the solver runner, the memory model, exploration, summaries,
  `validate_rewrite`, slicing, and static and trace taint, each documented in `docs/native-analysis.md` with its
  limits in `docs/limits.md`.
- Every "proved" result names its method (rewrite, exhaustive, or SMT with solver name and version) and its
  assumptions. Without a solver a result reads "tested on N inputs (seed S)", never "proved". Every "reached" result
  is replayed through `ir::evaluate::Machine` before it is reported.
- Every budget has a hard cap, partial results carry typed diagnostics, and every loop checks cancellation.
- Calls to common Win32 APIs apply a data-driven side-effect model, not a blanket havoc (T09-M13), and taint accepts
  a `Field` source for values reached through a pointer chain (T09-M14).
- The acceptance checks of T09-M1 to M14 pass (T09-M4 is done when M4a and M4b are). C fixtures run at `/Od` and
  `/O2`, MASM fixtures as assembled. Summaries are checked against the evaluator and against native `ctypes` calls of
  Tier A fixtures (in-repo source, run natively; approved, per master plan decision S1).
- No consumer track keeps its own term type (per master plan C3). Issues are filed for migrating the ad hoc proof
  engines of section 2; T03 owns that migration.

## 2. Current state

### Verified by reading (2026-11-26)

**This is a snapshot.** Codex is editing `ir.rs`, `ir/win64.rs`, `ir/evaluate.rs`, and `tests/ir_msvc.rs`; `Operation`
grew from 31 to 57 variants between the first review and this revision. Section 4.5 therefore requires an adapter
that does not assume a closed operation set, and this spec cites names, never line numbers.

**Native IR v1 (`rust/aletheia-core/src/ir.rs`, `ir/win64.rs`).**
- `SCHEMA_VERSION = 1`. A `Function` has one `Instruction { source, operation }` per decoded instruction, plus
  `jump_tables`, `indirect_targets`, `shortcut_reads`, `seh`, and `cxx_eh`. There are 16 `Gpr`s, 32 `Xmm`s
  (`Xmm::ALL`), 8 `MaskRegister`s (K0–K7), `ScalarWidth::{W32, W64}`, and `VectorWidth::{W128, W256}`.
- `Operation` has 57 variants. Integer: `Nop`, `Move`, `ConditionalMove`, `SetCondition`, `Address`, `Update`,
  `Compare`, `Multiply`, `WideMultiply`, `SignExtendDividend`, `Signed/UnsignedDivide`, `BitComplement`, `BitNot`
  (register form), `Shift` (immediate count), `Push`/`Pop` (64-bit registers). Control: `Jump`, `Branch`, `Call`,
  `Return`, and `Unknown { mnemonic, direct_target }` ("no instruction effects can be assumed"). The other 35 are
  float computation (scalar, AVX, and packed arithmetic, FMA, compares, conversions, F16, estimates) and exact data
  movement (scalar, `Xmm`, and `Vector` moves, loads, stores, and zeroing, opmask `MoveMask`, `Load/StoreMxcsr`).
- Still `Unknown` in `win64.rs::lift`: neg, adc/sbb, rotates, shifts by `cl`, bt*, memory-form not, xchg, cmpxchg,
  bswap, bsf/bsr, cdqe, leave, push imm/mem, string and `rep` ops, integer SIMD, any lock/xacquire/xrelease prefix,
  and FS/GS memory operands. T13-M3 lifts the integer ones into `ir2`, not v1 (master plan C1, D5).
- `Unknown` ends the CFG: `Function::successors` gives it no successors and marks it unresolved, so `flow::Layout` and
  `Ssa` stop there and the evaluator returns `Unsupported`. `ir::Function` drops the decoder's jump/call/return
  flags; only the `DisasmView` knows whether an `Unknown` op falls through.
- `fixture_vm.rs` lifts each 4-byte `.alvm` record into one IR op; `run_lifted` runs it through `Machine::run`.
  ARM64 has its own `arm64::Effect`. No `ir2` module exists yet (T13-M2).

**Evaluator (`ir/evaluate.rs`).**
- `Machine` holds 16 GPRs, 32 XMM registers as `u128` plus YMM and ZMM upper lanes (each with an initialization
  mask), 8 opmask registers, a 16-bit MXCSR, `host_float_estimates`, and `pub flags: Flags` (`Option<bool>` per flag;
  reading `None` raises `UndefinedFlag`). `map_memory` and `set_register` are public; `Machine::strict()` and
  `map_stack` (the only region with per-byte `ByteOrigin`) are `pub(super)`. Memory is ≤ 1 MiB in ≤ 64 regions.
- `run(self, &Function, max_steps)` is public. It stops at the matching return, treats any `Call` as `Unsupported`,
  and returns `Execution { machine, steps, branches, switches, return_address }`; the outcome lists rebuild the
  executed path of a call-free function, so replay needs no step hook. `run_to_calls` is `pub(super)` and inlines
  local helpers (`MAX_CALL_DEPTH = 8`, `MAX_CALL_VISITS = 32`). Every run is under `MAX_STEPS = 100_000`.
  `constant_alu` is `pub(crate)`.

**Dataflow.**
- `ir::flow` is `pub(crate)`. `Layout` gives `successors`, a public `predecessors` field, `straight`, `straight_end`,
  and `falls_through`. `Ssa` tracks the 16 GPRs plus one flags column as `Definition::{Entry, Write, Phi}`, with
  `register_after` and `build_with_opaque_calls`. No XMM or memory versioning; phis carry no incoming definitions
  (`ir/calls.rs::definition_at_join` resolves the agreeing case).
- No dominator or post-dominator code exists in the core or the app (grep `dominat|idom|postdom`). T04-P2 adds it in
  `decompile/cfg.rs`, which does not exist yet (master plan C7).
- `frame::Analysis.stack_slots` holds `StackSlot { entry_offset, width, region, accesses }`;
  `AnalysisSnapshot::analyze_ir(addr, count)` returns `NativeIrAnalysis { ir, frame }`.
  `win32_api::prototype(machine, library, symbol)` names the parameters of 18,319 import keys;
  `decompiled.import_calls` links calls to IAT slots; `pe::resolve_import_slots` is `pub(crate)`.

**Ad hoc proof engines**, each with its own semantics and budgets: `ir/simplify.rs::Proof` (five `PredicateRule`s,
depth 12, 256 visits); `ir/simplify/mba.rs::Trace` (boxed, non-hash-consed `Expression` trees, ten `MbaRule`s, depth 8,
96 visits; `every_rule_matches_its_fixed_width_identity` covers all 8-bit pairs plus 64 corner pairs at 16, 32, and
64 bits, so nothing proves the rules above 8 bits); `ir/simplify/dispatcher.rs` (`Step`, `Route`, `Chain`,
`MAX_CASES = 32`); `switches/stack.rs` (≤ 4,096 states, forking unknown branches and cmovs); `indirect.rs::Proof`
(64 steps, one constant target per site); `ir/calls.rs::{proven_constant, value_origin}` (≤ 16 register
definitions); `ir/strings.rs::recover` (emulates at two of three `STACK_BASES`, keeps agreeing results; its
`readonly_pages` is private, and `pe::loader_owned_pointer_range` is `pub(crate)`).

**Process isolation and the desktop limit.** `aletheia-app/src-tauri/src/static_worker/windows.rs` already does what
the solver runner needs: `job()` sets `ACTIVE_PROCESS = 1`, `KILL_ON_JOB_CLOSE`, `PROCESS_TIME`, and a 512 MiB
`PROCESS_MEMORY`; `launch()` uses `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_JOB_LIST`, `HANDLE_LIST`, and
AppContainer capabilities, then `CREATE_SUSPENDED`, `ResumeThread`, and `CreatePipe`. The app crate enables
`Win32_System_JobObjects` and `Win32_System_Pipes`; the core enables neither. Every desktop static request runs in a
fresh AppContainer worker under that job (15 s CPU, 30 s wall clock; `docs/native-analysis.md`, "Architecture"), so the
worker cannot start a solver child, and caches and a persistent solver do not survive between requests.

**Python reference.** `aletheia/symexec.py`: `Term` is a frozen dataclass compared structurally by `_key` (O(size)),
with 18 `SIMPLIFIER_RULES`; `SymState` holds registers, a memory dict keyed by address term, flags, `path_cond`,
`subst`, and `last_cmp`; `enumerate_paths` is a DFS (≤ 128 paths, depth 64, 2 visits per block) returning
`Reachability(approximate=True)`. It is re-exported by `aletheia/__init__.py` and tested by `tests/test_symexec.py`;
nothing else calls it (copies under `artifacts/` are rollback fixtures). `aletheia/dataflow.py` has `build_ssa`, CHK
`dominators`, `dominance_frontiers`, `dead_code_eliminate`, `constant_fold`, and `memory_ssa`. The docstring claims
"unreachable is sound", but five defects make that false: stale `last_cmp` flags, `SXT` passed through, aliasing
pruned by syntactic memory keys, budget stops reported as `reachable=False`, and calls that havoc only `rax`. Havoc
names come from the process-global `_HAVOC_CTR`. T09-P4 lists each defect with its fix and test.

**Elsewhere in the repository.**
- No taint code exists. `rust/aletheia-core/Cargo.toml` has no SMT dependency. `docs/limits.md` says "Symbolic
  exploration is bounded and is not a complete SMT proof of reachability."
- T08's `.altrace` v1 draft has `EVNT`, `COVR`, `BLOB`, and a `STEP` record with `insn_hash`; its reader stops at
  1,000,000 events. The master plan (C9) requires `STEP` to carry instruction bytes, which T09 needs to re-lift.
- Fixture pattern (`tests/ir_msvc.rs`): `/GS- /Zl`, linked `/NOENTRY /NODEFAULTLIB` (no CRT, no `memcpy`; SDK
  `kernel32.lib` and `user32.lib` when needed); tests are `#[ignore]` and call `ALETHEIA_PYTHON -I -c`;
  `win64_mixed_boolean_arithmetic_matches_native_and_rendered_code` uses 264 inputs. `rust/test-support/` holds only
  `mutations.rs`; T17-P3's `msvc.rs` does not exist yet.
- Fixture facts the checks rely on: `ir_mba.asm` has 13 exports, twelve straight-line (`live_carry32` branches);
  `ir_integer.c` exports `integer_branch_loop` (branches and a loop); the division fixtures are straight-line; in
  `ir_predicates.asm`, `opaque_copy_zero` is constant and `input_square_sign` is not (`imul eax,eax` can be
  negative); `ir_switch.c::integer_switch` has dense cases 0–7 plus a default; the vector fixtures `ir_avx_*.asm`,
  `ir_fma3.asm`, `ir_packed_*.asm`, `ir_f16c.asm`, `ir_float_estimates.asm`, `ir_fp_masks.asm`,
  `ir_evex_unsigned.asm`, and `ir_scalar_*.asm` exist.

### Not verified
Whether any UI surfaces the Python `symexec` results; whether the test suites pass (none were run, by rule); how
complete `arm64::Effect` is; how fast the existing engines are; whether `std::io::pipe` on the pinned Rust 1.98 can
replace `CreatePipe`.

## 3. Gap to best-in-class

| Tool | Symbolic and taint support (not verified this session) |
|---|---|
| Ghidra | `SymbolicPropogator` does constant and register-relative propagation; the p-code emulator is concrete. No SMT; taint is an experimental Debugger extension. Analysts bolt on angr or Triton. |
| IDA Pro | Hex-Rays microcode does local value propagation. MBA work goes through gooMBA and D-810. |
| Binary Ninja | `PossibleValueSet` over SSA ILs, with no SMT and no path exploration. |
| angr (BSD-2) | Exploration techniques, SimProcedures, slicing. Slow, with a weak Windows environment model. |
| Triton (Apache-2.0) | Dynamic symbolic execution and taint. |
| Others | Miasm (GPL-2.0, no code reuse). SiMBA, MBA-Blast, msynth, QSynth for MBA. REVEN and PANDA for trace taint. |

Where Aletheia can be clearly better: byte-linked three-valued verdicts that name method and assumptions; every SAT
model replayed in an independent evaluator; validation behind every deobfuscation rewrite; one semantics for
summaries, both taints, and concolic flipping, cross-tested against the evaluator and native runs; deterministic,
bounded runs with an out-of-process solver and no Python runtime.

Where it is far behind: each remaining `Unknown` op cuts or havocs a path; after the v1 freeze (T13-M3) wider
instruction coverage lands only in `ir2`, hence the `ir2` adapter (T09-M12, per master plan C1); one ISA, and no
environment model beyond the T09-M13 table until T08 and T02; no exploration techniques beyond directed search; FP ops are uninterpreted
functions with no floating-point theory, so reach through float code is weak.

## 4. Design

### 4.1 Layering and placement

New top-level module `rust/aletheia-core/src/sym.rs` with `sym/`, at `crate::sym` (per master plan D1 and C3). It is
ISA-neutral; per-IR adapters implement one `Adapter` trait. At the crate root it needs no edit to the shared `ir.rs`,
and `arm64::Effect` and `ir2` adapters can exist without a dependency cycle. It reaches the `pub(crate)` items
`ir::flow`, `ir::lift_decoded`, `constant_alu`, and T04's `decompile::cfg`.

```
 ir::Function v1 (x64, .alvm)   ir2::Function (T13; T09-M12)   arm64::Effect (later)   StepSource (4.11)
        sym::x64 adapter --------- sym::ir2 adapter --------- sym::arm64 adapter       sym::taint::trace
   sym::state (registers, lazy flags, provenance) + sym::memory (bases, store log)            |
   sym::explore (worklist, merge, loops, calls) -> sym::summary -> sym::reach, sym::validate  |
   sym::term (hash-consed DAG) + sym::rewrite + sym::eval <-----------------------------------+
   sym::verdict (rewrite | exhaustive | tested-on-N | SMT) -> sym::solver (SMT-LIB2 subprocess)
   sym::cdg, sym::slice, sym::taint::static_flow  (over ir::flow, ir::frame, T04 decompile::cfg)
```

### 4.2 Term layer (`sym/term.rs`, `sym/dag.rs`)

- **Interning.** `TermPool` is an append-only arena of `TermId(NonZeroU32)`, interned through a
  `HashMap<Node, TermId>` with std's keyed default hasher (keys hold sample constants, so unkeyed FxHash invites
  flooding). The map is never iterated, so ids depend only on construction order. Each node stores its `Sort`, a
  64-bit structural hash for ordering, a saturating size, its depth, and a "has variables" bit.
- **Nodes.** Sorts are `Bool` and `Bv(w)`, `1 <= w <= 128`; constants are `u128`. Leaves `BvConst`, `BoolConst`, `Var`;
  `Not`, `Neg`, n-ary `Add`/`Mul`/`And`/`Or`/`Xor`, `UDiv`/`URem`/`SDiv`/`SRem`, `Shl`/`LShr`/`AShr`, `RotL`/`RotR`,
  `Extract`, `Concat`, `ZeroExt`, `SignExt`; `Eq`, `Ult`, `Ule`, `Slt`, `Sle`, n-ary `BoolAnd`/`BoolOr`/`BoolXor`,
  `BoolNot`; `Ite`; and `Apply(UfId, args)` for deterministic ops that are lifted but not modeled. Semantics follow
  SMT-LIB; adapters add x86 fault conditions and shift-count masking.
- **Variables.** `VarOrigin` is `EntryRegister`, `EntryXmm`, `EntryMask`, `EntryMxcsr`, `EntryFlag`,
  `EntryMemory {region, offset, width}`, `Load {at}`, `CallResult`, `Havoc {at, reason}`, `UndefinedFlag`, or
  `Input {label}`. Names come from ids and never contain sample strings.
- **Identity.** Commutative operands sort by structural hash, with a full comparison on ties. `canonical_hash(TermId)`
  is SHA-256 of the canonical DAG serialization truncated to 128 bits (existing `sha2`), the cross-pool key for T10
  and T12. An equal hash only nominates a class; `prove_equivalent` confirms it.
- **Serialization.** DAGs (ordered nodes plus roots), never expanded trees; constants in hex; iterative traversals.

### 4.3 Canonical rewrites (`sym/rewrite.rs`)

Rewrites run inside the smart constructors, as in Python's `_bin`; `simplify(term, budget)` drives them to a
fixpoint. Each rule is a `RewriteRule` value, so a proof can cite its rules. Families: (1) constant folding, sharing
the semantics table with `sym/eval.rs`; (2) identity, absorbing, and idempotent elements, AC flattening and sorting;
(3) linear normal form (`Not x + k` becomes `Neg x + (k-1)`); (4) low-`Extract` pushdown through add, mul, bitwise
ops, not, neg, and shl, plus `Extract`/`Concat`/`ZeroExt` algebra; (5) comparison normalization (`Eq(x+c1, c2)` to
`Eq(x, c2-c1)`, `BoolNot(Ult(a,b))` to `Ule(b,a)`, `Eq(Ite(c,k1,k2), k1)` to `c` when `k1 != k2`) and `Ite`/Bool
simplification. No rule increases the measure (size, then non-linear node count), and a visit budget is the
backstop. A test checks every rule exhaustively at widths 1–8, and with SMT at 64 bits when a solver is present.
MBA-specific simplifiers belong to T03 and plug in as passes that must pass `prove_equivalent`.

### 4.4 Verdicts and solver tiers (`sym/verdict.rs`, `sym/solver/`)

```rust
pub enum Verdict { Proved { method: ProofMethod, assumptions: Vec<Assumption> },
                   Refuted { model: Model, replay: Option<ReplayEvidence> },
                   Unknown { reason: UnknownReason, tested: Option<TestedOn /* inputs, seed */> } }
pub enum ProofMethod { Rewrite { rules: Vec<RewriteRule> }, Exhaustive { assignments: u64 },
                       Smt { solver: String, version: String, millis: u32 } }
pub fn check(pool: &mut TermPool, claim: TermId /* Bool, for all inputs */, ctx: &CheckContext) -> Verdict;
pub fn prove_equivalent(pool: &mut TermPool, a: TermId, b: TermId, ctx: &CheckContext) -> Verdict;
```

Users see one label set (per master plan C4 and D22): `Proved` maps to T03's `Validation::Proved`, `Refuted` to
`Rejected`, `Unknown` with tests to `Tested`, and `Unknown` without tests to `Inconclusive`. T03 owns the mapping.

Tiers, in order:
1. **Rewrite.** A claim that simplifies to `true` is `Proved`; one that simplifies to `false` is `Refuted` with the
   all-zero model, re-evaluated on the unsimplified claim.
2. **Exhaustive**, with ≤ 20 free bits and assignments × nodes ≤ 2^26: 8-bit two-variable identities (16 bits) and
   byte predicates, not 16-bit two-variable identities (32 bits).
3. **Sampling.** Corner values plus a seeded SplitMix64 stream give 256 inputs. A failure is `Refuted` after
   re-evaluation; a pass is `Unknown { tested }`, never `Proved`.
4. **SMT.** QF_BV SMT-LIB2 with a `define-fun` per shared node and `|v<id>|` names. Z3 by default, found through
   `--smt-solver` or `ALETHEIA_SMT_SOLVER`; user-supplied Bitwuzla and cvc5 binaries also work. The process is
   persistent (`(push)`/`(pop)`, per-query `(set-option :timeout)`), killed and restarted on overrun, crash, or
   unparseable output. On Windows it copies, without editing, the `static_worker/windows.rs::{job, launch}` pattern
   of section 2 minus AppContainer. A bounded s-expression parser (depth 64, byte cap) reads output. Every model is
   re-evaluated in `sym/eval.rs`; `unsat` is trusted and labeled with the solver's name and version.

**Where the solver runs.** The CLI, library, and Python wheel start it themselves. The desktop's per-request worker
cannot, so desktop SMT is a broker-side solver process in its own job, reached through an inherited pipe, after T15-M3
and T14-M13 (per master plan C28 and A12). Until then desktop results stop at tier 3 with `SolverUnavailable`.

### 4.5 Symbolic state and adapters (`sym/state.rs`, `sym/x64.rs`, `sym/ir2.rs`)

- **Registers.** `State` holds 16 GPRs as `Bv(64)`; 32 vector registers as four `Bv(128)` lanes each (XMM, YMM upper,
  two ZMM upper lanes, matching the evaluator's layout); 8 opmask registers as `Bv(64)`; and MXCSR as `Bv(32)`.
  `Low32` writes zero-extend; `Low8`, `High8`, and `Low16` writes splice with `Extract` and `Concat`. The `ir2`
  adapter keys state by T13's `arch::RegisterFile` instead of v1's enums (per master plan C21).
- **Flags** are lazy: a `FlagThunk { op, effects, width, left, right, result, prior_carry }` becomes a term only when a
  `Condition` reads it. After `cmp`, `Less` is `Slt(l, r)`; after a logical op, `Below` is false; `PreserveCarry`
  keeps the prior CF. Mul, div, and btc materialize flags, some undefined; reading one gives an `UndefinedFlag`
  variable, a diagnostic, and `OverApprox` precision (the evaluator raises an error there). `SetCondition` is
  `ZeroExt(cond, 8)`. **Division** adds a `Fault` exit guarded by `divisor == 0` or quotient overflow, matching the
  evaluator's `DivideByZero` and `DivideOverflow`.
- **Floating point and vectors.** Data movement (scalar, `Xmm`, and `Vector` moves, loads, and stores, the zeroing
  ops, `MoveMask`, and the MXCSR loads and stores) is exact bit movement. Every float computation (scalar, packed,
  FMA, compares, conversions, F16 widen and narrow, estimates) becomes `Apply(Uf(op, width, lane), [operands, mxcsr])`
  per lane, returning the result lane and exception bits; compare flags and masks are extracted from it. This
  over-approximates values but stays exact for equivalence when both sides apply the same op to the same operands.
  Replay checks any model that depends on a UF value.
- **Open operation set.** The adapter's `match` ends in an arm that havocs everything and records
  `UnmodeledOperation { variant }`, so a new IR variant never breaks this crate's build; a unit test lifts a byte
  corpus covering every lifted op and asserts that none appears. **Unknown ops** stop the path with
  `Havoc { UnknownEffects(mnemonic) }` and a partial run, matching `Layout`, unless the caller passes the `DisasmView`
  and the instruction is not a jump, call, or return; then the path continues at `next_va` after havocking all
  registers, flags, RSP, and writable memory.
- **Provenance.** Each register and cell carries up to 32 `Source`s plus an overflow bit, per state, outside the terms.
- **Independence.** Each adapter is written separately from the evaluator it is tested against (`ir/evaluate.rs` for
  v1, `ir2::eval::Machine` for `ir2`), so differential tests are a real semantic check; each has its own
  `SEMANTICS_VERSION`.

### 4.6 Memory model (`sym/memory.rs`)

- **Addresses** normalize to `(base, i64 offset)`; the base is `Stack` (entry `rsp0`), `Image` (a constant inside the
  mapped image), `Pointer(TermId)` (the non-constant part), or `Absolute`.
- **Store log.** A persistent, structurally shared log of `Rc` chunks, so forking a state is O(1).
- **Reads** walk the log newest to oldest. Same base with constant offsets resolves exactly, assembling partial
  overlaps byte-wise. Stack against a pointer base is disjoint until the slot's address escapes (recorded assumption
  `FramePrivate`). Other bases under `AliasPolicy::Sound` (the default, per master plan B9) build an
  `Ite(addr_eq, stored, older)` chain of ≤ 8 candidates, then widen to a fresh `Load` variable with `OverApprox`
  precision. `AliasPolicy::DistinctBases` is an analyst toggle that adds an `Assumption` to every verdict using it.
- **Load caching.** Repeated loads with no possibly aliasing store between return one variable (fixes Python defect 3).
- **Image memory.** The caller passes an `ImageView` from `AnalysisSnapshot::mapped_regions`. Read-only file-backed
  bytes fold to constants with `ir::SnapshotRead` evidence (the page selection re-implements
  `strings.rs::readonly_pages` rather than editing it). Writable globals start as `EntryMemory` variables.
  Loader-owned slots (`pe::loader_owned_pointer_range`) never fold; T02 resolves those.

### 4.7 Exploration, merging, loops, calls (`sym/explore.rs`)

- **Work list** over the adapter's CFG (`flow::Layout` for v1). A reach query picks the state with the smallest
  reverse-CFG distance to the target, ties broken by id.
- **Merging** at the immediate post-dominator from T04's `decompile::cfg::BlockGraph` (per master plan C7), when states
  share the call stack and loop vector, with ≤ 8 differing registers, ≤ 16 differing log records, and ≤ 4,096 nodes of
  `Ite` growth; otherwise they stay separate.
- **Loops** unroll at most `max_loop_iterations` (default 8); a state past that is dropped with `LoopBound` and the run
  becomes `Incomplete`. **`PathSpec`** lists `(branch_va, taken)` pairs that force outcomes (T03 uses it along
  dominator chains).
- **Local calls** are inlined to depth 8 through a `CalleeProvider` (`va -> Option<ir::Function>`), or a cached summary
  is applied. **Imports** apply a side-effect model when one exists (4.7a, T09-M13). Otherwise the Win64 ABI havoc applies: RAX, RCX, RDX, R8–R11, XMM0–XMM5, the flags, all non-stack
  memory, escaped slots, and the callee-owned home space and stack arguments above the call-site RSP. T07's
  `call_effects` narrows it when present (per master plan C20).
- **Value queries.** `resolve_indirect` blocks each model in turn up to `max_targets` (default 16); the set is complete
  only when the solver then answers `unsat`. `enumerate_values(term, k)` and `bounds(term)` run the same blocking loop
  over any term in a state.

### 4.7a Side-effect API models (`sym/env/models.rs`, T09-M13)

Symbolic execution and taint need to know what a call does beyond the ABI havoc, or every `HeapAlloc` result and
`ReadFile` buffer is an unrelated unknown. T09 owns one data table, `ApiModel`, keyed by `(library, symbol)` and
versioned by `MODELS_VERSION` (in cache keys). Each row gives:
- a **return** rule: `Fresh(range)` (a new `CallResult` variable, optionally bounded, for example a handle that is
  never 0 on success), `Pure(op)` (a function of the arguments, for example `lstrlenA`), `Constant`, or `NoReturn`
  (`ExitProcess`);
- **writes**: `(param, size)` pairs, where `size` is a constant, another parameter, or the return value, and the bytes
  written are `Havoc{ApiOutput}` and carry `ApiOutput{api, param}` provenance for taint;
- **reads**: parameters the call dereferences, so the call is a use of those cells (slices and taint need it);
- **preserves**: everything not listed, including non-volatile registers, the stack below the home space, and all
  memory outside the listed writes. A row that cannot state this is left out and the ABI havoc stays.

Names resolve through T02's `ResolutionSet::by_slot` once T02-M1 lands and through `pe::resolve_import_slots` until
then (per C22); parameter counts are checked against `win32_api::prototype` and, for native APIs, T08's
`native_api.rs` table (per C23). First rows are kernel32 only: `HeapAlloc`, `HeapFree`, `VirtualAlloc`,
`VirtualFree`, `GetProcAddress`, `LoadLibraryA/W`, `GetModuleHandleA/W`, `ReadFile`, `WriteFile`, `CreateFileW`,
`CloseHandle`, `lstrlenA/W`, `lstrcpyA/W`, `MultiByteToWideChar`, `WideCharToMultiByte`, `GetLastError`,
`SetLastError`, `GetTickCount`, `QueryPerformanceCounter`, `IsDebuggerPresent`, `Sleep`, and `ExitProcess`. Rows come
from Microsoft's public API documentation, written as data; no code or table from another tool is copied. Every row
over-approximates. A call whose model is applied adds an `ApiModelApplied{api}` diagnostic, so a result says which
calls it trusted. T07's `call_effects` still narrows an unmodeled call, and T20 and T02 append rows by the same
format and add a test that each row's parameter indices fit the prototype.

### 4.8 Summaries (`sym/summary.rs`)

`RegionSummary` holds `inputs`, `stores`, `outputs` (location → term, with provenance), `exits` (guard plus target:
`Direct va`, `Indirect term`, `Return`, `Call`, or `Fault`), `havocs`, `assumptions`, `precision`, and `completeness`.
`RegionSpec` gives the start VA; a `StopSet` (instruction VAs, `DispatchTo(va)` for VM handlers, `Return`, or
`FirstCall`); an `InputSpec` (symbolic registers and buffers, with roles such as `vm_ctx`, `vip`, and `vsp`); and an
optional `PathSpec`. `FunctionSummary` runs from the entry to every return. It is cached for the life of one
`AnalysisSnapshot`, keyed by `(image sha256, entry va, IR schema, SEMANTICS, REWRITE)`. The desktop gets no reuse until
T15's session worker exists; persistent summaries live in T13's database (per master plan C15).

### 4.9 Reachability and input solving (`sym/reach.rs`)

`reach(&ir::Function, target, &ReachSpec) -> Reach` returns `Reached { input, path, replay }`;
`Unreachable { method, assumptions }`, only when exploration was `Complete` and every path condition to the target is
`Proved` false; or `Unknown { reason, coverage }`.

- **Replay** uses only the public evaluator API: `Machine::default()`, `map_memory` (including a return slot at RSP and
  the read-only pages), and `set_register`, with pointer inputs at distinct arena addresses that overlap only when the
  model needs aliasing; then `run`, and the path rebuilt from `Execution::{branches, switches}` must contain the
  target. A model that depends on a havoc or UF value that replay contradicts gives `Unknown { ModelNotConfirmed(at) }`.
  Replay through local calls (M6) needs `run_to_calls` at `pub(crate)`; that word lands in T03's coordinated evaluator
  change (T03-P2b) with T04's visibility edits, and T09 adds no hook of its own (per master plan C2, D2).
- **Witness.** `solve_input` saves the input as a JSON witness that T08 can feed to a dynamic run. T08 offers targets
  in the owner's order: its built-in disposable sandbox by default, then the analyst's own VM, then this machine only
  as an explicit, warned, not-recommended choice (per master plan Operating constraints). T09 never picks a target and
  never executes the sample.

### 4.10 Static taint and slicing (`sym/cdg.rs`, `sym/slice.rs`, `sym/taint/static_flow.rs`)

**Control dependence.** `cdg.rs` derives control dependence from the post-dominator tree of T04's
`decompile::cfg::BlockGraph::from_layout`, whose virtual exit covers no-return and infinite loops. T09 keeps no
dominator code of its own (per master plan C7, D3). `Unknown` ops and unresolved edges reach the virtual exit with a
diagnostic. **Slices.** `slice::backward(&ir::Function, &frame::Analysis, Criterion, &Budget, Cancellation)` follows
`Ssa` register and flag definitions (phis resolved per predecessor through `register_after`), address operands
including RSP, stack-slot definitions whose byte ranges overlap the read, and control dependence. Address-only slots,
indexed memory, and pointer memory are barriers. `slice::forward` is the dual. Slicing and static taint stay on v1
`flow::Ssa` until the T13 SSA-for-ir2 milestone lands; T09-M12 then reruns them through the `ir2` adapter.

**Static taint.** `taint::static_flow` propagates `u64` label sets (≤ 64 labels per query) through SSA values, stack
cells, and coarsely through pointer regions. Sources: `Argument(n)`, `ApiOutput{api, param}`, `ReturnOf(api)`,
`Memory(range)`, and `Field { root, path }` (per D45, T09-M14). `root` is an `Argument(n)` or `ApiOutput`, and `path`
is up to 4 `i64` offsets: the first `path.len() - 1` offsets each load a pointer from `value + offset`, and the last
offset names the tainted cell, read at its access width. For example `Field { root: Argument(1), path: [0xB8, 0x18] }`
is the data at `*(arg1 + 0xB8) + 0x18`, which is how T20 names an IRP-derived buffer. A load matches when its address
normalizes (4.6) to the same base and offsets; an address that cannot be normalized is not matched and records
`FieldUnmatched`. Sinks: `ApiArgument{api, param}`, `LocalArgument{va, param}`, `BranchCondition`, `IndirectTarget`,
`MemoryAddress`. APIs are named through T02's `ResolutionSet::by_slot` and `catalog::prototype` once T02-M1 lands, and
through `pe::resolve_import_slots` plus `win32_api::prototype` until then (per master plan C22); native APIs use
T08's `native_api.rs` table (per C23). A small T09 sink table (`taint/sinks.rs`) marks which parameters are sizes or destinations. T09-M10 owns the
user-mode memory, string, and process rows; T20 appends kernel rows to the same table (D45) and no sink row lives
outside it. Each tainted
sink is `Bounded{proof}`, `Unbounded{replayed counterexample}`, or `Undecided{reason}`; destination sizes come from
the frame's stack layouts or T06 `TypeRef`s (per C17). This serves the ROADMAP item for calls whose size or
destination is "not bounded by a proven check".

### 4.11 Trace taint and concolic (`sym/taint/trace.rs`, `sym/concolic.rs`)

**Input.** `trait StepSource` yields `Step { seq, tid, va, bytes (≤ 15), reg_writes, mem: [{addr, size, value, rw}] }`;
re-lifting through `ir::lift_decoded` needs the bytes, not a hash. Tests use a concrete-mode step generator in `sym`,
cross-checked against `Machine::run`. The `.altrace` adapter reads `STEP`, a non-critical v1 chunk with its own reader
limit, separate from the event cap, and never trusts the header's budgets (per master plan C9). T08's `ir-emulator`
backend (T08-M9) and range step tracing (T08-M15) produce it.

**Propagation** uses the static semantics. `taint/rules.rs` gives each op's output-byte to input-byte dependence, each
rule checked to over-approximate the free variables of the adapter's terms over byte variables. Registers are
shadowed per byte, memory by sparse 4 KiB pages of `u32` indices into interned label sets. Address and control taint
are opt-in. `Unknown` ops take outputs from the step delta with the union of all live labels, marked `Coarse`.
**Output**, per instruction and block: labels touched, the first occurrence of each label, and the compares and
branches that consume labels, labeled "observed on N runs" with coverage (per C4).
`slice::trace_backward(steps, event)` walks a demanded-location set backward. **Concolic flipping.** Tainted operands
become symbolic and everything else stays concrete. Aletheia negates the branch to flip and solves for a new input,
replayed through the evaluator when the region is fully modeled. Otherwise it becomes a T08 job: region emulation
(T08-M9) first where it suffices, then the analyst's chosen target in the 4.9 order.

**Environment labels (M15).** Path-forcing of anti-analysis checks (T08-M22) needs the flip to solve for the
analysis environment, not for a program input. `Source::Env { kind, id }` marks a value that the environment supplies:
an `rdtsc` or `rdtscp` result, a CPUID register, a PEB or KUSER_SHARED_DATA field read, or an API return that T09-M13's
table models. These labels are symbolic only in concolic mode, never in static taint (M5, M10 results do not change).
`concolic::flip` then returns an `EnvSolution`, a map from env label to value, under per-kind constraints:
timestamp reads are monotonic and their deltas non-negative, CPUID values are limited to the leaf's defined bits, and an
API return is limited to the model's row. The caller replays the solution (T08 applies it as a state edit or a job
plan). A condition no assignment satisfies is `Infeasible` with a solver's answer and `Unknown{no_solver}` without one;
an assignment is never invented.

### 4.12 Public seams

| Seam | Callers |
|---|---|
| `TermPool`, `TermId`, traversal, `canonical_hash`, DAG JSON; `check`, `prove_equivalent`, `CheckContext` | T03, T04, T10, T12 |
| `summarize_region(&ir::Function, &RegionSpec, &Env { image, callees, disasm }, &Budget, Cancellation)` | T03, T06, T07, T12 |
| `resolve_indirect`, `enumerate_values(term, k)`, `bounds(term)` (all M4a) | T03, T06, T12 (T12-M6), T13 |
| `reach`, `solve_input -> Witness` (M4b) | T20 (attack surface, harness inputs), T14, T15 |
| `slice::{backward, forward, trace_backward}`, `taint::{static_flow, trace}` | T06, T10, T12, T15, T18 (decoded-string provenance), T20 |
| `validate_rewrite(before, after, regions) -> Vec<Verdict>` | T03's pass manager (C5), which maps `Verdict` to `Validation` (C4) |
| `ApiModel` table and its row format (M13); `Source::Field` and the sink table (M14, M10) | T02, T20 (append rows), T07, T18 |

They are reached through `AnalysisSnapshot` methods, Python via T14, and the `analyze` modifiers
`--sym-region VA[:STOP]`, `--reach VA`, `--taint SPEC`, `--slice VA:REG`, and `--smt-solver PATH`: one flag and one
optional report field per wiring change, landed one at a time after checking with Codex (per master plan C27).
Differential checks use T03's `differential::{compare, InputPlan}` once T03-P2a lands; T09 adds no input-plan type
(per master plan C6).

### 4.13 Schema, versions, budgets, diagnostics

**Versions.** `sym::SCHEMA_VERSION = 1`, plus separately versioned `x64::SEMANTICS_VERSION`, `ir2::SEMANTICS_VERSION`,
`rewrite::REWRITE_VERSION`, and `taint::RULES_VERSION`, all in cache keys and canonical hashes. **CLI report:** optional
top-level `Report` fields `symbolic`, `reach`, `taint`, and `slices` (the `ir: Option<ir::Function>` precedent), never
inside T04's `DecompiledFunction`. Each carries its versions, the effective budget, `diagnostics`, `precision`, and
`completeness`; values wider than 64 bits are hex.

**Budgets (default / hard cap).** Term-memory caps are estimates until P1 measures bytes per node; M1 revises them.

| Budget | Default / cap |
|---|---|
| Term nodes per pool | 200k / 2M (1M in the desktop worker) |
| States; steps | 4,096 / 65,536; 100k / 1M |
| Loop iterations; call depth | 8 / 256; 8 / 32 |
| Store-log records; alias candidates | 4,096; 8 / 64 |
| Indirect targets, enumerated values | 16 / 256 |
| Exhaustive tier; sampling | 20 free bits; 256 / 65,536 inputs |
| Solver | 2 s / 60 s per query; 512 MiB / 4 GiB; 4 / 64 MiB of query text; 256 / 10,000 queries; 30 s / 600 s per request |
| Trace taint | ≤ 10M steps streamed; ≤ 4,096 shadow pages (64 MiB) |

The desktop worker job (section 2) bounds this further. Each budget stop sets `completeness = partial` and records
`BudgetHit{which}`.

**Diagnostics**, each linked to an instruction when one exists: `Havoc{reason}`, `UnmodeledOperation{variant}`,
`UnknownStopsPath`, `UndefinedFlagRead`, `MemoryWidened`, `AliasAssumed`, `LoopBound`, `BudgetHit`,
`UnresolvedIndirect`, `UnmodeledCall`, `ApiModelApplied{api}`, `FieldUnmatched`, `SolverUnavailable`, `SolverUnknown`, `SolverFailed{exit, stderr_prefix}`,
`ModelNotConfirmed`, `TraceGap`, `LabelSetSaturated`, and `Coarse`.

### 4.14 Security for hostile input

- **Growth and termination:** node budgets, DAG-only serialization, let-bound rendering, the rewrite measure, a visit
  cap, and iterative traversals tested with 1M-node chains. **Hash flooding:** a keyed interning hasher; SHA-256 for
  canonical identity. **Determinism:** no randomness except the reported seed, no `HashMap` iteration.
- **The solver** receives only generated text, never sample strings or paths, under memory, time, and output caps; the
  parser rejects anything outside the expected grammar. It runs locally; nothing leaves the machine.
- **Execution.** T09 executes nothing (4.9). All T09 fixtures are Tier A. A Tier B fixture added later runs on a host
  only behind the developer opt-in flag, which warns; default local runs and hosted CI skip it and record the skip
  (per master plan Operating constraints).
- **The sample is never modified**; harnesses that cut a handler short edit a copy of the IR, never bytes.
  **Cancellation** is checked in every loop, and solver waits poll every 50 ms.

### 4.15 Rejected alternatives

- **In-process Z3 (`z3` crate 0.25.0, MIT):** the bundled build needs CMake, C++, and a large build directory; a
  crashing hostile query would kill the host process; per-query memory caps are reliable only per process; and it
  still could not run inside the one-process desktop job.
- **Equality saturation (`egg`, MIT):** unbounded memory and non-deterministic extraction; possible later as a T03
  search pass under validation. **In-process SAT (`batsat`, MIT):** deferred; the exhaustive tier covers tiny queries.

## 5. Milestones

T09-M4 is split as the master plan recommends (Critical path) and stays as the umbrella id, so existing references
remain valid: a dependency on T09-M4 means both M4a and M4b. M4a is on the devirtualization critical path
(M3 → M4a → M7 → T12-M5). M7, M11, and T12-M6 (`enumerate_values`) need only M4a; M5 and M6 need both halves.

| Id | Deliverable | Acceptance check | Depends on | Size |
|---|---|---|---|---|
| T09-M1 | Terms, rewrites, evaluator, and the x64 adapter (integer ops, exact vector and MXCSR moves, float ops as UFs) for straight-line, call-free regions; `--sym-region` | `tests/sym_msvc.rs::straight_line_summaries_match_native`. <br>• The 12 straight-line `ir_mba.asm` exports agree with `Machine::run` and ctypes on the 264 MBA inputs. <br>• For `signed_div8..64` and the unsigned exports, on 512 seeded inputs: the `Fault` guard holds exactly where the evaluator returns `DivideByZero` or `DivideOverflow`, and the other outputs equal ctypes. <br>• Rewritten terms equal raw terms on 10k terms × 16 assignments. <br>• The op-corpus test over the bytes of the vector and `ir_scalar_*` fixtures (section 2) records no `UnmodeledOperation`. | P1 | M |
| T09-M2 | Verdicts without a solver; `prove_equivalent`; `sym::validate::mba_rule` | • All 10 `MbaRule`s are `Proved{Exhaustive}` at 8 bits. The nine two-operand rules are `Unknown{tested}` at 16, 32, and 64 bits; the one-operand `NotPlusOne` is also `Proved{Exhaustive}` at 16 bits. <br>• A deliberately wrong rule is `Refuted` with a model that re-evaluates false. <br>• The `opaque_copy_zero` branch is `Proved{Rewrite}`. <br>• Attaching these results to T03's reports is T03's change. | M1 | S |
| T09-M3 | SMT backend: printer, persistent subprocess, job limits, re-evaluation | With z3 configured: <br>• All 10 rules are `Proved{Smt}` at 16, 32, and 64 bits. <br>• "`input_square_sign`'s `jl` is never taken" is `Refuted`, and replaying its model reaches `negative`. <br>• Fake `python -I -c` solvers (sleep, garbage, 100 MB of output, crash, allocation beyond a 64 MiB job) each give a typed `Unknown` within timeout + 1 s, and the next query succeeds. <br>• With no solver configured, the test prints an explicit skip. | M2, P2 | M |
| T09-M4 | Umbrella for M4a and M4b (memory, exploration, reach, replay) | Done when M4a and M4b pass | M4a, M4b | (M4a + M4b) |
| T09-M4a | Memory model, exploration with merging, loops, and calls, `PathSpec`, multi-block `summarize_region`, `resolve_indirect`, `enumerate_values`, `bounds` | • `integer_branch_loop` at `/Od` and `/O2`, for each `count` in 0..8, gives complete summaries that equal ctypes on 64 values. <br>• `fixture_vm::reference_fixture` equals `run_lifted` on 64 inputs. <br>• For `ir_indirect.asm`, the target sets equal `indirect.rs` and are complete under SMT. <br>• At `integer_switch`'s table jump (`ir_switch.c`, `/O2`), `enumerate_values` of the selector returns exactly 0–7, complete under SMT, and `bounds` gives [0, 7]. <br>• New `sym_reach.c` alias function: under `Sound` the output is an `Ite` on `p == q` whose two arms equal ctypes for aliasing and distinct pointers; under `DistinctBases` the verdict lists the assumption. | M3, P3 | M |
| T09-M4b | `reach`, `solve_input` witnesses, evaluator replay | New `sym_reach.c` (pointer inputs, JSON ground truth): <br>• `Reached` is confirmed by replay and by ctypes. <br>• One block is `Unreachable{Smt}`. <br>• The alias block is reachable only with p == q. <br>• A loop block gives `Unknown{LoopBound}`. <br>• Each witness round-trips through JSON and replays to the same block. | M4a | M |
| T09-M5 | Static slicing and taint with three-valued sinks | New `sym_taint.c` with JSON ground truth. Sinks are kernel32 `HeapAlloc` and `VirtualAlloc` sizes, plus a `noinline` copy helper with a volatile destination, declared as a `LocalArgument` sink. At `/Od` and `/O2`: <br>• An argument used as a size is `Unbounded`, with a replayed counterexample. <br>• A checked size is `Bounded{Smt}`. <br>• A constant size is untainted. <br>• A size computed by an `Unknown` op is `Undecided`. | P3, M4 | M |
| T09-M6 | Function summaries, cache, interprocedural reach | • Composed summaries for `ir_call_chain.c` and `ir_calls.c` equal ctypes on 256 inputs. <br>• A 3-deep `reach` from `chain_entry` into `chain_leaf` replays. <br>• A second request in the same snapshot hits the cache, and a version bump misses it. | M4; T03-P2b (`run_to_calls` at `pub(crate)`, per C2) | M |
| T09-M7 | `DispatchTo` handler summaries and canonical classes | New `sym_handlers.asm`: a threaded interpreter of six handlers using only lifted ops (`movzx`/`inc rsi`/`jmp qword ptr [rbx+rax*8]`); two pairs compute the same effect with different encodings. <br>• Each summary equals `Machine::run` on 64 random states, run on an IR copy whose dispatch jump is replaced by a return. <br>• Each pair forms one class, proved equivalent. <br>• Distinct handlers stay apart. | M3, M4a | M |
| T09-M8 | Trace taint and trace slicing over `StepSource` | Concrete-mode steps for `observe_strings` and the `ir_string_helpers.asm` decoders, with labels on the 11 `encoded` bytes: <br>• The tainted writes equal the decoded string's `writes` in `decompiled.string_recovery`, minus its terminator store. <br>• The immediate strings carry no labels. <br>• The golden `.altrace` test lands with the T08 adapter. <br>T18 consumes this for decoded-string provenance. | M1; T08-M1 (reader and `STEP` encoding) for the adapter only | M |
| T09-M9 | Concolic branch flipping | A `sym_reach.c` step stream recorded with a wrong input. Flipping yields an input that replay confirms reaches the guarded block. | M8, M3 | M |
| T09-M10 | Review candidates: memory, string, and process API calls whose tainted size or destination is not `Bounded` | On `sym_taint.c` plus a two-function variant: candidates equal the ground truth, with no false negatives. Each candidate links its source, its sink, and its proof, counterexample, or `Undecided` reason. <br>T20 owns the attack-surface workflow around these candidates, harness skeletons, and kernel-mode sources and sinks; T09 keeps the analysis. | M5, M6; M13 (soft: without it calls havoc); T02 (dynamic imports only); T13 (soft) | M |
| T09-M11 | `validate_rewrite` oracle for T03 | • Every changed region of `PredicateReduction.simplified` and `DispatcherReduction.simplified` on `ir_predicates.asm`, `ir_dispatchers.asm`, and `ir_table_dispatchers.asm` is `Proved`, or `Unknown{tested}` with no solver. <br>• Every `MbaChange` on `ir_mba.asm` gets the same treatment. <br>• Three seeded faulty rewrites (a flipped branch target, an MBA constant off by one, a wrong dispatcher hop) are `Refuted`, each with a counterexample replayed through T03's `differential::compare`, so M4b's replay is not needed. | M4a (M3 for 64-bit); T03-P2a | M |
| T09-M12 | `sym::ir2` adapter: `ir2::Function` to terms behind the `Adapter` trait, state keyed by `arch::RegisterFile` (per C1, C21, D5) | • On T13-M2's `ir2_parity` byte-array corpus, each one-instruction function gives equal `canonical_hash` outputs through the v1 and `ir2` adapters, and those terms equal `ir2::eval::Machine` on 256 seeded states. <br>• The straight-line exports of T13-M3's `ir2_integer_ext.c` and `ir2_segments.asm` (MSVC, `#[ignore]`) give summaries equal to `ir2::eval` and ctypes on 256 inputs. <br>• The op-corpus test covers every `ir2::Op` T13-M3 defines with no `UnmodeledOperation`. <br>• M1's integer and division checks rerun through `ir2` with identical results; float and vector coverage follows T13-M4. <br>• Once the T13 SSA-for-ir2 milestone lands, `tests/sym_slice.rs` reruns through `ir2` and the backward slice of RAX at each `ret` of `ir_integer.c` equals the v1 slice, instruction for instruction. | M1; T13-M3; T13 SSA-for-ir2 milestone (the slice rerun only; the adapter does not wait for it) | M |
| T09-M13 | Side-effect API models (4.7a): the `ApiModel` table, its row format, application in `explore`, and `ApiModelApplied` diagnostics | • Unit test: every row's parameter indices and size references fit `win32_api::prototype` for its symbol, names are unique, and the table serializes deterministically. <br>• New `sym_apis.c` (MSVC, `#[ignore]`, links SDK `kernel32.lib`, benign in-repo source, run natively as Tier A per S1), one export per modeled API. With models applied: `lstrlenA`, `lstrcpyA`, and `MultiByteToWideChar` summaries equal the native export on 64 seeded strings. A `HeapAlloc` then `HeapFree` pair keeps an unrelated local and a global as `Proved` unchanged (the same function under ABI havoc loses the global). `ReadFile` into a stack buffer makes only the listed range `ApiOutput`, and a tainted size read from it reaches a `HeapAlloc` sink in M5's way. <br>• A call to an API with no row keeps the ABI havoc and records `UnmodeledCall`. <br>• A row that writes past its declared size is caught by a test that runs the export natively against a guard-padded buffer. | M4a; T02-M1 (soft; falls back to `pe::resolve_import_slots`) | M |
| T09-M14 | `Field` taint source (D45): `Source::Field { root, path }`, matching, CLI spec syntax for `--taint`, sink-table rows may be appended by T20 | New `sym_taint_field.c` with JSON ground truth, at `/Od` and `/O2`, with `struct Outer { long x; struct Inner *in; }` (`in` at 0x8) and `struct Inner { char pad[0x10]; unsigned len; }`: <br>• `Field{Argument(0), [8, 0x10]}` taints `len`, and a `len` used as a `HeapAlloc` size is `Unbounded` with a replayed counterexample, or `Bounded{Smt}` when checked. <br>• `x`, a path with a wrong offset (`[8, 0x14]`), and a store to `len` before the read leave the sink untainted or killed as the ground truth says. <br>• `Field{Argument(1), [0xB8, 0x18]}` parses from the `--taint` text and from JSON, and round-trips. <br>• An address that cannot be normalized records `FieldUnmatched` and does not taint. <br>• Without a solver the result is `Undecided`, never `Bounded`. | M5 | S |
| T09-M15 | Environment labels for concolic flipping (4.11): `Source::Env { kind, id }`, per-kind constraints, `EnvSolution`, replay of a solution through the evaluator | New `sym_env.c` (Tier A DLL, `/NOENTRY`, import-free, `#[ignore]` MSVC): exports whose returned value depends on a branch over an `rdtsc` delta, a CPUID ECX bit, a PEB byte, and a two-value mix `(a ^ (b * 7)) & 0xFF == 0x5A`. With env labels on and a solver, `concolic::flip` returns an `EnvSolution` for each export that the evaluator replays to the other side, and the solutions respect the constraints (a negative TSC delta and a CPUID bit outside the defined set are never returned). Without a solver the mix is `Unknown{no_solver}`. A condition that no assignment satisfies (a PEB byte compared with two different constants on one path) is `Infeasible` with a solver. Static taint on `sym_taint.c` is unchanged byte for byte with the new source kind compiled in. A 1,024-case mutation run on the solution JSON never panics | M9; M13 (soft: API-return labels) | S |

Each milestone also updates `docs/native-analysis.md` and `docs/limits.md`. The UI belongs to T15 and the Python API
to T14. From M12 on, later milestones' fixtures also run through the `ir2` adapter where they lift; explore, summary,
and reach take either adapter through the same trait.

## 6. First work packages

P1, P2, and P4 can start now and run in parallel; P3 waits for T04-P2 (wave 1, per master plan C7 and A8). P1, P2,
and P3 each add a `pub mod` line to `src/sym.rs`, which the first to land creates; `pub mod sym;` in `src/lib.rs` goes
through the coordinator's module-line ledger. Every package follows the master plan's Operating constraints (own
`CARGO_TARGET_DIR`, serialized builds, re-reading shared files before editing). No package touches `src/ir.rs`,
`src/ir/**`, `analysis.rs`, `cli/**`, `tests/ir_msvc.rs`, or `rust/aletheia-app/**`.

**T09-P1 — Term pool, rewrites, evaluator, DAG format.**
- **Goal:** `sym/term.rs`, `sym/rewrite.rs`, `sym/eval.rs`, and `sym/dag.rs` as in 4.2 and 4.3, including
  `canonical_hash` on the existing `sha2` dependency. No adapter yet. **Files:** create `src/sym.rs` and those four
  files. **Do not touch:** `Cargo.toml`.
- **Tests (unit):** a seeded term generator (no new crate) showing rewritten terms equal raw terms on 10k terms × 16
  assignments; every rule exhaustive at widths 1–8; commutative terms built in different orders give the same id and
  hash, also across two pools; a budget overrun returns `TermError::Budget` without panicking; with the budget raised,
  a 1M-node chain evaluates and serializes without stack overflow; a DAG JSON round trip; a measured bytes-per-node
  figure for the budget table.

**T09-P2 — Solver process runner over SMT-LIB text.**
- **Goal:** `trait Solver { fn check(&mut self, script: &SmtScript, limits: &SolverLimits) -> SolverAnswer }`, a
  persistent runner with push and pop, a per-query timeout, a wall-clock kill, restart on failure, and an output cap.
  On Windows copy the approach of `static_worker/windows.rs::{job, launch}` without the AppContainer part and without
  editing that file; elsewhere use the solver's own memory option. Add a bounded s-expression parser and read the
  version with `(get-info :version)`. This runner serves the CLI and library; the desktop broker is decision 9.
- **Files:** create `src/sym/solver.rs`, `src/sym/solver/{process,sexpr}.rs`, and `tests/smt_process.rs`. Edit
  `rust/aletheia-core/Cargo.toml` once to add `Win32_System_JobObjects` and `Win32_System_Pipes` to the existing
  `windows-sys` features. Conflicts: T11-P3 (same `Cargo.toml`) and T08-M7 (`windows-sys` features). `Cargo.lock`
  does not change, because Cargo does not lock features.
- **Tests:** fake solvers as `ALETHEIA_PYTHON -I -c` scripts (sat or unsat with `get-value`, a sleep past the timeout,
  garbage, oversized output, a crash, allocation beyond a 64 MiB job limit); a real Z3 smoke test gated on
  `ALETHEIA_SMT_SOLVER` that prints an explicit skip when unset; parser cases at the depth and size limits.
- **Do not touch:** `term.rs`, `rewrite.rs`, and `static_worker/**`.

**T09-P3 — Control dependence and static backward and forward slices.**
- **Goal:** `sym/cdg.rs` computes control dependence from the post-dominators of T04's
  `decompile::cfg::BlockGraph::from_layout`, with diagnostics for `Unknown` ops and unresolved edges, and builds no
  dominators or post-dominators of its own (per master plan C7, D3). `sym/slice.rs` gives register, flag, address, and
  overlapping stack-slot slices from `flow::Ssa` and `frame::Analysis`, with barrier diagnostics; a criterion at a
  `ret` includes RSP. Only existing `pub(crate)` items are used.
- **Files:** create `src/sym/cdg.rs`, `src/sym/slice.rs`, and `tests/sym_slice.rs`. For MSVC builds, include T17's
  `rust/test-support/msvc.rs` through `#[path]` if T17-P3 has landed, otherwise keep a private copy of the
  `ir_msvc.rs` build helpers in `tests/sym_slice.rs`. Never create `msvc_fixture.rs` (per master plan C30, D21).
- **Tests:** unit tests on hand-assembled bytes (the evaluator tests' `disassemble_linear` pattern): diamond, loop,
  early return, unresolved jump, an `Unknown` op, a stack store and reload, and an 8-byte store read back as 4 bytes.
  An MSVC test on `ir_integer.c` at `/Od` and `/O2` through `AnalysisSnapshot::analyze_ir`: the backward slice of RAX
  at each `ret` is a strict subset of the function's instructions. A soundness check: in an IR copy, replace with
  `Nop` every instruction outside the slice that is not a branch, jump, or return and not the flag definition a kept
  branch reads; `Machine::run` returns the same RAX on 64 seeded `(value, count ≤ 16)` inputs.
- **Do not touch:** `Cargo.toml` and `decompile/cfg.rs`; `ir/flow.rs`, `ir/frame.rs`, and `ir/calls.rs` are read only.

**T09-P4 — Fix the soundness defects in the Python reference `symexec`.**
- **Goal:** track which flags the last flag-writing op wrote, because `_ALU2` lowers `sub` to `SUB` plus `SETFLAG` and
  `dec` to `SUB` with `FL_INCDEC` while `_flag_value` and `_branch_condition` read a stale `last_cmp` (`SUB` now sets
  `last_cmp` as a cmp, `AND` as a test; any other writer, and any predicate reading an unwritten flag such as CF after
  `dec`, gives a fresh boolean). Model `SXT` as `ite(lt(x, 0), x | high_mask, x)` at the destination width. On
  `STORE`, drop cached `mem` entries unless provably disjoint. When a bound stops enumeration with no feasible path,
  return `reachable=True, complete=False`. At a `CALL`, havoc rax, rcx, rdx, r8–r11, the flags, and memory. Move the
  havoc counter into `SymState` and correct the docstring. The Python engine is then frozen as a reference (per master
  plan A15).
- **Files:** modify `aletheia/symexec.py` and `tests/test_symexec.py`. **Do not touch:** `aletheia/ir.py`,
  `dataflow.py`, `simplify.py`, and `artifacts/`.
- **Tests:** one regression per defect: `cmp eax,5; dec ecx; jz` is reachable with `eax != 5`, and `jb` after `dec` is
  unconstrained; `movsx` of 0x80 gives 0xff80; a two-pointer alias case stays reachable; a target beyond the bound is
  not reported unreachable; a constraint on rcx does not survive a call; havoc names match across two runs in one
  process.

## 7. Risks and open decisions

| Risk | Mitigation |
|---|---|
| Semantics drift among the evaluators, the two adapters, the taint rules, and the legacy engines | Each evaluator is the oracle for its IR; every fixture runs differentially; M12 proves v1/`ir2` adapter parity; taint rules are checked against term dependence; T03's migration uses superset tests |
| The IR changes underneath (31 to 57 variants during review) | The open-set arm in 4.5, the op-corpus test, and `SEMANTICS_VERSION` |
| Path explosion and `Ite` growth | Directed search, merge thresholds, hard budgets, an honest `Unknown`, and state and node counts per milestone on the T17 corpus |
| Havoc dominates real code | The havoc rate is a corpus metric; T13 prioritizes the most frequent missing ops; M12 brings T13-M3's integer coverage |
| T09-M4 is on the critical path | The M4a/M4b split; M7, M11, and T12-M6 need only M4a |
| P2 duplicates about 200 lines of unsafe job and launch code | Move P2 onto T14-M13's sandbox crate when it lands |
| Term-memory budgets are estimates | P1 measures bytes per node; M1 revises the caps |
| Solver bugs | Re-evaluation and replay, plus an optional second solver |
| A wrong API model hides an effect and makes a result look proved | Rows state only what the call preserves; `ApiModelApplied` names each trusted call in the verdict's assumptions; the M13 native-run guard test; unmodeled calls keep the ABI havoc |

Shared files: `src/lib.rs` (ledger line); `Cargo.toml` (two features); `evaluate.rs` (one visibility word, in T03's C2
change); `analysis.rs` (`AnalysisSnapshot` methods, coordinated with Codex, one wiring change at a time); `cli/args.rs`
and `cli/report.rs` (T14's router, per C27); the two docs. `tests/ir_msvc.rs` is never touched.

Decisions for the project owner. The master plan carries each one in the row named.

| # | Question | Recommendation | Master plan |
|---|---|---|---|
| 1 | Ship `z3.exe` optionally? | Yes in the CLI bundle, with the MIT notice in `THIRD_PARTY_NOTICES.md` (through T16); desktop only after decision 9 | A12 |
| 2 | Subprocess or in-process solver? | Subprocess, for the reasons in 4.15 | A12 |
| 3 | Default alias policy? | `Sound`; `DistinctBases` is a toggle that shows its assumption | B9 |
| 4 | `crate::sym` or `ir::sym`? | Settled: `crate::sym`, one term type | D1, C3 |
| 5 | Who owns the pass manager? | Settled: T03, with the label mapping; T09 owns `validate_rewrite` and `Verdict` | C4, C5, D22 |
| 6 | Second solver for exported "proved" claims? | Offer `--smt-cross-check`, optional and off by default | A12 |
| 7 | The Python `symexec`? | Fix it (P4), then freeze it | A15 |
| 8 | Persistent summary caches? | In T13's database, never in `.aletheia` files | C15 |
| 9 | Desktop SMT? (Desktop limits block the SMT tier and caching; results stay tier 3 until this lands) | A broker-side solver process in its own job, reached through an inherited pipe, after T15-M3 and T14-M13 | A12, C28 |
| 10 | Adapter after v1? | Settled: `ir2`, as T09-M12 after T13-M3, before ARM64 | A1, C1, D5 |
| 11 | Who owns side-effect API models, and are wrong rows a risk? | T09-M13 owns the table and format; rows over-approximate and are tested against native runs of benign fixtures; T02 and T20 append rows | Known gap 8 |
| 12 | `Field` source kind and the shared sink table | Settled: T09-M14 adds `Field`; T20 appends kernel sink rows to T09's table | D45 |

## 8. Dependencies and licenses

| Dependency | Use | License | Verified |
|---|---|---|---|
| None new for M1, M2, M4–M12 | std, serde, serde_json, thiserror, sha2 (all existing); `ir2` is in-repo (T13) | — | — |
| `windows-sys` 0.59.0 features `Win32_System_JobObjects`, `Win32_System_Pipes` | Solver job and pipes (P2) | MIT OR Apache-2.0 | Yes, rechecked in this revision: the local registry `windows-sys-0.59.0/Cargo.toml` declares the license and both features; the app crate already uses both features. |
| Z3 binary (external, optional) | SMT tier | MIT | Per the original author (upstream `LICENSE.txt`). Not rechecked. |
| `z3` crate 0.25.0 | Rejected in-process option | MIT | Yes, crates.io API, rechecked in review. |
| `easy-smt` 0.3.2 | Possible SMT-LIB driver | MIT OR Apache-2.0 | Yes, crates.io API, rechecked. Job attachment not verified. |
| Bitwuzla (user-supplied binary only) | Alternative solver | MIT | Per its README only. GMP and MPFR (LGPL family) and CaDiCaL not verified. Never bundled. |
| cvc5 (user-supplied binary only) | Alternative solver | BSD-3-Clause | Not verified. Never bundled. |
| `batsat` 0.6.0, `egg` 0.11.0 | Deferred and rejected options | MIT, MIT | Per the original author (crates.io). Not rechecked. |
| `rustc-hash` 2.1.3 | Not adopted: FxHash is unkeyed and the keys come from the sample | Apache-2.0 OR MIT | Yes (local registry); only a transitive `Cargo.lock` entry. |
| angr, Triton, Miasm | Comparison only; no code reuse, no Miasm code consulted | BSD-2-Clause, Apache-2.0, GPL-2.0 | Not verified. |
