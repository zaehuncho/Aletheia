# T04 — AST Construction & Structured Pseudocode

## 1. Outcome

An analyst selects a function, either original or recovered or devirtualized, and reads C. Win64 PE comes first (M1–M14). Everything T13 lifts beyond IR v1 then reaches the same AST through one `ir2` adapter (M15–M20): the x64 rotates, `adc`/`sbb`, FS/GS, and `rep` forms, SIMD and x87, PE32, AArch64, ELF and Mach-O code, and SLEIGH tier-2 targets. Variables have names and carry types where evidence exists. No register or flag traffic remains. Nested `if`, loops, and switches render with `break`/`continue` and short-circuit conditions. A `goto` appears only where flow is irreducible or a budget stopped structuring, and each one states its reason. Every token links to the instructions it came from and says which role each one played. An idiom such as `x / 10` or a folded stack-cookie check shows its proof and can be expanded back to the original form. The analyst can rename, retype, and comment variables and statements. Those edits are saved in the project against instruction anchors and survive reanalysis. An edit that no longer resolves is reported as orphaned and kept. The same AST is available as versioned JSON for scripts and agents. Besides the default C dialect it renders as Evidence (machine detail), compilable C, and JSON. The analyst can also export a selected function or module as compilable C (M21) or a function as LLVM IR text (M22). Each export lists what it could not export and why.

Definition of done:
- On the T17 known-source corpus (MSVC x64 `/Od` and `/O2`), functions without `Operation::Unknown`, unresolved transfers, or a partial frame render with zero register names and zero flag references in the C dialect. Any remaining reference elsewhere is counted in `Metrics` with its VA and reason.
- Summed over the corpus entries, rendered gotos are at most Ghidra's, and every goto has a `FallbackRegion` reason. T04's structure scorer in T17's framework (`score/t04_*.rs`, T17-M4) measures this against T17-M7's Ghidra scorecard at the pinned Ghidra version (per master plan C29). `tools/benchmark/compare_decompilers.py` keeps working on the legacy fields (C19).
- The coverage invariant holds on every fixture: each IR instruction VA is an origin of some AST node or appears in `elided`, with a reason.
- The AST interpreter matches the IR evaluator (`ir::evaluate::Machine::run`, and `ir2::eval` from M15) on at least 64 seeded inputs for every fixture function: leaf functions directly, non-leaf functions with calls compared as ordered events through T03's call-event mode.
- Compilable-C output of in-repo fixtures recompiles and matches the original fixture DLL. These are Tier A fixtures and run natively (per master plan S1). Tier B fixtures run on a host only under the warned developer opt-in (`--tier-b-on-host`, or `ALETHEIA_DYNAMIC_TIER_B_HOST=1` in cargo tests, per C30), which hosted CI ignores; default local runs and hosted CI skip them and record the skip. `--validate` emulates and never runs sample code on the CPU. T04 ships no CLI step that compiles or runs pseudocode; the recompile checks of M12, M21, and M22 are tests.
- Exports: M21 and M22 emit text only. Every function they cannot export is listed with a stable reason, and no exported file contains an `Asm` or `Unresolved` body presented as real code. M21's output recompiles and agrees with the original fixture DLL through T17's recompile scorer. M22's output is accepted by a locally installed LLVM assembler, or the check prints `NOT RUN`.
- Reciprocal division and remainder, signed power-of-two division, stack-cookie, `__chkstk`, prologue/epilogue, and CFG-dispatch folding ship with proofs or cited evidence.
- Variable and statement edits survive reanalysis and save/reopen. A moved-code fixture produces orphan diagnostics and loses no edits.
- Each architecture and format T13 lifts into `ir2` has a T04 milestone with its own acceptance check (M15–M20).
- AST schema v1 is documented and golden-tested, exposed through the CLI and the Python binding, and reflected in `docs/limits.md`.

## 2. Current state

Verified by reading (2026-11-26, files re-opened after Codex's edits to `ir.rs`, `ir/win64*`, `ir/frame*`, `ir/calls*`, `ir/evaluate*`, `decompile.rs`, and `native.rs`; these keep changing, so re-read before each package):
- `rust/aletheia-core/src/decompile.rs`
  - `DecompiledFunction` holds `source`, `warnings`, `source_locations: Vec<SourceLocation { line, address }>`, `control_flow: Option<ControlFlowPresentation { gotos, unresolved_transfers }>`, `irreducible_flow: Option<IrreducibleFlow { regions: Vec<IrreducibleRegion { start_address, instruction_count, entries }>, scan_limited }>`, the three simplification reports, `string_recovery`, and `import_calls`.
  - It declares one child module, `pub(crate) mod native;`.
  - `MappedSource::push_line` is the only link model: one rendered line maps to at most one VA.
  - `decompile()` is the lightweight per-instruction lowering (if-triangles, post-test loops, `_asm("...")` fallback). `AnalysisSnapshot::decompile_and_prepare_ir` uses it whenever the PE machine is not x64, and `recovered.rs::decompile` uses it for x86 snapshots.
- `rust/aletheia-core/src/decompile/native.rs` and `native/{irreducible,short_circuit,switch_loop,terminal_switch}.rs`
  - `render`, `render_with_imports`, and `render_fixture_vm` call `render_with_inputs`. That function builds `ir::flow::Layout`, runs `irreducible::analyze`, builds `Ssa`, and then runs an `Emitter` that writes strings directly. `irreducible::analyze` is an iterative Kosaraju SCC scan with `MAX_WORK = 500_000` and cancellation, which reports multiple-entry cycles, including nested ones. There is no tree between the IR and the text.
  - `Emitter::body` walks instruction indices. Instructions inside a reported irreducible region (`explicit`) are emitted flat. Otherwise it tries, in order, `switch_loop`, `terminal_switch`, `short_circuit` (at most `MAX_CLAUSES = 8`), `shape` (`Shape::{If, IfElse, DoWhile, GuardedDoWhile, LoopWithStep, While}`), and finally `emit_operation`.
  - Shapes require straight-line bodies (`Layout::straight`). `emit_range` and `emit_loop_body` emit flat operations and never recurse into `body()`. The only nesting comes from three places: `GuardedDoWhile` (a `do` inside an `if`), `switch_loop.rs` (guarded switches inside a pre-tested loop), and terminal switches (`MAX_SWITCH_DEPTH = 8`). Anything else nested falls back to labels and gotos. Loops print as `while (true) { … if (c) break; … }`. `emit_short_circuit` always prints at indent 1.
  - `loop_control`, `short_circuit`, and `switch_regions_supported` (both switch planners) decline whenever `function.seh` or `function.cxx_eh` is present.
  - `native.rs` and `decompile.rs` were modified on 2026-11-26 while this spec was reviewed. The other agent is active in these files, and T02-P1 (wave 1) also edits `native.rs::inspect_import_calls`.
  - `native.rs` also renders the v1 scalar, AVX, EVEX, and FP16 operations as text (`scalar_type`, `xmm`, `vector_register_name`, `scalar_operator_name`, `embedded_rounding_name`, `vector_result_assignment`). Any v1 `lower.rs` must cover these variants, even though they print as machine-level statements until M16.
- Conditions and expressions
  - `Emitter::propagated_condition` folds a `Compare` (`Subtract` or `And` only) into its branch. It does so only when the two are adjacent or straight-line connected and the operands are registers or immediates whose SSA definitions are unchanged.
  - The flag write still prints: `tests/fixtures/ir_structured.golden.c` has `flags = test32(ecx, ecx);` directly above `if (i32(ecx) < 0)`.
  - Arithmetic prints as width helpers (`add32(eax, 0x7, &flags)`), and variables are machine registers. Memory prints as `mem32(..)` or `stack32(-0x10)`, or as layout views (`typed_memory_operands`).
- Labels: `Layout::needs_label` (a join, a change of linear run, or the entry VA) prints `L_<va>:` even when the structured form consumed every edge. The golden file has `L_14000100e:` and `L_140001018:` with zero gotos. `ir_msvc.rs` asserts only on `goto L_x` text. One `native.rs` test asserts a label that a goto references (`L_140001008:`).
- Exceptions: `emit_seh_regions` prints C SEH scopes as a comment block. `pe/cxx_eh.rs::Table` (`try_blocks: Vec<TryBlock { handlers: Vec<Catch { type_descriptor_rva, target_rva, .. }> }>`, `ip_states`, `regions`, `unwind_map`) is decoded, but the renderer prints only "C++ exception regions are shown in References."
- Imports: `inspect_import_calls` annotates IAT calls with `win32_api` prototypes (`Parameter.name`) and enum-named constant arguments (`SymbolicArgument`). `ir::calls::CallSite` carries `arguments`, `scalar_arguments`, `stack_arguments`, and observed results, which `direct_call` prints as comments. `pe.rs::resolve_import_slots` and `references::import_slots` (used by `analysis.rs` to build the import map) are `pub(crate)`.
- IR (`ir.rs`, `SCHEMA_VERSION = 1`)
  - There is one `Operation` per decoded instruction, with `Source { va, rva: Option<u32>, byte_len }`. `Operation` now has 56 variants: besides the integer set it carries scalar, AVX, EVEX, FP16, and MXCSR forms (`ScalarMove`, `ScalarArithmetic`, `AvxPackedArithmetic`, `FusedMultiplyAdd`, `EvexPackedUnsigned`, `LoadVector`, and others), and `SetCondition` (SETcc, lifted in `ir/win64.rs`). It still has no ADC/SBB, rotate, or REP-string variant (`Alu` is Add/Subtract/And/Or/Xor; `Shift { count: u8 }` takes only an immediate count, so shifts by `cl` are not lifted). Those instructions become `Operation::Unknown { mnemonic, direct_target }`. `ir.rs` still has `SCHEMA_VERSION = 1`.
  - `ir/flow.rs` (`pub(crate) mod flow`): `Layout` has public `predecessors` and `overlapping` fields and a public accessor `Layout::successors(at) -> &[usize]`. `Ssa` holds reaching definitions for 16 GPR parents plus one flags column (`Definition::{Entry, Write, Phi}`). Every multi-predecessor instruction gets a phi for all 17 columns, without pruning. Phi operands are not stored. `Ssa::register_after(at, gpr)` yields a predecessor's outgoing GPR definition; `Ssa::flags(at)` gives only the incoming flags definition, and no flags after-state accessor exists. There are no def-use lists and no memory SSA.
  - No per-`Operation` read or use set exists in `rust/aletheia-core/src` (grep). T03-P5 creates one in `ir/liveness.rs`.
  - A grep of `rust/aletheia-core/src` found no dominator, post-dominator, or loop-forest code. The only SCC code is `native/irreducible.rs`.
  - `ir/evaluate.rs` (with children `estimate`, `evex`, `scalar`): `Machine::run(self, &Function, max_steps) -> Result<Execution, EvalError>`, with `Execution { machine, steps, branches, switches, return_address }`. A call-event hook already exists but is `pub(super)`: `run_to_calls(function, helpers, max_steps, observe: &mut dyn FnMut(CallVisit, &Machine), cancel)` and `CallVisit { caller, source, steps }` (`run_to_first_call` is test-only). `Flags` fields are `Option<bool>` (undefined flags). `write_memory`, `alu`, and `address` are private. `decompile/eval.rs` needs these made `pub(crate)`, which T03-P2b owns.
  - `ir2.rs` and `arch.rs` do not exist yet. T13-P2 creates them.
- Callers and consumers
  - `analysis.rs::decompile_and_prepare_ir` runs the dispatcher, predicate, string, frame, and MBA passes, then `render_with_imports`. `recovered.rs::decompile` calls `render`. `fixture_vm.rs` calls `render_fixture_vm`.
  - The CLI exposes the result as `cli/report.rs::Report.decompiled`. `bindings/python/src/lib.rs` exposes `Snapshot.decompile`.
  - The app uses only line-to-address maps: `rust/aletheia-app/src/App.tsx` (`Map(line → address)`, plus the `control_flow` and `irreducible_flow` panels) and `src/comparisonRows.ts` (pseudocode comparison). Imported Ghidra pseudocode arrives through `backend_decompilation_at`. A grep found no app code that parses label lines.
  - `compare_decompilers.py` rejects duplicate lines in `source_locations`. It requires `control_flow.gotos` to equal the number of `goto` tokens lexed outside comments and string literals.
- Persistence: `project.rs` schema 1 uses `deny_unknown_fields` and requires an exact schema match. It stores function names, comments, and signatures keyed by function RVA (types limited to `is_signature_type`), call references, visits, recovered artifacts, and bookmarks, including `Bookmark::Code { entry_rva, instruction_rva }`, an existing instruction-level anchor. There are no variable- or statement-level edits. No `journal` module exists yet.
- Evidence for folding:
  - `pe/metadata/tables.rs::LoadConfig` has `security_cookie_rva` and the Guard CF flags and function table (read by `pe/function_catalog.rs::guard_cf`), but no Guard CF check or dispatch pointer.
  - `ir/frame.rs` has `StackRegion::SavedRegister { register }` and `UnwindReport::Matched { info }`. A `StackSlot.width` of `None` marks an address-only (escaping) observation.
  - `pe/metadata/msvc_rtti.rs` has `TypeName`, `VirtualTable`, and `VirtualSlot`. `symbols::demangle` wraps the `demangler` crate (`cpp-msvc`).
- Python reference: `aletheia/structuring.py` builds an `SNode` tree (`NodeKind` SEQ/IF/WHILE/DO_WHILE/SWITCH/BREAK/CONTINUE/RETURN/GOTO/BLOCK) from `immediate_post_dominators` and `natural_loops`. It has labeled multi-level break/continue, `goto_count`, `label_count`, and 23 tests in `tests/test_structuring.py`.
- Tests
  - `native.rs` has 8 unit tests: EVEX masked reads, FP16 lane merges, import enums, the structured golden, loop controls, short-circuit lazy loads, writes between compare and branch, and alternate entries. `decompile.rs` has 7 tests of the lightweight lowering.
  - `tests/ir_msvc.rs` has 55 tests, all `#[ignore]` because they need MSVC (most also need Windows Python `ctypes`). Other test files (`ir_evex_unsigned.rs`, `ir_fp16_integer.rs`, `arm64_semantics.rs`) cover lifting and evaluation, not pseudocode.
  - Relevant fixtures: `ir_irreducible.asm` (`two_entry_cycle`, `nested_two_entry_cycle`; its test asserts `goto L_<entry>` for both entries and `gotos >= 2`), `ir_short_circuit.asm`, `ir_loop_controls.asm`, `ir_loop_switch.asm`, `ir_nested_switch.c`, `ir_seh.c` (`seh_filter`, `seh_cleanup`), `ir_cxx_eh.cpp` (`catch (int)`, `catch (...)`, an unwind destructor), `ir_member_record.cpp` (non-virtual members), `ir_pdb_inheritance.cpp` (a virtual base, no virtual methods), and `ir_constant_division.c`, whose test checks only that `WideMultiply` is lifted and evaluates correctly. `ir_signed_division.asm` and `ir_unsigned_division.asm` use real `idiv` and `div`.
- ROADMAP "Decompiler depth" already ticks: goto and unresolved counts compared with Ghidra, nested terminal switches, break/continue in single-entry loops, short-circuit chains, switches inside pre-tested loops, and multiple-entry cycle detection. Still open: variable recovery, complete structuring, C++ rendering, and all three "Idiom and compiler-artifact recognition" items.

Not verified:
- The "recompiled pseudocode matched N returns" results in `docs/implementation-checklist.md`. That harness uses fixture-specific helpers under `E:/Aletheia-build` and is not in the repository.
- Renderer time and memory at the 10,000-instruction request limit (`analysis.rs::MAX_INSTRUCTION_COUNT`). M14 measures it.
- How the desktop save path rebuilds projects (T11 describes it; this review did not open `src-tauri/src/project.rs`).
- That nothing outside `decompile/` and `ir/` changed meanwhile (`arm64.rs` and `tests/fixtures/arm64/` exist but were not opened). The T18, T19, and T20 specs now exist; the seams below were checked against their text (T18 §4, T19 §4.3, T20 role table), not against code.

## 3. Gap to best-in-class

| Area | Ghidra | IDA Pro / Hex-Rays | Binary Ninja | Aletheia today |
|---|---|---|---|---|
| IR → tree | p-code → block graph collapse → C token tree (ClangToken markup links tokens to p-code ops) | microcode → ctree, a public C++ AST in the SDK | LLIL/MLIL/HLIL; HLIL is an AST | none; text is emitted from instruction indices |
| Structuring | collapse rules, goto insertion on failure | mature, few gotos on compiler output | HLIL structuring, goto fallback | single-level shapes, nested switches (≤ 8), switches in pre-tested loops, ≤ 8-clause short-circuits, multiple-entry cycle detection |
| Variables | HighVariable merging, folding | lvar merging, folding | SSA-based variables | registers and flags |
| Idioms | hundreds of `Rule*` rewrites, including division by constant | extensive | extensive | none in the renderer (MBA and predicates are IR passes) |
| C++ / EH | classes and `this`; try/catch not rendered as blocks (from memory, not re-checked) | strong with type info | moderate | SEH as a comment; C++ EH not rendered |
| Edits surviving reanalysis | database-backed | `lvar_locator` (storage + defining address) | `.bndb` user variables | function-level only |
| ISAs and formats in pseudocode | every SLEIGH processor | x86, x64, ARM, and more | x86, x64, ARM, and more | Win64 x64 through the IR; x86 per-instruction text |

Specialist tools, used as design references only. Their licenses were not checked.
- angr's decompiler uses Phoenix-style structuring plus SAILR (USENIX Security 2024), compiler-aware structuring that reverts the optimizations that create gotos, measured by goto count and CFG edit distance against source.
- rev.ng "combing" removes gotos by duplicating code.
- DREAM ("No More Gotos", NDSS 2015) and its dewolf implementation use reaching-condition restructuring.

Where Aletheia can be clearly better:
1. Evidence per token. Each node records its instructions and their roles (`Defines`, `Reads`, `Controls`, `Folded`, `Scaffolding`). Every fold carries a proof and can be reversed per node.
2. Self-checking output. An AST interpreter is checked against the IR evaluator, and a compilable-C dialect against the original fixture. To our knowledge, none of the three products ships either.
3. Honest per-function metrics, tracked against Ghidra in CI: gotos with reasons, register and flag references left, and elided instructions.
4. An open, versioned, MIT-licensed JSON AST, with edit anchors that report orphans instead of dropping edits.
5. Explicit budgets and diagnostics on hostile control flow, and one AST path for native, recovered, and devirtualized code on every `ir2` architecture.

Where Aletheia is far behind: everything below the "IR → tree" row. That covers variables, folding, idioms, C++, floating point and SIMD, x86-32 and ARM64 (T13 lifts them; M15–M20 render them), types (T06), calling conventions beyond Win64 integers (T07), interprocedural summaries, and decades of idiom tuning. Scale is also unmeasured.

## 4. Design

### Pipeline

```
ir::Function v1 or ir2::Function (M15)   frame / T07 FunctionAbi   Context: imports(T02) names/scaffolding(T05) types(T06) strings+annotations(T18)
        |
  cfg::BlockGraph  dominators, post-dominators, loop forest, irreducible SCCs   (from Layout; from ir2 at M15)
        |
  lower  IR op -> Stmt/Expr, 1:1; flag effects as Intrinsic; Unknown -> Asm + Unresolved
        |
  vars + fold  def-use, pruned phis, phi congruence (P6), flag elimination, propagation, DCE (T03-P5 ir::liveness)
        |
  structure  acyclic/cyclic schemas -> loop refinement -> reaching conditions -> goto fallback
        |
  passes  idioms, scaffolding, EH, presentation; each returns a PassReport with proof
        |
  anchors  apply project edits; orphans become diagnostics
        |
  FunctionAst (arena, schema v1) --> render(dialect) --> text + tokens + legacy source_locations
                                 \-> eval (differential vs ir::evaluate / ir2::eval; tests and --validate)
```

Variables and folding run on the block graph before structuring, because short-circuit formation needs conditions as expressions. Until M4 lands, a condition is a `Comma` of the compare intrinsic and its flag test, the same lazy form `emit_short_circuit` prints today. T03 output arrives as `ir::graph::Graph::materialize -> (ir::Function, OriginMap)` (per master plan C8), so the block graph needs no second input path.

### Module placement (all under `rust/aletheia-core/src/decompile/`)

| Path | Role |
|---|---|
| `ast.rs` (new) | Schema types, arenas, `AST_SCHEMA_VERSION` |
| `ast/check.rs` (new) | Invariants: ids, single parent, depth, coverage |
| `cfg.rs` (new) | Dominators, post-dominators, and loop forest over a generic index adjacency, `pub(crate)`. `from_layout(&Layout)` now, `from_ir2` at M15. One implementation for the suite (per master plan C7, D3, A8): T09-P3 calls its post-dominators for `sym/cdg.rs`, and T03-M6/M7, T10-M4, and T13 use it. A later move under `ir/` is mechanical |
| `lower.rs` (new) | v1 `ir::Function` → flat statements (M1); the `ir2::Function` path at M15 is T04's single `ir2` adapter (per master plan C1) |
| `vars.rs` (new, P6), `fold.rs` (new) | Variable recovery; expression folding |
| `structure.rs` + `structure/{acyclic,cyclic,refine,fallback}.rs` (new) | Structuring |
| `passes.rs` (new) | `AstPass`, `PassReport`, and `FunctionAst` as a T03 `ir::deobf::PassTarget`. AST passes run under T03's manager; T04 adds no second manager (per master plan C5). Before T03-M1 lands, M1–M4 run their fixed stages in order |
| `idioms.rs` + `idioms/{division,scaffolding,minmax,memory,hashes}.rs` (new) | Idioms |
| `eh.rs` (new) | `Try` nodes from `pe::seh::Table` and `pe::cxx_eh::Table` |
| `present.rs` (new) | Constants, strings, identifier sanitizing |
| `anchors.rs` (new) | Edit anchors, application, orphans |
| `eval.rs` (new) | AST interpreter. It reuses `ir::evaluate` memory and flag semantics, which needs `pub(crate)` on `Machine`'s `write_memory`, `alu`, and `address`. T03 owns that edit: it lands in T03-P2b, the one coordinated `ir/evaluate.rs` change with Codex that also adds the call-event hook (per master plan C2, D2). T04 sends T03 the list and does not edit `ir/evaluate.rs`. The `ir2::eval` equivalents for M15 are T13's to expose; T04 does not edit `ir2/` |
| `render.rs` + `render/{tokens,c,evidence,compilable}.rs` (new) | Dialects |
| `export.rs` + `export/{c,llvm,manifest}.rs` (new, M21/M22) | Function and module export, `NotExportable` reporting |
| `native.rs` (existing) | Legacy renderer. Default until M14, then behind `Renderer::Legacy` for one release, then removed |

`decompile()` (x86 lightweight) stays until M17 renders PE32 through `ir2` (per master plan A20).

### `ir2` coverage (M15–M20)

- **One adapter** (C1). `lower.rs` lowers `ir2::Function { insns, ops }` into the same `FunctionAst`. Lowering follows p-code ops (`Copy`, `Load`, `Store`, branches, integer, float, vector, `Intrinsic`, `Unknown { clobbers }`), so ISA specifics are limited to register naming, flag forms, and `Context::abi`. `cfg.rs` gains `from_ir2`. `vars.rs` columns become `ir2` register `Var`s, which P6's dense column index admits without a second algorithm. `Origin` gains an optional `source: SourceOrigin` (`Native`, `Recovered { artifact_sha256 }`, `Bytecode { vm_id, offset }`), an additive field. T12's `ir2` lowering reaches the renderer this way (T12 §4).
- **Flags.** T13's lazy `Flags`/`Cond`/`FlagBit` lower to `Compare` and bit tests through `ir2::cond::condition_of`. Explicit flag registers from SLEIGH lifts go through the same flag elimination as v1.
- **x64 integer completion (T13-M3).** Rotates print `rotl32(x, n)`/`rotr64(x, n)`, defined in `aletheia_rt.h` for compilable C. An `add`/`adc` or `sub`/`sbb` pair over a two-word value prints one double-width operation with a `ClosedForm` proof; otherwise the carry is an explicit term such as `(a < b)`. `setcc` prints the comparison value (v1 already lifts it as `SetCondition`, so M1 renders it). Shifts by `cl` keep the count mask explicit. FS/GS accesses print `__readgsqword(off)`-style intrinsic reads; TEB, PEB, and KPCR field names come through `Context` from T18 and T20 data and are never guessed. `rep` strings print `memcpy`/`memset`/`memcmp`-shaped calls from `Idiom::RepString { op, elem, uses_df }`. System instructions print as intrinsic calls (`__cpuid`, `__rdtsc`). `Unknown { clobbers }` prints `Asm` listing the clobbers.
- **FP and SIMD (T13-M4).** Float variables are `float`/`double`. Unordered comparisons print NaN-correct forms (`!(a >= b)`). `Float2Int { rounding }` prints a cast only for truncation, otherwise a rounding intrinsic. Vector ops (`Lane`, `Shuffle`, `Broadcast`, `Extract`, `Insert`) print Intel intrinsic calls on `__m128`/`__m256` values and are never scalarized.
- **x87 and PE32 (T13-M5).** TOP-normalized `st` slots become `long double` variables; a function with `X87TopUnknown` keeps `Asm` and that diagnostic. PE32 parameters and purges come from T07-M9 through `Context::abi`; without them, stack arguments print as `arg_<offset>` labeled "assumed" (master plan B6).
- **AArch64 (T13-M6).** NZCV conditions through `Cond`; `csel`/`csinc`/`csinv`/`csneg` as ternaries; `madd`/`msub` as `a * b ± c`; bitfield extracts as shift-and-mask; exclusive-monitor retry loops as atomic intrinsics (through `Idiom::Atomic` where T13 tags them; T13 §4.1 names it for x86 `lock` forms); AAPCS64 and Windows ARM64 parameters from T07-M11.
- **ELF and Mach-O (T13-M7/M8).** `analysis.rs`'s `Context` implementation gains a variant over T13's `program::Program`: symbols name functions, PLT/GOT and stub bindings name callees, and SysV parameters come from T07-M10. PE-only folds (`LoadConfig` cookie, Guard CF) are off; other folds apply only where T05 tags spans.
- **SLEIGH tier 2 (T13-M14, feature `sleigh`).** `Semantics::Sleigh` instructions use the same lowering, with register names from the processor spec. A build without the feature renders byte-identically.

### Core types (abridged)

```rust
pub const AST_SCHEMA_VERSION: u32 = 1;
pub struct FunctionAst {
    pub schema_version: u32, pub ir_schema_version: u32, pub entry_va: u64,
    pub signature: Signature, pub variables: Vec<Variable>, pub labels: Vec<Label>,
    pub stmts: Vec<Stmt>, pub exprs: Vec<Expr>, pub body: StmtId,      // u32 arena ids
    pub elided: Vec<Elided>,              // {va, reason: DeadFlags|DeadRegister|Scaffolding|Nop|EncodedByStructure|Folded}
    pub metrics: Metrics, pub passes: Vec<PassReport>, pub diagnostics: Vec<Diagnostic>,
}
pub struct Stmt { pub kind: StmtKind, pub origins: Vec<Origin>, pub duplicate_of: Option<StmtId> }
pub enum StmtKind { Block(Vec<StmtId>), Assign{target: ExprId, value: ExprId}, Eval(ExprId),
    If{cond, then, otherwise: Option<StmtId>}, While{cond, body}, DoWhile{body, cond}, For{init, cond, step, body},
    Loop{body}, Switch{selector, cases: Vec<Case>, default: Option<StmtId>},
    Break{label: Option<LabelId>}, Continue{label: Option<LabelId>}, Goto{label, reason: FallbackReason},
    Label(LabelId), Return(Option<ExprId>), Try{body, handlers: Vec<Handler>}, Asm{va}, Unresolved{kind, va}, Comment(String) }
pub struct Expr { pub kind: ExprKind, pub width: Option<Width>, pub ty: Option<TypeRef>, pub origins: Vec<Origin> }
pub enum ExprKind { Var(VarId), Const{bits: u64, present: Presentation}, Str{va: u64, encoding, text},
    Unary{op, a}, Binary{op, a, b}, Compare{op, signed: bool, a, b}, Cast{to, a}, Load{address, width},
    AddressOf(ExprId), Field{base, offset, name}, Index{base, index, scale}, Call{target: Callee, args},
    Ternary{c, t, f}, Comma(Vec<ExprId>), Intrinsic{name, args}, Idiom{rule, args, original: ExprId, proof: Proof} }
pub struct Origin { pub va: u64, pub role: Role }   // Defines|Reads|Controls|Dispatch|Folded|Scaffolding|Evidence; + optional SourceOrigin at M15
pub enum Proof { ClosedForm{rule}, Solver{verdict}, Sampled{inputs: u32, seed: u64}, Metadata{source} }
```

Arenas keep the JSON nesting depth constant. That avoids serde_json's default recursion limit of 128 on deeply nested hostile input, and it lets passes rewrite in place. Node ids are valid within one AST and are never persisted.

`TypeRef` is T06's `types::TypeRef { library: u16, id: u32 }`; until T06's `types.rs` exists, `ast.rs` carries a placeholder of the same shape plus display text (per master plan C17). `Proof` is a thin mapping onto the one claim-label set T03 owns: proved (method named), tested on N inputs, observed on N runs, heuristic, rejected (per master plan C4, D22).

`Metrics` holds:
- `gotos`, `labels`, `unresolved_transfers`
- `fallback_regions: Vec<{entry_va, reason}>`, where `FallbackReason` is `Irreducible | MultiEntryLoop | ConditionBudget | NestingBudget | ExceptionEdge | UnresolvedEdge | OverlappingInstructions | AlternateEntry`
- `duplicated_stmts`, `register_refs`, `flag_refs` (each with VAs), `variables`, `folded`, `elided`, `max_depth`, `budget_stops`

`ControlFlowPresentation` is derived from `Metrics`. `irreducible_flow` keeps its current semantics (entries, outside predecessors, `scan_limited`), computed from `cfg.rs` SCCs.

### Public seams

```rust
pub struct Request<'a> { pub ir: IrInput<'a> /* V1(&ir::Function) | V2(&ir2::Function) at M15 */, pub frame: &'a ir::frame::Analysis,
    pub original: &'a [disasm::Instruction], pub context: &'a dyn Context,
    pub edits: Option<&'a FunctionEdits>, pub options: Options }
pub fn build(req: Request<'_>, cancel: Cancellation<'_>) -> Result<Built, Cancelled>; // Built { ast, orphans }
pub fn render(ast: &FunctionAst, dialect: Dialect, view: &ViewOptions) -> Rendered;    // text, tokens, source_locations
pub trait Context {                       // implemented in analysis.rs; tracks add methods with defaults
    fn import(&self, slot_va: u64) -> Option<ImportInfo>;          // T02 ResolutionSet::by_slot (C22, D33); pe::resolve_import_slots until T02-M1
    fn callee(&self, va: u64) -> Option<CalleeInfo>;               // T05: name, prototype, noreturn, library
    fn scaffolding(&self, function_rva: u32) -> &[ScaffoldingSpan] { &[] } // T05 (C24)
    fn abi(&self) -> Option<&FunctionAbi> { None }                 // T07: params, ArgBinding, results, call_effects (C20)
    fn data_string(&self, va: u64) -> Option<DataString>;          // references.rs ReferenceDetail::String; T18 adds decoded strings
    fn annotation(&self, va: u64, operand: u8) -> Option<Annotation> { None } // T18 generated annotations
    fn security_cookie_va(&self) -> Option<u64>;                   // LoadConfig.security_cookie_rva
    fn type_hint(&self, anchor: &VarAnchor) -> Option<TypeRef> { None } // T06 TypeReport
}
pub trait AstPass { fn name(&self) -> &'static str;
    fn run(&self, ast: &mut FunctionAst, cx: &PassContext, cancel: Cancellation<'_>) -> Result<PassReport, Cancelled>; }
```

Consumers and providers:
- `DecompiledFunction` gains optional `ast`, `tokens`, `metrics`, and `dialect` fields (`serde(default, skip_serializing_if)`). The AST JSON is opt-in (`analyze --ast`) and is never sent to the app by default.
- `source` and `source_locations` stay (C19). Each line maps to the primary origin of its statement, with unique lines, so `compare_decompilers.py`, `App.tsx`, and `comparisonRows.ts` keep working. `control_flow.gotos` must equal the number of `goto` tokens outside comments and strings in `source`, so a goto's reason is rendered as a comment.
- `Token { start, len, kind, stmt, expr, var }` carries the full many-to-many link. App use of tokens is T15's work (T15-M7, M8).
- T14's `FunctionRef::pseudocode(&Budget, Simplify)` returns `Partial<Rendered>` and optionally the `FunctionAst`.
- T04 offers `ast::structural_hash(&FunctionAst)`, which ignores names, constants, and VAs, for T10 beside its IR+CFG hashes.
- T04 is the renderer owner (per master plan D37). T03-M2's MBA forms render through the AST (an `AstPass` or an IR edit), and T07-M6 lands through `Context::abi` after M5. Neither edits `native.rs`, and both re-target their goldens to AST output.
- T12 output lowers into `ir::Function` now and into `ir2` later, and reuses `build`. T03 registers IR passes before `build` and may register `AstPass`es.
- T09 supplies `prove_equivalent(pool: &mut TermPool, a: TermId, b: TermId, ctx: &CheckContext) -> Verdict`. T04 translates the two `Expr`s into `crate::sym` terms to ask for `Proof::Solver` (C3).
- **T18** (String Recovery & Generated Annotations) owns decoded strings and generated annotations: status-code, window-message, and IOCTL names, PEB/TEB fields, API one-liners (master plan G1, G2). T04 renders them through `Context::data_string` and `Context::annotation`; M5's presentation keeps only the Win32 enum names it has today. T18's `Argument` and `Call` annotation anchors need one more defaulted `Context` method, agreed with T18 when T18-M11 lands (C36); `Operand` anchors use `annotation(va, operand)` as written.
- **T19** (Managed, Script & Embedded Code) owns C# pseudocode from IL and script layers (G5), using T03-M10's IL decoder. Per A30 it builds `FunctionAst`s through its own lowering and reuses `render`, `present.rs`, and anchors. T04 accepts five small hunks, reviewed by T04 and landed inside T19-M3 and T19-M16: a `structure_blocks` entry point over `cfg::BlockGraph`, `ExprKind::Managed` and `StmtKind::Managed`, `VarAnchor::ManagedLocal` and `StackTemp`, and `Dialect::CSharp` and `Dialect::Python`. All are additive within schema v1 (B12). T04 has no managed-code milestone, and the AST interpreter does not model managed nodes.
- **T20** (Attack Surface, Vulnerability Research, Kernel & Firmware Targets) consumes pseudocode for driver dispatch routines and harness skeletons, and supplies kernel names through `Context`.

### Structuring (chosen design)

Phoenix-style iterative structural analysis runs over the block graph in post-order:
- **Acyclic schemas:** sequence, if-then, if-then-else, compound short-circuit conditions (`&&` and `||`, at most 16 clauses), and switch with shared case bodies and fallthrough. Switch case ranges come from `switches::JumpTable`.
- **Cyclic schemas:** while, do-while, `for` (when a step block post-dominates the body), and `Loop` with multiple exits refined into `break`/`continue`. A labeled break or continue is used when the target belongs to an outer loop, as in `structuring.py`.
- **Acyclic regions that fail every schema:** restructure with reaching conditions under a term budget.
- **Return tails:** a return tail of at most 4 statements may be duplicated, at most 64 statements per function, instead of jumping to a shared epilogue (master plan B3). Copies set `duplicate_of` and keep the same origins. This addresses the main MSVC goto source SAILR identifies.
- **Last resort:** pick the edge whose removal makes the region reducible (prefer edges that are neither back edges nor post-dominating), emit `Goto` with a `FallbackReason`, and continue.
- **Cleanup pass:** remove unreferenced labels, drop a goto to the next statement, and invert `if (c) goto L; S; L:` to `if (!c) S`.
- **Exceptions:** EH regions are collapsed as single-entry regions before ordinary schemas, so a `Try` never splits a statement. An edge crossing a region boundary is a fallback with `ExceptionEdge`. Unlike today, EH elsewhere in the function does not disable structuring.

Rejected alternatives:
- **Extending the current pattern emitter.** It is single-level, every shape repeats CFG reasoning, and text output cannot carry token links or edits.
- **Full DREAM-style goto elimination everywhere.** On obfuscated input it blows up conditions and code size, and it hides the irreducibility the analyst needs to see.
- **Wrapping an external decompiler** (Ghidra's C++ decompiler or RetDec). That loses budgets, cancellation, and byte-linked evidence.

### Variables and folding

- **Def-use and phis (P6):** def-use lists map a definition `(instruction index, column)` to its uses over a dense column index (v1: 16 GPRs plus flags; `ir2` register `Var`s at M15). Reads come from T03-P5's use sets; T03 asks T04 to reuse its liveness rather than add a second one. Phi operands come from `register_after` on each predecessor. Phis whose column is dead at the join are pruned, then trivial phis (all operands one definition or the phi itself) are removed. A flags phi that is read is kept with `vars.flag_phi`, because `Ssa` has no flags after-state.
- **Phi congruence:** union-find over phi operands, then split any class whose live ranges interfere. The check uses T04-P2 dominance and is bounded. When in doubt, split.
- **Partial writes:** a 32-bit write zero-extends. An 8- or 16-bit write is a partial update of one variable.
- **Stack slots:** from `frame::Analysis.stack_slots`, a slot becomes a variable only if every access is a fixed offset with a compatible width and no address-only observation (`width: None`) escapes. Otherwise it stays `*(T*)&local_X`.
- **Naming:** argument positions, `local_<off>`, and `vN` in first-def order. Names also come from PDB, T07, and analyst data, and from API prototypes (`hFile = CreateFileW(..)` from `win32_api::Parameter.name`), each with its evidence. Precedence follows master plan C16 (User > Imported > Signature > Analysis > Default); defaults follow B4.
- **Calls:** a call renders as `f(args)`, binding arguments from `CallSite.arguments` and `stack_arguments` plus the import prototype. Consumed setup moves go to `elided` as `Folded`. T07's `ArgBinding` and `setup_insns` replace the local binding when `Context::abi` provides them.
- **Folding:** a single-use, side-effect-free definition is inlined into its use when the definition dominates the use. A memory load additionally needs no store or call on any path between them, checked within a bounded path search. Calls, stores, and volatile-looking accesses (FS/GS-relative accesses from M15) never move.
- **Flags:** a flag definition becomes a `Compare` expression at every reaching use whose operand SSA definitions are unchanged. This generalizes `propagated_condition`. Dead flag writes go to `elided` as `DeadFlags`, with deadness from T03-P5's `ir::liveness::Liveness` through P6.

### Idioms (as `AstPass`es; rewrite only with proof, otherwise annotate)

- **Reciprocal division and remainder:** from the `WideMultiply` high half followed by `Shift`, with an add/sub correction for signed division. Verified closed-form with the Granlund–Montgomery sufficient condition `2^(N+l) ≤ m·d ≤ 2^(N+l) + 2^l` (and the signed analogue) in checked u128 arithmetic. When a 65-bit magic number times the divisor would overflow u128, the kernel declines instead of rewriting.
- **Signed power-of-two division:** a bias-and-shift pattern.
- **min, max, and abs:** from `ConditionalMove`.
- **Scaffolding folding:**
  - Cookie setup and check, CFG check and dispatch calls, and `__chkstk` probes come from T05's `ScaffoldingSpan { function_rva, kind, instructions }` (T05-M2, C24). Until then, cookie folding uses `security_cookie_va` alone.
  - T05-P4 adds the `LoadConfig` Guard CF pointer fields (per master plan D10); T02 resolves import thunks (C24).
  - Prologue and epilogue register saves come from `StackRegion::SavedRegister` with a matched unwind record.
  - Folded scaffolding is hidden in the C dialect, with a one-click expansion that keeps its origins.
- **Memory loops:** inlined `memcpy`/`memset`/`strlen`/`memcmp` loops (M11). REP forms render at M15 from `Idiom::RepString`.
- **Hash and checksum loops:** CRC32, FNV, djb2, and Murmur are annotations, not rewrites. Each cites its constants and VAs. Cipher-structure recognition (master plan G4) would be a later idiom pass after M11; it has no milestone until the owner accepts G4.

### Exceptions, C++, strings, constants

- **SEH:** `Try` nodes cover `__try` with `__except(filter)` or `__finally`, built from `seh::Table.scopes` (`Action::Except`, `Action::Finally`).
- **C++ EH:** `try { } catch (T&)` comes from `cxx_eh::Table.try_blocks` and `ip_states`.
  - Catch type names come from `type_descriptor_rva`, read through `pe/metadata/msvc_rtti.rs` type names and demangled with `symbols::demangle`. `catch (...)` needs neither.
  - Funclet bodies are built as sub-ASTs and placed inline, with establisher-frame offsets mapped to parent locals through unwind data. An unmappable funclet stays a linked reference.
  - `unwind_map` cleanup actions render as destructor-call comments.
- **Virtual calls:** render through T06's `virtual_calls` and `msvc_rtti.rs::VirtualTable` slots.
- **Strings:** data strings become C literals with a token to their VA. Strings that `ir::strings` or T18 recover by evaluation become annotations, not literals, because the buffer may change at run time.
- **Constants:** a deterministic default (masks in hex, small counts in decimal, char literal when compared with a byte), with enum names from `win32_api::associated_enum` and T18 annotations. An analyst override is anchored to the operand.

### Edits and anchors

```rust
pub enum Anchor { Instruction{rva, role}, Operand{rva, operand: u8}, Variable(VarAnchor) }
pub enum VarAnchor { Argument{position: u8}, Stack{entry_offset: i64, width_bits: u16},
                     Register{gpr: Gpr, first_def_rva: u32}, Global{rva: u32} }
```

- **Anchor targets:** anchors refer to original instruction RVAs, never to IR indices or node ids, so T03 rewrites and budget changes keep them valid, as `Bookmark::Code { instruction_rva }` already does. Origins on materialized T03 code are translated through `OriginMap` first; a synthetic-only origin is never an anchor target.
- **Constant format:** `ast.const_format` uses the zero-based decoded operand index and a value of the form `{"format":"signed_decimal"}`. Accepted formats are `hex`, `signed_decimal`, `unsigned_decimal`, and `character`. The current C and Evidence overlays cover direct immediates in moves, integer updates, comparisons, and three-operand IMUL when the renderer can resolve the displayed literal. Folded, implicit, or ambiguous literals can leave an unresolved edit. The original immediate width and executable AST are preserved.
- **Resolution:** an exact match first. For a register anchor, fall back to any class that contains a definition at `first_def_rva` for that GPR. Otherwise the edit becomes an `OrphanEdit` with a reason; it is kept and listed.
- **Persistence:** T11's project schema 2 journal, with no T04 section (per master plan C13, D11, A3). T04 adds `Ext{kind}` entries to `journal::kinds::KNOWN` (`ast.var_name`, `ast.var_type`, `ast.comment`, `ast.const_format`), each with a validator and a per-kind cap (A4). Ops are keyed by RVA plus sample SHA-256 (C13, D13); here `(function_rva, Anchor)`.
  A schema-2 reader must recognize the `instruction` and `operand` target variants to open a journal that uses them.
- **Caps:** 512 edits per function and 1 KiB comments, matching schema 1. Identifiers follow `project::is_identifier`.
- **Shared key:** `VarAnchor` is the one variable identity key, used as T06's `VarKey` and for T07's slot facts (per master plan C18).

### Dialects

| Dialect | Use |
|---|---|
| `c` (default from M4, master plan B2) | Folded and named; scaffolding hidden |
| `evidence` | Today's semantics: widths, flag helpers, no folding. This is the regression baseline and audit view |
| `compilable-c` | Adds an `aletheia_rt.h` prelude (memory accessors, `mul_wide_hi`, rotate, and `unresolved_*` as `abort()`). Tests build it for Tier A fixtures. The analyst may build any output themselves. T04 never builds or runs recompiled output of an analyst's sample. A later step that did would follow the master plan's analyst-flexibility rule: off by default, labeled not recommended, behind a flag that names the risk. M21 exports it as a file |
| `json` | The `FunctionAst` itself |

A Rust-like dialect is deferred (B2). The `render` function leaves room for it.

### Export (M21, M22)

Both exports read a built `FunctionAst`, write new text through `decompile/export.rs` and `export/{c,llvm}.rs`, and never touch the sample. Output goes to a path the analyst names; nothing is sent anywhere. CLI access is `aletheia export --format c|llvm-ir` on T14's router (C27), added as one wiring change checked with Codex first; the core API is `export::{c, llvm}(&[&FunctionAst], &ExportOptions) -> Exported { files, manifest }`.

- **Scope.** A function, or a module: an analyst-chosen function list. In a module, calls between listed functions bind by name; every other callee becomes an `extern` declaration with its T02 or T05 prototype, or an "assumed" `int64_t f(int64_t, ...)` marked as such in a comment.
- **C export (M21).** Uses the `compilable-c` dialect (M12) plus `aletheia_rt.h`, and adds a manifest: function name, entry RVA, ABI notes, and the recompile command (`cl /c`, or `clang` where T17's recipes provide it). Absolute data addresses print as `ALETHEIA_IMAGE(rva)` macros, not raw VAs.
- **LLVM IR export (M22).** A `.ll` file written directly as text, with no LLVM crate or binding. Each AST variable becomes an `alloca` (no phi construction; `mem2reg` is the reader's choice), integer types are `i8`..`i64`, float types are `float`/`double`, memory is `inttoptr` plus `load`/`store`, `Switch` is `switch`, and a `Goto` is a `br`. Target triple and data layout are fixed per architecture in one table. FS/GS reads use address space 257 and 256 (from memory of the LangRef; the llvm-as check catches a wrong form).
- **Not exportable, and how it is reported.** A function is skipped when its AST holds `Asm`, `Unresolved`, an unresolved indirect transfer, a `Try` node (SEH or C++ EH, needs landing pads or `__try`), a vector, x87, or `long double` value before M16/M17 supply types and headers, a `Managed` node, or `check.failed`. The exporter emits only a prototype comment for it (C) or nothing (LLVM), and adds `NotExportable { va, name, reason }` to the manifest and to a banner comment at the top of the file. Reasons are stable ids (`export.asm`, `export.unresolved`, `export.eh`, `export.vector`, `export.x87`, `export.managed`, `export.check_failed`). A module in which every function is skipped yields an empty file plus the manifest. Budget stops (`BudgetStop`) mark a function `export.partial_ast` instead of exporting a flat body.
- **Semantic limits stated in the file header.** Output reproduces the lifted instructions' effects over a flat memory model. It does not reproduce import resolution, relocations, SEH tables, stack-probe behavior, or unlifted instructions. A recompile that agrees on 64 inputs is "tested on N inputs" (C4), never "proved".

### Budgets (in `Options`, defaults shown)

| Budget | Default | On exceed |
|---|---|---|
| blocks | 16,384 (requests cap at 10,000 instructions) | flat AST, `BudgetStop` |
| AST nodes (stmts + exprs) | 262,144 | stop passes; render what exists |
| expression depth | 48 | materialize a temporary |
| statement nesting | 64 | `Goto` with `NestingBudget` |
| reaching-condition terms | 16 per region | `Goto` with `ConditionBudget` |
| structuring iterations | 4 × blocks | fallback for the remaining regions |
| SCC and dominance work | 500,000 units (as `irreducible::MAX_WORK`) | `irreducible_flow.scan_limited`, flat regions |
| variable recovery (P6) | 500,000 units | one variable per definition, `vars.budget` |
| duplication | 4 statements per tail, 64 per function | goto to the shared tail |
| rendered text | 4 MiB / 100,000 lines | truncate with a diagnostic |
| AST JSON in a report | 4 MiB | omit `ast`, add a diagnostic |
| validation | 64 inputs × 100,000 steps (tests); CLI `--validate N`, at most 1,024 | `Sampled{inputs}` records the actual count |

Every loop checks `Cancellation`. Every traversal is iterative, with no recursion on input-controlled depth.

### Diagnostics and partial results

`build` always returns an AST. Partial frames (`frame.partial`), overlapping instructions (`Layout.overlapping`), unresolved edges, and budget stops produce `Unresolved` or `Goto` nodes and a `Diagnostic { code, severity, va, message }`. Codes are stable dotted ids such as `structure.irreducible` or `fold.budget`, so T14 and T17 can count them. `ast/check.rs` runs in debug builds and tests. A violated invariant degrades to the flat AST with `check.failed` instead of panicking.

### Security for hostile input

- **Text in identifiers and comments:** names from exports, PDBs, RTTI, projects, and agents are sanitized to C identifiers (with keyword collisions suffixed) or rendered as escaped comments. Comment text is cleaned of `*/`, newlines, and control characters.
- **String literals:** control, bidi-override, and zero-width code points are escaped as `\x`/`\u`, so rendered text cannot spoof the code (Trojan Source) or break line mapping.
- **Switches:** case counts are bounded by the `switches` limits (`MAX_CASES = 512`), and dense ranges render as `case a ... b` comments in the C dialect.
- **Overlapping or self-modifying layouts:** structuring is disabled region by region with `OverlappingInstructions`.
- **Validation:** `eval` runs inside the evaluator's mapped-memory model and never runs sample code on the CPU, so it needs no sandbox or warning. The sample file is never modified (a hard blocker in the master plan's Operating constraints).

### Versioning

`AST_SCHEMA_VERSION` is independent of `ir::SCHEMA_VERSION`, the `ir2` schema, and the CLI report schema. The AST records `ir_schema_version`. Adding an optional field keeps the version; a breaking change bumps it. The M15–M20 additions (`Origin.source`, float and vector types) are optional fields. A JSON golden of one fixture AST (`tests/fixtures/ast_structured.golden.json`) plus per-dialect text goldens make every schema or rendering change explicit. The AST stays experimental until M13, then additive-only within v1 (master plan B12).

## 5. Milestones

Tests marked `--ignored` need MSVC (and usually Windows Python), like `ir_msvc.rs`; new ones use T17-P3's `test-support/msvc.rs` when it exists (C30). Every milestone also has byte-array unit tests that run under a default `cargo test`. Each CLI wiring change adds one `analyze` flag and one optional report field, lands alone, and is checked with Codex first (master plan C27, Operating constraints). M14 is the second half of the original M2. M15–M20 are the `ir2` adapter milestones that C1 requires. M21 and M22 are the analyst-facing exports.

| id | deliverable | acceptance check | depends on | size |
|---|---|---|---|---|
| T04-M1 | AST schema, `cfg.rs`, flat `lower.rs` over every v1 `Operation` (including `SetCondition` and the scalar, AVX, and EVEX forms, as `Intrinsic` statements that carry the legacy text), Evidence renderer with tokens; opt-in `analyze --ast`, which renders through the AST path and adds the optional `ast` field. The wiring edits `cli/args.rs`, `cli/report.rs`, and `analysis.rs` | Byte-array functions from the `native.rs` and P2 tests: `check::validate` passes and coverage holds. For every non-transfer instruction, the Evidence statement equals the trimmed legacy line or lines that legacy `source_locations` maps to the same VA. Listed exceptions (MBA captures, import annotations) each carry a reason. The same check over every `ir_msvc.rs` function (`--ignored`) | P1, P2; T14-P4 (CLI router, C27) | M |
| T04-M2 | Structurer with nesting, short-circuit at any depth, switches in loops, and labeled break/continue, behind `--ast` (`Renderer::Ast`). The legacy renderer stays the default | Byte arrays: an if inside a while inside a do-while, with a two-level break, renders with 0 gotos. The 23 `test_structuring.py` shapes, re-encoded as byte arrays, pass. On every byte-array case gotos(AST) ≤ gotos(legacy), unresolved counts are equal, `control_flow.gotos` equals the lexed goto count, and coverage holds | M1 | M |
| T04-M3 | AST interpreter and differential harness; `analyze --validate N` as its own wiring change | Each byte-array function agrees with `Machine::run` on 64 seeded inputs: returned registers, memory writes, and the branch trace. Each leaf export in `ir_msvc.rs` agrees (`--ignored`), and each non-leaf export agrees with calls compared as ordered events through T03's call-event mode. A test-only broken fold is detected | M2; T03-P2b (T03 makes the `ir/evaluate.rs` visibility edit, per master plan C2, D2) | M |
| T04-M4 | Flag elimination, folding, register variables on P6, DCE with `elided`; C dialect becomes the default (B2) | A new `ast_structured.golden.c`, for the same bytes as `ir_structured.golden.c`, has no `flags` and no register names. The legacy golden stays unchanged for T03-M5 and T06-M3 (D32). `register_refs = flag_refs = 0` on every fixture function without Unknown ops, unresolved transfers, or a partial frame. The short-circuit test still performs one `Load` per admitted path, counted by the interpreter. M3 still passes, including its non-leaf call-event comparison | M3, M14, P6 | M |
| T04-M5 | Stack-variable promotion, call rendering `f(args)`, API-derived names (B4), string and constant presentation | `ir_stack_calls.c`, `ir_win32_arguments.c`, `ir_calls.c`, and `ir_strings.asm` (`--ignored`) render `local_*`, `f(a, b)` calls with no consumed setup moves, prototype parameter names, and literals with VA tokens. The P5 escaping suite passes | M4, P5; T07-M6 later supplies `ArgBinding` through `Context::abi` (D37); T18 is the provider of decoded strings and generated annotations | M |
| T04-M6 | Idioms 1 (division and remainder, power of two, min/max/abs) and scaffolding folding | Both `ir_constant_division.c` `/O2` exports render a `/ 10` expression with `Proof::ClosedForm`, with no `WideMultiply` statement in C and the original kept in Evidence. Products in `ir_wide_multiply.asm` are not rewritten. The two `/GS /O2` cases in `boilerplate.c` use private arrays and frames over 4 KiB. Their C previews model the normal return and record the cookie and probe statements as scaffolding. Evidence shows those statements. M3 still passes | M4, P4; T05-M2 (`ScaffoldingSpan`, C24; cookie folding can start without it); T05-P4 Guard CF fields (D10) | M |
| T04-M7 | Analyst edits on the AST (rename, retype, comment, constant format), anchors, and orphans as T11 journal `Ext` kinds | Edits survive reanalysis at a different budget and with dispatcher simplification on. A rebuilt fixture with shifted code yields `OrphanEdit`s and loses no data. Edits round-trip through `journal::merge`. Schema-1 projects open. Accepted on core tests; T15-M8 adds the UI afterwards (master plan cycle rule) | M4; T11-M1 (journal, C13) | M |
| T04-M8 | Irreducible flow: reaching conditions, tail duplication, goto fallback with reasons | In `ir_irreducible.asm`, `two_entry_cycle` and `nested_two_entry_cycle` each render exactly one goto with reason `MultiEntryLoop`, and `irreducible_flow` still lists both entries (`win64_irreducible_cycles_match_masm` is updated). Corpus total gotos ≤ Ghidra's on T17-M7's scorecard, measured by T04's structure scorer. Seeded synthetic 10,000-block graphs finish within budget or report `BudgetStop`, on a thread with a 256 KiB stack | M2, M14; T17-M4 (scorer framework), T17-M7 (Ghidra differential) | L |
| T04-M9 | SEH `__try` and C++ `try/catch` nodes with inline funclets; EH no longer disables structuring outside regions | At `/Od` and `/O2` (`--ignored`): `ir_seh.c` (`seh_filter`, `seh_cleanup`) renders `__try/__except` and `__try/__finally`, and `ir_cxx_eh.cpp` renders `try` with `catch (int)` and `catch (...)`. Each handler links to its scope or try-block record RVA. A loop outside a region keeps its `break`/`continue` | M2; T06-M8 optional, for class-typed catches (`int` and `...` need none) | M |
| T04-M10 | C++ rendering: `this`, virtual calls by vtable slot, ctor/dtor recognition | `ir_member_record.cpp` renders `this->count` for `counter::update`. T06-M8's `ir_types_cxx.cpp` renders `obj->method(..)` with vtable-slot evidence | M5; T05-M3 (`names::resolve`); T06-M8 (C++ classes) | M |
| T04-M11 | Idioms 2: memory loops, hash and checksum annotations (REP forms moved to M15) | A new `ast_idioms.c` at `/O1` and `/O2` is recognized. A near-miss suite with altered constants is not annotated | M4 | M |
| T04-M12 | Compilable-C dialect and recompile check, replacing the out-of-tree fixture-specific helpers | Each `ir_msvc.rs` fixture function's output plus `aletheia_rt.h` builds with `cl /Od` and matches the original fixture DLL on the M3 inputs (`--ignored`; Tier A, run natively per S1). T17-M12 wraps the check for corpus variants; Tier B variants run only under the warned `--tier-b-on-host` opt-in (C30), never on hosted CI | M4; T17-P3 (`test-support/msvc.rs`, C30) | M |
| T04-M13 | AST v1 frozen and documented; Python `Snapshot.decompile_ast`; `structural_hash` | Schema golden, a binding test, and an equal hash across a symbol-renamed rebuild | M7; T14-M4 (wheel v2), T14-M7 (`FunctionRef::pseudocode`, C19) | S |
| T04-M14 | AST renderer becomes the default (split from M2); `native.rs` moves behind `Renderer::Legacy` for one release; dangling labels are gone | On every `ir_msvc.rs` fixture (`--ignored`): gotos(AST) ≤ gotos(legacy), unresolved counts are equal, `control_flow.gotos` equals the lexed goto count, and `compare_decompilers.py` accepts the unique-line `source_locations`. `ir_msvc.rs` assertions that change (irreducible `goto L_` entries, remapped-switch `case 1: goto L_`, split-join `goto L_<latch>`) are updated deliberately in the same change, coordinated with T03, T07, and T17-M14, which share the file. Renderer time and peak memory on a generated 10,000-instruction function are recorded in `docs/limits.md` | M2 | S |
| T04-M15 | `ir2` adapter, x86-64 (C1): `lower.rs`, `cfg.rs`, `vars.rs`, and `eval.rs` take `ir2` input; renders T13-M3's integer completion (rotates, `adc`/`sbb`, `setcc`, shifts by `cl`, FS/GS, `rep` strings, system intrinsics) | (a) Every `ir_msvc.rs` function that v1 lifts without `Unknown` renders the same C and Evidence text from `ir2` as from v1, and the interpreter agrees with `ir2::eval` on 64 inputs (`--ignored`). (b) T13-M3's `ir2_integer_ext.c`, `ir2_rep_strings.asm`, and `ir2_segments.asm`: each export has no `Asm` or `Unresolved` statement and no register or flag name in C; rotates print `rotl`/`rotr`, `rep movsb`/`stosb` print `memcpy`/`memset` with `Idiom::RepString` origins, and `gs:[0x60]` prints an intrinsic read; the interpreter agrees with `ir2::eval` on 64 inputs. (c) A byte-array `add rax, rcx; adc rdx, r8` prints one double-width addition with a `ClosedForm` proof | M4; T13-M2 (`ir2::eval`), T13-M3 (v1 freeze, integer completion); T17-P3 | L |
| T04-M16 | `ir2` SSE/AVX floating point and SIMD | T13-M4's `ir2_float.c` (`/O2 /arch:AVX2`, `--ignored`): each export has no `Asm` and no XMM/YMM name in C, and the interpreter agrees bit for bit with `ir2::eval` on 64 inputs including ±0, NaN payloads, ±Inf, and denormals, under round-to-nearest and round-toward-zero. Its compilable-C output, run natively against the fixture DLL (Tier A), agrees on the same inputs; without an AVX2 host that part reports skipped | M15; T13-M4 | M |
| T04-M17 | `ir2` x86-32 (PE32) and x87; PE32 goes through `build`, and the lightweight `decompile()` is deleted (A20) | T13-M5's 32-bit `/arch:IA32` fixtures: each function has no `Asm` and no register, flag, or `st` name in C, and the interpreter agrees with `ir2::eval` on 64 inputs. T13-M5's inconsistent-TOP fixture renders `Asm` with `X87TopUnknown`. T07-M9's `abi_x86.cpp` renders, for each procedure, the convention and `stdcall` purge that T07-M9 checks against the PDB. `decompile_and_prepare_ir` and `recovered.rs::decompile` no longer call `decompile()` | M15; T13-M5; T07-M9 (x86 conventions); T17-M17 (x86-32 MSVC recipes) and T17-P6 (x86 locators) for corpus scoring; T13's and T07-M9's fixtures carry the acceptance check | M |
| T04-M18 | `ir2` AArch64 (ARM64 PE, ELF, and Mach-O code) | T13-M6's committed canary cases and `arm64/ir2_integer.s`/`ir2_fp.s`: no `Asm` and no `x`/`w`/`v` register or NZCV name in C; the interpreter reproduces T13's recorded values and agrees with `ir2::eval` on 64 seeded inputs. T13-M6's byte-array ARM64 PE renders one function per `.pdata` start | M15; T13-M6; T07-M11 (before it, `x0`–`x7` render as positional parameters labeled "assumed", B6); T17-M20 (ARM64 recipes, recorded reference outputs) and T17-P6 for corpus scoring | M |
| T04-M19 | ELF and Mach-O code: `Context` over T13's `program::Program` (symbols, PLT/GOT and stub bindings, SysV parameters); PE-only folds off | T13-M8's GNU ld, LLD, and `ld64.lld` fixtures, on each architecture they cover: each known-source function has no `Asm` and no register name in C, calls through PLT entries and stubs render by bound name, and the interpreter agrees with `ir2::eval` on 64 inputs per leaf function. The Mach-O built with and without `-fixup_chains` renders identical text | M15, M18; T13-M7, T13-M8; T07-M10 (SysV); T17-M18 (ELF and DWARF truth, clang and gcc recipes) and T17-M19 (Mach-O through `ld64.lld`) for corpus scoring | M |
| T04-M20 | SLEIGH tier-2 code (feature `sleigh`) through the same lowering | T13-M14's cross-compiled ARM32/Thumb-2 and RISC-V64 ELF fixtures: each function has no `Asm`, and the interpreter agrees with `ir2::eval` on 64 inputs. A build without the feature renders every other fixture byte-identically | M19; T13-M14 | M |
| T04-M21 | Compilable-C export of a selected function or module: `export/c.rs`, the `NotExportable` manifest, `aletheia export --format c` (one wiring change on T14's router, checked with Codex first), and a recompile-and-compare check through T17's harness | (a) Default `cargo test`, byte arrays: a two-function module exports with its internal call bound by name and one `extern` declaration for an import; a function holding `Asm`, an unresolved indirect jump, or a `Try` node is skipped with `export.asm`, `export.unresolved`, or `export.eh`; no output file contains `_asm(` or `unresolved_` outside the skipped prototype comment; the manifest lists every function exactly once, exported or skipped; the sample file's SHA-256 is unchanged and output is written only to the named path. (b) `--ignored`, MSVC (Tier A, native per S1): for `ir_integer.c`, `ir_calls.c`, and `ir_switch.c` at `/Od` and `/O2`, exporting each function alone and each fixture as a module, then `cl /LD` on the output with the T04-M12 prelude, gives a DLL that T17-M12's recompile scorer finds equal to the original on the M3 input plan (64 inputs); non-leaf functions compare as call-event sequences. Functions reported `NotExportable` are excluded from the comparison and counted, and a test fails if a function the manifest calls exportable fails to compile. (c) A deliberately broken export (one operator flipped in the generated text) is caught by the scorer | M12, M4; M5 (call rendering); M3; T17-M12, T17-P3 (`test-support/msvc.rs`); T14-P4 (router, C27), T14-M1 (`export` command) | M |
| T04-M22 | LLVM IR text export of a selected function: `export/llvm.rs` writes `.ll` directly with no LLVM dependency, reuses M21's scope, manifest, and `NotExportable` reasons, and adds `--format llvm-ir`; local recipe to parse the output with an installed LLVM tool | (a) Default `cargo test`, no LLVM needed: an in-crate line checker (balanced braces, every block ends in one terminator, every label referenced exists, every `%` name is defined before use within the function, all `alloca`s in the entry block) accepts byte-array functions with an if/else, a loop, a `switch`, and a call, and rejects a hand-corrupted copy of each (a deleted terminator, a missing label). Skip reasons match M21's for `Asm`, `Unresolved`, `Try`, and vector values. (b) Local recipe, `--ignored`: with `llvm-as` found on `PATH` or at `ALETHEIA_LLVM_AS` (otherwise the test prints `NOT RUN` through T17-P3's `require_tool`), `llvm-as <file>.ll -o <null device>` exits 0 for every function the manifest calls exportable in `ir_integer.c`, `ir_calls.c`, and `ir_switch.c` at `/Od` and `/O2`, and exits nonzero for the corrupted copies from (a). Where `opt` is also present, `opt -passes=verify -disable-output` passes on the same files. Nothing is executed (no `lli`). (c) The `.ll` header records `target triple`, data layout, and the semantic limits from §4 | M21, M4; T17-P3 | M |

## 6. First work packages

P1, P2, P4, P5, and P6 each add exactly one `mod` line to `rust/aletheia-core/src/decompile.rs`, beside `pub(crate) mod native;`, through the master plan's module-line ledger, and make no other edit there. `decompile.rs` and `native.rs` changed on 2026-11-26 during this review, so rebase before starting.

No package touches `rust/aletheia-app/**`, `ir.rs` or `ir/**` (shared with T03, T09, T13, and Codex), `project.rs` (shared with T06, T11, and T15), `analysis.rs`, `cli.rs`, or `cli/**` (shared with T14), `tests/ir_msvc.rs`, or `Cargo.toml` (no new dependencies). Only P3 edits `native.rs`.

**T04-P1: AST schema and invariant checker.**
- Goal: the `ast.rs` types from section 4 with serde, plus `AST_SCHEMA_VERSION`, `Metrics`, `Diagnostic`, `Origin`, `VarAnchor` (C18), and a placeholder `TypeRef { library, id }` (C17). Also `ast/check.rs::validate(&FunctionAst, Option<&ir::Function>) -> Vec<Violation>`.
- Create: `decompile/ast.rs` and `decompile/ast/check.rs`. Add `pub mod ast;`. `decompile` is a `pub mod`, so the schema becomes public API, documented as experimental.
- Tests (in-file):
  - A serde round trip of a hand-built AST.
  - The checker rejects dangling ids, a node with two parents unless `duplicate_of` is set, depth over budget, and missing coverage.
  - The coverage case uses an `ir::Function` lifted from a byte array. The lift steps `disasm::disassemble_recursive`, `ir::lift_function`, and `frame::recover` are copied, because `native.rs`'s `render_code` helper is private to its test module.
  - A 1,000-level nested AST serializes and deserializes with serde_json defaults.
- Conflicts: T06-P1 (`TypeRef` shape must match). Parallel: yes.

**T04-P2: Block graph and dominance.**
- Goal: `cfg.rs` with a `BlockGraph` over a generic index adjacency, and `BlockGraph::from_layout(&Layout, budget, cancel)`. This is the suite's one dominator implementation (C7).
  - Successors come from the public `Layout::successors(at)`, and unresolved edges from `Function::successors(..).unresolved` (`pub(crate)`). `ir/flow.rs` is not changed.
  - Dominators use Cooper–Harvey–Kennedy. Post-dominators use a virtual exit that covers no-return and infinite loops; T09-P3 calls them for control dependence.
  - The loop forest uses iterative Tarjan SCCs, with headers and irreducible (multi-entry) SCCs flagged.
  - Work is charged against a budget, in the same way `native/irreducible.rs`'s `Budget` is.
- Create: `decompile/cfg.rs`. Add `pub(crate) mod cfg;`.
- Tests:
  - Byte-array functions for a diamond, nested loops, a multi-exit loop, a two-entry loop, an unresolved indirect jump, overlapping instructions, and a block-budget stop.
  - Expected trees are written as constants, matching what `aletheia/structuring.py::immediate_post_dominators` and `natural_loops` define for the same shapes. Python is not run.
  - Byte encodings of `ir_irreducible.asm`'s two functions yield the same regions and entries that `irreducible::analyze` reports.
- Parallel: yes. T09-P3 starts after it lands.

**T04-P3: Label hygiene in the legacy renderer.**
- Goal: emit `L_<va>:` only when an emitted `goto L_<va>;`, `case …: goto L_<va>;`, or the entry jump references it.
  - Do it as a post-pass in `native.rs::render_with_inputs` over `MappedSource`. `native` is a child module of `decompile`, so it can read `MappedSource`'s private fields and `decompile.rs` is not edited.
  - Renumber `source_locations`.
- Modify: `decompile/native.rs` and `tests/fixtures/ir_structured.golden.c` (a deliberate update).
- Tests: a new assertion in the `native.rs` tests that every label line has a referencing transfer and every `goto L_x` has its label. Existing tests keep passing, including `L_140001008:` in `alternate_entries_and_missing_targets_stay_explicit`, which a goto references. `ir_msvc.rs` checks only `goto` text, verified by grep.
- Not startable in wave 0 (master plan wave 1, gated):
  - Codex is editing `native.rs`, and T02-P1 edits `native.rs::inspect_import_calls` in wave 1. Start after that work has merged, one change at a time.
  - Per master plan D32, P3 lands first, and T03-M5 and T06-M3 use the `ir_structured.golden.c` current at that time.
- Parallel: no.

**T04-P4: Constant-division proof kernel and IR matcher.**
- Goal: `idioms/division.rs` with:
  - `prove_unsigned(width, magic: u128, shift, add_fixup) -> Option<u64 /*divisor*/>`
  - `prove_signed(width, magic, shift) -> Option<i64>`
  - The sufficient condition from section 4, in checked u128 arithmetic. A kernel overflow returns `None`.
  - `match_division(&Layout, &Ssa, index) -> Option<DivisionIdiom { sources, dividend, quotient, divisor, signed, remainder: bool }>` for `WideMultiply` high half → `Shift` (→ sign-fix `Shift` + `Update`) sequences. The magic number comes from `flow::constant_written` on RAX's reaching definition.
- Create: `decompile/idioms.rs` and `decompile/idioms/division.rs`. Add `pub(crate) mod idioms;`. `Layout` and `Ssa` are `pub(crate)`, so they are readable without edits.
- Proof tests:
  - Exhaustive 8-bit: every divisor and dividend, signed and unsigned.
  - 16-bit for divisors 2–257 and selected primes. Run these in release, or mark them `#[ignore]` if debug time exceeds about 10 s.
  - 32- and 64-bit boundary sets plus 10,000 seeded samples.
  - Wrong magic numbers (for example `0xCCCCCCCCCCCCCCCC`) are rejected.
- Matcher tests on lifted byte arrays:
  - Unsigned `/10`: `mov rax,0xCCCCCCCCCCCCCCCD; mul rcx; mov rax,rdx; shr rax,3; ret`.
  - Signed `/10`: `mov rax,0x6666666666666667; imul rcx; mov rax,rdx; sar rax,2; mov rcx,rax; shr rcx,63; add rax,rcx; ret`.
  - The 32-bit MSVC forms (`mov eax,0xCCCCCCCD; mul ecx; shr edx,3`).
  - A non-constant `mul` is not matched.
- Do not touch `ir/simplify/**`. Parallel: yes.

**T04-P5: Presentation and escaping helpers.**
- Goal: `present.rs` with `c_string_literal(&str, Encoding)`; `comment_text(&str)`, which neutralizes `*/`, newlines, and controls; `identifier(&str)`, which follows `project::is_identifier` rules read-only (ASCII, leading letter or `_`), suffixes keyword collisions, and is idempotent; and `Presentation` with `default_for(bits, width, context)`.
- Create: `decompile/present.rs`. Add `pub(crate) mod present;`.
- Tests: table cases, plus a sweep over every code point U+0000–U+10FFFF asserting that the output has no raw control, bidi (U+202A–U+202E, U+2066–U+2069), or zero-width character and no newline. Also idempotence and keyword cases.
- Parallel: yes.

**T04-P6: Variable recovery core (def-use lists, pruned phis, phi congruence).**
- Goal: `vars.rs` builds the variable classes M4 renders, independent of the AST types so it lands early and is sized on its own (the master plan review asked for this split).
  - A dense column index: 16 GPR parents plus flags, matching `flow::Ssa`. `ir2` register `Var`s join it at M15.
  - Def-use lists: definition `(instruction index, column)` → use indices, from `Ssa::register(at, gpr)` and `Ssa::flags(at)` at each read. Per-`Operation` reads come from T03-P5's use sets in `ir/liveness.rs`; P6 adds no second table.
  - Explicit phi operands from `Ssa::register_after` on each entry of `Layout.predecessors`.
  - Pruning: drop phis whose column is not live-in at the join (`ir::liveness::Liveness`), then drop trivial phis until none remain. A read flags phi is kept with `vars.flag_phi`.
  - Congruence: union-find over phi operands, then split classes whose live ranges interfere, using T04-P2 dominators. Work is charged against the P6 budget; on exhaustion every definition becomes its own class with `vars.budget`.
  - Partial writes: a 32-bit write starts a new definition (zero-extend); 8- and 16-bit writes update the same class.
- Create: `decompile/vars.rs`. Add `pub(crate) mod vars;`. Read `ir/flow.rs` and `ir/liveness.rs` through their `pub(crate)` APIs only.
- Tests on lifted byte arrays (lift steps copied as in P1): a diamond merging one value gives one class; a loop counter gives one class through its phi; two unrelated uses of `eax` in sequence give two classes; a swap through a temporary across a back edge splits; a call ends the classes of volatile registers; `mov eax, ecx; mov al, 1` stays one class; pruned phi counts per join equal hand-computed constants below 17; a 10,000-instruction straight line finishes under budget; cancellation and a budget stop behave as specified.
- Parallel: after T04-P2 and T03-P5 land (both master plan Set B), beside P1, P4, and P5. If T03-P5 slips, P6 waits.

## 7. Risks and open decisions

Risks:
- **Two renderers drift during the transition.** Mitigation: M1 per-VA text equality, the M2 byte-array gate, and the M14 parity gate (gotos ≤ legacy on every fixture). Remove `native.rs` one release after M14. T03-M2 and T07-M6 render through the AST (D37), so no new work lands in `native.rs`.
- **Concurrent edits.** Codex is active in `decompile.rs`, `native.rs`, and `ir/evaluate.rs`; T02-P1 edits `native.rs`; T03, T06, and T07 plan changes nearby. Mitigation: new code lives in new modules, only P3 edits `native.rs`, T03 makes the evaluator edit (C2), and legacy goldens change only deliberately.
- **IR migration.** After T13-M3, new instruction classes land only in `ir2` (C1). Mitigation: `lower.rs` is the only IR-facing module, so M15 is the one port, and M16–M20 add per-architecture rendering on it. v1 retires once T04 and T07 have ported (T13 §7).
- **Ground truth beyond MSVC PE is planned, not built.** T17-P6/P7 and T17-M17 (x86-32), M18 (ELF), M19 (Mach-O), and M20 (ARM64) now plan those recipes. Mitigation: M17–M20 accept on T13's in-repo fixtures and recorded values; corpus scoring for those targets waits on the T17 milestones.
- **Exports mislead.** Recompilable C or valid `.ll` can look more faithful than it is (unlifted instructions, flat memory, no relocations). Mitigation: skipped functions are listed with reasons, headers state the limits, results are labeled "tested on N inputs", and M21(c) plants a bug to show the scorer sees it.
- **LLVM tooling may be absent.** Hosted and local machines may lack `llvm-as` (T19's review found no LLVM installed on this one). Mitigation: M22(a) runs without it, and (b) prints `NOT RUN` rather than passing silently.
- **Folding changes semantics,** for example by reordering loads across stores or calls, or across aliasing stack pointers. Mitigation: conservative dominance and no-intervening-store rules, the M3 differential harness (non-leaf functions through T03's call-event mode) before M4 merges, and T09 translation validation when it exists. Unproved results are labeled "tested on N inputs".
- **Wrong variable merges produce confident, misleading names.** Mitigation: P6 splits on interference doubt, and each variable's `defs` and `uses` VAs appear in the token hover.
- **Hostile control flow causes condition or duplication blowup.** Mitigation: the budget table, iterative traversals, `BudgetStop` diagnostics, and the M8 random-graph test.
- **Edits orphan when T03 passes or lifting changes move definitions.** Mitigation: anchors on original RVAs with a register fallback, `OriginMap` translation, and visible orphans.
- **Idiom false positives.** Mitigation: rewrite only with a `Proof`. Hash loops are annotations only, and a near-miss suite guards them.
- **Goto count alone rewards bad structure** (deep nesting, duplication). Gotos ≤ Ghidra on `/O2` code may also be out of reach before M8. Mitigation: M14 gates only against legacy; T04's structure scorer also tracks nesting depth, duplication, and a SAILR-style CFG edit distance against source.

Decisions for the project owner (recommendations; none is decided in the master plan yet unless marked):
1. Should the C dialect become the workbench default at M4, with Evidence one toggle away? Recommendation: yes; Evidence stays the regression baseline (master plan B2).
2. Should structuring duplicate small return tails to remove gotos? Recommendation: yes, at most 4 statements per tail and 64 per function, marked and linked to the same bytes (B3).
3. How are AST edits persisted? Settled by master plan A3, C13, and D11: `Ext{kind}` ops in T11's schema-2 journal, with no T04 section.
4. When does the AST JSON become a stable interface? Recommendation: experimental until M13, then additive-only within v1 (B12).
5. Should API-derived and heuristic names be on by default? Recommendation: prototype-derived names on, loop-counter heuristics (`i`, `j`) off (B4).
6. Should self-validation run in the app? Recommendation: tests and CLI `--validate` first, with the app as opt-in later through T15 (B11).
7. Is the x86-32 lightweight `decompile()` kept? Recommendation: until M17 renders PE32 through `ir2` after T13-M5, then delete it (A20).
8. Should Aletheia ship a Rust-like or other dialect? Recommendation: defer until T06 types make it worthwhile (B2).
9. Which track owns the variable identity key? Settled by master plan C18: T04's `VarAnchor`, defined in P1.
10. How many pass managers and proof vocabularies? Settled by master plan C4, C5, and D22: T03's `ir::deobf` manager with `FunctionAst` as a `PassTarget`, and T03's label set; T04's `Proof` is a thin mapping.
11. When does the `ir2` port land? The master plan's Known gap 1 suggests T04 `ir2` work right after T13-M3 (wave 3). Recommendation: M15 after M4 (wave 5), because `ir2` output without registers needs P6 and M4's variable recovery; T12-M7 already assumes T04-M4 (master plan Critical path).
12. Should export skip a function with any unsupported node, or emit a stub body? Recommendation: skip and report (M21, M22); a stub would read as recovered code.
13. Is LLVM IR exported only for one function, or also for modules? Recommendation: one function in M22, as assigned; a module form reuses M21's scope code and can follow.

## 8. Dependencies and licenses

No new crate is required, including for M15–M20. Every proposed module uses the standard library and existing `aletheia-core` dependencies (verified in `rust/aletheia-core/Cargo.toml` and `THIRD_PARTY_NOTICES.md` in this session):
- serde, serde_json, and thiserror: Apache-2.0 OR MIT
- iced-x86: MIT
- demangler (feature `cpp-msvc`, used through `symbols::demangle` for catch and class names): Apache-2.0 OR MIT

Dominators, SCCs, union-find, and u128 proof arithmetic are implemented in-house, which keeps `Cancellation` and budgets on every loop.

Considered and not proposed:
- petgraph (MIT OR Apache-2.0, not verified in this session) has dominator and SCC algorithms. It is not used because its algorithms take no cancellation token or budget.
- Solver-backed proofs come through T09's optional backend, Z3 or Bitwuzla. The ROADMAP calls both MIT; not verified here.

Test-time tools, never redistributed:
- MSVC `cl`/`ml64`, as the existing `ir_msvc.rs` tests already require.
- Ghidra headless (Apache-2.0, not verified in this session) with `tools/ghidra_export/ExportAletheiaAnnotations.java`, through T17-M7.
- Optionally clang (Apache-2.0 WITH LLVM-exception, not verified) for the compilable-C check on non-MSVC hosts. M17–M20 use only the fixtures and toolchains T13 and T07 already name.
- `llvm-as` and `opt` (same license, not verified) for M22's local parse recipe. The analyst installs them; Aletheia neither bundles nor links them, and no LLVM crate is added. LLVM IR syntax is written from the public LangRef (from memory, checked only by M22(b)).

Intel intrinsic names in the M16 rendering are names only; no header or code is copied. Ghidra, angr/SAILR, rev.ng, DREAM/dewolf, and Hex-Rays are design and benchmark references only. No code is copied from them.
