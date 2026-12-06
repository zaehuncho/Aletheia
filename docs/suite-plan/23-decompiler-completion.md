# Decompiler completion map

Status: accepted by the owner, 2026-12-05. It covers the native Win64 x64 decompiler only: what "done" means, what
stands between today's engine and that bar, and in what order to close it. Phases end when their bar
is measured, not on a date.

Sources:
- the [Tier 1 exit bar](22-engine-stages.md#63-tier-1-exit-bar-decided-by-codex-bus-344-thresholds-proposed);
- the T04, T06, T07 and T17 specs, checked against the code on 2026-12-05;
- a first-refusal census of the frozen `ordinary-v1` corpus at the current head;
- a literature review of structuring, type recovery, decompiler correctness, evaluation and
  incumbent features.

Where a spec's "Current state" text disagreed with the code, the code won.

## 1. Where the engine stands

**Already strong.**
- The AST pipeline is the default renderer. It includes the dominator and SCC analyses, the
  structurer, the variable pass, the C dialect and the AST interpreter.
- Structuring beats Ghidra 12.2 on the frozen corpus: 255 gotos against Ghidra's 269, over 469
  complete pairs (100 against 109 at `/Od`, 155 against 160 at `/O2`). Loops inside Win64 exception
  regions are structured.
- Frame recovery is a proof engine: the alias lattice, induction over self-calls, closed-call
  isolation, entry home saves and fill/copy proofs.
- The corpus scorer recompiles every emitted C function at `/Od` and `/O2` and compares it with the
  native fixture over frozen input plans. It checks returns, memory, call events and callbacks, at
  three arena bases. That is the "validated C" measure the exit bar uses.
- Supporting parts that exist:
  - an MSVC demangler (`symbols::demangle`);
  - relocation-backed RTTI locators and vtable slots (`pe/metadata/msvc_rtti.rs`);
  - library-body identification (`library_functions.rs`);
  - a PDB type catalog (TPI, globals, publics, line records, procedure records);
  - a type library store (`types/library.rs`);
  - an analyst edit journal (rename, retype, comments, constant formats, orphan detection).

**Validated-C score (P0.1, 2026-12-05, commit `ce0f933`).** Against the 80% bar:

| Mode | `/Od` | `/O2` | Total |
|---|---|---|---|
| No PDB | 107 of 235 (45.53%) | 130 of 235 (55.31%) | 237 of 470 |
| Matching PDB | 119 of 235 (50.63%) | 137 of 235 (58.29%) | 256 of 470 |

- The previous recorded score (2026-11-29) was 156 and 163. All of those rows still validate.
- Neither mode has a `diverge` row, and each mode's two scorecards are byte-identical.
- 268 rows reach C without PDBs and 270 with them. The rows that reach C but do not validate are:

| Outcome | No PDB | Matching PDB |
|---|---|---|
| `c_invalid{construct:raw_memory}` | 7 | 8 |
| `c_invalid{origin}` (`MissingCoverage`) | 5 | 0 |
| `oracle_unavailable{direct_call:not_identity}` | 14 | 0 |
| `oracle_unavailable{direct_call:callee_unavailable}` | 4 | 4 |
| `oracle_unavailable{timeout}` | 1 | 2 |

- `not_identity` rows call a function that is not itself a corpus row. Only the matching-PDB score
  links such callees into the candidate, so the no-PDB scorer cannot decide them yet. D3 and D9
  require a tracked cause for every `c_invalid` row and no timeouts.

**What the literature says about the bar.** No published or commercial decompiler shows that its C
is equivalent to the machine code.
- On 23,400 real functions, Hex-Rays output recompiled 58% of the time and behaved like the original
  42% of the time. Ghidra scored 41% and 28%.
- No public MSVC or PE benchmark with ground truth exists.
- A proof-or-refuse decompiler that publishes coverage under test, next to an incumbent run through
  the same harness, would be new.
- The open question the literature cannot answer is what fraction of large, real, optimized
  functions can be validated at all. This map measures that early (P2).

## 2. Definition of done

The decompiler core is done when all of these hold, measured on frozen manifests with every function
in the denominator.

| # | Bar | Measured by |
|---|---|---|
| D1 | Validated C on at least 80% of `ordinary-v1` at both `/Od` and `/O2` (exit bar item 1). | `aletheia-corpus` full score, both symbol modes |
| D2 | Validated C on at least 50% of a frozen SIMD workload manifest (exit bar item 1). | New manifest (P2) |
| D3 | Zero known miscompiles. No `diverge` row. No previously validated row lost. Every `c_invalid` and `recompile_error` row has a tracked cause. | Scorecard delta gate (P0) |
| D4 | Every emitted C function recompiles and matches on its plan, with zero machine register or flag identifiers (exit bar item 2). | Scorer outcome ladder |
| D5 | Every non-C function shows a typed, explained fallback with its first refusal reason, published by family and level (exit bar item 3). | `engines.decompiler` section |
| D6 | Paired Ghidra 12.2 comparison on the same rows. Behavioural agreement and compilable coverage for both tools. Gotos, nesting and duplicated statements per 100 functions. Cold and warm p50/p95 (exit bar item 4). | Ghidra exporter v2 plus the scorer (P4) |
| D7 | Floors on each extra slice: C++ classes, SEH and C++ EH, large functions over 2 KB, CRT-linked and import-heavy code, one non-MSVC compiler (clang-cl). Floors are set after each slice's first frozen baseline, never before. | New manifests (P2) |
| D8 | With a matching PDB, parameter, local and global names and types come from the PDB, scored against PDB truth. Wrong-type count is zero on validated rows. | New type scorer (P3) |
| D9 | Stability. Byte-identical scorecards across two runs. No timeouts. A per-function p95 latency budget. | Existing double-run check, plus timing |

D1 to D6 restate the Tier 1 exit bar. D7 to D9 are additions, so that the claim holds beyond small,
ordinary C functions.

## 3. The refusal landscape at the current head

First refusal per row on `ordinary-v1`, stripped mode: 202 non-C rows out of 470. PDB mode differs in
two rows.

| First refusal | Rows | `/O2` / `/Od` | Root cause |
|---|---|---|---|
| Stack projection | 68 | 26 / 42 | 38 are pointer accesses the provenance walk cannot follow: debug-build reloads of spilled pointers, and loop-carried cursors. 9 are imported calls in frames with home saves. The rest are uninitialized-read checks, incoming-slot proofs and callee-saved save/restore. |
| Partial frame | 62 | 27 / 35 | 45 of 46 traced rows lose a stack-address proof after an unproved call (local, import or indirect). The rest involve indexed local arrays. |
| Unsupported instruction | 54 | 25 / 29 | 45 direct calls whose callee has no proof: a partial callee frame, a recursive or unreached callee, or a missing summary. 8 indirect calls. 1 conditional move. |
| Unresolved return | 7 | 5 / 2 | The return width cannot be fixed: void and helper functions. |
| Tail transfer | 11 | 11 / 0 | Unproved local or import tail calls, dispatch and callback tails. |

Fixes do not simply add up:
- Only the first refusal is recorded, so a fix can expose the next one.
- An unproved call is the shared root of most partial-frame and call rows.
- Six tail rows are also partial frames.
- The `/Od` and `/O2` variants of a function often fail for different reasons.

## 4. Work packages

Sizes:
- **S**: one focused session.
- **M**: several sessions plus an independent review.
- **L**: staged over several weeks, with a commit and review per stage.

Every package that admits new C follows the same validation recipe:
1. Unit tests in `lifted_integers`: positive cases replayed AST against IR, plus pinned refusals.
2. A MASM or C fixture in the ignored MSVC suite, compared natively against recompiled C.
3. Mutation checks: each new proof must be load-bearing.
4. A two-build corpus audit: gains, zero losses, every changed C body reviewed.
5. A full corpus score showing no `diverge` row and no lost validated row.
6. A fresh independent reviewer.

### P0. Measurement first (S–M, blocks everything)

- **P0.1** Re-score the current head on `ordinary-v1` in both symbol modes, so the real starting
  point is known. **Done 2026-12-05**; see section 1.
- **P0.2** Make the scorecard delta a gate: no validated row may be lost and no `diverge` may
  appear. **Done 2026-12-05.** The baselines live in `test-corpus/scores/`, and both full-score
  tests now fail on a lost row or a new divergence.
- **P0.3** Move the refusal census into the repository: a first-refusal reason per row, plus a
  per-site breakdown. Every later package then reports the rows it moved.
- **P0.4** Schedule the full score (nightly or per checkpoint) on a machine with MSVC. Hosted CI runs
  none of the execution-based suites.

Running the corpus fixtures natively was decided in section 6 (decision 1).

### P1. Close the ordinary-code gap (to D1)

Ordered by rows unlocked per unit of risk. Earlier packages unblock later ones.

| WP | Work | Rows in reach | Size | Depends on |
|---|---|---|---|---|
| P1.1 | **Pointer provenance.** Extend the provenance walk through phis (coinductively) and through reloads of a private slot whose only reaching store is an entry argument or a proved pointer. Then triage the nine refusal tests the shelved "outside the frame" attempt broke, one at a time, separating capability pins from safety pins. Image pointers keep going through the image proofs. | ~38 | M–L | P0 |
| P1.2 | **Frame contracts for unproved calls.** Give a call a frame effect without proving the callee: "does not retain or write through frame addresses it was not given", taken from import contracts, callee summaries or the call's arguments. This keeps later reloads `Exact`, not `Possible`. | ~45 | L | P1.1 helps |
| P1.3 | **Callee proof forest, bottom-up.** Prove callees in dependency order: partial callee frames first (shares work with P1.2), then recursive callees through the induction rule, missing summaries, memory-effect bucketing for `/Od` leaves, and void callees (`Call::recover` with no result width). | ~45 | L | P1.2 |
| P1.4 | **Indirect calls and callbacks.** Render calls through a proved function-pointer argument as calls through a typed pointer, with a callback contract (comparators, allocator hooks). | ~8 | M | P1.2 |
| P1.5 | **Tail calls.** Tail-call contracts for local and import tails (copy and fill class), plus dispatch and callback tails. | ~11 | M | P1.2, P1.4 |
| P1.6 | **Small stack sites.** Frame-preserving contracts for more imports. Initialization dataflow for debug-build locals. Incoming-slot and callee-saved edge cases. Repeat-copy tiling. | ~28 | S each | P0 |
| P1.7 | **Returns and odd ends.** Void and helper return inference. Narrow import results in declarations. The conditional-move plan. | ~11 | S–M | — |

P1.1 leaves two residuals, both documented in its module (`render/c/stack/provenance.rs`):
- Joins ignore the branch conditions that choose among their inputs. A value rebuilt by branching on
  the bits of a frame or image address passes. P1.2 takes this with piece 2 of frame track A7: mark
  confinement unknown downstream of a branch on such bits.
- The renderer takes every immediate at its preferred-base value and reads no base relocations. A
  constant the loader relocates is caught only inside the image. MSVC x64 code forms image addresses
  RIP-relatively, so this belongs to the hostile-binaries track as relocation-aware constants.

Bar: D1, with D3 and D4 holding throughout. If 80% is still out of reach after P1, publish the
residual refusal tree and decide with the owner whether a package is missing or whether the
threshold is wrong for this corpus.

### P2. Broaden the evidence (to D2, D7; measures real-world reach)

Each slice:
1. Freeze sources, toolchain, recipes, function identities and input plans before scoring.
2. Select functions by a documented rule that does not look at Aletheia's output.
3. Score a first baseline.
4. Only then set a floor.

| WP | Slice | Why | Size |
|---|---|---|---|
| P2.1 | **Large functions** (over 2 KB, state machines, big switches) | The literature's main unknown is the provable fraction of large optimized code. `ordinary-v1` has a median function of 74 bytes. Do this slice first: its baseline decides how much P1 generalizes. | M |
| P2.2 | **SIMD workload** (math and codec kernels) | Exit bar item 1. The 1,106-function instruction-semantics suite stays separate. | M |
| P2.3 | **C++ classes** (constructors, destructors, virtual calls, templates, STL) | Analysts expect class recovery. No incumbent publishes accuracy on MSVC. | M |
| P2.4 | **SEH and C++ EH** (`/EHsc`, FH3 and FH4, `__try`) | Today any function with an SEH scope falls back to Evidence. | M |
| P2.5 | **CRT-linked and import-heavy code** | Real binaries are mostly this. It exercises library identification and prototypes. | M |
| P2.6 | **clang-cl build** of an existing slice | Checks that proofs are not MSVC-pattern-matched. | S–M |

**Instruction semantics.** Alongside the slices, cross-check instruction semantics against the CPU,
the way InSPECtor did for Ghidra's specs (125 root-cause bugs, 32 in x86-64). Generate operand
variants per instruction form, including destination-equals-source aliasing for vector forms and an
explicit policy for undefined flags. Then compare the IR evaluator against the CPU on our own MASM
harness. Every validated C function inherits these semantics, and the corpus scorer cannot catch a
bug that both sides share.

### P3. Launch-grade features (to D8; the incumbents' table stakes)

Each feature ships behind the same proof-or-refuse rule.

| WP | Work | Notes | Size |
|---|---|---|---|
| P3.1 | **PDB symbols in C.** Read procedure-scope records (`S_LOCAL`, `S_DEFRANGE_*`, `S_REGREL32`, `S_BPREL32`) to name and type parameters and locals. Use TPI records for globals and structs. | Today the catalog reads TPI, globals, publics and procedure records, but not local-variable records. Live ranges mean one variable can have several locations. | M–L |
| P3.2 | **Type scorer.** Score inferred types against PDB truth: (offset, size) layout precision and recall reported separately, signedness on its own, wrong types on validated rows counted. | Exact-match scoring penalizes equivalent types such as `char*` and `uint8_t*`, so score by equivalence class. | M |
| P3.3 | **Evidence-backed type inference without a PDB.** Build our own constraint layer over proven facts: access widths and offsets, signed or unsigned compares, extensions and divides, call and import contracts, and ABI rules. Combine them with a simple lattice. Label every type with its source. Emit raw widths or casts when the evidence is thin. | Do not reimplement the patented Retypd method; review its claims before this design is final. Precision over recall: struct recall is 30–60% in every published system. | L |
| P3.4 | **C++ rendering.** Class names and hierarchies from RTTI. Virtual calls named only when the dynamic type or vtable slot is proven. Recognize constructors and destructors. Use demangled names in C. | RTTI parsing and the demangler exist. No incumbent reliably names `obj->vtbl[k]()` in the output. | L |
| P3.5 | **Exception handling.** Render `__try`/`__except`/`__finally` and `try`/`catch` only when the region boundaries and handler semantics are proven. Anything else falls back. | Today any SEH scope falls back. Only IDA renders C++ EH, and it documents that the output is imprecise on modern MSVC. None of the three incumbents documents `__try` recovery. | L |
| P3.6 | **Library identification in C.** Replace identified CRT and STL bodies with named calls, and verify each match. Fold MSVC scaffolding: security cookie, stack probes, CFG guard checks. | BSim-style fuzzy matching gave a trivial function 454 matches, so every match needs verification. | M |
| P3.7 | **Structuring polish.** Report nesting depth and duplicated statements, as named in the exit bar. Map which MSVC optimizations create our remaining gotos, the MSVC analogue of SAILR's GCC study, and undo them with checked CFG edits. Add a path-oracle structuring fuzzer. | SAILR traced every Hex-Rays goto on GCC code to specific passes. No MSVC mapping is published. | M–L |
| P3.8 | **Interactive edits.** Rename, retype and comment re-render in under a second. Every edit is undoable and survives re-analysis. A retype that would change behaviour is flagged, never applied silently. | The journal exists. Retype-driven re-validation does not. | M |

### P4. Prove it in public (to D6)

- **P4.1** Ghidra exporter v2 (multi-function pseudocode). Recompile Ghidra's output through the same
  scorer to give both tools the same outcome buckets.
- **P4.2** Publish the paired results per slice: Aletheia's validated coverage, its zero-diverge
  record, and Ghidra's behavioural agreement on the same rows. Include timing.
- **P4.3** Optionally, a small user study: do proof markers cut the time experts spend checking
  output against disassembly? The literature shows experts verify suspicious output by hand, but no
  study of verified output exists.

## 5. Not in the decompiler core

These are tracked by their own specs and do not block the core bar:
- the `ir2` lifters and other architectures (x86-32, ARM64, ELF and Mach-O; T04-M15 to M20);
- module and LLVM exports (T04-M21, M22);
- the Python AST binding freeze (T04-M13);
- the pass manager for deobfuscation passes (T03).

The launch scope statement says native Win64 x64 PE.

## 6. Open decisions for the owner

1. **Running corpus fixtures natively. Decided 2026-12-05: yes.** The validated-C measure runs the
   frozen, hash-pinned corpus DLLs and the recompiled candidates on the host, in a job-object child,
   with allowlisted imports. The DLLs are built in-repo from vendored source with no CRT. P0 and every
   bar in section 2 depend on this. Unknown or untrusted binaries are never run this way.
2. **A labelled best-effort view.** Users and incumbents expect C for every function. The current
   policy shows Evidence for refused functions. An earlier experiment that let C degrade on unproven
   calls produced five silent miscompiles and was reverted.

   Choices:
   - keep Evidence only;
   - add a separate, visibly unverified view that never counts as C and never feeds the corpus score;
   - render partial C with marked unproven islands.
3. **Slice floors.** Should D7's floors be fixed now or after each first baseline? This map assumes
   after.

## 7. Risks

- **Provable fraction on real code.** If P2.1 shows that large optimized functions rarely validate,
  the product claim becomes coverage under proof plus an honest Evidence view, not high coverage.
  P2.1 runs early to find out.
- **Shared-semantics blind spot.** The scorer compares against native execution, so lifter bugs that
  affect only Evidence output, or that cancel out, go unnoticed. The instruction-semantics
  cross-check covers this.
- **Proof scope creep.** Every admission so far has needed pinned negative tests. The shelved
  outside-frame attempt failed on exactly that, and it is the reason for the validation recipe.
- **Patent exposure in type inference.** Review the claims before the P3.3 design is final.
- **Corpus overfitting.** Fixes tuned to `ordinary-v1` patterns can fail on new slices. The clang-cl
  slice and the documented selection rules limit this.
