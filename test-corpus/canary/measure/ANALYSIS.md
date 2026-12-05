# Canary wall-chain analysis (current: workbench-reliability @ 0905ed2+, 256 pinned functions)

## Scoreboard progression
- 76151fb baseline: **4/256 C** (proof-or-refuse era)
- e100102 unproven-call fallback: **57/256** — unproven direct/local calls render as
  `fn_<va>(...)` with `/* unproven signature */` instead of refusing the caller
- 0905ed2 opaque-provenance extension: **64/256** — entry-argument provenance,
  either-register admission, memory-load following for non-frame loads

## Current histogram (canary_sweep6.txt, 192 evidence)
partial_frame 71 | unresolved_transfer 37 | unsupported_projection 31 |
unsupported_instruction 21 | exception_handling 21 | unresolved_return 7 |
unsupported_join 3 | unproven_tail_transfer 1

## Degradation architecture (the working philosophy)
Proof-first, degrade-honestly. Where exact proofs succeed the output is precise;
where they fail the renderer emits faithful machine-semantics intrinsics in machine
order rather than refusing:
- unproven calls: `extern uint32_t fn_140001040(); /* unproven signature */`
- memory: `load_u8/load_u64/store_u8/store_u64(address)` intrinsics — intrinsically honest
- volatile-reading callees (rax/r10/r11/flags inputs) and genuinely unmodelable
  shapes still refuse — degradation is never dishonest

## Opaque pointer provenance (stack.rs `opaque_pointer_register`)
A register is proven non-frame when it traces (≤8 hops, register copies) to:
- a call result, or
- a Win64 entry argument register (rcx/rdx/r8/r9), or
- a load from memory that is not directly rsp/frame-pointer based
  (sound because the frame address never escapes a proved function)
Admission: at least one of base/index proven (either-rule). Absolute accesses
keep legacy admission. Width ≤ 64 (xmm copies excluded — separate wall).

## KNOWN LIMITATIONS — the remaining walls
1. **SSA merge blindness** — loop-carried cursors produce phi/merge definitions the
   backward walk cannot cross. Loop-invariant bases *should* trace fine, but
   conservative SSA may insert merges for unchanged registers (UNVERIFIED — probe
   pending). Real fix: forward frame-taint dataflow analysis instead of backward walks.
2. **Spill/reload roundtrips** — `mov [rsp],rcx; mov rcx,[rsp]` — frame-slot contents
   are the exact proof's domain; sometimes promotion eliminates them, sometimes not
   (case-dependent, e.g. constant-index fixtures don't promote).
3. **Arithmetic in chains** — `add/sub` on pointers now followed (either-operand
   provenance, shared hop budget; sound under non-escape since frame addresses
   never materialize as values). `lea` and `and`-masking not yet followed.
4. **partial_frame 71** — rooted in unresolved indirect control flow: missing CFG
   edges from indirect jumps (jump tables) make frame flow analysis incomplete.
   Same root as unresolved_transfer 37. THE structural wall — ~42% of all functions.
5. **xmm copies 16** — movups/movaps/movdqa are lifted (LoadVector/StoreVector) and
   packed.rs models them; the width>64 gate in opaque admission plus expression-layer
   support are the blocker. Struct copies could degrade as paired u64 load/store.
6. **EH cleanup funclets 21** — destructor cleanup ordering needs exact representation;
   degradation would risk silent misordering. Design-level wall.
7. **indirect calls** — Calls::collect handles proof-backed and import-backed indirect
   targets; vtable/function-pointer calls have no opaque indirect-call rendering yet.
   Ghidra emits `(*(code*)ptr)(args)` — the honesty contract allows the same.

## GATE STRUCTURE — why arithmetic-following converted zero canary functions
Measured honestly: the arith walk extension is correct (probe-verified) but the 31
unsupported_projection canary cases do not fail at the opaque gate. The stack proof
verifies memory instructions through two strict paths (stack.rs ~1016-1135):
- **A1 (home-save frames)**: accesses need opaque provenance — this is what the walk serves.
- **A2 (argument-field frames)**: accesses must EXACTLY match a proven field
  (`memory_operand == (field.address, field.width)`). There is no opaque fallback here,
  deliberately: opaque accesses overlapping a promoted field would desynchronize the two
  memory representations (miscompile). Soundly admitting them requires demoting field
  promotion whenever unproven opaque accesses coexist — the mixed-state problem.
  THAT is the real projection-wall implementation, est. a multi-day careful change.
Functions without home saves or with non-field indexed accesses (the UTF/string loops)
land in A2 and refuse at the first non-field access regardless of provenance.
Also unexplored: spill-accesses/checked_write gates further down the walk.

## Verification
1665/1665 lib tests + clippy clean at every commit. Measurement harness:
measure_canary*.sh + ui_classify.py / proj_classify*.py (this directory + repo root).
