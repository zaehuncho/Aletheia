# Analysis limits

Aletheia is an analyst aid, not a verdict engine or containment boundary.

- Packer and protector matches are heuristics. Treat confidence as prioritization, then verify against the cited signals and the binary.
- Zero decoded regular import functions is recorded as context with zero weight in the packed score. Freestanding binaries and files with incomplete import metadata can both produce that observation.
- The Rust decompiler renders Win64 integer IR and a SIMD subset that includes scalar moves, arithmetic, flag comparisons, and signed and unsigned conversions at single and double precision. It also covers SSE and VEX packed moves, comparison masks, signed 32-bit packed conversions, VEX packed floating-point arithmetic, FMA3, F16C half-precision conversions, and SSE and VEX reciprocal estimates. The modeled subset tracks MXCSR, register lanes, and packed memory alignment. Processor-dependent estimates require explicit host evaluation for concrete results. Packed unsigned conversions, FP16 integer conversions, FMA4, general EVEX vector operations, and variadic argument recovery remain open. The x86 renderer uses lightweight lowering. Both the native engine and the Python oracle emit C-like pseudocode.
- Native instruction analysis covers x86 and x64 PE. Original ARM64 PE has a dedicated assembly and bounded integer IR view. ELF and Mach-O coverage is loader mapping inspection.
- Static requests use explicit instruction/mapping budgets and immutable desktop snapshots. Partial traversal, invalid instructions, and external targets carry diagnostics; a completed request is not proof of whole-program coverage. See [native analysis](native-analysis.md).
- UI supersession discards stale results and requests cooperative cancellation of running static work. Native projects save function names, comments, and scalar/pointer signature annotations. Type recovery remains roadmap work.
- Symbolic exploration is bounded and is not a complete SMT proof of reachability.
- Public PDB lookup supplies function symbols. A matching full x64 PDB can supply compound argument layouts and direct and inline CodeView source locations for a selected procedure.
- Dynamic analysis executes the selected binary with the current user's authority. It is a debugger, not a sandbox; use a disposable, snapshotted Windows VM with networking isolated as appropriate.
- The `hv` tree is experimental source. It has not been signed, loaded, or runtime-validated and is excluded from normal release artifacts.

When adding a heuristic, document the evidence it uses, likely false positives and false negatives, and the test corpus that exercises it.

## Native Win64 renderer measurement

A generated PE function ran through the optimized Windows x64 build on a
Ryzen 7 5800X with rustc 1.98.0. The function has one register move, 9,998
immediate additions, and one return. Each measurement used an already
parsed snapshot and included decoding, lifting, and rendering. Each
renderer ran in its own process with one warm-up and 15 timed calls.

| Renderer | Median call time | Peak process working set |
| --- | ---: | ---: |
| Legacy | 29.0 ms | 47.1 MiB |
| Default structured AST | 35.8 ms | 47.1 MiB |

Both renders linked all 10,000 instructions to source lines. At this size
the opt-in AST JSON exceeded its report budget. The report included the full
pseudocode and source locations.
