# Aletheia — roadmap

## Objective

Build a defensive reverse-engineering suite centered on a native decompiler.
Start with Windows x64 PE files. Use one project to triage the original sample,
inspect its functions, and revisit recovered code with its analysis evidence
and annotations intact. Each supported analysis stage needs measured coverage
and explicit diagnostics for partial results.

Ship structured decompilation for ordinary PEs first. Then connect the existing
unpacker to the same function views. Prototype devirtualization once the native
intermediate representation (IR) can serve both native code and recovered
bytecode semantics.

Those first stages are delivered as bounded, evidence-linked capabilities. The
goal from here is a full suite with four pillars: decompilation, deobfuscation,
devirtualization, and the reverse-engineering workbench around them. Each
pillar currently handles the patterns its fixtures measure. The
[suite tracks](#suite-goal--shared-analysis-spine) below take them from those
measured patterns to general capability on one shared analysis spine.

The [implementation checklist](docs/implementation-checklist.md) gives the
build order, dependencies, and acceptance checks for this roadmap. The
[suite plan](docs/suite-plan/README.md) holds the per-track designs,
milestones, dependency waves, and open owner decisions for the suite tracks.

## Delivered foundations

- [x] Python PE triage, disassembly, SSA/dataflow, structuring, basic type recovery,
  signatures, project metadata, static viewer, and Ghidra annotation export.
- [x] Rust PE/detector implementation with actual cross-engine fixture comparison.
- [x] Checked optional headers/directories/section backing and bounded import walks.
- [x] Bounded x86/x64 recursive disassembly across executable sections, including
  backward branches, with explicit completion diagnostics.
- [x] Native lightweight pseudocode; direct callees excluded from caller output.
- [x] Tauri/React workbench with correct selected-function navigation and
  generation-scoped results.
- [x] Immutable desktop analysis snapshots, bounded cache, and background worker
  admission. Reanalysis intentionally refreshes file bytes.
- [x] Atomic Python project saves, validated schema-1 metadata, and retained
  analysis identity. GUI project editing/persistence is still separate work.
- [x] Static JSON native CLI example and repeatable local quality-gate runner.

See [native analysis](docs/native-analysis.md) for static interfaces, limits,
and the verified development workflow. Windows dynamic debugging, unpack
detection, and Python import reconstruction provide the starting point for the
unpacker workflow below.

## Next milestone — persistent analyst workflow

Acceptance: open a Windows x64 PE, discover and navigate functions, inspect
assembly/pseudocode/cross-references, rename a function or edit a signature,
then save/reopen without losing annotations or silently changing sample identity.

- [x] Version a native project schema with a sample SHA-256 and user function names.
- [x] Add desktop save/open and function renaming. Reject a changed sample when
  reopening a project or reanalyzing its linked PE.
- [x] Persist per-function comments and support undo and redo for annotation edits.
- [x] Edit and save user signatures. Relink moved samples by SHA-256.
- [x] Merge a metadata-seeded function catalog with saved calls and traversal
  status when a project reopens.
- [x] Navigate observed direct calls in assembly and pseudocode. Save and reopen
  those call sites with the project.
- [x] Seed that catalog from exports, TLS callbacks, Control Flow Guard function
  tables, and exception-directory ranges. Record which source proposed each entry.
- [x] Add outgoing code and data references, with synchronized assembly,
  block-list, and pseudocode selection.
- [x] Verify project persistence in a Windows desktop walkthrough backed by
  native and frontend regressions for hash mismatch, relink, and failed saves.

## First decompiler milestone

Open an ordinary Windows x64 PE, select a function, and read structured C-like
pseudocode with recovered integer arguments, stack locals, and links back to
assembly. Surface unsupported instructions and unresolved edges in the view.

- [x] Use PE exception-directory function ranges where available alongside
  existing function discovery. Preserve the evidence for each candidate.
- [x] Link pseudocode statements back to assembly and structure simple post-test
  loops. Treat alternate entries and partial control flow conservatively.
- [x] Define the native IR contract and implement the integer operations, flags,
  and memory effects needed for a function with arguments, a branch, and a loop.
  Use the Python lifter, SSA passes, and tests as implementation references.
- [x] Lift Win64 signed and unsigned division for all four operand widths.
  Preserve implicit register writes, undefined flags, and instruction links.
- [x] Lift both halves of Win64 `mul` and one-operand `imul`, including the
  high product used by MSVC in optimized integer division.
- [x] Recover Win64 integer arguments and stack locals, and extend structured
  control flow with the native IR. Carry instruction addresses through the IR.
- [x] Use x64 unwind codes (frame register, stack allocation, saved nonvolatile
  registers) as frame-layout evidence for stack locals.
- [x] Show validated `__C_specific_handler` scope-table ranges as try/except
  and try/finally regions in pseudocode.
- [x] Check branches, return values, and supported memory effects against benign
  known-source fixtures built at multiple optimization levels. Keep output
  snapshots for readability and regression review.
- [x] Recover guarded Win64 jump-table switches with case and byte provenance,
  including nested dispatches, two-stage case remapping, and bounds branches
  with a fallthrough default.
- [x] Recover fixed-offset argument layouts with instruction evidence,
  unobserved gaps, and conflicting access widths.
- [x] Recover observed indexed argument elements and preserve stride and
  address-calculation provenance.
- [x] Recover nested pointer layouts and retain each load in the source path.
- [x] Recover stack-local aggregates from active frame-relative bases and
  preserve their field-level evidence.
- [x] Import selected-function compound arguments from matched local Win64
  PDBs in the native CLI and corroborate fields with observed accesses.
- [x] Show declared array shapes and corroborate fixed and indexed operands
  in the matched Win64 PDB report and desktop Types pane.
- [x] Show declared PDB bitfields and corroborate decoded accesses to their
  storage units in the CLI and desktop Types pane.
- [x] Show direct non-virtual C++ base classes from matched PDBs alongside
  the derived type's own fields in the CLI and desktop Types pane.
- [x] Show declared enum names and exact integer values from matched Win64
  PDBs and link supported enum fields and array elements to decoded accesses.
- [x] Show embedded C and C++ record layouts from matched Win64 PDBs and
  link unambiguous fixed-offset and indexed accesses to the nested members.
- [x] Trace local direct-call register inputs with caller and callee provenance.
- [x] Recover single-target indirect calls and jumps through a proven indexed
  address or read-only pointer chain. Preserve every contributing slot.
- [ ] Extend coverage to additional indirect control-flow patterns, compound
  type shapes, and interprocedural analysis.

## Unpacker integration

Packing can hide native code until a loader restores it. Aletheia's unpacker
should capture that code and make it available to the same decompiler, with the
original sample, recovered bytes, and capture evidence linked in the project.

- [ ] Validate the existing Windows unpacker in an isolated guest with the
  known-source [UPX and write-then-execute canaries](test-corpus/README.md).
  Cover detector misses, partial captures, and breakpoint/guard-page interactions.
- [x] Import existing recovered snapshots with sample and artifact identities,
  observed entry, mapped ranges, and available import evidence. Report partial
  mappings and import inventories.
- [x] Attach an existing recovered snapshot to its original PE project. Restore
  the verified link on reopen and inspect the captured code and import evidence.
- [x] Implement bounded native entry capture and user-selected `.alrec`
  export with mappings, available bytes, and provenance.
- [x] Reconstruct declared import slots from captured bytes in existing
  artifacts and link the evidence to decoded call sites.
- [x] Collect module and slot evidence during native captures and verify the
  reconstructed inventory on benign canaries.
  - [x] Verify the declared-table and descriptor-fallback paths with the raw
    and UPX canaries in the offline Windows guest.
- [ ] Arm detection before TLS callbacks run, since they execute before the entry
  point. Record each callback as its own execution point.
- [ ] Follow child processes and cross-process writes (hollowing, mapped sections,
  APC and thread-context injection). Offer the target for capture and link it
  to the parent sample.
- [ ] Port the Python `NtQueryInformationProcess` debug-port interception to the
  native unpacker. Evaluate hardware breakpoints for API hooks so guard-page
  tracking and hooks can stay enabled together.
- [ ] Overlay executed blocks from a dynamic run on the CFG, assembly, and
  pseudocode. Keep multi-stage captures as separate artifacts on one timeline,
  each with the event that triggered it.

## Devirtualization prototype

A virtualized function can remain bytecode interpreted by a custom virtual
machine even after unpacking. The prototype should recover the behavior of a
supported bytecode function and pass it to the shared IR and pseudocode views.

- [x] Start with one purpose-built bytecode VM and benign known-source functions
  that exercise arithmetic, branches, and loops.
- [x] Translate supported bytecode operations into the shared IR, link pseudocode
  back to bytecode offsets, and report unknown operations or unresolved edges.
- [x] Compare the recovered function's observable behavior with the original
  across multiple inputs before extending coverage to other VM designs.

## Backend and format expansion

- [x] Versioned analysis reports with an optional Ghidra headless adapter.
  The Windows workbench accepts reviewed names and supported signatures as
  project edits. Its Decompile pane can open a matching function pseudocode
  report and link its source lines to decoded instructions.
- [x] Compare [function source links](tools/ghidra_export/README.md#compare-function-source-links)
  against Ghidra on verified x86 and x64 PE fixtures. Record traversal limits
  and the measured workload for each engine.
- [x] ELF and Mach-O load mapping inspection with boundary fixtures and
  explicit universal Mach-O slice selection.
- [x] ARM64 PE instruction decoding and source-linked integer IR in the
  Windows workbench, verified against compiler-assembled fixtures.
- [x] Debug-information/type import and language-specific runtime metadata.
  Verified matched x64 PDBs and managed and Go metadata on compiler fixtures.
  - [x] Inspect compound x64 PDB argument layouts in the workbench and link
    corroborated accesses to assembly.
  - [x] Read C++ member-function layouts for `this` and explicit compound
    arguments from matched x64 PDBs. Link fields when the ABI slot is known.
  - [x] Read direct C13 source line tables from matched x64 PDBs and link
    file-backed locations to decoded instructions.
  - [x] Read C13 inline call sites and nested source ranges from matched x64
    PDBs. Link verified range starts to assembly.
  - [x] Resolve procedure IDs in matched x64 PDBs to their declared argument
    types. Retain both record indices and source links.
- [x] Run bounded static jobs with cooperative cancellation when UI requests
  are superseded. Verify a fresh request can run after cancellation.

## Suite workflow improvements

- [x] Apply available symbols in the function catalog and show imported API
  signatures in References and pseudocode. Keep analyst names and types after
  reanalysis.
  - [x] Apply public function names from an identity-matched local PDB.
  - [x] Apply typed signatures from Win32 metadata to resolved named imports.
- [x] Show incoming and outgoing references from the active instruction or
  pseudocode line, including references to imports and strings when resolved.
- [x] Compare analyst-selected functions in original and recovered artifacts.
  Link changed pseudocode lines to each snapshot's addresses and bytes.
- [x] Compare two versions of a sample using evidence for function matches and
  links from changed pseudocode to each version's addresses and bytes.
- [ ] Source Windows API prototypes, constants, and enums from Microsoft's Win32
  metadata (MIT), so imported calls show named, typed arguments and symbolic
  flag values instead of raw integers.
  - [x] Show named prototypes and proven Win64 register enum values on calls
    through file-backed IAT slots. Preserve the metadata and instruction evidence.
  - [x] Extend symbolic evidence to proven stack arguments and to constants
    traced through register copies and immediate bitwise flag updates.
  - [x] Decode proven `MESSAGEBOX_STYLE` combinations using the documented
    flag groups and retain any reserved or unknown bits in hex.
- [x] Fingerprint functions from normalized IR and CFG features, and index saved
  projects so an analyst can ask where a function has been seen before. Offer
  names from strong matches with the score and evidence; never apply them silently.
  - [x] Compare two saved projects using on-demand Win64 function fingerprints.
  - [x] Look up a selected function across a saved-project collection during the
    desktop session, with sample hashes and per-project coverage.

## Analyzer hardening and release trust

Aletheia parses hostile input by design, so a parser bug is a vulnerability on
the analyst's machine. This track doesn't depend on the IR and can start now.

- [ ] Fuzz every parser that reads sample bytes: PE headers and directories,
  imports, resources, the decoder path, and project loading. Seed corpora from
  existing fixtures and turn each crash into a malformed-input regression.
  - [x] Run bounded mutations over native PE metadata and ELF/Mach-O load
    mappings. Check reported ranges against the input bytes and image bounds.
  - [x] Mutate recovered artifacts and fixture VM containers. Verify decoded
    bytes, import source spans, and agreement between direct and lifted VM runs.
- [ ] Run static parsing in a separate low-privilege worker (restricted token or
  AppContainer, job-object memory and CPU limits). A crash or compromise in the
  worker must not reach the UI process or the analyst's files.
- [ ] Review the Tauri command surface, content security policy, and path
  handling so the webview cannot read or write arbitrary files.
- [ ] Warn before dynamic execution when the host does not look like a disposable
  VM, and require explicit confirmation. Do not present VM detection as reliable.
- [ ] Authenticode-sign installers, publish an SBOM, and attach build-provenance
  attestations next to `SHA256SUMS.txt`.
  - [x] Stage both Windows installers and dependency inventories by version.
    Require tag-bound provenance verification before the release upload.

## Native parity for Python-only analysis

The workbench shows less than the Python engine already recovers. Port these in
order of analyst value, using the same Python/Rust fixture comparison as the PE
parser and detector.

- [x] Strings (ASCII and UTF-16LE), resources, and the sliding-window entropy map.
  The desktop links findings to pinned bytes and available instruction references.
- [x] Byte-pattern and structural signatures for crypto constants, AES instructions,
  and a scalar rotation sequence. The desktop links hits to byte ranges and
  available instruction and function evidence.
- [ ] Public PDB symbols and the import-reconstruction path for dumps.
- [ ] The behavior timeline, shown in the Dynamic pane with links to call sites.
- [x] Compare saved projects with function identity evidence, side-by-side
  pseudocode, and separately linked instruction bytes.

## Triage depth

- [x] Exports, delay-load imports, TLS callbacks, CodeView PDB path evidence,
  GUID and timestamp, relocations, and load configuration. The CLI and desktop
  report bounded results and link them to verified file ranges.
- [x] Rich header and optional-header toolchain hints, plus a stable import
  fingerprint. The desktop labels them as heuristics and links to source bytes.
- [x] Authenticode inventory, embedded signer and issuer metadata, and image
  digest comparison on supported layouts. The report includes a separate trust status.
- [x] Recheck packed scoring on known-source import-free binaries. Zero decoded
  regular import functions is recorded with zero scoring weight.
- [x] Overlay size and entropy, version info, and manifest fields such as the
  requested execution level.
- [x] CLR header, metadata tables, and type and method listings. Methods link
  to pinned IL bytes and expose their token and assembly hash for external tools.
- [x] CLR assembly references, P/Invoke declarations, managed resources, and
  IL exception clauses with backing byte ranges in the CLI and the Windows
  Metadata panel.

## Library, runtime, and compiler identification

Much of a statically linked binary is library code. Naming it lets analysts skip it.

- [x] Replace demo matching with fingerprints generated from known MSVC x64
  CRT, UCRT, and STL archives. Let analysts inspect their evidence and hide
  identified library functions in the catalog.
- [x] Demangle MSVC C++ and Rust (legacy and v0) symbols.
- [ ] Recover MSVC RTTI class names, inheritance, and vtables. Link vtable slots
  to functions.
  - [x] Recover relocation-backed Win64 hierarchies and slot targets with
    file offsets and assembly navigation.
  - [x] Recover relocation-backed Win32 hierarchies and slot targets,
    including RTTI linked into a read-only executable section.
- [x] Recover Go function names and entry source locations from `pclntab` in
  Windows x86 and x64 PEs, including stripped binaries.
- [x] Read toolchain, module, and build-setting declarations from Go-linked
  Windows PEs. Link each record to the original bytes in the workbench.

## Detection content and capability analysis

- [x] Run real YARA rules through `yara-x` (BSD-3-Clause) alongside the built-in
  scanner. Link each hit to its file offset, section, and function.
- [x] Evaluate capability rules in the capa format (Apache-2.0 rule set) per
  function. Show the matched features as evidence next to ATT&CK and MBC tags.
- [x] Export indicators (strings, imports, behavior events, rule hits) as STIX 2.1
  or MISP JSON. Keep the source address or event behind each indicator.

## Concrete IR interpreter

A bounded interpreter over the native IR can serve three other items. It
emulates the IR against modeled memory and never executes the sample on the host.

- [x] Differential lifter tests: run benign fixtures natively and through the IR
  on the same inputs, then compare registers, memory, and return values.
- [x] Compare the devirtualization prototype's direct fixture VM and lifted
  IR on known inputs and mutated bytecode. Check returns, visible memory,
  step counts, and failure outcomes.
- [x] Emulate stack-string builders and inline decoding loops under instruction
  and memory budgets. Link modeled strings and writes at the first call.
- [x] Extend string recovery through separately called decoder helpers and
  additional call sites when their effects can be verified.

## Native deobfuscation

The Python simplifier already has opaque-predicate, control-flow-flattening, and
mixed boolean-arithmetic (MBA) passes. Port them once the native IR exists.

- [x] Prove constant Windows x64 branch outcomes in an optional simplified view
  with a per-branch report, source links, and one-click access to the original.
- [x] Recover proved register-state comparison dispatcher hops with linked
  evidence in the optional simplified view.
- [x] Recover proved guarded-table and fixed indirect dispatcher hops with
  linked case, pointer, and overwrite evidence.
- [x] Simplify ten fixed-width MBA identities with linked evidence and the
  original flag effects preserved in pseudocode.
- [x] Measure pass coverage against benign known-source fixtures built with an
  open-source LLVM IR obfuscator.
- [x] Prove the measured signed-remainder gates while preserving reachable calls.
- [x] Recover the measured stack-backed dispatcher targets with linked
  selector loads and table-slot evidence.

## Analyst UX

- [x] Hex view synchronized with sections, assembly, and strings.
- [x] CFG graph view sharing block selection with assembly and pseudocode.
- [x] Go to address or name and follow back/forward history across code and hex.
- [x] Project bookmarks and a command palette with a configurable keymap.

## Automation and interop

- [x] Promote the static JSON example to a supported `aletheia` CLI binary with
  batch mode over a directory, a stable report schema, and the documented exit codes.
- [x] An in-process Python API for native analysis snapshots and read-only
  projects. The optional wheel was verified on Windows x64 with CPython 3.12.
  [Python bindings](bindings/python/README.md)
- [ ] Export names and comments to x64dbg and IDA. Import Ghidra names and types
  back into the project.
  - [x] Import reviewed Ghidra names and signatures into the Windows project.
  - [x] Export x64dbg and IDA annotation files from the Windows workbench.
  - [ ] Verify both exports in their destination applications.

## Optional assisted annotation

Off by default and last in priority.

- [ ] Suggest function names and comments from pseudocode, imports, and strings.
  Mark each suggestion unverified, show the evidence it used, and require the
  analyst to accept it.
- [ ] Send no sample bytes or pseudocode off the machine unless the analyst picks
  a provider and confirms the request. Support a local model.

## Suite goal — shared analysis spine

Decompilation, deobfuscation, and devirtualization are the same problem at
different depths: recover what code computes, remove what a protector added,
and render the rest. General versions of all three need the pieces below, so
they come before the pillar tracks.

- [ ] Add a symbolic expression layer over the native IR: width-typed bit-vector
  terms with canonical rewrites, ported from the Python `symexec` terms.
  Summarize a block, path, or handler as outputs in terms of its inputs.
- [ ] Offer an optional SMT backend (Z3 or Bitwuzla, both MIT) with per-query
  time and memory limits. Report each query as proved, refuted with a model,
  or unknown. Without a solver, label results "tested on N inputs", never proved.
- [ ] Run every rewriting pass under translation validation: keep the before and
  after IR, check them against each other with the concrete interpreter or the
  solver, and reject a rewrite that fails. One pass manager serves native code
  and recovered bytecode.
- [ ] Lift scalar floating-point and vector (SSE/AVX) operations, `rep` string
  instructions, and `FS`/`GS`-relative memory operands.
  - [x] Lift and evaluate legacy Win64 `MOVSS` and `MOVSD` register copies and
    scalar memory transfers with exact XMM lane and byte-width effects.
  - [x] Lift legacy Win64 scalar add, subtract, multiply, and divide at both
    precisions. Model MXCSR reads, writes, rounding, and exception flags.
  - [x] Lift legacy Win64 COMI and UCOMI scalar comparisons at both
    precisions. Carry ordered and unordered results through branches and
    legacy SETcc byte writes.
  - [x] Lift legacy Win64 conversions between signed 32- and 64-bit
    integers and scalar floats, and between scalar precisions. Track MXCSR
    rounding, truncation, and exception effects.
  - [x] Lift legacy Win64 scalar square root, minimum, and maximum at both
    precisions. Preserve SSE operand selection and NaN behavior.
  - [x] Lift legacy packed register-to-register XMM copies and trace scalar
    inputs through those copies.
  - [x] Lift legacy 128-bit XMM memory loads and stores. Track alignment,
    full-width stack accesses, and faults across adjacent mappings.
- [ ] Route 32-bit x86 through the same IR and passes in place of the separate
  lightweight renderer.
- [ ] Define a versioned, bounded execution-trace format (executed blocks,
  register and memory deltas, API events) written by the debugger and read by
  static passes. Traces are evidence for one run, with coverage stated.
- [ ] Grow one known-source protected corpus with ground truth: each fixture
  built plain, obfuscated, packed, and virtualized, including builds protected
  with Lethe where its modes apply. Every pillar reports precision and
  coverage against it.

## Decompiler depth

Acceptance: on the known-source corpus, pseudocode for an optimized function
reads as typed C with named locals and no register or flag traffic, and a
recompile-or-emulate check agrees with the original on generated inputs.

- [ ] Native type inference: propagate types from API prototypes, PDBs, RTTI,
  and access patterns through SSA and across calls. Limits currently record
  type recovery as roadmap work.
- [ ] A project type library: create and edit structs, unions, enums, and
  function types, apply them to arguments, locals, and globals, and persist
  them with the project.
- [ ] Variable recovery: merge SSA values into locals by live range, fold
  expressions, and remove dead stores and copies before rendering.
- [ ] Complete structuring: short-circuit conditions, `break`/`continue`,
  switches inside loops, and irreducible flow, with a `goto` fallback and a
  per-function count of fallbacks as the quality metric.
  - [x] Count emitted gotos and unresolved transfers per function and compare
    rendered gotos with Ghidra on the same PE and entry RVA.
  - [x] Render nested guarded switches with terminal case bodies and preserve
    instruction links for both the guard branches and dispatches.
  - [x] Recover conditional breaks and continues with proven exit and resume
    targets in single-entry loop bodies.
  - [x] Combine single-entry forward comparison chains into short-circuit
    expressions while preserving guarded reads and instruction links.
  - [x] Structure guarded switches with a verified common continuation inside
    pre-tested loops and map switch breaks to their case jumps.
  - [x] Detect multiple-entry cycles in the decoded CFG, including nested
    cycles, and keep explicit control flow with linked entry evidence.
- [ ] Calling conventions beyond Win64 integers: XMM and variadic arguments,
  x86 `cdecl`/`stdcall`/`fastcall`/`thiscall`, and System V.
  - [x] Surface positional XMM0 through XMM3 scalar input evidence and
    consistent XMM0 result widths for the legacy move subset.
  - [x] Trace scalar argument origins and propagate consistent XMM0 result
    widths across bounded local Win64 call chains.
- [ ] Interprocedural summaries: argument count, return use, `noreturn`, and
  global variables, computed bottom-up over the call graph within a budget.
- [ ] C++ rendering: virtual calls named through recovered vtables, constructor
  and destructor recognition, and try/catch regions from C++ EH tables.
- [ ] Structured pseudocode for CLR methods from IL, which today stops at a
  listing with pinned bytes.
- [ ] Bring ELF and Mach-O from load-mapping inspection to function analysis
  (PLT and stub imports, DWARF types), and ARM64 to the full pipeline.
- [ ] Track quality per release against Ghidra on the same corpus: lifted
  instruction coverage, fallback counts, and recovered variable and type counts.

## General deobfuscation

The native passes prove specific measured patterns. This track generalizes
each one and adds the transforms real protectors layer on top.

- [ ] Anti-disassembly: overlapping instructions, branches into instruction
  middles, junk bytes after opaque branches, and `call`/`pop` or `push`/`ret`
  target computation. Keep both decodings visible when two are valid.
- [ ] Prove opaque predicates in general with the symbolic layer, including
  predicates that are only constant given an earlier branch on the same path.
- [ ] Rebuild flattened functions end to end: remove the dispatcher and state
  variable and emit the original block order, including nested dispatchers and
  state values that are computed or encrypted between blocks.
- [ ] Replace the fixed MBA identity list with linear MBA simplification by
  truth-table signatures, plus solver-checked handling of polynomial forms.
- [ ] Reverse instruction substitution and constant unfolding, and remove junk
  code with flag and stack liveness (paired pushes and pops, dead arithmetic).
- [ ] Resolve hidden API use: export-name hash lookups against a precomputed
  table for common hash functions and by emulating the resolver, runtime
  `GetProcAddress` chains, IAT redirection thunks, and direct syscall stubs
  named by number for the target build.
- [ ] Apply an identified string or data decoder to every call site in one
  action and save the results as project annotations with their evidence.
- [ ] Recognize anti-debug, anti-VM, and timing checks natively, annotate them
  in static views, and offer the matching neutralization for dynamic runs.
- [ ] Managed-code deobfuscation: string decryption by bounded IL emulation,
  IL control-flow unflattening, and proxy-call resolution.
- [ ] Write a deobfuscated image as a new artifact linked to the original:
  rewritten functions in an added section with original entries redirected.
  The sample is never modified.

## General devirtualization

The prototype lifts one purpose-built VM whose format is known in advance.
The general problem starts from a native interpreter with no description.

Acceptance: given a known-source function protected by a VM design Aletheia
has no built-in description for, recover its VM structure, lift the bytecode
to the shared IR, show pseudocode comparable to the unprotected build, and
pass a behavior comparison against the original.

- [ ] Recover VM structure from the interpreter: VM entries (context save and
  bytecode pointer setup), the dispatcher form (central switch, threaded, or
  handler-chained with computed next-handler addresses), and the roles of the
  virtual instruction pointer, virtual stack pointer, and context base.
- [ ] Discover handlers and summarize each one symbolically from dispatch to
  dispatch as an effect on virtual state. Group handlers with equal
  semantics and list every handler that could not be summarized.
- [ ] Derive bytecode decoding from the handler summaries, including rolling
  operand decryption and per-build opcode maps, instead of a decoder written
  per protector.
- [ ] Recover the virtual CFG by solving for successor bytecode addresses at
  each virtual branch, within step and path budgets.
- [ ] Lift virtual instructions to the shared IR and optimize: convert virtual
  stack traffic to SSA values, map context slots back to native registers at
  VM exit, and collapse flag computations built from NOR/NAND logic with the
  MBA simplifier.
- [ ] Trace-assisted lifting for interpreters that resist static summaries:
  record a run in the guest, slice the trace on bytecode and input
  dependencies, and lift the slice. State that it covers executed paths only.
- [ ] Compare recovered and original behavior on generated inputs through the
  IR interpreter, and show returns, memory effects, and any divergence.
- [ ] Climb a target ladder with ground truth at every rung: more purpose-built
  VMs (stack machine with threaded dispatch, encrypted operands, randomized
  opcode maps, nested VMs), then an academic virtualizer such as Tigress on
  known-source programs, then commercial protectors applied to the analyst's
  own known-source programs.
- [ ] A VM description format and handler-summary cache, so structure recovered
  for one sample of a protector build is reused on the next.
- [ ] Share that cache as a versioned, content-addressed handler knowledge pack
  keyed by protector and version, with provenance on every entry, a review
  step, and digest and signature checks on import. A hit is only a hint and is
  re-checked on every use. Only knowledge from the analyst's own known-source
  programs or from public research goes into a shared pack. Packs go stale as
  protectors change, so this needs ongoing maintenance by people.
- [ ] Optionally compile recovered IR back to x64 as a new linked artifact.
- [ ] Treat managed-code virtualizers as their own track on the IL pipeline.

## Dynamic evidence for static analysis

General deobfuscation and devirtualization fall back on observed execution
when static proof runs out. All of this runs in the disposable guest.

- [ ] A debugger pane synchronized with static views: breakpoints, stepping,
  registers, memory, and call stack, with the current location selected in
  assembly, CFG, and pseudocode.
- [ ] Bounded block and memory-access tracing into the trace format, with
  API events and arguments decoded through the Win32 metadata.
- [ ] Taint and backward slicing over a trace: which instructions depend on
  the bytecode, a key, or an input buffer.
- [ ] Emulate a selected region over the IR with a modeled process environment
  (stack, heap, TEB/PEB fields, stubbed imports), so decoders and resolvers
  run without executing the sample on the host.
- [ ] Load process and minidump memory images as analysis targets with their
  module list and mapped ranges.
- [ ] Escalate automatically when a sample defeats emulation: detect the
  divergence, a known emulator probe, or a stall on a check, then move to the
  built-in disposable sandbox, then to the analyst's VM with the experimental
  hypervisor tracing layer where available, which observes the sample from
  below with no emulator to detect. Host execution stays the existing warned
  opt-in. Record each move and its reason as evidence.
- [ ] Treat each anti-debug, anti-VM, anti-emulation, or timing check as a
  branch and steer execution down the side the sample did not want, by emulated
  state edits, concolic flipping, or debugger edits in a guest. Record every
  forced outcome and report the checks that could not be forced.

## Reverse-engineering workbench breadth

- [ ] A pass and plugin API alongside the scripting API: third-party passes run
  under the same budgets, evidence reporting, and translation validation.
- [ ] Raw blob and shellcode loading with an analyst-chosen architecture, base,
  and entry.
- [ ] Byte patching and a single-instruction assembler, saved as a new artifact
  with a patch list.
- [ ] Search across the image: byte patterns with wildcards, instruction
  patterns, immediates, and IR expression shapes.
- [ ] Data-flow queries from the UI: where a value at this instruction comes
  from and where it goes, across calls where summaries exist.
- [ ] Call-graph view, and kernel-driver triage (dispatch routines, IOCTL
  codes, device names) for static analysis of `.sys` files.

## String recovery depth

Static scanning covers ASCII and UTF-16LE, and the IR interpreter recovers
stack strings and decoder-helper output at Win64 call sites.

- [ ] Scan UTF-8, UTF-16BE, UTF-32, and length-prefixed forms. Recover Go and
  Rust pointer-plus-length strings from their references, since those blobs
  have no terminators, and the CLR `#US` user-string heap with method links.
- [ ] Recover strings built in vector registers and by inlined
  `std::string` and small-buffer constructors, once vector lifting lands.
- [ ] Try bounded single-byte and rolling XOR, add/sub, Base64, and hex
  decodings on high-entropy data that code references. Label every result
  with the transform that produced it.
- [ ] Classify strings (URL, host, IP, path, registry key, mutex, GUID, PEM
  block, format string) and rank them so analyst-relevant ones sort first.
- [ ] Parse `printf`-family format strings at call sites into variadic
  argument types for the decompiler.
- [ ] Read message tables and MUI string resources, and resolve resource IDs
  passed to `LoadString`-class calls where the ID is proven.

## Name and annotation recovery

A compiled binary keeps no source comments. It does keep names and text that
say what code is for, and the suite can generate explanatory annotations.
Every recovered name carries its evidence and stays a suggestion.

- [ ] Propose function names from assertion, logging, and error strings that
  embed a function name, source path, or line number, including Rust panic
  locations.
- [ ] Fetch matching PDBs from a symbol server by CodeView GUID and age. Off by
  default; the analyst chooses the server and confirms the request.
- [ ] Extend library fingerprints past the MSVC runtime to common statically
  linked libraries (OpenSSL, zlib, SQLite, curl, Boost, Rust `std`), and report
  each identified library with its version evidence as a component inventory.
- [ ] Recover names from framework metadata: Qt meta-object classes, signals,
  and slots; Delphi RTTI and form resources; MFC and ATL message maps; COM
  interface and class IDs.
- [ ] Generate annotations: symbolic names for `NTSTATUS`, `HRESULT`, Win32
  error, window-message, and IOCTL constants; named PEB, TEB, and KUSER fields
  on proven accesses; and a one-line API summary beside imported calls.
- [ ] Migrate names, comments, and types from an analyzed project to a new
  build of the same program through function matches. Show each transfer with
  its match evidence for review.
- [ ] Show progress per project: functions named, identified as library,
  annotated, and still unknown, so remaining work is visible.

## Idiom and compiler-artifact recognition

Optimized code hides simple source constructs behind compiler patterns.
Recognizing them shortens pseudocode more than any other single pass.

- [ ] Rewrite reciprocal-multiplication sequences as division and remainder
  by the original constant, with the proof of equivalence.
- [ ] Recognize inlined `memcpy`, `memset`, `strlen`, and comparison loops,
  and common hash and checksum loops (CRC32, FNV, djb2, Murmur).
- [ ] Fold compiler scaffolding out of the default view: stack-cookie setup
  and checks, `__chkstk` probes, Control Flow Guard dispatch, and
  prologue/epilogue register saves. Keep it one click away.
- [ ] Handle tail calls, thunks, and hot/cold split functions so a function's
  chunks render as one body and callers show the real target.
- [ ] Recognize cipher structure beyond constants (RC4 key scheduling, TEA
  rounds, custom XOR streams) and link the key and IV operands when proven.

## Embedded content and non-native code

Many samples are a native shell around something else.

- [ ] Carve embedded files from sections, resources, and overlays: nested PEs,
  archives, compressed streams (zlib, LZMA, LZNT1, aPLib), and certificates.
  Each carved item becomes a linked artifact with its source range.
- [ ] Unpack common bundles without running them: self-extracting archives,
  NSIS, Inno Setup, MSI, PyInstaller, .NET single-file, and Electron `asar`.
- [ ] Statically unpack well-specified packers (UPX first) and compare the
  result with the dynamic capture as a cross-check.
- [ ] Rebuild a loadable PE from a dynamic capture: fix headers and section
  layout, set the observed entry, and attach the reconstructed import table.
- [ ] Decode embedded bytecode and scripts to readable form: Python `.pyc`,
  Lua, AutoIt, VBA macros, and obfuscated PowerShell and JavaScript layers.
- [ ] WebAssembly modules through the shared IR and pseudocode views.
- [ ] Decompile Python `.pyc` back to readable source for CPython 3.8 through
  3.13, with each statement linked to its bytecode offsets and each function
  recompiled and compared with the original. Every new CPython release changes
  the bytecode, so the supported versions are maintained, not fixed.
- [ ] Open Java `.class` and `.jar` and Android `.dex` and `.apk` files:
  bytecode listings with linked rows, source from decompilers the analyst has
  installed with links back to bytecode, deobfuscation of string encryption,
  control-flow flattening, and reflective calls, and hand-off of bundled native
  libraries to the native path.
- [ ] Map ReadyToRun and NativeAOT code back to managed methods, and treat
  mixed-mode assemblies as one project.
- [ ] Run registered configuration extractors that turn a decoded blob into
  typed fields (endpoints, keys, campaign IDs) with the bytes behind each.

## Language runtime awareness

- [ ] Go: recover types and interfaces from runtime type data, and model the
  register-based internal calling convention in the decompiler.
- [ ] Rust: recognize `Option`/`Result` layouts, trait-object vtables, and
  crate names and versions from embedded paths.
- [ ] Delphi and C++Builder: VMT layout, `register` calling convention, and
  string types.
- [ ] UEFI modules: name protocol GUIDs and boot and runtime service calls.

## Attack surface and vulnerability research

- [ ] List a binary's entry points: exports, RPC interfaces recovered from
  MIDL stubs with their procedures, COM classes, named pipes, registered
  window classes, and driver dispatch routines with decoded IOCTLs.
- [ ] Mark calls to memory, string, and process APIs whose size or
  destination arguments are not bounded by a proven check on the path, as
  review candidates with the evidence shown.
- [ ] Rank functions changed between two builds by security relevance, such as
  an added comparison before a memory operation, for patch review.
- [ ] Answer whether a selected function is reachable from a listed entry
  point and show one call path.
- [ ] Solve for an input that reaches a selected block within path and time
  budgets, using the symbolic layer.
- [ ] Emit a harness skeleton for a selected function from its recovered
  signature and types.

## Interop and agent access

- [ ] Import Time Travel Debugging traces and `drcov` coverage files as
  dynamic evidence, so existing recordings feed the static views.
- [ ] Read and write BinExport so results can be compared in BinDiff.
- [ ] Automate the analysis guest: revert to a snapshot, deliver the sample,
  run a capture, collect artifacts, and revert again, through the hypervisor's
  command-line interface.
- [ ] Expose projects to assistants over a local Model Context Protocol
  server: read functions, references, and evidence, and propose names,
  comments, and types as pending edits the analyst accepts. Bound to
  localhost and off by default.
- [ ] Generate an analysis report from bookmarks, findings, and annotations,
  with each statement linked to its address and evidence.

## Order for the added tracks

Hardening, triage depth, native parity, and analyst UX come first. Library
identification and detection content follow. The interpreter, deobfuscation,
and function similarity build on the native IR contract. Assisted annotation
comes last.

For the suite tracks, build the shared analysis spine first: the symbolic
layer, validated pass manager, and trace format unlock every general item in
the other three. Decompiler variable and type recovery and general
deobfuscation can then proceed in parallel. General devirtualization follows,
because it lifts handlers with the symbolic layer and cleans the result with
the deobfuscation passes. Workbench breadth and format expansion fill in
alongside, as analysts need them.

String recovery, name and annotation recovery, and idiom recognition need
little of the spine and improve every pseudocode view, so they can start
immediately. Embedded content and runtime awareness follow by sample demand.
Attack-surface analysis and input solving depend on interprocedural summaries
and the symbolic layer.

## Independent experimental tracks

- The hypervisor tree remains unexecuted experimental source, not a validated
  capability or prerequisite for improving the static workbench.

## Completion evidence

Require representative valid inputs, malformed-input regressions, cross-engine
comparisons where applicable, explicit skipped-test reporting, resource limits,
and an operator workflow that another engineer can reproduce. Keep uncertain
claims and unimplemented capabilities visible in [analysis limits](docs/limits.md).
