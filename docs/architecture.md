# Native analysis architecture

The Rust core owns the sample bytes and the evidence derived from them. The
CLI and desktop use the same analysis engine. Each entry point controls how
the file is opened, where the core runs, and how results are delivered.

```mermaid
flowchart LR
    F[Opened file] --> I[file_input]
    I --> P[PE reader]
    P --> S[AnalysisSnapshot]
    S --> D[Disassembly]
    D --> R[Native IR]
    R --> O[Optional simplification]
    O --> C[Pseudocode and source locations]
    S --> M[Metadata and triage]
    C --> J[Typed CLI report]
    M --> J
```

## Input and snapshot

[`file_input.rs`](../rust/aletheia-core/src/file_input.rs) reads a regular file
from an already-open handle. Its bounded read catches files that grow after
the metadata check. [`analysis.rs`](../rust/aletheia-core/src/analysis.rs)
applies the sample size policy to file reads. Callers that already own bytes
apply their input limit before constructing a snapshot.

[`pe.rs`](../rust/aletheia-core/src/pe.rs) reads headers, sections, and imports.
PE metadata readers use file backing to resolve RVAs and record where data
came from. `AnalysisSnapshot` pins the original bytes, caches the SHA-256, and
holds parsed format information, the packer verdict, and the PE function
catalog. ELF and Mach-O snapshots provide load mappings for the portable
inspection path.

## From instructions to pseudocode

[`disasm.rs`](../rust/aletheia-core/src/disasm.rs) uses iced-x86 for bounded
x86 and x64 traversal. The current view includes decoded instructions,
basic blocks, references, and diagnostics for limits and incomplete coverage.
Win64 function lifting in [`ir.rs`](../rust/aletheia-core/src/ir.rs) represents
instruction effects as typed operations. Each operation keeps its source
address and encoded length, including operations the lifter marks unknown.

[`ir/simplify.rs`](../rust/aletheia-core/src/ir/simplify.rs) provides optional
analysis passes for dispatchers, opaque predicates, and mixed Boolean
arithmetic. Pass reports carry the original instruction locations for each
proved change. The snapshot remains the source of the original bytes.

[`decompile.rs`](../rust/aletheia-core/src/decompile.rs) defines the pseudocode
result and its line-to-instruction mapping. The Win64 renderer uses the
selected IR and import evidence to present structured control flow where
recovered. Labels and branches preserve flow that remains unstructured.

## Consumers and ownership

[`cli/report.rs`](../rust/aletheia-core/src/cli/report.rs) assembles the typed,
versioned report used by the single-file and batch commands. Metadata-only
requests use the snapshot without instruction traversal. Output serialization
and file publication live at the CLI boundary.

The desktop broker owns paths and pinned bytes. On Windows it sends bounded
static requests to an AppContainer worker and returns typed results to the
workbench. See [architecture and data ownership](native-analysis.md#architecture-and-data-ownership)
for the snapshot lifecycle, IPC, and worker limits.
