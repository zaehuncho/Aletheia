# Aletheia decompiler comparison

`compare_decompilers.py` compares Aletheia's native pseudocode against a
Ghidra headless decompilation report for **one exact function entry RVA**. It
checks the sample SHA-256, PE machine, and executable file backing for the
Ghidra entry and source anchors, runs the native `aletheia` CLI against a
temporary copy of those bytes, and emits a JSON report with both producers,
the native traversal diagnostics, and the shared and engine-specific
instruction RVAs used by source links. Ghidra source anchors outside
Aletheia's decoded traversal are listed so a budget stop stays visible.

`rendered_gotos` counts `goto` keywords in each engine's pseudocode, ignoring
comments and literals. Native IR results also include `control_flow`, which
records named gotos and unresolved transfers from the renderer. Use these
counts to compare the *shape* of rendered source; use the fixture's known
behavior to assess correctness — character and goto counts are not fidelity
scores.

The native wall time covers process start, analysis, and JSON publication.
For a separately measured Ghidra headless run, pass its elapsed time with
`--ghidra-wall-ms`; record workloads and build configuration alongside any
timings.

## Usage

From the repository root, pass the original PE, a Ghidra pseudocode report
produced by `tools/ghidra_export/ExportAletheiaAnnotations.java` (see its
README), and a built native CLI:

```powershell
python -m tools.benchmark.compare_decompilers 'C:/fixtures/sample.dll' `
    'C:/analysis/sample-pseudocode.json' --aletheia 'C:/tools/aletheia.exe' --count 1000
```

The tool needs only `aletheia.pe` from the Python oracle package for header
parsing; the comparison itself runs the native Rust CLI.

## Removed

The packer benchmark harness (`runner.py`, `packer` adapters, tier-B host
execution policy) was removed when the Python dynamic layer was retired. The
Rust engine's dynamic unpacker and corpus scorer (`rust/aletheia-corpus`)
cover that ground now.
