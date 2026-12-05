# Aletheia and Ghidra interoperability

## Ghidra headless annotation reports

`ExportAletheiaAnnotations.java` produces a versioned report from a Windows x86
or x64 PE analyzed by Ghidra. Run it as a post-script with the Ghidra
distribution's `support/analyzeHeadless` launcher. The project directory and
JSON destination parent must already exist. Choose a fresh project name and
output file.

```powershell
$ghidra = 'C:/ghidra/support/analyzeHeadless.bat'
$scripts = (Resolve-Path tools/ghidra_export).Path
& $ghidra 'C:/analysis' FixtureReview -import 'C:/fixtures/sample.dll' `
    -readOnly -analysisTimeoutPerFile 45 -max-cpu 2 -scriptPath $scripts `
    -postScript ExportAletheiaAnnotations.java 'C:/analysis/sample-annotations.json'
```

The `aletheia-backend-annotations` schema version 1 includes the backend name
and version, the loaded file's SHA-256, its PE machine value, and function
entries keyed by RVA. Each entry preserves the source of its name and type.
The supported signature representation uses fixed-width scalar types and up
to two pointer levels. Ghidra's prototype text remains available alongside an
`unsupported_signature` diagnostic when the type or storage falls outside
that representation.

Coverage records the number of functions scanned and reported, Ghidra's
analysis timeout state, and any export limit. The script considers up to
65,536 functions, retains up to 4,096 entries, and spends up to 3 MiB on the
serialized entries.
[Ghidra headless options](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.2_build/Ghidra/RuntimeScripts/Common/support/analyzeHeadlessREADME.md)

Open the corresponding PE in Aletheia and choose **Analysis → Import Backend
Annotations…**. Aletheia checks the report's SHA-256 and machine against the
open snapshot and checks each RVA against file-backed executable code. The
review shows the producer, source, and prototype for each entry. Select the
names and signatures to apply. Existing project entries retain their values.
Apply creates one undoable edit, and **Save Project…** stores the accepted
names and signatures in the project. The report remains the source for
backend provenance and any unsupported prototype text.

## Ghidra headless pseudocode reports

Pass an exact function entry RVA as the second post-script argument. Use the
RVA relative to the PE image base. For example, select the function at
`0x180001008` for an image with base `0x180000000` and pass `0x1008`.

```powershell
$ghidra = 'C:/ghidra/support/analyzeHeadless.bat'
$scripts = (Resolve-Path tools/ghidra_export).Path
& $ghidra 'C:/analysis' FixturePseudocode -import 'C:/fixtures/sample.dll' `
    -readOnly -analysisTimeoutPerFile 45 -max-cpu 2 -scriptPath $scripts `
    -postScript ExportAletheiaAnnotations.java 'C:/analysis/sample-pseudocode.json' 0x1008
```

Ghidra needs an analyzed function at that exact entry. The script allows
30 seconds for decompilation and reports whether Ghidra auto-analysis reached
its time limit. Check the headless log for the `Wrote pseudocode` message and
check that the new output file exists before importing it.

The `aletheia-backend-decompilation` schema version 1 carries the producer
name and version, the original sample's SHA-256 and PE machine, the function
entry RVA and name, source text, warnings, and one-based source line
locations. Each reported line has one RVA for an instruction in Ghidra's
function body. Aletheia accepts reports up to 2 MiB and source up to 256 KiB
and 4,096 lines.

For a read-only headless benchmark import, append
`--preserve-tail-boundary` after the RVA to recover source anchors for a
single direct Win64 jump to another analyzed function. The exporter
tries this only when the default rendering has no anchors or warnings.
It checks the original jump bytes, destination, and ordinary operand
reference, temporarily applies Ghidra's call-return flow override, and
verifies restoration of the original flow and reference.
It only exports the retry when Ghidra supplies anchors at the wrapper
instruction. The optional `tail_boundary` field records the original
`jump_bytes` and `target_rva`. The T04 scorer checks them against the
frozen function range and the original PE. [Ghidra flow override](https://ghidra.re/ghidra_docs/api/ghidra/program/model/listing/FlowOverride.html)

Open the same sample in Aletheia, select that function, and choose **Backend…**
in the **Decompile** pane. The panel displays the imported text with its
producer, version, and filename. Lines with an address independently decoded
by Aletheia can focus that assembly instruction. **Show native** and
**Show backend** switch between the two results for the current selection.
Aletheia imports the file on demand, and the result is transient.

## Compare function source links

Use a known-source fixture and save a Ghidra pseudocode report for one exact
function RVA. From the repository root, pass it to the comparison tool with
the original PE and a built native CLI.

```powershell
python -m tools.benchmark.compare_decompilers 'C:/fixtures/sample.dll' `
    'C:/analysis/sample-pseudocode.json' --aletheia 'C:/tools/aletheia.exe' --count 1000
```

The tool checks the sample hash, PE machine, and executable file backing for
the Ghidra entry and source anchors. It runs Aletheia against a temporary copy
of those bytes at the same function entry. The JSON output records both
producers, the native traversal diagnostics, and the shared and engine-specific
instruction RVAs used by source links. It also lists Ghidra source anchors
outside Aletheia's decoded traversal so a budget stop is visible in the report.

`rendered_gotos` counts `goto` keywords in each engine's pseudocode, ignoring
comments and literals. Native IR results also include `control_flow`, which
records named gotos and unresolved transfers from the renderer. Switch case
gotos count individually. Use these counts to compare the shape of the
rendered source and inspect the recorded traversal status before comparing
different budgets.

The native wall time covers process start, analysis, and JSON publication.
For a separately measured headless run, pass its elapsed time with
`--ghidra-wall-ms`. A fresh Ghidra run includes JVM startup, PE import,
whole-program analysis, and report publication. Record these workloads and
the build configuration alongside any timings. Source-link counts measure
address coverage. Use the fixture's known behavior to assess decompilation
correctness.

## Limitations

- Run the script through a Ghidra script host with a loaded program. The script
  uses the transaction supplied by that host.
- Decompiled source appears as a plate comment in the Ghidra listing.

## Removed

The Aletheia→Ghidra exporter (`exporter.py`, `aletheia ghidra-export`, and the
`aletheia_export.json` schema below) was removed when the Python project model
was retired. The Ghidra→Aletheia direction on this page is unchanged: the
workbench's **Analysis → Import Backend Annotations…** and **Backend…**
controls consume the JSON reports produced above.
