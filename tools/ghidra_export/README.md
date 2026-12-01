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

## Export an Aletheia project to Ghidra

Turn an Aletheia analysis (recovered functions, renames/labels, comments, resolved
imports, decompiled source) into a script that **replays those annotations inside a
Ghidra project**. This is the interop deliverable behind the *"Aletheia unpacks,
Ghidra decompiles"* story: Aletheia does the runtime work Ghidra is blind to
(unpacking, IAT resolution, behaviour tracing) and hands the results to Ghidra's
deep static decompiler.

The exporter writes **two sibling files** into an output directory:

| File | Runs where | What it is |
| --- | --- | --- |
| `aletheia_export.json` | — | machine-readable dump of everything Ghidra can consume |
| `aletheia_import.py` | inside Ghidra (Jython 2.7 or PyGhidra) | checks the loaded program and imports annotations through Ghidra's API |

The exporter uses the Python standard library. It generates a script with a
static body and a small header containing export details.

---

## Run it

### From the CLI

```console
$ python aletheia.py ghidra-export path/to/project.aletheia.json --out ghidra_out
wrote ghidra_out/aletheia_export.json
wrote ghidra_out/aletheia_import.py
open the target binary in Ghidra, then run aletheia_import.py from Window → Script Manager
```

`--out` defaults to `./ghidra_export`. The command loads the saved project,
checks its recorded SHA-256 against the sample, and reads the PE image base
before writing both files. Restore the original bytes at the saved sample
path if the file is missing or changed. A project with an unknown SHA-256
needs fresh analysis.

### From Python

```python
import pathlib
from aletheia.project import Project
from tools.ghidra_export.exporter import export_project

proj = Project.load("project.aletheia.json")
proj.refresh_pe()                       # checks identity and fills the image base
written = export_project(proj, pathlib.Path("ghidra_out"))
# -> {"json": .../aletheia_export.json, "script": .../aletheia_import.py}
```

### Inside Ghidra (the analyst's steps)

1. Open the **same target binary** in Ghidra's CodeBrowser and let auto-analysis finish.
2. **Window → Script Manager → Manage Script Directories** (the bundle/list icon) and add
   the folder holding `aletheia_import.py` (both files must sit side by side).
3. Find `aletheia_import.py` in the list (category **Aletheia**) and **Run** it.
4. It auto-locates its sibling `aletheia_export.json`. If it can't (e.g. the two files
   were separated), it prompts you to pick the JSON.
5. The script checks the loaded program's recorded executable SHA-256 and
   translates source addresses using the exported and current image bases.
   The console reports an identity mismatch before applying any edits. It
   also reports individual addresses that fall outside the loaded program.
6. The console reports the counts for functions, labels, comments, imports,
   and decompilation notes.
   [Ghidra executable identity API](<https://ghidra.re/ghidra_docs/api/ghidra/program/model/listing/Program.html#getExecutableSHA256()>)

---

## What the Ghidra script does

For each record in the JSON it calls Ghidra's flat-program API and **fails gracefully**
(logs to the console, keeps going) on any missing address:

- **Functions** use `createFunction` at the translated entry. An existing
  function is looked up with `getFunctionAt` and renamed if its name differs.
- **Labels** use `createLabel` at the translated address.
- **Comments** use `setPreComment` at the translated address.
- **imports with a purpose** — a pre-comment at the IAT slot in the form
  `[<PURPOSE>] <module>!<func>`, so the classification is visible in the disassembly.
- **Decompiled functions** use `setPlateComment` at the translated entry so Aletheia's
  recovered C-ish source sits in a banner above the function in Ghidra's listing.

### Address rebasing

Ghidra may load the binary at a different image base than Aletheia captured. The export
records the capture-time base in `image_base`; the script rebases every address onto the
**currently open** program's base:

```
ghidra_addr = current_image_base + (aletheia_addr - export_image_base)
```

Each source address must yield a valid PE RVA. The translated address must
fall in mapped program memory. Regenerate a legacy export that lacks the
image base or SHA-256.

---

## The JSON schema

```jsonc
{
  "aletheia_export_version": 1,
  "generated": "2026-08-30T10:00:09Z",   // ISO-8601 UTC
  "path": "C:\\...\\sample.exe",         // target binary path
  "binary_sha256": "480ced…",            // recorded 64-digit hexadecimal hash
  "image_base": 5368709120,              // analyzed PE image base
  "functions": [
    {"start": 5368713216, "end": 5368713227, "name": "entry",
     "source": "signature", "size": 11, "blocks": [5368713216]}
  ],
  "labels":   {"0x140001010": "checkflag"},           // addr-string -> name
  "comments": {"0x140001000": "real entry"},          // addr-string -> text
  "imports": [
    {"slot_addr": 5368721408, "module": "kernel32.dll",
     "func": "VirtualAllocEx", "purpose": "process-injection"}  // purpose: str | null
  ],
  "decompiled": [                                       // [] when none attached
    {"start": 5368713232, "source": "int64_t checkflag(void) { ... }"}
  ]
}
```

Notes:

- Address-map keys (`labels`, `comments`) are hex strings, parseable with `int(k, 0)`.
- `functions[].source` is Aletheia's *provenance* tag (`entry` / `signature` / `disasm`
  / `user`), **not** decompiled code — the decompiled C-ish text lives in `decompiled`.
- `imports[].purpose` comes from `ResolvedImport.purpose` (an `aletheia.imports.Purpose`
  enum). Its `UNKNOWN` default is normalized to `null`, so only a *meaningful*
  classification is exported (and only those become Ghidra comments). Read best-effort,
  so hand-built import rows without the field export `null` too.
- `decompiled` is populated from an optional `project.decompiled` attribute (a
  `{start_or_name: DecompiledFunction | source_str}` mapping, or an iterable of
  `DecompiledFunction` matched to a function by name). The core `Project` model has no
  first-class field for decompiler output yet, so this is a best-effort read.

---

## Limitations

- Run the script through a Ghidra script host with a loaded program. The script
  uses the transaction supplied by that host.
- Decompiled source appears as a plate comment in the Ghidra listing.
- The test suite exercises the CLI and executes the generated script against
  test doubles for Ghidra's program, address mapping, and annotation APIs.
