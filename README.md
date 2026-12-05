<p align="center">
  <img src="docs/brand/logo-wordmark.svg" alt="Aletheia" width="480">
</p>

[![CI](https://github.com/zaehuncho/Aletheia/actions/workflows/ci.yml/badge.svg)](https://github.com/zaehuncho/Aletheia/actions/workflows/ci.yml) &nbsp; [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT) &nbsp; [![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/) &nbsp; [![Rust 1.98 MSVC](https://img.shields.io/badge/rust-1.98--msvc-orange.svg)](https://www.rust-lang.org/) &nbsp; [![Tauri 2](https://img.shields.io/badge/tauri-2-24C8DB.svg)](https://tauri.app/)

**A defensive reverse-engineering workbench for Windows PEs.**
**Triage → dynamic unpacking → import reconstruction → disassembly → SSA IR → decompilation → readable C-ish source.**
**Native Rust + Tauri workbench UI and `aletheia` CLI; a clean-room VT-x/EPT hypervisor scaffold on the side; the Python package remains only as a frozen test oracle.**

Where [Lethe](https://github.com/zaehuncho/Lethe) *conceals*, Aletheia *reveals* — the name is Greek for **truth / un-concealment**, the literal antonym of *lethe* (oblivion). Point it at a packed or suspicious binary and it tells you how it is protected, runs it under observation, dumps the code it hides, resolves the dumped imports, symbolically explores paths, folds obfuscator patterns out, and turns the recovered machine code into readable C-ish pseudocode.

Same category as [PE-sieve](https://github.com/hasherezade/pe-sieve), [Scylla](https://github.com/NtQuery/Scylla), [ScyllaHide](https://github.com/x64dbg/ScyllaHide), [Ghidra](https://ghidra-sre.org/), [Binary Ninja](https://binary.ninja/), and [angr](https://angr.io/) — but coherent, one repo, one command, and everything is honest about its limits.

---

## What ships

### The workbench (Rust + Tauri)

<sub>Native x86_64 Windows exe. Frameless custom chrome, cyan-on-black theme, drag-drop file open, drag-drop pane reorder, resizable panes persisted per-viewer, Ctrl+F find in disassembly + decompile, syntax-highlighted operands, entropy mini-bars, cursor-tracking welcome background.</sub>

| Pane | What |
|---|---|
| **Verdict** | Packed / clean with confidence + the exact signals that fed the score (`.vmp0` present, W^X sections, import elision, entry outside `.text`, high-entropy sections, non-standard section names). |
| **PE Header** | Arch, kind, machine, entry, entry-section, image base, section count, overall entropy. |
| **ELF / Mach-O** | Inspect load segments, permissions, entry VAs, and file backing. Switch between architecture slices in a universal Mach-O. |
| **Sections** | Per-section entropy mini-bar, R/W/X flags, virtual vs raw size. |
| **Functions** | Every recursive-descent-discovered function with xref count + entry pill. Live filter. |
| **Disassembly** | Recursive-descent x86 and x64 with block markers, jump/call targets, and cross-references. Syntax-highlighted operands. Ctrl+F find. |
| **ARM64 PE** | Inspect assembly, integer IR, and PE metadata. Follow backed metadata bytes and code links in the same open sample. |
| **PDB Types** | Inspect compound argument layouts and direct and inline source locations from a matching full x64 PDB. Follow backed locations and corroborated accesses to assembly. |
| **Decompile** | Win64 integer pseudocode with argument and stack evidence, structured branches and loops, and source links to assembly. |
| **Imports** | Grouped by DLL, function names + ordinals + forwarders. |
| **Dynamic Analysis** | Run the sample under our Win32 debugger with the three unpack levers active. Auto-wraps DLLs via `rundll32`. |

Installers ship in every GitHub release (`Aletheia_x.y.z_x64-setup.exe` for NSIS, `Aletheia_x.y.z_x64_en-US.msi` for MSI).
Current community builds are not Authenticode-signed, so Windows may show a SmartScreen warning. Verify the release's `SHA256SUMS.txt` before installing.

### The engine (Rust — `rust/aletheia-core/`)

The shipping engine. ~60 modules covering the full pipeline: PE/ELF/Mach-O
parsing and metadata, packer detection, bounded disassembly, the versioned
native IR with SSA, symbolic execution, deobfuscation passes, structuring
decompilation to C, Win32-API-aware annotation, string recovery, project
persistence, dynamic unpacking, and the ground-truth corpus scorer. See
[`docs/native-analysis.md`](docs/native-analysis.md) for interfaces and
[`docs/python-engine.md`](docs/python-engine.md) for the oracle contract.

| Module | What |
|---|---|
| `pe.rs` | Zero-dep PE reader — sections, entropy, R/W/X, import table walk, RVA↔offset, `.NET` detection, plus CLR/Authenticode/Go/RTTI/resource metadata. Port of `aletheia/pe.py`. |
| `detect.rs` | Packer verdict — UPX, VMProtect, Themida/WinLicense, Enigma, ASPack, MPRESS, PECompact, MEW, FSG, Obsidium, Petite, Lethe. Byte-equivalent to `aletheia/detect.py`. |
| `disasm.rs` | iced-x86 recursive descent + CFG + xrefs. |
| `ir.rs` + `decompile/` | Versioned IR, SSA, symbolic layer, and the full lower→AST→structure→C pipeline. |
| `unpack.rs` | Win32 Debug API single-stepper with three unpack levers — see below. |

### The hypervisor scaffold (C — `hv/`)

Clean-room Intel VT-x/EPT + AMD-V/NPT VMI hypervisor for observing a
sample from ring −1 (invisible to guest anti-debug). It is experimental
source that has never been signed, loaded, or run. See `hv/BRINGUP.md` for the
snapshotted-VM bring-up checklist and `hv/README.md` for the clean-room
provenance rules (Intel SDM Vol 3 / AMD APM Vol 2 cited inline).

---

## Dynamic unpack — the three levers

> [!WARNING]
> Dynamic analysis runs the selected binary with your user privileges. Aletheia is a debugger, not a sandbox. Only use samples you are authorized to analyze, inside a disposable snapshotted VM.

Beyond the classical write-then-execute detector, the Rust `unpack.rs`
layer adds three orthogonal signals:

| Lever | What it does | Default |
|---|---|---|
| **1 — anti-anti-debug** | Patches PEB.BeingDebugged + PEB.NtGlobalFlag before the target runs. `IsDebuggerPresent`-class and heap-flag scanners report clean. | **on** |
| **2 — guard pages** | `PAGE_GUARD` on every executable page; fires when a page written since load gets executed (Renovo-style). Off by default: interacts with Lever 3 on the shared BP replant pool. | **off** |
| **3 — ntdll API hooks** | Breakpoints `NtAllocateVirtualMemory` / `NtProtectVirtualMemory` / `NtCreateThreadEx`. Every executable alloc, W-to-X flip, and reflective thread spawn shows up in the result's event list. | **on** |

Combined with the in-image packer-target predicate (jump into a
`SizeOfRawData==0` reserved section or an RWX self-modifying section),
the detector handles:

- **UPX / ASPack / MPRESS / PECompact / MEW / FSG / Petite** — instant
  hit via packer-target predicate (14 ms on a UPX-packed canary in
  our unit tests).
- **VirtualAlloc-based reflective loaders** — hit via dynamic
  MEM_PRIVATE predicate (~3 s on the benign canary, ~milliseconds
  once we're near the payload).
- **DLLs** — auto-wrapped through `rundll32.exe "<path>",#1` so
  `DllMain` runs. Detection fires from there just as well.

Not handled without the (still-scaffold) HV layer:
**VMProtect Ultra / Themida Ultra / Enigma Maximum** — these virtualize
the code (there's no OEP to reach) and ship kernel-mode anti-debug that
user-mode can't cleanly defeat.

---

## Try it

### GUI

Grab the installer from the latest release, run it, drop a file on the
window. Left rail → Functions → click one. Right rail → Verdict + PE +
Imports. Bottom of the center → Decompile.

Drag the divider bars to resize any pane. Drag any pane's header onto
another pane's header to swap positions. Ctrl+F focuses find in the
top-most center pane.

### CLI (Rust `aletheia`)

```bash
# Static analysis to versioned JSON (also --batch for directories,
# JSON-RPC, and a read-only MCP server -- see docs/native-analysis.md)
aletheia sample.exe --count 500 --ir --out analysis.json

# Dynamic unpack of a sample (disposable VM only -- it is a debugger,
# not a sandbox; the workbench asks for confirmation first)
aletheia run-unpack suspect.exe
```

### Python oracle (test-only)

```bash
python -m pip install -e ".[dev]"
python aletheia.py suspect.exe          # read-only static triage
python -m pytest -q                     # golden + parity suite
```

The Python package no longer ships a dynamic layer, project model, or
Ghidra/IDA exporters — the Rust engine covers all of it. It exists so the
Rust ports can be regression-checked against a frozen reference.

### Engine, from Rust

```rust
use aletheia_core::{pe, detect, disasm, decompile, unpack};

let raw = std::fs::read("notepad.exe")?;
let info = pe::parse_bytes(&raw);
let verdict = detect::analyze(&info, Some(&raw));
println!("{}", verdict.summary());   // "likely clean (confidence 100%)"

// Dynamic unpack (Windows only)
let opts = unpack::UnpackOptions::default();
let result = unpack::run_unpack("\"C:\\path\\to\\sample.exe\"", &opts)?;
if result.detected {
    println!("OEP: {:#x} — {}", result.oep.unwrap(), result.reason);
}
```

---

## Reliability and bounded native analysis

Static desktop views now share immutable analysis snapshots. Function navigation
refreshes both assembly and pseudocode; outdated requests do not overwrite newer
selections. Native decoding follows backward/cross-section direct targets under
in-traversal instruction and mapping budgets, with explicit partial-result notes.
Only x86/x64 instruction analysis is enabled; other machine types remain metadata-only.

The Rust PE parser and detector are compared field-for-field against the
Python oracle on shared generated fixtures. Native analyst projects use
atomic saves, validated metadata, and retained sample identity. For the
native static JSON CLI, interfaces, limits, and repeatable quality gates,
see [native analysis](docs/native-analysis.md).

---

## Real numbers, on real binaries

| Sample | Verdict | Static | Dynamic |
|---|---|---:|---:|
| `notepad.exe` (raw) | likely clean 100% | 30 ms | no detection (20 s budget, no false positive) |
| `aletheia_canary.exe` (raw) | likely clean 100% | 30 ms | detected 2.7 s (MEM_PRIVATE at OEP `0x…`) |
| `aletheia_canary_upx.exe` (UPX-packed) | PACKED 100% — UPX | 30 ms | detected **14 ms** (in-image UPX0 jump) |
| `notepad.exe` full pipeline (historical Python run) | likely clean 100% | 6.3 s | — 203 functions decompiled, 4 MB of C-ish |

---

## Honest limits

Every heuristic that can lie says so on its output. The load-bearing ones:

- **Decompiler** coverage is bounded per function — unsupported instructions,
  irreducible flow, and unproven predicates surface as typed refusals and
  warnings, never silent guesses.
- **Symbolic execution** is structural satisfiability only — path
  constraints like `x + y > 10 AND x < 5` are not SMT-solved.
- **PDB** public symbol lookup and full debug data use separate paths. The
  full x64 PDB path covers selected procedures, compound argument layouts,
  and CodeView source locations. [Full x64 PDB support](docs/native-analysis.md#full-x64-pdbs)
- **Signatures** — structural predicates are heuristics, not proofs.
  Every match is cited on the return type.
- **HV** — experimental scaffold only; never signed, loaded, or runtime-validated.
  See `hv/BRINGUP.md`. Do not `sc start` on a machine you care about.
- **Dynamic-unpack layer** doesn't reach VMProtect Ultra or Themida Ultra.
  That's the HV's job once the scaffold matures.

If Aletheia isn't sure of something, it says so — via `warnings`, inline
comments in the emitted pseudocode, or a phrase in the reason string.
No fabrication.

---

## Repository layout

```
rust/                        Native workbench + engine
  aletheia-core/               Rust engine: pe / detect / disasm / decompile / unpack
  aletheia-app/                Tauri + React workbench

aletheia/                    Python test oracle (9 modules, frozen reference)
tools/                       Decompiler comparison + release/verification gates
viewer/                      Offline HTML analysis dashboard
tests/                       Golden files + oracle/parity/regression suite
  goldens/decompile/           pre-Rust behavior lock

hv/                          Clean-room VT-x/EPT + SVM/NPT HV scaffold
docs/                        Brand assets + engine docs
test-corpus/                 Benign write-then-execute canary
aletheia.py                  CLI dispatcher
LICENSE                      MIT
CHANGELOG.md                 Release notes
CONTRIBUTING.md              PR / issue guide
SECURITY.md                  Vulnerability disclosure policy
ROADMAP.md                   What's done, what's next
.github/workflows/ci.yml     Python, Rust, frontend, and publication-policy gates
```

---

## Status

**v0.2.0+** — the Rust engine is the shipping implementation; the Python
package is a frozen test oracle locked by 12 golden files (regen via
`ALETHEIA_UPDATE_GOLDENS=1`) and the `pe_parity.py` fixture corpus. CI
validates Python, Rust,
frontend, and publication policy on every push and pull request. A `v0.2.0`
tag builds the MSI and NSIS installers and publishes SHA-256 checksums.

## License

MIT — see [LICENSE](LICENSE).
