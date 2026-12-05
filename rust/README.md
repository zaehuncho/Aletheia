# rust/ -- Aletheia Rust engine + Tauri UI

This is the shipping engine. `aletheia-core` is the analyzer library;
`aletheia-app` is a Tauri + React + TS + Tailwind desktop app that consumes it
over IPC; `aletheia-corpus` builds and scores the ground-truth corpus. The
Python package at `../aletheia/` is now a **test oracle only** — it exists so
the Rust ports can be checked against a frozen reference (see
`../docs/python-engine.md`).

## Layout

```
rust/
  Cargo.toml               workspace root (aletheia-core, aletheia-app, aletheia-corpus)
  rust-toolchain.toml      pin MSVC (Tauri deps need it on Windows)
  aletheia-core/           the engine library (~60 modules)
    src/lib.rs             crate facade + shared Error type
    src/pe.rs              PE reader (+ pe/ metadata: CLR, Authenticode, Go, RTTI, ...)
    src/detect.rs          packer/protector verdict (parity-checked vs Python)
    src/disasm.rs          iced-x86 bounded recursive descent + CFG + xrefs
    src/ir.rs, ir/         versioned native IR + Win64 lifter + evaluator
    src/sym.rs, sym/       symbolic layer (hash-consed terms, optional solver)
    src/decompile.rs, decompile/   full lower->AST->structure->C pipeline
    src/unpack.rs, unpack/ dynamic unpack detector (Win32 Debug API, 3 levers)
    src/dynamic.rs         platform-neutral Target trait + Windows debug impl
    src/cli.rs             the `aletheia` CLI (static JSON, batch, JSON-RPC, MCP)
    src/strings.rs         string-recovery engine (XOR/Base64/hex chains)
    src/project.rs, journal.rs, db.rs   analyst project model + CRDT journal
    tests/                 parity + regression suites (pe_parity.py oracle)
  aletheia-app/            Tauri + React + TS + Tailwind app
    src/App.tsx            workbench UI (~30 IPC commands)
    src-tauri/             Rust half: lib.rs IPC, workspace, static worker
                          (identifier com.zaehuncho.aletheia, 1400x900 window)
    package.json           React 19 + Vite 8 + Tailwind 4 + @tauri-apps/api
  aletheia-corpus/         ground-truth corpus builder + scorer (suite plan T17)
  fuzz/                    cargo-fuzz targets (not a workspace member)
  test-support/            shared test harness (not a workspace member)
```

## Build + run

```powershell
cd rust
cargo build                    # workspace: core + app + corpus
cargo test                     # runs all Rust tests (incl. Python parity oracle)

cd aletheia-app
npm ci                         # locked dependencies
npm run build                  # produces dist/ (Vite)
cargo tauri dev                # launches the desktop window
cargo tauri build              # produces a shipping .exe + installer
```

The `aletheia` CLI binary (`aletheia-core/src/bin/aletheia.rs`) supports
static analysis JSON, `--batch` directory mode, JSON-RPC, and a read-only MCP
server. See `../docs/native-analysis.md` for interfaces and limits.

## Toolchain notes

- **MSVC toolchain required.** Tauri's deps need `dlltool.exe`, which the GNU
  toolchain does not ship. `rust-toolchain.toml` pins MSVC for this workspace.
- **Node 20+ / npm 10+.**
- **Windows target only for now.** The analyzer is Windows-PE-focused, so this
  matches scope; ELF/Mach-O load-mapping inspection exists but full pipelines
  are PE/x64-first.

## Correctness contract

Ported modules must match the Python oracle on the shared fixtures: the 12
decompiler goldens under `../tests/goldens/` and the generated PE corpus driven
by `aletheia-core/tests/fixtures/pe_parity.py`. Where Rust has gone beyond the
oracle (full SSA decompiler, symbolic layer, dynamic debugger, corpus scoring),
the Python side no longer has a counterpart — the Rust tests are the contract.
