# Python engine (test oracle)

The `aletheia` package is **no longer the shipping engine**. It is a frozen
test oracle: the modules below are the reference implementation that the Rust
engine is checked against, and nothing else. Install with
`python -m pip install -e ".[dev]"` (Python 3.12+; Capstone is optional and only
needed for the disassembly-dependent tests).

| Module | Role in the oracle |
|---|---|
| `pe`, `detect` | Byte-for-byte parity target for `rust/aletheia-core/src/pe.rs` and `detect.rs`, exercised by `rust/aletheia-core/tests/fixtures/pe_parity.py` |
| `disasm`, `ir`, `dataflow`, `simplify`, `structuring`, `decompile` | Reference pipeline that generates the 12 golden files under `tests/goldens/decompile` and backs `tests/test_decompile*.py` |
| `symexec` | Frozen semantic reference for the Rust symbolic layer (`rust/aletheia-core/src/sym/`); structural satisfiability only, no SMT solver |

Removed with the demotion: the dynamic layer (`debugger`, `antidebug`,
`unpack`, `behavior`, `imports`, `dump`, `procdump`, `pdb`), the project model
(`project`, `diff`), signature/library scanners (`signatures`, `extract`,
`capabilities`), the bundled MSVC fingerprint catalog (`aletheia/data/`), and
the `ghidra-export` / `benchmark` / `dump-process` CLI subcommands. The Rust
engine supersedes all of them.

`python aletheia.py <file>` still performs read-only static triage (PE headers,
sections, entropy, packer verdict). For everything else use the Rust `aletheia`
CLI and the Tauri workbench — see [native analysis](native-analysis.md).

Run `python -m pytest -q` from the repository root. Golden decompiler output
lives under `tests/goldens/decompile`; regenerate only for an intentional,
reviewed behavior change via `ALETHEIA_UPDATE_GOLDENS=1`.
