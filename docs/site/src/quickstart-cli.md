# CLI quickstart

Build `aletheia` from the repository's `rust` directory with the Rust toolchain
declared there. On Windows, run the resulting executable against a local PE.

```powershell
cargo build --locked -p aletheia-core --bin aletheia
.\target\debug\aletheia.exe C:\analysis\sample.exe --count 500 --ir --out analysis.json
```

The CLI reads the PE for static analysis. The JSON report includes disassembly
and decompiler results when those stages can analyze the selected code. `--ir`
includes intermediate representation and available frame evidence. Review
`errors` and the stage diagnostics when investigating a partial result. The
`--out` destination must be a new file.

Use `--addr 0x1000` to select a function at that RVA when working with the
[nested-switch fixture](tutorials/01-structured-switch.md). For another binary,
use the function's RVA or VA from that binary.
