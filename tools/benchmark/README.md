# Aletheia packer benchmark

A tiny harness that turns "Aletheia can unpack this" into a **number the README
can quote**. Point it at a clean PE, tell it which packers to try, and it
runs the full Aletheia static pipeline against each variant and emits a
comparison table. Packed variants are **not executed** unless you opt in with
`--tier-b-on-host` (see [Host execution](#host-execution-of-packed-variants)).

The known-source input is the repository's benign canary
(`test-corpus/canary`, built from in-repo Rust source):

```
cd test-corpus\canary
cargo build --release
cd ..\..
python -m tools.benchmark.runner test-corpus\canary\target\release\aletheia_canary.exe \
    --packers upx,mpress \
    --out logs\benchmark_canary
```

That writes `logs\benchmark_canary\benchmark_report.json` and
`benchmark_report.md`, and prints the same markdown to stdout. The first
`cargo build` of the canary needs its `windows-sys` dependency from crates.io
(or a local cargo cache). If `CARGO_TARGET_DIR` is set, the EXE is under that
directory instead of `test-corpus\canary\target`.

## What it measures

For each variant (the raw baseline + every packed copy), the harness records:

| Column         | Source                                            | What it tells you |
|----------------|---------------------------------------------------|-------------------|
| `Verdict`      | `aletheia.detect.analyze(...).summary()`          | The static call: PACKED / likely clean / which packer |
| `Fns`          | `len(Project.from_pe(...).functions)`             | Functions recovered by the disasm walk |
| `Imports`      | `pe.import_func_count`                            | Import-table entries visible on disk |
| `Decomp bytes` | `sum(len(decompile_function(fn).source))`         | Characters of pseudo-C emitted across every function (JSON `n_decompiled_chars`) |
| `Unpack`       | `aletheia.unpack.run_unpack(...).detected`        | Did the dynamic layer reach a candidate OEP? `skip` = the packed variant was not executed, `-` = never attempted (raw, or the pack failed) |
| `Wall`         | wall-clock time of the full pipeline              | How long Aletheia took on this variant |

The `Recovery ratio` at the bottom of the table is
`(Fns + Imports + Decomp chars) / same-sum-on-raw`. A ratio near 1.0 means the
packer was **transparent to static analysis** -- Aletheia saw just as much of
the packed file as the original. A ratio near 0 means the packer **hid** most
of the file from static tools; a large `Unpack = OK` (opt-in runs only)
alongside a low ratio is the harness's honest picture: static coverage is
gone, dynamic recovery finds the entry point.

### JSON report fields

Each entry in `runs` carries, among others:

| Key                    | Meaning |
|------------------------|---------|
| `n_decompiled_chars`   | Characters of pseudo-C, a size count. |
| `n_decompiled_bytes`   | **Deprecated** alias with the same value, kept for one release. Read `n_decompiled_chars`. |
| `unpack_ok`            | `true`/`false` when the packed variant was executed, `null` otherwise. |
| `unpack_oep`           | Candidate OEP from an executed unpack, else `null`. |
| `unpack_skipped`       | Why a packed variant was not executed: `"tier B host execution not enabled"` or `"hosted CI does not execute tier B"`. `null` for raw, for pack failures, and for executed variants. |
| `unpack_host_executed` | `true` when the harness ran this variant on this machine. |

## Host execution of packed variants

A packed variant carries a third-party runtime stub (UPX, MPRESS, Lethe, ...),
and `aletheia.unpack.run_unpack` works by **launching it under the debugger on
the machine running the benchmark**. So the harness treats packed variants as
tier B: off by default, possible on request, and always recorded.

| Mode | What happens |
|------|--------------|
| Default | Packed variants are analyzed statically only. Each packed row records `unpack_ok: null` and `unpack_skipped: "tier B host execution not enabled"`. |
| `--tier-b-on-host` (`benchmark(..., tier_b_on_host=True)`) on a non-CI host | Before the first unpack the harness prints one warning, `--tier-b-on-host: runs each packed variant on this machine; not recommended`, and adds it to the report's `warnings`. It then unpacks each packed variant once and records `unpack_host_executed: true` on its row. Treat such a report as local-only. |
| CI (`CI` is set to anything except empty, `0`, `false`, `no`, or `off`; or `benchmark(..., ci=True)`) | `--tier-b-on-host` is ignored, a warning says so, and each packed row records `unpack_skipped: "hosted CI does not execute tier B"`. Hosted CI for this repository never executes a third-party runtime stub. |

The raw baseline is never executed in any mode. Prefer the built-in disposable
sandbox or your own VM for dynamic unpacking (see `test-corpus/README.md`);
the host opt-in exists so the choice is yours, not because it is recommended.
The decision is the pure function `tier_b_policy(opt_in, ci)` in `runner.py`,
and `benchmark(ci=None)` reads the `CI` environment variable.

## What it does NOT measure (please be careful with the numbers)

* **`Decomp bytes` is CHARACTERS, not a semantic-fidelity score.** More text
  is not "better decompilation" -- it's just more pseudo-C. Two packers
  producing the same character count can produce wildly different quality.
  The JSON key is `n_decompiled_chars` for that reason.
* **`Imports` is the on-disk count.** Packers elide the import table down to a
  couple of loader-only functions. This harness does not reconstruct the IAT
  from a live-process dump; if you want that number, drop into
  `aletheia.imports.resolve_imports` by hand on a captured dump.
* **Unpack only runs with `--tier-b-on-host`, and it single-steps** from the
  entry point. On an ordinary program that never leaves its own image, it
  just spends its `max_steps` budget and reports `detected=False`. That is the
  correct result -- the file isn't packed -- not a harness bug.
* **The benchmark is one measurement per variant.** No repeats, no confidence
  interval. Treat it like a rough calibration, not a validated metric.

## Supported packers

| Adapter              | Tool                      | `available()` check |
|----------------------|---------------------------|---------------------|
| `RawPasser` (`raw`)  | `shutil.copyfile`         | always True (baseline, always runs first) |
| `UpxPacker`          | `upx --best <in> -o <out>`| `shutil.which("upx")` |
| `MpressPacker`       | `mpress -s <staged-out>`  | `shutil.which("mpress")` -- Windows only |
| `ThemidaDemoPacker`  | (none -- no scriptable CLI)| always False, on purpose |
| `LethePacker`        | `python $LETHE_BIN pack <in> <out>` | `LETHE_BIN` env var points at an existing file |

Any adapter whose `available()` returns False is **skipped with a warning**.
The benchmark still runs the raw baseline and every packer that *is*
available -- missing tools are data, not a fatal error.

### Themida (manual workflow)

`ThemidaDemoPacker` ships disabled because Themida's demo GUI has no
scriptable command line. Workflow:

1. Pack your sample with Themida by hand (GUI).
2. Drop the packed file into `tools/benchmark/samples/` (or anywhere).
3. Run the benchmark pointing at that file with `--packers=""` (or default) --
   the "raw" row will now be the Themida-packed file, and the
   `Verdict` column will name it via the section-name signature. The raw row
   is never executed, so this stays a static measurement.

## Running the harness

Programmatic:

```python
from tools.benchmark.runner import benchmark, render_markdown
report = benchmark("test-corpus/canary/target/release/aletheia_canary.exe",
                   packers=["upx", "mpress"],
                   out_dir="logs/bench_canary")
print(render_markdown(report))
```

`benchmark()` also takes `tier_b_on_host=False` and `ci=None` (see
[Host execution](#host-execution-of-packed-variants)); both must be real
`bool` values, so a stray string cannot switch host execution on.

Command-line:

```
python -m tools.benchmark.runner <input.exe> [--out DIR] \
    [--packers upx,mpress,lethe] [--no-decompile] [--tier-b-on-host]
```

* `--packers` -- comma-separated. Omit to run every registered packer that is
  available on this host. Pass `--packers=""` for a raw-only run.
* `--out DIR` -- write `benchmark_report.json` + `benchmark_report.md` there.
  The packed variants are dropped into `DIR/packed/`. `--out=DIR` and
  `--packers=LIST` also work.
* `--no-decompile` -- skip the (relatively expensive) per-function decompile.
  `Decomp bytes` will report 0 for every row.
* `--tier-b-on-host` -- unpack each packed variant by running it on this
  machine. Not recommended, warned, recorded, and ignored when `CI` is set.

## First run

Build the canary (see the top of this page), then run a raw-only baseline:

```
python -m tools.benchmark.runner test-corpus\canary\target\release\aletheia_canary.exe \
    --packers="" --out logs\benchmark_canary
```

You'll get a single-row raw baseline: the verdict, the functions the disasm
walk recovered, the decompiled character count, and `Unpack = -`. The canary
is small and its source is in the repository, so you can check those numbers
against code you can read. That row is your calibration -- every packer's row
is scored against it.

## Sample files

See `tools/benchmark/samples/README.md`. Sample binaries are NOT committed
(the whole directory is in `.gitignore`) -- drop your own files there and
point the benchmark at them.
