# Contributing to Aletheia

Aletheia is a defensive reverse-engineering toolkit. Pair behavior changes
with a bounded reproducer and make the limits of a heuristic visible. Follow
the [code of conduct](CODE_OF_CONDUCT.md) and use the
[security policy](SECURITY.md) for private vulnerability reports.

## What to include

- **Bug fixes.** Include the expected and actual behavior and a regression
  test. For detection changes, cover the false positive and retain the
  existing true positives.
- **Signatures.** Cite a public source, such as a paper, source repository,
  or sample hash with a documented loader pattern. Add a synthetic PE test
  exercising the pattern and document its confidence and limits in
  [the limits guide](docs/limits.md).
- **Rust ports.** Preserve byte-identical Python and Rust results on the
  shared golden files for the behavior being ported. The
  [architecture guide](docs/architecture.md) shows where to put a change.
- **Documentation.** Update user-facing limits when a public result or
  diagnostic changes.

The project accepts defensive analysis contributions under the scope in
[SECURITY.md](SECURITY.md). Share authorized synthetic or known-source
reproducers and cite other samples by SHA-256. Observe the clean-room rules
when consulting sources and building fixtures.

## Development setup

| Platform | Prerequisites |
| --- | --- |
| Windows | Git, Python 3.12 or later, rustup, and the MSVC x64 C++ build tools with a Windows SDK. For the desktop, use Node.js 24 with npm and the WebView2 runtime. |
| Linux | Git, Python 3.12 or later, the pinned Rust release, and a host C toolchain for portable core changes. |
| macOS | Git, Python 3.12 or later, the pinned Rust release, and Xcode Command Line Tools for portable core changes. |

Create a virtual environment with `python -m venv .venv`. From the
repository root, install the development extras with the environment's
Python.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

```sh
.venv/bin/python -m pip install -e '.[dev]'
```

With that environment active, the commands below use `python`. Python's
runtime uses the standard library, with Capstone available as an optional
decoder. The Rust toolchain is pinned in `rust/rust-toolchain.toml`.

For the workbench UI, run these commands from `rust/aletheia-app`. The
Tauri CLI comes from the lockfile.

```sh
npm ci
npm run tauri -- dev
```

The [hypervisor build notes](hv/README.md) and [bring-up checklist](hv/BRINGUP.md)
document the separate WDK and snapshotted-VM workflow. Follow their
clean-room provenance rules and cite the relevant SDM or APM section for
hardware constants.

## Test lanes

Run the offline Python selection and publication policy check from the
repository root for a fast local pass.

```sh
python -m pytest -q --ignore=tests/test_debugger.py --ignore=tests/test_unpack.py --ignore=tests/test_antidebug.py --ignore=tests/test_behavior.py --ignore=tests/test_imports.py --ignore=tests/test_pdb.py --ignore=tests/test_procdump.py
python tools/release_check.py
```

Run the native fast checks from `rust/` with dependencies cached.

```sh
cargo fmt --all -- --check
cargo clippy -p aletheia-core --lib --locked --offline -- -D warnings
cargo test -p aletheia-core --lib --locked --offline
```

Run the full workbench gate on Windows after installing the locked frontend
dependencies. Launch the verifier from the repository root and include the
resulting evidence in the pull request. Add `--offline-python` to use the
same offline Python selection shown above.

```sh
python tools/verify_workbench.py --output artifacts/workbench-check.json
```

### Fixture tiers

- **Tier A** fixtures built from in-repo source may run natively. Use the
  matching known-source fixture and record any toolchain skip.
- **Tier B** covers packed or protected fixtures and binaries carrying
  third-party runtime stubs. Default local runs and hosted CI skip their
  execution and record the skip. Local host execution requires an explicit,
  warned opt-in through `--tier-b-on-host` in a runner that supports S1.
  Hosted CI keeps those fixtures static.

### Golden files

For an intentional golden-output change, set `ALETHEIA_UPDATE_GOLDENS=1` for
the pytest run that regenerates `tests/goldens/`. Review the generated diff,
rerun the tests with ordinary settings, and explain the expected change in
the pull request.

## Coding conventions

- Match the surrounding code's naming, comment density, and idiom.
- Document incomplete results and uncertainty in public reports.
- Use typed errors and record the invariant in each `SAFETY:` comment.

## Sign off and submit

Sign off each commit under the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
`git commit -s` adds the `Signed-off-by` trailer using your configured name
and email. Check the latest message locally from the repository root.

```sh
git log -1 --format=%B | python tools/dco_check.py
```

Add user-visible changes under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).
In the pull request, record the checks you ran and their evidence, and call
out changes to file handling, process execution, IPC, or containment.

Good first issues name the relevant files, an acceptance check, and a mentor.
Candidates come from the [roadmap](ROADMAP.md), claims checks, and docs checks.

## License

Contributions are licensed under the project's [MIT license](LICENSE).
