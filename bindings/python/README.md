# Aletheia native Python bindings

The `aletheia-native` wheel exposes Aletheia's Rust analysis snapshots and saved
projects to Python. It can be installed alongside `aletheia-re`, which has its own
package and installation path.

## Build and install

The first qualification target is Windows x64 with CPython 3.12 and Rust
1.98.0 for `x86_64-pc-windows-msvc`. Run these commands from `bindings/python`
in a PowerShell session with the MSVC build tools and `uv` available.

```powershell
$env:RUSTUP_TOOLCHAIN = '1.98.0-x86_64-pc-windows-msvc'
$python = py -3.12 -c 'import sys; print(sys.executable)'
uvx --from maturin==1.12.6 maturin build --release --locked --interpreter $python
$wheel = (Get-Item target/wheels/aletheia_native-0.2.0-cp312-cp312-win_amd64.whl).FullName
$environment = Join-Path ([System.IO.Path]::GetTempPath()) "aletheia-native-$([guid]::NewGuid())"
uv venv --python $python $environment
$installed = Join-Path $environment 'Scripts/python.exe'
uv pip install --python $installed --no-deps $wheel
```

The binding has a separate Cargo workspace and lockfile. To place compiled
targets elsewhere, set `CARGO_TARGET_DIR` and pass `--out` with the intended
wheel directory.

## Snapshot API

```python
from aletheia_native import Snapshot

image = Snapshot.open("canary.exe")
print(image.format, image.byte_len, image.sha256)
print(image.pe_info()["machine"])
print(image.decompile()["source"])
```

`Snapshot.open(path)` accepts a path string or `os.PathLike`. It reads one
regular file and keeps those bytes for the lifetime of the snapshot.
`Snapshot.from_bytes(data)` accepts `bytes`. Both use the 128 MiB sample limit.
`format` identifies the input by its magic as `pe`, `elf`, `mach_o`,
`mach_o_universal`, or `unknown`. Inspect `pe_info()["ok"]` to check PE parsing.
`pe_metadata()` returns the Rust PE directory report, including any warnings.

`portable_images()` returns ELF and Mach-O load mappings, with slice order
preserved for universal binaries. It returns `None` for other formats.
`portable_bytes_at(image_index, address, length)` returns an exact file-backed
range at a link-time VA, or `None` when the range is unavailable.

`disassemble(address=0, count=1000, *, follow_calls=False)` traverses the selected
x86/x64 PE function. Set `follow_calls=True` to match the native CLI traversal.
`decompile(address=0, count=1000)` returns pseudocode and instruction source
links using the default engine options. `analyze_ir(address=0, count=1000)`
returns the Win64 `ir` and `frame` reports. Use `0` for the recorded entry or
pass a mapped VA or RVA. The engine tries VA first. The instruction limit
accepts values from 1 through 10,000. Results use Python dictionaries, lists,
strings, and integers matching the Rust reports. Diagnostics and warnings
carry partial results, and address integers retain their full precision.

`InvalidImageError` covers invalid parse or mapping data.
`UnsupportedImageError` covers unsupported formats or machine types, and
`AddressError` covers unresolved or unsuitable code addresses. These are
subclasses of `ValueError`. An out-of-range count or an oversized sample raises
`ValueError`. Integer conversion outside the Rust argument type raises
`OverflowError`, and system file access errors raise `OSError` subclasses.

## Saved projects

```python
from aletheia_native import Project

project = Project.open("review.aletheia")
project.bind(image)
print(project.sample_sha256, project.to_dict()["function_names"])
```

`Project.open(path)` validates a native schema-1 project with the shared Rust
reader. `sample_path` and `sample_sha256` expose saved identity metadata.
`to_dict()` returns the normalized project document. Empty optional fields
follow the Rust serializer's omission rules. `bind(snapshot)` verifies the
supplied bytes and validates saved addresses. Opening a project leaves embedded
sample and artifact paths as data. Schema and binding failures raise
`ProjectError`, a subclass of `ValueError`.

Run the [example](example.py) with an explicitly chosen sample and project.
For the [installed-wheel tests](tests/test_installed.py), set
`ALETHEIA_NATIVE_CLI` to an absolute path to the built `aletheia.exe`, then run
the following from a temporary directory outside the checkout.

```powershell
& $installed -I 'C:/path/to/Aletheia/bindings/python/tests/test_installed.py' -v
& $installed -I 'C:/path/to/Aletheia/bindings/python/example.py' C:/samples/canary.exe C:/projects/review.aletheia
```
