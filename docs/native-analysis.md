# Native static analysis

The Rust engine now exposes a reusable `analysis::AnalysisSnapshot` rather than
duplicating parse/disassemble/decompile orchestration in Tauri commands. Loading
bytes is static inspection: none of these APIs execute the sample.

## Architecture and data ownership

```text
file selection -> bounded broker read -> pinned bytes and SHA-256
                                            |
                            Windows AppContainer worker
                                            |
React request generations <- typed metadata, CFG and pseudocode
```

The desktop keeps up to four snapshots under a 128 MiB raw-byte cache budget.
Active jobs can retain evicted snapshots until they finish. At most two static
jobs and one dynamic job are admitted, including queued blocking work; excess
work returns a busy error rather than growing an unbounded backend queue.
Frontend static requests are serialized/coalesced, with one pending request per
category. When work is superseded, the frontend requests cancellation and waits
for the active operation to settle before starting the next one. The broker
acknowledges a request ID when it takes an analysis slot. A cancellation that
arrives before the acknowledgment is sent once the ID is available.

On Windows, each desktop static operation launches the desktop executable in
its worker mode. The broker sends a versioned request and the pinned sample
bytes over two inherited pipes. The sample path stays in the broker. The
worker receives no capability grants and must have an AppContainer token and
belong to its resource job before the broker sends the request. The job allows
one process, 512 MiB of committed memory, and 15 seconds of user CPU time.
The broker also enforces a 30-second wall-clock deadline and caps request
metadata at 2 MiB and replies at 32 MiB. Windows places the process in the job
at launch. [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
[Job limits](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)

Cancellable requests inherit an unnamed event with wait-only access. Only the
broker can signal it, using a request ID issued to the same webview. Byte
transfers, entropy and detector scans, and instruction decoding check for
cancellation during their loops. Other bounded analysis stages check at their
boundaries. A canceled request leaves its pinned session and project edits
available. [Windows event objects](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-createeventw)

A worker failure returns an error and a retry starts a fresh worker from the
broker's pinned bytes. The Windows broker has no in-process analysis fallback.
Profile initialization is serialized within the broker. Worker jobs then run
independently and rebuild engine state for each request. The Rust library and
example CLI use the engine directly.

`analyze(path)` returns PE metadata, the function catalog, the unwind table, the verdict, a session
ID, the canonical path, and the SHA-256 of the analyzed bytes. Subsequent
`disasm_at` and `decompile_at` commands accept an optional `session_id` (JavaScript
`sessionId`). Supplying it pins the analyzed bytes, even if the file is replaced
or removed. The path must belong to that session. An expired ID requires explicit
reanalysis and never silently falls back to changed bytes. Legacy callers that
omit an ID get a fresh, ephemeral read after file approval.

## ELF and Mach-O load mappings

Use **Open** to inspect a linked ELF executable or shared object, or a Mach-O
executable, dylib, or bundle. The Windows workbench parses these files in its
static worker and displays the link-time entry address, load segments,
initial permissions, virtual size, and file-backed range. Choose **All files**
for extensionless executables. For a universal Mach-O, use **Slice** to
inspect each architecture. All offsets refer to the original selected file,
including offsets in a universal slice. Addresses and sizes stay exact
across desktop IPC.

ELF mappings come from `PT_LOAD` in both ELF classes and byte orders.
`ET_DYN` covers shared objects and position-independent executables. Thin
Mach-O mappings come from `LC_SEGMENT` or `LC_SEGMENT_64`. The entry
address is available when an executable supplies `LC_MAIN` and its offset
from the `__TEXT` virtual base lands on file-backed executable bytes. Universal
files can use 32- or 64-bit slice tables. Scope for these formats is load
mapping and pinned-byte access.
[ELF program headers](https://gabi.xinuos.com/elf/07-pheader.html) · [Mach-O load commands](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/EXTERNAL_HEADERS/mach-o/loader.h) · [dyld entry validation](https://github.com/apple-oss-distributions/dyld/blob/main/common/MachOAnalyzer.cpp#L566-L591)

The Rust `AnalysisSnapshot::format()` identifies candidate formats.
`portable_images()` returns validated metadata or a load error.
`Image::file_span_at()` and `AnalysisSnapshot::portable_bytes_at()` require a
complete, contiguous, file-backed virtual range inside one segment.
`Image::address_at()` requires a unique mapping for the whole file range.
Zero-fill remains visible as the difference between file size and memory size.
Overlapping virtual mappings, invalid slice ranges, and out-of-file regions
produce a load error. The limits are 8,192 headers or load commands and
1,024 load segments per image, with up to 32 slices per universal file.

## ARM64 PE instructions and integer IR

Open an ARM64 PE to see A64 assembly from its entry. The **VA or RVA** field
accepts hexadecimal addresses. Select a row to inspect its integer IR and
original file offset. A direct target in the decoded view can be selected
from the IR pane. The workbench analyzes up to 400 instructions per request
using the sandboxed worker, and it reports traversal stops and unsupported
effects. Your sample stays pinned to the open session.

Choose **Metadata** for the PE inventory and its backed byte previews. An
**Open in assembly** link on a code record returns to the ARM64 decoder at
that record's address in the same pinned sample.

The Rust API is `AnalysisSnapshot::analyze_arm64`. It provides decoded
instructions, blocks, and source-linked integer effects. It accepts an
absolute VA or a PE RVA, and zero selects the PE entry. The caller can
enable traversal into mapped direct callees and supply a cancellation token.
The entry must be four-byte aligned and backed by executable file bytes.
Disassembly uses the Arm machine-readable encoding tables.
[exarmo-aarch64 0.4.0](https://docs.rs/exarmo-aarch64/0.4.0/exarmo_aarch64/) · [Arm A64 instruction guide](https://documentation-service.arm.com/static/674d8b61c7fc0d1f211dc776)

Lifted effects cover representative integer moves and arithmetic, NZCV
updates, conditional selection, scalar and pair memory operations, direct
and register branches, calls, and returns. The report preserves original
VAs, RVAs, and file offsets. Instructions outside that semantic coverage
retain their disassembly and carry an explicit unsupported effect. ARM64
workbench coverage includes original PE metadata, assembly, and integer IR.

## PE metadata inventory

`analyze_static sample.dll --pe-metadata` emits the `pe_metadata` object. This
mode runs without an entry point or instruction traversal. The Rust API is
`AnalysisSnapshot::pe_metadata`. The report gives file offsets and lengths
for verified byte ranges, plus RVAs when the range has a unique image mapping.
The certificate directory uses a file offset. The overlay starts after the
last mapped raw section or PE header and includes its byte length and entropy.

The desktop's **Metadata** tab requests the report from the static worker
when opened. The category filter and search narrow the displayed records.
Selecting a byte link displays the corresponding range in hex and ASCII,
with both file offset and RVA when available. The broker serves up to
128 bytes per page from the pinned session, including after the file on disk
changes. The metadata and byte commands require the session ID and its
matching path. Code exports and TLS callbacks can also open in assembly.

The inventory includes named and ordinal exports, forwarders, delay imports,
TLS templates and callbacks, RSDS identity and debug timestamp, base
relocations, load configuration, and resource leaves. Version resources
include fixed file and product versions, localized strings, and translations.
Manifests include decoded text and recognized requested-execution attributes.
The resource reader does not resolve external XML entities. The CodeView
reader exposes the PDB basename as a label.
[Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
[Application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)

Limits include 4,096 export slots and names, 256 delay descriptors and
8,192 lookup slots, 4,096 TLS callback slots, and 8,192 relocation slots.
Resource traversal is limited to eight levels and 4,096 entries. Decoding
manifest and version payloads uses at most 64 KiB per resource and 256 KiB
across the report. Missing file backing, malformed records, and limits appear
under `warnings` so independently readable metadata is still available.

### Build and signature evidence

The **Toolchain** category shows the optional header's reported linker version
and structurally valid Microsoft-style Rich records. Each record links to its
encoded product ID, build number, and count. The Rich checksum compares the
decoded records and DOS stub with the stored XOR key. These fields are editable
toolchain hints. [Rich header research](https://www.virusbulletin.com/uploads/pdf/magazine/2019/VB2019-Kalnai-Poslusny.pdf)

The **Import fingerprint** category uses `aletheia-import-set-v1`. It sorts
regular imports by ASCII lowercase DLL name and typed symbol, preserves symbol
case and repeated imports, and hashes the canonical records with SHA-256.
Descriptor order, import lookup order, and DLL name casing do not affect it.
Imports by ordinal retain the numeric ordinal. Aletheia withholds the
fingerprint when regular imports are absent, malformed, truncated, or bound
without a usable lookup table. The fingerprint is a clustering heuristic.
The report links to the directory and each contributing DLL's descriptor and
name. [PE import directory](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-idata-section)

The **Authenticode** category inventories embedded certificate records. On
Windows, it identifies top-level signers and shows issuer paths based on names
in the embedded certificates. It compares the stored image digest with the
pinned file for SHA-1, SHA-256, SHA-384, and SHA-512 when the raw sections
are contiguous and the certificate table ends at EOF. Other layouts have a
distinct status. Trust is reported as **Not evaluated**. This view checks the
image digest and displays embedded metadata. Catalog signatures, signer's
cryptographic signature, certificate trust, and timestamps require separate
verification. [Windows executable signing](https://learn.microsoft.com/en-us/windows/win32/secbp/understanding-pe-signatures)

The metadata reader bounds Rich parsing to a 64 KiB DOS stub and 256 Rich
records. The regular import scan shares the 4,096-descriptor and 100,000-slot
parser limits. The certificate reader accepts up to 16 records in a 16 MiB
table, with a 4 MiB envelope limit, 64 embedded certificates, and 16 signers
per envelope.

### Managed metadata and IL

The **CLR** category inventories the CLI header, managed entry token or native
entry RVA, metadata root and streams, ECMA-335 table counts and byte ranges,
module MVID, assembly name and version, and nested type names. The same data
appears under `pe_metadata.clr` in the `--pe-metadata` CLI report.
[ECMA-335, Partition II](https://ecma-international.org/publications-and-standards/standards/ecma-335/)

**Managed references** lists static AssemblyRef declarations by assembly name
and metadata token. Each row displays the declared version, culture when
present, and flags. It links the row, name, culture, public key or token, and
hash to their backing bytes. The blob links include the metadata length
prefix. The view renders a token as hexadecimal only when the row declares
a token and its payload is exactly eight bytes. These records describe what
the assembly references. Runtime binding and strong-name verification are
separate operations. The CLI exposes the same list as
`pe_metadata.clr.metadata.assembly_references`.

**Managed imports** lists the P/Invoke declarations in the CLR `ImplMap`
table. Search by the declared library, native entry point, or managed method.
Each row links to the mapping, its flags, and any backed `MethodDef`,
`ModuleRef`, and name bytes. Invalid links leave the original mapping row
available with a warning. The view retains up to 4,096 mappings and reports
the full table count. Resolution of the declared library and entry point
happens at runtime. The CLI exposes the same records as
`pe_metadata.clr.metadata.pinvoke_imports` when declarations are present.

**Managed resources** lists the CLR `ManifestResource` records. Each row
links to its metadata and name. Embedded rows link to the four-byte length
prefix and any nonempty payload fully backed by the CLR resource directory.
Empty resources keep their length-prefix link. Externally declared rows link
to their File or AssemblyRef metadata in the same PE. The reader leaves
invalid references and unbacked payloads visible with a diagnostic. The
view retains up to 4,096 rows and reports the full table count. The CLI
reports the same records as `pe_metadata.clr.metadata.manifest_resources`.

**Managed methods** is searchable by method token, name, declaring type, or
RVA. Each row links to its MethodDef record, name, signature blob, and any
verified tiny or fat IL header and code range. Abstract, runtime, and imported
methods can have a MethodDef without stored IL. Fat headers expose their
extra-sections flag.

**Managed exception regions** lists declared catch, filter, finally, and fault
clauses in method-section order. It links the clause, protected bytes, handler
bytes, filter bytes when present, and the metadata row for a typed catch. The
CLI exposes the same spans in `pe_metadata.clr.metadata.methods[].il.exception_clauses`.
Ranges are relative to the original IL code and checked against the backed
method body. Unsupported sections, malformed clauses, and scan limits retain
other verified rows and mark the method's exception inventory partial. The
reader visits at most 32 extra sections per method and 4,096 clauses per
report. The rows describe declared metadata and can be viewed without running
the assembly. [ECMA-335, Partition II, §25.4.5–6](https://ecma-international.org/publications-and-standards/standards/ecma-335/)

**External IL reference** shows the pinned assembly's path, SHA-256, and method
token. Verify the external file against that hash before using the token. On an
ILSpyCmd version with `--member`, a reference can be opened as IL with
`ilspycmd --ilcode --member 0x06000001 .\assembly.dll`.
[ILSpyCmd options](https://github.com/icsharpcode/ILSpy/blob/master/ICSharpCode.ILSpyCmd/README.md)

The scanner bounds metadata to 64 MiB and 32 streams. It lists up to 4,096
assembly references, 8,192 types, and 8,192 methods and retains the complete
table counts. Relationship walks are limited to 65,536 rows. Both optimized
`#~` and ordinary unoptimized `#-`
streams are supported. Edit-and-Continue deltas require a base module and
produce a diagnostic. Invalid rows or body mappings retain available evidence
and report which links are unavailable.

## Public PDB symbols

Use **Load public PDB** in the Functions pane for an original Windows x86 or
x64 PE. The native picker grants access to the local PDB. The broker sends
the selected PDB bytes and pinned PE bytes to the Windows static worker.
The reader matches the PE's RSDS GUID and age against the PDB GUID and linker
age and checks the machine type before it maps function records to backed
executable bytes. Stripped PDBs retain the public records needed by this
workflow. [Microsoft symbol files](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/symbols-and-symbol-files)

Each selected function can show the recorded PDB identity, SHA-256 of the
selected PDB, symbol stream offsets, and PE file location. A single public
name appears in the function list and can label the pseudocode declaration
when it is a valid identifier. Shared addresses retain their aliases and keep
the address label until the analyst names the function. Analyst names and
signatures take precedence. **Refresh public PDB** replaces the derived layer,
which stays attached to the current sample hash during reanalysis. Project
saves continue to persist the analyst annotations.

`analyze_static sample.dll --pdb-symbols matching.pdb` emits a standalone
`pdb_symbols` JSON report. The scan accepts MSF 7 PDBs up to 128 MiB and
reports the limits of one million inspected records and 16,384 retained
public function records when reached.

## Compiler-decorated names and MSVC RTTI

PE exports, import references, delay imports, and matched local PDB public
functions retain the original symbol and can include a demangled spelling.
The Functions pane accepts either spelling in search and displays the
demangled name for candidates with one public symbol. Analyst annotations
retain priority over that display name. CLI reports label the observed scheme
as `msvc`, `rust_v0`, or `rust_legacy`. The Rust legacy check requires the
compiler's trailing hash, which distinguishes common Itanium C++ names.
Input and display names have a 512-byte limit. [MSVC demangler](https://docs.rs/demangler/0.2.0/demangler/cpp/) · [Rust compiler demangler](https://github.com/rust-lang/rustc-demangle)

In **Metadata → MSVC RTTI**, original Windows x86 and x64 images can show
complete object locators, class hierarchy entries, object offsets, and
virtual table slots. The same report appears as `pe_metadata.msvc_rtti`
in the static CLI. A reported table requires an unambiguous, read-only
relocated locator pointer, a file-backed hierarchy rooted in its type,
and at least one relocated file-backed code pointer. The x64 locator
uses image-relative fields and a matching self RVA. The x86 locator and
hierarchy use 32-bit absolute pointers with `HIGHLOW` relocations at the
fields the reader follows. This includes Win32 images that link RTTI into
a read-only executable section. Base records keep their signed displacements
and the parent index validated from the compiler's preorder layout. Each
slot links to its pointer, relocation record, and target bytes.
[LLVM's Microsoft ABI implementation](https://llvm.googlesource.com/llvm-project/clang/%2B/refs/heads/main/lib/CodeGen/MicrosoftCXXABI.cpp)

The table lists consecutive validated pointers up to the next confirmed
locator pointer or a gap. It records when the 128-slot limit is reached.
The RTTI format supplies no declared slot count. Coverage
depends on the PE's available `HIGHLOW` or `DIR64` relocation records and the
relocation reader's budget. Images with stripped relocations or `/GR-` can
have no applicable records. The report limits traversal to 1,024 candidate
hierarchies, 256 reported tables, 64 base records per hierarchy, and 2,048
base records overall. Data outside those limits remains unreported.

## Known MSVC library functions

In **Functions**, choose **Identify library functions** for a Windows x64 PE.
The catalog marks exact matches, and **Hide library matches** filters them
while keeping the selected function visible. Open **Library fingerprint
evidence** to see the matched body, original archive identity and offset, and
the bytes of an observed incoming call when available. Analyst names and
matched public PDB symbols have priority over library suggestions.
`analyze_static sample.dll --library-functions` returns the same evidence as
the desktop scan. The Python project and comparison workflows use the same
fingerprints for function entries their disassembler reaches.

The catalog has 825 records from `libcmt.lib`, `libcpmt.lib`, `libucrt.lib`,
and `libvcruntime.lib`, generated from MSVC toolset `14.44.35207` and Windows
SDK `10.0.26100.0`. Each record carries a linker name and an archive location.
The generator selects relocation-free COFF COMDAT function bodies between
32 and 4,096 bytes. The matcher uses a 32-byte hash index, then verifies the
entire body with SHA-256 at a metadata-backed or observed direct-call entry.
Known unwind bounds constrain that match. Competing names for the same entry
remain ambiguous. The native report includes candidate traversal limits and
retains up to 4,096 matches.

This catalog covers exact bodies from the listed x64 builds. Implementations
that change with compiler versions, optimization or link-time rewriting may
require another catalog. The catalog contains hashes and provenance fields.
Regenerate both bundled copies with the installed archive paths.

```text
python tools/build_library_fingerprints.py aletheia/data/msvc-library-fingerprints.json --mirror rust/aletheia-core/data/msvc-library-fingerprints.json --toolset 14.44.35207 --sdk 10.0.26100.0 <libcmt.lib> <libcpmt.lib> <libucrt.lib> <libvcruntime.lib>
```

## Go build metadata

Open **Metadata → Go build info** to inspect the toolchain version, main
package and module, dependency versions and replacements, and build settings
declared in a Go-linked PE. The static CLI exposes the same data under
`pe_metadata.go_build_info` with `--pe-metadata`. Each entry links to its
file offset and RVA. The version link opens just the version string, and
the other links open the original package, module, or settings records.

The reader supports the legacy PE pointer layout and the inline string
layout introduced in Go 1.18. It validates the version and module framing
against the file's PE mappings. Legacy builds without module records can
point to a zero-filled descriptor. A malformed module block leaves a valid
toolchain version available and adds a warning. The values are declarations
embedded by the linker. [Go build information reader](https://go.dev/src/debug/buildinfo/buildinfo.go) · [Go build record parser](https://go.dev/src/runtime/debug/mod.go)

The reader searches up to 8 MiB in the first eligible initialized data
section, examines at most 64 aligned candidates, and withholds a result if
multiple valid headers are present. It reads up to 512 KiB of framed module
metadata and retains parsed records within the first 8,192 lines, with a
limit of 8 KiB per line. The report counts skipped records and warns when an
aligned header or module data fails validation.

## Go PC/line metadata

Use **Metadata → Go functions** to search retained function names and source
paths in Windows x86 and x64 PEs. The static CLI's `--pe-metadata` report
exposes the same data under `pe_metadata.go_symbols`. Each function links to
its name, table entry, record and file-backed code. When the PC data maps
the function's entry to a source file and line, their supporting bytes are
also available in the workbench.

The reader recognizes the Go 1.16–1.17, 1.18–1.19 and 1.20+ PC/line layouts.
Older layouts carry absolute PCs or a text address in the header. When the
newer header reserves that field, a matching runtime `moduledata` record
supplies the text address. The reader corroborates that record against the
PC bounds and subtable pointers, so stripping COFF symbols does not prevent
recovery. [Go PC/line reader](https://go.dev/src/debug/gosym/pclntab.go) · [Go runtime module layout](https://go.dev/src/runtime/symtab.go)

The reader checks that recovered code belongs to one contiguous file-backed
range. Older formats, conflicting tables and images without a verified text
address have no function listing. A missing source mapping leaves the function
name and address available. The report covers source positions at function
entries. The recorded file paths are displayed as binary metadata.

Discovery scans up to 32 MiB of readable non-executable section data and
examines up to 16 header candidates. The report retains up to 8,192
function rows and 3 MiB of combined name and path text. For a larger table,
the function listing includes entries from both ends. Counts show invalid
rows within the listing window and rows omitted by the report limits.

## Typed Win32 imports

Expand an import in **References** to see its IAT slot and any signature matched
by PE machine, DLL and exact export name. Catalog coverage includes x86 and x64
named imports in the normal PE import table. Ordinal imports, delay imports,
API-set aliases and conflicting signatures can remain untyped.

On Win64, pseudocode adds a declaration beside a call through a matching
file-backed IAT slot. It shows symbolic enum names when dataflow proves a
register argument or a reaching store for a stack argument. A width-checked
proof follows up to 16 register definitions through copies and immediate
`AND`, `OR`, and `XOR` operations. Exact enum values and combinations of
independent single-bit flags are supported. `MESSAGEBOX_STYLE` also decodes
the documented button, icon, default-button, and modality fields alongside
independent flags. In a partly recognized value, reserved fields and unknown
bits remain in hex. Other grouped flags and arguments with uncertain
definitions may remain numeric. [Microsoft MessageBoxW flag groups](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-messageboxw)

The static CLI's `decompiled.import_calls` records the call instruction, IAT
slot, method token,
metadata identity, and any symbolic value with its defining write or stack
store. Selecting the symbolic line number in the workbench opens the defining
instruction in Assembly. [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention)

The checked-in tables contain 18,319 import keys and 1,072 associated enums
derived from `Microsoft.Windows.SDK.Win32Metadata` version `71.0.45-preview`.
The WinMD SHA-256 is `b9e476a81e14060040804e4cf09b2973fc53a174befc7b3b670d4db72eef55af`.
The project ships the derived tables and the desktop and CLI look them up
offline. [Versioned Microsoft package](https://www.nuget.org/packages/Microsoft.Windows.SDK.Win32Metadata/71.0.45-preview)

To regenerate the tables, extract `Windows.Win32.winmd` from that package
and run this command from the repository root with the .NET 8 SDK.

```text
dotnet run --project tools/win32_metadata -- <path-to-Windows.Win32.winmd> 71.0.45-preview b9e476a81e14060040804e4cf09b2973fc53a174befc7b3b670d4db72eef55af rust/aletheia-core/data/win32
```

## PE triage

`analyze_static sample.dll --pe-triage` emits the `pe_triage` report from the
same native engine as the desktop's **Triage** tab. The report includes
printable ASCII and wide ASCII-range UTF-16LE runs, half-overlapping Shannon
entropy windows, and signature evidence. The tab loads on demand and offers
filterable Strings, Entropy, and Signatures views. The entropy chart shows the
peak sampled window in each displayed bin. Select a finding to view its
pinned bytes or follow a decoded reference to the instruction and, when
available, its containing function.

The signature set covers four literal cryptographic constant prefixes,
decoded AES and vector AES instructions, and one contiguous scalar rotation
sequence with the register relationships used in a ChaCha quarter-round.
These are observations about individual bytes or instruction sequences.
[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)
[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.1)

Entropy starts with 256-byte windows at 128-byte steps and increases the
window and step together to cover the file within 8,192 windows. String
previews hold up to 256 characters and preserve the full byte span. The scan
returns up to 8,192 strings, 1,024 literal signatures, and 1,024 decoded
signatures. Instruction references are limited to a direct traversal from
up to 512 code seeds and 32,768 decoded instructions. Each finding retains
up to eight reference links and reports the total found in that traversal.
Scan coverage and any additional limits appear in the report and desktop.

### Optional YARA-X rules

Build from `rust/aletheia-app` with `npm run tauri -- build --features
yara-rules` to enable the **YARA-X** category under **Triage**. Choose a local
UTF-8 `.yar` or `.yara` file. The Windows analysis worker compiles the
selected rules and scans the current pinned PE bytes. The report includes
the SHA-256 of the rule source and up to 16 compiler warnings. Compile and
scan failures are shown in the category.

The engine accepts text, hex, and regex patterns and provides the `pe`,
`hash`, `math`, and `string` modules in this build. Rule files are limited
to 256 KiB. `include` directives are disabled, and YARA-X applies a
five-second scan timeout inside the existing Windows worker limits. The
view keeps up to 128 matching rules, 64 pattern locations per rule, and
2,048 pattern locations total. The caps apply to the report after rule
conditions are evaluated, so predicates such as `#pattern` keep their
normal meaning.

Each pattern location shows its exact file range and links to its pinned
bytes or Hex. A section and RVA appear when the full range maps uniquely.
The function link requires the full range to lie in decoded bytes owned
by one function. A condition-only hit has no pattern location. The view
reports the total matches when some locations are omitted.

Run `cargo test -p aletheia-app --test static_worker --features yara-rules
--locked --offline` from `rust` after fetching the optional dependencies.
[YARA-X rule syntax](https://virustotal.github.io/yara-x/docs/writing_rules/anatomy-of-a-rule/)

### Optional capa capability rules

Use the optional `capabilities` dependency to evaluate capa YAML rules with
the official 10.0.0 matcher and its Vivisect backend. This workflow accepts
native x86 and x64 Windows PEs. Pass each local rule file separately, including
rules referenced as dependencies.

```powershell
$report = uv run --extra capabilities python -m aletheia.capabilities sample.dll --rule capability.yml
if ($LASTEXITCODE -eq 0) { $report | Set-Content -Encoding utf8 sample.capa.json }
```

Open the same sample in the desktop, choose **Triage → capa**, and import
`sample.capa.json`. The worker checks the sample's SHA-256, machine, and byte
length. It verifies each linked file offset against the pinned PE mapping.
The view shows the originating rule file, ATT&CK and MBC tags declared by the
rule, and matching function and feature locations. **Open function** selects
the reported entry. Feature rows can open the byte at a verified offset.

The report covers functions the backend discovered from the immutable sample.
It shows the number of functions analyzed, function-scope rules selected,
total matches, and omitted evidence. The adapter accepts up to 128 rule files,
256 KiB per file and 2 MiB total, and reports up to 256 function matches and
64 evidence locations per match within its JSON budget. Sample and mapped
image limits are 128 MiB and 512 MiB respectively. The command stops its
analysis subprocess after 90 seconds.
[capa rule format](https://github.com/mandiant/capa-rules/blob/master/doc/format.md)

### Export STIX evidence

In the PE workbench, choose **Triage → Export STIX…** and select a new JSON
file in the native save dialog. Export uses the triage findings for the open
snapshot independently of the visible filter and page. It includes optional
YARA-X and capa results already loaded for that snapshot and the most recent
completed debugger result still associated with the current analysis session.
Export reads the debugger result already in memory.

The STIX 2.1 bundle includes a File observable with the pinned SHA-256,
filename, and size. Notes link back to that File through `object_refs`. Each
Note's `content` holds an `aletheia-evidence` JSON object with
`schema_version: 1`, `kind`, `coverage`, `reported`, `omitted_by_export`, and
`records`. Note kinds are `strings`, `regular_imports`, `delay_imports`,
`built_in_signatures`, `yara_x`, `capa`, and `behavior`.

Static evidence retains file offsets, byte lengths, and RVAs where the analysis
resolved them. Regular imports include verified lookup entries and declared IAT RVAs
from the import fingerprint walk. The fingerprint is unavailable for
incomplete or bound tables without usable lookup names. Condition-only YARA-X
hits retain the rule identity and an empty location list. Runtime events
retain their order and numeric parameters. Runtime VAs use hexadecimal strings.
The existing debugger preflight and execution race still applies.

The import metadata retains up to 4,096 regular symbol lookup records per
sample. Notes cap serialized records at 160 KiB each and list rows omitted
by export separately from any coverage limits reported by the engine. Saving
checks the File hash and size against the pinned session and rejects bundles
above 3 MiB. The destination must be new.
[STIX 2.1 specification](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html)

### IOC classification

`aletheia_core::intel::ioc::extract` turns the triage strings into
indicators of compromise. It is a core API with no CLI flag or desktop view
yet. Each string is re-read from its full file span, not the 256-character
preview, and must decode to that preview in the open snapshot. The full PDB
path from the CodeView record is added as a `pdb_path`. Kinds are `url`,
`domain`, `ipv4`, `ipv6`, `email`, `registry_key`, `file_path` (including NT
forms such as `\Device\…` and `\??\…`), `named_pipe`, `mutex_candidate`,
`pdb_path`, and `hash_literal`.

Each IOC has a normalized value, a defanged display, a rank, and up to eight
provenance entries with a total. An entry gives the exact span of the value,
the code references to the string that holds it, and the referencing
function. Values are normalized as follows: lowercase schemes, hosts,
domains, and hashes; RFC 5952 IPv6; and full hive names for registry keys
(`HKCU` and `\Registry\User` become `HKEY_CURRENT_USER` and `HKEY_USERS`).
A port is not part of an address or domain value.

Tags describe where a value was found:

- `referenced_by_code`: the triage reference scan reached the containing
  string.
- `no_reference_found`: the scan, within its reported coverage, found no
  reference. This does not prove the value is unused.
- `in_manifest`, `in_version_info`, `in_certificate`, and `in_overlay`: the
  value lies in an `RT_MANIFEST` or `RT_VERSION` payload, the certificate
  table, or the overlay.
- `reserved_range`: for IPv4, `0.0.0.0/8` and loopback (RFC 1122), private
  (RFC 1918), shared (RFC 6598), link-local (RFC 3927), benchmarking
  `198.18.0.0/15` (RFC 2544), documentation (RFC 5737), multicast, and
  class E. For IPv6, unspecified, loopback, link-local, and multicast
  (RFC 4291), unique local (RFC 4193), documentation (RFC 3849), and
  IPv4-mapped forms of reserved IPv4 addresses. For names, RFC 2606
  (`.test`, `.example`, `.invalid`, `.localhost`, and `example.com`,
  `.net`, and `.org` with their subdomains). URL and email values are
  tagged by their host.

Rank starts at 100. A code reference adds 100, a reserved range subtracts
50, and a manifest, version, or certificate location subtracts 60. Tags
lower a value's rank but never remove it.

Classification is syntactic. There is no TLD list, no lookup, and no
resolution. Path-like values are found first: pipes, registry hives and
`SOFTWARE\`/`SYSTEM\` relative keys, `Global\`, `Local\`, and
`BaseNamedObjects` names, and drive, UNC, device, NT, `%VARIABLE%`, and
common Unix paths. A Windows path may contain spaces, so the words after
its first space are also searched for URLs, domains, addresses, and email
addresses; words that contain `\` or `/` (without `://`) are part of the
path and are not. URLs need `scheme://` and a host, with a port of one to
five digits if any. The remaining tokens are
tried as an email address, IPv6, IPv4 (dotted quad, no leading zeros), a
32-, 40-, 64-, or 128-digit hex hash, and a domain name.

A token that ends in `.dll`, `.exe`, `.sys`, `.pdb`, or another common
executable or data extension is a file name, not a domain, unless a scheme
precedes it. TLDs that are also extensions, such as `.zip` and `.mov`, stay
domains. A bare file name is not reported.

Expected false positives:

- Version strings that look like dotted quads (`1.0.0.0`). Those in a
  manifest or version resource are tagged and ranked down.
- Dotted identifiers with an all-lowercase or all-uppercase final label,
  such as `config.json` or `foo.bar`.
- Manifest schema URLs, and CRL and OCSP URLs in certificates. These are
  tagged.
- Any 32- to 128-digit hex constant reported as a hash literal.
- Command-line text after an unquoted Windows path with spaces, when no
  extension or switch ends the path. A registry key or mutex name runs to
  the end of such text.
- Dotted words after a space in a path, such as `final.json` in
  `C:\My Files\report final.json`, reported as domains.

Expected false negatives:

- Text that the triage scanner does not report: non-ASCII text, strings
  shorter than four characters, and strings built at run time or past the
  8,192-string limit.
- Internationalized domain names written in Unicode rather than `xn--` form.
- Bare file names such as a dropped `svchost.exe`.
- Defanged input such as `hxxp://` or `[.]`.
- A network value after a space in a path when it shares a word with `\`
  or `/`, such as `8.8.8.8\x` in `HKCU\Run\A then 8.8.8.8\x`; a URL in such
  a word is still found.
- A URL whose authority ends in `)` or `:` before a query (`xx://h)?q=1`):
  the run up to the next space is skipped without a match, so a URL later
  in that run is lost. This keeps the scan linear.
- Values over 4,096 bytes, and values cut off by the per-string re-read
  budget, which defaults to 64 KiB. The total re-read budget defaults to
  32 MiB.

The report holds up to 8,192 IOCs. Its coverage block repeats the
reference scan and the triage warnings, and counts cut, unreadable, and
skipped strings and omitted occurrences.

The unit tests cover more than 60 classification cases and a synthetic PE
with `lea` references, wide strings, a decoy, a CodeView record, and
manifest, certificate, and overlay spans. The fixture `intel_iocs.c` holds 12
IOCs and an exported-data decoy. To build it and compare the result with
`intel_iocs.expected.json`, run `cargo test -p aletheia-core --test ioc_msvc
--locked --offline -- --ignored` from `rust`; this needs MSVC.

## Backend interoperability

The [headless Ghidra workflow](../tools/ghidra_export/README.md#ghidra-headless-annotation-reports)
creates a report for **Analysis → Import Backend Annotations…**. The review
accepts individual names and supported signatures as one undoable project
edit. Review the source and prototype at each RVA before applying the batch.

To inspect Ghidra pseudocode for a specific function, create a
[headless pseudocode report](../tools/ghidra_export/README.md#ghidra-headless-pseudocode-reports).
Open the matching original x86 or x64 PE, select that function, and choose
**Backend…** in **Decompile**. Aletheia matches the report against the pinned
sample's SHA-256, machine, and selected entry RVA. It checks each line location
against file-backed executable bytes. The displayed source stays as exported.
A line links to assembly when the active Aletheia view contains a decoded
instruction at the reported address. Use **Show native** to return to the
built-in decompiler. Imported pseudocode is transient and its producer,
version, filename, and reported warnings stay visible in the pane.

Legacy Python projects can export names and comments in the opposite
direction with `aletheia.py ghidra-export`. The command checks the saved
sample identity and captures its PE image base. The generated importer
checks Ghidra's recorded executable SHA-256 before applying any edits and
bounds each translated RVA to mapped program memory.
[Legacy Ghidra export](../tools/ghidra_export/README.md#export-an-aletheia-project-to-ghidra)

The **File** menu can export the current function names and comments,
including unsaved edits, to either of two local files.

- **Export Annotations for x64dbg…** creates an uncompressed `.dd64` database
  for x64 or `.dd32` for x86. Labels and comments use the module basename
  and relative addresses. Open the matching module in x64dbg or x32dbg and
  compare its SHA-256 with `aletheia.sample_sha256` in the export before using
  **File → Import database**. Use a separate debugger database when you want
  to preserve an existing one. The export reports any comments that exceed
  x64dbg's 510-byte UTF-8 limit. Both architectures passed a `dbload` and
  `dbsave` round trip in the 2026.05.27 release.
  [x64dbg database format](https://github.com/x64dbg/x64dbg/wiki/Database-format) · [Import database](https://help.x64dbg.com/en/latest/gui/menus/File.html#import-database)
- **Export Annotations for IDA…** creates a JSON manifest for the
  [IDA import script](../tools/ida_import/import_aletheia_annotations.py).
  Open the same input in an IDA edition with IDAPython and run that script
  through **File → Script file**.
  Select the exported JSON. The script checks IDA's recorded SHA-256, adds
  the current image base to each RVA, and applies labels and comments at
  exact function entries. Existing names and comments are counted separately.
  [IDAPython availability](https://hex-rays.com/faqs/am-i-getting-access-to-the-ida-development-kits-with-ida-free) · [IDAPython input identity API](https://python.docs.hex-rays.com/ida_nalt/index.html)

## Desktop file authority

The main local webview is granted the application's named commands. The
renderer uses a native single-file picker for samples, projects, symbols,
rule sources, and reports. A native file selection, native drop, or native confirmation can
authorize an individual path. The broker remembers up to 64 selections in
memory. Projects are opened after approval, and any unapproved sample path
stored in the project requires separate confirmation. SHA-256 still determines
whether the actual bytes match the project.

The broker checks the final path on a Windows read handle before reading bytes.
Network paths, mapped remote drives, Windows device paths, and alternate data
streams are rejected. Project saves use a native dialog and a local resolved
parent directory. Only approved project paths can supply a suggested directory.

Custom commands require JSON objects. The application checks the serialized
payload size after Tauri decodes it and before dispatch. The limit is 128 KiB
for ordinary commands and 3 MiB plus 128 KiB for project, annotation, and STIX save IPC. The use of
inline styles for workbench layout continues under the CSP. The policy blocks
frames, form submissions, object embeds, and base URL overrides.

Native file access and execution prompts default to **Cancel**. Dynamic
execution requires **Run sample** every time and launches the current on-disk
path. The [guest procedure](../test-corpus/README.md#disposable-windows-guest)
describes the fixture and environment needed for runtime validation.
The workbench shows **Request pending…** while waiting for the native command,
including while the confirmation is open. If a run returns without a detection,
the panel distinguishes an observed process exit, a nonzero exit, a step
limit, and an unobserved exit. The native result provides the reason and any
observed exit code.
The GUI supplies its session ID and a preflight byte comparison rejects changes
observed since analysis. This comparison does not lock the path through process
creation and does not eliminate file-replacement races. Path-only legacy callers
have no analyzed-byte identity to compare.

## Local release evidence

Install the locked frontend dependencies with `npm ci` from
`rust/aletheia-app`. Populate the Cargo cache from `rust` with
`cargo fetch --locked --target x86_64-pc-windows-msvc`. From the repository root,
choose an output location with room for two Cargo release targets and run the
Windows x64 executable check.

```powershell
python tools/verify_desktop_repro.py --output D:\Aletheia-build\desktop-release
```

The check builds from one checkout with separate Cargo target directories. It
records the source file hashes, tool versions, executable hashes, and byte
comparison in `desktop-build.json`. `SHA256SUMS.txt` identifies both unsigned
executables. It exits with status 1 on a build failure, source drift, or binary
mismatch. Build logs stay with the evidence.

To package a verified executable locally, set `CARGO_TARGET_DIR` to the
evidence directory's `first` target and run the following from
`rust/aletheia-app`.

```powershell
npm run tauri -- bundle --bundles msi,nsis --ci --no-sign
```

The MSI and NSIS outputs are under `release/bundle` in that target directory.
Record their SHA-256 separately from the executable comparison.

Check the release's runtime prerequisites on a clean Windows x64 guest. The
2026-11-25 standalone capture candidate reached the Windows loader and failed
on missing `VCRUNTIME140_1.dll` and `VCRUNTIME140.dll` even though WebView2 was
present. For standalone qualification, stage the signed
[Microsoft Visual C++ v14 x64 Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist)
offline and record its hash and installed version. Exercise MSI and NSIS
separately to determine what each installs on a clean guest.

The tested 0.2.0 MSI and NSIS packages both installed offline in Windows
Sandbox. The MSI skipped its WebView2 bootstrapper when it found a stale
Evergreen registration. In the NSIS test, default WebView2 discovery still
failed after the installer returned success. Verify discovery and desktop
startup in the intended guest account when qualifying either package.

Generate CycloneDX dependency inventories from the same locked inputs. Run
`npm sbom --sbom-format cyclonedx --package-lock-only --offline` from
`rust/aletheia-app` and save the JSON output. With `cargo-cyclonedx` installed,
run the following from `rust` and collect the desktop executable BOM at
`aletheia-app/src-tauri/aletheia-app_bin.cdx.json`.

```powershell
cargo cyclonedx --format json --spec-version 1.5 --target x86_64-pc-windows-msvc --describe binaries
```

The frontend inventory includes build dependencies. The
[release staging tool](../tools/prepare_release_assets.py) checks both
inventories against the current app version, replaces local Cargo component
references with portable identifiers, and checks that dependency references
resolve. It stages the versioned x64 MSI and NSIS installers alongside
`native.cdx.json`, `frontend.cdx.json`, and `SHA256SUMS.txt`.

The [tag release workflow](../.github/workflows/release.yml) verifies the
staged files against a GitHub build provenance attestation before publishing
them with `build-provenance.sigstore.json`. For a release carrying that bundle,
verify a downloaded artifact with the matching tag and signer workflow.
[GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify)

```powershell
gh attestation verify $artifact --repo zaehuncho/Aletheia `
  --bundle .\build-provenance.sigstore.json `
  --signer-workflow zaehuncho/Aletheia/.github/workflows/release.yml `
  --source-ref "refs/tags/$tag"
```

Use the app release's `v`-prefixed tag for `$tag` and a local installer or
inventory path for `$artifact`. Authenticode signing is a separate step.

## Native CLI

`aletheia` is the supported native command line. It reads local files through
the same snapshot engine as the desktop, never executes a sample, and needs no
Tauri, Python interpreter, or live process. From the `rust` directory:

```powershell
cargo build -p aletheia-core --bin aletheia --release --locked --offline   # target\release\aletheia.exe
cargo run -p aletheia-core --bin aletheia --locked --offline -- C:\path\program.exe --count 1000
cargo run -p aletheia-core --bin aletheia --locked --offline -- C:\path\program.exe --addr 0x1000 --out report.json
cargo run -p aletheia-core --bin aletheia --locked --offline -- C:\path\program.exe --addr 0x1000 --ir
cargo run -p aletheia-core --bin aletheia --locked --offline -- --batch C:\samples --out C:\reports\batch.json
cargo run -p aletheia-core --bin aletheia --locked --offline -- --help
```

`cargo run -p aletheia-core --example analyze_static` remains available and
runs the same implementation (`aletheia_core::cli`). The two differ only in the
program name printed in usage text, so the `analyze_static` commands elsewhere
in this document work unchanged with `--bin aletheia`.

Reports are written to stdout, or to a new file with `--out`. Diagnostics about
the invocation or publication go to stderr, followed by usage text for an
argument error. `--help` prints usage on stdout and must be the only argument.

### Project journals

The project commands accept schema-1 and schema-2 `.aletheia` files. Opening
a schema-1 file represents its annotations as legacy journal operations.
When two schema-1 copies have diverged, a deleted annotation can return
during merge if the other copy still includes it.
`log` prints operations and their head status. `conflicts` prints each
conflicted key, its competing heads, and the selected winner. Both include
actor names and rejected operations.

```powershell
aletheia project log review.aletheia --sample .\sample.exe
aletheia project conflicts review.aletheia
aletheia project merge ours.aletheia theirs.aletheia --out merged.aletheia
aletheia project merge merged.aletheia merged.aletheia --schema 1 --drop-unsupported --out legacy.aletheia
```

Pass `--sample` to verify the sample SHA-256 and check journal targets against
the image. Project paths are saved metadata. `merge` requires matching sample
hashes and writes a schema-2 project with the first input's local observations.
Schema-1 export reports dropped kinds and counts. If exporting would drop
annotations or conflicts, the command requires `--drop-unsupported`.

To enable the driver for Git, add `*.aletheia merge=aletheia` to the
repository's `.gitattributes` and configure the driver locally.

```powershell
git config --local merge.aletheia.driver 'aletheia project merge-driver "%O" "%A" "%B"'
```

The driver merges all three journals and updates Git's working file while
preserving its local observations. Concurrent annotation conflicts remain in
the merged journal and can be inspected with `project conflicts`.

### Single-file report

The report is versioned JSON containing `schema_version`, `path`, `pe`, `x64_function_table`, `function_catalog`, `verdict`,
`disassembly`, `decompiled`, and stage-specific `errors`. Unavailable stages are
`null`, not empty successful results. Budget-limited analysis remains useful and
includes diagnostics/warnings. The output destination must not already exist;
the input sample is never overwritten. Failed stages still produce an
inspectable report when output publication succeeds.

`schema_version` is 1. The stable envelope is:

| Field | Meaning |
|---|---|
| `schema_version` | Version of this envelope. |
| `path` | Canonical input path, or the path as given when it cannot be resolved. |
| `pe`, `x64_function_table`, `function_catalog`, `verdict` | Always present; `null` when the input was not read or is an `.alrec`/`.alvm` artifact. |
| `disassembly`, `decompiled` | Always present; `null` when the stage did not run or failed. |
| `pe_metadata`, `pe_triage`, `library_functions`, `pdb_symbols`, `recovered`, `fixture_vm`, `ir`, `win64_frame`, `debug_types`, `drcov`, `validation` | Present only when that stage was requested and produced a result; otherwise omitted. |
| `errors` | Always an array of `{stage, message}`. Empty when every requested stage succeeded. |

Stage payloads are the engine evidence types described in the other sections of
this document. Within version 1, fields may be added to the envelope or to a
stage payload; clients should ignore fields they do not recognize. Removing or
renaming a field, or changing its meaning or its `null`/omitted behavior, takes
a new `schema_version`.

### Validate native pseudocode

Original Win64 PE files use the structured AST renderer by default and
report the Evidence dialect. `--ast` includes the typed tree and source
tokens in the report. Rust callers can select the previous renderer with
`AnalysisSnapshot::decompile_with_renderer` and `Renderer::Legacy`.

An oversized Evidence tree can be compacted for the report by removing
statement and expression entries unused by the returned tree and its
provenance. The compacted tree keeps duplicate-statement and idiom
originals and is checked against the lifted instructions. Token
references use the returned arena IDs. The AST report still uses the
4 MiB limit.

When a branch compares registers or immediates whose reaching definitions
are known at the branch, its AST can include a typed `predicate`. This
field records the original comparison instruction, operands, comparison
operator, and signedness. Memory comparisons use the flags saved by the
original instruction.

An integer update can use the `result` predicate operation when the same
instruction supplies both the branch's flags and its register value. The
C view compares the written value with zero at the original operand
width. Arithmetic updates support zero and sign tests. Logical updates
also support the orderings implied by their cleared carry and overflow
flags. A `CMP` or `TEST` can reach across a control-flow edge when its
operands and flags keep their exact definitions.

A lone entry jump into earlier code stays in Evidence when the renderer
cannot establish which function owns the target and its return convention.
The preview reports `unproven_tail_transfer` with the source and target.

The detailed AST can also include `register_flow`. Its entries link
incoming registers to variable IDs and known Win64 parameters. Accesses
link reading and writing instructions to those IDs. Each control-flow
join records the variable on each incoming edge, including cases where
the edges require different variables. A definition can represent a
register clobber. The report can omit this data when recovery or the
AST report reaches its limit.

Rust callers can request `Renderer::C` through
`AnalysisSnapshot::decompile_with_renderer` for a preview of the C
dialect. It covers supported integer effects, including memory moves,
updates, and effective-address calculations, with supported control flow
and a complete frame. When a join needs separate variable IDs,
the C view copies live values on the incoming edge, including inside a branch
or loop condition. Liveness follows the recovered return signature. Copy
tokens link to the predecessor instruction. The report's
`dialect` field identifies the rendered view. Unsupported functions produce
an Evidence report with a diagnostic.

When different return paths write `EAX` and `RAX`, the preview can
preserve all 64 observed bits because an `EAX` write clears the
upper half. The displayed width describes the recovered machine value.
If a reaching return value cannot be recovered, the preview keeps
Evidence and reports `unresolved_return`.

Memory reads and writes appear as `load_uN` and `store_uN` calls. Their
declarations specify the access width, and each address follows the native
32-bit or 64-bit wrapping rule. These calls describe little-endian memory
accesses in the program's address space. Recompilation requires suitable
helper definitions for that address space. Inferred record parameters use
`void *` in the C view, with the inferred type kept in the AST. Supported
scalar memory comparisons capture their operands at the original
instruction.

An exact 64-bit RIP-relative `LEA` into a uniquely mapped readable data
section can emit `aletheia_image_address((uint32_t)rva)`. That helper returns
the address of the RVA in the loaded original image. A runtime that
combines it with preferred-base operands in the memory hooks needs the
two image spans to be identical or disjoint. The C expression links to
the original `LEA`.

The C preview can replace a proved reciprocal-multiply sequence with
division by a constant. It checks that the dividend already has the value
read by the multiply and that no other result or flag from the sequence is
live afterward. The displayed quotient carries a closed-form proof and
links to the folded instructions. The AST evaluator replays the original
effects, and Evidence shows the native multiply and corrections.
If the compiler schedules the dividend's register-immediate multiply after
the reciprocal literal, the preview keeps that dividend multiply. Its
input and destination must be independent of the literal register, and
exact reaching definitions must connect its output to the wide multiply.
A subtraction can render as a remainder when the subtracted operand
equals the proved quotient times its divisor, and the subtraction uses
the same reaching dividend.
For power-of-two divisors, the preview also recognizes unsigned right
shifts and contiguous low-bit masks. The signed proof follows the
dividend's sign through a straight-line rounding correction and verifies
the bias used for the quotient or remainder.

The C preview also renders `DIV` and `IDIV` with a proved constant
32-bit or 64-bit register divisor and one live result. For `DIV`, the
high half must be zero. For `IDIV`, a matching `CDQ` or `CQO` must
extend the same reaching dividend, and the high half must have no
other use before the divide. Zero divisors, signed division by `-1`,
and code that reads the divide's flags stay in Evidence. The C
assignment links to the divide. Its AST records the folded sign
extension and constant operand definitions as origins. The printer
spells large negative divisors so MSVC keeps a signed type.

The C preview also accepts a register divisor when every incoming path
proves it nonzero. The proof follows zero tests and nonzero register
assignments through copies and loop joins at the relevant width. A signed
divide with a runtime divisor also needs proof that the dividend cannot equal
the signed minimum. A narrower sign extension or a bounded product of
sign-extended operands can establish that property. The C assignment reads
the divisor register at the divide and links to the original instruction.

A zero comparison can also prove a private stack divisor nonzero. The
nonzero edge must reach the divide or its register reload without another
memory write, an RSP change, or a second entry into the guarded region.
Both memory accesses must resolve to the same initialized private local.
The C assignment links to the comparison, branch, and any divisor reload.

Closed Win64 integer call summaries use the same divide-fault proof. They
require the divide flags to be dead and check stack guard reads against
the callee's initialized private bytes. The callee still needs the regular
Win64 register, stack, and memory proofs before the caller can use its result.

The C renderer can use the arguments and clobbers of recovered call sites to
determine whether one divide result is needed. This requires every call site in
the function to be recoverable. A read of undefined divide flags, an unavailable
register or flag after a call, or use of both divide results still stops C
projection. A PDB-bounded tail call can use the same rule.

A narrower read from the start of a private stack local can use the same
full-width storage. The rendered cast selects the low bits at the original
operand width. Initialization and call invalidation use the full-width local
on every incoming path.

The C preview renders immediate register shifts when no later operation
uses their flags. It uses the masked count from the lift, preserves
untouched register bytes, and clears the upper half for a 32-bit write.
Arithmetic right shifts use unsigned C operations to reproduce sign
extension. A branch that reads a shift's carry keeps the Evidence view.

A stack-address calculation can disappear when liveness proves the pointer
dead, including setup for a local call whose callee ignores that argument.
Simple stores into private stack slots can disappear when every read and
outgoing argument is disjoint from their bytes. The AST retains those
instructions for replay and records the elisions by address.
The C preview can use a nonvolatile frame register named by Win64 unwind
metadata when the decoded prologue establishes the same base and offset. It
normalizes accesses through that register to entry RSP so private locals
and incoming stack arguments retain their own offsets and argument
positions. Frame setup and teardown must still pass the stack proof.
A matched Win64 unwind slot can also account for a nonvolatile integer
register saved with a store into the private frame. The C preview folds
the save and its matching full-width restores when every return path
preserves the register and the slot has no other live use.
The same proof covers unwind-matched saves in the four Win64 entry home
slots. A home-space save keeps the Evidence dialect when an import or
unproved pointer access could observe the saved bytes. Incoming stack
arguments beyond home space stay outside the save proof.
Proven indexed accesses and overlapping fixed-width slots use the same
local byte buffer in C. Reads require every byte in their possible range
to be initialized on every incoming path. The proof accounts for frame
allocation changes and memory a call may clobber. It credits stores with
one proven destination address toward definite initialization.
Framed functions can read image data through the same `load_uN` helpers
when the entire address range fits within one file-backed, read-only,
non-executable PE section. The renderer keeps the image addresses in the
expression, and the helper supplies the mapped bytes at runtime.

Direct calls to proven local integer leaves use an
`aletheia_call_<rva>` hook. Supported callees can allocate a bounded fixed
RSP frame. A hook receives stack arguments at their recovered widths,
including a narrower value stored in the low bytes of a wider slot.
The call proof can account for shifts, negation, complement, and bit
updates in the callee. It checks each memory operand against its stack
slot or a proven pointer access.
For register-only leaves with read-only pointer walks, the proof follows
copies and constant adjustments of incoming addresses. A small integer
mask can give a loop counter a finite set of values. Every reachable
load must stay within a bounded span of one incoming argument. The
call-site report records the end of that span in bytes as
`minimum_object_size`. The hook uses the original address.
For a confirmed tail transfer after a branch join, register recovery
treats the jump as an exit that consumes the target's input registers.
The same hook can represent a non-leaf integer callee when every nested
call has a matching local proof. A nested indirect call needs a single
proven target. A register load used to resolve it can read a verified
read-only file-backed pointer slot. Each nested call needs aligned
home space and initialized stack arguments inside the caller's frame.
The proof allows the integer result to remain live after the call and
requires other volatile registers and flags to be dead. Writes stay within
the functions' own frames and ABI stack slots.
The call-site report records this as `closed_integer_summary`.
Integer call hooks pass the observed register part even when only some bits
or some paths still read the entry value. A caller that joins a computed value
with an incoming value records a possible use at the call. The proof checks
that these arguments cover the live entry state before rendering C.
Direct recursion can use the same hooks when every member of the recursive
component has a proved integer signature and private frame. A reachable
base return that bypasses the component's recursive calls is an admission
check. The proof covers executions that return within resource limits.
Argument uses and return widths are inferred across the component before
the frame proof runs for each member. A failed member proof leaves the
recursive edges in Evidence.
Local integer callees can save full-width nonvolatile registers with
`PUSH` and restore them with `POP`. The proof tracks each saved register
and its private stack slot through joins to every return. Ordinary
memory accesses cannot overlap those slots, and the saved or restored
caller values cannot become inputs to the callee's computation. While a
save is live, the callee cannot access memory through an incoming
pointer. The save must also lie above any nested call's home space.
An incoming stack argument can be recovered when its first read follows
a proven local integer call. The call must restore RSP, keep its home
space below the argument, and have no writes through pointer parameters.
The same hook can represent an indirect call with a single proven local
target. The lift records the decoded transfer and the read sites for any
file-backed pointer slots in its proof. The C preview folds target setup
and preserves pointer values that the caller also uses as data.
For fixed-offset memory accesses through an incoming register argument,
the hook takes that argument as `void *`. Call-site evidence records the
minimum observed object size and whether the callee reads or writes through
its pointer arguments. The proof treats the callee's private frame as
separate from these incoming objects. An argument marked
`relocatable_pointer` is used only for fixed field reads that cannot
observe its numeric address. When the argument comes directly from the
caller's private frame, the C hook receives a pointer into the corresponding
local byte buffer. The whole required range must be initialized on every
path and lie beyond the outgoing argument area. Helper code reads the
buffer as little-endian bytes. Escaping addresses and reads of promoted
values that a pointer write may have changed retain Evidence.
A private stack address can pass through full-width volatile register
copies before the call. C folds the setup when the address stays local
to that argument, and the call expression links back to the address
calculation and each copy.
An argument marked `nul_terminated_unit` belongs to a reader that tests
each loaded element and advances by one element on each visit. For a
private stack argument, the renderer proves a complete zero element and
definite initialization of every byte up to it. A counted indexed store
can establish a contiguous initialized range on the unique loop exit
when every iteration visits the store and the stride equals its width.
Modeled string text and source links remain available on the call.
The C body can also use fixed-offset evidence for its own field accesses,
including a pointer reloaded from a stack spill. The pointer must resolve
to an incoming argument on every reaching path, and the frame address
must stay private. Potential overlap with a caller-owned stack argument
retains Evidence when either access writes.
In a closed Win64 leaf, the preview can also read a fixed field through
a pointer loaded from an incoming object. It uses the original address
and the machine's access width at each load. The proof relies on
conventional frame separation for the objects reachable at entry (A1
and A2). The local call summary measures the outer object and uses the
original argument address. This proof covers reads through the object
graph in functions that only write to their private frame.
The preview can recover an incoming pointer from a full-width spill
after a proved direct call. The call must restore its stack pointer
and limit writes to its private frame and home slots. The saved pointer
must reach the load on every path, with all eight bytes outside the
callee's home area at the call. Volatile registers lose their pointer
provenance at the call. A pointer carried in a nonvolatile register
can also feed these reads when the function's save and restore are
proved.
For a fixed read through a loaded pointer, C can retain an operand
beyond the 4 KiB diagnostic layout limit when the complete offset and
width fit the field representation. The emitted load uses the full
64-bit address. The reported layout keeps its original limit, and the
local call summary still measures only the outer object.
Named imports use `aletheia_import_<module>__<symbol>` hooks. Calls and
tail jumps through RAX, R10, or R11 can use a 64-bit load of the named
import slot that reaches the transfer along a single straight-line path.
Up to eight intervening instructions may prepare arguments or perform
other register-only work. The sequence can include full-width target
copies among RAX, R10, and R11 and fixed RSP-relative argument stores.
The stack proof checks each store's actual slot and width, and the loaded
target must stay exclusive to the transfer. The preview
folds the load and target copies into the hook and links the expression to
each original instruction. AST replay still uses the register named by
the machine instruction.
Direct calls can use the same hook when the target is a file-backed
six-byte `jmp [rip+disp32]` in executable, non-writable code and its
operand resolves to a named IAT slot. The lift keeps the direct target.
The import report records the original call, the thunk, and the IAT
slot. Selected Win64 CRT signatures record the SDK or MSVC version,
header path, and header SHA-256.
A direct tail jump can use the same six-byte thunk proof. The
caller's lifted jump carries the thunk's IAT operand, and the raw
disassembly retains both addresses. Independent entries into that
thunk keep the original lift. The CRT catalog includes `malloc` and
`memmove` with their original header provenance.
Returning void imports have explicit entries for `kernel32!Sleep` and CRT
`free`. C emits an `extern void` declaration and an ordinary statement.
A void import leaves all of RAX undefined until the caller defines it.
Reading that value or mixing value-returning and void paths keeps the
function in Evidence. Proven void tail jumps emit the call followed by
`return;` and replay through the original return slot.
Recompiled C links these hooks to implementations for the selected image.
For both hook forms, the preview can fold 32- and 64-bit register setup
copies while their source definitions still reach the call. The call
expression links to the folded instructions. A copy that captures a value
before its source is overwritten stays in the C output.
An outgoing slot with one proven constant store can render as a literal
argument. For a register source, the value is resolved at the store and
the call links to both the store and its reaching definition. A slot that
the function also reads stays a local.
For catalog string parameters, a fixed address into read-only PE data can
carry an escaped ASCII or UTF-16LE preview beside the original pointer.
The emitted token records the string address in `target_va`. Text must
terminate within the bounded, file-backed section range.
An indirect jump through a named IAT slot can render as `return hook(...)`
when the caller's frame has been restored. The C preview supports the
catalog's integer return widths and supported integer and pointer argument
types, up to 16 arguments in total. Arguments after the first four use
their original incoming stack slots above the return address. The preview
preserves exact writes to those slots, including bytes left intact by a
narrower store. The lift still records the jump. If a function also
returns directly, the preview requires both exits to have the same
return width.

In supported straight-line Win64 leaves, legacy and VEX scalar XMM moves
carry 32- or 64-bit values through integer locals. They use the same
width-specific memory helpers, preserving the bits of each move. The
renderer falls back to Evidence when a later instruction can observe
unrepresented lanes or the function has a scalar ABI signature.

The C view omits register writes and comparisons when liveness proves their
effects dead. The AST's `elided` entries record their instruction addresses
and distinguish dead register writes, dead flag writes, and comparisons
folded into branch conditions. The AST evaluator replays the original
instruction effects.

The C view substitutes a literal when it can trace a register read to a
proven value through its reaching definition. The rendered expression keeps
the defining instruction as a `folded` origin. Assignments disappear when no
remaining C expression reads their recovered variable.

The C frame proof can admit an indexed access to an incoming pointer
when the entire byte range resolves to a fixed, bounded offset. It
proves the full index at the instruction that computes the address,
including when a `LEA` captures the index before that register changes.
The lift and replay keep the original address arithmetic.

An indexed argument access can also report `bound` when an unsigned
branch proves that its index is below an unchanged entry argument.
The report links the comparison, branch, and index evaluation. The
relation limits the checked offset, and the caller supplies the buffer
capacity. C also relies on conventional Win64 frame separation (A1),
under which incoming pointer objects are separate from private locals
and register home space. In a closed leaf with no frame address
materialized, a store through a direct argument pointer can preserve
spilled argument provenance when the complete write is at a proved
constant offset within the object model. The C preview checks each
memory operand and preserves the guard and the order of reads and
stores. The two caller objects can overlap.

In a closed function with a scaled 32-bit argument-buffer store, the C
projection can also follow unsigned bounds through the control-flow
graph. The proof tracks fixed private slots and register values against
unchanged entry arguments. It joins facts from every incoming edge and
checks that an increment stays within its bound and that a subtraction
of one or two has the required lower bound. It admits zero-offset byte
reads and scale-four dword accesses only with a strict limit. For the
dword form, the index must be zero-extended to the full address register.
Every projected access retains its original width and source link.

A closed byte scan can report a NUL-terminated argument when its loop
steps from the incoming pointer by one byte and returns the full-width
cursor minus the saved base. The proof checks both register cursors
and cursors in fixed frame slots. The C view preserves the original
byte reads, including a separate first-byte test when present. A
caller can relocate a private buffer only when its initialization
and terminator are both proved before the call. The proof also checks
that the scan cannot observe address-dependent flags from advancing
the pointer. The caller must stay within the verified call clobber
contract.

An unused Win64 register argument before a recovered argument appears as a
`uint64_t` placeholder in the C signature. The placeholder preserves
argument positions and has no register-flow binding.

The C view renders two- and three-operand integer multiplication when its
flags are dead. The calculation uses unsigned arithmetic, then applies
the original 16-, 32-, or 64-bit destination write. A memory operand in a
proven stack slot can use the corresponding local or argument.

For integer min and max, the C preview proves that an adjacent comparison
and conditional move select between those same two register operands. It
uses their original signed or unsigned ordering. A copy followed by
`NEG` and `CMOVS` can render as absolute value when subsequent
instructions do not use the negation flags. The subtraction uses unsigned
arithmetic to preserve the original bit pattern at the signed minimum.
Clearing a register's highest bit with `BTR` can render as remainder by
a power of two when the changed flags are dead. The AST records the proof
and the original effects.

The C view can render register `BTS` as an OR with a single-bit mask when
its arithmetic flags are dead. The index wraps at the register width.
Replay records the original bit in CF, applies the original register
write, and leaves ZF unknown because Intel documents it as preserved
and AMD documents it as undefined.
[Intel BTS reference](https://intel.github.io/SDM/instruction/BTS.html) ·
[AMD64 instruction reference](https://docs.amd.com/v/u/en-US/24594_3.37)

A Win64 leaf matching MSVC's signed 32-bit power-of-two remainder recipe
renders as one `%` return. The renderer checks the sign-and-residue mask
and both terminal paths, including the negative residue correction.
The rendered return links to the original instructions. Evidence and
AST evaluation follow the original conditional branch.

A supported Win64 stack probe uses the allocation recorded in both the
caller prologue and unwind metadata. Aletheia verifies the complete
file-backed MSVC runtime helper before using that allocation. The frame
report records the three prologue instruction locations and the target
in `stack_probe`. In C, the stack proof presents the frame as private
locals and records the helper call as scaffolding. Evidence shows the
call and the original stack-pointer adjustment.

For the supported MSVC 14.44 x64 `/GS` sequence, the C preview shows
the normal return after the stack-cookie check. Aletheia verifies the
helper code, matches the cookie in the PE load configuration, and
matches the saved and reloaded stack slot. The only body call must be a
closed local leaf with a bounded private buffer that ends before the
cookie slot. The C AST preserves the six instruction origins and marks
them as scaffolding. Evidence and IR show the original setup and check.

For a closed integer call, a proved entry constant can resolve a
callee's indexed pointer access at that specific call site. A checked
caller stack frame supplies the upper bound for a large private object.
A single-pointer callee can receive a private C array when every byte
it reads is initialized by its own earlier writes on all paths.
Caller reads after the call still need initialization evidence.

`aletheia analyze sample.exe --addr 0x1000 --validate 64` compares the
native AST with the original lift on reproducible inputs. Set the input
count from 1 to 512. The same option applies to each file in a batch.
Add `--ir` to include the lift in the report.

The `validation` object records the seed, the requested and matched input
counts, and `outcome.status`. A `matched` outcome covers all requested
inputs. A `diverged` outcome identifies the first input and observation
that differed. An `inconclusive` outcome identifies the first input and
evaluator that could not finish. The CLI returns status 1 for either of
the latter outcomes and retains any pseudocode it produced.

Validation covers modeled integer, floating-point, and vector operations,
and uses synthetic results for external calls. It compares returns at
their declared width, including raw floating-point bits, along with the
known bits of `xmm0` and the final MXCSR value. Both evaluators map
recorded jump-table and indirect pointer bytes into read-only model memory.
A modeled indirect call with a target proof checks the resolved target
against that proof before recording the call.
The AST and IR replay change the same initialized bytes of the simulated
home area and the first eight bytes at each mapped writable integer
argument address. The input seed and call order determine the changes.
The model preserves read-only pages, undefined bytes, and the root return
slot. This can expose a stale load within those windows. The C projection
invalidates every promoted stack scalar and buffer value across an opaque
import call. Writes outside the replay windows and actual import behavior
require a separate native comparison.

Generated CLI validation also maps IAT slots for imports with signatures
from the Win32 catalog or pinned CRT headers. `validation.synthetic_imports` lists each slot VA,
lowercase library stem, symbol, and target identity in the replay plan.
Slots for the same library and symbol share a target. The model covers
direct calls through a proven six-byte thunk, along with calls and tail
jumps through the slot or through `rax`, `r10`, or `r11`
loaded from the slot immediately before the transfer. The load
must reach the transfer on every path. A tail jump uses the saved return
address and incoming stack positions of the original caller. Replay
reads the original jump operand, and the C call links to any folded
register load. An unresolved slot can make replay inconclusive when
execution reaches its transfer.

Library callers can use `decompile::eval::validate_inputs` to replay
explicit register and memory states. Each input can initialize the
32-byte home area at `decompile::eval::ARGUMENT_AREA` and the following
stack argument slots. The plan provides at least four eight-byte slots
and extends the area for larger recovered signatures.
Additional pages are read-only. Validation reads the sample without
modifying it.

### Overlay recorded block coverage

Supply a binary DynamoRIO coverage log and the containing module ID from its
module table. Select the function by RVA or VA as with other code reports.

```powershell
cargo run -p aletheia-core --bin aletheia --locked --offline -- C:\path\program.exe --addr 0x1000 --drcov C:\path\coverage.log --drcov-module 0
```

The reader supports binary logs 2 and 3 and module tables 2 through 5. It
limits input to 64 MiB, 4,096 module rows, and four million block records.
Text block tables, custom module columns, and malformed binary tables return
a drcov stage error. The overlay reads the PE and log supplied on the command
line. Paths printed in the module table are preserved as evidence.
[DynamoRIO binary record layout](https://raw.githubusercontent.com/DynamoRIO/dynamorio/5baa1c8/ext/drcovlib/drcovlib.h) ·
[DynamoRIO module table layout](https://raw.githubusercontent.com/DynamoRIO/dynamorio/5baa1c8/ext/drcovlib/modules.c)

The report records the SHA-256 of the pinned PE and the coverage file. The
module binding comes from the analyst's selected ID, with the log's image
size and available PE header evidence checked against the pinned bytes.
Matching those fields corroborates the binding. The log supplies no module
file hash. The report preserves the observed runtime base and maps blocks
through RVAs to the PE's static addresses and file offsets.

An `executed_blocks` entry requires the coverage record to agree with both
the start and length of a decoded block. Its `records` value counts matching
log entries and may include repeats. Mid-block and length mismatches carry
their static boundaries and a reason, with up to 256 examples. The report
also counts records outside the selected view, from other modules, and
from unknown modules. A block without a matching record has no positive
coverage evidence from this overlay.

In the desktop workbench, open the original x86 or x64 PE and use **Choose
coverage log…** above the code view. Enter the containing **Module ID** from
the log and select **Apply coverage**. The assembly and CFG mark exact
matches. Pseudocode marks lines linked to instructions in those blocks.
Selecting another function maps the same log to that function. The workbench
checks the log's hash on subsequent function loads. Select **Apply coverage**
again after changing the log, or **Clear coverage** to remove the overlay.

### Batch analysis

`--batch DIR` analyzes the files directly inside one directory and emits one
batch report.

- **Candidates.** Every regular file directly inside `DIR` is a candidate,
  whatever its extension. A candidate that is not an image still gets an item,
  with a stage error. `.alrec` and `.alvm` artifacts are analyzed as they are in
  a single-file run.
- **Not followed.** Subdirectories are counted and skipped; discovery is not
  recursive. On Windows any entry carrying the reparse-point attribute is
  counted in `skipped_links` and skipped. That covers symbolic links, junctions,
  and cloud-storage placeholders. `DIR` itself may be a link, because it was
  named explicitly.
- **Order.** Candidates are sorted by file name using byte comparison of the
  name, so uppercase ASCII sorts before lowercase; the order is not
  locale-aware. It is the same on every run for a directory that fits within
  the scan limit. When the scan limit stops discovery, which entries were
  examined depends on the platform's enumeration order.
- **Identity.** Each item records its `name`, the `report.path` it was read
  from, and the `byte_len` and `sha256` of the bytes that were analyzed. Items
  are opened without following links. An entry replaced by a link after
  discovery is refused with a `read` stage error. Non-Windows hosts check for a
  symbolic link immediately before opening instead, which leaves a short window.
- **One at a time.** Items are analyzed sequentially through the single-file
  path. Only one per-file report is held in memory; each is written before the
  next file is read.

`--count`, `--ir`, `--pe-metadata`, `--pe-triage`, `--library-functions`,
`--simplify-predicates`, `--simplify-dispatchers`, `--simplify-mba`, and
`--recover-strings` carry through to every item, and the report echoes them in
`options`. Every item starts at its recorded entry. `--addr`, `--pdb`,
`--pdb-symbols`, `--drcov`, `--pack-recovered`, `--write-vm-fixture`, and a positional
sample path apply to one input and are argument errors with `--batch`.

The per-file engine limits still apply to each item. Three batch limits bound
the run as a whole. A value outside the accepted range is an argument error;
it is not clamped.

| Flag | Default | Accepted | When the limit is reached |
|---|---:|---|---|
| `--max-scan-entries` | 4096 | 1–65536 | Discovery stops. Entries beyond the limit are not examined. `discovery.complete` is `false` and `truncations` gains `scan_entry_limit`. The candidates found so far are still analyzed. |
| `--max-files` | 256 | 1–4096 | Only the first N candidates in name order are analyzed. `truncations` gains `file_limit`. |
| `--max-report-bytes` | 67108864 | 16384–1073741824 | The item that would not fit is omitted along with the candidates after it. `truncations` gains `report_byte_limit`. Items already written are kept. |

`--max-report-bytes` counts every byte of the batch report, including the
closing section. The envelope without items is always written, so the report is
one parseable JSON document after any limit. `summary.not_analyzed` counts
discovered candidates that have no item.

The batch envelope has its own version, `batch_schema_version` (1), and the
same additive rule as the single-file report. Fields appear in this order so
the report can be written incrementally. The per-file reports below are
abbreviated:

```json
{"batch_schema_version":1,"directory":"\\\\?\\C:\\samples","options":{"report":"code","count":1000,"ir":false,"simplify_predicates":false,"simplify_dispatchers":false,"simplify_mba":false,"recover_strings":false},"limits":{"max_scan_entries":4096,"max_files":256,"max_report_bytes":67108864},
"files":[
{"index":0,"name":"a-corrupt.dll","outcome":"stage_error","byte_len":144,"sha256":"…","report":{"schema_version":1,"path":"…","errors":[{"stage":"pe","message":"…"}]}},
{"index":1,"name":"b.dll","outcome":"completed","byte_len":1536,"sha256":"…","report":{"schema_version":1,"path":"…","errors":[]}}
],
"discovery":{"complete":true,"entries_scanned":3,"candidates":2,"skipped_directories":1,"skipped_links":0,"skipped_other":0,"entry_errors":[],"entry_errors_omitted":0},"summary":{"candidates":2,"analyzed":2,"completed":1,"limited":0,"stage_error":1,"not_analyzed":0,"exit_code":1},"truncations":[]}
```

Each `files[].report` is the complete single-file report for that item, with
the same stage diagnostics and addresses as a direct invocation. `options.report`
is `code`, `pe_metadata`, `pe_triage`, or `library_functions`. Each item has one
`outcome`:

| Outcome | Meaning |
|---|---|
| `completed` | Every requested stage succeeded and none stopped at an engine budget. |
| `limited` | Every requested stage succeeded, but a stage stopped at an engine budget. The report is usable. `limited_stages` names the stage, and its diagnostics give the stop reason, for example `disassembly.diagnostics.stop_reason`. |
| `stage_error` | At least one stage failed, including an unreadable or malformed file. `report.errors` names each stage. Stages that did succeed are still present. |

A failure to enumerate the directory is reported separately from any item, in
`discovery.error`, with an empty `files` array. An entry that cannot be
classified is listed in `discovery.entry_errors`. The first 32 are kept and the
rest are counted in `entry_errors_omitted`. Each element of `truncations` has a
`reason`, the `limit` that applied, and a `message`.

### Output and exit codes

For single-file and batch reports, `--out` writes and flushes a temporary file
in the destination directory before publishing it. Windows uses a same-volume
move with replacement disabled. Other platforms use a hard link and require
hard-link support on the destination filesystem. An existing destination is
preserved, including one created while the report is being written. A
destination that resolves to the input is refused. A failed publication never
leaves a partial report at the destination. A batch report on stdout is written
item by item, so a failed stdout write can leave partial output behind exit
code 3.

On Windows, single-file and mixed batch reports were verified on NTFS and
exFAT. The release CLI also preserved a destination created by a separate
writer after batch output had started and removed its staged file.

| Code | Single file | Batch |
|---:|---|---|
| 0 | Every requested stage succeeded. A budget-limited result still counts. | Discovery was complete, nothing was truncated, and every item is `completed` or `limited`. An empty directory is a complete batch with no items. |
| 1 | A read or analysis stage failed. The report is still emitted. | An item has a stage error, discovery failed or was incomplete, or a batch limit truncated the run. The envelope is still emitted. |
| 2 | Invalid arguments, an existing destination, or a destination that resolves to the input. No report is produced. | The same, plus single-input options combined with `--batch` and batch limits outside their range. |
| 3 | The report could not be serialized, written, or published. | The same. |

`summary.exit_code` repeats the 0 or 1 status inside the batch report, and the
`summary` counts and `truncations` let a client tell a mixed batch from a
truncated one without the process status.

### Calling the report path from Rust

`aletheia_core::cli::report` is the typed boundary under the binary. Build a
`Request`, then call `analyze_path` or `analyze_bytes` to get the same `Report`
the CLI serializes. Argument parsing, batch discovery, and publication stay
private to the binary. Scripting and Python bindings can wrap this module
without going through command-line text.

For native Win64 code, a report that includes IR or matched PDB types can
reuse the original lift prepared for pseudocode. It also reuses frame
evidence when pseudocode uses the original control flow. If a reduction
changes that flow, the original lift supplies a separate original frame for
the IR report and PDB corroboration. The disassembly report retains its
callee-following traversal.

### CLI verification

```powershell
cargo test -p aletheia-core --lib --locked --offline cli::   # parser, publication, batch envelope
cargo test -p aletheia-core --test cli --locked --offline -- --nocapture
```

The process tests run the built `aletheia` binary and the `analyze_static`
example against synthetic PEs in a temporary directory whose name contains a
space and non-ASCII characters. They build the example themselves, because
Cargo compiles examples as test harnesses under `--all-targets`. The file
symbolic-link case needs the Windows symbolic-link privilege or Developer Mode;
without it the test prints `NOT RUN` for that case and still covers a directory
junction.

## Native Python scripting

The opt-in `aletheia-native` wheel provides in-process access to the Rust
engine on Windows x64 with CPython 3.12. `Snapshot` holds one copy of the
selected bytes and exposes PE metadata, ELF and Mach-O mappings, x86/x64
disassembly and pseudocode, and Win64 IR. `Project` reads native schema-1
documents and verifies saved identity and addresses against an explicit
snapshot. The existing `aletheia-re` package uses its own install path.
[Build instructions, API, and example](../bindings/python/README.md)

## Recovered byte snapshots

Use `.alrec` to inspect captured bytes at their observed virtual addresses.
Package an existing byte payload with its own manifest, then open the artifact
through the desktop sample picker or the static CLI.

```powershell
cargo run -p aletheia-core --example analyze_static --locked --offline -- --pack-recovered capture.json bytes.bin capture.alrec
cargo run -p aletheia-core --example analyze_static --locked --offline -- capture.alrec --ir --out report.json
```

For a six-byte x64 function captured at `0x100001000` from a 4 KiB range,
the manifest can describe the available prefix and its capture evidence.

```json
{
  "machine": "x64",
  "entry_va": 4294971392,
  "mappings": [
    {
      "base_va": 4294971392, "memory_size": 4096,
      "readable": true, "writable": false, "executable": true,
      "payload": { "offset": 0, "byte_len": 6 }
    }
  ],
  "capture": { "event": "manual snapshot", "observed_entry_va": 4294971392 },
  "imports": { "coverage": "unavailable", "entries": [] }
}
```

Payload offsets refer to the concatenated bytes file. Omit a mapping's
`payload` when the entire range is missing. Use separate mappings for
captured runs separated by holes. Virtual and payload spans may never
overlap, and each payload byte must belong to a mapping. The loader admits
up to 256 mappings, 1,024 import slots, 256 KiB of manifest text, and 16 MiB
of captured bytes. Capture metadata can also carry a reported
`parent_sha256`. Import entries contain `slot_va`, `library`, `symbol`, and
an optional `target_va`. Coverage describes the stated inventory
(`unavailable`, `partial`, or `complete`).

The SHA-256 identifies the entire artifact, including capture metadata.
The desktop pins the exact bytes and sends them to its sandboxed static
worker. Select a backed executable range to inspect its start. The CLI and
desktop use absolute VAs for disassembly and
pseudocode. X64 also supports IR with VA source mapping. Missing
memory stays unmapped. The report preserves the supplied import names
independently of byte coverage. Full PE and unwind analysis require more
evidence than the captured code bytes alone.

In **Memory mappings**, **View captured bytes** opens the backed portion of
an executable or data region in a standalone or attached artifact. The
preview uses the pinned artifact and pages through up to 128 bytes per read
at the displayed file offset. Each page stays within the selected mapping.
The native CLI reports `recovered.payload_file_offset`. Add a mapping's
`payload.offset` to that value to locate its captured bytes in the file.

When the capture describes import slot ranges and loaded modules, add a
`reconstruction` object under `imports`. This example declares two slots and
one module. The artifact must declare mappings for the slots and supply any
captured slot bytes, module headers, and export data through those mappings.

```json
{
  "slot_ranges": [{ "start_va": 4294983680, "count": 2 }],
  "modules": [{ "name": "fixture.dll", "base_va": 4295032832, "image_size": 16384 }]
}
```

The resolver uses four-byte pointers for x86 and eight-byte pointers for x64.
It can read across adjacent captures and reports each requested slot with
its captured bytes, exact pointer, and available export evidence. A resolved
name requires an exact address in a captured PE export table. Forwarder
strings are excluded from matches. Address aliases, missing bytes, and
pointers without an exact export have explicit statuses. Module names come
from the manifest.
Resolved rows carry the ordinal and export address entry. The CLI reports
the observations as `recovered.reconstructed_imports`. Each observation can
include `slot_source`, `export_entry_source`, and `export_name_source` file
spans pointing into the artifact. A pointer or name that crosses mappings
has one span per captured piece, in virtual-address order. In the desktop,
open these bytes from **Reconstructed import slots** or the decoded use in
**References**. The resolver is limited to 1,024 slot candidates
and 128 module records.

The Windows x64 capture path records the main image's declared IAT while the
debug event holds the process stopped. If the image has no usable IAT
directory, it checks up to 128 import descriptors and uses readable lookup
entries to size their `FirstThunk` ranges. It records loaded image ranges
that contain observed slot targets and captures the available headers and
up to 128 KiB of export-directory bytes per image, with a 512 KiB total for
export directories. It uses the captured export name for the image when
available and records its base address as the label otherwise. The import
inventory is partial. Missing slot or export
bytes remain visible as unresolved evidence. The entry-region size and
partial indicator describe the execution capture separately.
[Microsoft PE import and export tables](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

With the original PE open, **Attach recovered artifact** checks the
artifact's reported parent SHA-256 against the pinned PE. The project
stores the local artifact path and its exact SHA-256. It links up to 16
artifacts. Reopening a project restores the links. Selecting a link uses
the native file authority and checks both hashes before displaying the
capture. **Back to original PE** returns to the original traversal and
notes. Unlinking removes the project reference and leaves the file on disk.
Both snapshots must fit within the desktop's shared analysis cache budget.

In an attached artifact, **Compare with original function** starts with the
selected original and recovered addresses. Use the address fields to compare
another pair. Known function entries appear as suggestions in their respective
fields. The view aligns equal pseudocode lines and shows additions and removals
for the selected pair. Each column identifies its snapshot by SHA-256. Select a
mapped line number to see the instruction's exact virtual address, bytes, and
assembly in that snapshot. Generated lines without decoded instructions have
no instruction link. The view preserves per-side analysis warnings and reports
when the comparison reaches its 1,200-line limit. Pairing is manual and the diff
compares rendered pseudocode text.

From **Dynamic Analysis** inside the disposable Windows guest, choose a
**Run timeout** of 15, 30, 60, 90, or 120 seconds. The default is 15 seconds,
and the result records the timeout used for that run. The debugger stops if
it reaches the step budget before the timeout. A detector hit appears as
**Entry candidate observed** and can produce a bounded `.alrec` capture.
The result gives the runtime address and the detector's reason. For
a pinned EXE, the workbench also shows the original PE entry RVA and the
candidate's RVA and section when the pinned PE maps that address. Compare the
candidate with the original PE before attributing it to unpacked code. For
example, the UPX canary's early hit shared the original packed entry's section
and was one byte after that entry. The existing JSON fields `detected` and
`oep` record the predicate hit and its candidate address.

The native detector considers in-image candidates after restoring the entry
breakpoint. Execution must reach an executable page within a target section.
A section with no on-disk bytes can provide that signal directly. In a
file-backed writable and executable section, at least one byte of the current
decoded instruction must differ from the snapshot taken at the restored entry.
The snapshot attempts up to 8 MiB across those sections. Guarded or unreadable
bytes, bytes beyond that budget, and changes already present before entry
cannot establish a changed-instruction hit.

The debugger tries to read up to 64 KiB
from the entry page within its committed, readable, unguarded executable
region. The artifact records the event, observed entry, preflight sample hash,
and backed ranges. The bytes reflect the process at the debugger stop. Gaps
remain missing, and a capture needs bytes at the entry to be exportable.
[Win32 debugger event lifecycle](https://learn.microsoft.com/en-us/windows/win32/debug/writing-the-debugger-s-main-loop)

The latest run retains its capture in memory. Choose **Export recovered
capture** to select a new local `.alrec` file. Cancelling the picker leaves the
capture available. Open the exported file through **Attach recovered artifact**
from the original PE project. The capture currently covers the entry region.
Live collection of loaded-module and import-slot evidence is tracked separately.

## Fixture VM devirtualization

Generate a known-source `.alvm` artifact and inspect its shared IR from `rust`.

```powershell
cargo run -p aletheia-core --example analyze_static --locked --offline -- --write-vm-fixture fixture.alvm
cargo run -p aletheia-core --example analyze_static --locked --offline -- fixture.alvm --ir --out fixture-report.json
```

Open the same artifact through the desktop sample picker. **Assembly** lists
the bytecode, **Blocks** and **References** show decoded branches, and a mapped
line number in **Decompile** selects the corresponding bytecode record. The
CLI report carries raw instruction bytes under `fixture_vm.instructions`,
diagnostics under `fixture_vm.diagnostics`, and line mappings under
`decompiled.source_locations`. For this format the shared IR `va` and
pseudocode `address` fields represent offsets from the first bytecode record
after the eight-byte header. The function starts at offset zero.

Version 1 uses four-byte records and four 32-bit registers and memory slots.
The fixture initializes its result to zero, repeatedly adds the input and XORs
the result with slot 0, stores the result in slot 1, and returns it. A count of
zero skips the loop. Pseudocode uses `eax`, `ecx`, `edx`, and `r8d` for fixture
registers `r0` through `r3`. The modeled slots start at `0x10000`. Unknown
opcodes, invalid operands, and branch targets outside record boundaries carry
offset-specific diagnostics.

The parser caps the fixture at 1,024 instructions. The reference VM and lifted
IR model cap evaluation at 10,000 steps and compare the return value, all four
slots, and the step count. The desktop and static CLI render this format from
its bytes. The prototype covers this purpose-built VM.

## Pseudocode simplification

For a native Windows x64 PE function, **Simplify code** displays proved
branch outcomes, dispatcher shortcuts, and fixed-width expression reductions.
**Show original** restores the original pseudocode. Each proof links back to
the original assembly.

Conditional branch proofs cover constant operands, subtraction or XOR of
identical registers, and an AND with zero. Each proof records the retained
edge, omitted edge, flag producer, and any constant definitions. Constant
tracing follows register copies and bounded integer effects with the recorded
operand widths, including signed and unsigned division when the divisor and
quotient are proved valid. A direct call outside the selected function remains
visible and invalidates every register and flag
definition for subsequent proofs. A rewrite must leave a closed reachable
graph. Indirect calls, calls into the function, and reachable unknown effects
keep the original view.

Dispatcher simplification follows a constant register state through equality
chains and proved guarded jump tables. It can also bypass a single-target
indirect jump whose register or read-only pointer slot resolves to that target.
Reports link the incoming jump, dispatcher, and new destination. Table cases
include their target bytes and any selector remap. A shortcut that bypasses
flag or register writes requires a full overwrite of those values before any
downstream use, and the report identifies the overwrites.

The dispatcher pass requires a closed graph and keeps incoming paths with
unknown state intact. Table shortcuts that read file-backed slots require
read-only recovery and exclude loader-owned import slots. They use the PE's
preferred address coordinates. The IR evaluator checks the selected bytes
at the shortcut and reports missing or changed bytes. Dispatcher shortcuts
require register state and supported, resolved control flow without exception
edges. The conditional branch pass requires direct control flow. Both passes
retain original instruction locations as evidence.

Static switch recovery also recognizes a stack-backed selector that is loaded
and spilled before indexing a signed relative table. The analysis follows the
supported instructions within a single Win64 unwind range, tracks local stack
bytes, and explores both outcomes of unknown conditional moves. Recovery
requires a bounded set of selectors and verified read-only slots whose targets
are instruction boundaries within the same function. Each case links to the
selector load and its table bytes. The result retains the original stack
effects and reports only the cases established by the proof.

Mixed Boolean-arithmetic simplification matches ten fixed-width identities
over register definitions in a straight-line region. It follows register
copies and recognizes supported doubling through `add`, `shl`, `imul`, or
`lea`. When an input register changes before the result, the view names the
earlier value at its original read. The simplified expression computes the
result at its original width. Flag-writing instructions keep their original
flag calculations visible. The pass keeps the original IR and leaves mixed
widths, call-spanning expressions, and unproved operand identities intact.

Use `--simplify-predicates`, `--simplify-dispatchers`, and `--simplify-mba`
to select CLI passes. The options can be combined. The JSON fields
`decompiled.predicate_reduction`, `decompiled.dispatcher_reduction`, and
`decompiled.mba_reduction` include their proofs. `--ir` includes the input IR
for comparison.

## Modeled string recovery

For a native Windows x64 PE function, **Simplify code** also shows modeled
strings at reached call sites. The CLI option `--recover-strings` emits
`decompiled.string_recovery`. Its `call`, `strings`, and `steps` describe
the first visit, and `additional_calls` records later visits in trace order.
Each candidate records
the argument position, encoding, byte length, entry-RSP offset, and the
instructions that last wrote its bytes and terminator. The workbench links
the call and writes back to assembly, including writes in local helpers.
Structured pseudocode shows each consistent observation beside the call
that received it. For `--ast` and `--c`, the inline annotation token links
to a contributing write. When visits to the same call disagree on an
argument, the trace fields retain each observation.

The interpreter starts with undefined entry registers apart from RSP, a
4 KiB scratch stack, and up to 32 referenced read-only file-backed pages.
Each run has a shared limit of 2,048 instructions, eight nested calls, and
32 call visits. A supported direct helper runs in the same model so its
caller-visible stack writes, registers, and flags can contribute to later
observations. Its return must match the saved caller frame. The trace stops at
indirect or unmodeled calls, unsupported effects, and unresolved memory
accesses. Two scratch-stack placements must agree on each reported visit. Valid
candidates are NUL-terminated ASCII or UTF-16LE strings of at least four
characters in the active stack frame and passed through a Win64 register
argument. The file bytes serve as read-only snapshots at preferred addresses.

## Win64 integer IR

`--ir` adds the `ir` field for the selected Win64 function. Its own schema
version is 2. The field includes the entry VA, one operation per decoded
instruction, and traversal and unsupported-effect warnings.

Schema 2 extends schema 1 without changing any schema-1 operation:

- `shift` adds the `rotate_left` and `rotate_right` operators. Its `count`
  is still a bare integer for an immediate count, or the string `"cl"` for
  a count read from CL. A schema-1 reader rejects `"cl"` instead of
  misreading it.
- `bit_not` takes an optional `operator`. It is absent for a complement and
  `"byte_swap"` for BSWAP.
- `bit_set` models `BTS` on a 16-, 32-, or 64-bit register with a register
  or immediate index.
- CDQE and CWDE lift as sign-extending `move` operations.

The evaluator and simplifiers accept schema 1 and schema 2 functions, because
every schema-1 function is a schema-2 function with the same meaning. They
reject other versions. Consumers must check the function schema version before
interpreting operations because a schema-1 reader can ignore the new
`bit_not.operator` field. Fingerprints of functions without the new operations
are unchanged. The source on each operation contains the VA, image RVA, and
byte length. Full-width
addresses and immediate bits require a JSON reader that preserves `u64` values.
Library callers can obtain the same result through `AnalysisSnapshot::lift_ir`.

The Win64 IR also supports legacy `MOVSS` and `MOVSD` as `scalar_move`.
Register copies preserve the destination bits above the scalar width.
Memory loads clear the rest of XMM and preserve the bits above XMM.
Stores write four or eight bytes. The evaluator transfers the raw bit
pattern and preserves the integer flags.
Pseudocode shows the lane and memory effects with the same instruction
source mapping as integer operations.
[Intel instruction reference](https://cdrdv2-public.intel.com/835757/325383-sdm-vol-2abcd.pdf)

The VEX forms of `VMOVSS` and `VMOVSD` support register merges, loads,
and stores. A register merge takes the low scalar from one XMM source,
the remaining XMM bits from the other, and clears the bits above XMM.
A load clears all destination bits above the scalar. A store writes only
the scalar width and preserves its source register. These moves preserve
integer flags and MXCSR. Frame analysis can describe a 64-bit read formed
from two different entry registers as partial evidence for each input.
The lift covers `VEX.L=0` and reports other VEX lengths and EVEX forms as
unknown operations.
[Intel scalar move reference](https://cdrdv2-public.intel.com/782151/253667-sdm-vol-2b.pdf)

The legacy `ADDSS`/`ADDSD`, `SUBSS`/`SUBSD`, `MULSS`/`MULSD`, and
`DIVSS`/`DIVSD` forms emit `scalar_arithmetic`. They read the destination's
low scalar lane and a register or memory operand. They update the low
destination lane and MXCSR while preserving the upper XMM bits and integer
flags. The pseudocode carries an explicit MXCSR operand. `LDMXCSR`,
`STMXCSR`, `VLDMXCSR`, and `VSTMXCSR` use four-byte memory operands.

The VEX scalar `VADD`, `VSUB`, `VMUL`, `VDIV`, `VMIN`, `VMAX`, and `VSQRT`
families cover the `SS` and `SD` forms with a register or memory second
source. The first source supplies the destination's remaining XMM bits.
Binary operations also read its low lane. Square root reads the second
source's low lane. A successful write clears the bits above XMM. The model
checks for unmasked exceptions before writing any destination lane. The lift
models `VEX.L=0` and leaves other VEX lengths and EVEX forms unresolved.
[Intel scalar arithmetic reference](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf)

The software evaluator starts with MXCSR `0x1f80`. Callers can seed it with
`Machine::set_mxcsr`, and lifted code can load or store it. The model handles
the four rounding modes, DAZ and FTZ, signed zeros, NaN payloads, and sticky
exception flags. It reports an instruction-addressed error for an unmasked
SIMD exception or an MXCSR load with reserved high bits set.
[Intel floating-point reference sheet](https://cdrdv2-public.intel.com/786447/floating-point-reference-sheet-for-intel-architecture.pdf)

The legacy `COMISS`, `COMISD`, `UCOMISS`, and `UCOMISD` forms emit
`scalar_compare` with signaling or quiet behavior. Signaling comparisons
raise invalid for either NaN class. Quiet comparisons raise invalid for
signaling NaNs. Masked exceptions permit the comparison to set carry,
parity, and zero from the relation and clear sign, overflow, and auxiliary
carry. An unmasked exception stops evaluation before those flags change.
The model applies DAZ to subnormal inputs.
[Intel COMI instruction reference](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-2a-manual.pdf)

The AVX VEX forms `VCOMISS`, `VCOMISD`, `VUCOMISS`, and `VUCOMISD` use the
same comparison and flags model for register and memory operands. The lift
models the documented `VEX.L=0` forms. It reports `VEX.L=1` and EVEX
comparisons as unknown operations.
[Intel instruction set reference](https://cdrdv2-public.intel.com/789581/325383-sdm-vol-2abcd.pdf)

Native pseudocode names ordered and unordered conditions when it can trace
the flags to a scalar comparison. The condition reads the flags already
produced by that instruction. Legacy `SETcc` writes a zero or one to a byte
register or memory operand and preserves flags. For the common `SETcc AL`
return pattern, upper EAX bits proven zero support a 32-bit return candidate.

Legacy scalar conversions cover signed 32- and 64-bit integer inputs and
results with both floating-point widths. `CVT` integer conversions use the
MXCSR rounding mode, while `CVTT` converts toward zero. A masked invalid
float-to-integer conversion returns the minimum signed bit pattern at the
destination width. `CVTSS2SD` and `CVTSD2SS` preserve NaN sign and the
payload bits that fit in the destination. The evaluator models DAZ, FTZ,
status updates, and faults before destination writes. Pseudocode names
the source and destination widths and includes the MXCSR dependency.
[Intel SSE2 conversion reference](https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf)

`SQRTSS` and `SQRTSD` use the MXCSR rounding mode, preserve signed zero,
and quiet a signaling NaN on a masked invalid exception. `MINSS`,
`MINSD`, `MAXSS`, and `MAXSD` select the second operand on a numeric tie
or when either operand is a NaN. Either NaN class raises invalid, and
the selected NaN retains its original bits. DAZ can replace a subnormal
operand with signed zero before selection.
[Intel SIMD floating-point instruction reference](https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf)

Legacy `XORPS`, `XORPD`, and `PXOR` forms with identical XMM operands
initialize all 128 bits of the destination. This covers the register setup
emitted by MSVC before some integer-to-float conversions. The subsequent
scalar instruction writes only its low destination lane.
VEX `VXORPS`, `VXORPD`, and `VPXOR` with identical sources clear the full
modeled YMM destination, including the compiler's scalar setup idiom.

Legacy register-to-register `MOVAPS`, `MOVAPD`, `MOVUPS`, `MOVUPD`,
`MOVDQA`, and `MOVDQU` copy all 128 bits. Scalar reads after a proven
whole-register copy can recover the original argument position.

The memory forms load or store 16 bytes. `MOVAPS`, `MOVAPD`, and `MOVDQA`
require a 16-byte-aligned effective address. `MOVUPS`, `MOVUPD`, and
`MOVDQU` accept unaligned addresses. The evaluator checks the whole
access across adjacent modeled mappings before committing a store.
Pseudocode keeps the aligned or unaligned form explicit. A recovered
packed stack slot reports `byte_width: 16` and source-linked reads and
writes. A packed write invalidates overlapping scalar stack evidence.
Strict evaluation preserves which bytes are known through packed stack
spills and reloads.
[Intel SIMD memory alignment rules](https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf)

The AVX VEX forms of those moves use 16 or 32 bytes for register copies,
loads, and stores. VEX register writes clear the bits above the instruction's
vector width. Legacy SSE writes preserve the bits above XMM, and a memory
store preserves its source register. A 256-bit aligned memory form
requires 32-byte alignment. `VZEROUPPER` clears bits 128–511 of ZMM0–ZMM15.
`VZEROALL` clears all bits of those 16 registers. Pseudocode uses `zmmN`
for the full destination and `zero_extend128` or `zero_extend256` to show
the effect of a VEX write. The move width selects the low XMM or YMM alias
in IR. A 256-bit stack spill reports `byte_width: 32`.
[Intel AVX instruction reference](https://cdrdv2-public.intel.com/782156/325383-sdm-vol-2abcd.pdf)

Packed VEX add, subtract, multiply, divide, minimum, maximum, and square
root cover both `PS` and `PD` at 128 and 256 bits. Pseudocode shows the
element width and lane count, such as `packed_f32x8_add`. Memory operands
read the full vector and may be unaligned. The evaluator computes each lane
under the same MXCSR, combines status flags across lanes, and suppresses
rounding status when an unmasked input exception stops the instruction.
It commits the entire destination only after checking for exceptions.
[Intel SIMD floating-point exceptions](https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf)

VEX FMA3 covers the `132`, `213`, and `231` operand orders for fused add,
subtract, negative-product add and subtract, and the two packed alternating
forms. The scalar `SS` and `SD` forms use `VEX.L=0`, and the packed `PS` and
`PD` forms use 128- or 256-bit vectors. Each form supports a register or
memory third operand. Pseudocode lists the two multiplicands and the addend
in operation order, and the evaluator uses that order for NaN selection.
The evaluator keeps the exact product through addition and rounds once
under MXCSR. Successful scalar writes preserve the destination's upper XMM
lanes, and all 128-bit writes clear the bits above XMM. An unmasked
exception leaves the destination unchanged.
[Intel FMA operand and arithmetic rules](https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf)

EVEX FMA3 extends binary32 and binary64 FMA3 to K1–K7 writemasks, high
vector registers, and packed lengths up to 512 bits. Active lanes use
the encoded operation and operand order. Disabled lanes retain their
destination bits under merge masking or become zero under zero masking.
Only active lanes read memory or contribute floating-point exceptions,
and a packed broadcast reads one element if any lane is active. The
scalar form uses mask bit zero and keeps the destination's other XMM
bits. Every successful write clears the bits above the instruction's
vector length.

Scalar register and 512-bit packed register forms support embedded
rounding. The evaluator uses the selected direction with all exceptions
masked for that operation and preserves the incoming MXCSR. Other forms
take rounding and exception control from MXCSR. Pseudocode includes the
operand order, masked memory reads, lane policy, and rounding mode.
[Intel instruction reference](https://cdrdv2-public.intel.com/789581/325383-sdm-vol-2abcd.pdf) ·
[Intel static rounding and exception control](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf)

Legacy `CMPSS`, `CMPSD`, `CMPPS`, and `CMPPD` cover eight predicates.
Their VEX forms cover 32 predicates, including both 128-bit and 256-bit
packed variants. The lift uses the low three or five predicate bits for
legacy or VEX encodings, respectively. Pseudocode names the predicate,
such as `f32_mask_nlt_uq` or `packed_f64x4_mask_ge_oq`. Each result lane
contains all ones or all zeros. The only writes are to the vector
destination and MXCSR. Type inference treats a scalar mask return as
unresolved.

The evaluator tracks quiet and signaling NaN behavior and MXCSR's DAZ
setting, combines exception status across packed lanes, and checks for
traps before writing the destination. Legacy scalar forms preserve the
upper destination bits. VEX scalar forms merge the upper XMM bits from
the first source and clear the bits above XMM. Legacy packed memory
operands require 16-byte alignment, and VEX packed memory operands accept
unaligned addresses. Scalar VEX coverage uses `VEX.L=0`.
[Intel compare instruction reference and predicate table](https://cdrdv2-public.intel.com/835757/325383-sdm-vol-2abcd.pdf)

Packed SSE2 and VEX conversions cover signed 32-bit integers and both
floating-point precisions. The IR records the conversion and lane count.
Source reads use the actual operand width. For example, 128-bit `VCVTPS2PD`
reads eight bytes and produces two doubles, while 256-bit `VCVTPD2PS`
reads 32 bytes and produces four floats in XMM. Packed stack reads report
their byte widths even when the source occupies only eight bytes.

The evaluator applies MXCSR rounding to the converting instructions and
rounds toward zero for the truncating forms. A masked invalid conversion
to a signed integer produces `0x80000000` in that lane. Unused XMM result
bits are cleared. SSE2 preserves the bits above XMM, and VEX clears them
when the result fits in XMM. Legacy 128-bit memory operands require
16-byte alignment. The eight-byte forms and VEX forms accept unaligned
operands.
[Intel packed conversion instruction reference](https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf)

F16C `VCVTPH2PS` and `VCVTPS2PH` handle four or eight lanes. Widening
reads eight or 16 bytes and produces single-precision values in XMM or
YMM. Narrowing reads an XMM or YMM source and writes eight or 16 bytes
to memory or a zero-extended result to XMM. Pseudocode shows the width,
register or memory destination, and rounding control. The immediate
chooses an explicit rounding mode or delegates to MXCSR.

Widening converts half-precision subnormals exactly without a denormal
operand exception. Narrowing honors DAZ for single-precision inputs and
ignores FTZ for half-precision results. A memory destination can be
unaligned and span adjacent mappings. The evaluator checks the whole
destination before delivering any floating-point exception or writing a
result. Packed stack accesses report their actual byte count.
[Intel F16C instruction and rounding reference](https://cdrdv2-public.intel.com/929355/326018-093-sdm-vol-2c.pdf)

Legacy and VEX reciprocal and reciprocal-square-root estimates cover
scalar, 128-bit packed, and VEX 256-bit packed forms. The pseudocode names
the estimate and retains scalar merge and upper-lane behavior. Legacy
packed memory operands require 16-byte alignment. VEX packed reads accept
unaligned operands. Both operations preserve EFLAGS and MXCSR.

Portable evaluation resolves the documented special cases and reciprocal
results that are guaranteed to flush to signed zero. Other result bits
may vary by processor within the documented relative-error bound of
`1.5 * 2^-12` for ordinary nonzero estimates. The evaluator reports
`ApproximateFloatEstimate` with the address and first unresolved lane.
For native comparison, Rust callers can explicitly enable
`Machine::enable_host_float_estimates`. This runs fixed SSE or VEX
instructions on the modeled operands on x86-64 and checks for AVX support
before using VEX. Native results are specific to the current processor.
[Intel instruction reference](https://cdrdv2-public.intel.com/782151/253667-sdm-vol-2b.pdf) ·
[AMD estimate bounds](https://docs.amd.com/api/khub/documents/sfvvekC9mDflu6vd3R0NXA/content)

EVEX scalar unsigned conversions handle 32- and 64-bit unsigned integers
and binary32 and binary64 floating-point operands. The IR distinguishes
MXCSR rounding, embedded rounding, and truncation. Embedded rounding and
the SAE forms suppress exception reporting. A masked invalid conversion
to an unsigned integer produces all ones at the destination width.
Unsigned-to-float conversion merges the upper XMM lanes from the encoded
source and clears bits 128–511 of the destination. A 32-bit integer result
zero-extends into the enclosing general-purpose register. EVEX scalar vector
operands can use XMM0–XMM31.
[Intel scalar unsigned conversion reference](https://cdrdv2-public.intel.com/929355/326018-093-sdm-vol-2c.pdf)

EVEX packed unsigned conversions cover the 12 binary32 and binary64 to or
from unsigned doubleword and quadword instruction families, including
truncating float-to-integer forms. Source and result widths follow the lane
count. A narrowing result clears the destination above its last lane, even
when that lane ends below bit 128. Masked-off lanes preserve the old lane
under merge or produce zero under zero masking. Masked-off lanes skip the
conversion and its memory read. A broadcast reads one input element if any
lane is enabled. The IR records embedded rounding, SAE, and the mask policy.
`KMOVB`, `KMOVW`, `KMOVD`, and `KMOVQ` transfer between opmask registers,
general-purpose registers, and memory at the encoded data width. A write
to an opmask register zero-extends into all 64 bits. K0 is available to
`KMOV`, while EVEX writemasks use K1–K7.
[Intel instruction set reference](https://cdrdv2-public.intel.com/789581/325383-sdm-vol-2abcd.pdf) ·
[Intel vector and mask register reference](https://www.intel.com/content/www/us/en/developer/articles/technical/avx-512-instructions.html)

EVEX FP16 integer conversions handle signed and unsigned operands. Scalar
forms use 32- or 64-bit integers and read exactly two bytes for a binary16
memory operand. A scalar conversion to binary16 copies bits 16–127 from
the encoded merge register and clears bits 128–511. Packed forms use 16-,
32-, or 64-bit integer lanes. They share EVEX merge, zero, and broadcast
rules and clear the destination above the last result lane. Pseudocode
shows the encoded operand and result widths, lane count, and mask policy.
[Intel instruction set reference](https://cdrdv2-public.intel.com/929355/326018-093-sdm-vol-2c.pdf)

The FP16 evaluator honors MXCSR rounding, embedded rounding, and
truncation. Embedded rounding and explicit SAE suppress exception
reporting. FP16 subnormal inputs are processed even with MXCSR.DAZ set.
Masked invalid conversions return the signed minimum or all ones at the
unsigned destination width. Inexact integer-to-binary16 overflow reports
overflow and precision. FP16 qualification uses assembled fixtures and
software reference comparisons on an AVX2 host.
[Intel AVX-512 FP16 architecture specification](https://cdrdv2-public.intel.com/678970/intel-avx512-fp16.pdf)

`win64_frame.scalar_arguments` records positional uses of entry
`XMM0`–`XMM3` and their path coverage. `scalar_result` records an observed
`XMM0` write width when the recovered return paths agree. Pseudocode uses
`float` or `double` as a candidate when the available register evidence
supports it.

`win64_frame.duplicated_scalar_arguments` records call-site evidence when
the low 32 or 64 bits in corresponding XMM and integer argument registers
can be traced to the same value through register copies on every recovered
incoming path. Each entry identifies the call, position, register pair,
and contributing transfer instructions. This works for direct calls and
calls through import slots. The evidence describes the register setup and
leaves the callee's declared signature unresolved. Pseudocode displays the
duplicated bits beside the call. The proof stops at unsupported effects,
unresolved paths, and its definition budget.
[Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)

`MOVD` and `MOVQ` copy raw bits between XMM and integer registers or memory.
The XMM destination clears bits above the copied lane within XMM. VEX and
EVEX forms clear the full vector above that lane. VEX scalar single/double
conversions use the encoded merge source for the rest of XMM and clear the
bits above XMM. FMA4 and general EVEX vector operations remain open.
[Intel instruction set reference](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf)

Native IR pseudocode reports include `control_flow` after the selected
simplifications. `gotos` counts named goto statements, including individual
switch cases and transfers introduced to render the original CFG. The
`unresolved_transfers` count includes unresolved targets and jumps,
unmodeled continuations, and unresolved switch defaults. Call rendering and
exception annotations have their own fields. The workbench shows both counts
above the pseudocode. They describe the rendered output alongside its
source links and traversal diagnostics.

For a guarded switch with terminal arms, the renderer can place the case
bodies inside the switch. It renders the decoded out-of-range branch ahead
of the dispatch and uses its original condition and target body. Multiple
selectors with the same case target share a body. Nested switches use the
same checks, up to eight levels. The renderer requires single-entry arms,
case entries after their dispatch, and complete decoded coverage of the
consumed ranges. Shared guard and case targets, incomplete arms, and
exception regions retain label-based output.

The loop renderer also recognizes conditional exits from single-entry loop
bodies. It prints `break` for a branch to the loop exit and `continue` when a
pre-tested loop branches to its header or a post-tested loop branches directly
to its condition. In a loop with a separate step block, early exits become
`break` and the step stays at the end of each continuing iteration. Each
control statement links to the original conditional branch. Alternate body
entries and branches that bypass the required condition keep explicit edges.

The renderer folds forward `cmp` and `test` branch chains with one shared
destination into `&&` or `||`, up to eight clauses. A later comparison stays
inside its clause, including the flag assignment, so an earlier result can
skip it. This preserves guarded memory reads and gives each comparison and
conditional jump its own source link. An independent entry into a later
clause keeps the explicit branch form.

A pre-tested loop can contain a guarded switch when every arm has a single
entry and reaches the same verified continuation. The renderer keeps the
out-of-range branch and its body, then places in-range cases inside the
switch. Each case `break` reaches the shared continuation, which can be the
loop latch. An explicit case jump supplies the source link for its break.
Distinct arm exits and extra entries retain explicit transfers.

The decompiler reports `irreducible_flow` for a recovered cyclic region with
more than one entry. It inspects cycles nested under a single-entry loop by
removing that header and examining the remaining strongly connected regions.
Each reported entry carries its original address and the reachable incoming
instructions outside the region. The analysis covers the decoded CFG and
sets `scan_limited` if it reaches its work limit.
[LLVM cycle terminology](https://llvm.org/docs/CycleTerminology.html)

The legacy view keeps transfers explicit in a reported region. In the AST
view, two adjacent loop blocks can share a dispatch and an exit. With both
entry predecessor sets verified, a loop holds the original exit tests and
a single goto enters the second block. That transfer carries the
`multi_entry_loop` reason. The loop uses a constant condition so a
possibly nonterminating path remains explicit. The C preview reads a
private volatile byte at the back edge to retain that path under
MSVC optimization.

The AST can also copy a final fixed stack restore and return at forward
direct jumps. It keeps the original fallthrough tail. Each copy links to
the original restore and return instructions. A jump with a snapshot
memory check keeps its explicit transfer. A separate entry at the
return instruction prevents copying that tail.

For a two-block natural loop, the structurer can render a post-test loop
when the header is the latch's only predecessor. It preserves the
header test, the latch test, and the selected edge operations. A
distinct early-exit target can keep a goto. The C preview performs
one private volatile read before taking the back edge, so MSVC can
retain iterations on paths that might otherwise have no observable effect.

The structurer also folds a chain of three fixed-stack equality tests
into nested if/else statements when the four single-entry arms share
the next block. Each comparison runs only when the preceding
comparison fails. The continuation and its flag inputs stay outside
the nested statements.

When every arm of a fixed-stack equality ladder has an explicit jump
to a shared continuation, the nested statements preserve those jumps.
The return-tail pass can then copy a proved stack restore and return
at each original jump site.

Adjacent equality tests can also share one private arm. A successful
first test skips the second comparison. The nested statements preserve
both native branch identities and the arm's
original transfer.

A fixed-stack case can contain a nested ladder when that case has
one entry and every normal exit still jumps to the outer ladder's
continuation. The outer default can reach that continuation by
physical fallthrough. Each original jump stays available to the
return-tail pass.

When an epilogue exceeds the short-tail copy limit, direct jumps to
it can become breaks out of a single-iteration loop. The epilogue
runs after the loop and appears once. The rewrite requires a prefix
with no incoming jumps from the suffix in either the native CFG or
the active AST. Each replaced jump keeps its instruction origin.

A rotated pre-test loop can put its update before the test in the
binary. The structured form starts at the test and places the
update at the end of each completed iteration. With private entries
to a conditional arm and latch, the arm can run optional effects
before the latch or break to the loop's continuation. A jump with
snapshot reads keeps its original transfer.

An exact native conditional branch can break from a single-iteration
prefix to a shared failure continuation. Its predicate and edge copies
keep their original order. The continuation may span blocks when every
successor leads forward to a return. Shared failure paths can
therefore retain a single copy of their effects and return.

After block reordering, Evidence can use the displayed block order to
recognize a shared exit. A single-iteration scope can retain jumps from
later siblings to the original labels at the start of enclosed siblings.
The scope has no entry effects. Verified exits become breaks with the
original instruction origins, and enclosing loop transfers retain their
original destination.

The Evidence view can also group proven back edges to a shared header
in the final block order when the native CFG connects that header
back to each source. The new loop keeps each sibling's leading
label as an entry point and turns verified back edges into continues.
Original fallthrough exits the loop, and transfers that belong to an
enclosing loop keep that owner.

When later siblings share a terminal path, Evidence can place the path
after them and render their verified transfers as breaks. Existing
labels retain their entry points. A synthetic break preserves normal
entry into the moved path, while original continuation fallthrough
skips the moved path. The moved path must end in an explicit transfer.

Evidence can also inline a terminal body at its single proved branch.
The old entry must have exactly one native predecessor, and the
preceding statement must prevent fallthrough. Comparisons, reads and
branch tests remain at their original sites. Internal labels and
enclosing transfer owners keep their destinations.

Direct tail transfers, import and callback tail transfers, and jumps
out of the current procedure end their Evidence paths. The structurer
can group surrounding branches while retaining each exit's original
instruction origin and destination or register.

The Evidence view can close a jump table's synthetic fallback
after proving a dense selector domain and a single-entry path from
the guard through the table lookup. The guard's real default and
native setup remain visible. A mismatching runtime remap or target
still fails native validation.

A guard can enter a secondary Win64 unwind range when every recorded
chain link leads to the selected function's primary record. The range
must lack any other catalog entry source, traversal seed, or call
entry. Recovery rechecks the guard and every case after adding the
table edges. A byte remap can encode its bounded selector in either
SIB register slot when both slots have unit weight and the other
register has a proved constant base.

Several guarded paths can share a table setup. Every incoming path
must bound the same selector with an unsigned comparison, and any
instruction between that comparison's branch and the setup must
preserve the selector. The Evidence view captures the current selector
at the common setup before its first instruction and keeps the guards
and intervening effects. C setup elision still requires one owning
guard.

Evidence can group case labels that transfer to the same
destination with identical branch metadata. Even nonadjacent
indices retain their original case values. The labels share the
branch without increasing runtime interpreter steps.

A single-entry body with a final direct jump to its own header can
enclose a shared latch. Plain transfers to the empty latch become
`continue`. Plain transfers to the physical follow become `break`.
A different exit keeps its exact label. If a nested switch or loop
would intercept a transfer, its explicit goto remains. A latch with
an action or an alternate entry keeps its original control flow.

A pre-test loop can share a final direct jump to its header.
When that final block has only its entry label and the jump, direct
resumes to its label render as `continue` in the owning loop. Latch
effects, snapshot reads, and a transfer across an inner loop retain
their original jumps.

A bounded post-test loop can also enclose private exit arms that share
a continuation. The structurer keeps each original probe in order
and places the selected arm's effects before its break. The latch
executes its exit arm only when its original condition falls through.
An alternate entry to an enclosed arm prevents the rewrite.

In the workbench, expand **Multiple-entry loops** above the pseudocode to
see the regions and open each decoded entry or predecessor in Assembly.

The integer model handles `idiv` and `div` at 8, 16, 32, and 64 bits, including
register and memory divisors. It reads the double-width dividend and tracks the
implicit quotient and remainder writes, including the `AL` and `AH` aliases.
The arithmetic flags become undefined after a successful division. The model
reports divide-by-zero and quotient overflow before writing either result.

Win64 ADC and SBB read the incoming carry flag and write the result
and all six arithmetic flags. The lifter models register, immediate
and memory forms at 8, 16, 32 and 64 bits. When both operands of SBB
are the same register view, only the incoming carry determines the
result. The write still follows the destination width, including
zero extension for a 32-bit register.
The IR distinguishes `signed_divide` from `unsigned_divide`, and pseudocode
shows the corresponding `idiv8` through `idiv64` or `div8` through `div64`
operation at the original instruction address.
[Intel instruction set reference](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf)

One-operand `mul` and `imul` at those widths emit `wide_multiply` with the
explicit factor and signedness. Both halves of the product stay visible in
`mul_wide` and `imul_wide` pseudocode, including the high half used by
MSVC in optimized division by a constant. The interpreter models carry and
overflow from whether the result fits one operand at the given signedness.
The other arithmetic flags remain undefined. Constant tracing follows either
half into a subsequent comparison when both factors are known.
[Intel MUL reference](https://cdrdv2-public.intel.com/868141/253667-089-sdm-vol-2b.pdf) ·
[Intel IMUL reference](https://cdrdv2-public.intel.com/868140/253666-089-sdm-vol-2a.pdf)

`--ir` also adds `win64_frame`, available with both results through
`AnalysisSnapshot::analyze_ir`. Register argument candidates carry their ABI
position and the instruction spans that read incoming bits. At control-flow
joins, the report distinguishes entry bits kept on every recovered path from
bits that might reach the use. The pass treats calls as returning according to
the Win64 ABI and makes volatile-register state uncertain after the call.
[Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention)

Stack offsets are relative to entry `RSP`. The report identifies observed
locals, register home slots, the return slot, and stack-passed argument areas.
Ambiguous stack addresses are reported without an assigned offset. These
observations provide ABI and storage evidence for type and signature recovery.

For an exact runtime-function entry, the analysis reads bounded, file-backed
version 1 unwind codes. It compares decoded prologue operations with the
recorded stack allocation, frame pointer, and integer register saves. Matching
saves label their stack slots. Conflicting, incomplete, and unsupported
metadata is reported with a reason. Chained unwind and versions 2 and 3 are
currently unsupported. Handler addresses are recorded as metadata.
[Microsoft x64 unwind format](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)

The selected Win64 function exposes a C SEH `seh` table when a supported
runtime import identifies `__C_specific_handler`. A bounded thunk walk
follows executable jumps to the import slot. The report keeps the unwind
and scope table RVAs, import identity, protected half-open ranges, record
RVAs, and original record bytes. It validates the scope boundaries against
the decoded traversal and checks each filter, landing pad, and cleanup target
against executable file bytes. A malformed scope suppresses the entire table.
Up to 256 records are supported. [Microsoft handler contract](https://learn.microsoft.com/en-us/windows/win32/devnotes/--c-specific-handler2) [LLVM scope table producer](https://llvm.org/doxygen/WinException_8cpp_source.html#l00630)

Evidence pseudocode can wrap a contiguous protected body in `__try` with
`__except` or `__finally`. Its source map pairs handler headings with
scope record addresses. The landing path, optional filter, and cleanup
funclet render supported operations as typed Win64 effects with instruction
addresses. Each fragment starts with its own register state and displays raw
memory operands. Closed branches can form local `if` and `else` bodies.
The output identifies returns to the runtime caller and direct transfers out
of a handler, including a landing path that rejoins the parent. Unsupported
effects retain their assembly. Ordinary cleanup code also remains visible
wherever the compiler emitted it in the parent.
Regions that cannot be placed safely retain the exception outline with the
protected range, scope record, and code target RVAs. The workbench offers
the recorded transfers in References for inspecting their targets.
The CFG and evaluator follow ordinary traversal. Exception dispatch and
unwind execution remain with the runtime.

The `cxx_eh` report accepts identified `__CxxFrameHandler3` and
`__CxxFrameHandler4` imports. It preserves the IP-to-state map, try ranges,
ordered catch handlers, and unwind actions with their record RVAs. FH4 also
records encoded continuation addresses and destructor object offsets.
Evidence pseudocode can render the protected IP-state span as `try`, with
ordered `catch` arms and linked Win64 effects and assembly for the funclets.
An identified MSVC `int` type descriptor renders as `catch (int)`, a
catch-all as `catch (...)`, and other typed catches carry the type
descriptor RVA. Catch and cleanup references record possible transfers
for a supported state in the selected function. [MSVC FH4 format](https://devblogs.microsoft.com/cppblog/making-cpp-exception-handling-smaller-x64/) [LLVM FH3 table producer](https://llvm.org/doxygen/WinException_8cpp_source.html#l00674)

The decoder checks state bounds, unwind progress, file backing, applicable
handler flags, and code targets. Invalid metadata suppresses C++ exception
references. Reference ranges require observed instruction boundaries or the
end of the selected runtime function. The limits are 256 unwind states, 128
try blocks, 256 catch handlers, 1,024 IP records, and 2,048 edges per function.
Statically linked personalities, GS-wrapped handlers, and dynamic C++
exception specifications remain unsupported.

The lifter models integer moves, addressing and memory, register stack saves,
arithmetic and logical flag effects, selected immediate shifts, conditional
branches, near calls, and near returns. Indirect targets retain their operands.
Unknown instructions keep their source location and any known direct destination.

The Win64 desktop and the static CLI render pseudocode from the IR. The
renderer uses register and flag definitions with phis at joins and propagates
constants from supported register writes. It renders relational predicates
when the comparison operands remain valid at the branch. For a memory-backed
comparison it shows the recorded flags. Register names retain their machine
widths, and `stack32` and `stack64` refer to shared stack storage at offsets
from entry `RSP`. Recovered parameter and return types describe observed
widths. User signatures and names can still replace the declaration in the
desktop.

`win64_frame.argument_layouts` describes arguments accessed at two or more
distinct fixed offsets. The pass traces full-width register copies, constant
address adjustments, and up to eight live stack spills. A join retains a
pointer origin only when all decoded predecessors agree. Unknown instructions,
overwritten spills, and call clobbers invalidate affected evidence. Incomplete
control flow suppresses layout recovery. Indexed or negative offsets and
accesses past the first 4 KiB do not contribute fixed fields.

Each layout records the minimum observed extent. Unambiguous fields keep their
offsets, widths, access kinds, and instruction locations. Gaps and overlapping
accesses remain explicitly unknown. Pseudocode uses generated field names as
views of the incoming registers, so an analyst signature can rename or retype
parameters without breaking field links. The observed layout gives no evidence
for source type names, signedness, or bytes past the last observed access.

`win64_frame.indexed_arguments` records argument-relative byte offsets and
strides. A direct operand or an indexed `LEA` supplies the index register and
its instruction location. A later access through the computed pointer keeps
that location even if the index register has changed. A compatible element
width requires agreement across the group and matches the byte stride. Mixed
widths or strides at the same offset and conflicting fixed accesses to the
first element leave raw operands. Compatible direct operands render with
subscripts. Separate address calculations retain the pointer dereference.
The report does not infer an element count, object bounds, or signedness.

`win64_frame.pointer_layouts` describes dereferences through full-width loads
from fixed argument-relative offsets. A path records up to three loads, each
with its byte offset from the previous object and its instruction location.
Separate loads from the same field remain separate evidence, even when they
have the same offset. A join retains the path only when its predecessors
agree. Fixed fields and gaps describe the observed accesses on that path,
and indexed observations carry the same path as `pointer_path`. Pseudocode
casts the live pointer and preserves named fields at their observed offsets.
An indexed pointer load does not start a new path.

`win64_frame.stack_layouts` records observed layouts anchored by a `LEA` into
the active local frame. The analysis follows full-width copies, constant
offsets, and recognized pointer spills. Layouts require accesses at offset
zero and at least one other offset through that base. The report gives the
base instruction, its entry-RSP offset, and field provenance. Overlaps with
push slots, verified register saves, and outgoing Win64 home space suppress
the layout. A deallocated or uncertain frame loses its local object evidence.
Standalone stack-slot accesses keep their original stack notation.

### Full x64 PDBs

For a debug build with a local full PDB, the static CLI accepts `--pdb FILE`.
`debug_types` binds the PE's RSDS GUID and age to the PDB's GUID and original
linker age. An embedded PDB name is displayed as a basename. The CLI opens
only the path supplied on the command line. The reported procedure must
begin at the selected RVA, map to executable bytes, and have a supported
CodeView procedure record. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

With a matched procedure, the CLI decodes its file-backed CodeView extent for
disassembly, IR, and pseudocode. A branch to another procedure keeps its target
address as a reference. C falls back to Evidence when a transfer leaves the
extent and the renderer cannot prove it. Call references and independently
proved callees can still refer to addresses elsewhere in the image.

A matching procedure declaration can supply an otherwise unresolved byte or
word integer return. The procedure must be complete, public names at its
address must agree with the declaration, and the lift must define every
required accumulator byte on every path to a return. The preview uses
`uint8_t` or `uint16_t` to preserve the returned bits. Conflicting names or
an undefined return byte keep the unresolved return in Evidence.
If identical code folding removes a static alias from both the procedure
and public symbol records, the PDB cannot reveal that additional name.

For a direct tail jump, the same matched PDB can identify a separate callee
procedure. C returns an `aletheia_call_<rva>` expression when the callee has
a proved Win64 integer leaf result and the caller restores its frame. The
tail call can forward untouched incoming stack arguments at their original
offsets. Callee writes through pointer arguments and rewrites of inherited
stack argument slots fall back to Evidence. A disjoint matched procedure
extent and an independently decoded destination can still establish a
`tail_transfer(address)` once the caller restores RSP and preserves its
entry return slot. Evidence preserves the exact jump source and target
while leaving the destination's effects and return value unresolved. The IR
keeps the original jump, and `--validate` checks its target and arguments
when the AST has a proved tail call.

Without a PDB, an exact PE unwind range can establish a separate callee
once the caller's control flow, restored RSP, and intact return slot are
proved. When the target is established and its effects are still open,
Evidence emits `tail_transfer(address)` and the result stays unknown. C
projection and AST evaluation require an effect model for the transfer.

When exact, nonoverlapping primary unwind ranges establish the caller and
an independently exported destination, a known direct jump can be reported as
`jump_to_procedure(address)`. The selected lift keeps the original jump and
leaves the destination body in its own procedure. AST evaluation stops at
the jump with its destination address. C projection reports
`unproven_procedure_jump` while it lacks a tail-call frame contract.

Chained unwind records can associate noncontiguous code ranges with a
single primary entry. The decompiler independently decodes the reached
ranges that chain to the selected callee and checks their instruction
ownership before narrowing the caller's view. [Microsoft x64 chained unwind information](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64#chained-unwind-info-structures)

Successive direct tail jumps can also connect separate primary entries.
The decompiler checks each function's decoded body and stack state
independently. A store on a path to a tail jump must leave the entry
return slot intact. Stores on ordinary return paths stay in Evidence with
the rest of that function.

An executable PE export without an unwind range can also identify a tail
destination. The next known PE entry or the end of the file-backed section
limits decoding from the export. A preceding local call on a tail path is
admissible when its callee has a closed effect proof with no writes through
pointer arguments and the aligned call home area fits below the caller's
return slot.

A direct near call from a separate primary unwind range can also establish
a private tail entry. Analysis searches nearby ranges with a fixed decode
budget and follows each witness from its own entry in lifted control flow.
The private destination must independently decode as a leaf with tracked
effects. It preserves RSP and nonvolatile registers up to a plain return.
At the transfer, the caller must have restored RSP and preserved its entry
return slot. The C renderer also requires its callee-effect proof. [Microsoft Win64 leaf function rules](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention#unwindability)

Two exported callers can establish a shared private tail destination when
both reach an exact direct jump after restoring RSP and preserving their
entry return slots. The second export is decoded within its own range,
including contiguous unwind fragments that chain to its primary. The two
caller bodies must be disjoint. The destination must independently decode
as a leaf and have a closed, read-only integer call summary.

A direct local call before a tail jump can also use a stack-confinement
proof. The call graph must resolve the callee and each call it can make.
The proof tracks fixed RSP changes, verifies nonvolatile saves and
restores, and confines writes to the active local frame or Win64 home
area. At each call, that home area must fit below its caller's entry
return slot. Read addresses and return values can remain unresolved in
this proof.

An exact unwind or matched PDB destination can use a 512-instruction
structural decode budget. The separate C call summary keeps its existing
160-instruction budget and effect checks. A structurally verified
transfer can therefore remain in Evidence when its callee is too large
or its frame and effects are unproved.

Evidence can also represent a terminal jump through an exact named import
slot as `tail_import`. The caller's stack must be restored and the entry
return slot must be intact. The statement records the slot address and
its PE library and symbol names. AST evaluation reports that slot when
execution reaches the transfer. C projection still requires a complete
call and return contract.

An indirect tail jump can also use a full-width Win64 argument as its
destination. Within an exact, handler-free PE unwind range, analysis
follows each path to the jump and checks that it restores RSP and the
nonvolatile registers while preserving the entry return address. Evidence
records the jump register and the original argument register. AST
evaluation reports the destination read from the jump register. C
projection reports `unproven_callback_tail` while the callback's
signature and effects are unknown.

A guarded stack table can select among separate local tail callees.
Recovery checks the unsigned bound and the reaching selector, all bytes
of every selected slot, and the final RSP restore. Each target must
independently decode as a closed, read-only integer leaf. Evidence keeps
the original table lookup and presents the approved addresses as a switch
on the loaded pointer. Evaluation checks the actual pointer before
reporting the selected transfer.

The selected function's argument records can contribute a class, structure,
or union layout. C++ member-function records can also contribute a declared
`this` layout. In `debug_types.arguments`, `position` is one-based for
explicit parameters and zero for `this`. `abi_position`, when present,
identifies the argument's one-based Win64 calling-convention slot. A static
method has no `this` row. The parser bounds the file, page views, symbol
traversal, type counts, and field lists. Unsupported field-list records can
leave layouts incomplete. [LLVM CodeView type records](https://llvm.org/docs/PDB/CodeViewTypes.html) · [Microsoft CodeView records](https://github.com/microsoft/microsoft-pdb/blob/master/include/cvinfo.h)

Polymorphic class layouts can include `vtable_pointers`, with each pointer's
TPI index and its referenced table shape and slot count. `object_offset`
appears when the record declares a displacement. `introduced_virtual_methods`
retains the names, type indices, and declared byte offsets of individual
virtual method records. `nested_types` lists scoped type names and TPI indices.
Runtime table addresses and code destinations are separate PE RTTI evidence.
[Microsoft CodeView vtable and nested-type records](https://github.com/microsoft/microsoft-pdb/blob/082c5290e5aff028ae84e43affa8be717aa7af73/include/cvinfo.h#L2615-L2714)

With `--pdb`, CLI Evidence pseudocode can name an unadjusted Win64 member
receiver `this` and show an access as `this->count`. This requires a complete
decode and frame analysis, a declared receiver in ABI slot 1, and a unique
field with an observed byte offset and width. Source links stay on the
actual memory instructions. An unavailable receiver slot, such as in a
method with a hidden aggregate return buffer, keeps the generic operand
presentation.

For an instance constructor, the selected procedure can report
`debug_types.constructor` when its matched CodeView member signature
and qualified name agree. The `virtual_bases` flag describes the declared
constructor. A complete function decode and a full-width incoming RCX use
are enough to name its receiver `this` in CLI Evidence. A virtual base
can leave the object layout incomplete. Field names still require
corroboration, and a vtable write still needs its own decoded evidence.
[Microsoft CodeView function attributes](https://github.com/microsoft/microsoft-pdb/blob/082c5290e5aff028ae84e43affa8be717aa7af73/include/cvinfo.h)

`decompiled.vtable_writes` records a constructor's or destructor's decoded full-width
store when a RIP-relative address load reaches it and the destination is
a fixed offset from the incoming receiver. The relocation-backed RTTI
table must name the same complete class and the same object offset.
Each row links the two instructions, the table address point, and the
complete object locator. The analysis follows Win64 preserved registers
and invalidates receiver spills across calls and potentially aliasing
writes. A runtime virtual-base adjustment or an RTTI constructor
displacement keeps the site outside this proof.

A matched, no-argument instance destructor with an unadjusted receiver
and a void CodeView declaration reports `debug_types.destructor`.
The Evidence signature labels its qualified name and types the
observed incoming RCX as `this`. The destructor can also report its
fixed-offset writes of its class's RTTI vtable. If frame analysis is
partial, an exact write can support the receiver and store evidence
along a single-entry prefix before a call or join. The unresolved
transfer and partial frame status remain visible. Deleting wrappers
require their own signature and dispatch analysis.

For a matched PDB, `decompiled.virtual_calls` links a Win64 indirect
call to the declared method and slot. The frame analysis follows
the vtable pointer through full-width register moves and exact stack
spills. The subobject supplying the vtable must also be the value
passed in RCX. The declared owner, table shape, and slot must agree
with the PDB and with an unambiguous RTTI table for the declared class.
For a supported Win64 member prototype, Evidence pseudocode renders
`reinterpret_cast<Base *>(rcx)->method(...)`. The declaration supplies
the receiver qualifiers and the integer, pointer, scalar floating-point,
or enum argument locations and result. Stack arguments use caller RSP
at the call site. The vtable and slot loads share a straight path to
the call with no intervening control transfer or memory write, apart
from an exact spill of the loaded vptr into the active local frame
under conventional Win64 frame separation. The line retains the raw
indirect operand and slot annotation. The optional JSON `member_call`
contains the member expression. For prototypes outside the supported
ABI subset, Evidence renders the raw call with the slot annotation.
`declared_target_rva` is the code pointer in the declared class's image
table. Derived instances may dispatch to overrides.
For a non-virtual base cast, MSVC can select null for a null input and
the fixed-offset subobject otherwise. Evidence covers a full-width
conditional move or a two-arm selection into one private stack slot.
Both the vtable load and RCX must trace to that selected value. The
optional `nullable_base_cast` links the selector to the call, including
in Workbench. The original load can still fault on a null input.
An ambiguous receiver or a runtime base adjustment keeps the generic
indirect call.

`decompiled.resolved_virtual_calls` can also establish an exact image
target without a PDB. The decoded instructions must install a
RIP-relative vtable address on the same incoming object and subobject
that supplies the call receiver. The store, vtable load, slot load and
indirect call must occur on a single-entry straight path with no
intervening memory write or call. The slot needs a relocation-backed
code pointer in read-only RTTI data outside loader-written pointer
ranges. A function pointer load may be explicit or part of the call.
The resolved RVA is evidence for the loaded image's table, and the
underlying call retains its indirect operands. In Workbench, expand
**C++ vtable evidence** for its instruction links and resolved RVA.

A C++ layout can report its direct non-virtual bases in
`layout.base_classes`. Each entry has the declared TPI index, base name,
and byte offset relative to the derived object. `object_byte_size`, when
available, is the declared size of the base type as a complete object.
Decoded accesses that overlap this conservative range remain unassigned to
derived fields. A virtual-base record keeps the layout incomplete and can
leave subsequent derived fields visible as declarations.
[CodeView base class records](https://llvm.org/docs/PDB/CodeViewTypes.html#lf-bclass-0x1400)

A by-value class, structure, or union member can include an `embedded`
layout. Its fields and storage units use offsets relative to that member.
Decoded operand evidence keeps its offset from the incoming argument and
its original instruction address. A fixed access must fit and select a
unique member at each level. A whole-record access stays on the enclosing
member, and union alternatives retain declarations without member links.
Pointer values retain their own declared type.

The reader expands up to six embedded levels and charges at most 1,024
nested records and declared members per procedure report. `embedded_stop`
records recursion, the applicable limit, or an unavailable layout.
[CodeView data member records](https://llvm.org/docs/PDB/CodeViewTypes.html#lf-member-0x150d)

Complete pointer layouts list decoded operand locations when the ABI slot,
offset, and width all agree. Fixed-size array fields report their declared
element type, element size, and count. An aligned fixed offset can match a
single element. Indexed operands require the declared field start, matching
access width and stride, and the same incoming pointer. The count comes from
the PDB declaration. Runtime index bounds remain unverified by this match.
For an embedded array, the full declared span must fit inside a unique
member at every level. Overlap with an inherited base or sibling member
blocks the link, including overlap with a later element.
[CodeView array records](https://llvm.org/docs/PDB/CodeViewTypes.html#lf-array-0x1503)

Bitfield declarations report their storage type, starting bit, and width.
When frame analysis corroborates an exact access to the declared storage
unit, the operation appears once under `layout.bitfield_storage`.
Overlapping bit ranges and conflicting access
widths suppress the link. The evidence identifies the storage operation.
The individual member remains unverified by that match.
[CodeView bitfield records](https://llvm.org/docs/PDB/CodeViewTypes.html#lf-bitfield-0x1205)

Enum members, immediate enum array elements, and enum-backed bitfields can
reference a declaration by `enum_type_index`. The report lists each
referenced declaration once in `debug_types.enumerations`, with the
underlying TPI index, signedness, byte width, and named values. Values are
decimal strings so a JavaScript consumer can display an exact 64-bit
integer. The **Types** pane shows the enum name beside the member and
expands its declared values on demand.
The reader uses the declared width and signedness to interpret numeric
leaves that MSVC and Clang encode differently.

The report includes up to 128 enum declarations and 64 values per
declaration. It labels truncated lists and reports an unavailable value list
if its field records cannot be validated. A valid underlying type still
supplies the member size. Decoded links corroborate the storage operation.
[CodeView enum records](https://llvm.org/docs/PDB/CodeViewTypes.html#lf-enum-0x1507) · [CodeView enumerator records](https://llvm.org/docs/PDB/CodeViewTypes.html#lf-enumerate-0x1502)

Aggregate returns, adjusted `this` pointers,
and unsupported calling conventions keep their available declarations with
the ABI slots and decoded links omitted. The CLI adds `debug_types` beside
the instruction-derived pseudocode. A procedure symbol can refer directly
to a TPI type or to a function or member-function record in the IPI stream.
The **Types** pane shows the resolved TPI type and the IPI index when
available. The CLI reports those indices as `type_index` and optional
`id_index` in `debug_types.procedure`. Missing or invalid procedure IDs
produce an error before argument layouts are imported.
[Windows x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170) · [PDB TPI and IPI streams](https://llvm.org/docs/PDB/TpiStream.html)

In the Windows workbench, select a function in an original x64 PE and open
**PDB Types → Open full PDB…**. Choose a local full PDB for the same build.
The pane shows the matched identity, procedure RVA and type index, compound
argument and `this` layouts, and each decoded access that corroborates a member.
Array rows show the declared count and element size, with separate labels for
indexed accesses.
Bitfield rows show their declared bit ranges. **Bitfield storage** lists the
decoded instructions that access the backing unit.
Select an access address to focus its instruction in Assembly. Once Types
verifies the PDB, **Decompile** uses the same file for the current sample
session. Evidence shows typed C++ receivers, destructor names, and
declared virtual slots. Expand **C++ vtable evidence** for table addresses
and decoded instruction links. The declared target is the code pointer in
the class's image table. Actual dispatch can select an override.
The C preview uses the matched procedure bounds and its existing engine
diagnostics. If a function has no usable PDB procedure record, Workbench
uses ordinary decoding and shows a warning. The broker checks the selected
file's SHA-256 on each request. Choose the file again if its bytes change,
or use **Remove PDB** to return to ordinary analysis. Analyst signatures
remain editable in their existing controls.

Open **Source lines** in the same pane to see source paths and line numbers
declared by the PDB for the selected procedure. Each row shows the original
PE's RVA and file offset. An RVA is clickable when the current Assembly
view contains a decoded instruction at that address. Paths are displayed
as recorded in the PDB. The file's declared checksum is available on the
source location, and the CLI exposes the checksum, line and column fields,
and statement flag under `debug_types.source_lines`.

The reader uses C13 line contributions in the procedure's own module
and keeps rows within the verified, file-backed procedure range. Direct
section addressing is supported. C11 records and OMAP-remapped layouts
have a source-line diagnostic, and compound layout analysis remains
available. The reader caps module line data at 8 MiB and reports at most
512 direct locations. [LLVM module information stream](https://llvm.org/docs/PDB/ModiStream.html) · [LLVM CodeView line record layout](https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/DebugInfo/CodeView/DebugLinesSubsection.h)

`debug_types.source_lines.inline_sites` lists inline call sites for the
selected procedure. Each site carries its module symbol index, inlinee IPI
ID, optional recorded name, and parent inline-site index for nested calls.
Its locations pair the inlinee file and source line with a file-backed PE
range whose end RVA is exclusive. The workbench's **Inline sites** table
links range starts that match decoded instructions to Assembly. Source paths
and checksums come from the PDB.

The reader supports inline ranges in the procedure's main code chunk. It
checks the scope and range bounds, with limits of 128 sites, 32 nesting
levels, 8,192 binary annotations, and 512 inline locations. Malformed inline
metadata produces a diagnostic while preserving validated direct source lines.
[Microsoft CodeView inline annotations](https://raw.githubusercontent.com/microsoft/microsoft-pdb/master/include/cvinfo.h) · [LLVM inline-site reader](https://raw.githubusercontent.com/llvm/llvm-project/main/llvm/lib/DebugInfo/PDB/Native/NativeInlineSiteSymbol.cpp)

`win64_frame.call_sites` summarizes resolved calls from the selected function
to file-backed local targets. A single analysis considers up to 128 sites
and 16 distinct callees, with 160 instructions per callee. It discovers closer
targets first and summarizes shared callees once. A target needs a resolved traversal
with a near return. Sites preserve the call and callee access locations, and
record constants only when the reaching write covers the observed register
slice. A join can retain a common definition. Conflicting definitions and
unproven bits retain register operands. A complete caller that forwards an
entry register can infer that parameter from the callee's read. Pseudocode
shows the evidence on the call line, where analyst signature editing remains
available for the declaration.

The optional `observed_result` contains the width established by the modeled
accumulator writes at each reachable callee return. It lists the contributing
write and return locations. All paths must agree on 32 or 64 bits. A caller
with a complete frame can use that width when the call supplies its return
register. This describes observed machine behavior. The source declaration
and signedness remain unknown.

The optional `scalar_arguments` records the width, ABI position, XMM register,
and use locations of supported scalar callee reads. Caller provenance can
identify an unchanged entry register, a copy from another entry register, a
memory load, or an earlier same-width call result. Conflicting definitions
produce a merged value. Unresolved clobbers and traces exceeding 128
instructions and CFG edges leave the origin unknown. The optional
`observed_scalar_result` records the width of consistent XMM0 writes when
there is no competing accumulator result. A complete wrapper can carry the
width through its own returns when all recovered return paths agree.
Pseudocode displays this evidence alongside the call.
[Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)

`win64_frame.call_functions` lists analyzed callees that have supported
outgoing edges. Match a site's `target_va` to an entry's `entry_va` to follow
the chain. An argument can pick up a wrapper's forwarded register use.
Same-width register copies can also identify a different incoming argument
register. A wrapper that returns a proven accumulator result lists the
outgoing call among its result definitions. The nested entry contains the
next call site's own register reads, stack evidence, and result sources.
Recursive edges are omitted from propagation, and missing targets leave
dependent values unknown. This pass follows direct calls and indirect calls
with a proven local target. Argument values stay local to each call site.

`win64_frame.indexed_stack_accesses` reports scalar reads and writes with
a constant index or a proven induction range in a single-entry loop.
Each entry records the instruction, address expression, access width and
kind, and the half-open byte range relative to entry RSP. The range must
fit inside the active private frame on every visit. The proof examines up
to 256 indexed stack operands per function and simulates up to 4,096
iterations per exit test. An unresolved index keeps the frame partial.
Fixed-slot reaching-store analysis treats indexed writes as opaque.

`stack_arguments` links proven reads of incoming stack bytes to the outgoing
area before the call. Win64 positions five and higher use the area above
the four register homes. The report includes the observed byte width,
callee entry-RSP offset and read locations, and caller offset relative to RSP
immediately before the call. It also gives the caller entry-RSP offset when
the byte range fits inside a known, aligned frame. [Microsoft Win64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)

A constant or computed value names a reaching store that covers those bytes.
Multiple covering stores on separate paths yield a merged value. Partial
writes, opaque stores, earlier calls on the reaching path, and expired stack
allocations leave the value unknown. Callee reads after a possible overwrite
do not identify incoming bytes. The pass reports up to 32 distinct byte
ranges per callee and examines up to 256 CFG steps and edges per read or
call-site range. It models integer IR and common move stores.

Guarded Win64 switch recovery checks the bounds branch and the instructions
that form the indirect destination. It accepts read-only file-backed tables
of up to 512 entries, with up to 2,048 entries per request. The supported
encodings are preferred VAs and signed or unsigned offsets added to a known
base. The view exposes recovered `jump_tables` alongside other disassembly
evidence. Each case contains a table-entry VA, RVA, file offset, and exact bytes.
Two-stage switches also expose a `remap` with the selector entry's VA, RVA,
file offset, bytes, and selected slot. The selector lookup must zero-extend a
byte or word. Both tables must have separate read-only, file-backed ranges,
and the highest selected target slot must be below 512. Unused target slots
inside the range are mapped but are not interpreted as code destinations.
The References panel links the dispatch instruction and case target, and the
Blocks panel shows recovered successors. Pseudocode keeps the bounds branch
whether it jumps to the default or to the dispatch setup. Case traversal uses
up to eight rounds within the same decode budgets so targets can lead to
another switch. The proof can carry a table-base constant across at most 24
instructions on a unique decoded predecessor path. Known alternate entries,
joins, calls, and unsupported operations limit this propagation. Each round
rechecks accepted tables against newly discovered edges. Conflicting evidence
rolls back the extension and leaves those indirect jumps unresolved.

A separate bounded predecessor walk can follow an image address through loop
back edges. It requires all reaching definitions to agree. It can cross a
direct call for a nonvolatile register after independently decoding the
callee's exact PE unwind range and proving that none of its reachable
instructions write any part of that register. The callee may have its own
verified jump table. Nested calls, unresolved control transfers, and
non-file-backed or writable callee ranges stop the proof.

An unsigned guard can also compare a 32-bit stack slot addressed through
RSP. The in-range edge must go straight to a load of the same dword, with
no other entry into the setup. A 32-bit load or a sign-extending load into
a 64-bit register produces the same index for these bounded values.
`stack_state` records the spill displacement, reload address, and point
where replay captures the register before the table lookup.

The C preview can render a verified table dispatch as a C `switch` on
the original register selector or a stack selector with proven private,
initialized storage. It checks every in-range selector and the read-only
table bytes, including a remap when present. The lookup can fold when the
case bodies consume none of the registers or flags written by its setup.
The original bounds check, reload, and lookup stay in the replay AST,
and the selector links to their instructions.
[Microsoft PE file format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

`indirect_targets` records single-target Win64 jumps and calls. The proof
accepts full-width copies, known zero-extending 32-bit writes, and
RIP-relative or register-based address calculations. A 64-bit address can use
a base, a scaled index, and a displacement when the required register values
are known.
The proof can follow 64-bit pointer reads through multiple read-only
file-backed slots, applying the same validation to each slot. All recovered
predecessors must agree. Known independent entries, calls,
overlapping instructions, unsupported writes, and exhausted proof budgets
stop register tracing. Pointer proofs exclude the IAT and require bounded
import metadata. Images with delay imports retain unresolved pointer targets.
Targets must start inside mapped executable bytes. The proof preserves
definition locations, pointer slot RVA and file bytes, and the original
indirect operand. This describes the image at its preferred base. [Microsoft PE file format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

The pass shares the switch traversal's eight-round limit and uses at most
128 single-target proofs with 64 predecessor steps per proof. New edges
recheck both types of proof. A conflict discards the speculative extension.
Recovered jumps contribute control-flow edges. Proven calls appear as
references and enter the call analysis. Function-scoped traversal keeps
the caller's instruction scope. The References panel links each proven
target and the instructions that defined it.

`ir::evaluate::Machine` provides a concrete model for a single function. It
accesses at most 1 MiB of caller-provided data across 64 memory regions, and
checks instruction coverage, memory permissions, return-frame identity, and
step count. The step limit is at most 100,000. A proven switch checks the computed
destination in the caller-provided model against the case for the observed
selector. A two-stage switch also checks the selector byte or word against
the recovered slot and records the slot in its trace. A single-target
indirect jump checks the actual operand against the proven destination.
Calls, unresolved
indirect jumps, unknown operations, and reads of
undefined branch flags stop evaluation with a typed error. A result includes
conditional branch and switch traces and the final machine state.

To rerun the differential test on Windows x64 with MSVC and Python installed,
run the following from `rust`.

```powershell
cargo test -p aletheia-core --test ir_msvc --offline --locked -- --ignored --nocapture
```

The tests discover MSVC with `vswhere`. Set `ALETHEIA_TEST_CL` to the full path
of your x64 `cl.exe` to select a specific version. They build the checked-in C
fixtures at `/Od` and `/O2`. The indirect-branch test builds the checked-in
assembly with `ml64.exe`. The suite compares native and modeled results.

## Explicit limits

- Desktop/CLI files: 128 MiB maximum. The in-memory constructor accepts already
  owned bytes; library callers choose their own input policy.
- The recursive-descent PE decoder supports x86 and x64. Original ARM64 PE has
  a [dedicated instruction and integer-IR route](#arm64-pe-instructions-and-integer-ir).
  The [ELF and Mach-O views](#elf-and-mach-o-load-mappings) inspect loader mappings.
- Per request: 1–10,000 instructions, with decode/work budgets enforced during
  traversal. The default GUI window requests 400 instructions.
- Mapping: at most 16 MiB of whole file-backed executable sections, selected
  section first. An oversized selected section produces an error; omitted other
  sections produce warnings. Virtual zero-fill and non-executable data are not code.
- Backward and cross-section direct targets are followed without allocating
  address-space holes. Seeds/direct calls identify function candidates, not proven
  function boundaries or an exhaustive whole-program function inventory.
- Per-function pseudocode excludes direct callees. Tail jumps and indirect
  control flow have limited interpretation. The native dataflow covers integer
  registers and flags. Memory aliasing and interprocedural type recovery remain
  roadmap work. The x86 renderer uses lightweight lowering.
- The x64 exception directory seeds the desktop function catalog with file-backed
  executable ranges. The scan is capped at 65,536 records and reports invalid
  records or directory mappings. A recorded range can cover part of a function,
  and leaf functions may have no entry. Traversal still follows decoded edges.
- The catalog also records file-backed entry points, export addresses, TLS
  callbacks, and Guard CF records. The export, TLS, and Guard CF scans examine
  up to 32,768, 4,096, and 65,536 records respectively. Forwarded exports,
  exported data, virtual zero-fill, and explicitly suppressed Guard CF records
  are omitted as code seeds. Truncated counted tables retain their file-backed
  prefix and report a warning. Each address can carry multiple discovery sources.
- Native Win64 pseudocode folds simple if/else, pre-test and post-test loops. Its
  `source_locations` are one-based source lines paired with instruction VAs.
  The desktop links those lines to instructions in the active assembly view.
- Desktop numeric addresses must fit JavaScript's exact integer range. Unsupported
  image ranges are rejected before cache insertion; out-of-range external targets
  retain exact assembly text but are omitted from numeric navigation. Core APIs
  retain `u64` precision.
- PE parsing validates declared headers/directories/section backing, accepts at
  most 96 sections, and bounds import descriptors/thunks at 4,096/100,000. Zero
  declared image/header sizes remain tolerated for existing minimal fixtures.

Python mapped-process callers use the explicit `parse_headers` API and receive
`PEHeadersInfo.headers_only == True`. This validates header/section metadata
without pretending a header-page read contains raw section bytes, imports, or
measured entropy. `parse_bytes` remains the strict complete-file API.

`DisasmView` contains `function_entries`, `references`, `diagnostics`, and
`warnings` alongside `base_rva`, `instructions`, and `blocks`. Diagnostics distinguish budget stops,
invalid instructions, and external targets. `complete` means the requested
traversal finished within its budgets; it does not prove all code was discovered.

The References view enumerates outgoing near direct calls and jumps plus
statically addressed memory operands from the current traversal. Direct code
links use file-backed executable targets. For data, the engine checks the
normal PE import address table, then looks for bounded, terminated ASCII or
ASCII-range UTF-16LE text in data sections. Other file-backed operands show up to
16 bytes. Register-relative addresses and FS/GS-based addresses remain dynamic.
An import label identifies the IAT slot and symbol, while the loaded address
depends on the runtime process.

Assembly, Blocks, CFG, and Decompile share the selected instruction address.
Blocks and CFG highlight the block containing that address. The graph draws
observed edges between blocks on its current page and links known successors on
other pages. A successor outside the analyzed traversal is shown with its
address. Selecting a block or successor selects its first instruction.

Hex browses the original PE's immutable snapshot in 128-byte windows. Enter
a decimal or `0x` file offset, open a section or triage finding, or select an
instruction to highlight its mapped bytes. Selecting a byte in a uniquely
mapped decoded instruction focuses that instruction. The view shows an RVA
where the file offset has a unique mapping, and can find the string containing
it among reported triage findings. Virtual zero-fill has no file bytes. Headers
and overlays are browsable, and ambiguous mappings retain file-offset navigation.

**Go to** (`Ctrl+G`) takes a virtual address or an exact function name. It
matches analyst names, generated `func_<rva>` labels, and loaded library or
public PDB aliases. If a name matches multiple addresses, select the intended
one from the results. Values accept decimal or `0x` notation. Use `rva:` for
a PE-relative address or `file:` for a raw offset. A mapped non-executable
address opens Hex. An executable address already decoded in the current view
focuses that instruction. Another executable address starts a traversal there.

In **References**, **Instruction** shows outgoing references from the selected
address and incoming code references to it. Select a mapped pseudocode line
while References is open to inspect that instruction. **Function** lists
outgoing references from the current traversal and incoming references to its
entry. Resolved imports and strings can be expanded in either scope.

Incoming references use the current traversal, up to 128 recent traversals
with a total of 16,384 retained code edges, and direct calls from the function
catalog, including calls restored from a matched project. Selecting an incoming
source opens its observed traversal and focuses the source instruction. The
in-memory reference history resets with each newly analyzed sample.

**Back** (`Alt+Left`) and **Forward** (`Alt+Right`) revisit code and hex
locations within the current analysis. A new jump from an earlier location
discards its forward history. The trail keeps up to 128 locations and resets
when the sample is opened or analyzed again.

**Bookmark** (`Ctrl+Shift+B`) toggles a project bookmark for the selected
instruction or the selected byte in Hex. Open **Bookmarks** to revisit or
remove a location. Bookmark edits participate in the project's undo and redo
history and become durable when the project is saved.

**Commands** (`Ctrl+K`) opens a searchable palette. Use the arrow keys and
Enter to run the highlighted command. Choose **Configure navigation shortcuts**
to change or disable a binding, or reset the defaults. Navigation shortcuts
are stored in the workbench preferences and apply across projects.

## Native desktop projects

The desktop writes version 1 `.aletheia` JSON projects. Each records the
absolute sample path, the SHA-256 of the immutable analysis snapshot, function
annotations keyed by RVA, observed direct calls, function visits with their
partial status, and bookmarks. Projects reference the sample file on disk.
Reopening rebuilds the static catalog from the hash-checked image and merges the
saved observations.
Open and reanalysis check the hash before admitting a fresh snapshot to the
desktop cache. The file picker can relink the same bytes from another local
path. The new path becomes durable on the next successful project save.

Saves require the native file picker and support creating a project or replacing
a valid project for the same sample hash. The desktop flushes a temporary file
in the destination directory before publishing it. New projects use the same
no-replace publication operation as reports, using a move on Windows and a
hard link on other platforms. Projects are limited to
3 MiB, 4,096 named functions, 256 comments of up to 1,024 UTF-8 bytes each,
256 user signatures, 8,192 call references, 4,096 function visits, and 128
bookmarks. When saving, the desktop reports calls or visits beyond their limits. The active
desktop project keeps up to 100 annotation
edits in undo history. Reopening starts a new history from the saved annotations.

User signatures describe the return type and up to 16 named parameters. They
support fixed-width integers, `bool`, `char`, `size_t`, `uintptr_t`, `float`,
`double`, and up to two pointer levels. `void` is valid as a return type and
`void*` is valid for parameters. The signature annotates the declaration.
Instruction lowering continues to show observed register and memory operations.

Saved call records use RVAs for the call instruction, target, and function
traversal that discovered it. The loader checks executable file backing and
decodes each saved call from the matching sample to verify its target. Version 1
files created before call references were added still open.

Code bookmarks store the traversal entry RVA and, when distinct, the selected
instruction RVA. Hex bookmarks store a raw file offset, which can point into
headers or an overlay. The loader checks both kinds against the hash-verified
sample before reopening the project. Projects without a bookmark field open
with an empty list.

Rust consumers can parse the same schema with
`aletheia_core::project::Project::from_file(File)` or `Project::from_bytes`.
Both check the file size, schema, and saved fields. The caller supplies an
explicit `AnalysisSnapshot` to `Project::bind` to verify its SHA-256 and check
the saved addresses and offsets. A relocated sample binds if its bytes are
identical. The core treats saved paths as metadata. The desktop authorizes and
reopens files through its Windows broker, checks saved paths against its
Windows path policy, and validates addresses through the restricted worker.

### Comparing saved projects

With a saved project active, use **File → Compare Projects** to open a second
`.aletheia` project. The workbench keeps the active project in place and
opens the second sample against its saved SHA-256. Both sample identities
are visible, and both snapshots must fit together in the shared cache.

For identical sample hashes, the workbench matches discovered candidates at
the same RVA. Across different hashes, it pairs candidates by an exact saved
name or executable PE export. Each identity must be unique on both sides and
the usable identities must agree on the pair. Function names from unsaved
edits are kept in the active project. Unmatched rows reflect the discovered
catalogs, which can be partial. **Compare addresses** lets you choose a pair
manually.

Open a match to compare rendered pseudocode. Linked lines display the
instruction address, decoded instruction, and bytes for their own snapshot.
The view reports incomplete analysis and caps the text diff at 1,200 lines
per side.

**Find similar functions** builds a fingerprint index from the unmatched
functions in each Windows x64 project. Each scan considers up to 64 candidates
per project in RVA order, 256 instructions per traversal, and 512 CFG edges.
The view reports coverage and skipped addresses. Functions with unresolved
control flow, invalid instructions, or unsupported IR effects are skipped.

IR fingerprints use modeled integer and memory effects, ignoring padding NOPs
and resolved code and absolute memory addresses. Scalar immediates, operand
widths, register roles, and stack-relative offsets remain in the fingerprint.
CFG fingerprints number blocks from entry in successor order and retain edge
shape. The score weights overlap of normalized operation features at 70% and
graph features at 30%. Suggestions need at least 80% similarity and a five-point
lead in both catalogs. Equal full fingerprints score 100%. These measurements
describe the modeled code and graph within the indexed subset.

Each suggestion can open the function diff. When the comparison project has a
saved name and the base function has no analyst name, **Apply name** edits
the base project. The usual undo and save controls are available on return.

### Finding occurrences in saved projects

Select a function in a Windows x64 PE and choose **File → Find Function in
Saved Projects**. Use **Add saved project** to index another project's
discovered function candidates against its saved sample hash. A referenced
sample outside the current file grants uses the usual approval prompt.

The collection stays in memory while the workbench is open. It holds up to
eight projects. Each index considers the first 512 discovered candidates in
RVA order, using the same per-function bounds as the comparison screen.
The results show each sample's SHA-256, indexed and skipped counts, and
discovery warnings. Use **Refresh index** after changing a saved project.

Results show each match's address and the weighted IR and CFG evidence.
Matches at 80% or above are listed. A saved name is offered on the best
result in a project when it leads the next result by at least five points.
Applying a name uses the workbench's normal annotation and undo controls.
**Open project at function** checks that the sample hash still matches the
indexed snapshot before navigating to the result's address.

Desktop assembly and pseudocode share the same bounded traversal for a selected
function. The Callers tab opens the recorded traversal at an observed near
direct call and highlights the matching assembly row and pseudocode line. The
list grows as functions are inspected and can miss call sites in unanalyzed
code. A traversal entry describes the analysis context, which can include
branches outside the original function.

## Python project integrity

Schema 1 remains compatible and adds an optional `errors` map. Saves serialize
first, flush/fsync a same-directory temporary file, then atomically replace the
destination. Failed serialization/publication leaves the previous project intact.
Metadata loading validates schema/record types and bounds JSON at 64 MiB.
Duplicate function/annotation identities and inconsistent function ranges are
rejected; omitted legacy sizes are derived from the range. Saved unpack dump
length references survive load/resave even though raw dump bytes are not embedded.

The stored SHA-256 identifies the analyzed bytes and is not replaced merely
because a file at the same path changed. Refresh rejects mismatched identities.
Identity reads require regular files and are bounded at 128 MiB. A known identity
whose file cannot be checked within that policy has a deferred status, not a
false match; an unknown recorded identity does not trigger unnecessary disk I/O.
The Python pipeline still has path-based analyzer stages: beginning/end hash
checks detect a persistent change, not a transient change-and-restore between
stages. Native snapshots avoid that ambiguity for desktop static views.

## Verification

```powershell
# Repository root; requires installed locked tooling/dependencies
python tools/verify_workbench.py --offline-python

# Full existing Windows integration/network-enabled Python suite, separately
python -m pytest -q
```

The runner records exact command arguments, working directories, stdout, stderr,
exit statuses, and elapsed times in a local JSON evidence file. It installs no
dependencies and performs no publishing. Cross-language Rust tests require
Python >=3.12; set `ALETHEIA_PYTHON` when its interpreter is not on PATH. Frontend
tests use Node's built-in runner and TypeScript stripping, with no new test dependency.

Validation includes shared generated PE/verdict fixtures, truncation boundaries,
decoder budgets/CFG semantics, immutable cache identity/eviction, worker cleanup,
out-of-order UI request completion, and atomic project persistence failures.
On Windows, run `cargo test -p aletheia-app --test static_worker --locked` from
`rust` to exercise the launched worker. To qualify a specific release or
installed executable, set `ALETHEIA_TEST_WORKER_EXE` to its absolute path before
running that test. It opens only synthetic sample bytes and runs the desktop
binary in worker mode.
Helper/backend tests and production builds are not a substitute for interactive
desktop end-to-end validation.
