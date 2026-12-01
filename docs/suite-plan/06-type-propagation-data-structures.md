# T06 — Type Propagation & Data-Structure Recovery

## 1. Outcome

An analyst opens a stripped Windows x64 PE and reads pseudocode in which parameters, locals, and
globals carry C types (`const wchar_t *`, `SECURITY_ATTRIBUTES *`, `struct conn_14000a1c0 *`) and
fields have names (`ctx->buffer_len`), not `arg1_view->field_10`. A structure several functions touch
is recovered once. Every member links to its accessing instructions, every type names its source, and
conflicts stay visible. Analyst types propagate, persist, import from PDB, DWARF, and C headers, and
export as shareable libraries (Ghidra `.gdt` equivalent). C++ classes show vtables and virtual calls
by slot. Go, Rust, and Delphi get types from runtime metadata, Mach-O from Objective-C and Swift
metadata later, and code only `ir2` lifts (x86-32, AArch64, ELF, Mach-O, x87, and instruction classes
added after the v1 freeze) through one adapter. A recovered type can be applied to dumped or live memory
to decode an object, and observed values confirm or refute inferred types.

**Definition of done**

- A layered, versioned `types::TypeStore` holds builtin, Win32-metadata, runtime, PDB, DWARF, header,
  shared, project, and inferred libraries, with deterministic lookup and reported shadowing. Libraries
  travel as the `types` kind of T11's `aletheia-exchange` bundles (M16).
- Intra- and interprocedural inference produces a `TypeReport` with evidence per decision, explicit
  conflicts, and `partial` plus diagnostics on any budget or missing edge. Facts come through one
  `FactSource` boundary with a v1 and an `ir2` adapter (per master plan C1).
- `frame::aggregate` layouts and `debug_types::Report::corroborate` keep their JSON on every existing
  fixture. Only C++ layouts that are `complete: false` solely because of an unhandled leaf
  (`LF_VFUNCTAB`, `LF_NESTTYPE`) become complete in M8, noted in `CHANGELOG.md`.
- Analyst types and applications persist as `Ext` kinds in T11's schema-2 journal; T06 defines no
  schema of its own (per master plan C13, D11). Schema-1 projects still open.
- T04's renderer uses the report for declarations, access paths, subscripts, signed operators, and
  casts. With inference off, current output is reproduced byte for byte.
- `score/t06_types.rs` grades inference against T17 truth (T17's own PDB reader, never `debug_types`)
  and publishes exact, compatible, unknown, and wrong counts beside Ghidra's (per master plan D23, C29).
- A type, whether recovered, declared, or analyst-applied, can be applied to memory at an address in a
  dump, a recorded trace, or a live target through a bounded `MemorySource`: fields decode, pointers
  follow within limits, and unreadable ranges are reported. Observed values confirm or refute inferred
  types as recorded evidence (M17), which is the engine behind T15's live structure viewer.
- Every new parser (PDB catalog, DWARF, headers, runtime metadata, library JSON, `type.*` values) has a
  mutation test on `test-support/mutations.rs::byte_mutations`, plus a `rust/fuzz` target once T17-M6
  exists. `docs/limits.md` replaces "Type recovery remains roadmap work" with measured statements.

## 2. Current state

**Verified by reading** (paths under `rust/aletheia-core/src` unless stated)

- *IR*, `ir.rs` (Codex is editing it; `SCHEMA_VERSION` is 1). `Width` W8–W64; `Address{width:
  AddressWidth, base, index, scale, displacement}` with IP-relative addresses resolved to a constant;
  `Extend::{None, Zero, Sign}`, `SignedDivide`, `UnsignedDivide`, `SignExtendDividend`,
  `WideMultiply{signed}`, a truncated signed `Multiply`, immediate-count `Shift::{Left, RightLogical,
  RightArithmetic}`, `ConditionalMove`, `SetCondition`, and signed and unsigned `Condition`s. The float
  and vector side is much wider than when this spec was first written: `ScalarMove`, `ScalarArithmetic`,
  `ScalarSqrt`, `ScalarCompare`, `ConvertScalar`, `SignedToScalar`, `ScalarToSigned{truncate}`,
  `UnsignedToScalar`, `ScalarToUnsigned`, `BitsToXmm`/`XmmToBits`, `AvxScalarArithmetic`,
  `AvxPackedArithmetic{VectorWidth::{W128, W256}, element_width}`, `FusedMultiplyAdd`,
  `FloatMaskCompare`, `PackedConvert`, `EstimateFloat`, the half-precision set (`WidenF16`, `NarrowF16`,
  `IntegerToHalf`, `HalfToInteger`, `PackedHalfInteger`), `EvexPackedUnsigned` with `VectorMask`,
  `MoveMask`, and `LoadXmm`/`StoreXmm`/`LoadVector`/`StoreVector` with width and alignment. I found no
  variant for x87, `rep` string operations, or packed integer arithmetic; `lift_function` turns any
  instruction `lift_decoded` returns `None` for into `Operation::Unknown{mnemonic, direct_target}`.
  `location`, `scalar_location`, and `packed_location` in `ir/win64.rs` refuse FS/GS-segment memory
  operands, so those instructions also lift as `Unknown`. Under C1, further new classes go only to `ir2`
  after T13-M3.
- *SSA*, `ir/flow.rs`: `Ssa` (built by `Ssa::build` or `build_with_opaque_calls`),
  `Definition::{Entry, Write(idx), Phi(idx)}`, and `Layout` are `pub(crate)`, over 16 GPRs plus one flags
  column (`COUNT` = 17), keyed by instruction index. Every join gets `Phi(join)` for every column; phi
  operands come from each predecessor's `register_after`. XMM and memory are not versioned.
- *Frame*, `ir/frame.rs::recover` (`pub(crate)`) → `frame::Analysis`: `arguments` (positions 1–4,
  `IncomingBits`), `scalar_arguments`, `scalar_result`, `call_sites`, `call_functions`,
  `duplicated_scalar_arguments`, `argument_layouts`, `pointer_layouts`, `indexed_arguments`,
  `stack_layouts`, `stack_slots` (`StackSlot` with `region: StackRegion` and `StackAccess` list),
  `unwind: UnwindReport`, `partial`. The private `ir/frame/aggregate.rs` tracks an `Origin{object,
  offset, index}` (≤ 3 pointer loads, ≤ 8 tracked spills) and re-exports `ArgumentLayout`,
  `PointerLayout{path: Vec<PointerLoad>}`, `StackLayout{entry_offset, base}`, `IndexedArgument{
  pointer_path, offset, stride: u8, element_width, accesses: Vec<IndexedAccess>}` (no element count), and
  `LayoutRegion` with `RegionEvidence::{Field, Unobserved, Overlap}` within `MAX_LAYOUT_BYTES` = 4,096;
  layouts drop when `follow` sees `missing_edge` or `budget_exhausted`. `AnalysisSnapshot::analyze_ir`
  returns `NativeIrAnalysis{ir, frame}`.
- *Calls*, `ir/calls.rs`: `CallSite{source, target_va, target_rva, arguments[], scalar_arguments,
  stack_arguments: Vec<StackArgument>, observed_result, observed_scalar_result}`. Each `Argument` has a
  `ValueOrigin` (`Forwarded`, `ForwardedRegister`, `Constant`, `Computed`, `Merged`, `Unknown`),
  `callee_uses`, and `minimum_object_size`, the only cross-function structure hint. `CallFunction` lists a
  callee's own sites. `ir/calls/graph.rs::Graph` is built per request (`MAX_SITES` 128, `MAX_CALLEES` 16,
  `CALLEE_INSTRUCTIONS` 160) and `summarize` drops recursive edges with a warning.
- *Rendering*, `decompile/native.rs`: `signature` prints `struct argN_layout *`, `uint{bits}_t`,
  `float`/`double` (`scalar_type`), or `unknown_t`; `typed_memory_operands` maps VAs to
  `MemoryType::{Field, BasedField, Element}` from `argument_layouts`, `pointer_layouts`, `stack_layouts`,
  and `indexed_arguments`.
- *PDB*, `debug_types.rs` and `debug_types/{tpi,publics,lines}.rs`, on `pdb` 0.8.0, with TPI parsed
  by hand (`tpi::Types`). `debug_types::read` (`pub(crate)`, x64 only) matches RSDS GUID and age via
  the private `open_matched` and reads only the selected procedure into `Report{procedure, arguments,
  enumerations, source_lines}`; `Layout` covers fields, direct non-virtual bases, bitfields, arrays,
  and embedded records (≤ 6 levels). `Types::members` discards `LF_ONEMETHOD` vtable offsets and ends
  with `complete = false` at `LF_VFUNCTAB`/`LF_NESTTYPE`, so polymorphic classes are incomplete.
  `Report::corroborate` (called by `cli/report.rs` `--pdb` and the desktop) links accesses only for
  complete, by-pointer, non-union layouts. `publics.rs::read` walks `pdb.global_symbols()` but keeps
  only `S_PUB32`; nothing reads `S_GDATA32`, `S_LDATA32`, `S_REGREL32`, or `S_LOCAL`, and nothing in
  `decompile/` or `ir/` reads `debug_types`.
- *Win32 API*, `win32_api.rs`: `Prototype.parameters[]` is `{name, ty: String, enum_key}`; 18,319
  import keys and 1,072 associated enums from metadata 71.0.45-preview. `tools/win32_metadata/Program.cs`
  has only `ReadEnums` and `ReadImports`; `GetPointerType` drops the qualified key, so
  `"SECURITY_ATTRIBUTES*"` is an unqualified string. No struct, union, typedef, or COM layouts ship.
- *RTTI*, `pe/metadata/msvc_rtti.rs` → `pe::metadata::Report.msvc_rtti`: `VirtualTable{rva,
  object_offset, bases, slots ≤128}`, ≤ 256 tables, relocation-backed, no sizes or fields, not linked to the IR.
- *Runtime metadata*. `pe/metadata/go_symbols.rs` parses `pclntab` (`GoPclnLayout::{Go116, Go118,
  Go120}`) and validates the `moduledata` prefix (`validate_module`), but `GoSymbols` keeps only
  `module_data: Option<Span>`; types, `typelinks`, and `itablinks` are unread.
  `go_build_info.rs::GoBuildInfo.version` gives the Go version. `symbols.rs::demangle` handles Rust v0
  and legacy names via `rustc-demangle` 0.1.28. Nothing reads Delphi VMTs or RTTI (T05-M11 plans the
  locator). `image/macho.rs` and `image::Image` model segments and `LC_MAIN` only, no `__objc_*` or `__swift5_*`.
- *Project*, `project.rs`: schema 1, 3 MiB, `deny_unknown_fields`. `FunctionSignature` types pass
  `is_signature_type` (14 scalar names plus `void`, ≤ two `*`). No type definitions.
- *Fixtures*. `tests/ir_msvc.rs` builds with `msvc_x64_cl`, `/Zl /NODEFAULTLIB /NOENTRY`, no SDK
  includes; seven `ir_pdb_*` fixtures, none with a virtual function (`ir_pdb_inheritance.cpp` has a
  virtual base only). `tests/ir_evex_unsigned.rs` and `tests/ir_fp16_integer.rs` assemble the `.asm` and
  `.s` float fixtures. `rust/test-support` holds only `mutations.rs`; `tests/cli.rs` covers the CLI.
- *Other*. `ReferenceDetail` has `String{encoding, text}`, `Import`, and `IndirectTarget{pointer_slots}`.
  `demangler` 0.2.0 is built with only `cpp-msvc`; its AST exposes `ParameterList` and typed nodes, and
  its source also has `swift`, `objc`, and `delphi` modules behind features. No DWARF reader; `object`
  0.39.1 has `read_core`, `elf`, `macho`. Python `decompile.py::recover_types` guesses per SSA name with
  no propagation (it counts `IMUL` as signed, which T06 does not copy).

**Not verified**: whether T13's `ir2` will lift FS/GS accesses (PEB and TEB typing needs them); whether `parse_msvc` fills `return_type`; how Win32 metadata encodes inline arrays,
bitfields, and anonymous unions; the size of a full Win32 catalog; whether the `ir_msvc.rs` tests pass;
rustc's CodeView encoding of enums; Go descriptor offsets per release; Delphi VMT and RTTI offsets per
compiler version; whether `demangler`'s Swift module accepts symbolic references in reflection strings.

## 3. Gap to best-in-class

These comparisons reflect publicly documented features and were not re-checked for this plan.

| Capability | Ghidra | IDA Pro / Hex-Rays | Binary Ninja | Aletheia today |
|---|---|---|---|---|
| Prebuilt and shareable type libraries | `.gdt` archives (Windows, libc) | `.til` for many SDKs and DDKs | Type libraries and archives | Win32 prototypes as strings, enums only; no sharing |
| Local inference | Type propagation over p-code | lvar propagation from prototypes | Inference on MLIL/HLIL SSA | Widths, XMM float/double; struct views per argument |
| Struct from accesses | Auto Create/Fill Structure | Create struct from variable | Create structure from accesses | Evidence layouts, per function, no names |
| Cross-function struct merging | Mostly manual | Third-party (HexRaysPyTools) | Partial, mostly manual | `minimum_object_size` hint only |
| PDB / DWARF import | Both | Both, via plugins | Both | Selected procedure's compound args; no DWARF |
| C header import | C parser | Header parser / IDAClang | Clang-based import | None |
| C++ classes / vtables | RTTI analyzer; OOAnalyzer plugin | ClassInformer (third-party) | RTTI support | RTTI report, not linked to code |
| Runtime metadata (Go, Rust, Delphi, ObjC, Swift) | Go type data, Objective-C analyzers, Swift demangling | Go and Objective-C support; Delphi via third-party IDR | Objective-C workflow; Go and Rust mostly via plugins | Go `pclntab` names only |
| Apply a type to live or dumped memory | Data types in the debugger memory view | Structure overlay in the hex and debugger views | Types applied in the hex and data views | None |
| Why a type was chosen | Not shown | Not shown | Not shown | Evidence for layouts and PDB links |

**Where Aletheia can be clearly better.** Per-decision evidence and sources; bounded, deterministic
cross-function merging; accuracy measured against T17 truth; visible partiality on budgets, missing
edges, and unknown toolchain versions; open formats (library JSON, C headers, bundle exchange).

**Where Aletheia is far behind.** Breadth of prebuilt libraries (DDK, CRT internals, COM, libc);
header-parser maturity; x87, x86-32, and ARM64 typing (M11, after T13-M3..M6; v1 float and vector
typing comes with P3); applying types to live memory (M17); whole-program
scale (one function plus 16 callees today); Mach-O metadata (M15); a type editor UI (T15-M8).

## 4. Design

**Principles.** Declared and observed evidence are kept apart. Declared types anchor equivalence
classes; observations corroborate or conflict with them, generalizing the private
`debug_types::Layout::corroborate_fixed`. Precedence follows the shared tiers (per master plan C16):
**User** (analyst definitions, and header or library types the analyst applied) > **Imported**
(identity-matched PDB or DWARF, then Win32 metadata and T08 native-API prototypes, then runtime
metadata: MSVC RTTI, Go, Delphi, Objective-C, Swift) > **Signature** (T05 library prototypes) >
**Analysis** (inference) > **Default** (`Unknown{bytes}`). A lower source never overwrites a higher
one; each subject keeps up to four rejected alternatives with their sources (C16); a disagreement
becomes a diagnostic plus a rendered cast. Precision before recall: weak evidence stays `Unknown{bytes}`.

```
 declared: types::{win32, dwarf, cdecl, runtime, macho}, debug_types::catalog, shared libraries,
           journal type.* kinds                              -> types::TypeStore
 observed: FactSource (v1 adapter; ir2 adapter, M11), frame::Analysis, CallSite, T02 ResolutionSet,
           T08 native_api, msvc_rtti   -> ir::types::{facts, solve, interproc} (resolving via store)
 output:   TypeReport -> T04, T09, T10, T12, T14, T15, T18, T20; types::print for C declarations
```

**Type model**, `types.rs` and `types/{model,layout,print,library}.rs` (shape per master plan C17):

- `TypeRef{library: LibraryId(u16), id: TypeId(u32)}` (T04-P1 ships a placeholder of the same shape)
  indexes an arena of `NamedType{name: Option<String>, kind, origin}`. `TypeKind`: `Void`,
  `Bool{bytes}`, `Int{bytes, sign: Unknown|Signed|Unsigned}`, `Char{unit: Ansi|Utf16}`, `Float{bytes}`,
  `Pointer{target, bytes}`, `Array{element, count: Option<u64>}`, `Record`, `Enum{underlying, values}`,
  `Function`, `Typedef{target}`, `Opaque{bytes: Option<u64>}`, `Unknown{bytes}`. Packed SIMD values are
  `Array{Float|Int, lanes}`; there is no vector kind.
- `Record{kind: Struct|Class|Union, byte_size: Option<u64>, packing, members: Vec<Member{name, offset,
  ty, bitfield}>, bases: Vec<Base{ty, offset, virtual}>, vtable: Option<VtableShape>, complete}`.
  `FunctionType{ret, params, convention, variadic, noreturn}` stores T07's `ConventionId` (a local
  `Convention` with the same serialized names until T07-M5); T07's `abi::assign` maps it to storage.
- `Origin`: `Builtin`, `Win32{qualified_name, token}`, `Pdb{guid, age, type_index}`, `Dwarf{die}`,
  `Header{sha256, line}`, `Analyst{op_id}`, `Rtti{locator_rva}`, `Runtime{scheme: Go|Rust|Delphi|ObjC|
  Swift, rva}`, `Library{name, version, digest}`, `Inferred{function_rva, first_va}`. All ship in P1.
- `layout.rs` lays out offset-less declarations with MSVC x86/x64 rules, `#pragma pack`, and bitfield
  units, and checks declared offsets. `print.rs` emits C, renaming non-identifiers `type_<hash>`.
  `TypeStore` looks names up through project > pdb > dwarf > shared > headers > win32 > runtime >
  builtin, returns the first match plus the shadowed list, and resolves Win32 prototype strings by
  display name plus architecture (an ambiguous name stays a string with `Ambiguous`).

**Fact generation**, `ir/types.rs` and `ir/types/facts.rs`. Rules read the IR through the `FactSource`
trait. P3 implements it over v1 `ir::Function` and `flow::Ssa`; M11 adds the `ir2` adapter after the v1
freeze at T13-M3 (per master plan C1), and instruction classes added after that freeze reach T06 only
through it. Subjects (a register definition, `StackSlot{entry_offset}`, `Global{rva}`, `Return`, or a
derived `Field{class, offset}`) are keyed by T04's `VarAnchor`, anchored to original instruction RVAs
(T06's `VarKey` is that type, per master plan C18), so a variable keeps its key across both adapters.

| Rule | Fact |
|---|---|
| `Move` register to register, same width, `Extend::None` / narrower destination | equality / truncation (width only) |
| `Extend::Sign` / `Extend::Zero` | signed / weak unsigned evidence on the source |
| `Phi(join)` | equality with each predecessor's `register_after` definition |
| `Location::Memory` | base is a pointer with a `Field(disp, width, kind)`; index is an integer with `ArrayIndex(scale)` |
| `Address` (LEA) on a pointer / on the stack | interior pointer / stack object at that entry offset, fields from its `StackLayout` or anchored `stack_slots` |
| `Update Add/Subtract` with a pointer operand | pointer arithmetic, same pointee class |
| `Compare` reaching `Branch`, `SetCondition`, or `ConditionalMove` (via `Ssa::flags`) | signed (`Less`…) or unsigned (`Below`…), ignored for pointers |
| `SignedDivide`/`UnsignedDivide`, `RightArithmetic`/`RightLogical`, `WideMultiply{signed}` | signed / unsigned |
| `ScalarMove`/`ScalarArithmetic`/`ScalarCompare` with memory; `scalar_arguments`, `scalar_result` | `Float{4}` or `Float{8}` field, slot, parameter, or return |
| `SignedToScalar`, `UnsignedToScalar`, `ScalarToSigned`, `ScalarToUnsigned`, `ConvertScalar`, `PackedConvert` (v1 variants today) | integer source sign and `Float{4}`/`Float{8}` result; float-to-float for `ConvertScalar` |
| `LoadVector`/`StoreVector`, `AvxPackedArithmetic`, `FusedMultiplyAdd`, `FloatMaskCompare` on memory | `Array{Float{4 or 8}, lanes}` at that byte width, from `element_width` and `VectorWidth` (v1 adapter) |
| `ir2` only (M11): x87, x86-32, AArch64, FS/GS accesses (PEB, TEB), any class added after T13-M3 | `Float{8}` or `Float{10}`; the same rules through the adapter |
| Import calls | prototype types via T02's `ResolutionSet::by_slot` and `catalog::prototype`, falling back to `pe::resolve_import_slots` plus `win32_api::prototype` until T02-M1 (per master plan C22); a resolution graded below `Proved` gives Analysis-tier evidence, not an anchor |
| Native-API calls (`Nt*`, `Zw*`) | T08's `native_api` table (per master plan C23) |
| Local calls / returns | `CallSite` `ValueOrigin` links / the reaching `rax` definition, width from `ObservedResult` |

`Multiply` (truncated `imul`) gives no sign evidence. Layout facts are converted field by field from
`frame::Analysis`, so `Unobserved` and `Overlap` survive. `Evidence` is `Op{source, rule}`,
`Access(FieldAccess)`, `Import{call, symbol, token}`, `Pdb{type_index}`, `Rtti{locator}`,
`Runtime{scheme, rva}`, `CallSite{site, callee_rva}`, or `Analyst`, capped at 32 per class plus a count.

**Solver**, `ir/types/solve.rs`. A union-find over type variables; each class holds a
`Sketch{scalar, pointee: Option<Class>, fields: BTreeMap<u32, FieldSlot>, array: Option<(stride,
Class)>, anchor: Option<(TypeRef, Origin)>}`. The scalar lattice is class (int, pointer, bool, code,
float) × width set × signedness; `Signed` meeting `Unsigned` is `Conflict`, rendered unsigned with a
diagnostic. Merging unifies pointees through a bounded worklist; equal offset and width merge evidence,
and overlapping widths become a union candidate. Classes anchored to incompatible types never merge:
the edge becomes a recorded cast. An unanchored class adopts the anchor and its fields are
corroborated against declared members. Output is deterministic (BTreeMap order, classes numbered by
first evidence VA); synthesized records are `struct_<fn_rva>_<first_va>`, stable across reanalysis.

**Interprocedural**, `ir/types/interproc.rs`. Pass 1 runs bottom-up over call-graph SCCs (T13's graph,
or the per-request `Graph` until then), giving each function a `FunctionTypeSummary{entry_rva, params:
Vec<SketchTree>, ret, partial}` (pointee depth ≤ 3), instantiated fresh per call site so `memcpy` and
allocator wrappers do not collapse unrelated structs. Recursive SCCs iterate three times, then widen
with a diagnostic. Pass 2 runs top-down and only suggests ("3 of 3 callers pass `SECURITY_ATTRIBUTES
*`"), applied on analyst acceptance or a proven single caller. Refined parameter types go back to T07
through `AbiOracle` for one bounded round (per master plan C20). Program-wide, the pass is a T13
`auto::Pass` and stores summaries as T06-encoded `type(id)` blobs in T13's database (per master plan C15).

**Globals.** A `Global{rva}` comes from an `Address` with no base or index; displacements inside one
data item (bounded by symbols, exports, and references) form a record. `ReferenceDetail::String` gives
`char[]`/`wchar_t[]`; `IndirectTarget.pointer_slots` gives function-pointer arrays. Program-wide
aggregation needs T13.

**C++.** Each `msvc_rtti::VirtualTable` gives a `Class` named by its demangled `TypeName`, with
non-virtual bases at `member_displacement` and a `VtableShape{rva, object_offset, slots}`. A store of
the vtable address into `[this + object_offset]` marks a constructor or destructor and anchors `this`.
A `Call{Indirect{Memory{base: r, disp: 8k}}}` with `r` loaded from that slot is a `VirtualCall{class,
slot: k, candidates}`, exact only when one known vtable supplies slot k. With a PDB, `tpi.rs` gains
`LF_VFUNCTAB`/`LF_NESTTYPE` and keeps the `LF_ONEMETHOD` vtable offset. COM interfaces from Win32
metadata type objects from `CoCreateInstance`/`QueryInterface` when the IID is proven (T05-M9).

**Runtime metadata (M12–M14).** Each reader is static, bounded, pointer- or relocation-validated, and
keyed to a toolchain version, and emits a `TypeLibrary` with `Origin::Runtime`. Offsets for each
supported version come from that toolchain's published runtime source and are checked by fixtures,
never written from memory; an unknown version gives `UnsupportedRuntimeVersion`.
- *Go (M12).* From `GoSymbols.module_data`, read the type range, `typelinks`, and `itablinks`, and walk
  descriptors (kind, size, alignment, name; struct fields and offsets, interface methods, pointer,
  slice, array, map, channel, and function data). Uncommon method tables link methods to function RVAs
  with their types; itabs map interface plus concrete type to method slots. `string`, slices, `iface`,
  and `eface` are builtin records. A call through `itab.fun[k]` is a `VirtualCall` over all itabs of
  that interface (M8's machinery); parameter storage comes from T07-M12's Go ABIInternal; the layout is
  selected by `GoBuildInfo.version` and `GoPclnLayout`. Windows amd64 first; other targets after M11.
- *Rust (M13).* With an identity-matched rustc PDB, M4's catalog imports records and enums, and enum
  encodings (`Option`, `Result`, user enums) become tagged unions with discriminant and niche. Without
  a PDB, trait-object vtables (relocation-backed drop glue or null, size, a power-of-two alignment
  dividing it, then method pointers) give a `VtableShape`; `&dyn Trait` is a {data, vtable} pair, and a
  call through its vtable word is a trait `VirtualCall` by slot; a demangled `drop_in_place::<T>` names
  `T`. Niche types such as `Option<&T>` are only suggested, when a pointer is null-tested before every
  dereference. These are rustc implementation details: per version, from fixtures, heuristic without a PDB.
- *Delphi (M14).* On T05-M11's validated VMTs: instance size gives `byte_size`, the parent a base at
  offset 0, the published field table and extended RTTI named members, `TypeInfo` enums, sets, records,
  and dynamic arrays, and virtual slots a `VtableShape` for calls through `Self`. `UnicodeString`,
  `AnsiString`, `WideString`, and `ShortString` are builtins with their length-and-refcount header at
  negative offsets. x64 first; 32-bit Delphi (`register` convention) after T07-M9 and M11.

**Mach-O metadata (M15, later).** *Objective-C*: the `__objc_*` class, category, protocol, selector,
class-ref, and super-ref lists, with pointers resolved through T13-M8's binds, rebases, and chained
fixups, give classes (instance size, ivars with offsets and type encodings), methods (including
relative method lists) as `FunctionType`s with `self` and `_cmd`, protocols, and categories. For
`objc_msgSend`, `objc_msgSendSuper2`, and `objc_msgSend$<selector>` stubs, the selector (`x1` selref
load or stub name) and the receiver's type select the method: unique gives a typed call, several give
candidates; T04 renders it. *Swift*: the `__swift5_*` type, field, reflection-string, protocol,
conformance, and associated-type sections give nominal types, fields, protocols, and conformances.
Offsets come only from static field-offset vectors; other members stay in an `IncompleteDeclaration`
diagnostic. Mangled names go through `demangler`'s `swift` feature after T06 resolves symbolic references.

**Imports.**
- *PDB.* `debug_types/catalog.rs` enumerates every UDT and enum record (forward references resolved by
  unique name), every procedure type with all parameters, and `S_GDATA32`/`S_LDATA32` globals, reusing
  `tpi::Types`, `open_matched`, and the global-symbol walk in `publics.rs`. T07's PDB `AbiOracle`
  source reuses the procedure types. Locals (`S_REGREL32`, `S_LOCAL` + def-ranges) come later.
- *Win32.* The generator emits `data/win32/types.tsv`: structs, unions, native typedefs, delegates,
  and later COM interfaces, keyed by qualified name, with packing, size, offsets, architecture flags,
  and a display-name index that marks ambiguous names.
- *DWARF.* `types/dwarf.rs` reads structure, union, enum, typedef, pointer, array, subprogram, and
  variable DIEs with `gimli` over `object` sections. Compressed sections are reported as unsupported.
- *Headers.* `types/cdecl.rs`, a hand-written bounded parser (per master plan B17): typedefs,
  struct/union/enum, prototypes, function pointers, `#pragma pack`, integer `#define`s, `#if 0`; other
  constructs are skipped with a diagnostic, and `#include` resolves only in analyst-chosen directories.
  Later: C++ parameter types from `parse_msvc`'s `ParameterList`, and `printf` format literals.

**Type library exchange (M16).** A library JSON (`.altypes.json`, `types::SCHEMA_VERSION`) holds
`{name, version, target{arch, pointer_bytes, abi}, source{kind, identity}, types[], canonical keys}`.
It is the entry schema of the `types` kind in T11's `aletheia-exchange` v1 `libraries[]` (T11 §4.3),
agreed with T11: T11 owns the container, versioning, digest, and signatures; T06 owns the entry schema
and validator, one of the entry kinds T11-M7 defers. An imported library is inert until the analyst
enables it, which journals one `type.library` op `{name, version, digest}` and adds it to the `shared`
layer. Applying a library type copies it into the project as a `type.def` with the same canonical
key. `.gdt` and `.til` arrive as C headers or library JSON through T14's exporters (T14-M6, B17). A
registry pack kind for type libraries is a **request to T14** (manifest) and T16 (index), not part of
M16: a data-only `type-library` kind like C33's `signature-pack`, with no wasm SHA-256, whose payload is
an `.altypes.json` checked by `types::library::import`'s validator, with an SPDX license, a digest, and
the same inert-until-enabled rule. T16's index v1 reserves the kind and rejects it (T16-M9's test), so
nothing installs one until T14 adds the variant and T16 lifts the rejection. T06 offers the validator.

**Persistence.** T11 owns project schema 2 (per master plan C13, D11). T06 registers `Ext` kinds in
`journal::kinds::KNOWN`, validated against the `TypeStore`: `type.def` (one analyst `NamedType` per
canonical name), `type.global` (by RVA; T11 §4.2 proposes it become the `program.unit` `Data{Named{
canonical_key}}` case with T06's validator, which T06 accepts, pending T11's confirmation, and until
then a disagreement at one RVA is a range conflict), and `type.library` (PDB GUID and age, header SHA-256 plus
include roots, or a shared library's name, version, and digest; libraries are re-derived, never
stored). Retypes use T04's `ast.var_type`, keyed by `(function_rva, VarAnchor)`. Per-kind caps:
`type.def` ≤ 64 KiB per value, 4 MiB for all `type.*`, inside T11's 16 MiB file (per master plan
D12, A4; open until A4 is accepted). `FunctionSignature` accepts any type `cdecl` resolves. The
canonical key is a structural hash reused by T10 migration, T11 bundles, and T14's annotations `types`.

**How types drive pseudocode.** `TypeReport` holds `variables` (`VarAnchor`, `TypeRef`, display name,
confidence Declared|Corroborated|Inferred|Conflict), `operands` (VA → `Vec<OperandType{address, width,
path: AccessPath}>`, `AccessPath = root + [Deref | Field{member} | Index{index_def, stride}]`),
`records`, `casts`, and `virtual_calls`. T04 reads it through `type_hint(&VarAnchor)` and renders
through the AST only; T06 adds nothing to `decompile/native.rs`, which T04 keeps only behind
`Renderer::Legacy` (per master plan C19, D37).

**Runtime type application (M17).** `types/apply.rs` decodes a type at an address, and
`types/observe.rs` checks inferred types against recorded values. T06 never opens a process or file for
this: the caller passes a `MemorySource`, `trait MemorySource { fn read(&self, va: u64, out: &mut [u8])
-> Result<usize, ReadError>; fn ranges(&self) -> Vec<MemoryRange>; }`. Adapters: T08's `DumpTarget` and
T13's `MemoryImage` (T08-M7), the replay and live `Target::read_memory` of T08's debugger seam (T08-M10,
read-only here), and the mapped sections of the PE itself.
- *Decode.* `apply(store, source, address, TypeRef, Limits) -> Applied` returns a tree of `Applied{
  path, offset, ty, bytes, value}`. Values: `Int{signed}`, `Float`, `Bool`, `Char`, `Enum{name | raw}`,
  `Pointer{raw, target: Null | Mapped{range} | Unmapped | Followed(node)}`, `Array{count, shown}`, bitfield
  members (shifted and masked), union members all shown over the same bytes, and a record's `vtable`
  slot, named by M8's RTTI class when `raw` equals a known `VirtualTable::rva` plus image base. Pointers
  follow only on request and within `Limits`: depth 4, 4,096 nodes, 64 KiB read in total, 1,024
  array elements shown, and a visited set on `(address, TypeRef)` so a cycle ends as `Cycle(node)`. A
  range the source cannot read is one `Unreadable{start, len, reason: Unmapped | NotCaptured | Short}`
  node covering the whole missing span, never a zero fill; a short read decodes the bytes it got.
  Reads past the type's `byte_size` happen only through a followed pointer. Budget hits set `partial`.
- *Confirm or refute.* `observe::check(&TypeReport, &[Observation]) -> Vec<Verdict>`. An `Observation` is
  `{origin, address, bytes, seq}` taken from a dump region, an `EVNT` `MemoryOp{base, size, old, new}`,
  or a `STEP` `mem[{addr, size, value, rw}]` record in a T08 trace (T08-M1's reader). For each inferred
  record class, an observed instance (an address a recorded pointer or an `Address` operation ties to
  the class) is decoded with `apply`, and each hypothesis is tested: a `Pointer` field holds null or a
  mapped address; an `Int` field's write width equals its width; an `Enum` or discriminant field holds
  only listed values; a vtable word matches an RTTI table; a `Float` field's bits are not an invalid
  pattern for the width. Result per hypothesis: `Confirmed{n}`, `Refuted{counterexample}`, or `Unobserved`.
- *Rules.* Each result is `Evidence::Observed{origin: Dump | Trace, id, address, value}` on the class,
  capped like other evidence. An observation never overrides a Declared type or an analyst type: a
  refutation of a declared or analyst type is a `Conflict` diagnostic with the observed bytes. A
  confirmation moves an `Inferred` variable to `Corroborated` with the count (C4's "observed on N runs"
  only for a real recorded run). A refutation moves it to `Conflict`, keeps the inferred type visible,
  and adds the counterexample; it never rewrites the type. `STEP` rows written by the IR emulator
  (T08-M9) are `Emulated`, never labeled observed (A27 decides their label). Observations live in T11's
  `local` section and the trace or dump lineage nodes (C12); only an analyst-accepted type journals, as
  a `type.def` or `ast.var_type` op.
- *Consumers.* T15's live structure viewer (no T15 milestone names it yet; a request to T15, hosted on
  T15-M11's debugger pane and the hex view) calls `apply` with a `Target` adapter. T08 and T09 get
  decoded objects for reports.

**Public seams.** `TypeStore::{resolve, layout, print}`; `FactSource`; `ir::types::infer_function(
&TypeContext, &dyn FactSource, &frame::Analysis, Budget, Cancellation) -> TypeReport`;
`TypeReport::{access_path, variable}`; `interproc::summary(entry_rva)`; `types::runtime::{go, rust,
delphi}::read`; `types::macho::{objc, swift}::read`; `types::library::{export, import}`; `types::apply::{apply, MemorySource}`;
`types::observe::check`; `TypeContext`,
which takes T07's `&dyn AbiOracle`, with a local adapter over `win32_api::prototype` and project
signatures until T07 exists. Callers include T04, T09 (memory widths), T10, and T12 (VM contexts).

**Schema and CLI.** `types::SCHEMA_VERSION = 1` covers `TypeReport` and library JSON;
`ir::SCHEMA_VERSION` stays 1. P5 adds the `analyze --types` modifier and one optional report field;
`--type-lib FILE` (`.h` or `.altypes.json`) is M5's own wiring change, and header or library export
goes through T14's `export` subcommand (per master plan C27).

**Budgets** (constants in `ir/types.rs`, `types/{library,cdecl,runtime}.rs`). Per function: 16,384
type variables, 65,536 constraints, 8 × constraints solver steps, 256 call-site instantiations;
inferred records ≤ 4,096 bytes and 1,024 members; nesting 16, pointer depth 8, summary depth 3.
Libraries ≤ 500,000 types; projects ≤ 4,096 analyst types and 16 shared libraries. Headers: 4 MiB per
file, 16 MiB total, `#include` depth 8, 100,000 declarations. Runtime readers per image: 200,000
descriptors, 65,536 itabs or vtables or Objective-C classes, 4 KiB per encoding or mangled name
(Delphi VMTs use T05's caps). Runtime application: the `Limits` above, and 100,000 observations per
check. Names ≤ 512 bytes. Every loop checks `Cancellation`; a budget hit sets
`partial`, emits a diagnostic, and widens affected classes to `Unknown`.

**Diagnostics.** `TypeDiagnostic`: `Conflict{subject, kept, rejected}`, `BudgetReached{stage, limit}`,
`PartialFrame`, `UnresolvedName{name}`, `Ambiguous{name, candidates}`, `Shadowed{name, libraries}`,
`SizeMismatch{declared, observed}`, `IncompleteDeclaration{origin}`,
`UnsupportedHeaderConstruct{line}`, `UnsupportedRuntimeVersion{scheme, version}`, `LibraryMismatch{name,
target}`, `RecursionWidened{scc}`, `Orphaned{applied}` (matching T04's `OrphanEdit`), `UnreadableRange{start,
len}`, `Cycle{node}`, and `ObservedConflict{subject, declared, observed}` (M17).

**Security and analyst control.** Every input above is hostile: iterative traversal with visited
sets, by-value recursion rejected, checked arithmetic, identifiers capped and sanitized (no injected
`*/` or newline), and the whole graph validated before use. Hard blockers that no option relaxes: T06
never modifies the sample, and it has no network path (symbol-server PDB fetch is T11's, through
`aletheia-net` on an explicit analyst action, per master plan C31, G3). T06 has no execution step: M17
reads bytes only through a `MemorySource` the caller supplies, never writes, and where that source is a
live target, the analyst chose the place under C42 (T08 owns the run and its warnings). No preprocessor or compiler runs unless the analyst configures one (decision 6), and
imported libraries stay inert until the analyst enables them.

**Boundaries with T18, T19, and T20.** T18 (String Recovery & Generated Annotations) owns string
content and generated names: T06 types the storage (`char[]` globals, Go `string`, Rust `&str`, Delphi
string headers), supplies the PEB, TEB, and `KUSER_SHARED_DATA` records and access paths that the
master plan's G2 assigned to T06, and uses T18's format-literal parser for variadic `printf` arguments
if T18 builds one. T19 (Managed, Script & Embedded Code) owns CLR, IL, and WebAssembly types; T06 takes
P/Invoke and mixed-mode native signatures from T19 as an Imported library. T20 (Attack Surface,
Vulnerability Research, Kernel & Firmware Targets) owns WDK, `ntoskrnl`, and UEFI type libraries,
which load in M16's format, and consumes M8's COM interface types and `FunctionType`s for harnesses.

**Rejected alternatives.** Retypd-style subtype solving: hard to bound on hostile graphs and to
explain per decision (a subtype pass can come later behind `TypeReport`). Replacing `frame::aggregate`:
proven layouts that drive JSON and UI. Reading `.gdt`/`.til` directly: undocumented database formats.

## 5. Milestones

Acceptance tests are new and not run. MSVC tests are `#[ignore]` and use T17-P3's `msvc.rs` when it
exists, else a local copy of the `ir_msvc.rs` helpers (per master plan C30), with `NOT RUN` when a
tool is missing. Every check is static: fixtures are Tier A, built from in-repo source, and read,
never called; no T06 test uses Tier B. Fixture builders now come from T17: x86 and ARM64 locators from
T17-P6, non-MSVC builders from T17-P7, and recipes from T17-M17 (x86-32), M18 (ELF and DWARF), M19
(Mach-O) and M21 (Go and rustc), so M2, M9, M12, M13, and M15 use them when they land and report
`NOT RUN` without the tool. Delphi and Apple's SDK have no T17 recipe. M17's tests need no compiler.

| id | deliverable | acceptance check | depends on | size |
|---|---|---|---|---|
| T06-M1 | Type model plus intraprocedural scalar and float inference in CLI JSON under `analyze --types`, on for the selected function and styled inferred (per master plan B5's recommendation) | `cargo test -p aletheia-core types::` (layout and printer). `tests/ir_types_msvc.rs::scalar_types_match_declarations` on `ir_types_scalars.c` at `/Od` and `/O2` with a hand-written table: each parameter designed to carry sign or float evidence (`idiv`, `sar`, signed and unsigned compares, `movsx`, `movss`) is exact; each evidence-free parameter is `Unknown{bytes}` with the right width; wrong = 0 | P1, P3, P5 | M |
| T06-M2 | Win32 struct catalog; prototypes anchor arguments, returns, stack objects | `ir_types_win32_sizes.c` includes `windows.h` and exports `const uint32_t facts[]` of `sizeof`, `__alignof`, and every `offsetof` for 30 listed structs, read statically from `.rdata`; the Rust layout equals it on x64, and on x86 when an x86 toolchain is found (this milestone adds the SDK-include helper; the x86 `cl` locator and `/MACHINE:X86` recipes come from T17-P6 and T17-M17, with a private fallback until then). `ir_types_win32.c` declares its own `SECURITY_ATTRIBUTES` and `CreateFileW`, links `kernel32.lib`, and at `/Od` and `/O2` links `nLength` and `bInheritHandle` to their store VAs | M1, P2 | M |
| T06-M3 | Typed pseudocode in T04's AST renderer: declarations, access paths, member names, subscripts, signed operators, casts at conflicts | `ir_structured.golden.c` (as of T04-P3's landing, per master plan D32) and T04's goldens are unchanged with `--types` off. New `ir_types_render.golden.c`: `ir_record.c` built `/Z7` renders `record->count` from the procedure PDB report; `ir_indexed.c` renders `arg1[i]` with an inferred element type; member tokens link to their access VAs. A crafted sign-conflict function renders one cast and one `Conflict` | M1, T04-M4 | M |
| T06-M4 | Full PDB catalog in the store, applied to any function; scoring | Catalog layouts equal the procedure-scoped `Layout` for all six `ir_pdb_*` layout fixtures. The `t06_types` scorer in T17's framework grades M1 inference against `Truth.functions[].params` from T17's own PDB reader and prints exact, compatible, unknown, wrong | M1, P4; T17-M3/M4 for scoring | M |
| T06-M5 | Project type library: create and edit records, enums, function types; apply to parameters, locals, globals; persist as journal kinds; import C headers (`--type-lib`); export a header | Load `fixtures/types_headers/win_subset.h`, apply a record to `ir_record.c`'s argument, save, reopen, and get byte-identical pseudocode. A schema-1 project with scalar signatures loads unchanged. A 64 KiB `type.def` is accepted and one byte more is a typed error (A4). Byte mutations over the header parser and `type.*` values never panic. Header export then re-import gives the same canonical keys | M1, M3, T11-M1, T04-M7 (UI in T15-M8) | L |
| T06-M6 | Interprocedural propagation and cross-function struct merging with union candidates, opt-in until T13 budgets are measured (B5) | `ir_types_interproc.c`: `drive()` calls four functions that each touch part of `struct conn`, two through a `void *` helper, and passes both `conn` and `packet` to `zero_bytes(void *, size_t)`. Result: one `conn` record whose offsets equal the union of the observed fields, a distinct `packet` record sharing no member with it, and wrong = 0 against hand-written offsets | M1; T13-M9 and T13-M10 for whole-program scope (soft: the acceptance check runs on one small fixture; M10 is the `auto::Pass` scheduler and M9 the database that stores the summaries, per master plan C15) | L |
| T06-M7 | Global data typing: scalars, strings, records, arrays, function-pointer tables (string content is T18's) | `ir_types_globals.c`: a global struct array, a `wchar_t` table, and a handler table each type correctly or report `Unknown`, with wrong = 0 against hand-written expectations (T17 `globals[]` once T17-M3 lands) | M6; T13-M10 for program-wide aggregation (soft, as in M6) | M |
| T06-M8 | C++ classes: RTTI and constructor anchoring, `this`, base offsets, `VirtualCall` slots; `LF_VFUNCTAB`/`LF_NESTTYPE` in `tpi.rs`; COM interfaces (T20 consumes them) | `ir_types_cxx.cpp` (`/GR`, links `vcruntime.lib` like the EH test; single and multiple inheritance): `this` is anchored in each constructor, virtual calls name the slot and the target when unique, a virtual-base class reports incomplete, and the polymorphic class's PDB layout is now complete. Existing `ir_pdb_*` reports are unchanged | M6 (T04-M10 renders the result and depends on this) | L |
| T06-M9 | DWARF import for ELF and Mach-O, applied to their functions through the `ir2` adapter | A linked ELF shared object built in the test with clang `-g` and `ld.lld` through T17-P7's builder and T17-M18's ELF recipe (`NOT RUN` without them) exports `sizeof`/`offsetof` facts in a data array; DWARF records equal them, and one function's parameters take their DWARF types. Truncated, cyclic, and oversized DIE mutations fail with typed errors | M1, M11, T13-M7, T07-M10 (SysV) | M |
| T06-M10 | Per-release type quality against Ghidra | `aletheia-corpus score` emits `t06_types` for both producers; `gate` fails when the wrong count rises over `baselines/pr.json` (per master plan D23, C29) | M4, T17-M5, T17-M7 | S |
| T06-M11 | `ir2` adapter: `FactSource` over `ir2::Function`, so code lifted beyond IR v1 gets types | `tests/ir_types_ir2.rs` (no compiler): on T13-M2's `ir2_parity` byte-array corpus, facts and `TypeReport`s from the `ir2` adapter equal the v1 adapter's for every function both lift, keyed by `VarAnchor`. Classes the v1 adapter already types (`cvtsi2sd` as `SignedToScalar`, packed float arithmetic on memory as `AvxPackedArithmetic`) give the same facts through both adapters. `ir2`-only cases: `fld qword` gives a `Float{8}` and `fild dword` a signed integer source with a `Float{10}` result, each with evidence. v1 output is unchanged. As T13-M4, M5, and M6 land, T06 adds one typed case for each (x86-32 uses T07-M9 conventions) | M1, T13-M3 (v1 freeze; per master plan C1, Known gaps 1) | M |
| T06-M12 | Go runtime types: descriptors, structs, interfaces, method sets, itabs; `string`, slice, and interface layouts; interface calls by itab slot | Synthetic moduledata and descriptors for each supported layout, plus a truncated descriptor, a cyclic `ptrToThis`, an out-of-range name offset, and an unknown version: typed errors or `UnsupportedRuntimeVersion`, never a panic; byte mutations. `ALETHEIA_TEST_GO`-gated (as T05-M4; T17-M21's Go recipe once it lands): `ir_types_go/main.go` (`GOOS=windows GOARCH=amd64`, `-ldflags=-s -w`) exports a magic-prefixed array of `unsafe.Sizeof`/`Offsetof` facts, read statically; three structs' sizes and offsets equal it, two interfaces list their methods, each itab names its concrete type, and the interface call in `dispatch` names its slot and both candidates; wrong = 0 | M1, M8, T07-M12 | M |
| T06-M13 | Rust types: rustc PDB enums (`Option`, `Result`, user enums) as tagged unions; trait-object vtables and `dyn` calls by slot without a PDB; `drop_in_place::<T>` names | `ALETHEIA_TEST_RUSTC`-gated (new, beside T05-M4's rustc fixture; T17-M21's rustc recipe once it lands): a `cdylib` for `x86_64-pc-windows-msvc` exports magic-prefixed `size_of`/`align_of`/`offset_of!` facts. With its PDB, `Option<&Conn>`, `Result<u32, Error>`, and a user enum match those sizes. Without it, the vtables of two `impl Handler` types are found with matching size and alignment, and `dispatch(&dyn Handler)` names the slot and both candidates. Synthetic malformed vtables (non-power-of-two alignment, size not a multiple, slot outside code) are rejected | M4, M8 | M |
| T06-M14 | Delphi types: VMT instance size and parent, published fields and extended RTTI, `TypeInfo` enums, sets, records, and dynamic arrays, string types, virtual slots | Synthetic VMT and RTTI byte arrays per supported compiler version, plus truncation, a cyclic parent chain, and an out-of-section pointer. `ALETHEIA_TEST_DELPHI`-gated (as T05-M11; local only, licensed compiler, never in CI): in `ir_types_delphi.dpr` (x64), instance sizes and published field offsets equal a hand-written table, a virtual call on `Self` names the slot, and a `UnicodeString` parameter is typed as one | M8, T05-M11 | M |
| T06-M15 | Mach-O metadata (later): Objective-C classes, ivars, methods, protocols, categories, type encodings, `objc_msgSend` resolution; Swift nominal types, fields, protocols, conformances | Synthetic `__objc_*` and `__swift5_*` sections with truncated lists, relative-pointer overflow, a cyclic superclass, and malformed encodings fail with typed errors; mutations. arm64 fixtures built with clang and `ld64.lld` or Xcode tools through T17-M19's recipes (`NOT RUN` without them; building without Apple's SDK is unverified): in `ir_types_objc.m`, ivar offsets and instance sizes equal a hand-written table and each message send in `main` names its selector and, where the receiver class is known, its method; in `ir_types_swift.swift`, two structs, a class, an enum, and a conformance list the expected names and field types, and members without a static offset are reported, not guessed; wrong = 0 | M8, M11, T13-M6, T13-M8, T07-M11 | L |
| T06-M16 | Shareable type libraries (Ghidra `.gdt` equivalent): `.altypes.json` export, the `types` kind in T11's `aletheia-exchange` bundles, import, enable, apply | Export `win_subset` (M5) from project A, bundle it, and import it into project B on another sample: it is inert until enabled; enabling journals one `type.library` op; applying `conn_t` copies a `type.def` with the same canonical key, and pseudocode equals project A's for the same application. A changed digest is rejected (T11). An x86 library offered to an x64 sample gives `LibraryMismatch`. A newer version shadows the older with `Shadowed`. Disabling the library leaves applied types intact. Mutations over library JSON never panic | M5, T11-M7 | M |

| T06-M17 | Runtime type application and observed-value evidence (§4 "Runtime type application"): `types::apply::{apply, MemorySource}` decodes a recovered, declared, or analyst type at an address in a dump, a recorded trace's memory, or a live target (fields, bitfields, enums, bounded pointer following, `Unreadable` ranges), and `types::observe::check` turns values seen in dumps and T08 traces into `Confirmed`, `Refuted`, or `Unobserved` evidence on inferred types. It is the engine behind T15's live structure viewer | No compiler and no process. `tests/types_apply.rs`: a `MemoryImage` built from byte arrays (T08-P3's test-only minidump writer) holds a 4 KiB region and a hole; a library built in the test declares `conn_t{u32 id; u16 kind:4, mode:12; char name[8]; conn_t *next; void *hole; state_t state}`. Applying it at the region base equals a hand-written value tree (exact ints, both bitfields, the `name` text, the enum name, `next` followed into a second node whose `next` points back and ends as `Cycle`). `hole` is `Unmapped` and one `Unreadable{start, len}` covers exactly the hole. An address 4 bytes before the region's end decodes `id` and reports `Short` for the rest. `depth: 1` and a 1-node budget each set `partial` with a diagnostic. `tests/types_observe.rs`: a `TypeReport` built from synthetic facts holds an inferred record `{+0 pointer, +8 int4, +16 pointer}`; three dumped instances confirm `+0` as `Confirmed{3}`; one holds `0x4141414141414141` at `+16`, so that field is `Refuted` with that address as its counterexample and the inferred type is kept visible; a trace assembled byte by byte (as T08-M1's test does) whose `STEP` `mem` record is a 2-byte write at `+8` refutes the 4-byte width. The same record declared by the analyst gives an `ObservedConflict` and its type is unchanged. Rows from a trace marked emulated carry `Emulated`, never `Observed`. `byte_mutations` over the dump and trace bytes never panic. When T08-M10 lands, one more test reads the same object through its replay `Target` | M1, T08-M1, T08-M7; soft: M8 (vtable naming from RTTI), T08-M10 (live and replay adapter) | M |

Waves per the master plan's Waves section: M2, M6, M11, and M17 wave 3 (M17 follows M1 in wave 2 and
T08-M1 and M7 in wave 1; it is not yet in the master plan's lists); M8 wave 4; M3, M4, M12, and M15
wave 5; M5, M7, M9, M10, and M13 wave 6 (M9 moved from 5 when T07-M10 moved to 5); M14 and M16 wave 7.

## 6. First work packages

Module lines in `lib.rs` and `ir.rs` go through the master plan's module-line ledger and are not
listed as conflicts.

**T06-P1 — Type model, layout engine, and C printer.** *Parallel with P2–P4: yes.*

- Goal: the `types` module with `TypeRef`, `TypeKind`, `Record`, `FunctionType`, every `Origin`
  variant in §4, `TypeLibrary`, and `TypeStore` (layering, shadowing, ambiguity); MSVC x86/x64 layout
  with packing and bitfields; a C declaration printer; serde with `SCHEMA_VERSION`; a local
  `Convention` placeholder for T07's `ConventionId` with the same serialized names.
- Files: create `src/types.rs` and `src/types/{model,layout,print,library}.rs`; `pub mod types;` in
  `src/lib.rs` through the ledger.
- Tests: `{char; int64_t}` = 16, `#pragma pack(1)` = 9, MSVC bitfield units, 32-bit pointers, a
  pointer-only cycle (allowed), by-value recursion (rejected), offset overflow, identifier
  sanitization, JSON round trip, unknown-field rejection, byte mutations.
- Coordination: `TypeRef` matches T04-P1's placeholder (C17). P1 is large (review): if it overruns a
  session, land `model.rs` and `library.rs`, then `layout.rs` and `print.rs`, under the same id. Do not
  touch: `ir/`, `decompile/`, `debug_types/`, `project.rs`, `analysis.rs`, `cli/`, or the app.

**T06-P2 — Win32 metadata type catalog generator.** *Parallel: yes; wave 1 (needs tools and disk).*

- Goal: a `ReadTypes` pass emitting structs, unions, native typedefs, and delegates, keyed by qualified
  name, with packing, declared size and offsets, architecture flags, nested anonymous types, and a
  display-name index that marks ambiguous names, into `data/win32/types.tsv`.
- Files: modify `tools/win32_metadata/Program.cs`; add `rust/aletheia-core/data/win32/types.tsv` and a
  `type_rows` key in `provenance.json` (`MetadataSource` ignores unknown keys); create
  `src/win32_types.rs` with its own bounded sorted-row lookup (`win32_api::entry` is private and T02-P5
  edits that file).
- Tests: rows for `SECURITY_ATTRIBUTES`, `OVERLAPPED` (with its union), `STARTUPINFOW`, and `GUID`;
  sorted keys; malformed rows rejected; `SECURITY_ATTRIBUTES` resolves by display name.
- Needs: the .NET 8 SDK, the pinned 71.0.45-preview `Windows.Win32.winmd` (SHA-256 in
  `provenance.json`), and build space on D: (freed 2026-11-26). Regenerated
  `imports.tsv` and `enums.tsv` must keep their SHA-256 (T02 and T08 read them). `types.tsv` ≤ 8 MiB
  uncompressed, else deflate it (per master plan A5).
- Conflicts: T05-M9 (COM GUIDs) and T08 (Win32 OUT directions) also extend `Program.cs`. Do not
  touch: `win32_api.rs`, `imports.tsv` or `enums.tsv` content, or the app.

**T06-P3 — Scalar type facts over the existing SSA.** *Parallel: yes.*

- Goal: the `FactSource` trait, its v1 adapter, and `pub fn ir::types::facts(&dyn FactSource,
  &frame::Analysis, Cancellation) -> FactReport`, emitting the fact-table rules for register
  definitions (phis included), stack slots, and XMM scalar evidence, with `Evidence`, including the v1
  conversion and vector-memory variants listed in the fact table. No solving beyond
  copy chains; its own scalar enums, so it does not depend on P1.
- Files: create `src/ir/types.rs` and `src/ir/types/facts.rs` (`pub mod types;` in `src/ir.rs` through
  the ledger; Codex edits `ir.rs`, so rebase just before landing); create
  `tests/fixtures/ir_types_scalars.c` and `tests/ir_types_msvc.rs`, which calls
  `AnalysisSnapshot::analyze_ir` and runs `facts` on the returned `ir` and `frame`.
- Tests: one synthetic-IR unit test per rule; budget and `partial` propagation; the MSVC test asserting
  the expected fact per parameter at `/Od` and `/O2`.
- Do not touch: `ir/frame.rs`, `ir/frame/aggregate.rs`, `ir/flow.rs` (read-only use),
  `decompile/native.rs`, `tests/ir_msvc.rs`, or the app.

**T06-P4 — PDB type catalog enumeration.** *Parallel: yes; sequence with other `debug_types` edits.*

- Goal: `pub fn debug_types::read_catalog(pe_bytes, &PeInfo, pdb_bytes, budget, cancel) ->
  Result<Catalog, Error>` with `Catalog{records: Vec<Layout>, enumerations, procedures:
  Vec<ProcedureType>, globals: Vec<GlobalData{name, rva, type_index}>, diagnostics}`. It reuses
  `Layout`, `Enumeration`, and `open_matched`, keeps the identity match and x64 restriction, reads
  `S_GDATA32`/`S_LDATA32` with the same global-symbol walk as `publics.rs::read`, and lists all
  procedure parameters, scalars included.
- Files: create `src/debug_types/catalog.rs` and `tests/pdb_catalog_msvc.rs`; in `debug_types.rs` add
  the `mod`, re-export, and entry function; in `tpi.rs` expose `pub(super)` record iteration and
  `layout` by index, leaving `members()` unchanged until M8.
- Tests: for the six `ir_pdb_*` layout fixtures (MSVC, ignored), catalog layouts equal the
  procedure-scoped `Layout`s. Synthetic TPI tests cover forward references, cyclic field lists,
  oversized counts, truncated records, duplicate names, and byte mutations.
- Conflicts: T06-M8 (`tpi.rs`). Do not touch: `Report`, `corroborate`, `publics.rs`, `cli/`,
  `analysis.rs`, `ir_msvc.rs`, or the app.

**T06-P5 — Scalar solve, `TypeReport`, and `analyze --types`.** *Parallel: no; wave 1, after P1 and
P3. A core-snapshot wiring change: it lands alone, after checking with Codex.*

- Goal: the intraprocedural solver (union-find, scalar lattice, conflicts, budgets, deterministic
  numbering) over P3's `FactReport`; `TypeReport` with `variables`, `operands`, and `diagnostics`
  (`records`, `casts`, and `virtual_calls` stay empty until M3, M6, and M8); `infer_function`; and one
  `analyze` modifier, `--types`, adding an optional `types` field to `cli/report.rs::Report` (per master
  plan C27). `--types` implies the IR stage and reads the `NativeIrAnalysis{ir, frame}` the `--ir` path
  already holds, so `analysis.rs` is not edited.
- Files: create `src/ir/types/solve.rs`, `src/ir/types/report.rs`, and `tests/cli_types.rs`; modify
  `src/ir/types.rs` (`mod` lines, `infer_function`), `src/cli/args.rs` (flag and usage text), and
  `src/cli/report.rs` (field with `skip_serializing_if`, a `StageError` on failure); add
  `scalar_types_match_declarations` to `tests/ir_types_msvc.rs`.
- Tests: solver units over synthetic `FactReport`s: `idiv`/`movsx` give `Int{Signed}`; signed meeting
  unsigned is a `Conflict` with both evidence lists; equality through a phi; `movss` gives `Float{4}`;
  no evidence gives `Unknown{bytes}`; a budget hit sets `partial` and widens; shuffled facts give
  identical JSON; cancellation. CLI: without `--types` the report equals a golden captured before the
  change; with it, `types` validates against `types::SCHEMA_VERSION`.
- Conflicts: T14-P4 (`cli/args.rs`, lands first), T13-P1 (`cli/args.rs`, `cli/report.rs`), and the
  T04-M1, T07-P4/M1, T08-M1, T09, and T12 wiring changes, one at a time. Do not touch: `analysis.rs`,
  `decompile/`, `ir/flow.rs`, `ir/frame*`, `project.rs`, `tests/cli.rs`, or the app.

## 7. Risks and open decisions

**Risks**

- *Unification collapses unrelated structs* through `void *` helpers, allocators, or stack-slot reuse.
  Declared polymorphic parameters are never unified, summaries are per call site, classes have a size
  cap, and conflicts split. Stack slots stay flow-insensitive until T04/T07 live ranges.
- *Register-only SSA.* Facts key to definitions and slots now and move to T04's variables later
  (`aletheia/dataflow.py::memory_ssa` is the reference). Until M11, `ir2`-only code stays `Unknown`.
- *Runtime metadata drift.* Go, rustc, Delphi, Objective-C, and Swift layouts change between
  versions; every reader is version-keyed, fixture-checked, and refuses unknown versions. Rust layouts
  are unstable by design, so no-PDB results stay heuristic or suggestions.
- *Fixture toolchains.* Go and rustc are free, and T17-M21 plans their recipes. Delphi is licensed, so M14's
  real fixture is local only and CI sees only synthetic tests. M15 likely needs Apple tools.
- *Scope and names.* The header parser is a fixed subset; Win32 metadata stands in for SDK headers and
  is pinned by version and WinMD SHA-256. Win32 display names may collide across namespaces and then
  stay strings; qualified `imports.tsv` keys would change T02's input, so they wait.
- *Review concerns (master plan).* P1 is large (split noted in P1); P2 needs the .NET 8 SDK and
  the pinned winmd (disk was freed on 2026-11-26, so it no longer blocks); Win32 metadata's encoding of
  inline arrays, bitfields, and anonymous unions is unverified; T11 must accept A4; the x86 layout check
  needs an x86 `cl` (T17-P6's locator).
- *Observed values can mislead (M17).* A dump or trace shows one run's values: a field that held valid
  pointers in three instances may hold an integer in a fourth. Verdicts therefore carry counts and
  counterexamples, never rewrite a type, and treat emulated rows as `Emulated`. Pointer following reads
  attacker-influenced memory, so it is bounded by `Limits` and the visited set.
- *Shared files* (`ir.rs`, `lib.rs`, `cli/*`, `project.rs`, `Program.cs`, `tpi.rs`) are named in each
  package. *Output churn* is avoided by additive output, an off switch, and goldens.

**Decisions for the project owner** (none decided yet)

| # | Master id | Question | Recommendation |
|---|---|---|---|
| 1 | A5 | Where do imported libraries live? | Journal only analyst definitions, applications, and `type.library` identities; re-derive PDB, DWARF, header, and shared libraries by identity and SHA-256, with an optional content-addressed `.altypes.json` sidecar |
| 2 | A4 (D12) | Journal caps for `type.*` | `type.def` up to 64 KiB per value and 4 MiB for all `type.*` values |
| 3 | B5 | Inference on by default? | On for the selected function, styled inferred; interprocedural opt-in until T13 budgets are measured |
| 4 | B4 | Apply inferred names automatically? | Scalars and generic names yes; semantic names only as suggestions |
| 5 | A5 | `types.tsv` size | ≤ 8 MiB uncompressed, else deflate it and read it with `miniz_oxide` under a bounded output size |
| 6 | B17 | Header parser | Hand-written now; libclang or another external preprocessor later, only out of process and analyst-configured |
| 7 | B17 | Ghidra/IDA export format | A C header plus Aletheia JSON; T11 and T14 own transport |
| 8 | new | Ship prebuilt libraries beyond Win32 metadata? | None until each source's license is verified; WDK, `ntoskrnl`, and UEFI libraries are T20's, after A14 |
| 9 | new | Runtime metadata on by default? | Go, Delphi, Objective-C, and Swift types on when their reader validates; Rust no-PDB vtable and niche results only as suggestions |
| 10 | new | Registry pack kind for type libraries (request to T14 and T16) | A data-only `type-library` kind beside `signature-pack`, payload an `.altypes.json` checked by M16's validator, inert until enabled; T16's index v1 keeps rejecting it until T14 adds the manifest variant |
| 11 | new | Do trace values count as "observed" for inferred types (M17)? | Only rows from a real recorded run count as observed (C4); emulated rows are `Emulated` until A27 names their label |

## 8. Dependencies and licenses

| Dependency | Use | License | Verified |
|---|---|---|---|
| `pdb` 0.8.0 (existing) | MSF, DBI, and global symbols for the catalog | MIT OR Apache-2.0 | Yes, cached `Cargo.toml` |
| `object` 0.39.1 (existing; no new features) | ELF and Mach-O sections for DWARF and M15 | Apache-2.0 OR MIT | Yes, cached `Cargo.toml` |
| `demangler` 0.2.0 (existing; M15 enables `swift`, M14 may enable `delphi`) | MSVC parameter types; Swift and Delphi names | MIT OR Apache-2.0 | Yes, cached `Cargo.toml` and `LICENSE-MIT`; `src/swift` and `src/delphi` present; feature behavior not tested |
| `rustc-demangle` 0.1.28 (existing) | `drop_in_place::<T>` and Rust type names (M13) | MIT/Apache-2.0 | Yes, cached `Cargo.toml` |
| `gimli` 0.33.0 (new direct dependency at M9, `read` only) | DWARF | MIT OR Apache-2.0 | Yes, cached `Cargo.toml`; in `rust/Cargo.lock` only via optional `yara-x`; T13 also plans it as direct, and whichever lands first adds it |
| `miniz_oxide` 0.8.9 (candidate, decision 5 only) | Bounded inflate of `types.tsv` | MIT OR Zlib OR Apache-2.0 | Yes, cached `Cargo.toml`; already in the lock |
| Microsoft Win32 metadata 71.0.45-preview (existing source) | Struct catalog | MIT | Per `THIRD_PARTY_NOTICES.md` |
| .NET 8 SDK (generator only, not shipped) | `tools/win32_metadata` | MIT | Not re-verified |
| Go, rustc, clang/`ld.lld`/`ld64.lld`, Swift (fixture tools only, not shipped) | M9, M12, M13, M15 fixtures | BSD-3-Clause; MIT OR Apache-2.0; Apache-2.0 with LLVM exception; Apache-2.0 | Not verified (general knowledge) |
| Delphi compiler (local fixture tool, never in CI) | M14 fixture | Proprietary | Not a dependency; nothing it produces is committed |
| `logos` 0.16.1 (not recommended) | Header lexer; hand-written lexer preferred | MIT OR Apache-2.0 | Yes, cached `Cargo.toml` |

M17 adds no dependency. The design adds no GPL or unknown-license component. Retypd, OOAnalyzer, HexRaysPyTools, and IDR are
prior art only; their licenses were not verified and none is a dependency. Enabling `object`'s
`compression` feature would pull `ruzstd` (license not verified), so compressed DWARF stays
unsupported. `THIRD_PARTY_NOTICES.md` gains a `gimli` row when M9 lands, through T16.
