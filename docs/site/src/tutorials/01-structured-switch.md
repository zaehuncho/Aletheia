# Read a structured switch

The `ir_nested_switch.c` fixture uses volatile writes to preserve two nested
switches under optimization. Build it as a Win64 DLL using the x64 MSVC
developer shell. Run both commands from the repository root.

```powershell
New-Item -ItemType Directory -Force .\tmp\structured-switch | Out-Null
cl /nologo /c /O2 /GS- /Zl /Fo.\tmp\structured-switch\nested_switch.obj rust/aletheia-core/tests/fixtures/ir_nested_switch.c
link /NOLOGO /DLL /NOENTRY /NODEFAULTLIB /MACHINE:X64 /INCREMENTAL:NO /NOIMPLIB /OUT:.\tmp\structured-switch\nested_switch.dll .\tmp\structured-switch\nested_switch.obj
```

Give `aletheia` the DLL path and select RVA `0x1000`. In the checked example,
`<FIXTURE>` stands for `.\tmp\structured-switch\nested_switch.dll`. The output
excerpt identifies the pseudocode, source locations, and IR jump tables.

<!-- check: id=structured-switch fixture=ir-nested-switch -->
```text
PS> aletheia "<FIXTURE>" --addr 0x1000 --count 500 --ir
  "decompiled": {
    "source_locations": [
      "gotos": 0,
    "jump_tables": [
        "cases": [
        "cases": [
```

Read `decompiled.source` to see the two `switch` statements. Pick a mapped
pseudocode line and look up its address in `decompiled.source_locations`.
Find that address in `disassembly.instructions` to inspect the underlying
instruction and bytes. In the workbench, select the function and activate the
same source link in the Decompile pane to focus the corresponding assembly.

To compare the source links with Ghidra, follow the
[export guide](../alongside-ghidra.md) and save a pseudocode report from the same
DLL and RVA. Replace the two placeholder paths with the generated report and
your built CLI.

<!-- check: skip reason=needs-ghidra -->
```powershell
python -m tools.benchmark.compare_decompilers .\tmp\structured-switch\nested_switch.dll '<GHIDRA_REPORT>' --aletheia '<ALETHEIA_CLI>' --count 500
```
