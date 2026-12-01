# Aletheia alongside Ghidra

Use the same binary and the same function RVA in both tools so you can compare
the associated assembly. Aletheia can show a Ghidra-produced pseudocode report
in the Decompile pane. The report records its producer and version. Aletheia
can focus assembly from imported source links when it independently decoded
the corresponding instruction.

Export the pseudocode report from Ghidra. In Aletheia, open the original
binary and select the matching function. Choose **Backend…** in the Decompile
pane, select the report, and use **Show native** and **Show backend** to switch
between the views.
[Ghidra export instructions](https://github.com/zaehuncho/Aletheia/blob/HEAD/tools/ghidra_export/README.md)
