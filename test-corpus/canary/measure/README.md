# Canary measurement harness

Pinned 256-function corpus measurement for the Ghidra-parity campaign.

- `sweep.sh` — iterates `addrs.txt` (repo root, 256 function VAs), classifies each as
  C-render or evidence + first refusal code. Real refusal codes are dotless snake_case;
  codes containing dots (`lower.*`, `decompiler.*`) are info diagnostics, NOT refusals.
  Usage: `./sweep.sh` writes `canary_sweepN.txt` (edit OUT var per run).
- `ui_classify.py` — for each `unsupported_instruction` function in a sweep file,
  classifies the first refusal site using the structured disassembly JSON:
  direct_call / indirect_call_{reg,mem,absmem} / other:<mnemonic>.
  Usage: `python ui_classify.py canary_sweepN.txt` → `ui_classify_out.txt`.
- Python lives at `%LOCALAPPDATA%/Programs/Python/Python312/python.exe` (not on bash PATH).
- Requires release CLI: `cd rust && cargo build --release --bin aletheia`
  (there is no `aletheia-cli` package; the bin target lives in aletheia-core).

Result artifacts (sweep txt files) stay untracked at repo root for diffing.
