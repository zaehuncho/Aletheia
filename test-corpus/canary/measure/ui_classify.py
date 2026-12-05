import json, subprocess, sys, collections

PYEXE = sys.executable
CLI = "./rust/target/release/aletheia.exe"
PE = "test-corpus/canary/target/release/aletheia_canary.exe"
sweep = sys.argv[1] if len(sys.argv) > 1 else "canary_sweep3.txt"

def classify(op_str):
    s = op_str.strip()
    if s.startswith("qword ptr [") or s.startswith("["):
        inner = s[s.index("[")+1:s.index("]")]
        # pure absolute or rip-relative constant => import/IAT-style
        import re
        if re.fullmatch(r"[0-9a-fA-F]+h", inner) or "rip" in inner:
            return "indirect_call_absmem"
        return "indirect_call_mem"
    if s in ("rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"):
        return "indirect_call_reg"
    return "indirect_call_other"

rows = []
histo = collections.Counter()
detail = collections.Counter()
for line in open(sweep):
    parts = line.split()
    if len(parts) != 3 or parts[1] != "evidence" or parts[2] != "unsupported_instruction":
        continue
    addr = parts[0]
    out = subprocess.run([CLI, PE, "--addr", addr, "--c"], capture_output=True).stdout
    try:
        d = json.loads(out)
    except Exception:
        continue
    ref = d.get("engines", {}).get("decompiler", {}).get("value", {}).get("refusal")
    if not ref or ref.get("code") != "unsupported_instruction":
        continue
    ua = ref.get("address")
    insns = d.get("disassembly", {}).get("instructions", [])
    hit = next((i for i in insns if i["address"] == ua), None)
    if hit is None:
        histo["no_disassembly"] += 1
        rows.append(f"{addr} {ua:#x} no_disassembly")
        continue
    if hit["is_call"]:
        if hit["is_direct_near_call"]:
            cls = "direct_call"
        else:
            cls = classify(hit["op_str"])
    else:
        cls = "other:" + hit["mnemonic"]
    histo[cls.split(":")[0]] += 1
    detail[cls] += 1
    rows.append(f"{addr} {ua:#x} {cls} [{hit['mnemonic']} {hit['op_str']}]")

with open("ui_classify_out.txt", "w") as f:
    f.write("== coarse ==\n")
    for k, v in histo.most_common(): f.write(f"{v}\t{k}\n")
    f.write("== detail ==\n")
    for k, v in detail.most_common(): f.write(f"{v}\t{k}\n")
    f.write("== rows ==\n")
    for r in rows: f.write(r + "\n")
print("done", len(rows))
