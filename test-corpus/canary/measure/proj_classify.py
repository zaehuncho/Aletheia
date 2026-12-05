import json, subprocess, sys, collections

CLI = "./rust/target/release/aletheia.exe"
PE = "test-corpus/canary/target/release/aletheia_canary.exe"
histo = collections.Counter()
rows = []
for line in open("canary_sweep4.txt"):
    parts = line.split()
    if len(parts) != 3 or parts[1] != "evidence" or parts[2] != "unsupported_projection":
        continue
    addr = parts[0]
    out = subprocess.run([CLI, PE, "--addr", addr, "--c"], capture_output=True).stdout
    try:
        d = json.loads(out)
    except Exception:
        continue
    ref = d.get("engines", {}).get("decompiler", {}).get("value", {}).get("refusal") or {}
    stage = ref.get("stage") or "?"
    ua = ref.get("address")
    insns = d.get("disassembly", {}).get("instructions", [])
    hit = next((i for i in insns if i["address"] == ua), None)
    desc = f"{hit['mnemonic']} {hit['op_str']}" if hit else "?"
    is_write = hit and ("[" in hit["op_str"].split(",")[0])
    key = f"{stage}|{'write' if is_write else 'other'}"
    histo[key] += 1
    rows.append(f"{addr} {stage} {ua and hex(ua)} {desc}")
with open("proj_out.txt", "w") as f:
    for k, v in histo.most_common():
        f.write(f"{v}\t{k}\n")
    f.write("== rows ==\n")
    for r in rows:
        f.write(r + "\n")
print("done", len(rows))
