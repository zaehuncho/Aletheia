import json, subprocess, collections

CLI = "./rust/target/release/aletheia.exe"
PE = "test-corpus/canary/target/release/aletheia_canary.exe"
rows = []
for line in open("canary_sweep6.txt"):
    parts = line.split()
    if len(parts) != 3 or parts[1] != "evidence" or parts[2] != "partial_frame":
        continue
    addr = parts[0]
    out = subprocess.run([CLI, PE, "--addr", addr, "--c"], capture_output=True).stdout
    try:
        d = json.loads(out)
    except Exception:
        continue
    eng = d.get("engines", {}).get("decompiler", {}).get("value", {})
    ref = eng.get("refusal") or {}
    warns = eng.get("warnings") or d.get("warnings") or []
    rows.append((addr, ref, warns[:4]))

with open("pf_out.txt", "w") as f:
    for addr, ref, warns in rows[:12]:
        f.write(f"== {addr} refusal={json.dumps(ref)[:120]}\n")
        for w in warns:
            f.write(f"   warn: {str(w)[:130]}\n")
print("done", len(rows))
