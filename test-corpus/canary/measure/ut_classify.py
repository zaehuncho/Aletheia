import json, subprocess, collections

CLI = "./rust/target/release/aletheia.exe"
PE = "test-corpus/canary/target/release/aletheia_canary.exe"
histo = collections.Counter()
rows = []
for line in open("canary_sweep6.txt"):
    parts = line.split()
    if len(parts) != 3 or parts[1] != "evidence" or parts[2] != "unresolved_transfer":
        continue
    addr = parts[0]
    out = subprocess.run([CLI, PE, "--addr", addr, "--c"], capture_output=True).stdout
    try:
        d = json.loads(out)
    except Exception:
        continue
    eng = d.get("engines", {}).get("decompiler", {}).get("value", {})
    ref = eng.get("refusal") or {}
    detail = json.dumps(ref)
    kind = "jump" if "jump" in detail else ("call" if "call" in detail else "?")
    histo[kind] += 1
    rows.append(f"{addr} {kind} {detail[:140]}")
with open("ut6_out.txt", "w") as f:
    for k, v in histo.most_common():
        f.write(f"{v}\t{k}\n")
    f.write("== rows ==\n")
    for r in rows:
        f.write(r + "\n")
print("done", len(rows), dict(histo))
