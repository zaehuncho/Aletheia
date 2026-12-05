import json, subprocess, collections

CLI = "./rust/target/release/aletheia.exe"
PE = "test-corpus/canary/target/release/aletheia_canary.exe"
rows = []
for line in open("canary_sweep6.txt"):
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
    ua = ref.get("address")
    insns = d.get("disassembly", {}).get("instructions", [])
    hit = next((i for i in insns if i["address"] == ua), None)
    if hit:
        idx = insns.index(hit)
        window = insns[max(0, idx - 8):idx + 1]
        rows.append((addr, ua, hit["mnemonic"] + " " + hit["op_str"], window))

with open("proj2_out.txt", "w") as f:
    for addr, ua, desc, window in rows:
        f.write(f"== {addr} refuses: {desc}\n")
        for i in window:
            f.write(f"   {hex(i['address'])[-4:]} {i['mnemonic']} {i['op_str']}\n")
print("done", len(rows))
