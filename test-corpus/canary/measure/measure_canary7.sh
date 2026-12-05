#!/bin/bash
EXE=./rust/target/release/aletheia.exe
PE=test-corpus/canary/target/release/aletheia_canary.exe
OUT=test-corpus/canary/measure/canary_sweep7.txt
: > "$OUT"
while read -r addr; do
  [ -z "$addr" ] && continue
  json=$("$EXE" "$PE" --addr "$addr" --c 2>/dev/null)
  if echo "$json" | grep -q '"dialect": "c"'; then
    echo "$addr C" >> "$OUT"
  else
    code=$(echo "$json" | grep -o '"code": "[a-z_]*"' | head -1 | sed 's/"code": "//;s/"//')
    echo "$addr evidence ${code:-unknown}" >> "$OUT"
  fi
done < addrs.txt
echo SWEEP_DONE >> "$OUT"
