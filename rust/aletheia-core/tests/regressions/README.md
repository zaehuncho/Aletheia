# Fuzz regressions

Each directory is named after a fuzz target in `rust/fuzz/targets.json` and
holds one input per `.hex` file. `tests/regressions.rs` replays every file
through the same entry in `rust/test-support/fuzz_entries.rs` that the fuzz
target calls, on stable, in a plain `cargo test`.

- **Format.** Hex digit pairs, with whitespace between pairs ignored. `#`
  starts a comment that runs to the end of the line.
- **Expectation.** An optional comment line `# expect: accept` or
  `# expect-error: <text>` states the outcome; `<text>` must occur in the
  rejection reason. Without one, the replay only requires that the entry
  returns without panicking.
- **Name.** `<prefix>.hex`, where `<prefix>` is the first 16 lowercase hex
  digits of the SHA-256 of the decoded bytes. The replay checks it.
- **Only hex text.** Binary inputs are never committed (`*.bin` is ignored and
  `tools/release_check.py` bans executable headers). Convert a minimized
  crash with `fuzz_entries::encode_case` before adding it.

`pe_parse/` starts with three hand-made truncated PE files: a DOS header with
no PE header, a cut optional header, and a cut section table.
