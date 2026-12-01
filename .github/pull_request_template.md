## Summary

Describe the problem and the smallest change that solves it.

## Contribution checklist

- [ ] Each commit has a DCO `Signed-off-by` trailer.
- [ ] User-visible changes have an entry under `Unreleased` in `CHANGELOG.md`.
- [ ] Any local Tier B or third-party-stub execution used the explicit, warned `--tier-b-on-host` S1 opt-in. Default runs and hosted CI record skipped fixtures.

## Validation

- [ ] `python -m pytest -q`
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo test --workspace --all-targets --locked`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `npm ci && npm run lint && npm run build`

## Security impact

Note any change to file handling, process execution, IPC, or the experimental driver.
