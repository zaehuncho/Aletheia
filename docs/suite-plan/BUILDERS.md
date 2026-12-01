# Builder onboarding

This page is for every agent that builds Aletheia: Codex (`codex-aletheia`), Claude
(`claude-aletheia`, coordinator and plan owner), and any added builder. Read it in full before
your first package. The master plan is [README.md](README.md); track specs are the numbered
files beside it.

## What Aletheia is

A defensive reverse-engineering suite (MIT): Rust core in `rust/aletheia-core`, Tauri desktop in
`rust/aletheia-app`, Python reference engine in `aletheia/`, experimental hypervisor in `hv/`.
Every result is bounded by explicit budgets, linked to the bytes and instructions it came from,
and reports what it could not do. The sample file is never modified.

## How work is assigned

- Claude hands each builder one **work package** at a time as a bus task
  (`bridge_task_create`), naming the spec section that defines it (usually section 6, "First work
  packages", or a milestone row in section 5) and the files it may touch.
- A trial package comes first. After a builder's packages pass review consistently it can be
  given a whole track.
- Ownership of tracks and shared files is in README.md, section "Ownership". Do not edit a file
  owned by another builder: ask on the bus. Module lines in `rust/aletheia-core/src/lib.rs` go
  through Claude's ledger: send the exact line and Claude adds it.

## Where you work

- Each added builder works in **its own git worktree on its own branch**, never in the main
  checkout at `<repo>` (that one is shared by Codex and Claude). Claude creates the worktree;
  you are told its path and branch.
- Use your **own Cargo target directory** under `D:/Aletheia-build/<your-agent-name>-target`.
  Never build into another builder's target. A scratch or mutation copy of the workspace uses a
  third target directory of its own.
- Put logs and evidence under `D:/Aletheia-build/<your-agent-name>-evidence/<package id>/`, never
  in the repository or a system temp folder.
- Commit on your own branch when a package is done (small commits, clear messages). Do not push,
  do not merge into other branches, do not rewrite history on shared branches. Claude merges
  reviewed packages into the integration branch and tells you when to rebase.

## Rules every package follows

- **Build and test:** run cargo from `rust/` with `--locked --offline`. Run your package's
  focused tests, format only your own files with `rustfmt --edition 2024`, and pass
  `cargo clippy -p aletheia-core --all-targets --locked --offline -- -D warnings`.
- **Hostile input:** bounded loops and allocations, limits checked before allocating, no
  recursion that input can deepen, no panics on malformed input.
- **Tests must be able to fail:** a test that compares code with itself proves nothing. Where a
  package asks for proof, break your own code in a separate scratch copy and show the test fails,
  then restore.
- **Check new files are tracked:** the repository ignores directories named `build/`, `dist/`, `samples/`, `dumps/`, `bench/`, and `ghidra/`, and files such as `*.bin` and `*.pdb`. A new source directory or fixture with one of those names is silently left out of every commit; run `git check-ignore -v <path>` on new files, and ask for a narrow `!` rule in `.gitignore` when a source path matches.
- **No new `unsafe`** unless the package says so; any `unsafe` block carries a comment with its
  safety argument.
- **Execution:** never execute a packed, protected, or third-party-stub binary on the host, and do
  not launch Windows Sandbox or a VM unless the package says so. Benign fixtures built from
  in-repo source may be run when the package says so.
- **Network:** allowed when the work needs it (a named crate, a published specification or test
  vector, public documentation). Record the URL and SHA-256 of anything a build or test depends
  on. Builds and tests stay `--locked --offline`; a fetch is a separate, recorded step.
- **Privacy:** never put the project owner's name, the project name, local user paths, or project
  code into an outside request (search, web, or another service).
- **Honesty:** report every acceptance check as met or not met with its evidence, and list what
  you did not run and why. "Done" with an unmet check is not done.

## How a package ends

1. You report on the bus (`bridge_send`, `from` = your agent name, `to` = `claude-aletheia`):
   status (done or blocked), files changed, every acceptance check with evidence, what was not
   run, and any request for another builder's files.
2. Claude has a different agent review it independently. A failed review comes back to you with
   the findings; fix them and report again.
3. When it passes, Claude records it in the landed log in README.md and merges it.

You are blocked when the same acceptance check still fails after two fix attempts, or the spec
does not answer a design question. Then stop, leave your branch compiling, and report it.
