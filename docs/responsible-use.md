# Responsible use

Use Aletheia for software analysis, interoperability, defense, and research
on programs you are entitled to examine. Confirm that your authorization
covers sample execution, network activity, and any systems that might be
affected.

## Where dynamic work runs

Start with static analysis. Planned region emulation will model selected
instructions without launching the program. When you need to run a sample,
the suite's execution choices are ordered by isolation.

1. **Built-in disposable sandbox.** Aletheia plans to offer this as the
   default where supported. The suite will start and tear down a disposable
   Windows Sandbox or use the planned QEMU/KVM provider with an analyst
   image.
2. **Analyst-managed VM.** Today you can install Aletheia in a disposable
   guest, take a clean snapshot, configure guest networking, and restore the
   snapshot when finished.
3. **This machine.** The current desktop Dynamic pane **executes on this
   machine, not recommended**. It prompts before running a sample, and the
   native CLI's dynamic commands require the same explicit opt-in. (The
   former Python `run_unpack`/`run_trace` calls were removed with the
   Python dynamic layer.)

See the [threat model](threat-model.md) for the boundaries of each choice.

## Analyst choices

Aletheia leaves supported execution choices to the analyst. Risky actions
are off by default and, where offered, require an explicit action that
identifies the risk. Those actions include running a sample on the current
machine, enabling guest networking, following execution into a
pre-existing process, running Tier B fixtures on a developer host, and
performing planned kernel-target actions. A sample running on the current
machine can affect whatever the executing account can reach.

## Project invariants

1. Preserve the original sample file. Every rewrite produces a new artifact
   linked to its source.
2. Require explicit analyst action for each transfer off the machine that
   Aletheia initiates. A sample's own network access depends on the
   environment where it runs.
3. Keep binaries carrying third-party runtime stubs out of execution on
   this repository's hosted CI runners, including when a local opt-in flag
   is set.

## Project scope

Project tutorials and benchmarks use known-source fixtures. Use commercial
protectors for project measurements only on programs you own. Where a
recovery workflow has no plain counterpart, it can report recovery results
and explain why comparative metrics are unavailable.

Project contributions exclude features for evading third-party anti-cheat,
EDR, or platform protections, and requests to remove license checks from
third-party software. The [contribution guide](../CONTRIBUTING.md) describes
the scope for submissions.

If you discover a vulnerability in third-party software, follow the
affected vendor's coordinated disclosure process. For issues in Aletheia,
use the [security policy](../SECURITY.md).

Relevant statutory references include [17 U.S.C. § 1201(f) and
(j)](https://uscode.house.gov/us/usc/119-118/t17/s1201/) and [Article 6 of EU
Directive 2009/24/EC](https://eur-lex.europa.eu/legal-content/EN/ALL/?uri=CELEX%3A32009L0024).
This policy is not legal advice. Counsel review is pending.
