# Security policy

Aletheia is a reverse-engineering and triage suite for authorized analysis.
The [threat model](docs/threat-model.md) describes the boundaries of each
analysis surface.

## Supported versions

| Version | Security fixes |
| --- | --- |
| 0.2.x | Supported |
| Earlier releases | Out of support |

For a development build, include its commit ID and the version on which
it is based.

## Report a vulnerability

Use GitHub's [private vulnerability reporting form](https://github.com/zaehuncho/Aletheia/security/advisories/new).
Describe the affected component and entry point, the version, the impact,
and the severity you propose. Include a sanitized stack trace, sample
hashes, or a minimal, known-source synthetic input when available. Keep
live samples, working exploits, credentials, and personal information out
of both initial reports and public issues. Coordinate any needed sample
transfer in the private advisory thread.

We aim to acknowledge reports within three business days and provide a fix
or mitigation within 30 days of acknowledgment. If we need more time, we
will share an updated date in the advisory thread.

## Severity

| Severity | Examples |
| --- | --- |
| Critical | Memory corruption or code execution while parsing a file, escape from the static worker, or reaching the host through Aletheia's handling of a guest bundle, collection disk, kit, or channel. |
| High | A crash or hang that containment fails to stop, host execution or network activity that Aletheia selects implicitly or starts without the required acknowledgment, or any write to the original sample file. |

Other security issues are assessed by impact and by the trust boundary
affected. A sample can compromise its own guest. Report any path through
Aletheia that extends that compromise beyond the guest.

## Where samples run

1. **Built-in disposable sandbox.** Windows Sandbox and QEMU/KVM providers
   are planned. The guest is the execution boundary, and the host treats
   guest output as hostile input.
2. **Analyst-managed VM.** Run Aletheia inside a guest you control and
   restore a clean snapshot when finished.
3. **This machine.** The current desktop Dynamic pane **executes on this
   machine, not recommended**, and requires confirmation. Python dynamic
   calls execute on the machine where the interpreter runs.

See the [responsible-use policy](docs/responsible-use.md) for the execution
choices and artifact rules.

## Scope and provenance

Reports may cover hostile-input handling, unsafe paths or writes,
privilege-boundary failures, the kernel-mode scaffold, and defects in
analysis-side observation. Feature requests to evade third-party
anti-cheat, EDR, or platform protections are outside project scope.

Aletheia requires clean-room provenance for security-sensitive code. The
hypervisor scaffold uses public architecture specifications and reviewable
sources. Contributions based on proprietary or leaked hypervisor source
are outside project scope.

## Coordinated disclosure

We ask reporters to coordinate a 90-day embargo from acknowledgment,
unless both sides agree to an earlier date. A fixed parser vulnerability
gets a public advisory. We request CVEs for eligible vulnerabilities
through GitHub's advisory workflow and credit reporters who consent.
[GitHub repository security advisories](https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/repository-security-advisories).
