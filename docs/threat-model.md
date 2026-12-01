# Threat model

Aletheia treats files, sample-controlled output, and imported analysis
artifacts as hostile input. The trust boundary depends on the entry point
and on where the analyst chooses to run a sample.

| Surface | Boundary and analyst choice |
| --- | --- |
| Desktop static analysis | On Windows, supported static views use an AppContainer worker with bounded IPC and limited inherited handles. The worker has no network capability grants. Linux and macOS worker containment is planned. |
| CLI and Python wheel static analysis | Parsers run in the invoking process. Use a disposable VM for hostile inputs. The planned containment work for `serve` and `mcp` applies to those entry points. |
| Region emulation | Planned. Model selected instructions without launching a sample process. |
| Built-in disposable sandbox | Planned Windows Sandbox and QEMU/KVM providers. The disposable VM is the execution boundary. Host-side import treats the guest's bundle, collection disk, kit, and channel data as hostile. |
| Analyst-managed VM | Available by running Aletheia in a guest you control. The VM and its settings are the boundary. Configure networking and shared resources, then restore a clean snapshot after use. |
| This machine | The desktop Dynamic pane **executes on this machine, not recommended**, with a confirmation before launch. Python `run_unpack` and `run_trace` execute on the system where the interpreter runs. These paths have no sample isolation boundary of their own. |
| Plugins | A planned Wasm sandbox will bound plugin execution and exposed host capabilities. Treat imported plugin metadata and data packs as untrusted. |
| Network | Aletheia's policy prohibits product telemetry. Planned network features use the `aletheia-net` broker with an explicit request, preview, confirmation, and local log. A sample can use the network allowed by its execution environment. |

The current dynamic implementation runs on the Windows system that starts
it. Running Aletheia in an analyst-managed guest gives the same execution
path the protection of that VM. The planned built-in disposable provider
will manage the guest lifecycle within Aletheia.

## Host and artifact boundaries

- The desktop broker retains access to the selected file, handles the
  worker response, and writes analyst-approved exports. Malformed worker
  output and unsafe output paths remain in scope for review.
- Treat guest-supplied archives, paths, metadata, and recovered bytes as
  untrusted on import. Host failure, path traversal, unauthorized writes,
  and host code execution through this boundary are reportable.
- Keep each rewrite in a new artifact linked to the original. Recovered
  outputs inherit the source's trust level. Inspect them as data.
- A sample can compromise its own guest. Report paths that cross the
  intended boundary through Aletheia, including worker escape, guest-to-host
  handling flaws, and actions that require consent but occur implicitly.

See the [static worker documentation](native-analysis.md), the
[responsible-use policy](responsible-use.md), and the
[reporting policy](../SECURITY.md).
