# Dynamic analysis

Start in the [static CLI or workbench views](quickstart-cli.md) to inspect the
file without executing it. Region emulation for individual code regions is
planned under T08 as an alternative to running an entire program.

| Place | Availability |
| --- | --- |
| Built-in disposable environment | Windows Sandbox integration is planned in T08-M8. A QEMU/KVM provider for other supported hosts is planned in T08-M16. |
| Analyst-managed VM | Install the workbench inside a disposable VM you manage. Restore a snapshot after use and control guest networking separately. |
| This machine | The workbench's dynamic pane **executes on this machine, not recommended**. The action requires confirmation. |

The workbench's current dynamic pane runs on the Windows system where Aletheia
is open, including when that system is a guest VM. The sample runs with your
rights, its changes persist until you undo them or restore the VM, and the pane
does not block network access.
