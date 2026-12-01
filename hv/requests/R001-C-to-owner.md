# R001: decisions HV-P1b took that the M0 table does not list

From: C (the HV-P1b agent). To: the project owner and the reviewer of HV-P1b. Date: 2026-11-26.

`design/08-build-plan.md` section 2 ends: "If the P1 agent finds that a decision conflicts with something the three backend documents rely on and that is not listed here, it files a request to the owner and records the decision it took in `hv/requests/` before freezing." This is that request. The decisions are recorded in `P1-decisions.md` part 2; the section numbers below refer to it.

## What is asked

Confirm or overrule each item before the interface is declared frozen (M0). Until a reply exists the headers stand as written, and the Intel and AMD packages build against them.

## Items that change what a backend or a client must do

| # | Decision | Section | If overruled |
|---|---|---|---|
| 1 | Core decides privilege and performs MSR accesses; the backend only reports the exit. The table of what each action obliges is new text in `hv/backend.h` section 5. | 2.4 | Each backend document (04 8.5, 8.6; 05 8.2, 7.6) describes its own split; they differ from each other and from 03 12.3. One of them has to be chosen. |
| 2 | `HV_ACT_ADVANCE` on an exception exit only when the instruction length is valid; an emulated SYSCALL returns RETRY. | 2.4 | 03 4.5 must say how to advance past a `#UD`. |
| 3 | START and STOP complete with `STATUS_SUCCESS` when the session code ran, with the outcome in `hv_status`. | 2.12 | The report cannot be returned on failure, and 06 2.5 has to drop that promise. |
| 4 | Backends register their pages with `hv_pa_register`. | 2.7 | 06 3.6 rule 3 cannot be met for VMCS and VMCB pages. |
| 5 | `set_syscall_segments(v, mode, cs_sel, ss_sel)`. | 2.8 | State how the op learns which descriptors to load. |
| 6 | Five more `HV_REG` operands for the MSRs the hardware switches. | 2.7 | A trapped write to PAT, DEBUGCTL or SYSENTER_* has no way to reach guest state. |
| 7 | `asm_hv_call(in, out)` with two small structures. | 2.15 | Choose one of the three argument lists in 03 5.6, 03 10.1 and 06 3.2 and say how four result registers come back. |
| 8 | Test fields: flags in bits 8 to 13, an appended 64-byte block, `features_off` instead of five `HVS_NO_*` flags, one 64-bit `cpu_mask`. | 2.10 | 04 4.8 and 07 4.4 name the fields without a layout. |
| 9 | DIAG record kinds, 256-byte keyed records. | 2.11 | M0-23 adds the counters without a layout. |

## Items that only choose between two texts

| # | Decision | Section |
|---|---|---|
| 10 | Include root `hv/include`, directory in every include. | 2.1 |
| 11 | No WDK type in a shared header; locks and the processor number go through `HV_PLAT`. | 2.2 |
| 12 | `HV_HOST_IMAGE` for the two-page image, `HV_HOST_CPU` for the member of `HV_VCPU`; private GDT of 0xE00 bytes; fixed stack stride in slot L. | 2.9 |
| 13 | TARGET output 40 bytes, SCAN_PROCESS input 48 bytes (the field lists, not the size table). | 2.13 |
| 14 | `HV_NPF_EXEC_ONLY` is a format capability, `HV_F_NP_EXEC_ONLY` the per-session permission. Only `HV_NP_BADENTRY`, no `HV_PERM_BAD`. | 2.14 |
| 15 | `IMG_*` for the image offsets in both backends. | 2.16 |
| 16 | `HV_SESSION_TEST_HELD = 7`. | part 1, M0-20 |

## Items that need a decision this package could not take

1. **Bugcheck code.** `HV_BUGCHECK_CODE` is still the placeholder `0xA1E7A000` of M0-19. Owner decision 4 asks for a value "in the range reserved for third-party drivers". No such range could be confirmed from memory, and this package had no network. Someone with the documentation chooses the value and edits `include/hv/fatal.h`, the one place it is defined.
2. **`tools/release_check.py`.** It is outside `hv/` and was not edited. It still reads `hv/src/driver.c`, so `driver.c` repeats the three sensitive IOCTL definitions of the ABI header token for token (the compiler rejects any difference). When the checker reads `hv/include/abi/aletheia_hv_abi.h` instead, those three lines are deleted. See the package report, "outside requests".
3. **The allocation table of 03 5.3** still lists three AMD pages and a two-page IST stack. M0-9 and M0-21 change both; this package may not edit `design/`.
