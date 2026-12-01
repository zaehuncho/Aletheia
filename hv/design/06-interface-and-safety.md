# Aletheia HV: interfaces and safety

Status: design. Nothing here has been built, run, loaded or signed.

This document fixes every trust boundary of the rebuilt hypervisor: the IOCTL interface, the hypercall interface and guest-memory access from root, the event log and its mapping to `.altrace`, the threat model, self-protection of the hypervisor's pages in the nested tables, and what the operator is told and must confirm. It fits `03-architecture.md` (cited "03 section n") and uses the capability definitions of `02-capabilities.md` ("02 section n"). Audit findings are cited I-Fn (Intel) and A-Fn (AMD).

## 0. Inputs, sourcing, conventions

**What I read.**
- In full: `D:/Aletheia-build/hv-audit/intel-vtx-ept-audit.md`, `amd-svm-npt-audit.md`, `design/02-capabilities.md`, `design/03-architecture.md`.
- `design/01a-current-map-shared.md`: sections 2 to 5 (driver.c, vmi.c, asm, hv.h) read; the rest not. `01b` and `01c`: searched for the hypercall, CPL, foreign-hypercall and event-injection passages (01b N-1..N-10, 01c 9.x, the `svm_handle_vmmcall` row) and read those; not read in full.
- Source files opened: `src/driver.c` (IOCTL defines, `HvCallerMayControl`, `HvDispatchDeviceControl`, device creation), `include/hv.h` (`HV_EVENT`, `HV_EVENT_LOG`), `README.md` (status section), `BRINGUP.md` (head), `aletheia.inf` (service keys), `build.ps1` (acknowledgement gate), `tools/release_check.py` (HV block), `docs/suite-plan/08-dynamic-analysis-instrumentation.md` (trace format 4.3, debugger seam 4.4, hv rows), `docs/limits.md`.
- Another agent is editing the tree; I cite function and symbol names, not line numbers.

**SDM/APM and Windows behaviour.** Statements from memory are marked "(memory)". Anything I am not sure of is marked **unverified**; section 10.1 collects them. Every size, count and period below is an initial proposal, not a measured value.

**Terms.** *Root*, *control plane*, *launch context*, *NP*, *GPA*, *backend*, *core*, *analysis* as in 03 section 0. *Client*: the user-mode analyzer process (the workbench agent) that opens the control device. *Sample*: the code under analysis. *Tier*: S3 = sample in user mode as a standard user; S2 = sample in user mode as administrator; S1 = sample running code in kernel mode (own driver, or a vulnerable driver abused). Section 5 explains why S2 is treated as S1.

**Where this document refines 03.** None of these changes a type or file named in 03. Each is argued where it appears. Items that contradict 03 as written are not applied silently; they are listed in section 10.2.

| Id | 03 says | This document | Section |
|---|---|---|---|
| R1 | Hypercall result: "EAX status; EBX:ECX:EDX 96 bits; PING and UNLOAD return the signature in EAX:EDX" (self-contradictory) | EAX = `HV_STATUS`, `EBX:EDX` = 64-bit signature, ECX = aux | 3.2 |
| R2 | A valid leaf with a failing service number returns native CPUID data | After the token has matched, a bad service returns `HV_ERR_INVALID_ARG`. The token already proved the caller is the driver, so no oracle exists | 3.2 |
| R3 | Foreign `VMCALL` is forwarded when a parent is present (12.3) | Forward only when guest CPL is 0; otherwise inject `#UD` | 3.5 |
| R4 | Secret is a 64-bit token chosen at START | Same. It is per session (finer than the owner's "per-boot"): regenerated at every START and after resume | 3.3 |
| R5 | `hv_host_read_phys` bounds-checks against RAM ranges | Also refuses every page in the hypervisor's own physical set (`HV_PA_SET`), from v1, before any nested-table protection exists | 3.6 |
| R6 | START input is `HV_START_CONFIG`; owner is "the first write handle" | START carries an acknowledgement block; owner IOCTLs carry a session cookie; a second write opener is demoted to reader | 2.1, 7 |
| R7 | Rings are freed after the CPUs are DISABLED (5.3) | Undrained events are not lost on STOP because STOP has a QUIESCE phase the client drains before the final STOP. No change to the free order | 4.7 |
| R8 | `HV_REPORT` has 7 fields | One reserved `u32` is added so the struct is 32 bytes | 2.3 |

New files this document adds to the 03 tree (owner C unless noted): `include/hv/pa_set.h`, `src/core/pa_set.c` (PURE), `src/core/ioctl_parse.c` (PURE), `tools/abi_layout_dump.c` (T), `tests/test_ioctl_parse.c`, `tests/test_ev_ring.c`, `tests/test_guest_read.c` (T). Added `HV_STATUS` values: `HV_ERR_ACK_REQUIRED`, `HV_ERR_NOT_OWNER`, `HV_ERR_BAD_COOKIE`, `HV_ERR_WRONG_CPU`, `HV_ERR_DENIED_RANGE`.

---

## 1. Trust boundaries

```
  S3/S2 sample (ring 3)            S1 sample (ring 0)               client (ring 3, admin/SYSTEM, SeDebug)
        |                                |                                     |
        | CPUID, MSR, faults, timing     | all of the left, plus:              | IOCTL on the control device
        |                                | kernel memory, own drivers,         |
        v                                | identity-mapped physical memory     v
  =========================== guest (Windows) ===================================================
   control plane (our driver, PASSIVE)          memory both sides can touch: class G pages (6.1)
  ======================= nested-page boundary (NPT/EPT) = our enforcement point ================
   root (exit handlers; no kernel API; reads guest memory only through hv_host_read_phys)
  ===============================================================================================
   parent hypervisor (L0, Hyper-V on the development host)    outer VM boundary = the real containment
```

| Channel | Direction | Who can use it | Defence |
|---|---|---|---|
| IOCTL on the control device | client to control plane | SYSTEM and Administrators (ACL), then owner role, `SeDebugPrivilege`, session cookie | section 2 |
| CPUID channel (session leaf, token) | driver to root | CPL 0 with the token | section 3 |
| Guest memory read from root | root reads guest | root only, through one bounded reader | section 3.6 |
| Event log | root to control plane to client | client (owner) | section 4 |
| Exits caused by sample instructions (CPUID, MSR, faults, nested-page faults, `VMCALL`) | sample to root | any tier | sections 3.5, 5 |
| Physical memory under the identity map | guest to hypervisor memory | S1 only (S3 has no path) | section 6 |
| `START` acknowledgement | operator to driver | the human at the client | section 7 |

The containment boundary for the sample is the outer virtual machine, not this driver (`docs/limits.md`: "an analyst aid, not a verdict engine or containment boundary"; README: "a debugger, not a sandbox"). This document does not claim otherwise. What it claims is narrower and testable: S3 code cannot crash the machine, cannot reach root, and cannot use the hypervisor's interfaces; S1 code can do all of those and the design only guarantees that doing so ends in a diagnosable outcome (section 5).

---

## 2. IOCTL interface

### 2.1 Device, access, ownership

Unchanged from the current code where the audits found it correct (I "checked correct": `IoCreateDeviceSecure`, `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`, `FILE_DEVICE_SECURE_OPEN`, access bits, `SeDebugPrivilege`, METHOD_BUFFERED length checks; current `HvDispatchDeviceControl` also refuses anything not at PASSIVE_LEVEL).

1. **Who can open.** SYSTEM and Administrators (SDDL). `FILE_DEVICE_SECURE_OPEN` makes the check cover names under the device. `IRP_MJ_CREATE` additionally fails with `STATUS_OBJECT_NAME_INVALID` for a non-empty file name or extended attributes. The device is not reachable remotely (device objects are not shared; **unverified** for every redirector).
2. **Roles.** `FsContext2` of each file object points to an `HV_FILE_CTX { u32 magic; u32 role; volatile u32 closing; u32 pid_owner }` allocated in `IRP_MJ_CREATE`.
   - `OWNER`: the first handle opened with both `FILE_READ_DATA` and `FILE_WRITE_DATA`, when `g_hv.owner == NULL` (taken by `InterlockedCompareExchangePointer` under no lock), and the session is not `STOPPING`.
   - `READER`: every other handle, including a second write-capable open (it is demoted, not refused, as 03 10.4 says). A reader may issue `QUERY` and nothing else. `STATUS_ACCESS_DENIED` otherwise.
3. **Privilege.** Every owner-only IOCTL also requires `SeSinglePrivilegeCheck(SE_DEBUG_PRIVILEGE)` for a user-mode requestor (`HvCallerMayControl`, kept; the literal strings `SeDebugPrivilege`, `IoCreateDeviceSecure`, `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` stay in `driver.c`/`ioctl.c` because `tools/release_check.py` greps for them). Kernel-mode requestors skip the privilege check as today, but still need the owner role and the cookie.
4. **Session cookie (R6).** START returns a random 64-bit `cookie` (CNG, separate from the hypercall token). Every owner IOCTL after START carries it in `HV_REQ_HDR.cookie`; a mismatch is `STATUS_ACCESS_DENIED` (`HV_ERR_BAD_COOKIE`). It defends against a duplicated owner handle and against the window when the owner has closed and `HVS_KEEP_ON_CLOSE` left a session running (`ATTACH`, below). It does not defend against a sample that reads the client's memory.
5. **Owner closes.** `IRP_MJ_CLEANUP` for the owner file object clears `g_hv.owner`. Unless `HVS_KEEP_ON_CLOSE` was set, it queues a system work item that runs a full STOP (not inline: the closing thread may be terminating and a STOP takes affinity loops), so a crashed client does not leave traps armed. With `HVS_KEEP_ON_CLOSE` the session continues; a new opener becomes owner but is `ORPHAN`: only `ATTACH` (carries the cookie) or `STOP` with `HVSTOP_ORPHAN_FORCE` is accepted, the latter requiring `SeDebugPrivilege` and no cookie. `HVS_KEEP_ON_CLOSE` is refused for real-machine sessions (section 7).
6. **Concurrency.** Owner-only IOCTLs take `control_mutex` (03 5.4) and re-check `g_hv.owner == ctx` and `ctx->closing == 0` after acquiring it, because cleanup can race an in-flight IOCTL. `QUERY` and `DRAIN` never take `control_mutex`: `QUERY` reads interlocked snapshots, `DRAIN` takes `drain_mutex` only. A START in progress therefore never blocks the client's QUERY or DRAIN.

### 2.2 Rules for every IOCTL

All codes are `CTL_CODE(0x8000, function, METHOD_BUFFERED, access)`. Never `METHOD_NEITHER` or direct I/O, never `FILE_ANY_ACCESS` (release checker). No structure ever contains a pointer: arrays are inline.

```c
typedef struct _HV_REQ_HDR {             /* 32 bytes, first member of every input */
    u32 size;        /* 0   total input bytes, must equal the IRP input length */
    u32 abi;         /* 4   (major << 16) | minor the client was built against */
    u32 flags;       /* 8   per-IOCTL flag bits; unknown bits are rejected */
    u32 reserved;    /* 12  must be 0 */
    u64 cookie;      /* 16  session cookie; 0 for START and QUERY; ATTACH and every later owner IOCTL carry it */
    u64 reserved2;   /* 24  must be 0 */
} HV_REQ_HDR;

typedef struct _HV_RSP_HDR {             /* 32 bytes, first member of every output except READ_GPA, DRAIN */
    u32 size;        /* 0   bytes the driver wrote, including this header */
    u32 abi;         /* 4   driver ABI version */
    u32 hv_status;   /* 8   HV_STATUS (03 11.1) */
    u32 flags;       /* 12  HVRSP_TRUNCATED = 1, HVRSP_MORE = 2 */
    u64 reserved[2]; /* 16  zero */
} HV_RSP_HDR;

typedef struct _HV_REPORT {              /* 32 bytes; 03 11.1 plus one pad field (R8) */
    u32 hv_status, nt_status;
    u32 cpu;            /* 0xFFFFFFFF if not CPU-specific */
    u32 phase;          /* 03 7.1 step number 1..8; 9 = rollback; 10 = unload */
    u32 vendor_code, vendor_code2;   /* Intel: exit reason / VM-instruction error; AMD: exit code / EXITINFO */
    u32 flags;          /* HVREP_LOG_DISCARDED = 1, HVREP_CPU_FAULTED = 2 */
    u32 reserved;
} HV_REPORT;
```

Validation order in `ioctl.c` (the pure part lives in `core/ioctl_parse.c` so the harness can fuzz it without a driver):

| Step | Check | Failure |
|---|---|---|
| V1 | IRQL is PASSIVE_LEVEL (kept) | `STATUS_INVALID_DEVICE_STATE` |
| V2 | `IoControlCode` is known; its access bits are satisfied by the handle (I/O manager); `in_len >= 32`; `in_len <= HV_IOCTL_IN_MAX` (64 KiB) | `STATUS_INVALID_DEVICE_REQUEST`, `STATUS_BUFFER_TOO_SMALL` |
| V3 | `hdr.size == in_len`; `hdr.reserved == 0`; `hdr.reserved2 == 0`; `in_len >= fixed size` of this IOCTL | `STATUS_INVALID_PARAMETER`, `STATUS_BUFFER_TOO_SMALL` |
| V4 | `hdr.abi` major equals the driver's; client minor <= driver minor | `STATUS_REVISION_MISMATCH` |
| V5 | `hdr.flags` subset of the IOCTL's allowed mask | `STATUS_INVALID_PARAMETER` |
| V6 | Role (owner or reader), `SeDebugPrivilege`, cookie | `STATUS_ACCESS_DENIED`, `STATUS_PRIVILEGE_NOT_HELD` |
| V7 | Session state allows the IOCTL (table 2.4) | `STATUS_INVALID_DEVICE_STATE` |
| V8 | Every field range; variable parts: `count`, element size and offsets computed in `u64` and compared to `in_len` before any element is read | `STATUS_INVALID_PARAMETER` |
| V9 | `out_len >= minimum` for this IOCTL; output capped at 1 MiB plus header | `STATUS_BUFFER_TOO_SMALL` |
| V10 | The driver copies the request out of the shared system buffer before writing any output (as `READ_GPA` does today) | n/a |
| V11 | The output region is zeroed up to the size the driver will report; `IoStatus.Information` is exactly the bytes written; `Information = 0` on every failure. No uninitialized pool bytes can reach user mode | n/a |

Versioning. `HV_ABI_VERSION = (1 << 16) | 0`. A struct changes only by appending fields at the end and raising the minor version. A request whose `size` is larger than the driver's known size for that IOCTL is accepted only if every extra byte is zero (the client does not silently ask for a feature the driver lacks); a smaller request is read as the older layout with missing fields defaulting to zero. A major bump is required for any change to an existing field. The event record has its own version (`HV_EVENT_ABI_VERSION = 1`, section 4.1). `QUERY` returns both. There is one header, `include/abi/aletheia_hv_abi.h`, with no WDK include, compiled by the driver and by the workbench's tests. The current driver.c note that the ABI is duplicated by hand ("keep the two in sync") is removed. The Rust side is checked, not trusted: `tools/abi_layout_dump.c` prints `sizeof`/`offsetof` of every ABI struct and the IOCTL values as JSON, and a workbench test compares them with the Rust definitions.

### 2.3 IOCTL table

Access: C = `FILE_READ_ACCESS | FILE_WRITE_ACCESS`, R = `FILE_READ_ACCESS`. Role: O = owner, A = any (reader or owner). Sizes in bytes. Stage is the delivery stage of 02 section 13; before its stage an IOCTL returns `STATUS_NOT_SUPPORTED` (`HV_ERR_CAP_UNAVAILABLE`), the code is reserved now. The first five keep today's function numbers; their layouts change (the driver was never released, so this is ABI version 1).

| Name | Func | Acc | Role | Stage | In | Out |
|---|---|---|---|---|---|---|
| `IOCTL_ALETHEIA_START` | 0x800 | C | O | 1 | 128 | 96 |
| `IOCTL_ALETHEIA_STOP` | 0x801 | C | O | 1 | 32 | 64 |
| `IOCTL_ALETHEIA_QUERY` | 0x802 | R | A | 1 | 32 | 192 |
| `IOCTL_ALETHEIA_READ_GPA` | 0x803 | C | O | 2 | 48 | raw bytes, <= 1 MiB |
| `IOCTL_ALETHEIA_DRAIN` | 0x804 | R | O | 1 | 48 | 64 + 64n, n <= 16383 |
| `IOCTL_ALETHEIA_ATTACH` | 0x805 | C | O (orphan) | 1 | 32 | 32 |
| `IOCTL_ALETHEIA_DIAG` | 0x807 | R | O | 1 | 40 | 40 + 128n, n <= 64 |
| `IOCTL_ALETHEIA_TARGET` | 0x810 | C | O | 2 | 48 | 48 (LIST: 40 + 32n) |
| `IOCTL_ALETHEIA_ARM` | 0x820 | C | O | 2 | 56 + 24n, n 1..64 | 48 + 8n |
| `IOCTL_ALETHEIA_DISARM` | 0x821 | C | O | 2 | 40 | 40 |
| `IOCTL_ALETHEIA_REVALIDATE` | 0x822 | C | O | 2 | 40 | 40 |
| `IOCTL_ALETHEIA_READ_VA` | 0x830 | C | O | 2 | 56 | 40 + pad8(pages) + data |
| `IOCTL_ALETHEIA_SNAPSHOT_GET` | 0x831 | C | O | 2 | 40 | 32 + 32 + 4096 |
| `IOCTL_ALETHEIA_SNAPSHOT_RELEASE` | 0x832 | C | O | 2 | 40 | 32 |
| `IOCTL_ALETHEIA_SCAN_PROCESS` | 0x833 | C | O | 2 | 56 | 48 + 24n |
| `IOCTL_ALETHEIA_HOOK_ADD` | 0x840 | C | O | 4 | 64 | 40 |
| `IOCTL_ALETHEIA_HOOK_REMOVE` | 0x841 | C | O | 4 | 40 | 32 |
| `IOCTL_ALETHEIA_HOOK_REVALIDATE` | 0x842 | C | O | 4 | 40 | 40 |
| `IOCTL_ALETHEIA_SYSCALL_TRACE` | 0x850 | C | O | 3 | 1080 | 32 |
| `IOCTL_ALETHEIA_MEMTRACE` | 0x851 | C | O | 5 | 64 | 40 |
| `IOCTL_ALETHEIA_DRIVER_TRACE` | 0x860 | C | O | 6 | 184 | 40 |
| `IOCTL_ALETHEIA_SET_HIDE` | 0x870 | C | O | 3 | 40 | 40 |

Naming constraint from `tools/release_check.py`: its regex counts every `#define IOCTL_ALETHEIA_(START|STOP|READ_GPA)...` line in `driver.c` and requires exactly three, none with `FILE_ANY_ACCESS`. No other IOCTL name may begin with `START`, `STOP` or `READ_GPA`. The definitions move to the abi header, so the checker must read that file; this is the same change as 03 section 3.4 and open question 10.2 Q8.

Removed from the surface: the old 16-byte `ALETHEIA_READ_GPA_IN`, the headerless 8 x u32 `ALETHEIA_STATUS_OUT`, and any user-controlled `HV_VMCALL_WATCH_GPA`/`DRAIN_EVENTS` path (hypercalls no longer carry data, section 3).

### 2.4 Session states in which an IOCTL is allowed

Session states are those of 03 5.1. The ABI header fixes their numeric values in the order of 03: UNLOADED 0, PROBED 1, STARTING 2, RUNNING 3, STOPPING 4, SUSPENDED 5, FAULTED 6. `QUIESCED` is a flag on RUNNING (4.7).

| IOCTL | PROBED | STARTING | RUNNING | RUNNING+QUIESCED | STOPPING | SUSPENDED | FAULTED |
|---|---|---|---|---|---|---|---|
| QUERY | yes | yes | yes | yes | yes | yes | yes |
| START | yes | no | no | no | no | no | no |
| STOP | no | no | yes | yes | no | yes | yes (retry unload of faulted CPUs) |
| DRAIN | no | no | yes | yes | no | no | no |
| ATTACH | no | no | orphan only | orphan only | no | no | no |
| DIAG | yes | yes | yes | yes | yes | yes | yes |
| READ_GPA, READ_VA, SNAPSHOT_*, SCAN_PROCESS | no | no | yes | no (snapshots yes) | no | no | no |
| TARGET, ARM, DISARM, REVALIDATE, HOOK_*, SYSCALL_TRACE, MEMTRACE, DRIVER_TRACE, SET_HIDE | no | no | yes | no | no | no | no |

READ_GPA is a physical-memory read primitive. Restricting it to RUNNING and to the owner with the cookie means it exists only while an analysis session is live. It is refused for any range that is not RAM or that intersects `HV_PA_SET` (3.6, 6.2).

### 2.5 The five stage-1 IOCTLs in full

**START.** Owner only; state PROBED.

```c
typedef struct _HV_START_IN {            /* 128 bytes */
    HV_REQ_HDR hdr;                      /* 0   flags: HVS_KEEP_ON_CLOSE=1, HVS_ALLOW_SLOW_KERNEL_HOOK=2, HVS_PROTECT_HV_PAGES=4 */
    u32 ack_notice_id;                   /* 32  must equal HV_NOTICE_ID compiled into the driver */
    u32 ack_flags;                       /* 36  HV_ACK_THROWAWAY_VM=1, HV_ACK_REAL_MACHINE=2 */
    u8  ack_phrase[48];                  /* 40  ASCII, NUL-terminated; required with HV_ACK_REAL_MACHINE */
    u32 max_watch_pages;                 /* 88  0 = default 4096; <= 65536 */
    u32 split_pool_pages;                /* 92  0 = default 2048; <= 65536 */
    u32 ring_records;                    /* 96  0 = default 4096; power of two, 1024..262144 (per CPU) */
    u32 snapshot_slots;                  /* 100 0 = default 1024; <= 16384 */
    u32 hook_pool_pages;                 /* 104 0 = default 256; <= 4096 */
    u32 hide_level;                      /* 108 0..3 */
    u64 session_budget_events;           /* 112 0 = default 10,000,000 */
    u64 reserved;                        /* 120 must be 0 */
} HV_START_IN;

typedef struct _HV_START_OUT {           /* 96 bytes */
    HV_RSP_HDR rsp;                      /* 0 */
    HV_REPORT  report;                   /* 32 */
    u64 cookie;                          /* 64 session control cookie; the only place it is ever returned */
    u64 session_id;                      /* 72 random, not secret, repeated in every drain header */
    u64 features_enabled;                /* 80 HV_F_* (03 4.2.1) actually turned on */
    u32 cpu_count;                       /* 88 */
    u32 hide_level_effective;            /* 92 */
} HV_START_OUT;
```

Order of checks: V1..V8 (section 2.2); acknowledgement and environment policy (7.3); memory cap (sum of `cpu_count x ring_records x 64`, snapshot slots, split pool, hook pool, watch table must stay under `HV_MAX_SESSION_BYTES`, default 256 MiB, else `STATUS_INVALID_PARAMETER`); then `hv_session_start` (03 7.1). The output always carries the report, including on failure, so the client sees the phase and CPU. `HVS_PROTECT_HV_PAGES` is accepted only when `HV_F_NESTED_PAGING` is enabled and the checked-build or stage-7 gate of 6.4 allows it. Neither the token nor the leaf is ever in the output.

**STOP.** Owner only; RUNNING, SUSPENDED, FAULTED. `hdr.flags`: `HVSTOP_QUIESCE = 1` (phase 1 only, 4.7), `HVSTOP_ORPHAN_FORCE = 2`. Without `QUIESCE` it runs 03 9.2 in full (quiesce first if not already). Output `HV_RSP_HDR` + `HV_REPORT`. If events were still undrained when the rings were freed, `HVREP_LOG_DISCARDED` is set and `report.vendor_code2` holds the count. A CPU that does not confirm leaves the session `FAULTED`, returns `HV_ERR_ROLLBACK_FAILED`/`HV_ERR_UNLOAD_FAILED`, and frees nothing (03 9.2).

**QUERY.** Any role, any state, no mutex.

```c
typedef struct _HV_QUERY_OUT {           /* 192 bytes */
    HV_RSP_HDR rsp;                      /* 0 */
    u32 abi;                             /* 32  driver ABI (major << 16 | minor) */
    u32 event_abi;                       /* 36  HV_EVENT_ABI_VERSION */
    u32 session_state;                   /* 40  HV_SESSION */
    u32 role;                            /* 44  HV_ROLE_READER=1, HV_ROLE_OWNER=2 */
    u32 notice_id;                       /* 48  HV_NOTICE_ID */
    u32 env_class;                       /* 52  HV_ENV_UNKNOWN=0, VM_GUEST=1, BARE_METAL=2, HV_ROOT=3 (advisory, 7.2) */
    u32 flags;                           /* 56  HVQ_REAL_MACHINE_OPTIN=1, HVQ_QUIESCED=2, HVQ_ORPHAN=4, HVQ_PROTECT_ACTIVE=8 */
    u32 reserved;                        /* 60  */
    /* --- everything below is zero unless role == OWNER --- */
    u32 vendor;                          /* 64  HV_VENDOR */
    u32 cpu_count;                       /* 68  */
    u64 features_available;              /* 72  HV_F_* intersection over all CPUs */
    u64 features_enabled;                /* 80  */
    u32 parent_kind;                     /* 88  HV_PARENT_* */
    u32 cpus_running;                    /* 92  */
    u64 session_id;                      /* 96  */
    u64 events_emitted;                  /* 104 */
    u64 events_lost;                     /* 112 exact, all causes */
    u64 events_pending;                  /* 120 across all rings */
    u64 tsc_hz;                          /* 128 0 if unknown */
    u64 np_coverage_bytes;               /* 136 */
    u32 hide_level_effective;            /* 144 */
    u32 reserved2;                       /* 148 */
    u8  confirm_phrase[32];              /* 152 non-empty only for the owner and only when HVQ_REAL_MACHINE_OPTIN */
    u64 reserved3;                       /* 184 */
} HV_QUERY_OUT;
```

A reader learns the ABI version, session state and notice id, which is all the device's existence already implies. It does not learn the vendor, the features or the parent kind (an admin-level sample can open the device read-only; 5.2 row "QUERY by a non-owner"). `QUERY` never returns the token, the leaf, the cookie or a kernel address.

**READ_GPA.** Input `HV_REQ_HDR` + `u64 gpa` @32 + `u32 length` @40 + `u32 reserved` @44 (= 48 bytes). Output is the raw bytes (no header), `Information = length`, as today (the current copy-the-request-first logic was found correct). Rules: `1 <= length <= min(1 MiB, out_len)`; `gpa + length` does not wrap; every page of the range is RAM per the ranges captured at START (`MmGetPhysicalMemoryRanges`) and none intersects `HV_PA_SET`. All-or-nothing: the first bad page fails the whole request with `STATUS_INVALID_ADDRESS` (not RAM) or `STATUS_ACCESS_DENIED` (hypervisor page) and `Information = 0`. The read uses `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` in the control plane, so it goes through the guest's nested-page view and a hooked page reads as its original bytes (02 8.2). `STATUS_PARTIAL_COPY` from `MmCopyMemory` is treated as failure.

**DRAIN.** Owner only; at-least-once delivery with explicit acknowledgement (4.6).

```c
typedef struct _HV_DRAIN_IN {            /* 48 bytes */
    HV_REQ_HDR hdr;                      /* 0   flags: HVD_WAIT=1, HVD_REPLAY=2 */
    u64 ack_seq;                         /* 32  highest seq the client has durably stored from earlier calls; 0 = none */
    u32 max_records;                     /* 40  1..16383, and 64 + 64 * max_records <= out_len */
    u32 wait_ms;                         /* 44  0..1000, only with HVD_WAIT */
} HV_DRAIN_IN;

typedef struct _HV_DRAIN_HDR {           /* 64 bytes, then `count` x 64-byte records */
    u32 magic;                           /* 0   'HVDR' */
    u32 event_abi;                       /* 4   */
    u32 header_size;                     /* 8   64 */
    u32 record_size;                     /* 12  64 */
    u32 count;                           /* 16  records following, continuation records included */
    u32 flags;                           /* 20  HVDF_MORE=1, HVDF_QUIESCED_EMPTY=2, HVDF_REPLAYED=4 */
    u64 session_id;                      /* 24  */
    u64 first_seq;                       /* 32  0 if count == 0 */
    u64 last_seq;                        /* 40  */
    u64 lost_total;                      /* 48  cumulative, exact, since session start */
    u64 pending;                         /* 56  records still queued after this reply */
} HV_DRAIN_HDR;
```

`DRAIN` does not use `HV_RSP_HDR`; the status is the NTSTATUS and `Information = 64 + 64 * count`. A drain with nothing to return and no wait succeeds with `count = 0`. `HVD_WAIT` is a bounded poll: the dispatch routine sleeps in `KeDelayExecutionThread` steps of 2 ms up to `wait_ms`, so it depends on neither the sync agent nor an unverified timer API, and an unkillable wait is limited to one second. A pended IRP with a cancel routine is rejected for v1 (more states, more races).

### 2.6 The later-stage IOCTLs

Structures are given at field level; the header has the exact offsets and `C_ASSERT`s. All begin with `HV_REQ_HDR`; all outputs begin with `HV_RSP_HDR` unless noted. Validation beyond V1..V9 is listed; semantics belong to 02.

| IOCTL | Fields after the header (input) | Output after `HV_RSP_HDR` | Extra validation |
|---|---|---|---|
| TARGET | `u32 op` (ADD=1, REMOVE=2, SET_FOLLOW=3, LIST=4), `u32 pid`, `u32 flags` (FOLLOW_CHILDREN=1), `u32 scope_id` | `u32 scope_id`, `u32 state`; LIST: `u32 count`, `u32 stride=32`, then `{u32 scope_id, pid, state, flags; u64 create_time, events}` | pid not 0 or 4 and not the caller's own process; at most 16 scope entries; process must exist and its create time is recorded (PID reuse, 02 2.2) |
| ARM | `u32 scope_id, mode` (EAGER=0, LAZY=1), `u32 group` (0 = new), `u32 range_count` (1..64), `u32 flags`, `u32 reserved`; then `range_count` x `{u64 va, u64 length, u32 kind, u32 reserved}` | `u32 group, pages_armed, pages_failed, range_count`; then per range `{u32 status, u32 pages}` | `va` and `length` page multiples; `length <= 1 GiB`; user-mode canonical addresses only in v1; total pages within the remaining `max_watch_pages`; sums in `u64`; scope must be ACTIVE; no partial arm of a range |
| DISARM | `u32 what` (GROUP=1, SCOPE=2, ALL=3), `u32 id` | `u32 pages_disarmed, reserved` | idempotent |
| REVALIDATE | `u32 scope_id, group` | `u32 moved, failed` | rate-limited to one per 100 ms |
| READ_VA | `u32 scope_id, flags` (NO_FAULT=1, mandatory in v1), `u64 va`, `u32 length`, `u32 reserved` | `u32 page_count, data_offset`, then one status byte per page (0 ok, 1 not present, 2 not RAM, 3 denied), padding to 8, then data (zero for failed pages) | `length <= 1 MiB`; per-page status, never a hard failure for one bad page |
| SNAPSHOT_GET | `u32 snapshot_ref` (slot in the low 16 bits, reuse counter in the high 16), `u32 flags` (RELEASE=1) | `HV_SNAP_META` (32 bytes: `u64 gpa, keyed_hash; u32 length=4096, flags; u64 reserved`) + 4096 bytes | stale reuse counter gives `STATUS_INVALID_PARAMETER` |
| SNAPSHOT_RELEASE | `u32 snapshot_ref, reserved` | none | idempotent |
| SCAN_PROCESS | `u32 scope_id, max_entries` (<= 4096), `u64 start_va` | `u32 count`, `u32 stride=24`, `u64 next_va`, then `{u64 va, gpa; u32 flags, reserved}` | bounded output |
| HOOK_ADD | `u32 scope_id, kind, flags, max_hits`, `u64 address, arg` | `u32 hook_id, tier` | kernel addresses need `HVS_ALLOW_SLOW_KERNEL_HOOK` for tier 2 (02 5.2) |
| HOOK_REMOVE | `u32 hook_id, reserved` | none | idempotent |
| HOOK_REVALIDATE | `u32 scope_id, reserved` | `u32 moved, failed` | |
| SYSCALL_TRACE | `u32 op` (ENABLE=1, DISABLE=2, SET_FILTER=3), `u32 scope_id, rate_per_s_per_cpu, burst, stack_args` (<= 4), `u32 reserved`, `u8 filter[1024]` | none | filter is inline (8192 bits), never a pointer |
| MEMTRACE | `u32 op` (ADD, REMOVE, SCAN_BEGIN, SCAN_READ), `u32 scope_id, kinds, budget`, `u64 va, length` | `u32 id, reserved` | |
| DRIVER_TRACE | `u32 op, flags, input_bytes` (<= 256), `u32 trace_id`, `u16 name[64]` (NUL-terminated), `u64 image_base` | `u32 trace_id, hooks_installed` | name length checked inside the buffer; exactly one of name or base |
| SET_HIDE | `u32 level` (0..3), `u32 measure_mask` | `u32 effective_level, degraded_mask` | |
| DIAG | `u32 cpu_first, cpu_count` (<= 64) | `u32 count, stride=128`, then `count` x 128-byte per-CPU records (exits by class, root cycles, max exit cycles, min free host stack, root NMIs, spurious faults, channel probe failures, ring drops, rate-limited, state, launch status) | |

Nothing in these structures is a pointer, a handle or a length that is not checked against `in_len` first.

### 2.7 Status mapping additions to 03 11.1

| HV_STATUS (new) | NTSTATUS |
|---|---|
| `HV_ERR_ACK_REQUIRED` | `STATUS_REQUEST_NOT_ACCEPTED` (memory; any distinct status would do); the reason is in `report.vendor_code` (7.3) |
| `HV_ERR_NOT_OWNER`, `HV_ERR_BAD_COOKIE` | `STATUS_ACCESS_DENIED` |
| `HV_ERR_WRONG_CPU` | `STATUS_INVALID_DEVICE_STATE` (internal, never reaches a client in a correct driver) |
| `HV_ERR_DENIED_RANGE` | `STATUS_ACCESS_DENIED` |
| missing privilege | `STATUS_PRIVILEGE_NOT_HELD` (as today) |

---

## 3. Hypercall interface and guest-memory access from root

### 3.1 Why CPUID (03 D1), restated as the interface

`VMCALL` always exits on Intel and a parent hypervisor's enlightenments also use it; `VMMCALL` is not intercepted on AMD. A channel built on either has to separate ours from Windows' own calls. CPUID exits unconditionally on both vendors, has no ring-0-only form that is visible to ring 3 as an error, and the driver can issue it on a CPU that is not virtualized without a fault. That last property matters for safety: the liveness probe (PING) on a CPU that lost virtualization (missed sleep transition, I-F21) returns ordinary CPUID data instead of `#UD`, which `VMCALL` would raise in the kernel.

### 3.2 Calling convention (one for both vendors)

| Register | Input | Output |
|---|---|---|
| `EAX` | session leaf `g_hv.hypercall_leaf` (random in `0x20000000..0x3FFFFFFF`, chosen at START, upper 32 bits zero) | `HV_STATUS` |
| `ECX` | service: `HV_CALL_PING = 1`, `HV_CALL_SYNC = 2`, `HV_CALL_UNLOAD = 3` | auxiliary value (service-specific, informational) |
| `RDX` | `g_hv.hypercall_token` (64 bits) | `EDX` = high 32 bits of the signature |
| `R8` | the caller's belief of its own CPU index | unchanged |
| `R9` | service argument (scalar only) | unchanged |
| `EBX` | not an input | low 32 bits of the signature |

(R1: 03 10.1 lists "EAX HV_STATUS; EBX:ECX:EDX 96 bits" and also "signature in EAX:EDX". Both cannot hold. I take EAX as status because an `EAX == 0` test alone is not a liveness proof and the signature must therefore sit elsewhere.) `signature(token, cpu_index, service)` is the low 64 bits of a keyed hash (SipHash-2-4 or equivalent; the choice is C's) with key `(token, session_id)` over `(service << 32) | cpu_index`. The driver accepts an answer only if `EAX == HV_OK` and `EBX:EDX` equals the signature it computes itself; native CPUID data matches with negligible probability. `asm_hv_call(service, cpu_index, arg)` in `x86/asm_common.asm` saves and restores `RBX` (non-volatile), zeroes `RDX` and `R8/R9` after the call (the token must not linger in registers across a later interrupt frame), and is the only code that issues this CPUID.

Checks in `hv_cpuid_policy`, before any rule table, in this order:

| # | Check | Fails to |
|---|---|---|
| 1 | `EAX == leaf` (one compare; every other CPUID leaves here) | normal CPUID policy |
| 2 | guest CPL == 0 (Intel: DPL of guest SS access rights through `reg_get(HVR_CPL)`; AMD: VMCB `cpl`) | native CPUID, executed and returned; `chan_probe_fail++` |
| 3 | `RDX` equals the token (constant-time compare) | same |
| 4 | service in `1..3` | `HV_ERR_INVALID_ARG` in EAX (R2: the token has matched, so this is the driver itself) |
| 5 | `R8 == v->index` | `HV_ERR_WRONG_CPU` in EAX, nothing done |
| 6 | session and CPU state allow the service (table 3.3) | `HV_ERR_WRONG_STATE` in EAX |

For failures at checks 2 and 3 the sample receives exactly what the CPU returns for that leaf, so it cannot tell a failed call from an unimplemented leaf, and no response-content oracle exists. Check 5 exists because the control plane runs the call on a thread pinned by affinity; if the thread was ever on the wrong CPU, an UNLOAD aimed at CPU k must not devirtualize CPU j. The result is a status, never an action on the wrong CPU.

### 3.3 Services

| Service | `R9` | Effect in root | Allowed when | Result |
|---|---|---|---|---|
| `PING` | 0 | none | CPU state LAUNCHING..UNLOADING, session not UNLOADED | status, signature, `ECX` = `v->state` |
| `SYNC` | 0 | `ops->np_flush(v, HV_FLUSH_THIS)`; apply `cfg_epoch` if it moved; record `seen_np_epoch` (03 5.6) | CPU state RUNNING | status, signature, `ECX` = low 32 bits of `seen_np_epoch` |
| `UNLOAD` | 0 | build `HV_DEVIRT_IMAGE` with `RAX = HV_OK`, `RBX:RDX` = signature, `RCX = 0`; return `HV_ACT_DEVIRT` | CPU state UNLOADING (set by the control plane immediately before the call) | the CPU resumes natively after the CPUID with those register values (03 9.3) |

There is no service that takes or returns a pointer, and no data service. `WATCH_GPA`, `UNWATCH_GPA` and `DRAIN_EVENTS` are removed (I-F6, A-F13, A-F16): watches are armed from the control plane (02 3.5) and events leave through `DRAIN`.

Token and leaf lifecycle (R4). Generated at START step 4 from the system CNG generator (`BCryptGenRandom` with the system-preferred RNG at PASSIVE; link details **unverified**, 03 section 14.3 item 12). A zero token or a leaf that collides with a leaf the host reports as supported is regenerated. Held in `g_hv` (non-paged, never mapped to user mode), copied into the per-CPU root block; never written to a log, ring, QUERY output, debug print or crash-record field. The bugcheck callback's copy of the `HV_GLOBAL` header has the token and leaf zeroed (a full memory dump still contains them; they expire at STOP and are regenerated at the next START and after resume, which is why per-session is stricter than per-boot). Zeroed with `RtlSecureZeroMemory` at STOP and unload.

What CPL 0 plus the token stops: S3 and S2 cannot reach any service (S3 has no token; a ring-3 CPUID carries CPL 3). What it does not stop: S1 reads `g_hv` and can call UNLOAD or SYNC (5.2).

### 3.4 Channel-probe evidence

A CPUID whose `EAX` equals the session leaf but fails check 2 or 3 increments a per-CPU `chan_probe_fail`. A random guess hits the leaf with probability about 2^-29 per CPUID and the leaf is not any value Windows or the run-time library issues, so a non-zero count is strong evidence that the sample scanned or learned the leaf. The count is reported through `DIAG`, and at most once per second per CPU an `EV_DIAG(CHANNEL_PROBE)` record is emitted (rate-limited like every record). This is an observation for the analyst, not a defence.

### 3.5 Foreign hypercalls (completing 03 12.3)

- Intel `VMCALL` always exits. With no parent: inject `#UD` (what a CPU outside VMX operation does). With a parent present, 03 chooses `HV_FHC_FORWARD`. **R3: forward only when guest CPL is 0; at CPL 3 inject `#UD`.** Reason: the forwarded call runs from root, where CPL is 0, with the sample's register values. A parent that checks the CPL of the caller would otherwise be asked by ring-3 sample code, through us, to execute an arbitrary hypercall (any call number and any input GPAs) as if from the guest kernel. Hyper-V rejects hypercalls from CPL > 0 on its own for a normal guest (memory, **unverified**), but we must not strip that protection by executing the call from root. The forwarded argument registers are taken from the exit frame; no guest pointer is dereferenced (fast hypercalls with XMM input use the saved `xmm[6][16]`; the GPA arguments of slow hypercalls are passed through untouched because the parent, not we, reads them).
- Whether `VMCALL` executed in VMX root is a failure (VM-instruction error 1, SDM from memory; 01b N-2) or is accepted by a Hyper-V parent as a hypercall from L1 is **unverified**; 03 14.3 item 8 already carries it. The design is safe either way because a failed forward returns the architectural failure to the caller as `#UD`.
- AMD `VMMCALL` is not intercepted, so a ring-3 `VMMCALL` raises `#UD` in the guest on its own (memory) and never reaches the parent through us. **Reviewer: superseded.** `VMMCALL` is now intercepted on AMD (03 12.3 and 05 7.6 as corrected) and treated exactly like the Intel `VMCALL`: forwarded only at guest CPL 0 and only with a parent present, `#UD` otherwise. R3 therefore applies to both vendors, row 4 of table 5.2 reads "exits; CPL != 0: inject `#UD`, never forward", and section 3.1's "`VMMCALL` is not intercepted on AMD" no longer holds. The reasons for the CPUID channel are unchanged.

### 3.6 Root never dereferences a guest pointer: the one reader

Rule G0 (enforced by `tools/check_root_imports.py` plus a grep for casts of `HV_EXIT` and frame fields to pointers in ROOT files): root code never converts a guest value (a register, an MSR value, a GVA, a GPA) into a host pointer. Rule W0: root never writes guest-physical memory. It writes only registers, VMCS/VMCB fields, and hypervisor-owned memory (rings, snapshot arena, flight recorder). Emulation that changes guest state (`SYSCALL`/`SYSRET`, `HOOK_RETURN`) reads memory where needed and writes registers only.

All root reads of guest memory go through `hv_host_read_phys(pa, dst, len)` (03 4.5), reached by `gva_walk` (L) through its `read_phys` callback. Its contract:

1. **Direct map only.** The copy source is `K_BASE + pa` in the private host address space (03 6.1). There is no mapping step, no `MmMapIoSpace`, nothing that can fault.
2. **RAM only.** `[pa, pa + len)` must lie wholly inside one range of the sorted RAM table captured at START. The direct map is built with 2 MiB rounding, so the check uses the exact ranges, not the rounded ones: a rounded edge that is MMIO is refused.
3. **Not hypervisor memory (R5).** The range must not intersect `HV_PA_SET` (6.2), the exact physical page set of everything the hypervisor allocated. This matters because the walker follows guest page tables, and a guest page table entry (S1 can write one) may name any physical page, including the page holding the token, the VMCS, or the NP tables. Without this check, a snapshot or a syscall-argument read could copy hypervisor secrets into the event log or the arena. It is enforced in software from v1, before the nested-page protection of section 6.4 exists.
4. **Bounded.** `len <= 4096` per call, at most 8 calls and 16 KiB of data per exit (`v->exit_read_bytes`, reset at exit entry). Exceeding the budget returns `HV_ERR_NO_RESOURCES` to the caller, which treats it as "unreadable"; it is never fatal. This bounds the time root spends per exit regardless of what the guest arranged.
5. **Failure is data.** Any failure zero-fills the destination and returns a status; the caller records `ARGS_PARTIAL` or `SNAPSHOT_DROPPED`. A short read never leaves uninitialized bytes.
6. **Racy by nature.** Other CPUs keep running guest code. A read is a best-effort snapshot, not an atomic view; entries are read as aligned 8-byte loads. Consumers (`watch_sm`, `emu_syscall`) are written so that a torn or stale read produces a wrong record, never a wrong action that matters for safety: emulation reads its decisive input (the instruction bytes at RIP) once and acts on the copy.

`gva_walk` (analysis, ROOT PURE) obeys: four levels only (LA57 refused at START); at most 4 `read_phys` calls per translation; every table PA masked to bits `[MAXPHYADDR-1:12]` and checked as above; reserved bits set in an entry, or a not-present entry, is a "not present" result exactly as hardware would fault; no accessed or dirty bit is written (root does not mutate guest page tables); a large page's offset bits are validated. A walk never loops: depth is fixed.

The control-plane reader (`READ_GPA`, `READ_VA`) uses the same walker with `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` as the callback and the same `HV_PA_SET` and RAM checks, so root and control plane agree on what is readable.

---

## 4. Event log

### 4.1 Record format and version

`HV_EVENT_ABI_VERSION = 1` (major only; new event types are minor additions and unknown types are skipped by the converter). The current `HV_EVENT` has `{tsc, vcpu_index, type, guest_rip, guest_cr3, gpa, gla, aux0, aux1}` without sequence number or flags; this replaces it at the same 64 bytes (02 9.2). Every byte of every record is written by the producer, so no uninitialized kernel byte reaches user mode.

```c
typedef struct _HV_EVENT {               /* 64 bytes */
    u64 seq;       /* 0   global, from one interlocked increment taken after space is reserved; gaps appear only at EV_LOST */
    u64 tsc;       /* 8   guest-visible TSC at exit entry (after hide offset) */
    u16 type;      /* 16  HV_EVENT_TYPE; bit 15 set = continuation record */
    u16 cpu;       /* 18  logical processor index */
    u32 flags;     /* 20  see below */
    u64 rip;       /* 24  guest RIP at the exit */
    u64 cr3;       /* 32  masked to bits 51:12 */
    u64 a0, a1, a2;/* 40  per-type payload */
} HV_EVENT;

typedef struct _HV_EVENT_CONT {          /* 64 bytes; follows its head record in the same ring */
    u64 seq; u64 tsc;                    /* same as the head */
    u16 type;                            /* head type | 0x8000 */
    u16 cpu; u32 flags;
    u8  payload[40];                     /* type-specific, little-endian u64 x 5 */
} HV_EVENT_CONT;
```

`flags`: bits 0..1 `CONT_COUNT` (continuation records that follow, 0..3, set on the head only); bit 2 `CRITICAL`; bit 3 `SNAPSHOT_DROPPED`; bit 4 `WRITE_UNSEEN`; bit 5 `LOST_WRITE`; bit 6 `ARGS_PARTIAL`; bit 7 `GLA_VALID`; bit 8 `NON_TARGET` (event from a CR3 outside the scope, on a shared page); bits 12..15 scope kind (0 none, 1 CR3 scope, 2 image range); bits 16..31 scope id.

Types (values fixed by the header; payloads per 02 9.2, extended here with the numeric value, priority and continuation use):

| Type | Value | Prio | `a0 / a1 / a2` | Continuations |
|---|---|---|---|---|
| `EV_SESSION` | 0x01 | crit | state / detail / ack flags and env class (START) | |
| `EV_LOST` | 0x02 | crit | count lost / last good `seq` on this CPU (0 if none) / reason mask (1 ring full, 2 rate limit, 4 session budget, 8 snapshot arena) | |
| `EV_DIAG` | 0x03 | crit | code (OVERLOAD, OVERHEAD, SPURIOUS, CHANNEL_PROBE, HOSTAS_DRIFT, STEP_OVERFLOW_RELEASE, ...) / value / aux | |
| `EV_SCOPE` | 0x04 | crit | action (ADD, ZOMBIE, REMOVE) / pid / flags | |
| `EV_THREAD` | 0x05 | normal | action / ETHREAD pointer / tid (**proposed**; needed to map syscall thread identities, open question Q12) | |
| `EV_PAGE_WRITE` | 0x10 | normal | gpa / gla / generation, cpl, group | |
| `EV_PAGE_EXEC_AFTER_WRITE` | 0x11 | crit | gpa / gla / generation, stage, `snapshot_ref` | 1: keyed hash of the page, group, adjacent dirty page count |
| `EV_PAGE_RELEASED` | 0x12 | crit | gpa / reason / counters | |
| `EV_SYSCALL_ENTER` | 0x20 | normal | service / ETHREAD / r10 (arg 1) | 1: rdx, r8, r9, user rsp, stack arg 0; 2: stack args 1..4 |
| `EV_SYSCALL_EXIT` | 0x21 | normal | service / ETHREAD / rax | |
| `EV_MEM_ACCESS` | 0x30 | normal | gpa / gla / kind, cpl, budget left | |
| `EV_HOOK_HIT` | 0x40 | normal (crit on first) | hook id / rsp / return address | 1: rax, rcx, rdx, r8, r9 |
| `EV_DRV_IOCTL` | 0x50 | normal | control code / in len, out len / buffer pointer | 1..2: first input bytes (up to 80) |
| `EV_DRV_LOAD`, `EV_DRV_UNLOAD` | 0x51, 0x52 | crit | base / size / name hash | |
| `EV_DRV_PRIV` | 0x53 | normal | op (MSR, CR, IO) / index or port / value | |

`tsc` is the TSC the guest would read, so the log is consistent with what the sample sees. `tsc_hz` in QUERY (0 if unknown) lets the converter turn ticks into time; ticks are advisory (`.altrace` v1 says the same of guest ticks).

### 4.2 Structure: per-CPU rings

One ring per logical CPU, single producer (that CPU in root), one consumer (the drain path). A single shared ring would need a multi-producer protocol in root; per-CPU rings need none. Ring memory is allocated at START (03 5.3), non-paged, NX, page-granular.

```c
typedef struct _HV_RING_HDR {            /* class R page (6.2): root writes, guest reads */
    u32 magic, capacity;                 /* capacity in records, power of two; ring_records from START */
    u32 critical_reserve;                /* last 1/16 of capacity, min 64, usable only by CRITICAL records */
    u32 flags;                           /* RING_DEAD set by root if the tail looks corrupt */
    volatile u64 head;                   /* next write index, root only, published with release */
    volatile u64 dropped;                /* exact count of records not written, root only */
    volatile u64 dropped_reported;       /* part of `dropped` already covered by an EV_LOST */
    volatile u64 last_seq;
    u32 drop_reasons;                    /* OR of EV_LOST reason bits since last EV_LOST */
    u32 bad_tail;                        /* times the tail was out of range */
    /* token buckets, one per priority class: tokens, last_tsc, tsc_per_token (precomputed; no division in root) */
} HV_RING_HDR;
typedef struct _HV_RING_CTL {            /* class G page: control plane writes */
    volatile u64 tail;                   /* acknowledged position; consumer only */
    u64 rd;                              /* read cursor (>= tail), drain only */
} HV_RING_CTL;
```

**Producer** (`hv_ev_emit`, root, no lock, no allocation):
1. Take tokens for the class from the bucket; if none, `dropped += need`, reason RATE, return.
2. Read `tail` once. If `head - tail > capacity` the control-plane word is corrupt (a class G page, so S1 can write it): clamp `tail = head - capacity`, `bad_tail++`, and never trust it for more than this exit. Never fatal.
3. If `head - tail + need > capacity - (critical ? 0 : reserve)`: `dropped += need`, reason FULL, return. Earliest records are kept: for unpacking, the first events matter most.
4. If `dropped != dropped_reported` and space exists, first write `EV_LOST` (CRITICAL, from the reserve) with the exact counts; set `dropped_reported`.
5. `seq = _InterlockedIncrement64(&g->seq)`; write all 64 x need bytes; `_ReadWriteBarrier()`; store `head += need` (a release store on x86). A multi-record group (head plus continuations) is published with one `head` move so it is never split.

Records dropped by the token bucket or the full ring never consume a `seq`, so a gap in `seq` is always accompanied by an `EV_LOST`. Exact counters (`dropped`, rate-limited, session budget) are authoritative and survive even if the reserve is exhausted and no `EV_LOST` could be written; the drain header's `lost_total` is computed from them.

Budgets (initial proposals): default `ring_records` 4096 per CPU (256 KiB each, 1 MiB for 4 CPUs; reserve 256); token buckets per class per CPU: normal 20,000 per second with burst 2,000 (02 6.5), critical 1,000 per second with burst 256; session cap `session_budget_events` (default 10,000,000), after which only `EV_SESSION(budget_exhausted)` is emitted and analysis continues without emitting. No record is ever larger than 4 x 64 bytes.

### 4.3 Snapshot arena

Page contents captured at an exec-after-write event live in the arena, not the ring, so ring capacity does not limit page capture. 1024 slots of 4 KiB (default), slot content written by root (class R), allocation bitmap by 64-bit CAS (class G, bounds-checked by root: a slot index from the bitmap is always `< snapshot_slots`). A `snapshot_ref` packs the slot (low 16 bits) and a reuse counter (high 16 bits) so a stale reference after release is detected. Arena full: the event carries `SNAPSHOT_DROPPED` and the reason bit in the next `EV_LOST`; the content is then only obtainable by `READ_VA`/`READ_GPA`, possibly changed. The arena is freed at STOP, so the client must `SNAPSHOT_GET` (with `RELEASE`) while the session runs; the QUIESCE phase (4.7) is the time to do so.

### 4.4 Ordering

`seq` is a total order of publication attempts, not of real time across CPUs. A record with a lower `seq` can be published after a record with a higher one on another CPU (a producer between `_InterlockedIncrement64` and its `head` store). Within one ring `seq` is strictly increasing. The drain merges the available records of each ring by `seq` into one batch, and the converter sorts across batches using a window of at least two batches. The batch returned by a drain performed after QUIESCE (4.7) is exact, because no producer is running.

### 4.5 Why the consumer position is acknowledged, not implied

Copy-out through a METHOD_BUFFERED IRP can fail after the driver has already consumed the records (the user buffer becomes invalid, the client dies between completion and use). For unpacking captures that is the failure we must not have. So a drain does not consume: it advances the per-ring read cursor `rd`; records leave the ring only when the next `DRAIN` carries `ack_seq` and the driver advances `tail` past records with `seq <= ack_seq` that were already returned. The client acknowledges only what it has durably stored. After any doubt (`STATUS_*` error, client restart) it sets `HVD_REPLAY` and the driver rewinds `rd = tail`, returning unacknowledged records again. Delivery is therefore at least once; the client deduplicates by `(seq, cont index)`. `ack_seq` greater than the last returned `seq` is rejected (`STATUS_INVALID_PARAMETER`). Unacknowledged records occupy ring slots, so a client that stops draining fills the ring and the producer drops (counted); it never blocks the guest.

### 4.6 DRAIN algorithm (`core/ev_ring.c`, `hv_ev_drain`)

1. Acquire `drain_mutex`. Validate (2.2).
2. Apply `ack_seq`: per ring, advance `tail` past returned records with `seq <= ack_seq`; `tail` never passes `rd`.
3. If `HVD_REPLAY`: per ring `rd = tail`, set `HVDF_REPLAYED`.
4. Per ring load `head` (acquire). If `head < rd` or `head - tail > capacity`, the ring is corrupt (tier S1 wrote it): skip it, set `RING_DEAD` in the control copy, count it in `DIAG`.
5. K-way merge of the rings by `seq`, taking whole groups (head plus its continuations) only, until `max_records` or the output is full; advance `rd`. `HVDF_MORE` if anything remains.
6. Synthesize nothing except the header; every `EV_LOST` was written by a producer.
7. Fill `HV_DRAIN_HDR`, set `Information`, release the mutex.

### 4.7 QUIESCE and the final drain

03 5.3 frees rings after every CPU is DISABLED, so events produced just before STOP would be lost. Instead of changing the free order (R7), STOP has a first phase the client uses on purpose:

1. `STOP` with `HVSTOP_QUIESCE`: under `control_mutex`, disarm all watches, hooks and traces, remove scope entries, disable trace configuration through `cfg_epoch`, and run the strict sync (03 5.6, 9.2 step 1). When it returns, every CPU has executed the SYNC exit after any earlier exit handler finished, and nothing is armed, so no further analysis record can be produced. Only `EV_SESSION(quiesced)` is emitted. The session stays RUNNING with the `QUIESCED` flag.
2. The client calls `DRAIN` (acknowledging as it goes) until `HVDF_QUIESCED_EMPTY` is returned, fetches the snapshots it still needs with `SNAPSHOT_GET`, and then calls `STOP` without the flag.
3. A `STOP` without prior quiesce quiesces implicitly and reports `HVREP_LOG_DISCARDED` with the count of events not drained.

Limit stated plainly: a power transition (03 9.5) or an owner crash frees the rings with events undrained. They are counted in `HV_REPORT` for a normal STOP; after a crash of the client there is nobody to tell.

### 4.8 Mapping to `.altrace` v1

Source of the target: `docs/suite-plan/08-dynamic-analysis-instrumentation.md` section 4.3 (header, chunks `MODS`, `THRD`, `EVNT`, `BLOB`, `INST`, `DIAG`, `END`; event kinds `ProcessStart`, `ModuleLoad/Unload`, `ThreadStart/Exit`, `ApiCall`, `ApiReturn`, `MemoryAccess{va,size,rw,pc}`, `MemoryOp`, `BreakpointHit`, `Capture{artifact_sha256}`, `Stop{reason}`; `seq` is the serialization order; guest ticks are advisory; unknown kinds decode to `Event::Unknown{kind}`; blobs are 4 KiB each, 64 MiB total, 1,000,000 events) and the debugger seam in 4.4. I did not read the writer; the right-hand column is a proposal to agree with T08. The `Header.producer.backend` is `"hv"`.

| HV record | `.altrace` target | Notes |
|---|---|---|
| `EV_SESSION` start | `Header.environment` (`isolation` from the acknowledgement, 7.4), `producer.backend="hv"`, hide level in the cloak profile | |
| `EV_SESSION` budget_exhausted, quiesced | `Stop{reason}` | |
| `EV_LOST`, `EV_DIAG`, `lost_total` of the drain header | `DIAG` chunk lines; drops into the `CoverageStatement` | |
| `EV_SCOPE` ADD | `ProcessStart` or `ChildProcess` | `cr3` is dropped (not meaningful to the workbench) |
| `EV_SCOPE` ZOMBIE, REMOVE | `Stop{scope_removed}` | |
| `EV_THREAD` | `THRD` chunk, `ThreadStart/Exit` | maps ETHREAD pointer to `tid` |
| `EV_PAGE_WRITE` | `MemoryAccess{va=gla if GLA_VALID, size, rw=write, pc=rip}` | hardware gives no size: `size` unknown. T08 must accept an unknown size, or the workbench disassembles at `pc` as 02 7.2 intends |
| `EV_PAGE_EXEC_AFTER_WRITE` | `Capture{artifact_sha256}` + `BLOB` (the 4 KiB snapshot fetched by `SNAPSHOT_GET`) + `MemoryAccess{rw=exec, va=gla, pc=rip}` | `group`, `stage`, `generation` and `gpa` need optional fields (a minor schema addition) or `Event::Unknown` until T08 accepts them. The SHA-256 is computed by the converter; the keyed hash in the continuation is only an integrity cross-check |
| `EV_PAGE_RELEASED` | `DIAG` | reason and counters |
| `EV_SYSCALL_ENTER` / `EXIT` | `ApiCall{call_id=seq, api="syscall:<service>", args}` / `ApiReturn{call_id, ret}` | service-number to name is the workbench's job (02 6.4). `tid` from the `EV_THREAD` map. Unpaired enter becomes `Unreturned` |
| `EV_MEM_ACCESS` | `MemoryAccess` | |
| `EV_HOOK_HIT` | `BreakpointHit` plus registers | |
| `EV_DRV_IOCTL` | `ApiCall{api="IRP_MJ_DEVICE_CONTROL", args=[code, in, out, ptr]}`; first input bytes into a `BLOB` preview | |
| `EV_DRV_LOAD` / `UNLOAD` | `ModuleLoad` / `ModuleUnload` + `MODS` | |
| `EV_DRV_PRIV` | `ApiCall{api="MSR|CR|IO"}` | |

Converter obligations (the adapter is T08-M14): check `magic`, `event_abi`, `header_size`, `record_size`; validate `CONT_COUNT` against the following records; sort by `seq` with the window of 4.4; detect a `seq` gap without `EV_LOST` and report it in `DIAG`; skip unknown types and count them; treat every payload byte as sample-controlled (syscall arguments, IOCTL input bytes, names, page contents come from the sample): bounded, escaped, never interpreted; enforce the reader's own budgets, not the header's. T08-M14's current test input, a synthetic `HV_EVENT_LOG` image whose layout comes from `hv.h`, no longer exists: the offline input becomes a file of concatenated drain replies, which `tools/` can capture and tests can build byte by byte. That is plan change Q8.

What never goes into a record: the token, the leaf, the cookie, host addresses of hypervisor structures. Kernel addresses that are the sample's own (ETHREAD, IRP buffer) are included on purpose.

---

## 5. Threat model

### 5.1 Assumptions and tiers

The sample is hostile and knows this repository (it is open source). It does not know the per-session token, leaf and cookie. The outer VM is intact. The analysis VM runs with test signing (or an equivalent) because the driver is unsigned (`BRINGUP.md` Phase 0 enables `testsigning` and debugging).

- **S3**: user mode, standard user. Defended; this is the tier the design protects completely.
- **S2**: user mode, administrator. **Treated as S1.** With test signing on, an administrator can load a driver of its own (a test-signed or self-signed one is accepted in that mode; memory), so S2 becomes S1 with one API call. It can also open the control device as a reader, duplicate the client's handle, or write the client's memory. Operators who need S3 behaviour must run the sample as a standard user; the document for operators (BRINGUP) says so.
- **S1**: kernel mode. Not contained. The design aims at three things only: S1 cannot silently corrupt the trace into plausible-looking nonsense where cheap checks exist, S1's interference ends in a diagnosable outcome rather than silent malfunction, and S1 gains nothing beyond what ring 0 in the analysis VM already gives (the hypervisor runs inside the outer VM; reaching our root gives no access to L0 beyond what an L1 kernel has).

### 5.2 What the sample can attempt

| # | Attempt | Tier | Design answer | Honest limit |
|---|---|---|---|---|
| 1 | Issue a hypercall (CPUID with our leaf) | S3 | CPL 3 fails check 2; the sample gets native CPUID data (3.2). No oracle | S1 can read the token from `g_hv` and call `PING`/`SYNC`/`UNLOAD`, which devirtualizes that CPU |
| 2 | Guess the leaf | S3 | 2^29 values, no response difference without the token and CPL 0; matches counted (`chan_probe_fail`, 3.4) | the scan itself costs a CPUID exit per try |
| 3 | `VMCALL` from user mode (Intel) | S3 | exits; CPL != 0: inject `#UD`, never forward (R3) | depends on the parent's behaviour for CPL 0 forwarded calls (unverified) |
| 4 | `VMMCALL` from user mode (AMD) | S3 | not intercepted; `#UD` natively (memory) | unverified under a parent (03 14.3 item 6) |
| 5 | VMX or SVM instructions, `VMXON`, `VMRUN`, to detect or nest | S3, S1 | exit; inject `#UD`; CPUID hides the VMX/SVM bit; `CR4.VMXE` and `EFER.SVME` shadowed; FEATURE_CONTROL and `VM_CR` shadowed (I-F20, A-F10) | hiding VMX on a CPU the parent exposes with VMX is itself an inconsistency (02 10.2) |
| 6 | Detect by CPUID: hypervisor bit, vendor leaves, family/model | S3 | parent's leaves pass through unchanged; we add none (02 10.2) | the sample sees the parent hypervisor; best-effort only |
| 7 | Detect by timing: `rdtsc; cpuid; rdtsc` | S3 | TSC offset subtracts time spent in root (02 10.2) | CPUID always exits on both vendors; under nested virtualization each exit is also an L0 round trip, so the delta is large and not hidden; wall-clock sources other than the TSC are not corrected; cache and TLB side channels are not hidden |
| 8 | Detect by faults: `RDMSR` of VMX MSRs, unknown MSRs, bad `XSETBV` | S1 (these are CPL 0 instructions) | `#GP(0)` injected exactly as a CPU without the feature would (I-F10, I-F11); user-mode attempts fault in hardware before any exit | an unknown difference in which MSRs exist is a tell |
| 9 | `QUERY` the control device as a reader, to learn that an HV runs | S2 | reader output is limited to ABI, state, notice id; vendor and features are owner-only (2.5) | existence of the device and driver is visible to admin (name hiding is 02 10.2 and the hiding document) |
| 10 | Open the control device and send IOCTLs | S2 | ACL, owner role, `SeDebugPrivilege`, cookie, state check (2.1, 2.2); no pointer in any input; fuzzed parser (8) | S2 = S1; a sample that reads the client's memory has the cookie |
| 11 | Race START/STOP/cleanup | S2 | `control_mutex`, owner re-check after the lock, cleanup via work item (2.1) | |
| 12 | Corrupt hypervisor memory through the identity map | S1 | v1: software deny-list for reads, canaries and audits; stage 7: nested-page protection of classes H and R (section 6) | in v1 S1 can write any hypervisor page. Root code can be redirected through class G pointers (6.3). DMA and S1 control of the outer device models are not stopped by nested paging |
| 13 | Corrupt HV memory from user mode | S3 | no path: no user-mode access to physical memory (`\Device\PhysicalMemory` is closed to user mode, memory); no user-mode mapping of any ring or arena (no zero-copy ring in v1) | via a vulnerable driver this is S1 |
| 14 | Starve the log: flood normal events (syscalls, accesses) | S3 | per-class token buckets (4.2), critical reserve, session cap; exact loss counters | detail is lost, and loss is reported, not hidden |
| 15 | Starve the critical records: make many exec-after-write or scope events | S3 | critical bucket separate from the reserve; `EV_LOST` from the reserve; page contents are in the arena, not the ring | a flood of distinct pages exhausts the arena (`SNAPSHOT_DROPPED`); the sample can force loss of later captures. The first captures survive (drop-newest) |
| 16 | Race the watch table: write on one CPU while another executes the same page; hammer a page that is `BUSY` | S3 | idempotent transitions, CAS state, stale-violation rule (02 3.3); strict sync before an arm returns; **Rule F1 below** | a multi-generation capture can miss a transition inside the lazy-sync window (02 3.4) |
| 17 | Make one instruction touch many watched pages (gather, `rep movs`, `xsave`) | S3 | per-instruction grants up to 8 (03 8.7 S3) | **Rule F1 below**: overflow must release, not bugcheck |
| 18 | Exit-rate flood: CPUID loop, watched-page ping-pong | S3 | per-page and global exit budgets shed watches, never stop the guest (02 3.6) | CPUID exits cannot be avoided; the sample slows its own VM, as it can natively with a busy loop |
| 19 | Copy code to a fresh page; remap from disk; copy-on-write the hooked page | S3 | write-then-execute catches the destination; hooks are GPA-keyed; revalidate (02 5.6) | automatic re-hook is not provided |
| 20 | Spawn many children / inject to evade scope | S3 | `follow_children` is explicit; scope table has 16 entries; excess is counted | injection into a non-scoped process is only logged (02 2.4) |
| 21 | Reuse PID or CR3 after exit | S3 | create-time check, ZOMBIE state (02 2.2) | |
| 22 | Exploit the driver through an IOCTL parser bug | S2 | every length checked before any read; counts multiplied in `u64`; no embedded pointers; output zeroed; PURE parser fuzzed (8) | |
| 23 | Read the crash dump or memory dump for the token | S1 | token redacted in the bugcheck callback's copy; per-session | a full memory dump contains the live token until STOP |
| 24 | Use the hook/emulation paths to read hypervisor secrets via a forged page table entry | S1 | `HV_PA_SET` deny in `hv_host_read_phys` and `READ_GPA` (3.6) | |
| 25 | Write the hypervisor's `ops` or `np_format` pointers (class G) to run code in root | S1 | v1: pointers are in `.rdata`/const tables and the audit (6.5); stage 7: root control block in a class R page | in v1 S1 can obtain root execution. This is why S1 is out of scope |

### 5.3 Rule F1: a sample in user mode must never reach `hv_root_fatal`

The fatal path (03 11.3) exists for internal bugs and hardware conditions. A user-mode sample must not be able to turn a fatal into a denial of service of the whole analysis VM. I classify each reason of 03 11.2 by what can produce it:

| Reason | Source | Required handling |
|---|---|---|
| `UNKNOWN_EXIT`, `ENTRY_FAILURE`, `RESUME_FAILED`, `VMXOFF_FAILED`, `VMREAD_FAILED`, `VMWRITE_FAILED`, `INVEPT_FAILED`, `NP_MISCONFIG`, `TABLE_CORRUPT`, `HOSTAS_BAD`, `ROOT_FAULT`, `ROOT_STACK`, `ASSERT`, `NO_NRIP`, `FORCED_CONTROL_UNHANDLED`, `SCE_STATE`, `EVENT_STATE`, `EVENT_COLLISION`, `UNLOAD_FAILED`, `UNLOAD_WHILE_VIRTUALIZED` | hardware or hypervisor bug | fatal, as 03 |
| `TRIPLE_FAULT`, `SHUTDOWN` | guest kernel code (S1) | fatal; the machine would have reset natively |
| `HV_PAGE_TOUCHED` | S1 only, with nested-page protection on | fatal with class, GPA, RIP |
| `NP_UNRESOLVED` | coverage is the whole MAXPHYADDR (03 5.5), and a guest physical address above it cannot exist: guest paging faults on reserved bits first. So only internal corruption reaches this | fatal |
| `UNKNOWN_MSR_POLICY` | the MSR policy table is total (default `#GP`), so only table corruption reaches this | fatal |
| `LIVELOCK` (03 8.9: more than 16 identical NP faults on a vCPU, or `BUSY` for 100 ms) | **reachable from S3**: two user threads, one writing to a watched page and one executing from it, make a vCPU fault repeatedly on the same RIP and GPA when another CPU flips the state back between each retry; a CPU-starving sample can also hold the preempted control thread inside `BUSY` | **must not be fatal** for any case in which the handler made a state transition: that case is counted against `pingpong_budget` and ends in `RELEASED` + `EV_PAGE_RELEASED`. The guard is fatal only for the case no sample can produce: a fault repeated with no transition possible and no other CPU involved (an internal bug). `BUSY` windows are held at DISPATCH_LEVEL on a pinned CPU (a user thread cannot preempt them) and shorter than 50 microseconds; a root `BUSY` retry is not fatal, it resumes and re-faults |
| `STEP_OVERFLOW` (03 8.7 S3: more than 8 grants for one instruction) | **reachable from S3** with an AVX-512 gather that spans more than eight watched pages | **must not be fatal**: release the pages beyond the limit with `EV_PAGE_RELEASED(reason=STEP_OVERFLOW)` and retry |

This is rule F1 on 02 3.3, 03 8.7 and 03 8.9. As written, 03 makes the last two reasons fatal. I record that in open question Q4 and follow 03 where it names a type or an interface; the behaviour change is a handler rule, not an interface change. Test: the stage-1 and stage-2 acceptance runs include a multi-thread write/exec ping-pong on one watched page, a gather across ten watched pages (on hardware that has it) and a CPU-starvation load, and none may bugcheck (section 8).

Corollary F2: a rate or a budget is never fatal. A budget runs out, a record is dropped, a watch is released; the guest keeps running.

Corollary F3 (root trusts nothing in class G): see 6.3.

### 5.4 Detection vectors, collected

For the owner's requirement 5 ("hide, clearly labelled best-effort"): the measures and their limits are in 02 section 10 and the table rows 5 to 9 above. This document adds only the interface-side items: the hypercall channel leaks nothing to S3 (3.2); `QUERY` is minimal for non-owners; the control device name, driver name and pool tag are visible to an administrator-level sample (the hiding document owns names; this document only requires that the device name and the pool tag are configuration, 03 14.4 Q3). Hiding is always reported with the level actually achieved (`hide_level_effective`), never the one requested.

---

## 6. Self-protection of the hypervisor's own pages in the nested tables

### 6.1 Goal and non-goals

Goals: (a) a bug in our control plane or in a Windows driver that writes through a stray pointer into hypervisor memory is caught at the instant of the write, with the RIP, instead of corrupting a VMCS later; (b) S1 cannot read or modify the pages root depends on without producing a diagnosable fault; (c) the hypervisor's secret state is not readable through the identity map. Non-goals: stopping DMA (device models in the parent write guest RAM without passing through our tables; nested paging does not govern them), stopping S1 from using the control plane's own legitimate access (it can UNLOAD with the token), SMM, and anything the parent can do.

### 6.2 Page classes and the hypervisor physical set

03 5.5 carries a hole list in `HV_NP` "so stage 7 can unmap them without a layout change". This section defines it. `core/pa_set.c` (PURE) holds a sorted array of `{u64 pa; u32 pages; u8 class; u8 object}` built at START as each object is allocated. `HV_NP.holes` is this set. It is read by `hv_host_read_phys` and `READ_GPA` (R5, from v1), by `np.c` when building leaf entries, and by the NP-fault handler for `HV_PAGE_TOUCHED`.

| Class | Meaning | Objects (03 5.3) | NP mapping with protection on |
|---|---|---|---|
| H | hardware and root only; the guest never needs it | VMXON region, VMCS; VMCB, HSAVE, host VMCB; MSR bitmap, MSRPM, IOPM; host stacks and IST fault stack; the one-page host GDT/IDT/TSS image; host address-space tables | read-only alias of the zero frame: guest reads return zeros, guest writes fault |
| R | root writes, the guest only reads | event ring data and `HV_RING_HDR`, snapshot arena slots, flight recorders, crash records, `HV_CPU_STATS`, the PA-to-VA page map and RAM range table | identity, read-only, no-execute |
| G | the control plane and root both need to write | `HV_GLOBAL`, `HV_VCPU` (until split, 6.3), NP tree and split pool, watch table and scope table, `HV_RING_CTL`, snapshot bitmap, `HV_CFG_EPOCH`, hook shadow pages, the fatal-guest stack | identity, read/write, no-execute |
| image | the driver image | `.text` and `.rdata` of the driver | identity, read-only, execute allowed for `.text`; `.data` is class G |
| zero | one hypervisor page that is all zero | one page, class R | the target of the class H alias |

Why an alias rather than not-present. The crash-dump writer, the hibernation writer and memory-scanning tools read all physical pages of the guest. A not-present entry would turn their read into an NP fault in root, and a fault inside a bugcheck dump would be a second bugcheck. Reads of class H pages therefore return zeros silently. Class H contents are not needed in a dump: the crash record copies the relevant VMCS/VMCB state into class R memory (`ops->crash_capture`, 03 11.3). Writes to class H or R pages, and any execute from a non-image page, produce a nested-page fault that root classifies through `HV_PA_SET`. Without a concurrent attacker, a write is a bug in Windows or in our driver, and the handler ends in `hv_root_fatal(HV_PAGE_TOUCHED)` with `P1` carrying the class and object, `P2` the RIP, and the crash record holding GPA, CPL, CR3 (only tier S1 can cause it; S3 has no path, consistent with rule F1).

Hardware facts this relies on (memory, **unverified**): nested-table translation applies to guest accesses only, not to the processor's own accesses to the VMCS, VMCB, HSAVE, MSR bitmaps, IOPM and to the nested tables themselves (these use host-physical addresses); and root-mode accesses are not subject to nested translation. If either fails, class H cannot be hidden and the section reduces to software enforcement.

### 6.3 What root does not trust (rule F3)

Root treats every class G byte as input from an attacker:
- No control-flow value comes from class G memory in the final design: `ops`, `HV_ANALYSIS_OPS`, `HV_NP_FORMAT`, `host_cr3`, the token and leaf copy used by root, and the stack bounds live in one per-CPU **root control block** (`HV_ROOT_CB`, class R, one page) written before launch. 03 5.2 puts the equivalent fields (section A of `HV_VCPU`, "read-only after creation") in the same structure as fields the control plane writes (`state`); splitting them is a prerequisite of stage-7 protection (open question Q6). Until then the `ops` tables are `const` data in `.rdata`, and an audit (6.5) compares a hash of them.
- Indices and counts read from class G memory are range-checked before use: watch table slot index (mask), `snapshot_slot` (`< snapshot_slots`), scope table length, ring `tail` (4.2 step 2), cfg epoch buffer selection (`& 1`).
- `HV_CFG_EPOCH` contains no pointers: filters are inline arrays.
- Root's own read-only walk of the NP tree validates each entry's PA through the page map (class R) before dereferencing; an entry naming a page the map does not know is `TABLE_CORRUPT` (fatal, internal or S1).

### 6.4 Enforcement levels and when each is on

| Level | What | Default |
|---|---|---|
| L0 software | `HV_PA_SET` deny in `hv_host_read_phys` and `READ_GPA`; canary words at the ends of ring pages; poison-on-free; `HV_ASSERT`s on magic fields | always, from M1b |
| L1 audit | the sync agent hashes the root-critical constants (ops tables, `HV_NP_FORMAT`, the root control block when it exists) and the host address-space top entries every second (03 6.1 drift audit); a mismatch is `EV_DIAG(TABLE_AUDIT)` and fatal in checked builds | always, from M1b |
| L2 nested-page protection | classes H, R, G and image mapped as in 6.2 (`HVS_PROTECT_HV_PAGES`) | off in M1; on in checked builds on the test VM from the stage-1 gate (it is the cheapest way to find a stray write of our own); default on from stage 7 |

Costs and mechanics of L2.
- *Table cost.* To map a 4 KiB hypervisor page differently from its neighbours, its 2 MiB (or 1 GiB) leaf must be split. The allocator of 03 5.3 takes classes H and R from a few 2 MiB-aligned contiguous chunks where it can (`MmAllocateContiguousMemorySpecifyCache`-style, **unverified** success at run time on a fragmented system), so most protection needs no split; otherwise each page may consume one split page from the pool. The pool is sized for this (`split_pool_pages` default 2048 against about 30 hypervisor pages per CPU).
- *Granularity.* Every protected object is allocated page-granular and page-aligned (size a multiple of 4096). A pool block smaller than a page can share its page with another driver's data and cannot be protected; `ExAllocatePool2` returns page-aligned blocks for requests of a page or more (memory, **unverified**), and the contiguous allocators do.
- *Ordering.* L2 entries are installed at START step 8 (before `RUNNING`), and removed only when every CPU is DISABLED (03 9.2), i.e. together with freeing. A partial rollback with CPUs still virtualized keeps protection until the last one is off. Freed class H/R/G pages are zeroed before release.
- *Debuggers.* A kernel debugger that sets a breakpoint in the driver's `.text` writes to a protected image page and would end in `HV_PAGE_TOUCHED`. L2 is off in the bring-up configuration of `BRINGUP.md`, which uses a kernel debugger.
- *Memory types.* On Intel the alias and every split entry take the memory type from the MTRR arithmetic like any other entry; the zero frame is write-back.

### 6.5 Residual weaknesses, in order of importance

1. Class G is writable by S1: the NP tree, the watch table, the scope table, `HV_GLOBAL` (including the token copy the control plane uses). S1 can therefore edit the nested tables themselves and disable the analysis, or read the token and unload. A later hardening (a root-mediated NP update service with scalar arguments, which would make the NP tree class H) is possible within the interface of section 3 and is left to a later design.
2. DMA, as stated.
3. In v1 (L0 and L1 only) nothing stops S1 from writing a VMCS or class H page; the VMCS is architecturally opaque in memory, and a write to it before VMCLEAR has undefined effect. The audit (L1) and the canaries make most corruptions visible at the next exit as a validation failure rather than a silent change.
4. A guest read of a class H page returns zeros, which is itself an observable difference from a native machine for S1 (a sample that scans all of physical memory sees zero pages that Windows reports as allocated). This is accepted; the alternative (identity read access to secrets) is worse.

### 6.6 Acceptance for this section

With L2 on in a checked build on the AMD nested host: a driver test writes one byte into each of a ring page, an arena slot, a VMCB page, an NP table page (this one must succeed), and the driver `.text`; the first three and the last end in `HV_PAGE_TOUCHED` with the right class in `P1`; reads of the VMCB page return zeros; a physical read of each through `READ_GPA` is denied; 1,000 START/STOP cycles with L2 on show no leaked protection (after STOP, every former hypervisor page is read/write/execute identity again and the kernel can allocate and use it).

---

## 7. What the operator is told and must confirm

### 7.1 The policy

Owner's policy: this driver is for a throwaway VM. Loading it on a real machine is allowed only as an explicit, warned, not-recommended choice, and is never a default. The mechanisms below enforce that mechanically in the driver and in the client; text alone is not enforcement.

Already in the tree and kept: `build.ps1 -VmOnlyAcknowledged` (the build refuses without it; `tools/release_check.py` requires that literal); `aletheia.inf` `StartType = 3` (demand start, never auto-start; the INF comment says so); `BRINGUP.md` title "throwaway VM only"; the README status section; `docs/limits.md` ("experimental source, not signed, not loaded, excluded from release artifacts"); the repository README line "debugger, not a sandbox". None of these is relaxed. The installer and INF never write the real-machine opt-in (7.3).

### 7.2 What the driver can and cannot know

`DriverEntry` classifies the environment from the probe data (03 4.2 `parent_present`, `parent_kind`) into `HV_ENV_VM_GUEST` (a parent hypervisor is reported), `HV_ENV_BARE_METAL` (none reported), `HV_ENV_HV_ROOT` (a Hyper-V parent whose partition privileges identify the root partition; the bit position is **unverified**) or `HV_ENV_UNKNOWN`. This is advisory and can be wrong in both directions: a VM whose hypervisor masks `CPUID.1:ECX[31]` looks like bare metal (extra friction, safe direction); a bare-metal Windows with Hyper-V enabled looks like a guest (the root partition case, which START refuses anyway because VMX or SVM is already in use, 03 12.1). The driver cannot know that a VM is disposable, has a snapshot, or holds nothing of value. That is why the acknowledgement is required in every environment and is a human decision.

### 7.3 START gates

START performs, in this order, after the generic checks of 2.2:

| # | Gate | Refusal |
|---|---|---|
| 1 | `ack_notice_id == HV_NOTICE_ID` (the notice text the client displayed is the current text) | `HV_ERR_ACK_REQUIRED`, `vendor_code = 2` |
| 2 | `ack_flags` contains `HV_ACK_THROWAWAY_VM` or `HV_ACK_REAL_MACHINE` | `vendor_code = 1` |
| 3 | `env_class == HV_ENV_HV_ROOT`: refuse always | `vendor_code = 5` |
| 4 | `env_class` is `BARE_METAL` or `UNKNOWN`, or any environment with `HV_ACK_REAL_MACHINE`: all of (a) registry opt-in, (b) `HV_ACK_REAL_MACHINE`, (c) `ack_phrase` equals `QUERY.confirm_phrase` | `vendor_code = 4` (a), `1` (b), `3` (c) |
| 5 | With a real-machine acknowledgement: `HVS_KEEP_ON_CLOSE` is refused | `STATUS_INVALID_PARAMETER` |

(a) The opt-in is a REG_DWORD `AllowRealMachine = 1` under the service's `Parameters` key, read by the driver at each START. It is created by an administrator by hand. The installer, the INF, the client and the build never write it. (c) `confirm_phrase` is `"REAL-MACHINE-"` plus eight hex digits from a random value generated at driver load, returned only to the owner and only when (a) holds. A human must therefore read the phrase from the client's dialog and type it; a script can echo it, but it has to be written to do so deliberately. This is a speed bump, not a security boundary.

### 7.4 What the client must do

Requirements on the workbench and CLI (the plan that owns them is `docs/suite-plan/08`, T08-M8 provider policy; this mirrors its rule for the "this machine" provider: no acknowledgement gives a typed error naming the risk, and it is never the default provider, even when no other is available):

1. Show the notice text (below) in a modal dialog or an interactive prompt before the first START of a session, from the constant carried in the abi header (so the text the user sees and `HV_NOTICE_ID` cannot drift). A command-line client needs an explicit long flag (for example `--hv-i-understand-this-is-a-throwaway-vm`) and a second, different flag for the real-machine path.
2. Never set `HV_ACK_THROWAWAY_VM` or `HV_ACK_REAL_MACHINE` from a saved preference, a config file default or an environment variable.
3. Record the acknowledgement in the trace: `Header.environment.isolation` is the VM provider's value for the VM path (for example `disposable-sandbox`) and `this-machine` for the real-machine path, with a `DIAG` line `hv.real_machine_acknowledged`, matching the `local.no_revert` diagnostic the plan prescribes for that provider. The driver emits `EV_SESSION(start, ack_flags, env_class)` as the first record so the log carries the provenance independent of the client.

### 7.5 The notice

`HV_NOTICE_ID = 1`. The abi header carries `HV_NOTICE_TEXT_VM` and `HV_NOTICE_TEXT_REAL`; any edit raises `HV_NOTICE_ID`. Text (plain; the repository's tone):

```
Aletheia HV: read before you start

This driver puts a hypervisor underneath Windows on every processor of this
computer. It has not been validated on real hardware. A bug in it stops the
whole machine at once (a blue screen, or a reset with no screen), and anything
unsaved is lost.

It is meant for a throwaway virtual machine: one you have a snapshot of, that
holds nothing you need, and whose network access you have decided on.

Loading it required test signing or another way to run an unsigned driver. That
setting lowers the security of this Windows installation.

It does not contain the sample. A sample that runs as administrator, or that gets
into kernel mode, can find the hypervisor, disable it or crash it. Your
containment is the outer virtual machine and its snapshot, not this driver.

When you are done, stop the session and revert the snapshot.

[ ] This machine is a disposable virtual machine and I accept the above.
```

Real-machine addition (shown instead of the checkbox, and only after the opt-in exists):

```
THIS MACHINE DOES NOT LOOK LIKE A VIRTUAL MACHINE, OR IT CANNOT BE VERIFIED.
Starting the hypervisor here is not recommended. If it fails you can lose work
and corrupt open files. A kernel-mode sample can take over the whole computer
through it. Type the confirmation phrase shown by the driver to continue: ________
```

### 7.6 Also communicated

- `QUERY` returns `notice_id`, `env_class` and the real-machine flag so a client can render the right dialog before sending START.
- `BRINGUP.md` (rewrite, owner T) carries: the same notice, the standard-user advice for the sample (5.1), the decode of bugcheck code `HV_BUGCHECK_CODE` and `P1..P4` (03 11.2), and the statement that a crash dump of an analysis VM contains the session token until STOP.
- A failed START reports the exact refusal reason in `HV_REPORT` (never a bare `STATUS_UNSUCCESSFUL`), so the operator is told what to change.

---

## 8. Verification for this document's items

User-mode harness (owner T; compiled with plain `cl`; these join the list of 03 14.1):

| Area | Test |
|---|---|
| IOCTL parser (`core/ioctl_parse.c`) | structure-aware fuzz: for every IOCTL, mutate each header field, each length, each count; random bytes; sizes `in_len` in `0..70000`. Properties: never reads past `in_len`; never computes an offset with unchecked overflow; output size never exceeds the caps; `Information == 0` on every error; deterministic status per class of error. 10^6 cases per IOCTL in CI |
| Acknowledgement logic | table-driven: every environment x flags x registry x phrase combination against the gates of 7.3 |
| Ring protocol (`core/ev_ring.c`) | producer and consumer interleavings with a model checker or randomized scheduler: no record lost between ack and replay; `seq` gap implies `EV_LOST`; corrupted `tail` never makes the producer write outside the ring; group atomicity; critical reserve; token bucket arithmetic; `lost_total` exact |
| Drain | ack beyond last returned is rejected; replay returns the same bytes; merge order; `max_records` never splits a group |
| Guest reader (`hv_host_read_phys`, `gva_walk`) | hostile page tables: entries naming MMIO, `HV_PA_SET` pages, pages above MAXPHYADDR, reserved bits, loops; budgets; zero-fill on failure |
| `HV_PA_SET` | insert, overlap rejection, lookup, class query |
| Hypercall decode | the six checks of 3.2 in order, with every combination of leaf, CPL, token, service, cpu index, state; the return register convention; signature check |
| Converter | golden drain files to expected `.altrace` events byte for byte; every malformed header and continuation case |
| Fatal classification | a table test that `hv_core_exit` handlers, driven by the state machine with synthetic faults, never call `hv_root_fatal` for the sample-reachable cases of 5.3 (ping-pong, `BUSY`, step overflow, budget exhaustion) |

Guest-side (stage-1 and stage-2 acceptance additions):
- A ring-3 test program issues, in a loop: CPUID with random leaves including a guessed leaf with and without a guessed token, `VMCALL`/`VMMCALL`, `RDMSR`/`WRMSR` of absent MSRs (expect `#GP`), `XSETBV` with bad values, and compares the exception record with a run without the hypervisor.
- A ring-3 stress program: two threads ping-pong on one watched page; ten pages touched by one gather instruction where available; one thread per CPU at maximum priority while the control thread arms. No bugcheck, drops counted, session continues.
- `ioctl_fuzz` running in the VM under Driver Verifier (special pool, force IRQL, low resources) against the real device with the owner, a reader and a no-privilege handle.
- A client that kills itself mid-DRAIN: events are recovered with `HVD_REPLAY` by the next client after ATTACH.
- Section 6.6 for L2.

---

## 9. Resolution of audit findings and findings made while writing this document

Audit findings that fall inside this document:

| Id | Resolved by |
|---|---|
| I-F6, A-F16 (hypercall without CPL check, ABI mismatch, guest pointer cast) | 3.2 to 3.3: one convention, CPL 0 + token, no pointer in any service; `DRAIN_EVENTS` removed |
| I-F22 (START/STOP races, device not exclusive) | 2.1 owner role, `control_mutex` re-check, cleanup via work item |
| A-F18 (QUERY reports nothing for AMD) | `HV_QUERY_OUT` carries vendor, features, flags |
| I-F26 (READ_GPA range validation, root must not print) | 2.5 READ_GPA rules; rings and flight recorder instead of printing (03 11.5) |
| I-F10, I-F11, A-F10e (faults from pass-through) | 5.2 rows 5 and 8, enforced by 03 |
| I-F20 (VMX still advertised) | 5.2 row 5 |
| I-F26, A-F19 (`DbgPrintEx` in root) | no printing path exists in the interfaces of this document |

Findings not in the audits, found while designing the interfaces (each is handled above and listed again as a question where it touches 03):

1. Forwarding a foreign `VMCALL` from root lets a ring-3 sample issue arbitrary parent hypercalls unless the forward is conditioned on CPL 0 (3.5, R3).
2. `LIVELOCK`, `STEP_OVERFLOW` and a `BUSY` wait are fatal in 03 and 02, and a user-mode sample can trigger each (5.3, rule F1).
3. An administrator-level sample is a kernel-mode sample under test signing (5.1); no tier S2 guarantee exists.
4. The guest-memory walker, following a guest-writable page table, can read hypervisor pages (the token, VMCS) into events or snapshots (3.6 R5).
5. A DRAIN that consumes on copy-out loses captures when the client dies or the buffer is invalid (4.5).
6. A blocking DRAIN wait can leave a thread unkillable (2.5, bounded to one second).
7. Non-owner `QUERY` would reveal vendor, features and parent kind (2.5).
8. `ops` and `np_format` pointers in guest-writable memory are a root code-execution primitive for S1 (6.3).
9. The bugcheck callback's copy of `HV_GLOBAL` would put the token in secondary dump data (3.3).
10. A not-present nested entry for hypervisor pages would turn a crash-dump read into a second bugcheck; hence the zero alias (6.2).
11. `release_check.py` counts `IOCTL_ALETHEIA_(START|STOP|READ_GPA)` prefixes in `driver.c`; extra IOCTLs must avoid those prefixes and the defines move to the abi header (2.3).

---

## 10. Unverified items and open questions

### 10.1 Unverified (memory, not checked against a manual or a run)

1. `STATUS_REQUEST_NOT_ACCEPTED` as the status for a refused acknowledgement (any distinct status works).
2. A test-signed or self-signed driver loads in test-signing mode for any administrator (5.1).
3. `\Device\PhysicalMemory` is not openable from user mode on current Windows (5.2 row 13).
4. Hyper-V rejects a hypercall issued from CPL > 0 (3.5), and what it does with a `VMCALL` executed by an L1 hypervisor in VMX root (03 14.3 item 8).
5. Nested translation does not apply to the processor's own accesses to the VMCS, VMCB, HSAVE, MSR bitmaps, IOPM and nested-table pages, nor to root-mode accesses (6.2).
6. `ExAllocatePool2` returns page-aligned blocks for requests of a page or more; contiguous allocation of 2 MiB-aligned chunks succeeds on a running system (6.4).
7. `BCryptGenRandom` from a driver at PASSIVE (03 14.3 item 12).
8. Partition-privilege bit used to identify the Hyper-V root partition (7.2).
9. Behaviour of an in-flight IOCTL against `IRP_MJ_CLEANUP` of the same file object (2.1: the design assumes they can overlap).
10. A device object under `\Device` is not reachable by SMB-style remote opens (2.1).
11. `KeDelayExecutionThread` granularity of about 2 ms is attainable for the DRAIN wait; if not, the wait is longer-grained, which only affects latency.
12. The AMD `cpl` field of the VMCB and the Intel SS access-rights DPL give the guest CPL at the time of the exit (03 10.1 relies on the same fact).

### 10.2 Open questions

Where 03 disagrees with what is needed, I followed 03 for structure and interface and list the problem here.

- **Q1.** 03 10.1 return register convention is self-contradictory (R1). I used EAX status, `EBX:EDX` signature. C must confirm and fix 03 10.1.
- **Q2.** Service check order (R2). Returning an error after a valid token is safe; 03 returns native data.
- **Q3.** Foreign `VMCALL` forward needs the CPL condition (R3); 03 12.3 does not say it. If the parent does not need the forward at all (the call fails identically), the simplest answer is `HV_FHC_UD`; that is a test on the Intel nested environment that does not exist yet.
- **Q4.** `LIVELOCK` (03 8.9), `STEP_OVERFLOW` (03 8.7 S3) and the `BUSY` wait (02 3.3) are fatal in the text and reachable from user mode (5.3). Rule F1 asks the owners of `hv_core_exit` and `watch_sm.c` to degrade instead. The `BUSY` window at DISPATCH_LEVEL also changes 02 3.4 step 3 (the CAS to `BUSY` and the PTE store happen at raised IRQL on one CPU).
- **Q5.** Undrained events at a power transition or a client crash are lost (4.7). A fix needs rings that survive STOP, which conflicts with 03 5.3.
- **Q6.** `HV_VCPU` (03 5.2) mixes fields written only at creation (read by root) with fields the control plane writes. Nested-page protection (6.3) needs the root-read fields in a separate class R page (`HV_ROOT_CB`). This is a layout change owned by C and a prerequisite of stage-7 protection, not of the v1 interfaces.
- **Q7.** The owner asked for a "per-boot secret"; 03 chose per session. I kept per session (R4) because it is strictly stronger. Confirm.
- **Q8.** Owners for: `tools/release_check.py` (reads the IOCTL defines from `driver.c` today; the abi header move must update it in the same change), `docs/suite-plan/08` T08-M14 (its offline input changes from an `HV_EVENT_LOG` image to a file of drain replies), and the `.altrace` side: unknown `size` on `MemoryAccess`, optional `hv` fields for group, stage, generation and gpa, and an `EV_THREAD`-fed `THRD` mapping. I did not read the `.altrace` writer, so the mapping table in 4.8 is a proposal.
- **Q9.** Cookie continuity across suspend and resume (03 9.5): I keep the cookie, regenerate the token and leaf. The client must tolerate that `DRAIN` after resume returns the `EV_SESSION(resumed)` record first.
- **Q10.** Device-name randomization (02 10.2) needs a bootstrap device for START and a session device afterwards. The owner model of 2.1 is per device. I kept the interface name-agnostic; the hiding document must say how ownership transfers.
- **Q11.** `HV_BUGCHECK_CODE` value (03 11.2, unchanged).
- **Q12.** Mapping syscall threads to thread ids needs thread-create and exit records that 02's type list does not have (`EV_THREAD`, 4.1, proposed).
- **Q13.** `ATTACH` and the `HVSTOP_ORPHAN_FORCE` path are interfaces neither 02 nor 03 mention. They exist only to make `HVS_KEEP_ON_CLOSE` recoverable. If the owner does not want that flag, both can be deleted.
- **Q14.** Is the real-machine path (7.3) wanted in v1 at all? The owner's policy permits it as an explicit, warned choice. The driver cannot validate it (no Intel hardware, no bare-metal AMD test machine; 03 12.6). I implemented the gate, not a claim that it works. It can be compiled out without changing any other interface.
- **Q15.** `HV_MAX_SESSION_BYTES` default of 256 MiB and the per-IOCTL caps are placeholders for a small test VM.
