/*
 * vmexit_shared.c -- the one object the Intel and the AMD VM-exit dispatchers share.
 *
 * HV-P1a (restructuring only, no behaviour change). The pre-P1a src/vmexit.c defined this
 * latch as a file-static used by both hv_vmexit_dispatch (Intel) and hv_svm_vmexit_dispatch
 * (AMD). Splitting that file into src/intel/vmexit.c and src/amd/vmexit.c leaves the latch
 * with no single backend to live in, so it is defined here, in a core-owned file, with
 * external linkage. It is the same single process-global object with the same initial
 * value; nothing else changed. The comment block below is the original one.
 *
 * Routing (design/03-architecture.md 3.3): g_vmexit_unload_requested is removed when unload
 * becomes per-VCPU state; this file disappears with it.
 */

/* -------------------------------------------------------------------------------------- */
/*  File-local teardown latch                                                              */
/*                                                                                          */
/*  Set by the HV_VMCALL_UNLOAD service; consulted by the dispatcher to return 0 (teardown) */
/*  instead of 1 (resume). A file-static latch keeps vmexit.c from having to add a field to */
/*  the shared VCPU struct (owned by hv.h / driver.c).                                      */
/*  TODO(hv): this is process-global, not per-VCPU. driver.c orchestrates devirtualization  */
/*  across every logical processor, so an orderly unload should broadcast; wire this latch   */
/*  to that broadcast (or move it to per-VCPU state) before relying on it for correctness.   */
/* -------------------------------------------------------------------------------------- */
volatile long g_vmexit_unload_requested = 0;
