/*
 * legacy/legacy_bridge.h -- the one seam between the new core and the legacy sources.
 *
 * Owner: C (core). Class: PURE (declarations only). legacy=1: deleted with the legacy probe.
 *
 * HV-P1b keeps the load-time capability check of the old DriverEntry working while every
 * op of both backends is a stub (design/08-build-plan.md HV-P1: "DriverEntry still probes
 * only"). The check itself is the old code (vmx_check_support, svm_check_support). It is
 * reached through hv_legacy_probe, and its result enters the new session state through
 * hv_core_note_legacy_probe. Both prototypes use only built-in types, so no translation
 * unit ever includes both the legacy header and the new headers.
 * HV-P6 and HV-P7 implement ops->probe_cpu; HV-P12 then calls that instead, and this file,
 * both functions and the legacy probe code go away.
 */
#ifndef ALETHEIA_HV_LEGACY_BRIDGE_H
#define ALETHEIA_HV_LEGACY_BRIDGE_H

/* Run the old single-processor capability check for `vendor` (1 = Intel, 2 = AMD; the values
 * of HV_VENDOR in both the legacy and the new headers) on the executing processor.
 * *virt_supported = 1 if VMX / SVM is usable, *np_supported = 1 if EPT with a 4-level walk /
 * nested paging is offered. Both are 0 for any other vendor. PASSIVE_LEVEL; reads CPUID and
 * MSRs, writes nothing to the machine. Defined in src/core/legacy_driver.c. */
void hv_legacy_probe(unsigned int vendor, unsigned int *virt_supported, unsigned int *np_supported);

/* The other direction: store that result in the new session state (src/core/probe.c), so
 * QUERY reports it. Called once by DriverEntry after hv_core_init. */
void hv_core_note_legacy_probe(unsigned int virt_supported, unsigned int np_supported);

#endif /* ALETHEIA_HV_LEGACY_BRIDGE_H */
