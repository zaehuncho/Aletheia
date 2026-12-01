/*
 * hv/status.h -- HV_STATUS, the only error type below src/ioctl.c (03 11.1).
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 * The numeric values are part of the ABI (they are returned in HV_RSP_HDR.hv_status and in
 * EAX of the CPUID channel), so the enumeration itself lives in abi/aletheia_hv_abi.h and
 * this header adds what only the driver needs: names and the NTSTATUS mapping.
 */
#ifndef ALETHEIA_HV_STATUS_H
#define ALETHEIA_HV_STATUS_H

#include "hv/types.h"
#include "abi/aletheia_hv_abi.h"

/* NTSTATUS values used by the mapping, spelled out so that src/core/status.c stays PURE.
 * src/ioctl.c asserts each one against the WDK's definition. */
#define HV_NT_SUCCESS                       0x00000000u
#define HV_NT_UNSUCCESSFUL                  0xC0000001u
#define HV_NT_NOT_IMPLEMENTED               0xC0000002u
#define HV_NT_INVALID_PARAMETER             0xC000000Du
#define HV_NT_ACCESS_DENIED                 0xC0000022u
#define HV_NT_REVISION_MISMATCH             0xC0000059u
#define HV_NT_INSUFFICIENT_RESOURCES        0xC000009Au
#define HV_NT_IO_TIMEOUT                    0xC00000B5u
#define HV_NT_NOT_SUPPORTED                 0xC00000BBu
#define HV_NT_REQUEST_NOT_ACCEPTED          0xC00000D0u
#define HV_NT_DEVICE_CONFIGURATION_ERROR    0xC0000182u
#define HV_NT_INVALID_DEVICE_STATE          0xC0000184u
#define HV_NT_DEVICE_BUSY                   0x80000011u

/* src/core/status.c */
/* Name of a status ("HV_ERR_BUSY"); "HV_STATUS_UNKNOWN" for a value that is not in the
 * enumeration. Never NULL. */
const char *hv_status_name(HV_STATUS s);
/* NTSTATUS for a status (03 11.1, 06 2.7). A value that is not in the enumeration maps to
 * HV_NT_UNSUCCESSFUL. */
u32 hv_status_to_nt(HV_STATUS s);
/* 1 if `s` is a member of the enumeration. */
int hv_status_is_known(HV_STATUS s);

#endif /* ALETHEIA_HV_STATUS_H */
