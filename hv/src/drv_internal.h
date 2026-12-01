/*
 * drv_internal.h -- what src/driver.c and src/ioctl.c share. Not an interface: no other
 * file includes it.
 *
 * Owner: C (core). Class: PASSIVE (needs the WDK; include <ntddk.h> first).
 */
#ifndef ALETHEIA_HV_DRV_INTERNAL_H
#define ALETHEIA_HV_DRV_INTERNAL_H

/* src/driver.c: the privilege gate of every sensitive operation (kept from the old
 * driver.c, where the audits found it correct). TRUE for a kernel-mode requestor and for a
 * user-mode requestor that holds the debug privilege. */
BOOLEAN HvCallerMayControl(_In_ PIRP Irp);

/* src/ioctl.c */
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH HvDispatchDeviceControl;

#endif /* ALETHEIA_HV_DRV_INTERNAL_H */
