/*
 * core/launch.c -- putting one processor into the backend and getting it back
 * (design/03-architecture.md 7.2).
 *
 * Owner: C (core). Class: PASSIVE. Includes no WDK header (see session.c).
 *
 * HV-P1b SKELETON: final signatures; both functions return HV_ERR_NOT_IMPLEMENTED and call
 * neither asm_hv_launch (declared only until HV-P11) nor any backend op, so no processor
 * can enter VMX or SVM operation through this file. HV-P11 writes the bodies.
 */
#define HV_FILE_ID 14
#include "hv/core.h"

HV_STATUS hv_cpu_launch(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

HV_STATUS hv_launch_dispatch(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}
