/*
 * tests/harness/poison/ntddk.h -- a WDK header that must never be reached from a PURE file.
 *
 * Owner: T. The user-mode checks put this directory first on the include path
 * (design/07-test-and-bringup.md 2.2 item 2). A header or source that is classed PURE or
 * HOSTABLE and includes <ntddk.h> by any route fails to compile here, with this message.
 */
#error "ntddk.h reached from a file that must compile without the WDK (PURE / HOSTABLE class)"
