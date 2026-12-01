/* Deliberately declare a 64-bit result to exercise consumption of the
 * unspecified half of the actual Win32 DWORD return. Static analysis only. */
__declspec(dllimport) unsigned __int64 GetCurrentProcessId(void);

__declspec(dllexport) unsigned __int64 import_high_result(void)
{
    return GetCurrentProcessId() + 0x1020304050607080ui64;
}

__declspec(dllexport) unsigned import_low_result(void)
{
    return (unsigned)GetCurrentProcessId();
}
