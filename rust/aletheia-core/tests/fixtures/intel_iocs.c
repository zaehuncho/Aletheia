// IOC extraction fixture (suite plan T11-M2 and T11-P2). Built by
// tests/ioc_msvc.rs as a DLL with no entry point and no CRT; it is parsed,
// never loaded or run.
//
// Each exported function returns one IOC string, so the compiler emits a
// `lea` that references it. `ioc_decoy` is exported data that no code
// references. Every network value is reserved for documentation (RFC 2606,
// RFC 5737, RFC 3849), as T17's manifest rule requires.

__declspec(dllexport) const char *ioc_url(void) {
    return "https://update.example.com/gate.php?id=7";
}

__declspec(dllexport) const char *ioc_domain(void) {
    return "cdn.example.net";
}

__declspec(dllexport) const char *ioc_ipv4(void) {
    return "192.0.2.44";
}

__declspec(dllexport) const char *ioc_ipv6(void) {
    return "2001:db8::7";
}

__declspec(dllexport) const char *ioc_email(void) {
    return "ops@example.org";
}

__declspec(dllexport) const unsigned short *ioc_registry_key(void) {
    return (const unsigned short *)L"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater";
}

__declspec(dllexport) const char *ioc_file_path(void) {
    return "C:\\ProgramData\\Updater\\svc.exe";
}

__declspec(dllexport) const char *ioc_device_path(void) {
    return "\\Device\\HarddiskVolume2\\Windows\\Temp\\stage.bin";
}

__declspec(dllexport) const unsigned short *ioc_named_pipe(void) {
    return (const unsigned short *)L"\\\\.\\pipe\\updater_ctl";
}

__declspec(dllexport) const char *ioc_mutex(void) {
    return "Global\\UpdaterMutex42";
}

__declspec(dllexport) const char *ioc_pdb_path(void) {
    return "C:\\build\\updater\\Release\\updater.pdb";
}

__declspec(dllexport) const char *ioc_hash(void) {
    return "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
}

__declspec(dllexport) const char ioc_decoy[] = "http://decoy.example.invalid/unused";
