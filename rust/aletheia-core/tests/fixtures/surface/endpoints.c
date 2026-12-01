// Call-site endpoint fixture (suite plan T20-P3, accepted against by
// T20-M2). Built by tests/surface_msvc.rs as an x64 DLL with no entry point
// and no CRT, at /Od and /O2; it is parsed, never loaded or run.
// expected/endpoints.json is its manifest.
//
// Each exported `fixture_*` function makes one kind of registration call
// with constant arguments, so the endpoint rules of T20 section 4.4 can read
// them from the call site:
// - a named pipe with PIPE_REJECT_REMOTE_CLIENTS;
// - a window class from a WNDCLASSEXW built on the stack;
// - a service from a global SERVICE_TABLE_ENTRYW array, whose ServiceMain
//   registers a control handler;
// - an ncalrpc protocol sequence and endpoint;
// - an RPC interface through RpcServerRegisterIf3, with flags, a security
//   callback, and no security descriptor. The interface structure is declared
//   by hand below, so no MIDL is needed;
// - an out-of-process COM class object through CoRegisterClassObject;
// - a device client: CreateFileW on a device path, then DeviceIoControl;
// - a pipe whose name wsprintfW builds at run time, which no rule can name.
//
// No Windows header is included. Types and constants are declared here from
// the public Win32 documentation, and the test links against import
// libraries it makes with `lib /DEF`, so no Windows SDK is needed either.
// Every name is fictitious: nothing here talks to a real service or device.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned __int64 u64;
typedef __int64 i64;
typedef unsigned short wchar16;
typedef void *Handle;
typedef long HResult;

typedef struct {
    u32 Data1;
    u16 Data2;
    u16 Data3;
    u8 Data4[8];
} Guid;

// Compile-time layout checks: the array size is negative when one fails.
#define FIXTURE_ASSERT_SIZE(name, type, size) typedef char name[sizeof(type) == (size) ? 1 : -1]

// ---- kernel32 -------------------------------------------------------------

#define PIPE_ACCESS_INBOUND 0x00000001u
#define PIPE_ACCESS_DUPLEX 0x00000003u
#define PIPE_TYPE_BYTE 0x00000000u
#define PIPE_TYPE_MESSAGE 0x00000004u
#define PIPE_READMODE_MESSAGE 0x00000002u
#define PIPE_WAIT 0x00000000u
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008u
#define PIPE_UNLIMITED_INSTANCES 255u
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
#define OPEN_EXISTING 3u
#define FILE_ATTRIBUTE_NORMAL 0x00000080u
#define INVALID_HANDLE ((Handle)(i64)-1)

__declspec(dllimport) Handle __stdcall CreateNamedPipeW(const wchar16 *name, u32 open_mode,
                                                        u32 pipe_mode, u32 max_instances,
                                                        u32 out_buffer_size, u32 in_buffer_size,
                                                        u32 default_timeout, void *security);
__declspec(dllimport) Handle __stdcall CreateFileW(const wchar16 *name, u32 access, u32 share,
                                                   void *security, u32 disposition, u32 flags,
                                                   Handle template_file);
__declspec(dllimport) int __stdcall DeviceIoControl(Handle device, u32 code, void *input,
                                                    u32 input_size, void *output, u32 output_size,
                                                    u32 *returned, void *overlapped);
__declspec(dllimport) int __stdcall CloseHandle(Handle handle);

// ---- user32 ---------------------------------------------------------------

typedef i64(__stdcall *WindowProc)(Handle, u32, u64, i64);

typedef struct {
    u32 cbSize;
    u32 style;
    WindowProc lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    Handle hInstance;
    Handle hIcon;
    Handle hCursor;
    Handle hbrBackground;
    const wchar16 *lpszMenuName;
    const wchar16 *lpszClassName;
    Handle hIconSm;
} WndClassExW;
FIXTURE_ASSERT_SIZE(wndclassexw_is_80_bytes, WndClassExW, 80);

#define CS_VREDRAW 0x0001u
#define CS_HREDRAW 0x0002u

__declspec(dllimport) u16 __stdcall RegisterClassExW(const WndClassExW *window_class);
__declspec(dllimport) i64 __stdcall DefWindowProcW(Handle window, u32 message, u64 wparam,
                                                   i64 lparam);
__declspec(dllimport) int __cdecl wsprintfW(wchar16 *buffer, const wchar16 *format, ...);

// ---- advapi32 -------------------------------------------------------------

typedef void(__stdcall *ServiceMainW)(u32 argc, wchar16 **argv);
typedef u32(__stdcall *HandlerExW)(u32 control, u32 event_type, void *event_data, void *context);

typedef struct {
    const wchar16 *lpServiceName;
    ServiceMainW lpServiceProc;
} ServiceTableEntryW;
FIXTURE_ASSERT_SIZE(service_table_entry_is_16_bytes, ServiceTableEntryW, 16);

__declspec(dllimport) int __stdcall StartServiceCtrlDispatcherW(const ServiceTableEntryW *table);
__declspec(dllimport) Handle __stdcall RegisterServiceCtrlHandlerExW(const wchar16 *service,
                                                                     HandlerExW handler,
                                                                     void *context);

// ---- rpcrt4 ---------------------------------------------------------------

typedef long RpcStatus;
typedef void(__stdcall *RpcDispatchFunction)(void *message);
typedef RpcStatus(__stdcall *RpcIfCallback)(void *interface_handle, void *context);

typedef struct {
    Guid SyntaxGUID;
    u16 MajorVersion;
    u16 MinorVersion;
} RpcSyntaxIdentifier;

typedef struct {
    u32 DispatchTableCount;
    const RpcDispatchFunction *DispatchTable;
    i64 Reserved;
} RpcDispatchTable;

// RPC_SERVER_INTERFACE, as rpcdcep.h lays it out.
typedef struct {
    u32 Length;
    RpcSyntaxIdentifier InterfaceId;
    RpcSyntaxIdentifier TransferSyntax;
    const RpcDispatchTable *DispatchTable;
    u32 RpcProtseqEndpointCount;
    const void *RpcProtseqEndpoint;
    const void *DefaultManagerEpv;
    const void *InterpreterInfo;
    u32 Flags;
} RpcServerInterface;
FIXTURE_ASSERT_SIZE(rpc_server_interface_is_0x60_bytes, RpcServerInterface, 0x60);

#define RPC_C_PROTSEQ_MAX_REQS_DEFAULT 10u
#define RPC_C_LISTEN_MAX_CALLS_DEFAULT 1234u
#define RPC_IF_AUTOLISTEN 0x0001u
#define RPC_IF_ALLOW_LOCAL_ONLY 0x0020u

__declspec(dllimport) RpcStatus __stdcall RpcServerUseProtseqEpW(const wchar16 *protseq,
                                                                 u32 max_calls,
                                                                 const wchar16 *endpoint,
                                                                 void *security);
__declspec(dllimport) RpcStatus __stdcall RpcServerRegisterIf3(
    const void *interface_spec, const Guid *manager_type, const void *manager_epv, u32 flags,
    u32 max_calls, u32 max_rpc_size, RpcIfCallback callback, void *security_descriptor);

// ---- ole32 ----------------------------------------------------------------

#define CLSCTX_LOCAL_SERVER 0x4u
#define REGCLS_MULTIPLEUSE 0x1u
#define S_OK ((HResult)0)
#define E_NOINTERFACE ((HResult)0x80004002u)
#define CLASS_E_NOAGGREGATION ((HResult)0x80040110u)

__declspec(dllimport) HResult __stdcall CoRegisterClassObject(const Guid *clsid, void *unknown,
                                                              u32 context, u32 flags,
                                                              u32 *cookie);

// ---- fixture state --------------------------------------------------------

Handle fixture_last_handle;
Handle fixture_status_handle;
u32 fixture_com_cookie;
volatile u32 fixture_events;

// ---- named pipe -----------------------------------------------------------

__declspec(dllexport) int fixture_start_pipe(void) {
    fixture_last_handle = CreateNamedPipeW(
        L"\\\\.\\pipe\\aletheia_fixture", PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
        4096, 4096, 0, 0);
    return fixture_last_handle != INVALID_HANDLE;
}

// The pipe name exists only at run time, so a rule must report it unresolved.
__declspec(dllexport) int fixture_start_dynamic_pipe(u32 instance) {
    wchar16 name[64];
    wsprintfW(name, L"\\\\.\\pipe\\aletheia_%u", instance);
    fixture_last_handle = CreateNamedPipeW(name, PIPE_ACCESS_INBOUND,
                                           PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                                           PIPE_UNLIMITED_INSTANCES, 512, 512, 0, 0);
    return fixture_last_handle != INVALID_HANDLE;
}

// ---- window class ---------------------------------------------------------

i64 __stdcall fixture_window_proc(Handle window, u32 message, u64 wparam, i64 lparam) {
    if (message == 0x0010u) { // WM_CLOSE
        fixture_events += 1;
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

__declspec(dllexport) int fixture_register_window(Handle instance) {
    WndClassExW window_class;
    window_class.cbSize = sizeof(window_class);
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.lpfnWndProc = fixture_window_proc;
    window_class.cbClsExtra = 0;
    window_class.cbWndExtra = 0;
    window_class.hInstance = instance;
    window_class.hIcon = 0;
    window_class.hCursor = 0;
    window_class.hbrBackground = 0;
    window_class.lpszMenuName = 0;
    window_class.lpszClassName = L"AletheiaFixtureWindow";
    window_class.hIconSm = 0;
    return RegisterClassExW(&window_class) != 0;
}

// ---- service --------------------------------------------------------------

u32 __stdcall fixture_service_handler(u32 control, u32 event_type, void *event_data,
                                      void *context) {
    (void)event_data;
    (void)context;
    fixture_events += control + event_type;
    return 0;
}

void __stdcall fixture_service_main(u32 argc, wchar16 **argv) {
    (void)argv;
    fixture_events += argc;
    fixture_status_handle =
        RegisterServiceCtrlHandlerExW(L"AletheiaFixtureService", fixture_service_handler, 0);
}

const ServiceTableEntryW fixture_service_table[2] = {
    {L"AletheiaFixtureService", fixture_service_main},
    {0, 0},
};

__declspec(dllexport) int fixture_start_service(void) {
    return StartServiceCtrlDispatcherW(fixture_service_table);
}

// ---- RPC ------------------------------------------------------------------

// A server routine shape; the hand-declared interface has no MIDL stubs.
void __stdcall fixture_rpc_dispatch(void *message) {
    (void)message;
    fixture_events += 2;
}

RpcStatus __stdcall fixture_if_callback(void *interface_handle, void *context) {
    (void)interface_handle;
    (void)context;
    return 0;
}

const RpcDispatchFunction fixture_rpc_dispatch_functions[1] = {fixture_rpc_dispatch};

const RpcDispatchTable fixture_rpc_dispatch_table = {1, fixture_rpc_dispatch_functions, 0};

// Interface 6c1e0d3a-7b42-4f0e-9a51-3e2d00a10001 version 1.0 over NDR
// 8a885d04-1ceb-11c9-9fe8-08002b104860 version 2.0.
const RpcServerInterface fixture_rpc_interface = {
    sizeof(RpcServerInterface),
    {{0x6c1e0d3au, 0x7b42u, 0x4f0eu, {0x9au, 0x51u, 0x3eu, 0x2du, 0x00u, 0xa1u, 0x00u, 0x01u}},
     1,
     0},
    {{0x8a885d04u, 0x1cebu, 0x11c9u, {0x9fu, 0xe8u, 0x08u, 0x00u, 0x2bu, 0x10u, 0x48u, 0x60u}},
     2,
     0},
    &fixture_rpc_dispatch_table,
    0,
    0,
    0,
    0,
    0,
};

__declspec(dllexport) RpcStatus fixture_start_rpc(void) {
    RpcStatus status = RpcServerUseProtseqEpW(L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT,
                                              L"aletheia_fixture_lrpc", 0);
    if (status != 0) {
        return status;
    }
    return RpcServerRegisterIf3(&fixture_rpc_interface, 0, 0,
                                RPC_IF_AUTOLISTEN | RPC_IF_ALLOW_LOCAL_ONLY,
                                RPC_C_LISTEN_MAX_CALLS_DEFAULT, 0x10000u, fixture_if_callback, 0);
}

// ---- COM class object -----------------------------------------------------

// 6c1e0d3a-7b42-4f0e-9a51-3e2d00a10002
const Guid fixture_endpoint_clsid = {
    0x6c1e0d3au, 0x7b42u, 0x4f0eu, {0x9au, 0x51u, 0x3eu, 0x2du, 0x00u, 0xa1u, 0x00u, 0x02u}};

typedef struct FixtureFactory FixtureFactory;

typedef struct {
    HResult(__stdcall *QueryInterface)(FixtureFactory *, const Guid *, void **);
    u32(__stdcall *AddRef)(FixtureFactory *);
    u32(__stdcall *Release)(FixtureFactory *);
    HResult(__stdcall *CreateInstance)(FixtureFactory *, void *, const Guid *, void **);
    HResult(__stdcall *LockServer)(FixtureFactory *, int);
} FixtureFactoryVtbl;

struct FixtureFactory {
    const FixtureFactoryVtbl *vtbl;
};

HResult __stdcall fixture_factory_query_interface(FixtureFactory *self, const Guid *iid,
                                                  void **out) {
    (void)iid;
    *out = self;
    return S_OK;
}

u32 __stdcall fixture_factory_add_ref(FixtureFactory *self) {
    (void)self;
    return 2;
}

u32 __stdcall fixture_factory_release(FixtureFactory *self) {
    (void)self;
    return 1;
}

HResult __stdcall fixture_factory_create_instance(FixtureFactory *self, void *outer,
                                                  const Guid *iid, void **out) {
    (void)self;
    (void)iid;
    *out = 0;
    return outer != 0 ? CLASS_E_NOAGGREGATION : E_NOINTERFACE;
}

HResult __stdcall fixture_factory_lock_server(FixtureFactory *self, int lock) {
    (void)self;
    fixture_events += (u32)lock;
    return S_OK;
}

const FixtureFactoryVtbl fixture_factory_vtbl = {
    fixture_factory_query_interface, fixture_factory_add_ref,     fixture_factory_release,
    fixture_factory_create_instance, fixture_factory_lock_server,
};

FixtureFactory fixture_factory = {&fixture_factory_vtbl};

__declspec(dllexport) HResult fixture_register_com(void) {
    return CoRegisterClassObject(&fixture_endpoint_clsid, &fixture_factory, CLSCTX_LOCAL_SERVER,
                                 REGCLS_MULTIPLEUSE, &fixture_com_cookie);
}

// ---- device client --------------------------------------------------------

// CTL_CODE(0x22 FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS).
#define FIXTURE_IOCTL_PING 0x00222003u

__declspec(dllexport) int fixture_send_ioctl(void) {
    u8 input[16] = {0x41, 0x4c, 0x45, 0x54};
    u8 output[16];
    u32 returned = 0;
    int ok;
    Handle device = CreateFileW(L"\\\\.\\AletheiaFixture", GENERIC_READ | GENERIC_WRITE, 0, 0,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (device == INVALID_HANDLE) {
        return 0;
    }
    ok = DeviceIoControl(device, FIXTURE_IOCTL_PING, input, sizeof(input), output,
                         sizeof(output), &returned, 0);
    CloseHandle(device);
    return ok && returned <= sizeof(output);
}
