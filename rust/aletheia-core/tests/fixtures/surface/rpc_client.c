// RPC client fixture (suite plan T20-P5, accepted against by T20-M3 and
// T20-M15). Built by tests/surface_targets_msvc.rs with the MIDL-generated
// rpc_fixture_c.c into one x64 DLL with no entry point, at /Od and /O2, for
// /protocol dce (NdrClientCall2 stubs) and /protocol all (NdrClientCall3).
// The DLL is parsed, never loaded or run: nothing here binds or calls.
// expected/rpc.json is the manifest.
//
// The generated client stubs FixtureAdd through FixtureOpen each make one
// NdrClientCall* call for their opnum. The exported fixture_call_* functions
// below call one stub each, and fixture_rpc_bind builds the ncalrpc string
// binding the server's endpoint would accept. Every name is fictitious.

#include "rpc_fixture.h"

__declspec(dllimport) void *__stdcall GetProcessHeap(void);
__declspec(dllimport) void *__stdcall HeapAlloc(void *heap, unsigned long flags, size_t bytes);
__declspec(dllimport) int __stdcall HeapFree(void *heap, unsigned long flags, void *memory);

void *__RPC_USER MIDL_user_allocate(size_t bytes) {
    return HeapAlloc(GetProcessHeap(), 0, bytes);
}

void __RPC_USER MIDL_user_free(void *memory) {
    if (memory != NULL) {
        HeapFree(GetProcessHeap(), 0, memory);
    }
}

__declspec(dllexport) RPC_STATUS fixture_rpc_bind(RPC_BINDING_HANDLE *binding) {
    RPC_WSTR text = NULL;
    RPC_STATUS status = RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL,
                                                 (RPC_WSTR)L"aletheia_rpc_fixture", NULL, &text);
    if (status != RPC_S_OK) {
        return status;
    }
    status = RpcBindingFromStringBindingW(text, binding);
    RpcStringFreeW(&text);
    return status;
}

__declspec(dllexport) long fixture_call_add(RPC_BINDING_HANDLE binding, long left) {
    long sum = 0;
    long status = FixtureAdd(binding, left, 7, 0x100000001i64, &sum);
    return status != 0 ? status : sum;
}

__declspec(dllexport) long fixture_call_echo(RPC_BINDING_HANDLE binding) {
    return FixtureEcho(binding, L"aletheia");
}

__declspec(dllexport) long fixture_call_fill(RPC_BINDING_HANDLE binding, const byte *buffer,
                                             unsigned long length) {
    return FixtureFill(binding, length, buffer);
}

__declspec(dllexport) long fixture_call_store(RPC_BINDING_HANDLE binding, long id) {
    FIXTURE_RECORD record;
    record.id = id;
    record.kind = 3;
    record.stamp = 0x0102030405060708i64;
    return FixtureStore(binding, &record);
}

__declspec(dllexport) long fixture_call_open(RPC_BINDING_HANDLE binding, FIXTURE_CONTEXT *context) {
    return FixtureOpen(binding, context);
}
