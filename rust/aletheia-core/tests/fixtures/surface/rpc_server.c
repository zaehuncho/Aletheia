// RPC server fixture (suite plan T20-P5, accepted against by T20-M2 and
// T20-M3). tests/surface_targets_msvc.rs compiles rpc_fixture.idl with MIDL
// (/env x64 /Oicf, once with /protocol dce and once with /protocol all),
// then builds this file and the generated rpc_fixture_s.c into one x64 DLL
// with no entry point, at /Od and /O2. The DLL is parsed, never loaded,
// started, or run: nothing here listens or accepts a call.
// expected/rpc.json is the manifest.
//
// fixture_rpc_register is the one registration site: it names an ncalrpc
// endpoint and passes the MIDL server interface to RpcServerRegisterIf3, so
// the interface is linked from code (T20 section 4.5, "Label"). It never
// calls RpcServerListen. The server routines below only compute on their
// arguments. MIDL_user_allocate and MIDL_user_free use the process heap.
//
// The generated header includes rpc.h and rpcndr.h, so this build needs the
// Windows SDK headers that come with MIDL; the test links against import
// libraries it makes with `lib /DEF` from the manifest, not the SDK's.
// Every name is fictitious.

#include "rpc_fixture.h"

__declspec(dllimport) void *__stdcall GetProcessHeap(void);
__declspec(dllimport) void *__stdcall HeapAlloc(void *heap, unsigned long flags, size_t bytes);
__declspec(dllimport) int __stdcall HeapFree(void *heap, unsigned long flags, void *memory);

#define FIXTURE_RPC_MAX_CALLS 4u
#define FIXTURE_RPC_MAX_REQUEST 0x10000u
#define FIXTURE_CONTEXT_MAGIC 0x41524354u

typedef struct {
    unsigned long magic;
    unsigned long opened;
} FixtureContextState;

static unsigned long fixture_opened;

void *__RPC_USER MIDL_user_allocate(size_t bytes) {
    return HeapAlloc(GetProcessHeap(), 0, bytes);
}

void __RPC_USER MIDL_user_free(void *memory) {
    if (memory != NULL) {
        HeapFree(GetProcessHeap(), 0, memory);
    }
}

// The security callback a real server would use to vet callers; this one
// refuses everyone, and nothing ever calls it. It is not static, so the PDB
// names it.
RPC_STATUS __stdcall fixture_rpc_security(RPC_IF_HANDLE interface_handle, void *context) {
    (void)interface_handle;
    (void)context;
    return RPC_S_ACCESS_DENIED;
}

__declspec(dllexport) RPC_STATUS fixture_rpc_register(void) {
    RPC_STATUS status = RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", FIXTURE_RPC_MAX_CALLS,
                                               (RPC_WSTR)L"aletheia_rpc_fixture", NULL);
    if (status != RPC_S_OK) {
        return status;
    }
    return RpcServerRegisterIf3(AletheiaFixtureRpc_v1_2_s_ifspec, NULL, NULL,
                                RPC_IF_ALLOW_LOCAL_ONLY | RPC_IF_ALLOW_SECURE_ONLY,
                                FIXTURE_RPC_MAX_CALLS, FIXTURE_RPC_MAX_REQUEST,
                                fixture_rpc_security, NULL);
}

long FixtureAdd(handle_t binding, long left, short right, hyper scale, long *sum) {
    (void)binding;
    *sum = left + right + (long)(scale & 0xff);
    return 0;
}

long FixtureEcho(handle_t binding, const wchar_t *text) {
    long length = 0;
    (void)binding;
    while (length < 256 && text[length] != 0) {
        length++;
    }
    return length;
}

long FixtureFill(handle_t binding, unsigned long length, const byte *buffer) {
    unsigned long index;
    unsigned long total = 0;
    (void)binding;
    for (index = 0; index < length; index++) {
        total = total * 31u + buffer[index];
    }
    return (long)(total & 0x7fffffff);
}

long FixtureStore(handle_t binding, const FIXTURE_RECORD *record) {
    (void)binding;
    return record->id ^ record->kind ^ (long)(record->stamp >> 32);
}

long FixtureOpen(handle_t binding, FIXTURE_CONTEXT *context) {
    FixtureContextState *state = (FixtureContextState *)MIDL_user_allocate(sizeof(*state));
    (void)binding;
    if (state == NULL) {
        *context = NULL;
        return 8; // ERROR_NOT_ENOUGH_MEMORY
    }
    state->magic = FIXTURE_CONTEXT_MAGIC;
    state->opened = ++fixture_opened;
    *context = state;
    return 0;
}

void __RPC_USER FIXTURE_CONTEXT_rundown(FIXTURE_CONTEXT context) {
    FixtureContextState *state = (FixtureContextState *)context;
    if (state != NULL && state->magic == FIXTURE_CONTEXT_MAGIC) {
        state->magic = 0;
        MIDL_user_free(state);
    }
}
