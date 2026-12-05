/* Test-only recorder used by the native and recompiled call fixtures. */
typedef struct {
    unsigned callee;
    unsigned argc;
    unsigned long long args[6];
} FixtureCall;

typedef struct {
    unsigned count;
    FixtureCall calls[2];
} FixtureTrace;

static FixtureTrace *active_trace;

static void record_fixture_call(unsigned callee, unsigned argc,
                                const unsigned long long *args)
{
    if (!active_trace)
        return;
    unsigned index = active_trace->count++;
    if (index >= 2 || argc > 6)
        return;
    FixtureCall *call = &active_trace->calls[index];
    call->callee = callee;
    call->argc = argc;
    for (unsigned position = 0; position < argc; ++position)
        call->args[position] = args[position];
}

#define RECORD_CALL(callee, ...) \
    do { \
        const unsigned long long values[] = { __VA_ARGS__ }; \
        record_fixture_call(callee, (unsigned)(sizeof values / sizeof values[0]), values); \
    } while (0)

#define DEFINE_TRACED_ENTRY(entry) \
    __declspec(dllexport) unsigned long long traced_fixture_entry(unsigned value, FixtureTrace *trace) \
    { \
        active_trace = trace; \
        trace->count = 0; \
        unsigned long long result = entry(value); \
        active_trace = 0; \
        return result; \
    }
