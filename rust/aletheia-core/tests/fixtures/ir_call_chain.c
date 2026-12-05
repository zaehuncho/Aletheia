#ifdef ALETHEIA_TRACE_CALLS
#include "ir_call_trace.h"
#endif

__declspec(noinline)
unsigned chain_leaf(unsigned first, unsigned second, unsigned third,
                    unsigned fourth, unsigned fifth)
{
#ifdef ALETHEIA_TRACE_CALLS
    RECORD_CALL(2, first, second, third, fourth, fifth);
#endif
    unsigned word = 0u - ((first ^ second) + third * fourth + fifth);
    return (word << 5) ^ (word >> 7);
}

__declspec(noinline)
unsigned chain_middle(unsigned value)
{
#ifdef ALETHEIA_TRACE_CALLS
    RECORD_CALL(1, value);
#endif
    return chain_leaf(value, 1, 2, 3, 42) ^ 0x101;
}

__declspec(dllexport) __declspec(noinline)
unsigned chain_entry(unsigned value)
{
    return chain_middle(value) ^ 0x202;
}

#ifdef ALETHEIA_TRACE_CALLS
DEFINE_TRACED_ENTRY(chain_entry)
#endif
