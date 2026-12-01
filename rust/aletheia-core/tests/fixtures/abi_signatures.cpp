/* Member signatures, including the ordering of this and a hidden result pointer. */
#define API __declspec(dllexport) __declspec(noinline)

struct AbiMemberResult {
    unsigned __int64 low;
    unsigned __int64 high;
};

struct AbiMember {
    unsigned __int64 state;
    API unsigned __int64 sum(unsigned __int64 a, unsigned __int64 b);
    API AbiMemberResult pair(unsigned __int64 a, unsigned __int64 b);
};

unsigned __int64 AbiMember::sum(unsigned __int64 a, unsigned __int64 b)
{
    return state + a + b;
}

AbiMemberResult AbiMember::pair(unsigned __int64 a, unsigned __int64 b)
{
    AbiMemberResult result;
    result.low = state + a;
    result.high = state + b;
    return result;
}

extern "C" API unsigned __int64 abi_call_member(AbiMember *object, unsigned __int64 a)
{
    AbiMemberResult pair = object->pair(a, a + 1);
    return pair.low + pair.high + object->sum(a, a + 2);
}
