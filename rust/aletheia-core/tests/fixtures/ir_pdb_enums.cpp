enum class signed_state : long long {
    minimum = -9223372036854775807LL - 1,
    idle = -3,
    active = 12,
};

enum class wide_flags : unsigned long long {
    none = 0,
    edge = 9007199254740993ULL,
    all = 18446744073709551615ULL,
    all_alias = all,
};

struct enum_record {
    signed_state state;
    wide_flags flags;
    wide_flags history[2];
};

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned long long read_enum_record(volatile enum_record *record, unsigned long long index) {
    return static_cast<unsigned long long>(record->state)
        + static_cast<unsigned long long>(record->flags)
        + static_cast<unsigned long long>(record->history[index]);
}

extern "C" __declspec(dllexport) __declspec(noinline)
signed_state read_enum_state(volatile enum_record *record) {
    const auto state = record->state;
    (void)record->flags;
    return state;
}
