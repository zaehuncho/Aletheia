/* Resolve the memory address before the native read-modify-write. */
#define ALETHEIA_MEMORY_SHIFT(name) \
    extern void aletheia_rt_##name(uint64_t address, uint32_t count); \
    void aletheia_mem_##name(uint64_t address, uint32_t count) \
    { \
        aletheia_rt_##name(aletheia_rt_address(address), count); \
    }

#define ALETHEIA_MEMORY_SHIFT_WIDTHS(instruction) \
    ALETHEIA_MEMORY_SHIFT(instruction##_u8) \
    ALETHEIA_MEMORY_SHIFT(instruction##_u16) \
    ALETHEIA_MEMORY_SHIFT(instruction##_u32) \
    ALETHEIA_MEMORY_SHIFT(instruction##_u64)

ALETHEIA_MEMORY_SHIFT_WIDTHS(shl)
ALETHEIA_MEMORY_SHIFT_WIDTHS(shr)
ALETHEIA_MEMORY_SHIFT_WIDTHS(sar)
ALETHEIA_MEMORY_SHIFT_WIDTHS(rol)
ALETHEIA_MEMORY_SHIFT_WIDTHS(ror)

#undef ALETHEIA_MEMORY_SHIFT_WIDTHS
#undef ALETHEIA_MEMORY_SHIFT

#define ALETHEIA_MEMORY_DOUBLE_SHIFT(name) \
    extern void aletheia_rt_##name(uint64_t address, uint64_t source, uint32_t count); \
    void aletheia_mem_##name(uint64_t address, uint64_t source, uint32_t count) \
    { \
        aletheia_rt_##name(aletheia_rt_address(address), source, count); \
    }

#define ALETHEIA_MEMORY_DOUBLE_SHIFT_WIDTHS(instruction) \
    ALETHEIA_MEMORY_DOUBLE_SHIFT(instruction##_u16) \
    ALETHEIA_MEMORY_DOUBLE_SHIFT(instruction##_u32) \
    ALETHEIA_MEMORY_DOUBLE_SHIFT(instruction##_u64)

ALETHEIA_MEMORY_DOUBLE_SHIFT_WIDTHS(shld)
ALETHEIA_MEMORY_DOUBLE_SHIFT_WIDTHS(shrd)

#undef ALETHEIA_MEMORY_DOUBLE_SHIFT_WIDTHS
#undef ALETHEIA_MEMORY_DOUBLE_SHIFT

#define ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAGS(name) \
    extern uint32_t aletheia_rt_##name(uint64_t address, uint64_t source, uint32_t count); \
    uint32_t aletheia_mem_##name(uint64_t address, uint64_t source, uint32_t count) \
    { \
        return aletheia_rt_##name(aletheia_rt_address(address), source, count); \
    }

#define ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAG_WIDTHS(instruction) \
    ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAGS(instruction##_flags_u16) \
    ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAGS(instruction##_flags_u32) \
    ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAGS(instruction##_flags_u64)

ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAG_WIDTHS(shld)
ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAG_WIDTHS(shrd)

#undef ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAG_WIDTHS
#undef ALETHEIA_MEMORY_DOUBLE_SHIFT_FLAGS

#define ALETHEIA_MEMORY_CARRY_ROTATE(name) \
    extern uint32_t aletheia_rt_##name(uint64_t address, uint32_t count, uint32_t carry); \
    uint32_t aletheia_mem_##name(uint64_t address, uint32_t count, uint32_t carry) \
    { \
        return aletheia_rt_##name(aletheia_rt_address(address), count, carry); \
    }

#define ALETHEIA_MEMORY_CARRY_ROTATE_WIDTHS(instruction) \
    ALETHEIA_MEMORY_CARRY_ROTATE(instruction##_u8) \
    ALETHEIA_MEMORY_CARRY_ROTATE(instruction##_u16) \
    ALETHEIA_MEMORY_CARRY_ROTATE(instruction##_u32) \
    ALETHEIA_MEMORY_CARRY_ROTATE(instruction##_u64)

ALETHEIA_MEMORY_CARRY_ROTATE_WIDTHS(rcl)
ALETHEIA_MEMORY_CARRY_ROTATE_WIDTHS(rcr)

#undef ALETHEIA_MEMORY_CARRY_ROTATE_WIDTHS
#undef ALETHEIA_MEMORY_CARRY_ROTATE

#define ALETHEIA_MEMORY_STEP(name) \
    extern void aletheia_rt_##name(uint64_t address); \
    void aletheia_mem_##name(uint64_t address) \
    { \
        aletheia_rt_##name(aletheia_rt_address(address)); \
    }

#define ALETHEIA_MEMORY_STEP_WIDTHS(instruction) \
    ALETHEIA_MEMORY_STEP(instruction##_u8) \
    ALETHEIA_MEMORY_STEP(instruction##_u16) \
    ALETHEIA_MEMORY_STEP(instruction##_u32) \
    ALETHEIA_MEMORY_STEP(instruction##_u64)

ALETHEIA_MEMORY_STEP_WIDTHS(inc)
ALETHEIA_MEMORY_STEP_WIDTHS(dec)

#undef ALETHEIA_MEMORY_STEP_WIDTHS
#undef ALETHEIA_MEMORY_STEP

#define ALETHEIA_MEMORY_CARRY_ARITHMETIC(name) \
    extern uint32_t aletheia_rt_##name(uint64_t address, uint64_t source, uint32_t carry); \
    uint32_t aletheia_mem_##name(uint64_t address, uint64_t source, uint32_t carry) \
    { \
        return aletheia_rt_##name(aletheia_rt_address(address), source, carry); \
    }

#define ALETHEIA_MEMORY_CARRY_ARITHMETIC_WIDTHS(instruction) \
    ALETHEIA_MEMORY_CARRY_ARITHMETIC(instruction##_u8) \
    ALETHEIA_MEMORY_CARRY_ARITHMETIC(instruction##_u16) \
    ALETHEIA_MEMORY_CARRY_ARITHMETIC(instruction##_u32) \
    ALETHEIA_MEMORY_CARRY_ARITHMETIC(instruction##_u64)

ALETHEIA_MEMORY_CARRY_ARITHMETIC_WIDTHS(adc)
ALETHEIA_MEMORY_CARRY_ARITHMETIC_WIDTHS(sbb)

#undef ALETHEIA_MEMORY_CARRY_ARITHMETIC_WIDTHS
#undef ALETHEIA_MEMORY_CARRY_ARITHMETIC
