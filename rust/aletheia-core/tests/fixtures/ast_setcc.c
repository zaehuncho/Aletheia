/* Known-source setcc fixture for the C preview (T04-M4 SetCondition pilot).
 * Built with cl /O2 /GS- /Zl as a DLL without a CRT. Each export is meant to
 * compile to a compare or test whose flags one SETcc reads. The test checks
 * the generated code and fails if an export does not contain the expected
 * SETcc, so a compiler change cannot silently weaken the fixture. */

typedef unsigned char u8;
typedef signed char i8;
typedef unsigned short u16;
typedef short i16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#define EXPORT __declspec(dllexport)

/* Register destinations, one per condition family. */
EXPORT int set_equal(int a, int b) { return a == b; }
EXPORT int set_not_equal(int a, int b) { return a != b; }
EXPORT int set_less(int a, int b) { return a < b; }
EXPORT int set_less_equal(int a, int b) { return a <= b; }
EXPORT int set_greater(int a, int b) { return a > b; }
EXPORT int set_greater_equal(int a, int b) { return a >= b; }
EXPORT int set_below(u32 a, u32 b) { return a < b; }
EXPORT int set_below_equal(u32 a, u32 b) { return a <= b; }
EXPORT int set_above(u32 a, u32 b) { return a > b; }
EXPORT int set_above_equal(u32 a, u32 b) { return a >= b; }

/* Immediate operands and a byte-wide compare. */
EXPORT int set_less_than_constant(int a, int b) { (void)b; return a < 100; }
EXPORT int set_byte_equal(u32 a, u32 b) { return (u8)a == (u8)b; }

/* A test against zero: sign and the signed orderings it collapses to. */
EXPORT int set_bits_clear(u32 a, u32 b) { return (a & b) == 0; }
EXPORT int set_positive(int a, int b) { (void)b; return a > 0; }
EXPORT int set_not_positive(int a, int b) { (void)b; return a <= 0; }

/* 64-bit orderings. The test passes full 64-bit inputs whose high halves
 * decide the result, so a compare at 32 bits gives a different answer. */
EXPORT int set_less_64(i64 a, i64 b) { return a < b; }
EXPORT int set_greater_equal_64(i64 a, i64 b) { return a >= b; }
EXPORT int set_below_64(u64 a, u64 b) { return a < b; }
EXPORT int set_above_64(u64 a, u64 b) { return a > b; }

/* Word and byte compares (cmp cx,dx / cmp cl,dl). The test's inputs differ
 * in the low 16 or 8 bits in the opposite order to the full values. */
EXPORT int set_equal_16(u32 a, u32 b) { return (u16)a == (u16)b; }
EXPORT int set_less_16(u32 a, u32 b) { return (i16)a < (i16)b; }
EXPORT int set_less_equal_16(u32 a, u32 b) { return (i16)a <= (i16)b; }
EXPORT int set_below_16(u32 a, u32 b) { return (u16)a < (u16)b; }
EXPORT int set_above_16(u32 a, u32 b) { return (u16)a > (u16)b; }
EXPORT int set_less_8(u32 a, u32 b) { return (i8)a < (i8)b; }
EXPORT int set_greater_8(u32 a, u32 b) { return (i8)a > (i8)b; }
EXPORT int set_below_equal_8(u32 a, u32 b) { return (u8)a <= (u8)b; }
EXPORT int set_above_equal_8(u32 a, u32 b) { return (u8)a >= (u8)b; }

/* Orderings after a test of two registers. MSVC 19.44 /O2 emits test+setbe,
 * test+seta, test+setg and test+setle for these. For a signed (a & b) < 0 or
 * >= 0 it emits shr or not+shr instead of test+setl/setge, so those two
 * orderings come from the MASM exports in tests/ast_setcc/msvc.rs. */
EXPORT int set_test_below_equal(u32 a, u32 b) { return (a & b) <= 0; }
EXPORT int set_test_above(u32 a, u32 b) { return (a & b) > 0; }
EXPORT int set_test_above_16(u32 a, u32 b) { return (u16)(a & b) > 0; }
EXPORT int set_test_less_equal_8(u32 a, u32 b) { return (i8)(a & b) <= 0; }
EXPORT int set_test_greater_64(i64 a, i64 b) { return (a & b) > 0; }
EXPORT int set_test_below_equal_64(u64 a, u64 b) { return (a & b) <= 0; }
EXPORT int set_test_above_64(u64 a, u64 b) { return (a & b) > 0; }

/* The byte result widened by a later zero extension, then combined. */
EXPORT u32 set_less_plus(int a, int b) {
    u8 flag = (u8)(a < b);
    return (u32)flag + (u32)(u8)b;
}

/* A byte store of the setcc register. MSVC writes AL and then stores it;
 * the setcc-to-memory form is a byte-array fixture (tests/ast_setcc). */
EXPORT u32 store_less(int a, int b, u8 *out) {
    u32 bit = (u32)(a < b);
    *out = (u8)bit;
    return bit;
}
EXPORT u32 store_below(u32 a, u32 b, u8 *out) {
    u32 bit = (u32)(a < b);
    *out = (u8)bit;
    return bit;
}

/* Two setcc read one compare: the C preview keeps this in Evidence. */
EXPORT void store_less_and_equal(int a, int b, u8 *out) {
    out[0] = (u8)(a < b);
    out[1] = (u8)(a == b);
}
