#define EXPORT __declspec(dllexport)

EXPORT unsigned int unsigned_quotient_32(unsigned int x) { return x / 8; }
EXPORT unsigned int unsigned_remainder_32(unsigned int x) { return x % 8; }
EXPORT unsigned long long unsigned_quotient_64(unsigned long long x) { return x / 0x8000000000000000ULL; }
EXPORT unsigned long long unsigned_remainder_64(unsigned long long x) { return x % 0x40000000ULL; }
EXPORT unsigned long long unsigned_bit_reset_remainder_64(unsigned long long x) { return x % 0x80000000ULL; }

EXPORT int signed_quotient_32(int x) { return x / 8; }
EXPORT int signed_half_32(int x) { return x / 2; }
EXPORT long long signed_quotient_64(long long x) { return x / 8; }
EXPORT long long signed_half_64(long long x) { return x / 2; }
EXPORT long long signed_large_quotient_64(long long x) { return x / 0x4000000000000000LL; }
EXPORT long long signed_word_quotient_64(long long x) { return x / 0x100000000LL; }
EXPORT long long signed_remainder_64(long long x) { return x % 8; }
EXPORT long long signed_parity_64(long long x) { return x % 2; }
EXPORT long long signed_large_remainder_64(long long x) { return x % 0x4000000000000000LL; }
EXPORT long long signed_word_remainder_64(long long x) { return x % 0x100000000LL; }

EXPORT int signed_branch_remainder_2(int x) { return x % 2; }
EXPORT int signed_branch_remainder_8(int x) { return x % 8; }
EXPORT int signed_branch_remainder_16384(int x) { return x % 16384; }
EXPORT int signed_branch_remainder_1073741824(int x) { return x % 1073741824; }
