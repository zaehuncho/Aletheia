#define EXPORT __declspec(dllexport)

EXPORT int signed_min_32(int x, int y) { return x < y ? x : y; }
EXPORT int signed_max_32(int x, int y) { return x > y ? x : y; }
EXPORT unsigned long long unsigned_min_64(unsigned long long x, unsigned long long y) { return x < y ? x : y; }
EXPORT unsigned long long unsigned_max_64(unsigned long long x, unsigned long long y) { return x > y ? x : y; }

// The source contract includes the minimum signed input: its magnitude is
// representable in the unsigned return type.
EXPORT unsigned int abs_32(int x) { return x < 0 ? 0u - (unsigned int)x : (unsigned int)x; }
EXPORT unsigned long long abs_64(long long x) { return x < 0 ? 0ull - (unsigned long long)x : (unsigned long long)x; }
