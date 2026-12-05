/* Win64 C preview ABI. Keep this header free of preprocessor directives and
   system headers so appending emitted C leaves its tokens unchanged. */
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long long int64_t;

extern uint8_t load_u8(uint64_t address);
extern uint16_t load_u16(uint64_t address);
extern uint32_t load_u32(uint64_t address);
extern uint64_t load_u64(uint64_t address);

extern void store_u8(uint64_t address, uint8_t value);
extern void store_u16(uint64_t address, uint16_t value);
extern void store_u32(uint64_t address, uint32_t value);
extern void store_u64(uint64_t address, uint64_t value);

extern void load_v128(uint64_t address, void *lanes, uint32_t aligned);
extern void load_v256(uint64_t address, void *lanes, uint32_t aligned);
extern void store_v128(uint64_t address, void *lanes, uint32_t aligned);
extern void store_v256(uint64_t address, void *lanes, uint32_t aligned);

extern void aletheia_load_mxcsr(uint64_t address);
extern void aletheia_store_mxcsr(uint64_t address);
extern float aletheia_f32_from_bits(uint32_t bits);
extern double aletheia_f64_from_bits(uint64_t bits);

extern uint64_t aletheia_image_address(uint32_t rva);
extern void aletheia_x64_divide_error(uint32_t overflow);
extern uint64_t aletheia_x64_udiv128(uint64_t low, uint64_t high, uint64_t divisor, uint32_t remainder);
