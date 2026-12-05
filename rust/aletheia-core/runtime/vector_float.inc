extern void aletheia_rt_load_mxcsr(uint64_t address);
extern void aletheia_rt_store_mxcsr(uint64_t address);
extern void aletheia_rt_store_f16_128(uint64_t address, void *source, uint32_t rounding);
extern void aletheia_rt_store_f16_256(uint64_t address, void *source, uint32_t rounding);

void aletheia_load_mxcsr(uint64_t address)
{
    aletheia_rt_load_mxcsr(aletheia_rt_address(address));
}

void aletheia_store_mxcsr(uint64_t address)
{
    aletheia_rt_store_mxcsr(aletheia_rt_address(address));
}

void aletheia_store_f16_128(uint64_t address, void *source, uint32_t rounding)
{
    aletheia_rt_store_f16_128(aletheia_rt_address(address), source, rounding);
}

void aletheia_store_f16_256(uint64_t address, void *source, uint32_t rounding)
{
    aletheia_rt_store_f16_256(aletheia_rt_address(address), source, rounding);
}
