extern void aletheia_rt_load_v128(uint64_t address, void *lanes, uint32_t aligned);
extern void aletheia_rt_load_v256(uint64_t address, void *lanes, uint32_t aligned);
extern void aletheia_rt_store_v128(uint64_t address, void *lanes, uint32_t aligned);
extern void aletheia_rt_store_v256(uint64_t address, void *lanes, uint32_t aligned);

void load_v128(uint64_t address, void *lanes, uint32_t aligned)
{
    aletheia_rt_load_v128(aletheia_rt_address(address), lanes, aligned);
}

void load_v256(uint64_t address, void *lanes, uint32_t aligned)
{
    aletheia_rt_load_v256(aletheia_rt_address(address), lanes, aligned);
}

void store_v128(uint64_t address, void *lanes, uint32_t aligned)
{
    aletheia_rt_store_v128(aletheia_rt_address(address), lanes, aligned);
}

void store_v256(uint64_t address, void *lanes, uint32_t aligned)
{
    aletheia_rt_store_v256(aletheia_rt_address(address), lanes, aligned);
}
