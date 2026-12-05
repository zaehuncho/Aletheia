uint8_t load_u8(uint64_t address)
{
    return *(volatile uint8_t *)aletheia_rt_address(address);
}

void store_u8(uint64_t address, uint8_t value)
{
    *(volatile uint8_t *)aletheia_rt_address(address) = value;
}

uint16_t load_u16(uint64_t address)
{
    return *(volatile uint16_t *)aletheia_rt_address(address);
}

void store_u16(uint64_t address, uint16_t value)
{
    *(volatile uint16_t *)aletheia_rt_address(address) = value;
}

uint32_t load_u32(uint64_t address)
{
    return *(volatile uint32_t *)aletheia_rt_address(address);
}

void store_u32(uint64_t address, uint32_t value)
{
    *(volatile uint32_t *)aletheia_rt_address(address) = value;
}

uint64_t load_u64(uint64_t address)
{
    return *(volatile uint64_t *)aletheia_rt_address(address);
}

void store_u64(uint64_t address, uint64_t value)
{
    *(volatile uint64_t *)aletheia_rt_address(address) = value;
}
