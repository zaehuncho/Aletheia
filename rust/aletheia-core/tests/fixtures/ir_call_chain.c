__declspec(noinline)
unsigned chain_leaf(unsigned first, unsigned second, unsigned third,
                    unsigned fourth, unsigned fifth)
{
    unsigned word = 0u - ((first ^ second) + third * fourth + fifth);
    return (word << 5) ^ (word >> 7);
}

__declspec(noinline)
unsigned chain_middle(unsigned value)
{
    return chain_leaf(value, 1, 2, 3, 42) ^ 0x101;
}

__declspec(dllexport) __declspec(noinline)
unsigned chain_entry(unsigned value)
{
    return chain_middle(value) ^ 0x202;
}
