__declspec(dllexport) __declspec(noinline)
unsigned __int64 mix_stack(unsigned a, unsigned b, unsigned c, unsigned d,
                          unsigned fifth, unsigned __int64 sixth)
{
    return sixth ^ ((unsigned __int64)(a ^ b ^ c ^ d ^ fifth) * 0x1021);
}

__declspec(dllexport) __declspec(noinline)
unsigned __int64 call_stack(unsigned input)
{
    return mix_stack(input, 1, 2, 3, 42, 0x123456789abcdef0ui64) ^ 0x101;
}
