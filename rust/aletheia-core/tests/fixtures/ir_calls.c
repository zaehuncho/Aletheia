struct mix_output {
    unsigned int first;
    unsigned int reserved;
    unsigned int last;
};

__declspec(dllexport) __declspec(noinline)
unsigned int mix_inputs(volatile struct mix_output *out, unsigned int salt, unsigned int value)
{
    unsigned int first = out->first;
    unsigned int last = out->last;
    out->first = salt ^ value ^ first;
    out->last = last + out->first + value;
    return out->last;
}

__declspec(dllexport) __declspec(noinline)
unsigned int call_mix(volatile struct mix_output *out, unsigned int value)
{
    return mix_inputs(out, 42, value) ^ 0x101;
}
