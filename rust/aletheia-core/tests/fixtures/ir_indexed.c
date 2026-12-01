struct samples {
    unsigned long long header;
    unsigned short values[17];
};

__declspec(dllexport) __declspec(noinline)
unsigned int update_sample(volatile struct samples *record,
                           unsigned int index, unsigned short increment)
{
    if (index >= 17) {
        return 0xffffffffu;
    }
    volatile unsigned short *element = &record->values[index];
    unsigned short previous = *element;
    *element = (unsigned short)(previous + increment);
    return previous;
}
