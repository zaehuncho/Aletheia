typedef int (*callback)(int);

__declspec(noinline) static int consume(volatile unsigned char *buffer, unsigned size, int value)
{
    buffer[0] = (unsigned char)value;
    buffer[size - 1] = (unsigned char)(value + 1);
    return buffer[0] + buffer[size - 1];
}

__declspec(noinline) int large_one(int value)
{
    volatile unsigned char buffer[8192];
    return consume(buffer, sizeof(buffer), value);
}

__declspec(noinline) int large_two(int value)
{
    volatile unsigned char buffer[12288];
    return consume(buffer, sizeof(buffer), value);
}

__declspec(noinline) int consume_variable(volatile unsigned char *buffer, unsigned size, int value)
{
    if (size == 0 || size > 16)
        return 0;
    return consume(buffer, size, value) + 1;
}

__declspec(noinline) int probe_only(unsigned value)
{
    volatile unsigned char buffer[8192];
    buffer[0] = (unsigned char)value;
    buffer[8191] = (unsigned char)(value >> 8);
    return buffer[0] + buffer[8191];
}

__declspec(noinline) int guarded(callback target, int value)
{
    __try {
        return target(value) + 1;
    } __except (1) {
        return -1;
    }
}

int main(int argc, char **argv)
{
    static volatile unsigned char buffer[16];
    callback target = argc > 1 ? large_one : large_two;
    return guarded(target, argc) + large_one(argc) + large_two(argv != 0)
        + probe_only(argc) + consume_variable(buffer, 2, argc);
}
