/* T10-P3 source fixture. Build with /O2 /Z7 and link with kernel32 only. */
typedef unsigned __int64 Size;
typedef void *HeapHandle;

#define NOINLINE __declspec(noinline)
#define MAX_ITEMS 32u

__declspec(dllimport) void *__stdcall HeapAlloc(HeapHandle heap, unsigned long flags, Size bytes);
__declspec(dllimport) int __stdcall HeapFree(HeapHandle heap, unsigned long flags, void *value);

NOINLINE int read_chunk(int cursor, int limit, volatile unsigned int *observed)
{
    if ((unsigned int)cursor < (unsigned int)limit) {
        if (observed != 0)
            *observed = (unsigned int)cursor;
        return 1;
    }
    return 0;
}

NOINLINE unsigned int clamp_items(unsigned int count)
{
    return count > MAX_ITEMS ? MAX_ITEMS : count;
}

NOINLINE unsigned int clamp_kind(unsigned int kind)
{
    return kind < 7u ? kind : 7u;
}

NOINLINE int copy_bytes(volatile unsigned char *destination, Size destination_size,
                        const unsigned char *source, Size source_size, Size length)
{
    if (destination == 0 || source == 0 || length > destination_size || length > source_size)
        return 0;
    for (Size offset = 0; offset < length; ++offset)
        destination[offset] = source[offset];
    return 1;
}

NOINLINE int release_item(HeapHandle heap, void *allocation)
{
    void *volatile slot = allocation;
    void *value = slot;
    if (heap == 0 || value == 0)
        return 0;
    if (!HeapFree(heap, 0, value))
        return 0;
    slot = 0;
    return 1;
}

NOINLINE unsigned int fold_checksum(unsigned int state, unsigned int word)
{
    return (state ^ word) * 16777619u;
}

NOINLINE int validate_header(const unsigned char *source, Size source_size)
{
    if (source == 0 || source_size == 0)
        return 0;
    return source[0] <= source_size - 1;
}

NOINLINE int parse_record(unsigned char *destination, Size destination_size,
                          const unsigned char *source, Size source_size)
{
    if (!validate_header(source, source_size))
        return 0;
    Size length = source[0];
    if (length > destination_size)
        return 0;
    if (!copy_bytes(destination, destination_size, source + 1, source_size - 1, length))
        return 0;
    return (int)length + 1;
}

NOINLINE void *allocate_item(HeapHandle heap, Size bytes)
{
    if (heap == 0 || bytes == 0 || bytes > 256)
        return 0;
    return HeapAlloc(heap, 0, bytes);
}
