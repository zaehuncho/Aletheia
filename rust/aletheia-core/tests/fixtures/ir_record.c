struct record {
    unsigned short flags;
    unsigned char reserved[6];
    unsigned long long payload;
    unsigned int count;
    unsigned char tail[4];
};

__declspec(dllexport) __declspec(noinline)
unsigned int update_record(volatile struct record *record)
{
    unsigned int flags = record->flags;
    unsigned long long payload = record->payload;
    unsigned int count = record->count;
    record->count = count ^ flags;
    return (unsigned int)payload + count + flags;
}
