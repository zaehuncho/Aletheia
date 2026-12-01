struct sample_group {
    unsigned int prefix;
    unsigned int values[4];
    unsigned int suffix;
};

struct sample_page {
    unsigned int header;
    sample_group group;
};

union alternative {
    sample_group group;
    unsigned int words[6];
};

struct sample_record {
    unsigned int marker;
    sample_page first;
    sample_page second;
    alternative alternate;
    sample_group *pointed;
};

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_nested_values(volatile sample_record *record, unsigned long long index) {
    return record->first.group.values[index]
        + record->second.group.values[index]
        + record->alternate.group.values[index];
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_nested_byte(volatile sample_record *record, unsigned long long index) {
    const auto *value = reinterpret_cast<volatile unsigned char *>(&record->first.group.values[index]);
    return *value;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_nested_byte_stride(volatile sample_record *record, unsigned long long index) {
    const auto *bytes = reinterpret_cast<volatile unsigned char *>(&record->first.group.values[0]);
    return bytes[index];
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_nested_stride(volatile sample_record *record, unsigned long long index) {
    return record->first.group.values[index * 2];
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_pointed_values(volatile sample_record *record, unsigned long long index) {
    const volatile sample_group *group = record->pointed;
    return group->values[index];
}
