struct first_base {
    unsigned long long first;
};

struct second_base {
    unsigned int second;
};

struct derived_record : first_base, second_base {
    unsigned int own;
};

struct virtual_record : virtual first_base {
    unsigned int own;
};

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned long long read_inheritance(volatile derived_record *value) {
    return value->first + value->second + value->own;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_virtual_derived(volatile virtual_record *value) {
    return value->own;
}
