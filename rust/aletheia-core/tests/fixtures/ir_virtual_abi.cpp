extern "C" int _fltused = 0;

struct packet {
    unsigned long long left;
    unsigned long long right;
};

struct small_packet {
    unsigned int value;
};

struct abi_counter {
    unsigned int seed;

    __declspec(dllexport) __declspec(noinline) explicit abi_counter(unsigned int value);
    virtual double mix(double first, unsigned short second, float third) const;
    virtual unsigned long long packet_value(packet value) const;
    virtual unsigned int small_value(small_packet value) const;
};

abi_counter::abi_counter(unsigned int value) : seed(value) {}

double abi_counter::mix(double first, unsigned short second, float third) const {
    return (first + second) + (static_cast<double>(third) + seed);
}

unsigned long long abi_counter::packet_value(packet value) const {
    return (value.left ^ value.right) + seed;
}

unsigned int abi_counter::small_value(small_packet value) const {
    return value.value + seed;
}

extern "C" __declspec(dllexport) __declspec(noinline)
double call_mix(abi_counter const *object, double first, unsigned short second, float third) {
    return object->mix(first, second, third) + 1.0;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned long long call_packet(abi_counter const *object, packet const *value) {
    return object->packet_value(*value) + 5;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int call_small(abi_counter const *object, small_packet const *value) {
    return object->small_value(*value) + 7;
}
