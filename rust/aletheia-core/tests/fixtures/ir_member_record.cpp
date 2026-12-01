struct input {
    unsigned int first;
    unsigned int second;
};

struct result {
    unsigned long long first;
    unsigned long long second;
};

struct counter {
    unsigned int count;
    unsigned int mask;

    __declspec(dllexport) __declspec(noinline)
    unsigned int update(volatile input *values) volatile;

    __declspec(dllexport) __declspec(noinline)
    result aggregate(volatile input *values) const volatile;

    __declspec(dllexport) __declspec(noinline)
    static unsigned int sum(volatile input *values);
};

unsigned int counter::update(volatile input *values) volatile {
    unsigned int first = values->first;
    unsigned int second = values->second;
    unsigned int next = (count + first) ^ mask;
    count = next;
    return next + second;
}

result counter::aggregate(volatile input *values) const volatile {
    return {count + values->first, mask + values->second};
}

unsigned int counter::sum(volatile input *values) {
    return values->first + values->second;
}
