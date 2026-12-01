struct counter_base {
    struct adjustment {
        unsigned int delta;
    };

    unsigned int count;

    __declspec(dllexport) __declspec(noinline) counter_base(unsigned int value);
    virtual unsigned int update(unsigned int delta);
    virtual unsigned int read(adjustment const *value) const;
};

counter_base::counter_base(unsigned int value) : count(value) {}

unsigned int counter_base::update(unsigned int delta) {
    count += delta;
    return count;
}

unsigned int counter_base::read(adjustment const *value) const {
    return count + value->delta;
}

struct mask_base {
    unsigned int mask;

    __declspec(dllexport) __declspec(noinline) mask_base(unsigned int value);
    virtual unsigned int apply(unsigned int value) const;
};

mask_base::mask_base(unsigned int value) : mask(value) {}

unsigned int mask_base::apply(unsigned int value) const {
    return value ^ mask;
}

struct combined_counter : counter_base, mask_base {
    unsigned int bias;

    __declspec(dllexport) __declspec(noinline)
    combined_counter(unsigned int value, unsigned int mask, unsigned int bias);
    unsigned int update(unsigned int delta) override;
    unsigned int apply(unsigned int value) const override;
    virtual unsigned int current() const;
};

combined_counter::combined_counter(unsigned int value, unsigned int mask, unsigned int bias)
    : counter_base(value), mask_base(mask), bias(bias) {}

unsigned int combined_counter::update(unsigned int delta) {
    return counter_base::update(delta + bias);
}

unsigned int combined_counter::apply(unsigned int value) const {
    return mask_base::apply(value) + bias;
}

unsigned int combined_counter::current() const {
    return count + bias;
}

struct virtual_counter : virtual counter_base {
    unsigned int extra;

    __declspec(dllexport) __declspec(noinline) virtual_counter(unsigned int value);
};

virtual_counter::virtual_counter(unsigned int value) : counter_base(value), extra(value) {}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int call_update(counter_base *object, unsigned int delta) {
    return object->update(delta) + 1;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int call_read(counter_base const *object, counter_base::adjustment const *value) {
    return object->read(value) + 2;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int call_mask(combined_counter const *object, unsigned int value) {
    return static_cast<mask_base const *>(object)->apply(value) + 3;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_virtual_counter(virtual_counter const *object) {
    return object->extra;
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int call_mask_ref(combined_counter const *object, unsigned int value) {
    return static_cast<mask_base const &>(*object).apply(value) + 4;
}
