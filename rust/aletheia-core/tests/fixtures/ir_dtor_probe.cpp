struct scope_counter {
    volatile unsigned *count;
    __declspec(dllexport) __declspec(noinline) explicit scope_counter(volatile unsigned *);
    __declspec(dllexport) __declspec(noinline) ~scope_counter();
};

scope_counter::scope_counter(volatile unsigned *value) : count(value) {}
scope_counter::~scope_counter() { *count += 7; }

struct base_counter {
    volatile unsigned *count;
    __declspec(dllexport) __declspec(noinline) explicit base_counter(volatile unsigned *);
    __declspec(dllexport) __declspec(noinline) virtual ~base_counter();
    virtual unsigned read() const;
};

base_counter::base_counter(volatile unsigned *value) : count(value) {}
base_counter::~base_counter() { *count += 11; }
unsigned base_counter::read() const { return *count; }

struct derived_counter : base_counter {
    unsigned delta;
    __declspec(dllexport) __declspec(noinline) derived_counter(volatile unsigned *, unsigned);
    __declspec(dllexport) __declspec(noinline) ~derived_counter() override;
};

derived_counter::derived_counter(volatile unsigned *value, unsigned adjustment)
    : base_counter(value), delta(adjustment) {}
derived_counter::~derived_counter() { *count += delta; }

// The known fixture exercises explicit destruction on caller-owned storage.
void operator delete(void *) noexcept {}
void operator delete(void *, unsigned long long) noexcept {}
