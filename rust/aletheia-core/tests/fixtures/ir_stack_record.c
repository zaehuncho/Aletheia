struct stack_record {
    unsigned short flags;
    unsigned long long payload;
    unsigned int count;
};

__declspec(dllexport) __declspec(noinline)
unsigned int stack_record_values(unsigned short flags, unsigned long long payload,
                                 unsigned int count, volatile unsigned long long *observed)
{
    volatile struct stack_record record;
    volatile struct stack_record *volatile view = &record;
    view->flags = flags;
    view->payload = payload;
    view->count = count ^ flags;
    unsigned short saved_flags = view->flags;
    unsigned long long saved_payload = view->payload;
    unsigned int saved_count = view->count;
    observed[0] = saved_flags;
    observed[1] = saved_payload;
    observed[2] = saved_count;
    return (unsigned int)saved_payload + saved_flags + saved_count;
}
