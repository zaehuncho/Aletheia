struct sample_values {
    unsigned int status;
    unsigned short samples[4];
    unsigned long long total;
};

struct child_record {
    unsigned short kind;
    struct sample_values *values;
};

struct root_record {
    unsigned int tag;
    struct child_record *child;
};

__declspec(dllexport) __declspec(noinline)
unsigned int update_tree(volatile struct root_record *root, unsigned int index,
                         unsigned int increment)
{
    if (index >= 4) {
        return 0xffffffffu;
    }
    volatile struct child_record *child = root->child;
    volatile struct sample_values *values = child->values;
    unsigned int tag = root->tag;
    unsigned int kind = child->kind;
    unsigned int status = values->status;
    unsigned int total = (unsigned int)values->total;
    unsigned int sample = values->samples[index];
    unsigned int result = tag + kind + status + total + sample;
    values->status = result + increment;
    return result;
}
