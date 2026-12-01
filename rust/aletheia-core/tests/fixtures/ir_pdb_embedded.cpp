enum class nested_state : unsigned int {
    idle = 0,
    ready = 3,
};

struct leaf_record {
    unsigned short kind;
    unsigned short sequence;
    nested_state state;
};

struct middle_record {
    unsigned int prefix;
    leaf_record values;
    unsigned int suffix;
};

union choice_record {
    unsigned int partial;
    unsigned long long whole;
};

struct outer_record {
    unsigned int signature;
    middle_record body;
    middle_record trailer;
    choice_record choice;
    leaf_record *borrowed;
};

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned int read_embedded(volatile outer_record *record) {
    return record->signature
        + record->body.values.sequence
        + static_cast<unsigned int>(record->body.values.state)
        + record->trailer.values.kind
        + record->choice.partial;
}
