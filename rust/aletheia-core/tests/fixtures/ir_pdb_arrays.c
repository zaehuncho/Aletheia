struct array_record {
    unsigned prefix;
    unsigned values[4];
    unsigned suffix;
    unsigned matrix[2][3];
};

__declspec(dllexport) unsigned read_array_member(const struct array_record *record, unsigned index) {
    return record->prefix + record->values[2] + record->values[index & 3] + record->suffix;
}

__declspec(dllexport) unsigned read_indexed_only(const struct array_record *record, unsigned index) {
    return record->values[index & 3];
}

__declspec(dllexport) unsigned read_array_byte(const struct array_record *record) {
    return record->prefix + ((const unsigned char *)record->values)[1];
}
