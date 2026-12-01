struct packed_flags {
    unsigned category : 7;
    unsigned length : 13;
    unsigned level : 12;
    unsigned checksum;
};

__declspec(dllexport) unsigned read_bitfields(const struct packed_flags *value) {
    return value->level + value->checksum;
}

__declspec(dllexport) unsigned read_bitfield_byte(const struct packed_flags *value) {
    return ((const unsigned char *)value)[0] + value->checksum;
}
