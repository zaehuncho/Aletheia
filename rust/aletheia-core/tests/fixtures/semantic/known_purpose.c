/* T10-P9 static fixture. The test builds this source and reads its PE and PDB. */
typedef void *Handle;
typedef unsigned __int64 Quad;
typedef Quad Socket;
typedef unsigned short Wide;

#define NOINLINE __declspec(noinline)

__declspec(dllimport) int __stdcall send(Socket socket, const char *bytes, int size, int flags);
__declspec(dllimport) Handle __stdcall CreateFileW(const Wide *path, unsigned long access,
    unsigned long share, void *security, unsigned long creation, unsigned long flags, Handle template_file);
__declspec(dllimport) int __stdcall WriteFile(Handle file, const void *bytes, unsigned long size,
    unsigned long *written, void *overlapped);
__declspec(dllimport) int __stdcall CloseHandle(Handle handle);
__declspec(dllimport) long __stdcall RegGetValueW(Handle key, const Wide *subkey, const Wide *name,
    unsigned long flags, unsigned long *type, void *bytes, unsigned long *size);
__declspec(dllimport) Quad __stdcall GetTickCount64(void);
__declspec(dllimport) unsigned long __stdcall GetEnvironmentVariableW(const Wide *name,
    Wide *buffer, unsigned long capacity);

static const char request_template[] = "GET %s HTTP/1.1";
static const char default_path[] = "/index.html";
static const char content_type[] = "Content-Type:";
static const char crc_profile[] = "CRC-32/ISO-HDLC";
static const char xor_marker[] = "XOR1";
static const Wide config_path[] = L"config.ini";
static const char log_line[] = "Aletheia fixture log";
static const Wide registry_subkey[] = L"Software\\Aletheia\\Fixture";
static const Wide registry_value[] = L"SampleLabel";
static const Wide environment_key[] = L"ALETHEIA_FIXTURE_MODE";

NOINLINE unsigned int format_request_line(char *destination, unsigned int capacity,
    const char *pattern, unsigned int pattern_length, const char *path, unsigned int path_length)
{
    if (destination == 0 || pattern == 0 || pattern_length > 32)
        return 0;
    if (path == 0) {
        path = default_path;
        path_length = sizeof(default_path) - 1;
    }
    if (path_length == 0 || path_length > 128 || path[0] != '/')
        return 0;
    for (unsigned int i = 0; i < path_length; ++i) {
        unsigned char byte = (unsigned char)path[i];
        if (byte < 0x21 || byte > 0x7e)
            return 0;
    }

    volatile char *output = destination;
    unsigned int used = 0;
    for (unsigned int i = 0; i < pattern_length; ++i) {
        if (pattern[i] == '%' && i + 1 < pattern_length && pattern[i + 1] == 's') {
            if (path_length > capacity - used)
                return 0;
            for (unsigned int j = 0; j < path_length; ++j)
                output[used++] = path[j];
            ++i;
        } else {
            if (used == capacity)
                return 0;
            output[used++] = pattern[i];
        }
    }
    if (capacity - used < 4)
        return 0;
    output[used++] = '\r';
    output[used++] = '\n';
    output[used++] = '\r';
    output[used++] = '\n';
    return used;
}

NOINLINE int build_request(Socket socket, const char *path, unsigned int path_length)
{
    char request[192];
    unsigned int length = format_request_line(request, sizeof(request), request_template,
        sizeof(request_template) - 1, path, path_length);
    if (length == 0)
        return -1;
    return send(socket, request, (int)length, 0);
}

NOINLINE int parse_header(const unsigned char *bytes, unsigned int length)
{
    const volatile char *prefix = content_type;
    unsigned int offset = sizeof(content_type) - 1;
    if (bytes == 0 || length < offset || length > 4096)
        return -1;
    for (unsigned int i = 0; i < offset; ++i) {
        if (bytes[i] != (unsigned char)prefix[i])
            return -1;
    }
    while (offset < length && (bytes[offset] == ' ' || bytes[offset] == '\t'))
        ++offset;
    return (int)offset;
}

NOINLINE unsigned int crc32_update(unsigned int crc, const unsigned char *bytes,
    unsigned int length, const char **profile)
{
    if (profile != 0)
        *profile = crc_profile;
    if (bytes == 0)
        return crc;
    for (unsigned int i = 0; i < length; ++i) {
        crc ^= bytes[i];
        for (unsigned int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((0u - (crc & 1u)) & 0xedb88320u);
    }
    return crc;
}

NOINLINE unsigned int xor_decode(unsigned char *bytes, unsigned int length, unsigned char key)
{
    const volatile char *marker = xor_marker;
    if (bytes == 0 || length < 4)
        return 0;
    for (unsigned int i = 0; i < 4; ++i) {
        if (bytes[i] != (unsigned char)marker[i])
            return 0;
    }
    volatile unsigned char *output = bytes;
    for (unsigned int i = 4; i < length; ++i)
        output[i - 4] = bytes[i] ^ key;
    return length - 4;
}

NOINLINE Handle open_config(void)
{
    return CreateFileW(config_path, 0x80000000ul, 1, 0, 3, 0x80, 0);
}

NOINLINE int write_log(Handle file)
{
    unsigned long written = 0;
    if (file == 0 || !WriteFile(file, log_line, sizeof(log_line) - 1, &written, 0))
        return 0;
    return written == sizeof(log_line) - 1;
}

NOINLINE long registry_read(Handle key, Wide *buffer, unsigned int capacity)
{
    if (key == 0 || buffer == 0 || capacity == 0 || capacity > 32768)
        return 87;
    unsigned long size = capacity * sizeof(Wide);
    return RegGetValueW(key, registry_subkey, registry_value, 2, 0, buffer, &size);
}

NOINLINE Quad monotonic_ticks(void)
{
    return GetTickCount64();
}

NOINLINE int release_config(Handle file)
{
    if (file == 0 || file == (Handle)(Quad)-1)
        return 0;
    return CloseHandle(file);
}

NOINLINE unsigned long read_environment(Wide *buffer, unsigned int capacity)
{
    if (buffer == 0 || capacity == 0)
        return 0;
    return GetEnvironmentVariableW(environment_key, buffer, capacity);
}

typedef struct FixtureInput {
    Socket socket;
    Handle file;
    Handle registry_key;
    const char *path;
    unsigned int path_length;
    unsigned char *bytes;
    unsigned int byte_count;
    Wide *wide_buffer;
    unsigned int wide_capacity;
} FixtureInput;

NOINLINE Quad fixture_root(unsigned int action, const FixtureInput *input)
{
    if (input == 0)
        return 0;

    Quad result;
    switch (action) {
    case 1:
        result = (Quad)build_request(input->socket, input->path, input->path_length);
        break;
    case 7:
        result = (Quad)parse_header(input->bytes, input->byte_count);
        break;
    case 31:
        result = crc32_update(0, input->bytes, input->byte_count, 0);
        break;
    case 96:
        result = xor_decode(input->bytes, input->byte_count, 0x2a);
        break;
    case 534:
        result = (Quad)open_config();
        break;
    case 1001:
        result = (Quad)write_log(input->file);
        break;
    case 1999:
        result = (Quad)registry_read(input->registry_key, input->wide_buffer, input->wide_capacity);
        break;
    case 32767:
        result = monotonic_ticks();
        break;
    case 55431:
        result = (Quad)release_config(input->file);
        break;
    case 0x40000000u:
        result = read_environment(input->wide_buffer, input->wide_capacity);
        break;
    default:
        return 0;
    }
    return result ^ ((Quad)action << 32);
}
