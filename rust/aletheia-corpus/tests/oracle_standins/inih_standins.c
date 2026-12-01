/* SPDX-License-Identifier: MIT */
/*
 * Stand-ins for ord_inih's ini_parse_stream (corpus WP6 stack tests, frozen
 * README sections 2, 4, and 5). The parser itself is the corpus build of the
 * vendored inih r63 ini.c, included unchanged through its corpus wrapper
 * (INIH_WRAPPER, an absolute path tests/oracle_native.rs defines) with
 * ini_parse_stream renamed; the stand-in calls it with a handler of its own
 * that forwards every call to the harness handler. Its frames differ from
 * the frozen DLL's, so only the stack alias relationships and extents can
 * make the events equal.
 *
 *   STANDIN_INI_FORWARD   forwards the same pointers (positive control)
 *   STANDIN_INI_EXTENT    flips one byte of `value` in place first: a
 *                         different string in the same buffer at the same
 *                         offset
 *   STANDIN_INI_ALIAS     passes a copy of `value` from a second stack
 *                         buffer: the same strings, two buffers instead of
 *                         one
 */
#define ini_parse_stream upstream_ini_parse_stream
#include INIH_WRAPPER
#undef ini_parse_stream

static ini_handler forwarded_handler;

static int forwarding_handler(void *user, const char *section, const char *name,
                              const char *value)
{
#if defined(STANDIN_INI_EXTENT)
    if (value != NULL && value[0] != '\0')
        ((volatile char *)value)[0] ^= 0x01;
    return forwarded_handler(user, section, name, value);
#elif defined(STANDIN_INI_ALIAS)
    char copy[INI_MAX_LINE];
    size_t index = 0;

    if (value == NULL)
        return forwarded_handler(user, section, name, value);
    while (index + 1 < sizeof(copy) && value[index] != '\0') {
        ((volatile char *)copy)[index] = value[index];
        index++;
    }
    copy[index] = '\0';
    return forwarded_handler(user, section, name, copy);
#else
    return forwarded_handler(user, section, name, value);
#endif
}

__declspec(dllexport) int ini_parse_stream(ini_reader reader, void *stream, ini_handler handler,
                                           void *user)
{
    forwarded_handler = handler;
    return upstream_ini_parse_stream(reader, stream, forwarding_handler, user);
}
