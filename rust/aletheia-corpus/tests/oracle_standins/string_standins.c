/* SPDX-License-Identifier: MIT */
/*
 * Hand-written stand-ins for ord_musl_string exports (corpus WP6 negative
 * oracle tests, frozen README section 4). Written for this repository from
 * the C standard's contract of each function, never from Aletheia output.
 * tests/oracle_native.rs prepends one STANDIN_* define and builds the file
 * as a /NOENTRY DLL.
 *
 *   STANDIN_MEMCHR_OK          correct memchr (positive control)
 *   STANDIN_MEMCHR_OUT_BYTE    correct result, also writes one byte of the
 *                              searched buffer past the match
 *   STANDIN_MEMCHR_GUARD       correct result, also writes the guard byte
 *                              just before the buffer
 *   STANDIN_STRDUP_SHORT       strdup calling malloc(len) instead of
 *                              malloc(len + 1)
 *   STANDIN_STRLEN_FAULT       strlen that reads far past its string, into
 *                              the oracle arena's reserved, inaccessible
 *                              tail
 *   STANDIN_STRLEN_KERNEL32    strlen that calls a kernel32 function (an
 *                              import outside the allowlist)
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#if defined(STANDIN_MEMCHR_OK) || defined(STANDIN_MEMCHR_OUT_BYTE) || defined(STANDIN_MEMCHR_GUARD)
__declspec(dllexport) void *musl_memchr(const void *source, int value, size_t length)
{
    const unsigned char *bytes = (const unsigned char *)source;
    unsigned char wanted = (unsigned char)value;
    size_t index;

    for (index = 0; index < length; index++) {
        if (bytes[index] == wanted) {
#if defined(STANDIN_MEMCHR_OUT_BYTE)
            if (index + 1 < length)
                ((volatile unsigned char *)bytes)[index + 1] ^= 0x01;
#elif defined(STANDIN_MEMCHR_GUARD)
            ((volatile unsigned char *)bytes)[-1] ^= 0x01;
#endif
            return (void *)(bytes + index);
        }
    }
    return NULL;
}
#endif

#if defined(STANDIN_STRDUP_SHORT)
__declspec(dllexport) char *musl_strdup(const char *source)
{
    size_t length = 0;
    char *copy;
    size_t index;

    while (source[length] != '\0')
        length++;
    copy = (char *)malloc(length);
    if (copy == NULL)
        return NULL;
    for (index = 0; index <= length; index++)
        copy[index] = source[index];
    return copy;
}
#endif

#if defined(STANDIN_STRLEN_FAULT)
__declspec(dllexport) size_t musl_strlen(const char *text)
{
    size_t length = 0;

    while (text[length] != '\0')
        length++;
    /* 0x480000 bytes past a plan block is inside the arena reservation's
       last megabyte, which the oracle reserves without access. */
    return length + (size_t)((const volatile char *)text)[0x480000];
}
#endif

#if defined(STANDIN_STRLEN_KERNEL32)
__declspec(dllimport) unsigned long __stdcall GetTickCount(void);

__declspec(dllexport) size_t musl_strlen(const char *text)
{
    size_t length = 0;

    while (text[length] != '\0')
        length++;
    return length + (GetTickCount() & 0);
}
#endif
