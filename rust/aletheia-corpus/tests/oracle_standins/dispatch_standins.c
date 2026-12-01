/* SPDX-License-Identifier: MIT */
/*
 * Hand-written stand-in for the ord_musl_string export musl_strdup that
 * reaches malloc through the scorer's import dispatch table instead of an
 * import table (corpus WP8 round 3): it exports aletheia_rt_imports (one
 * slot) and aletheia_rt_import_names, as the scorer's runtime does, and
 * imports nothing. Written from the C standard's contract of strdup, never
 * from Aletheia output. tests/oracle_native.rs prepends one define:
 *
 *   STANDIN_DISPATCH_OK           the slot is named for malloc (positive
 *                                 control: the same malloc event as the
 *                                 native run)
 *   STANDIN_DISPATCH_WRONG_NAMES  the slot is named for calloc while the
 *                                 runner asks for malloc (the child refuses)
 */
#include <stddef.h>
#include <stdint.h>

__declspec(dllexport) uint64_t aletheia_rt_imports[1];
#if defined(STANDIN_DISPATCH_WRONG_NAMES)
__declspec(dllexport) const char aletheia_rt_import_names[] =
    "api-ms-win-crt-heap-l1-1-0.dll!calloc\000";
#else
__declspec(dllexport) const char aletheia_rt_import_names[] =
    "api-ms-win-crt-heap-l1-1-0.dll!malloc\000";
#endif

__declspec(dllexport) char *musl_strdup(const char *source)
{
    size_t length = 0;
    char *copy;
    size_t index;

    while (source[length] != '\0')
        length++;
    copy = ((char *(*)(size_t))(uintptr_t)aletheia_rt_imports[0])(length + 1);
    if (copy == NULL)
        return NULL;
    /* volatile: the copy stays a loop, never a memcpy import. */
    for (index = 0; index <= length; index++)
        ((volatile char *)copy)[index] = source[index];
    return copy;
}
