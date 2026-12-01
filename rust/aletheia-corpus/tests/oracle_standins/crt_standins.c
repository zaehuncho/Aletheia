/* SPDX-License-Identifier: MIT */
/*
 * Hand-written stand-in for ord_gap_crt's rotate_buffer_left (corpus WP6
 * positive control, frozen README section 4): the same contract (malloc
 * scratch of `shift` bytes, rotate left, free) with every memcpy and
 * memmove import replaced by a byte loop. Intrinsic-family imports compare
 * by memory effect only, so this must validate. Written for this
 * repository from the routine's documented shape, never from Aletheia
 * output.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

__declspec(dllexport) int32_t rotate_buffer_left(uint8_t *buffer, size_t length, size_t shift)
{
    volatile uint8_t *saved;
    size_t index;

    if (length == 0)
        return 0;
    shift %= length;
    if (shift == 0)
        return 0;
    saved = (volatile uint8_t *)malloc(shift);
    if (saved == NULL)
        return -1;
    for (index = 0; index < shift; index++)
        saved[index] = buffer[index];
    for (index = 0; index + shift < length; index++)
        ((volatile uint8_t *)buffer)[index] = buffer[index + shift];
    for (index = 0; index < shift; index++)
        ((volatile uint8_t *)buffer)[length - shift + index] = saved[index];
    free((void *)saved);
    return 1;
}
