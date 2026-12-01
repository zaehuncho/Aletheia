/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus, gap routines: switch statements.
 *
 * Written for this repository's known-source corpus. Every function is
 * deterministic, makes no OS call, and reads or writes memory only through
 * its arguments.
 *
 * Input domain (for the WP7 input plans). These parameters size a caller
 * buffer, so their extreme values are out of domain; a plan keeps each
 * within the memory it supplies:
 *   count_char_classes  length (bytes of text)
 *   parse_mode_flags    length (bytes of text)
 *   run_stack_machine   length (bytes of code), capacity (words of stack)
 * month_from_abbrev reads name as a NUL-terminated string. Every other
 * integer parameter is in domain over its whole range.
 */

#include <stddef.h>
#include <stdint.h>

/* Shape: dense switch over 0..11, the kind compilers lower to a jump table. */
#pragma comment(linker, "/EXPORT:opcode_cost")
uint32_t opcode_cost(uint32_t opcode)
{
    switch (opcode) {
    case 0:
        return 1;
    case 1:
        return 3;
    case 2:
        return 3;
    case 3:
        return 4;
    case 4:
        return 7;
    case 5:
        return 2;
    case 6:
        return 9;
    case 7:
        return 11;
    case 8:
        return 5;
    case 9:
        return 6;
    case 10:
        return 13;
    case 11:
        return 8;
    default:
        return 0;
    }
}

/* Shape: sparse switch, a compare tree rather than a table. */
#pragma comment(linker, "/EXPORT:http_status_class")
int32_t http_status_class(int32_t code)
{
    int32_t cls;

    switch (code) {
    case 100:
    case 101:
        cls = 1;
        break;
    case 200:
    case 201:
    case 202:
    case 204:
        cls = 2;
        break;
    case 301:
    case 302:
    case 304:
    case 307:
    case 308:
        cls = 3;
        break;
    case 400:
    case 401:
    case 403:
    case 404:
    case 409:
    case 429:
        cls = 4;
        break;
    case 500:
    case 502:
    case 503:
    case 504:
        cls = 5;
        break;
    default:
        cls = -1;
        break;
    }
    return cls;
}

/* Shape: fall-through accumulation, each case adds to the running total. */
#pragma comment(linker, "/EXPORT:days_before_month")
int32_t days_before_month(int32_t month, int32_t leap)
{
    int32_t days = 0;

    if (month < 1 || month > 12)
        return -1;
    switch (month) {
    case 12:
        days += 30;
        /* fall through */
    case 11:
        days += 31;
        /* fall through */
    case 10:
        days += 30;
        /* fall through */
    case 9:
        days += 31;
        /* fall through */
    case 8:
        days += 31;
        /* fall through */
    case 7:
        days += 30;
        /* fall through */
    case 6:
        days += 31;
        /* fall through */
    case 5:
        days += 30;
        /* fall through */
    case 4:
        days += 31;
        /* fall through */
    case 3:
        days += leap ? 29 : 28;
        /* fall through */
    case 2:
        days += 31;
        /* fall through */
    default:
        break;
    }
    return days;
}

/* Shape: switch on a char inside a loop, counting into an out-array. */
#pragma comment(linker, "/EXPORT:count_char_classes")
size_t count_char_classes(const char *text, size_t length, uint32_t counts[4])
{
    size_t i;
    size_t other = 0;

    counts[0] = counts[1] = counts[2] = counts[3] = 0;
    for (i = 0; i < length; i++) {
        switch (text[i]) {
        case ' ':
        case '\t':
        case '\r':
        case '\n':
            counts[0]++;
            break;
        case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9':
            counts[1]++;
            break;
        case '+': case '-': case '*': case '/': case '%':
        case '=': case '<': case '>':
            counts[2]++;
            break;
        case '(': case ')': case '[': case ']': case '{': case '}':
            counts[3]++;
            break;
        default:
            other++;
            break;
        }
    }
    return other;
}

/* Shape: nested switch, an outer group selector and inner per-group codes. */
#pragma comment(linker, "/EXPORT:command_weight")
int32_t command_weight(uint32_t group, uint32_t code)
{
    switch (group) {
    case 0:
        switch (code) {
        case 0:
            return 10;
        case 1:
            return 12;
        case 2:
            return 15;
        default:
            return -1;
        }
    case 1:
        switch (code) {
        case 0:
        case 1:
            return 20;
        case 4:
            return 24;
        case 9:
            return 29;
        default:
            return -2;
        }
    case 2:
        switch (code) {
        case 0x10:
            return 31;
        case 0x20:
            return 32;
        case 0x40:
            return 34;
        case 0x80:
            return 38;
        default:
            break;
        }
        return -3;
    case 7:
        return (int32_t)(code & 0xff);
    default:
        return -4;
    }
}

/* Shape: switch inside a loop that uses both continue and break. */
#pragma comment(linker, "/EXPORT:parse_mode_flags")
int32_t parse_mode_flags(const char *text, size_t length)
{
    int32_t flags = 0;
    size_t i;

    for (i = 0; i < length; i++) {
        switch (text[i]) {
        case ' ':
        case ',':
            continue;
        case 'r':
            flags |= 0x4;
            break;
        case 'w':
            flags |= 0x2;
            break;
        case 'x':
            flags |= 0x1;
            break;
        case '-':
            flags &= ~0x7;
            continue;
        case '!':
            flags |= 0x100;
            break;
        case '\0':
        case '#':
            return flags;
        default:
            return -1;
        }
        flags += 0x10;
    }
    return flags;
}

/* Shape: bytecode interpreter loop, a dense switch on each opcode. */
#pragma comment(linker, "/EXPORT:run_stack_machine")
int32_t run_stack_machine(const uint8_t *code, size_t length, int32_t *stack,
                          uint32_t capacity)
{
    size_t pc = 0;
    uint32_t sp = 0;
    uint32_t steps = 0;

    while (pc < length && steps < 4096) {
        uint8_t op = code[pc++];
        steps++;
        switch (op) {
        case 0: /* halt */
            return sp ? stack[sp - 1] : 0;
        case 1: /* push imm8 */
            if (pc >= length || sp >= capacity)
                return -1;
            stack[sp++] = (int8_t)code[pc++];
            break;
        case 2: /* add */
            if (sp < 2)
                return -2;
            stack[sp - 2] = (int32_t)((uint32_t)stack[sp - 2] + (uint32_t)stack[sp - 1]);
            sp--;
            break;
        case 3: /* sub */
            if (sp < 2)
                return -2;
            stack[sp - 2] = (int32_t)((uint32_t)stack[sp - 2] - (uint32_t)stack[sp - 1]);
            sp--;
            break;
        case 4: /* mul */
            if (sp < 2)
                return -2;
            stack[sp - 2] = (int32_t)((uint32_t)stack[sp - 2] * (uint32_t)stack[sp - 1]);
            sp--;
            break;
        case 5: /* dup */
            if (sp < 1 || sp >= capacity)
                return -3;
            stack[sp] = stack[sp - 1];
            sp++;
            break;
        case 6: /* swap */
            if (sp < 2)
                return -2;
            {
                int32_t t = stack[sp - 1];
                stack[sp - 1] = stack[sp - 2];
                stack[sp - 2] = t;
            }
            break;
        case 7: /* jump if zero, relative imm8 */
            if (pc >= length || sp < 1)
                return -4;
            if (stack[--sp] == 0)
                pc += code[pc];
            pc++;
            break;
        case 8: /* drop */
            if (sp < 1)
                return -3;
            sp--;
            break;
        default:
            return -5;
        }
    }
    return -6;
}

/* Shape: nested switch on characters, three-letter month abbreviations. */
#pragma comment(linker, "/EXPORT:month_from_abbrev")
int32_t month_from_abbrev(const char *name)
{
    switch (name[0]) {
    case 'J':
        if (name[1] == 'a' && name[2] == 'n')
            return 1;
        if (name[1] == 'u') {
            switch (name[2]) {
            case 'n':
                return 6;
            case 'l':
                return 7;
            default:
                return 0;
            }
        }
        return 0;
    case 'F':
        return (name[1] == 'e' && name[2] == 'b') ? 2 : 0;
    case 'M':
        if (name[1] != 'a')
            return 0;
        switch (name[2]) {
        case 'r':
            return 3;
        case 'y':
            return 5;
        default:
            return 0;
        }
    case 'A':
        switch (name[1]) {
        case 'p':
            return name[2] == 'r' ? 4 : 0;
        case 'u':
            return name[2] == 'g' ? 8 : 0;
        default:
            return 0;
        }
    case 'S':
        return (name[1] == 'e' && name[2] == 'p') ? 9 : 0;
    case 'O':
        return (name[1] == 'c' && name[2] == 't') ? 10 : 0;
    case 'N':
        return (name[1] == 'o' && name[2] == 'v') ? 11 : 0;
    case 'D':
        return (name[1] == 'e' && name[2] == 'c') ? 12 : 0;
    default:
        return 0;
    }
}
