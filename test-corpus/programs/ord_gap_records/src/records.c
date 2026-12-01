/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus, gap routines: records and struct access through
 * pointers.
 *
 * Written for this repository's known-source corpus. Every function is
 * deterministic, makes no OS call, and reads or writes memory only through
 * its arguments.
 *
 * Input domain (for the WP7 input plans). These parameters size a caller
 * buffer, so their extreme values are out of domain; a plan keeps each
 * within the memory it supplies:
 *   wire_records_checksum  count (15-byte records)
 *   array_min_max          count (words of values)
 * grid_cell_value checks x and y against the grid, whose height and width
 * fields must match the arrays they describe. The linked lists the list
 * routines take must be acyclic and NULL-terminated. Every other integer
 * parameter is in domain over its whole range.
 */

#include <stddef.h>
#include <stdint.h>

/* Singly linked list node, 16 bytes on x64. */
struct item {
    struct item *next;
    int32_t key;
    int32_t value;
};

/* Shape: sorted linked-list insert through a pointer to the head pointer. */
#pragma comment(linker, "/EXPORT:list_insert_sorted")
uint32_t list_insert_sorted(struct item **head, struct item *node)
{
    struct item **link = head;
    uint32_t position = 0;

    while (*link != NULL && (*link)->key < node->key) {
        link = &(*link)->next;
        position++;
    }
    node->next = *link;
    *link = node;
    return position;
}

/* Shape: linked-list unlink by key, returning the removed node or NULL. */
#pragma comment(linker, "/EXPORT:list_remove_key")
struct item *list_remove_key(struct item **head, int32_t key)
{
    struct item *prev = NULL;
    struct item *cur = *head;

    while (cur != NULL) {
        if (cur->key == key) {
            if (prev == NULL)
                *head = cur->next;
            else
                prev->next = cur->next;
            cur->next = NULL;
            return cur;
        }
        prev = cur;
        cur = cur->next;
    }
    return NULL;
}

/* Shape: in-place linked-list reversal, returning the new head. */
#pragma comment(linker, "/EXPORT:list_reverse")
struct item *list_reverse(struct item *head)
{
    struct item *prev = NULL;

    while (head != NULL) {
        struct item *next = head->next;
        head->next = prev;
        prev = head;
        head = next;
    }
    return prev;
}

/* Three-level structure: grid -> row pointers -> cell pointers -> cell. */
struct cell {
    int32_t value;
    uint32_t revision;
};

struct row {
    uint32_t width;
    uint32_t reserved;
    struct cell **cells;
};

struct grid {
    uint32_t height;
    uint32_t default_value;
    struct row **rows;
};

/* Shape: three-level pointer chase with NULL and bounds checks at each level. */
#pragma comment(linker, "/EXPORT:grid_cell_value")
int32_t grid_cell_value(const struct grid *g, uint32_t y, uint32_t x)
{
    const struct row *r;
    const struct cell *c;

    if (g == NULL || y >= g->height || g->rows == NULL)
        return -1;
    r = g->rows[y];
    if (r == NULL || x >= r->width || r->cells == NULL)
        return (int32_t)g->default_value;
    c = r->cells[x];
    if (c == NULL)
        return (int32_t)g->default_value;
    return c->value;
}

/* An IPv4-style header word made of bit-fields. */
struct header_bits {
    uint32_t version : 4;
    uint32_t words : 4;
    uint32_t service : 6;
    uint32_t congestion : 2;
    uint32_t total_length : 16;
    uint32_t ident : 16;
    uint32_t flags : 3;
    uint32_t fragment : 13;
};

/* Shape: bit-field stores with masking of out-of-range inputs. */
#pragma comment(linker, "/EXPORT:header_bits_encode")
void header_bits_encode(struct header_bits *h, uint32_t words, uint32_t service,
                        uint32_t total_length, uint32_t ident)
{
    h->version = 4;
    h->words = words & 0xf;
    h->service = service & 0x3f;
    h->congestion = 0;
    h->total_length = total_length & 0xffff;
    h->ident = ident & 0xffff;
    h->flags = 2;
    h->fragment = 0;
}

/* Shape: bit-field loads combined into a validity code. */
#pragma comment(linker, "/EXPORT:header_bits_check")
int32_t header_bits_check(const struct header_bits *h)
{
    uint32_t header_bytes;

    if (h->version != 4)
        return -1;
    if (h->words < 5)
        return -2;
    header_bytes = h->words * 4u;
    if (h->total_length < header_bytes)
        return -3;
    if ((h->flags & 0x1) != 0 && h->fragment == 0 && h->total_length == header_bytes)
        return -4;
    return (int32_t)(h->total_length - header_bytes);
}

/* A tagged union holding one of several integer widths or a short array. */
struct tagged_value {
    uint32_t tag;
    uint32_t length;
    union {
        int8_t i8;
        int16_t i16;
        int32_t i32;
        int64_t i64;
        uint8_t bytes[8];
    } as;
};

/* Shape: union read selected by a tag, sign-extending to 64 bits. */
#pragma comment(linker, "/EXPORT:tagged_value_widen")
int64_t tagged_value_widen(const struct tagged_value *v)
{
    uint64_t out = 0;
    uint32_t i;

    switch (v->tag) {
    case 1:
        return v->as.i8;
    case 2:
        return v->as.i16;
    case 4:
        return v->as.i32;
    case 8:
        return v->as.i64;
    case 16:
        for (i = 0; i < v->length && i < 8; i++)
            out |= (uint64_t)v->as.bytes[i] << (8 * i);
        return (int64_t)out;
    default:
        return 0;
    }
}

#pragma pack(push, 1)
/* A packed wire record: 15 bytes, fields at unaligned offsets. */
struct wire_record {
    uint8_t kind;
    uint32_t id;
    uint16_t length;
    uint64_t stamp;
};
#pragma pack(pop)

/* Shape: packed record walk, summing unaligned fields of each record. */
#pragma comment(linker, "/EXPORT:wire_records_checksum")
uint64_t wire_records_checksum(const struct wire_record *records, size_t count)
{
    uint64_t sum = 0;
    size_t i;

    for (i = 0; i < count; i++) {
        if (records[i].kind == 0)
            break;
        sum += records[i].id;
        sum ^= (uint64_t)records[i].length << 32;
        sum += records[i].stamp;
    }
    return sum;
}

/* A 16-byte rectangle, passed by reference under the Win64 ABI. */
struct rect {
    int32_t x;
    int32_t y;
    int32_t width;
    int32_t height;
};

/* Shape: struct return through the hidden result pointer, two by-value inputs. */
#pragma comment(linker, "/EXPORT:rect_intersect")
struct rect rect_intersect(struct rect a, struct rect b)
{
    struct rect out;
    int64_t right;
    int64_t bottom;
    int64_t a_right = (int64_t)a.x + a.width;
    int64_t b_right = (int64_t)b.x + b.width;
    int64_t a_bottom = (int64_t)a.y + a.height;
    int64_t b_bottom = (int64_t)b.y + b.height;

    out.x = a.x > b.x ? a.x : b.x;
    out.y = a.y > b.y ? a.y : b.y;
    right = a_right < b_right ? a_right : b_right;
    bottom = a_bottom < b_bottom ? a_bottom : b_bottom;
    if (right <= out.x || bottom <= out.y) {
        out.width = 0;
        out.height = 0;
    } else {
        out.width = (int32_t)(right - out.x);
        out.height = (int32_t)(bottom - out.y);
    }
    return out;
}

/* An 8-byte pair, returned in RAX under the Win64 ABI. */
struct min_max {
    int32_t min;
    int32_t max;
};

/* Shape: small struct return in a register, built in a loop. */
#pragma comment(linker, "/EXPORT:array_min_max")
struct min_max array_min_max(const int32_t *values, size_t count)
{
    struct min_max mm;
    size_t i;

    mm.min = INT32_MAX;
    mm.max = INT32_MIN;
    for (i = 0; i < count; i++) {
        if (values[i] < mm.min)
            mm.min = values[i];
        if (values[i] > mm.max)
            mm.max = values[i];
    }
    return mm;
}
