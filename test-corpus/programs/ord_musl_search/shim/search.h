/* SPDX-License-Identifier: MIT */
/*
 * Stands in for musl's <search.h> (MSVC's <search.h> has none of tsearch,
 * hsearch, or insque): the types and prototypes of musl 1.2.5, under the
 * prelude's renames.
 */
#ifndef ORD_MUSL_SEARCH_SEARCH_H
#define ORD_MUSL_SEARCH_SEARCH_H

#include "prelude.h"

typedef enum { FIND, ENTER } ACTION;
typedef enum { preorder, postorder, endorder, leaf } VISIT;

typedef struct entry {
    char *key;
    void *data;
} ENTRY;

struct hsearch_data {
    struct __tab *__tab;
    unsigned int __unused1;
    unsigned int __unused2;
};

int hcreate(size_t);
void hdestroy(void);
ENTRY *hsearch(ENTRY, ACTION);

void insque(void *, void *);
void remque(void *);

void *tdelete(const void *, void **, int (*)(const void *, const void *));
void tdestroy(void *, void (*)(void *));
void *tfind(const void *, void *const *, int (*)(const void *, const void *));
void *tsearch(const void *, void **, int (*)(const void *, const void *));
void twalk(const void *, void (*)(const void *, VISIT, int));

#endif
