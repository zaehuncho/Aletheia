/* SPDX-License-Identifier: MIT */
/*
 * musl 1.2.5 src/string under MSVC (ordinary-code corpus, design section
 * 1.4). Every wrapper in src/ includes this prelude before its upstream
 * file. It renames each selected function to musl_<name>, so no
 * definition collides with an MSVC intrinsic or C runtime declaration and
 * MSVC's own loop-to-memset rewrite calls the C runtime's memset, never
 * musl's; it declares every renamed function with musl's prototype, so
 * calls between them never fall back to implicit int declarations; and it
 * stands in for musl's internal macros (hidden, weak_alias: aliases are
 * not separate functions, design section 2) and locale_t.
 */
#ifndef ORD_MUSL_STRING_PRELUDE_H
#define ORD_MUSL_STRING_PRELUDE_H

/* MSVC headers: declare no POSIX-named functions, define no ctype
   macros, and give no deprecation warnings, so the prototypes below are
   the only ones and every ctype call is a call. */
#define _CRT_DECLARE_NONSTDC_NAMES 0
#define _CTYPE_DISABLE_MACROS
#define _CRT_SECURE_NO_WARNINGS

#define bcopy musl_bcopy
#define bzero musl_bzero
#define memccpy musl_memccpy
#define memchr musl_memchr
#define memcmp musl_memcmp
#define memcpy musl_memcpy
#define memmem musl_memmem
#define memmove musl_memmove
#define mempcpy musl_mempcpy
#define __memrchr musl___memrchr
#define memset musl_memset
#define __stpcpy musl___stpcpy
#define __stpncpy musl___stpncpy
#define strcasecmp musl_strcasecmp
#define strcasestr musl_strcasestr
#define strcat musl_strcat
#define strchr musl_strchr
#define __strchrnul musl___strchrnul
#define strcmp musl_strcmp
#define strcpy musl_strcpy
#define strcspn musl_strcspn
#define strdup musl_strdup
#define strlcat musl_strlcat
#define strlcpy musl_strlcpy
#define strlen musl_strlen
#define strncasecmp musl_strncasecmp
#define strncat musl_strncat
#define strncmp musl_strncmp
#define strncpy musl_strncpy
#define strndup musl_strndup
#define strnlen musl_strnlen
#define strpbrk musl_strpbrk
#define strrchr musl_strrchr
#define strsep musl_strsep
#define strspn musl_strspn
#define strstr musl_strstr
#define strtok musl_strtok
#define strtok_r musl_strtok_r
#define strverscmp musl_strverscmp
#define swab musl_swab

#define hidden
#define weak_alias(old, new) extern int musl_weak_alias_dropped

#include <stddef.h>

typedef struct __locale_struct *locale_t;
typedef long long ssize_t;

void bcopy(const void *, void *, size_t);
void bzero(void *, size_t);
void *memccpy(void *, const void *, int, size_t);
void *memchr(const void *, int, size_t);
int memcmp(const void *, const void *, size_t);
void *memcpy(void *, const void *, size_t);
void *memmem(const void *, size_t, const void *, size_t);
void *memmove(void *, const void *, size_t);
void *mempcpy(void *, const void *, size_t);
void *__memrchr(const void *, int, size_t);
void *memset(void *, int, size_t);
char *__stpcpy(char *, const char *);
char *__stpncpy(char *, const char *, size_t);
int strcasecmp(const char *, const char *);
char *strcasestr(const char *, const char *);
char *strcat(char *, const char *);
char *strchr(const char *, int);
char *__strchrnul(const char *, int);
int strcmp(const char *, const char *);
char *strcpy(char *, const char *);
size_t strcspn(const char *, const char *);
char *strdup(const char *);
size_t strlcat(char *, const char *, size_t);
size_t strlcpy(char *, const char *, size_t);
size_t strlen(const char *);
int strncasecmp(const char *, const char *, size_t);
char *strncat(char *, const char *, size_t);
int strncmp(const char *, const char *, size_t);
char *strncpy(char *, const char *, size_t);
char *strndup(const char *, size_t);
size_t strnlen(const char *, size_t);
char *strpbrk(const char *, const char *);
char *strrchr(const char *, int);
char *strsep(char **, const char *);
size_t strspn(const char *, const char *);
char *strstr(const char *, const char *);
char *strtok(char *, const char *);
char *strtok_r(char *, const char *, char **);
int strverscmp(const char *, const char *);
void swab(const void *, void *, ssize_t);

#endif
