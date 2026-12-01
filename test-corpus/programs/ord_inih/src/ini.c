/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus wrapper (design section 1.4): builds the vendored
 * inih r63 ini.c byte for byte. ini_parse and ini_parse_file are excluded
 * from the corpus (os_or_locale, selection.json) because they read files;
 * the four stdio functions they call are bound here to local stubs that
 * fail, so the DLL imports no file I/O. The selected functions
 * (ini_parse_stream, ini_parse_string, ini_parse_string_length) call none
 * of them.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>

static FILE *corpus_no_fopen(const char *name, const char *mode)
{
    (void)name;
    (void)mode;
    return NULL;
}

static int corpus_no_fclose(FILE *file)
{
    (void)file;
    return EOF;
}

static char *corpus_no_fgets(char *line, int size, FILE *file)
{
    (void)line;
    (void)size;
    (void)file;
    return NULL;
}

static int corpus_no_ferror(FILE *file)
{
    (void)file;
    return 1;
}

#define fopen corpus_no_fopen
#define fclose corpus_no_fclose
#define fgets corpus_no_fgets
#define ferror corpus_no_ferror

#include "../../../vendor/ord_inih/upstream/ini.c"
