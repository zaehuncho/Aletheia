/* SPDX-License-Identifier: MIT */
/*
 * Exports of ord_musl_search (ordinary-code corpus, design section 1.4): one
 * /EXPORT per program.json export, in the same order. Generated from
 * test-corpus/vendor/ord_musl_search/selection.json; a crate test checks that this
 * list and program.json agree.
 */
#pragma comment(linker, "/EXPORT:musl_hcreate")
#pragma comment(linker, "/EXPORT:musl_hdestroy")
#pragma comment(linker, "/EXPORT:musl_hsearch")
#pragma comment(linker, "/EXPORT:musl_insque")
#pragma comment(linker, "/EXPORT:musl_remque")
#pragma comment(linker, "/EXPORT:musl_tdelete")
#pragma comment(linker, "/EXPORT:musl_tdestroy")
#pragma comment(linker, "/EXPORT:musl_tfind")
#pragma comment(linker, "/EXPORT:musl___tsearch_balance")
#pragma comment(linker, "/EXPORT:musl_tsearch")
#pragma comment(linker, "/EXPORT:musl_twalk")
