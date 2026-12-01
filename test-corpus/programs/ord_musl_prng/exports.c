/* SPDX-License-Identifier: MIT */
/*
 * Exports of ord_musl_prng (ordinary-code corpus, design section 1.4): one
 * /EXPORT per program.json export, in the same order. Generated from
 * test-corpus/vendor/ord_musl_prng/selection.json; a crate test checks that this
 * list and program.json agree.
 */
#pragma comment(linker, "/EXPORT:musl___rand48_step")
#pragma comment(linker, "/EXPORT:musl_lcong48")
#pragma comment(linker, "/EXPORT:musl_nrand48")
#pragma comment(linker, "/EXPORT:musl_lrand48")
#pragma comment(linker, "/EXPORT:musl_jrand48")
#pragma comment(linker, "/EXPORT:musl_mrand48")
#pragma comment(linker, "/EXPORT:musl_srand")
#pragma comment(linker, "/EXPORT:musl_rand")
#pragma comment(linker, "/EXPORT:musl_rand_r")
#pragma comment(linker, "/EXPORT:musl_srandom")
#pragma comment(linker, "/EXPORT:musl_initstate")
#pragma comment(linker, "/EXPORT:musl_setstate")
#pragma comment(linker, "/EXPORT:musl_random")
#pragma comment(linker, "/EXPORT:musl_seed48")
#pragma comment(linker, "/EXPORT:musl_srand48")
