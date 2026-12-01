/* SPDX-License-Identifier: MIT */
/*
 * Compile-time layout check for the input plans (corpus WP7). Every struct
 * offset and enum value the generator (generate.rs and its modules) writes
 * into a block is asserted here against the vendored headers and the gap
 * sources, for MSVC x64. Compile only; nothing is linked or run:
 *
 *   cl /nologo /c /std:c17 /W3 /DZ_SOLO /DXXH_STATIC_LINKING_ONLY
 *      /I test-corpus/vendor/ord_zlib_inflate/upstream
 *      /I test-corpus/vendor/ord_jsmn/upstream
 *      /I test-corpus/vendor/ord_rxi_map/upstream
 *      /I test-corpus/vendor/ord_rxi_vec/upstream
 *      /I test-corpus/vendor/ord_xxhash/upstream
 *      /I test-corpus/programs/ord_gap_records/src
 *      /I test-corpus/programs/ord_gap_recursion/src
 *      /Fo<scratch>/layout_probe.obj test-corpus/plans/tools/layout_probe.c
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

/* zlib 1.3.1 (Z_SOLO): z_stream, gz_header, inflate_state, code. */
#include "zutil.h"
#include "inftrees.h"
#include "inflate.h"

static_assert(sizeof(z_stream) == 88, "z_stream size");
static_assert(offsetof(z_stream, next_in) == 0, "next_in");
static_assert(offsetof(z_stream, avail_in) == 8, "avail_in");
static_assert(offsetof(z_stream, total_in) == 12, "total_in");
static_assert(offsetof(z_stream, next_out) == 16, "next_out");
static_assert(offsetof(z_stream, avail_out) == 24, "avail_out");
static_assert(offsetof(z_stream, total_out) == 28, "total_out");
static_assert(offsetof(z_stream, msg) == 32, "msg");
static_assert(offsetof(z_stream, state) == 40, "state");
static_assert(offsetof(z_stream, zalloc) == 48, "zalloc");
static_assert(offsetof(z_stream, zfree) == 56, "zfree");
static_assert(offsetof(z_stream, opaque) == 64, "opaque");
static_assert(offsetof(z_stream, data_type) == 72, "data_type");
static_assert(offsetof(z_stream, adler) == 76, "adler");

static_assert(sizeof(gz_header) == 72, "gz_header size");
static_assert(offsetof(gz_header, extra) == 16, "extra");
static_assert(offsetof(gz_header, extra_max) == 28, "extra_max");
static_assert(offsetof(gz_header, name) == 32, "name");
static_assert(offsetof(gz_header, name_max) == 40, "name_max");
static_assert(offsetof(gz_header, comment) == 48, "comment");
static_assert(offsetof(gz_header, comm_max) == 56, "comm_max");
static_assert(offsetof(gz_header, done) == 64, "done");

static_assert(sizeof(code) == 4, "code size");
static_assert(ENOUGH_LENS == 852 && ENOUGH_DISTS == 592, "ENOUGH");
static_assert(sizeof(struct inflate_state) == 7152, "inflate_state size");
static_assert(offsetof(struct inflate_state, strm) == 0, "strm");
static_assert(offsetof(struct inflate_state, mode) == 8, "mode");
static_assert(offsetof(struct inflate_state, last) == 12, "last");
static_assert(offsetof(struct inflate_state, wrap) == 16, "wrap");
static_assert(offsetof(struct inflate_state, havedict) == 20, "havedict");
static_assert(offsetof(struct inflate_state, flags) == 24, "flags");
static_assert(offsetof(struct inflate_state, dmax) == 28, "dmax");
static_assert(offsetof(struct inflate_state, check) == 32, "check");
static_assert(offsetof(struct inflate_state, total) == 36, "total");
static_assert(offsetof(struct inflate_state, head) == 40, "head");
static_assert(offsetof(struct inflate_state, wbits) == 48, "wbits");
static_assert(offsetof(struct inflate_state, wsize) == 52, "wsize");
static_assert(offsetof(struct inflate_state, whave) == 56, "whave");
static_assert(offsetof(struct inflate_state, wnext) == 60, "wnext");
static_assert(offsetof(struct inflate_state, window) == 64, "window");
static_assert(offsetof(struct inflate_state, hold) == 72, "hold");
static_assert(offsetof(struct inflate_state, bits) == 76, "bits");
static_assert(offsetof(struct inflate_state, length) == 80, "length");
static_assert(offsetof(struct inflate_state, offset) == 84, "offset");
static_assert(offsetof(struct inflate_state, lencode) == 96, "lencode");
static_assert(offsetof(struct inflate_state, distcode) == 104, "distcode");
static_assert(offsetof(struct inflate_state, lenbits) == 112, "lenbits");
static_assert(offsetof(struct inflate_state, distbits) == 116, "distbits");
static_assert(offsetof(struct inflate_state, have) == 132, "have");
static_assert(offsetof(struct inflate_state, next) == 136, "next");
static_assert(offsetof(struct inflate_state, lens) == 144, "lens");
static_assert(offsetof(struct inflate_state, codes) == 1360, "codes");
static_assert(offsetof(struct inflate_state, sane) == 7136, "sane");
static_assert(offsetof(struct inflate_state, back) == 7140, "back");
static_assert(offsetof(struct inflate_state, was) == 7144, "was");
static_assert(HEAD == 16180 && DICT == 16190 && TYPE == 16191, "modes");
static_assert(STORED == 16193 && COPY == 16195 && LEN == 16200, "modes");
static_assert(MATCH == 16204 && DONE == 16208 && BAD == 16209 && SYNC == 16211, "modes");

/* jsmn. */
#define JSMN_HEADER
#include "jsmn.h"
static_assert(sizeof(jsmntok_t) == 16, "jsmntok_t");
static_assert(sizeof(jsmn_parser) == 12, "jsmn_parser");
static_assert(offsetof(jsmn_parser, toksuper) == 8, "toksuper");

/* rxi map (map_node_t is private to map.c; its definition is repeated). */
#include "map.h"
struct map_node_t {
    unsigned hash;
    void *value;
    map_node_t *next;
};
static_assert(sizeof(map_base_t) == 16, "map_base_t");
static_assert(offsetof(map_base_t, nbuckets) == 8 && offsetof(map_base_t, nnodes) == 12, "map_base_t fields");
static_assert(sizeof(map_iter_t) == 16 && offsetof(map_iter_t, node) == 8, "map_iter_t");
static_assert(sizeof(struct map_node_t) == 24, "map_node_t");
static_assert(offsetof(struct map_node_t, value) == 8 && offsetof(struct map_node_t, next) == 16, "map_node_t fields");

/* rxi vec. */
#include "vec.h"
typedef vec_t(int) probe_vec_int;
static_assert(offsetof(probe_vec_int, data) == 0, "vec data");
static_assert(offsetof(probe_vec_int, length) == 8, "vec length");
static_assert(offsetof(probe_vec_int, capacity) == 12, "vec capacity");

/* xxHash 0.8.3 streaming states. */
#define XXH_NO_XXH3
#include "xxhash.h"
static_assert(sizeof(XXH32_state_t) == 48, "XXH32_state_t");
static_assert(offsetof(XXH32_state_t, acc) == 8, "XXH32 acc");
static_assert(offsetof(XXH32_state_t, buffer) == 24, "XXH32 buffer");
static_assert(offsetof(XXH32_state_t, bufferedSize) == 40, "XXH32 bufferedSize");
static_assert(sizeof(XXH64_state_t) == 88, "XXH64_state_t");
static_assert(offsetof(XXH64_state_t, acc) == 8, "XXH64 acc");
static_assert(offsetof(XXH64_state_t, buffer) == 40, "XXH64 buffer");
static_assert(offsetof(XXH64_state_t, bufferedSize) == 72, "XXH64 bufferedSize");

/* musl tsearch.h node and insque node (repeated from the upstream files). */
struct musl_tree_node {
    const void *key;
    void *a[2];
    int h;
};
static_assert(sizeof(struct musl_tree_node) == 32, "tsearch node");
static_assert(offsetof(struct musl_tree_node, a) == 8 && offsetof(struct musl_tree_node, h) == 24, "tsearch fields");
struct musl_queue_node {
    struct musl_queue_node *next;
    struct musl_queue_node *prev;
};
static_assert(sizeof(struct musl_queue_node) == 16, "insque node");

/* Gap routines: the structs of records.c and recursion.c themselves. */
#include "records.c"
static_assert(sizeof(struct item) == 16 && offsetof(struct item, key) == 8, "item");
static_assert(sizeof(struct cell) == 8, "cell");
static_assert(sizeof(struct row) == 16 && offsetof(struct row, cells) == 8, "row");
static_assert(sizeof(struct grid) == 16 && offsetof(struct grid, rows) == 8, "grid");
static_assert(sizeof(struct header_bits) == 8, "header_bits");
static_assert(sizeof(struct tagged_value) == 16 && offsetof(struct tagged_value, as) == 8, "tagged_value");
static_assert(sizeof(struct wire_record) == 15, "wire_record");
static_assert(offsetof(struct wire_record, id) == 1 && offsetof(struct wire_record, length) == 5, "wire_record fields");
static_assert(offsetof(struct wire_record, stamp) == 7, "wire_record stamp");
static_assert(sizeof(struct rect) == 16 && sizeof(struct min_max) == 8, "rect, min_max");
#include "recursion.c"
static_assert(sizeof(struct tree_node) == 12, "tree_node");
static_assert(offsetof(struct tree_node, left) == 4 && offsetof(struct tree_node, right) == 8, "tree_node links");
