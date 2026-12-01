/* SPDX-License-Identifier: MIT */
/* Ordinary-code corpus wrapper (design section 1.4): musl 1.2.5
   src/prng/__seed48.c, byte for byte, under the in-repo prelude.
   It defines no function, only __seed48, the rand48 state the
   selected functions share. */
#include "../shim/prelude.h"
#include "../../../vendor/ord_musl_prng/upstream/__seed48.c"
