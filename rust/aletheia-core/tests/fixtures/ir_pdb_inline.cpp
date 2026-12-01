#include "ir_pdb_inline.h"

extern "C" __declspec(dllexport) unsigned with_inlining(volatile unsigned *cell, unsigned value) {
    unsigned first = inline_outer(cell, value);
    unsigned second = inline_leaf(cell, value + 2);
    return first ^ second;
}

extern "C" __declspec(dllexport) unsigned without_inlining(volatile unsigned *cell) {
    return *cell + 1;
}
