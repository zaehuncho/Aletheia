static __forceinline unsigned inline_leaf(volatile unsigned *cell, unsigned value) {
    unsigned previous = *cell;
    *cell = previous + value;
    return previous;
}

static __forceinline unsigned inline_outer(volatile unsigned *cell, unsigned value) {
    unsigned previous = inline_leaf(cell, value ^ 3);
    return previous + *cell;
}
