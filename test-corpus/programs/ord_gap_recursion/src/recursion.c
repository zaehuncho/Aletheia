/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus, gap routines: recursion.
 *
 * Written for this repository's known-source corpus. Every function is
 * deterministic, makes no OS call, and reads or writes memory only through
 * its arguments. Each recursion is bounded by its arguments, a depth
 * parameter, or a fixed limit, so no input can exhaust the stack.
 *
 * Input domain (for the WP7 input plans). These parameters size or index a
 * caller buffer, so their extreme values are out of domain; a plan keeps
 * each within the memory it supplies:
 *   tree_depth       count (nodes in the array)
 *   tree_sum         count (nodes in the array)
 *   quicksort_i32    low, high (indexes into values: values holds index
 *                    high, and low is not negative when low < high)
 *   eval_expression  length (bytes of text)
 * Every other integer parameter, including the tree routines' index and
 * limit, is in domain over its whole range.
 */

#include <stddef.h>
#include <stdint.h>

/*
 * A binary tree stored in a caller array; children are indexes, -1 is none.
 * The links must form a tree: no node is its own descendant and none is the
 * child of two nodes. Shared or cyclic links make the walks exponential and
 * can overflow tree_sum's int64 total.
 */
struct tree_node {
    int32_t value;
    int32_t left;
    int32_t right;
};

/* Deepest walk the tree routines make, whatever limit the caller passes. */
#define TREE_DEPTH_CAP 256

/* Shape: single self-call factorial, 0 when the result would overflow. */
#pragma comment(linker, "/EXPORT:factorial_u64")
uint64_t factorial_u64(uint32_t n)
{
    if (n > 20)
        return 0;
    if (n < 2)
        return 1;
    return n * factorial_u64(n - 1);
}

/* Shape: two self-calls per level, naive Fibonacci capped at n = 24. */
#pragma comment(linker, "/EXPORT:fibonacci_u32")
uint32_t fibonacci_u32(uint32_t n)
{
    if (n > 24)
        return 0;
    if (n < 2)
        return n;
    return fibonacci_u32(n - 1) + fibonacci_u32(n - 2);
}

/* Shape: tail-position self-call, Euclid's algorithm on 64-bit values. */
#pragma comment(linker, "/EXPORT:gcd_u64")
uint64_t gcd_u64(uint64_t a, uint64_t b)
{
    if (b == 0)
        return a;
    return gcd_u64(b, a % b);
}

/* Shape: nested self-call (Ackermann) bounded by a depth limit and a shared call budget. */
#pragma comment(linker, "/EXPORT:ackermann_bounded")
uint32_t ackermann_bounded(uint32_t m, uint32_t n, uint32_t depth, uint32_t *budget)
{
    uint32_t inner;

    if (depth > 2048 || *budget == 0)
        return UINT32_MAX;
    --*budget;
    if (m == 0)
        return n + 1;
    if (n == 0)
        return ackermann_bounded(m - 1, 1, depth + 1, budget);
    inner = ackermann_bounded(m, n - 1, depth + 1, budget);
    if (inner == UINT32_MAX)
        return UINT32_MAX;
    return ackermann_bounded(m - 1, inner, depth + 1, budget);
}

/* Shape: tree depth over arena nodes, recursing into both children. */
#pragma comment(linker, "/EXPORT:tree_depth")
uint32_t tree_depth(const struct tree_node *nodes, uint32_t count, int32_t index,
                    uint32_t limit)
{
    uint32_t left;
    uint32_t right;

    if (limit > TREE_DEPTH_CAP)
        limit = TREE_DEPTH_CAP;
    if (index < 0 || (uint32_t)index >= count || limit == 0)
        return 0;
    left = tree_depth(nodes, count, nodes[index].left, limit - 1);
    right = tree_depth(nodes, count, nodes[index].right, limit - 1);
    return 1 + (left > right ? left : right);
}

/* Shape: tree sum over arena nodes, an accumulating recursive walk. */
#pragma comment(linker, "/EXPORT:tree_sum")
int64_t tree_sum(const struct tree_node *nodes, uint32_t count, int32_t index,
                 uint32_t limit)
{
    const struct tree_node *node;

    if (limit > TREE_DEPTH_CAP)
        limit = TREE_DEPTH_CAP;
    if (index < 0 || (uint32_t)index >= count || limit == 0)
        return 0;
    node = &nodes[index];
    return node->value + tree_sum(nodes, count, node->left, limit - 1) +
           tree_sum(nodes, count, node->right, limit - 1);
}

/* Shape: recursive quicksort, recursing on the smaller part, looping on the rest. */
#pragma comment(linker, "/EXPORT:quicksort_i32")
void quicksort_i32(int32_t *values, int32_t low, int32_t high)
{
    while (low < high) {
        int32_t pivot = values[low + (high - low) / 2];
        int32_t i = low;
        int32_t j = high;

        while (i <= j) {
            while (values[i] < pivot)
                i++;
            while (values[j] > pivot)
                j--;
            if (i <= j) {
                int32_t t = values[i];
                values[i] = values[j];
                values[j] = t;
                i++;
                j--;
            }
        }
        if (j - low < high - i) {
            quicksort_i32(values, low, j);
            low = i;
        } else {
            quicksort_i32(values, i, high);
            high = j;
        }
    }
}

uint32_t hofstadter_male(uint32_t n);

/* Shape: mutual recursion, Hofstadter's female sequence (calls the male one). */
#pragma comment(linker, "/EXPORT:hofstadter_female")
uint32_t hofstadter_female(uint32_t n)
{
    if (n > 40)
        return 0;
    if (n == 0)
        return 1;
    return n - hofstadter_male(hofstadter_female(n - 1));
}

/* Shape: mutual recursion, Hofstadter's male sequence (calls the female one). */
#pragma comment(linker, "/EXPORT:hofstadter_male")
uint32_t hofstadter_male(uint32_t n)
{
    if (n > 40)
        return 0;
    if (n == 0)
        return 0;
    return n - hofstadter_female(hofstadter_male(n - 1));
}

/* Parser state for the recursive-descent evaluator below. */
struct expr_parser {
    const char *text;
    size_t length;
    size_t pos;
    uint32_t depth;
    int32_t error;
};

static int32_t parse_sum(struct expr_parser *p);

static void skip_blanks(struct expr_parser *p)
{
    while (p->pos < p->length && (p->text[p->pos] == ' ' || p->text[p->pos] == '\t'))
        p->pos++;
}

static int32_t parse_atom(struct expr_parser *p)
{
    int32_t value = 0;
    int digits = 0;

    skip_blanks(p);
    if (p->pos >= p->length) {
        p->error = 1;
        return 0;
    }
    if (p->text[p->pos] == '(') {
        if (++p->depth > 64) {
            p->error = 2;
            return 0;
        }
        p->pos++;
        value = parse_sum(p);
        skip_blanks(p);
        if (p->pos >= p->length || p->text[p->pos] != ')') {
            p->error = 3;
            return 0;
        }
        p->pos++;
        p->depth--;
        return value;
    }
    if (p->text[p->pos] == '-') {
        p->pos++;
        if (++p->depth > 64) {
            p->error = 2;
            return 0;
        }
        value = parse_atom(p);
        p->depth--;
        return (int32_t)(0u - (uint32_t)value);
    }
    while (p->pos < p->length && p->text[p->pos] >= '0' && p->text[p->pos] <= '9') {
        value = (int32_t)((uint32_t)value * 10u + (uint32_t)(p->text[p->pos] - '0'));
        p->pos++;
        digits++;
    }
    if (digits == 0)
        p->error = 4;
    return value;
}

static int32_t parse_product(struct expr_parser *p)
{
    int32_t value = parse_atom(p);

    while (!p->error) {
        char op;
        int32_t rhs;

        skip_blanks(p);
        if (p->pos >= p->length)
            break;
        op = p->text[p->pos];
        if (op != '*' && op != '/' && op != '%')
            break;
        p->pos++;
        rhs = parse_atom(p);
        if (op == '*') {
            value = (int32_t)((uint32_t)value * (uint32_t)rhs);
        } else if (rhs == 0 || (value == INT32_MIN && rhs == -1)) {
            p->error = 5;
        } else if (op == '/') {
            value /= rhs;
        } else {
            value %= rhs;
        }
    }
    return value;
}

static int32_t parse_sum(struct expr_parser *p)
{
    int32_t value = parse_product(p);

    while (!p->error) {
        char op;
        int32_t rhs;

        skip_blanks(p);
        if (p->pos >= p->length)
            break;
        op = p->text[p->pos];
        if (op != '+' && op != '-')
            break;
        p->pos++;
        rhs = parse_product(p);
        if (op == '+')
            value = (int32_t)((uint32_t)value + (uint32_t)rhs);
        else
            value = (int32_t)((uint32_t)value - (uint32_t)rhs);
    }
    return value;
}

/* Shape: recursive-descent integer expression evaluator (+ - * / % and parens). */
#pragma comment(linker, "/EXPORT:eval_expression")
int32_t eval_expression(const char *text, size_t length, int32_t *result)
{
    struct expr_parser p;
    int32_t value;

    p.text = text;
    p.length = length;
    p.pos = 0;
    p.depth = 0;
    p.error = 0;
    value = parse_sum(&p);
    skip_blanks(&p);
    if (!p.error && p.pos != p.length)
        p.error = 6;
    if (p.error)
        return -p.error;
    *result = value;
    return 0;
}
