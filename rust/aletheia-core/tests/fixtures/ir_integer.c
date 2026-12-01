/* Known-source Win64 integer fixture. Volatile accesses retain the stack
 * local and make each memory effect observable at both optimization levels. */
__declspec(dllexport) __declspec(noinline)
unsigned int integer_branch_loop(int value, unsigned int count,
                                 volatile unsigned int *evidence)
{
    volatile unsigned int total = (unsigned int)value;
    unsigned int branch;
    unsigned int i;

    if (value < 0) {
        total += 7;
        branch = 1;
    } else {
        total ^= 9;
        branch = 2;
    }
    if (count > 2) {
        total ^= 0x80000000u;
        branch += 4;
    }
    for (i = 0; i < count; ++i) {
        total += i ^ 3u;
    }
    evidence[0] = branch;
    evidence[1] = i;
    evidence[2] = total;
    return total;
}
