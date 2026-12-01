.text
.globl fixture
fixture:
    sub sp, sp, #16
    stp x19, x30, [sp]
    mov x19, x1
    adds w0, w0, #1
    b.eq .Lzero
    movk w0, #0x1234, lsl #16
    str w0, [x19]
    b .Ldone
.Lzero:
    movn w0, #0
    str w0, [x19]
.Ldone:
    ldr w0, [x19]
    ldp x19, x30, [sp]
    add sp, sp, #16
    ret
