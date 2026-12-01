PUBLIC copy_float, load_double

.code

; RCX points to the output. The float in ABI slot two arrives in XMM1.
copy_float PROC
    movss xmm0, xmm1
    movss DWORD PTR [rcx], xmm0
    ret
copy_float ENDP

; RCX points to the output and RDX points to the input double.
load_double PROC
    movsd xmm2, QWORD PTR [rdx]
    movsd xmm0, xmm2
    movsd QWORD PTR [rcx], xmm0
    ret
load_double ENDP

END
