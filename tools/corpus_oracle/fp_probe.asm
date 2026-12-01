; SPDX-License-Identifier: MIT
;
; Floating-point state probe for the ordinary-code native oracle (corpus WP6,
; design section 4.4). The oracle child loads this DLL itself; no corpus
; fixture imports it. Built by rust/aletheia-corpus/src/oracle/probe.rs with
; ml64 and link /NOENTRY /Brepro, and hash-checked before every load.
;
; fp_probe_read(uint32_t out[2]):  out[0] = MXCSR, out[1] = x87 control word
;                                  (zero-extended to 32 bits).
; fp_probe_write(const uint32_t in[2]): loads MXCSR from in[0] and the x87
;                                  control word from the low 16 bits of in[1].
;
; Both are leaf functions that touch no stack and no non-volatile register,
; so they need no unwind data.

.code

fp_probe_read PROC
    stmxcsr dword ptr [rcx]
    mov dword ptr [rcx + 4], 0
    fnstcw word ptr [rcx + 4]
    ret
fp_probe_read ENDP

fp_probe_write PROC
    ldmxcsr dword ptr [rcx]
    fldcw word ptr [rcx + 4]
    ret
fp_probe_write ENDP

END
