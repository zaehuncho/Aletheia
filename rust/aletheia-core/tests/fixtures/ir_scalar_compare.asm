PUBLIC comiss_bits, ucomiss_bits, comisd_bits, ucomisd_bits
PUBLIC vcomiss_reg_bits, vcomiss_mem_bits, vucomiss_reg_bits, vucomiss_mem_bits
PUBLIC vcomisd_reg_bits, vcomisd_mem_bits, vucomisd_reg_bits, vucomisd_mem_bits

.code

; RDX points to two eight-byte operand slots followed by a masked MXCSR dword.
; RCX points to a 24-byte output record. Its first four dwords hold the relation
; (unordered 0, less 1, equal 2, greater 3), comparison MXCSR, saved host MXCSR,
; and restored MXCSR. Bytes 16 through 20 record PF, CF, ZF, OF, and SF.
scalar_compare MACRO symbol, move, compare, load_control, store_control, operand_type, from_memory
    LOCAL unordered, less, equal, restore
symbol PROC
    store_control DWORD PTR [rcx+8]
    load_control DWORD PTR [rdx+16]
    move xmm0, operand_type PTR [rdx]
    mov eax, 7fffffffh
    add eax, 1
    IF from_memory
        compare xmm0, operand_type PTR [rdx+8]
    ELSE
        move xmm1, operand_type PTR [rdx+8]
        compare xmm0, xmm1
    ENDIF
    store_control DWORD PTR [rcx+4]
    setp al
    mov BYTE PTR [rcx+16], al
    setb BYTE PTR [rcx+17]
    sete BYTE PTR [rcx+18]
    seto BYTE PTR [rcx+19]
    sets BYTE PTR [rcx+20]
    jp unordered
    jb less
    je equal
    mov DWORD PTR [rcx], 3
    jmp restore
unordered:
    mov DWORD PTR [rcx], 0
    jmp restore
less:
    mov DWORD PTR [rcx], 1
    jmp restore
equal:
    mov DWORD PTR [rcx], 2
restore:
    load_control DWORD PTR [rcx+8]
    store_control DWORD PTR [rcx+12]
    ret
symbol ENDP
ENDM

scalar_compare comiss_bits, movss, comiss, ldmxcsr, stmxcsr, DWORD, 0
scalar_compare ucomiss_bits, movss, ucomiss, ldmxcsr, stmxcsr, DWORD, 1
scalar_compare comisd_bits, movsd, comisd, ldmxcsr, stmxcsr, QWORD, 1
scalar_compare ucomisd_bits, movsd, ucomisd, ldmxcsr, stmxcsr, QWORD, 0

scalar_compare vcomiss_reg_bits, movss, vcomiss, vldmxcsr, vstmxcsr, DWORD, 0
scalar_compare vcomiss_mem_bits, movss, vcomiss, vldmxcsr, vstmxcsr, DWORD, 1
scalar_compare vucomiss_reg_bits, movss, vucomiss, vldmxcsr, vstmxcsr, DWORD, 0
scalar_compare vucomiss_mem_bits, movss, vucomiss, vldmxcsr, vstmxcsr, DWORD, 1
scalar_compare vcomisd_reg_bits, movsd, vcomisd, vldmxcsr, vstmxcsr, QWORD, 0
scalar_compare vcomisd_mem_bits, movsd, vcomisd, vldmxcsr, vstmxcsr, QWORD, 1
scalar_compare vucomisd_reg_bits, movsd, vucomisd, vldmxcsr, vstmxcsr, QWORD, 0
scalar_compare vucomisd_mem_bits, movsd, vucomisd, vldmxcsr, vstmxcsr, QWORD, 1

END
