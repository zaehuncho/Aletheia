; Synthetic ntdll stand-in for tests/api_corpus.rs (suite plan T02-P4, and
; the table source for T02-M8). Not a Microsoft binary: every stub is written
; here, and every service number is chosen for the "fixture" build, not
; copied from a Windows build (12345h checks that all four immediate bytes
; are read). Linked as a /NOENTRY DLL and never run.
;
; Exports (the test links each Zw name as an alias of its Nt stub with
; /EXPORT:ZwX=NtX, as ntdll exports both names at one address):
;
; Export                    Shape                      Service number
; NtClose / ZwClose         current x64 stub           101h
; NtAllocateVirtualMemory   current x64 stub           117h
;   / ZwAllocateVirtualMemory
; NtOpenProcess             current x64 stub           123h
;   / ZwOpenProcess
; NtProtectVirtualMemory    legacy stub, no int 2Eh    12345h
; NtCurrentTeb              Nt name, not a stub        none
; RtlGetVersion             not Nt/Zw                  none
;
; The two prefix instructions are emitted as bytes so the encoding is the one
; the generator matches (4C 8B D1 B8 imm32), whichever form the assembler
; prefers for mov r10, rcx.

PUBLIC NtClose, NtAllocateVirtualMemory, NtOpenProcess
PUBLIC NtProtectVirtualMemory, NtCurrentTeb, RtlGetVersion

; mov r10, rcx; mov eax, number; test byte ptr [7FFE0308h], 1; jne legacy;
; syscall; ret; legacy: int 2Eh; ret
STUB MACRO number
    db 4Ch, 8Bh, 0D1h, 0B8h
    dd number
    db 0F6h, 04h, 25h, 08h, 03h, 0FEh, 7Fh, 01h
    db 75h, 03h
    db 0Fh, 05h
    db 0C3h
    db 0CDh, 2Eh
    db 0C3h
ENDM

.code
NtClose PROC
    STUB 101h
NtClose ENDP

ALIGN 16
NtAllocateVirtualMemory PROC
    STUB 117h
NtAllocateVirtualMemory ENDP

ALIGN 16
NtOpenProcess PROC
    STUB 123h
NtOpenProcess ENDP

; mov r10, rcx; mov eax, 12345h; syscall; ret
ALIGN 16
NtProtectVirtualMemory PROC
    db 4Ch, 8Bh, 0D1h, 0B8h
    dd 12345h
    db 0Fh, 05h
    db 0C3h
NtProtectVirtualMemory ENDP

; mov rax, gs:[30h]; ret
ALIGN 16
NtCurrentTeb PROC
    db 65h, 48h, 8Bh, 04h, 25h, 30h, 00h, 00h, 00h
    db 0C3h
NtCurrentTeb ENDP

ALIGN 16
RtlGetVersion PROC
    xor eax, eax
    ret
RtlGetVersion ENDP

END
