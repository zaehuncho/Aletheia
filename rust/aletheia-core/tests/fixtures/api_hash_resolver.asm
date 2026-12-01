; Export-name hash fixture for tests/api_hash.rs (suite plan T02-P3, laid out
; as T02-M4 states). Linked as a /NOENTRY DLL and never run.
;
; Three functions each hold two hashes of one spec; a fourth holds one lone
; constant equal to a catalog hash. resolve_api stands in for the PEB-walk
; resolver that T02-M5 adds; here it only returns NULL.
;
; Spec                 Name                         Value
; ror13_add_block_api  kernel32.dll!LoadLibraryA    0726774Ch   Metasploit block_api
;                      kernel32.dll!VirtualAlloc    0E553A458h  Metasploit block_api
; fnv1a                GetProcAddress               0F8F45725h
;                      ExitProcess                  0E80FD3Ah
; crc32                CreateFileW                  0A1EFE929h
;                      WriteFile                    0CCE95612h
; ror13_add            WinExec                      0E8AFE98h   lone constant
;
; The test recomputes every value with its own naive hashes.

PUBLIC ror13_pair, fnv1a_pair, crc32_pair, lone_constant

.code
resolve_api PROC
    xor eax, eax
    ret
resolve_api ENDP

ror13_pair PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r10d, 0726774Ch
    call resolve_api
    mov r10d, 0E553A458h
    call resolve_api
    add rsp, 28h
    ret
ror13_pair ENDP

fnv1a_pair PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov ecx, 0F8F45725h
    call resolve_api
    mov ecx, 0E80FD3Ah
    call resolve_api
    add rsp, 28h
    ret
fnv1a_pair ENDP

; A leaf that compares a computed hash in ecx with both constants.
crc32_pair PROC
    cmp ecx, 0A1EFE929h
    je matched
    cmp ecx, 0CCE95612h
    je matched
    xor eax, eax
    ret
matched:
    mov eax, 1
    ret
crc32_pair ENDP

lone_constant PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov ecx, 0E8AFE98h
    mov edx, 1000h
    call resolve_api
    add rsp, 28h
    ret
lone_constant ENDP

END
