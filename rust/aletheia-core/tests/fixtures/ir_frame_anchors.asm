.code

wide_leaf PROC
    mov eax,ecx
    ret
wide_leaf ENDP

FrameLeaf MACRO routine, unwind_offset, observe_anchor
    LOCAL finish
routine PROC FRAME
    push rbp
    .pushreg rbp
    sub rsp,32
    .allocstack 32
    lea rbp,[rsp+32]
    .setframe rbp,unwind_offset
    .endprolog
    mov al,1
    cmp ecx,8
    jb finish
    call wide_leaf
    xor al,1
finish:
    IF observe_anchor
        mov rax,rbp
    ENDIF
    add rsp,32
    pop rbp
    ret
routine ENDP
ENDM

InvokeLeaf MACRO routine, target
    public routine
routine PROC FRAME
    sub rsp,40
    .allocstack 40
    .endprolog
    call target
    movzx eax,al
    add rsp,40
    ret
routine ENDP
ENDM

FrameLeaf dead_anchor, 32, 0
FrameLeaf live_anchor, 32, 1
FrameLeaf conflicting_anchor, 16, 0

InvokeLeaf call_dead_anchor, dead_anchor
InvokeLeaf call_live_anchor, live_anchor
InvokeLeaf call_conflicting_anchor, conflicting_anchor

END
