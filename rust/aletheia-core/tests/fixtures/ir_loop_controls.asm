PUBLIC pretest_controls, posttest_controls, stepped_break

.code

pretest_controls PROC
    xor eax, eax
pre_head:
    test ecx, ecx
    jz pre_done
    dec ecx
    cmp ecx, edx
    je pre_done
    test ecx, 1
    jne pre_head
    add eax, ecx
    jmp pre_head
pre_done:
    ret
pretest_controls ENDP

posttest_controls PROC
    xor eax, eax
    test ecx, ecx
    jz post_done
post_head:
    dec ecx
    cmp ecx, edx
    je post_done
    cmp ecx, 1
    je post_test
    add eax, ecx
    cmp ecx, 1
post_test:
    ja post_head
post_done:
    ret
posttest_controls ENDP

stepped_break PROC
    xor eax, eax
    jmp step_test
step_next:
    dec ecx
step_test:
    test ecx, ecx
    jz step_done
    cmp ecx, edx
    je step_done
    add eax, ecx
    jmp step_next
step_done:
    ret
stepped_break ENDP

END
