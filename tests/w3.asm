; a target lower than the code that references it, found late
org 100h
start:
    jmp far_code
    db 'DATA'
low_func:
    mov ah, 2
    mov dl, 'x'
    int 21h
    ret
    db 'MORE'
far_code:
    call low_func
    jz short done
    call low_func
done:
    int 20h
