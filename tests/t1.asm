org 100h
start:
    mov ah, 30h
    int 21h
    cmp ah, 4Ch
    int 21h
    mov ah, 71h
    int 21h
    call f1
    call f2
    mov ax, 4C00h
    int 21h
f1: ret
    times 0x600 db 0
f2: mov ah, 2
    mov dl, 'A'
    int 21h
    ret
