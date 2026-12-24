; indirect jump and call, TSR exits
org 100h
start:
    cmp al, 1
    je short tsr
    cmp al, 2
    je short tsr2
    call [table]
    jmp bx
tsr:
    mov ax, 3100h
    int 21h
tsr2:
    int 27h
table dw 0
