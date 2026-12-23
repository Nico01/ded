org 100h
start:
    mov ah, 1
    int 21h
    sub al, '0'
    xor ah, ah
    cmp ax, 2
    ja short fin
    mov bx, ax
    add bx, bx
    jmp [bx+table]
fin:
    mov ax, 4C00h
    int 21h
table dw case0, case1, case2
case0:
    mov dl, 'a'
    jmp short out
case1:
    mov dl, 'b'
    jmp short out
case2:
    mov dl, 'c'
out:
    mov ah, 2
    int 21h
    jmp short fin
