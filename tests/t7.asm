org 100h
start:
    mov ah, 9
    mov dx, msg
    int 21h
    mov cx, 3
again:
    mov ah, 2
    mov dl, '*'
    int 21h
    loop again
    call sub1
    jmp short fin
sub1:
    mov ah, 2
    mov dl, '!'
    int 21h
    ret
fin:
    mov ax, 4C00h
    int 21h
msg db 'hello$'
