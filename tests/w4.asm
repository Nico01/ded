; a jump lands between `mov ah, 4Ch` and `int 21h`: not always an exit
org 100h
start:
    mov ah, 2
    mov dl, 'a'
    jmp short doint
again:
    mov ah, 4Ch
doint:
    int 21h
    mov ah, 9
    mov dx, 0
    int 21h
    jmp short again
