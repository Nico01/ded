org 100h
start:
    cmp bx, 3
    jae short fin
    lea si, [table]
    shl bx, 1
    jmp [bx+si]
fin:
    int 20h
table dw c0, c1, c2
c0: mov dl, 'a'
    ret
c1: mov dl, 'b'
    ret
c2: mov dl, 'c'
    ret
