org 100h
start:
    add bx, bx
    jmp [bx+table]
table dw c0, c1, c2
    db 'text data here$'
c0: mov dl, 'a'
    ret
c1: mov dl, 'b'
    ret
c2: mov dl, 'c'
    ret
