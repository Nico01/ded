org 100h
start:
    mov dx, blob
    mov ah, 9
    int 21h
    mov ah, 4ch
    int 21h
blob db 1, 2, 3, '$'
