org 100h
start:
    mov dx, msg
    mov ah, 9
    int 21h
    mov dx, fname
    mov ax, 3d00h
    int 21h
    mov dx, handler
    mov ax, 2521h
    int 21h
    mov ah, 4ch
    int 21h
msg db 'Hello, world!', 13, 10, '$'
fname db 'DATA.TXT', 0
handler:
    push ax
    mov ah, 2
    mov dl, '!'
    int 21h
    pop ax
    iret
