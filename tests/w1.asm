; data between code: the string bytes decode as jumps and calls
org 100h
start:
    jmp short main
msg db 0E8h, 10h, 00h, 0EBh, 20h, 74h, 30h, 'text$'
main:
    mov ah, 9
    mov dx, msg
    int 21h
    mov ax, 4C00h
    int 21h
