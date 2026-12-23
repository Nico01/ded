; jump into the middle of an instruction
org 100h
start:
    jz short mid+1
mid:
    mov ax, 9090h
    ret
