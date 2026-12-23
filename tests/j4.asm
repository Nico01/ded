org 100h
start:
    call [target]
    jmp bx
    jmp [bx+si]
target dw 0
