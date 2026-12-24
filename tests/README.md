# Tests

Run with `make test` (needs `nasm` and `python3` besides the usual
build dependencies). Each case is a small hand-built program; ded's
full output is compared with `expected/<case>.out`. After an intended
output change, check the new output by hand, then regenerate with
`UPDATE=1 make test`.

The `.COM` cases are the `.asm` sources here. The `.EXE` cases are
built by `make_exe.py`, which places code at chosen file offsets.

| Case | Covers |
| --- | --- |
| `t1` | `AH` tracking: only `mov ah,4Ch` / `int 21h` ends the block; a far-away function past a block of zeroes |
| `t7` | `loop` target label, string data after the code, COM addresses from `0x100` |
| `w1` | Data between code is dumped as data, not disassembled |
| `w3` | A target below the code that references it, found late |
| `w4` | A jump landing between `mov ah,4Ch` and `int 21h` is not always an exit |
| `w6` | Indirect jump/call not followed; `AH=31h` and `int 27h` exits |
| `w7` | A jump into the middle of an instruction |
| `j1` | Near jump table with `cmp`/`ja` range check (`j1-verbose` also checks the `-v` statistics) |
| `j2` | Jump table via `lea` + `shl`, `jae` range check |
| `j3` | Jump table without a range check: length guessed and marked as such |
| `j4` | Indirect branches that are not tables stay unresolved |
| `e5` | EXE: code before the entry point, near call back to it, far call |
| `s2` | EXE: wrapping header `CS=FFF0, IP=0100` |
| `s3` | EXE: entry in segment 2, near call inside it, far call to `0000:0000` |
| `j5` | EXE: far-pointer jump table |
| `s1` | EXE past 64K: near call/jump wrap inside segment `0x1000` (checked by searching the output, it is mostly zeroes) |
| `t7-linear`, `w1-linear` | Linear sweep output |
| `c1` | `AH=09h` string and filename marked as text, `AH=25h` handler followed |
| `c3` | A binary blob passed to `AH=09h` is not marked as a string |
| `r1` | EXE: jump table in DS from a relocated immediate, far pointers in the data |
| `r2` | EXE: DS loaded from CS (`mov ax, cs`) |
| `r3` | EXE: `lcall [ptr]` resolved only when the segment word is relocated |
| `c2` | EXE: string and handler in a data segment |
| `c4` | EXE: DS never set, string and handler stay unresolved |
