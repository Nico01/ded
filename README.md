# ded
DOS Executable disassembler

With `-m`, NE (16-bit Windows/OS/2) executables and DLLs are recognised
and analysed by segment instead of as their DOS stub: entry table entries
are entry points, imported functions are named at call sites, and `-h`
shows segments, imports and exports. `-U` (or an explicit `-e`) analyses
the file as given. PE/LE/LX files are reported as unsupported.

OMF object modules (`.obj`) and libraries (`.lib`) are recognised with or
without `-m`: segments are laid out in memory and fixups applied, publics
in code segments are entry points, calls to unresolved externals are named
at the call site, and in a library an external satisfied by another member
resolves to it. `-h` shows modules, segments, groups, publics and
externs. `-U` (or an explicit `-e`) analyses the raw records.

Executables packed with LZEXE, PKLITE or Microsoft EXEPACK are
decompressed in memory and analysed as the original program, with its
entry point, stack and relocations restored; nested packing (one
packer over another) is followed level by level. The banner names
the packer chain and any overlay bytes past a packed structure.
`-U` (or an explicit `-e`) analyses the packed file as given.

The compiler that produced the file is identified from the startup
code at the entry point (the c0/crt0 sequence every program from that
compiler starts with), refined by the runtime banner string and, for
OMF files, by COMENT translator records: a `;Compiler:` line heads the
listing and `-h` shows the evidence. Borland/Turbo C/C++, Microsoft
C/QuickC, Watcom, Zortech/Symantec, Turbo/Borland Pascal, QuickBASIC
and PowerBASIC startups are recognised, with the memory model and a
`main` label when the startup calls main in the usual way. Nothing is
reported when no signature matches.

Floating-point instructions emulated through the DOS language
runtimes' 8087 emulator interrupts are decoded as the x87
instruction they stand for: `int 34h`-`int 3Bh` is the ESC opcode
D8h-DFh followed by its ModR/M byte and displacement, `int 3Ch` the
form with a segment override, `int 3Dh` a standalone FWAIT and
`int 3Eh` Borland's shortcut call with its subcode. The listing
annotates them (`; emulated 8087 (int 35h)`), so the assumption is
visible where a program might instead use those vectors itself;
bytes that do not fit the scheme stay a literal `int`.

Near indirect branches are resolved from the static contents of the
pointer they go through: `call word ptr [addr]`, `call [bx+2]` with
bx holding a known table address (the vtable shape), a known register
(`call cx`), near function-pointer tables like jump tables, and the
linear-search dispatch idiom (`mov bx, keys / mov cx, N / loop` over
a key table, then `jmp cs:[bx+2*N]` through the parallel targets).
With DS unknown, DGROUP established from the startup
(`mov dx, DGROUP / mov ds, dx`) is where slots and dispatch tables
are read from. The target is seeded as a function (call) or label
(jump) and the instruction is annotated with where it goes.
Certainty is graded from the data cross-references: a slot no
analysed instruction writes is marked `(certain)`, a written slot
or an assumed segment `(probable)` — writes from code that was not
reached cannot be seen, so the grade is evidence, not proof. A zero
slot, or one pointing into data or the middle of an instruction, is
reported and not followed. Slots on the stack and registers of
unknown value stay unresolved. This is recursive mode only; linear
sweep is unchanged.

Data locations the code refers to are labelled in the listing
(`data_...`, `str_...` for recognised strings, the public name for OMF
data publics) with their cross-references: who reads, writes or takes
the address of each one, jump tables and far pointers included.
Operands referring to labelled data print the label instead of the raw
number, in every syntax. A reference whose segment is not known is
assumed (the code segment, or the NE automatic data segment / OMF
DGROUP) and marked `DS assumed` in its cross-reference; references
that cannot be placed at all (unknown ES, stack) are skipped. `-v`
reports how many data labels and references were found.

Library functions are recognised FLIRT-style when a signature database
is supplied with `--sig FILE` (repeatable, implies `-r`): a function
whose first bytes and CRC match a signature is named after it
(`call _printf`), with its library of origin under the label; several
different names matching is reported as ambiguous and nothing is
renamed. `ded-siggen` generates a database from OMF `.lib`/`.obj`
files, wildcarding exactly the bytes the linker patches:

```
ded-siggen --compiler "Borland C++ 3.1" --model small -o bc31.sig CS.LIB MATHS.LIB
ded -m --sig bc31.sig -f INSTALL.EXE
```

The database is a text file, one signature per line (pattern of the
first 32 bytes with `??` wildcards, total length, CRC-32 of the
invariant remainder, linker-patched ranges, provenance), so it can be
inspected, diffed and merged by hand; the format is documented in
`flirt.h`. No database is shipped: generate one from the runtime
library of the compiler that produced the program. Without `--sig`,
output is unchanged.

Calls to recognised functions are annotated from built-in C library
prototypes: the argument pushes before the call are named and typed
(`push str_0833:036a ; name: const char * = "BLASTER"` before
`call _getenv`), string arguments passed on the stack are labelled as
strings, `char *` destinations as typed buffers, and printf/scanf
format strings type the variadic arguments. Pointer size follows the
memory model from compiler identification or the signature database;
when the arguments cannot be recovered the call says so instead of
guessing. Extra prototypes load with `--proto FILE` (repeatable), one
per line: `proto<TAB>name<TAB>return type<TAB>type name, type name, ...`.

Those types then propagate. A prototyped return value stored to a
variable types the variable (`FILE *` from `fopen`, `void *` from
`malloc`, refined to `char *` when passed to `strcpy`), a variable
passed as a typed argument is typed likewise, and assignments carry
types between registers, globals and `[bp-N]` stack slots, which are
annotated where established; a buffer whose size a counted operation
(`memset`, `strncpy`, `fread`, ...) establishes is `char[N]`. User
functions get an inferred prototype under their label: parameter types
from use inside the function (forwarded to a prototyped call,
dereferenced) and from call sites (a string address or a typed
variable passed), the return type from the value in AX at `ret`,
iterated over the call graph to a fixpoint. Every inferred type shows
its evidence; `?` marks the probable (a dereference, a constant) as
opposed to the certain (a direct prototyped use), and conflicting
evidence is reported as a conflict instead of picking a side.
Callbacks take their parameter types from the function-pointer
prototype (a `qsort` comparator is `int (const void *a, const void
*b)`), and `main` from the startup. Pascal-convention functions
(`ret imm`, arguments pushed left to right) are recognised and their
parameters read in logical order. Aliasing through memory, indirect
calls, register-parameter functions, and struct fields beyond a
`struct *` note are out of reach. `-v` reports how
many variables were typed and how many user functions got a prototype.

User annotations mark data as code, code as data, rename labels and
attach comments, Ghidra-style. They load with `--annot FILE`
(repeatable, implies `-r`), one per line, tab-separated like the
signature and prototype formats, addresses as ded prints them
(`0000:0295`; for NE/OMF the segment is the segment number; a plain
`0x295` is a .COM offset):

```
code	0000:0f05
data	0000:1000	64
name	0000:0295	my_main
comment	0000:0295	installer entry logic
```

`code` seeds the traversal at the address as a function entry,
marked `user annotation` in its cross-references; FLIRT recognition,
prototype annotation and type inference then apply to it like any
other function. `data` forces a byte range (length in bytes, default
1) to print as data even when reached: user data wins over
reachability, over entry/export/public/callback seeds and over a
`code` annotation on the same address, a path running into the range
stops there, an instruction that would run across its start is not
decoded, and a jump-table entry or pointer slot the range touches
seeds nothing (the rest of the table still does). Branches and
seeds into forced data are counted in `-v`, not followed; code
after the range that other paths reach is still analysed. `name`
renames the label everywhere — definition (a renamed string's
definition line included), operands, cross-references, function
list — and wins over FLIRT, inferred and compiler names (`main`
included), with the library provenance kept in the comment; it is
applied after recognition and prototype annotation, so a renamed
`_printf` keeps its call-site annotation. Duplicate user names and
two names for one address are rejected when loaded together;
through segment aliases of one location, or a GUI sidecar over a
`--annot` file, the later name wins with a warning. A user name colliding with an existing label — a library,
export, public or generated name (`sub_...`, `.start`) — is made
unique with an address suffix, never taking another user name. A
name at an address with no label creates one, including inside a
string, where its label line splits the string. `comment` prints
above the address; comments at one address merge. Malformed lines
are rejected with `file:line`; an address outside the image is a
warning and that annotation is skipped, the rest still apply. A
name or comment inside a decoded instruction, and a `code` seed
that produces no code, are warnings too, and are not counted as
applied in `-v`. Addresses name the image being analysed: with
`-U`/`--no-unpack` or `-e` that is the file as given, not the
decompressed, NE or OMF image annotations may have been written
for, and ded warns about it. Without `--annot`, output is
unchanged.

In the GUI the same operations are on the listing and function list
context menu, with shortcuts: F2 rename, C mark as code, D mark as
data, `;` comment. Edits are saved to a sidecar file next to the
binary (`program.exe.ded-annot`, the format above) and loaded
automatically when the file is opened again; the listing re-analyses
after each change, keeping the reader's place. User-forced functions
are marked `[user code]` in the function list, renamed ones are
coloured. Marking code drops a sidecar data range covering that
address and marking data drops sidecar code entries inside the
range; an empty rename or comment clears it. An edit that cannot
take effect against a `--annot` file (marking code where `--annot`
forces data, clearing a `--annot` name or comment) is refused with
the reason instead of being saved as a silent no-op, and annotation
warnings — skipped, clipped, overridden or ineffective
annotations — are shown in the banner and status bar, as the CLI
prints them.

```
Usage: ded <option> -f <file>
Options:
    -H    display this information
    -m    disassemble DOS MZ 16 bits executable
    -h    if -e display the DOS MZ header
    -r    disassemble file using recursive traversal algorithm (experimental)
    -v    verbose mode: if -r display the list of addresses found
    -e    specifies an entry point
    -s    specifies instructions syntax (att, intel, masm) - default is 'intel'
    --disasm NAME
          disassembler backend: capstone (default) or zydis.
          Zydis is optional at build time (make ZYDIS=1);
          asking for it in a build without it is an error.
    -f    input file
    --sig FILE
          library function signature database (repeatable, implies -r)
    --proto FILE
          extra function prototypes (repeatable, implies -r)
    --annot FILE
          user annotations (repeatable, implies -r): code/data/name/
          comment, one per line, tab-separated
    -U, --no-unpack
          do not decompress LZEXE/PKLITE/EXEPACK-packed executables, and
          analyse the DOS stub of an NE (16-bit Windows/OS/2) file,
          or the raw records of an OMF object module/library

Note:
    if no flags are given the input file is treated as a headerless 16 bits
    executable (.COM) and the linear sweep algorithm is used.
```


#### Building

```
make
./ded program.exe
```

This builds `ded` and `ded-siggen`; `make test` runs the regression
suite (needs NASM and Python 3). If your default compiler is too old
for C++26, select a newer one with `CXX`, from the environment or the
command line, e.g. `CXX=clang++-23 make` or `make CXX=clang++-23`.

#### Dependencies
* [Capstone Engine](http://www.capstone-engine.org) >= 4.0
* A C++26 compiler (GCC 14+ or Clang 23+)
* Optional: [Zydis](https://github.com/zyantific/zydis) (`libzydis-dev`),
  for the alternative disassembler backend. Build with `make ZYDIS=1`
  (the GUI: `cmake -S gui -B build-gui -DDED_ZYDIS=ON`), then select
  it with `--disasm zydis` or the GUI's Disasm: selector. Without it
  ded builds and runs as before, and `--disasm zydis` is an error.
  The analysis is the same either way; what can differ is what the
  libraries themselves decide -- which byte sequences decode, and
  the exact mnemonic/operand text in each syntax.

#### Graphical interface (optional)

`ded-gui` is a Qt6 Widgets front end over the same analysis core,
in-process: the listing is byte-identical to the CLI's, and functions,
cross-references and strings come from the structured result. It has
a searchable function list, a syntax-highlighted listing with
clickable labels and back/forward history, a per-function
control-flow graph tab, cross-reference and string panels, a
synchronised hex dump, header/statistics, signature (`--sig`) and
prototype (`--proto`) loading with re-analysis, user annotations
(rename, mark code/data, comment; F2/C/D/`;`, saved to a
`<file>.ded-annot` sidecar), and listing export.
The command line tool neither needs Qt nor CMake.

```
cmake -S gui -B build-gui
cmake --build build-gui
./build-gui/ded-gui program.exe
```

Extra dependency: Qt6 Widgets (`qt6-base-dev` on Debian/Ubuntu). The
GUI target is C++26 like the core; if your default compiler is too
old, configure with a newer one, e.g.
`cmake -S gui -B build-gui -DCMAKE_CXX_COMPILER=clang++-23`.

Headless verification hooks: `ded-gui --dump-state file` prints the
banner and counts and exits; `ded-gui --screenshot out.png file`
saves a window grab. Both work with `QT_QPA_PLATFORM=offscreen`.
