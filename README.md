# ded
DOS Executable disassembler

With `-m`, NE (16-bit Windows/OS/2) executables and DLLs are recognised
and analysed by segment instead of as their DOS stub: entry table entries
are entry points, imported functions are named at call sites, and `-h`
shows segments, imports and exports. `-U` (or an explicit `-e`) analyses
the file as given. PE/LE/LX files are reported as unsupported.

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
    -f    input file
    -U, --no-unpack
          do not decompress LZEXE/PKLITE-packed executables, and
          analyse the DOS stub of an NE (16-bit Windows/OS/2) file

Note:
    if no flags are given the input file is treated as a headerless 16 bits
    executable (.COM) and the linear sweep algorithm is used.
```


#### Dependencies
* [Capstone Engine](http://www.capstone-engine.org) >= 4.0
* A C++26 compiler (GCC 14+ or Clang 23+)
