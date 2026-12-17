// Compiler identification from the startup code at the entry point,
// the way dcc (Cifuentes/van Emmerik) does it: the c0/crt0 code a
// compiler links in front of main is nearly identical in every program
// it produces, so a normalised instruction pattern at the entry point
// names the compiler family. Immediates, displacements and call
// targets are wildcarded (they hold DGROUP, offsets and relocations,
// which differ per program); the instruction sequence and the small
// constants the startup itself uses (DOS version check, PSP fields)
// are what is matched.
//
// The entry pattern alone rarely pins the version: Borland's c0 barely
// changed from Turbo C 2.0 to Borland C++ 5, and Microsoft's CRT is
// shared by C, Pascal, Fortran and BASIC. The runtime banner string
// the startup carries in DGROUP does carry a year, so banner evidence
// refines the version when present. The memory model comes from the
// call to main, as in dcc: the number of argument words pushed (near
// or far pointers) and whether the call is near or far.
//
// Signatures are a data table: adding a compiler is adding a row.
// Patterns are written in the normalised syntax the matcher produces
// from Capstone's decode:
//
//   mov dx,imm        any immediate
//   mov ah,0x30       this immediate
//   mov cs:[disp],dx  memory, CS override, any displacement, no base
//   mov bp,[0x2]      memory at exactly PSP+2
//   push word [disp]  operand size matters where written
//   ?sti              optional instruction
//   *                 any one instruction
//
// Sources for the patterns: dcc's checkStartup() (GPL, patterns
// re-expressed here), the Detect It Easy MSDOS signature database
// (MIT), Borland's shipped C0.ASM and Microsoft's CRT0 descriptions,
// Open Watcom's startup sources, and real samples (see the patch
// header for the list). No code or signature files were copied.

#include <algorithm>
#include <cstring>
#include <format>
#include <map>
#include <span>
#include <string_view>
#include <vector>

#include "binary.h"
#include "compiler.h"
#include "disassembler.h"

namespace {

// One decoded instruction, normalised for matching.
struct Tok {
    std::string mnemonic;
    struct Op {
        int type = 0; // X86_OP_*
        unsigned reg = 0;
        std::string reg_name, seg_name, base_name, index_name;
        int64_t imm = 0;
        unsigned seg = 0, base = 0, index = 0;
        int scale = 1;
        int64_t disp = 0;
        int size = 0; // operand size in bytes
    };
    std::vector<Op> ops;
    uint16_t seg = 0, off = 0; // where it sits
    uint64_t file = 0;
    int size = 0;
};

std::string reg_name(csh handle, unsigned r)
{
    if (!r)
        return {};
    const char *n = cs_reg_name(handle, r);
    return n ? n : "?";
}

// Decode linearly from seg:off, at most `limit` bytes or `count`
// instructions. Stops at undecodable bytes or the end of the image.
std::vector<Tok> decode_from(const Binary& b, const Disasm::Disassembler& d,
                             uint16_t seg, uint16_t off, size_t count)
{
    std::vector<Tok> toks;
    const auto insn = d.make_insn();

    while (toks.size() < count) {
        const auto file = b.to_file(seg, off);
        if (!file || *file >= b.fsize())
            break;
        uint64_t addr = off;
        const uint8_t *code = &b.data[*file];
        size_t size = b.fsize() - *file;
        if (!b.segmented())
            size = std::min<size_t>(size, 0x10000 - off);
        if (!cs_disasm_iter(d.handle, &code, &size, &addr, insn.get()))
            break;

        Tok t;
        t.mnemonic = insn->mnemonic;
        t.seg = seg;
        t.off = off;
        t.file = *file;
        t.size = insn->size;
        const cs_x86& x = insn->detail->x86;
        for (int i = 0; i < x.op_count; ++i) {
            const cs_x86_op& o = x.operands[i];
            Tok::Op op;
            op.type = o.type;
            op.size = o.size;
            if (o.type == X86_OP_REG) {
                op.reg = o.reg;
                op.reg_name = reg_name(d.handle, o.reg);
            }
            else if (o.type == X86_OP_IMM)
                op.imm = o.imm;
            else if (o.type == X86_OP_MEM) {
                op.seg = o.mem.segment;
                op.base = o.mem.base;
                op.index = o.mem.index;
                op.seg_name = reg_name(d.handle, o.mem.segment);
                op.base_name = reg_name(d.handle, o.mem.base);
                op.index_name = reg_name(d.handle, o.mem.index);
                op.scale = o.mem.scale;
                op.disp = o.mem.disp;
            }
            t.ops.push_back(op);
        }
        toks.push_back(std::move(t));
        off = static_cast<uint16_t>(off + insn->size);
        if (off == 0 && !b.segmented())
            break; // wrapped the segment
    }
    return toks;
}

bool parse_hex(std::string_view s, int64_t& v)
{
    if (s.starts_with("-0x") || s.starts_with("0x")) {
        const bool neg = s[0] == '-';
        v = 0;
        for (const char c : s.substr(neg ? 3 : 2)) {
            v *= 16;
            if (c >= '0' && c <= '9')
                v += c - '0';
            else if (c >= 'a' && c <= 'f')
                v += c - 'a' + 10;
            else
                return false;
        }
        if (neg)
            v = -v;
        return true;
    }
    return false;
}

// Match one pattern operand against a decoded operand. See the syntax
// summary at the top of the file.
bool op_match(std::string_view pat, const Tok::Op& op)
{
    if (pat == "*")
        return true;

    int want_size = 0;
    for (const auto& [word, sz] : {std::pair{"byte ", 1}, {"word ", 2}, {"dword ", 4}})
        if (pat.starts_with(word)) {
            want_size = sz;
            pat.remove_prefix(std::strlen(word));
        }
    if (want_size && op.size != want_size)
        return false;

    if (pat == "imm")
        return op.type == X86_OP_IMM;
    if (int64_t v; parse_hex(pat, v))
        return op.type == X86_OP_IMM && op.imm == v;

    // Memory: [terms], optionally with a segment override "cs:[...]"
    if (pat.ends_with(']')) {
        if (op.type != X86_OP_MEM)
            return false;
        if (const size_t colon = pat.find(":["); colon != std::string_view::npos) {
            if (op.seg_name != pat.substr(0, colon))
                return false;
            pat = pat.substr(colon + 1);
        }
        pat = pat.substr(1, pat.size() - 2); // inside the brackets

        std::string want_base, want_index;
        int want_scale = 1;
        bool any_disp = false, exact_disp = false;
        int64_t disp = 0;
        size_t pos = 0;
        while (pos <= pat.size()) {
            const size_t plus = pat.find('+', pos);
            const std::string_view term =
                pat.substr(pos, plus == std::string_view::npos ? plus : plus - pos);
            if (term == "disp")
                any_disp = true;
            else if (int64_t v; parse_hex(term, v)) {
                exact_disp = true;
                disp = v;
            } else if (!term.empty()) {
                // register, optionally scaled: bx, si*2
                std::string name{term};
                int scale = 1;
                if (const size_t star = name.find('*'); star != std::string::npos) {
                    scale = name[star + 1] - '0';
                    name = name.substr(0, star);
                }
                if (want_base.empty() && scale == 1)
                    want_base = name;
                else {
                    want_index = name;
                    want_scale = scale;
                }
            }
            if (plus == std::string_view::npos)
                break;
            pos = plus + 1;
        }
        if (op.base_name != want_base || op.index_name != want_index)
            return false;
        if (!want_index.empty() && op.scale != want_scale)
            return false;
        if (exact_disp && op.disp != disp)
            return false;
        if (!any_disp && !exact_disp && op.disp != 0)
            return false;
        return true;
    }

    // Register, by name
    return op.type == X86_OP_REG && op.reg_name == pat;
}

bool insn_match(std::string_view pat, const Tok& t)
{
    if (pat == "*")
        return true;
    const size_t space = pat.find(' ');
    if (pat.substr(0, space) != t.mnemonic)
        return false;
    if (space == std::string_view::npos)
        return t.ops.empty();

    std::vector<std::string_view> pats;
    std::string_view rest = pat.substr(space + 1);
    while (true) {
        const size_t comma = rest.find(',');
        pats.push_back(rest.substr(0, comma));
        if (comma == std::string_view::npos)
            break;
        rest = rest.substr(comma + 1);
    }
    if (pats.size() != t.ops.size())
        return false;
    for (size_t i = 0; i < pats.size(); ++i)
        if (!op_match(pats[i], t.ops[i]))
            return false;
    return true;
}

struct Signature {
    std::string_view name;    // what to call it, as precise as the pattern allows
    std::string_view family;  // for banner refinement and model detection
    std::string_view pattern; // normalised instructions, ';' separated
    std::string_view source;
    bool follow_call = false; // entry is a far call to the startup (Pascal)
    bool ne_only = false;     // Windows NE startup, not a DOS one
};

// The signature table. Patterns are prefixes: a match must cover the
// whole pattern, so longer patterns are stronger evidence and win.
constexpr Signature signatures[] = {
    // Borland c0, Turbo C 2.x through Borland C++ 5.x: the sequence
    // barely changed in a decade. The call after the PSP saves is the
    // float-check/setup call present from Borland C++ 3 (dcc's split);
    // Turbo C 2 stores -1 there instead.
    {"Borland C/C++ 3.x-5.x", "borland",
     "mov dx,imm;mov cs:[disp],dx;mov ah,0x30;int 0x21;mov bp,[0x2];"
     "mov bx,[0x2c];mov ds,dx;mov [disp],ax;mov [disp],es;mov [disp],bx;"
     "mov [disp],bp;call imm",
     "Borland C0.ASM; dcc checkStartup; DIE db/MSDOS"},
    {"Turbo C 2.x / Borland C/C++ 2.x", "borland",
     "mov dx,imm;mov cs:[disp],dx;mov ah,0x30;int 0x21;mov bp,[0x2];"
     "mov bx,[0x2c];mov ds,dx;mov [disp],ax;mov [disp],es;mov [disp],bx;"
     "mov [disp],bp;mov word [disp],imm",
     "Borland C0.ASM; dcc checkStartup"},
    // Tiny model: DGROUP is CS, loaded with mov dx,cs.
    {"Borland C/C++ (tiny model)", "borland-tiny",
     "mov dx,cs;mov cs:[disp],dx;mov ah,0x30;int 0x21;mov bp,[0x2];"
     "mov bx,[0x2c];mov ds,dx;mov [disp],ax",
     "Borland C0.ASM __TINY__; DIE db/MSDOS"},
    // Microsoft CRT, shared by C, Pascal, Fortran and BASIC: the
    // banner and runtime strings say which language. C 6 / QuickC 2.51
    // changed the DOS-version failure path.
    {"Microsoft C 6.x / QuickC 2.51 (or other MS language)", "microsoft6",
     "mov ah,0x30;int 0x21;cmp al,0x2;jae imm;xor ax,ax;push es;push ax;"
     "retf;mov di,imm;mov si,[0x2];sub si,di;cmp si,0x1000;jb imm;"
     "mov si,0x1000;cli;mov ss,di;add sp,imm;sti",
     "dcc checkStartup (MS C 8); DIE db/MSDOS"},
    {"Microsoft C 5.x / QuickC 1.x-2.x (or other MS language)", "microsoft5",
     "mov ah,0x30;int 0x21;cmp al,0x2;jae imm;int 0x20;mov di,imm;"
     "mov si,[0x2];sub si,di;cmp si,0x1000;jb imm;mov si,0x1000;cli;"
     "mov ss,di;add sp,imm;sti",
     "dcc checkStartup (MS C 5); DIE db/MSDOS"},
    {"Microsoft C (.COM)", "microsoft-com",
     "mov ah,0x30;int 0x21;cmp al,0x2;jae imm;ret;mov di,ds",
     "dcc checkStartup"},
    // The older Microsoft CRT (1986 C library banner) that the C 5
    // startup replaced: the DOS-version failure path is longer, it
    // fetches an error message through a helper (argument 4) and
    // prints it before int 20h, where C 5 exits at once. The helper
    // calls are far or near with the code model, so both forms occur;
    // everything else, including the stack setup and the memory-size
    // failure path after sti, is the same sequence C 5 kept. Genuine
    // samples: LIFE.EXE (small model, the prebuilt sample in the
    // Microsoft C 5 distribution, built with the older library) and
    // TPTOUR.EXE (large model, EXEPACK-packed, shipped with Turbo
    // Pascal 6 but a Microsoft C program). Both carry the 1986
    // banner below, which is what pins the language to C; the entry
    // pattern alone is the shared Microsoft CRT shape.
    {"Microsoft C pre-5.0 (or other MS language)", "microsoft4",
     "mov ah,0x30;int 0x21;cmp al,0x2;jae imm;mov ax,0x4;push ax;"
     "lcall imm,imm;xchg ax,dx;mov ah,0x9;int 0x21;int 0x20;mov di,imm;"
     "mov si,[0x2];sub si,di;cmp si,0x1000;jb imm;mov si,0x1000;cli;"
     "mov ss,di;add sp,imm;sti;jae imm;xor ax,ax;push ax;lcall imm,imm;"
     "mov ax,0x4cff;int 0x21",
     "TPTOUR.EXE (Turbo Pascal 6 distribution, EXEPACK-packed)"},
    {"Microsoft C pre-5.0 (or other MS language)", "microsoft4",
     "mov ah,0x30;int 0x21;cmp al,0x2;jae imm;mov ax,0x4;push ax;"
     "call imm;xchg ax,dx;mov ah,0x9;int 0x21;int 0x20;mov di,imm;"
     "mov si,[0x2];sub si,di;cmp si,0x1000;jb imm;mov si,0x1000;cli;"
     "mov ss,di;add sp,imm;sti;jae imm;xor ax,ax;push ax;call imm;"
     "mov ax,0x4cff;int 0x21",
     "LIFE.EXE (Microsoft C 5 distribution sample, older library)"},
    // QuickBASIC uses the same CRT entry, then zeroes its data area.
    {"Microsoft QuickBASIC 4.x / BASIC PDS", "quickbasic",
     "mov ah,0x30;int 0x21;cmp al,0x2;jae imm;int 0x20;mov di,imm;"
     "mov si,[0x2];sub si,di;cmp si,0x1000;jb imm;mov si,0x1000;cli;"
     "mov ss,di;add sp,imm;sti;jae imm;xor ax,ax",
     "DIE db/MSDOS"},
    // BASIC PDS 7 checks the DOS version word after the CRT entry.
    {"Microsoft BASIC PDS 7.x", "quickbasic",
     "mov ah,0x30;int 0x21;cmp al,0x2;jae imm;xor ax,ax;push es;push ax;"
     "retf;xchg al,ah;cmp ax,0x20a;mov al,0x4;jb imm;mov di,imm;"
     "mov si,[0x2];sub si,di;cmp si,0x1000",
     "PDS 7.1 BC /O output (SIEVE.EXE compiled with the genuine compiler); WorDOSle sample"},
    // Watcom jumps over its inline strings first; the matcher follows
    // the jump. Open Watcom and Watcom 10/11 share this shape.
    {"Watcom C/C++ 16-bit", "watcom",
     "?sti;mov cx,imm;mov es,cx;mov bx,imm;add bx,0xf;and bl,0xf0;"
     "mov [disp],bx",
     "Open Watcom cstrt086.asm; DIE db/MSDOS"},
    {"Watcom C/C++ 16-bit (tiny model)", "watcom",
     "?sti;mov cx,cs;mov es,cx;mov bx,imm;add bx,0xf;and bl,0xf0;"
     "mov [disp],bx",
     "Open Watcom cstrt086.asm _TINY"},
    {"Watcom C/C++ 16-bit (older startup)", "watcom",
     "mov cs:[disp],es;mov cs:[disp],ss;mov cs:[disp],sp;cli;mov ax,cs;"
     "mov ss,ax;mov sp,imm;sti",
     "DIE db/MSDOS"},
    // Zortech/Symantec: cli/cld and DGROUP straight into DS.
    {"Zortech/Symantec C/C++", "zortech",
     "cli;cld;mov ax,imm;mov ds,ax",
     "DIE db/MSDOS; Zortech 3.0 distribution utilities, large-model SIEVE.EXE"},
    {"Zortech/Symantec C/C++", "zortech",
     "cli;mov ax,imm;mov ds,ax;mov [disp],es",
     "DIE db/MSDOS; Zortech 2.06 distribution utilities"},
    // Small/compact models link ct.obj instead: entry jumps over a
    // nop, then DGROUP is computed as CS + a paragraph offset. The
    // leading jump is followed by the matcher, so the pattern starts
    // at the cli.
    {"Zortech/Symantec C/C++", "zortech",
     "cli;mov ax,imm;add ax,0xf;mov cx,0x4;shr ax,cl;mov cx,cs;"
     "add ax,cx;mov ds,ax",
     "Zortech 2.06/3.0 SIEVE.EXE compiled -ms/-mm with the genuine compiler"},
    // Turbo/Borland Pascal: the entry point is a far call to the
    // System unit initialisation; follow it. TP4 does neither, TP5-6
    // zero BP, TP7 zeroes BP and calls two helpers first. (dcc's TP6
    // row -- two calls, no BP zeroing -- matches no real TP6 file.)
    {"Borland Pascal 7.x", "turbopascal",
     "mov dx,imm;mov ds,dx;mov [disp],es;xor bp,bp;call imm;call imm;"
     "mov ax,sp;add ax,0x13;mov cl,0x4;shr ax,cl;mov dx,ss",
     "TP7 System unit (CRTDEMO.EXE sample); DIE db/MSDOS", true},
    {"Turbo Pascal 5.x-6.x", "turbopascal",
     "mov dx,imm;mov ds,dx;mov [disp],es;xor bp,bp;mov ax,sp;"
     "add ax,0x13;mov cl,0x4;shr ax,cl;mov dx,ss",
     "TP5/5.5/6.0 distribution utilities and compiled SIEVE.EXE", true},
    {"Turbo Pascal 4.x", "turbopascal",
     "mov dx,imm;mov ds,dx;mov [disp],es;mov ax,sp;add ax,0x13;"
     "mov cl,0x4;shr ax,cl;mov dx,ss",
     "TP4.0 distribution utilities and compiled SIEVE.EXE", true},
    // Turbo BASIC / PowerBASIC.
    {"Turbo BASIC / PowerBASIC", "powerbasic",
     "mov cs:[disp],ds;mov word cs:[disp],0x0;call imm;call imm",
     "DIE db/MSDOS"},
    // NE (Windows) startups. Borland C0W calls INITTASK first;
    // Microsoft's zeroes BP and pushes it. Both then test AX.
    {"Borland C/C++ (Windows NE)", "borland-ne",
     "lcall imm,imm;or ax,ax;jne imm",
     "Borland C0W.ASM", false, true},
    {"Microsoft C/C++ (Windows NE)", "microsoft-ne",
     "xor bp,bp;push bp;lcall imm,imm;or ax,ax;je imm",
     "Windows 3.1 SDK startup example", false, true},
    {"Microsoft C/C++ (Windows NE)", "microsoft-ne",
     "xor bp,bp;push bp;lcall imm,imm;or ax,ax;jne imm",
     "Windows 3.1 SDK startup example", false, true},
    // Borland/Turbo Pascal for Windows: the entry point is a run of
    // far calls (INITTASK first in an EXE, then the System unit
    // initialisation, then each unit's); the System init is what is
    // matched, so the entry calls are followed. It does not resemble
    // the DOS System init. TPW 1.0 and BP7 differ after push ds.
    {"Turbo Pascal for Windows 1.0 (Windows NE)", "turbopascal-ne",
     "inc bp;push bp;mov bp,sp;push ds;or ax,ax;je imm;mov [disp],es",
     "UNDOCFCT.EXE (documented TPW 1.0)", true, true},
    {"Borland Pascal 7.x (Windows NE)", "turbopascal-ne",
     "inc bp;push bp;mov bp,sp;push ds;mov [disp],di;mov [disp],si;"
     "mov [disp],es",
     "BP7 distribution CHESS.DLL (prebuilt, Pascal sources included)", true, true},
};

// Runtime banner strings: substring -> refined name. Searched in the
// whole load image; only used to refine a family the entry pattern
// already matched (or, for NE/OMF, as primary evidence), so a string
// in user data cannot invent a compiler on its own.
struct Banner {
    std::string_view text;
    std::string_view family;
    std::string_view name;
};

constexpr Banner banners[] = {
    {"Turbo-C - Copyright (c) 1987", "borland", "Turbo C 1.x"},
    {"Turbo-C - Copyright (c) 1988", "borland", "Turbo C 2.0"},
    {"Turbo C++ - Copyright 1990", "borland", "Turbo C++ 1.0"},
    {"Borland C++ - Copyright 1991", "borland", "Borland C++ 3.x"},
    {"Borland C++ - Copyright 1992", "borland", "Borland C++ 3.1"},
    {"Borland C++ - Copyright 1993", "borland", "Borland C++ 3.1/4.x"},
    {"Borland C++ - Copyright 1994", "borland", "Borland C++ 4.x"},
    {"Borland C++ - Copyright 1995", "borland", "Borland C++ 4.5/5.x"},
    {"Borland C++ - Copyright 1996", "borland", "Borland C++ 5.x"},
    // The pre-5.0 library banner names the language and the year but
    // no version, so neither does the refined name.
    {"C Library - (C)Copyright Microsoft Corp 1986", "microsoft4", "Microsoft C (1986 C library)"},
    {"MS Run-Time Library - Copyright (c) 1987", "microsoft", "Microsoft C 5.0 / QuickC 1.x"},
    {"MS Run-Time Library - Copyright (c) 1988", "microsoft", "Microsoft C 5.1"},
    {"MS Run-Time Library - Copyright (c) 1989", "microsoft", "Microsoft C 5.1/6.0, QuickC 2.x"},
    {"MS Run-Time Library - Copyright (c) 1990", "microsoft", "Microsoft C 6.0 / QuickC 2.51"},
    {"MS Run-time Library - Copyright (c) 1992", "microsoft", "Microsoft C/C++ 7.0"},
    {"MS Run-Time Library - Copyright (c) 1992", "microsoft", "Microsoft C/C++ 7.0"},
    {"Portions Copyright (c) 1983,87 Borland", "turbopascal", "Turbo Pascal 4.0"},
    {"Portions Copyright (c) 1983,88 Borland", "turbopascal", "Turbo Pascal 5.0"},
    {"Portions Copyright (c) 1983,89 Borland", "turbopascal", "Turbo Pascal 5.5"},
    {"Portions Copyright (c) 1983,90 Borland", "turbopascal", "Turbo Pascal 6.0"},
    {"Portions Copyright (c) 1983,92 Borland", "turbopascal", "Borland Pascal 7.0"},
    {"Open Watcom C/C++16 Run-Time", "watcom", "Open Watcom C/C++ 16-bit"},
    {"WATCOM C/C++", "watcom", "Watcom C/C++ 16-bit"},
    {"Zortech C", "zortech", "Zortech C/C++"},
    {"Symantec C++", "zortech", "Symantec C/C++"},
    {"BRUN45", "quickbasic", "Microsoft QuickBASIC 4.5"},
    {"BCOM45", "quickbasic", "Microsoft QuickBASIC 4.5"},
};

bool image_contains(const Binary& b, std::string_view text)
{
    const std::span<const uint8_t> img{b.data};
    const auto needle = std::span{reinterpret_cast<const uint8_t *>(text.data()), text.size()};
    return std::search(img.begin(), img.end(), needle.begin(), needle.end()) != img.end();
}

std::vector<std::string_view> split(std::string_view s, char sep)
{
    std::vector<std::string_view> parts;
    while (true) {
        const size_t at = s.find(sep);
        parts.push_back(s.substr(0, at));
        if (at == std::string_view::npos)
            return parts;
        s = s.substr(at + 1);
    }
}

// Instructions matched by a pattern against the token stream, or -1
// when it does not match in full. Optional instructions may be absent.
int match_pattern(std::string_view pattern, const std::vector<Tok>& toks)
{
    const std::vector<std::string_view> pats = split(pattern, ';');
    size_t ti = 0;
    int matched = 0;
    for (std::string_view pat : pats) {
        const bool optional = pat.starts_with('?');
        if (optional)
            pat.remove_prefix(1);
        if (ti < toks.size() && insn_match(pat, toks[ti])) {
            ++ti;
            ++matched;
        } else if (!optional) {
            return -1;
        }
    }
    return matched;
}

// The call to main in a C startup: argument words pushed (envp, argv,
// argc -- near pointers in small/medium, far in compact/large), the
// call, then the return value pushed for exit. Returns the model and
// the main target, when exactly this shape is found in the startup.
struct MainCall {
    std::string model;
    uint16_t seg = 0, off = 0;
    bool target_known = false; // false for an OMF external main
};

std::optional<MainCall> find_main(const Binary& b, const std::vector<Tok>& toks)
{
    for (size_t i = 0; i < toks.size(); ++i) {
        const Tok& t = toks[i];
        const bool far_call = t.mnemonic == "lcall";
        if (t.mnemonic != "call" && !far_call)
            continue;
        if (t.ops.empty() || t.ops[0].type != X86_OP_IMM)
            continue;

        // Argument pushes immediately before the call
        int pushes = 0;
        for (size_t j = i; j-- > 0 && toks[j].mnemonic == "push";)
            ++pushes;
        if (pushes < 2 || pushes > 6)
            continue;

        // push ax, then a call (exit) or int 21h AH=4Ch after it
        if (i + 2 >= toks.size())
            continue;
        const Tok& after = toks[i + 1];
        if (after.mnemonic != "push" || after.ops.empty() ||
            after.ops[0].type != X86_OP_REG || after.ops[0].reg_name != "ax")
            continue;
        const Tok& exit_call = toks[i + 2];
        if (exit_call.mnemonic != "call" && exit_call.mnemonic != "lcall" &&
            exit_call.mnemonic != "int")
            continue;

        MainCall m;
        m.seg = far_call && t.ops.size() > 1 ? static_cast<uint16_t>(t.ops[0].imm) : t.seg;
        m.off = static_cast<uint16_t>(t.ops[far_call && t.ops.size() > 1 ? 1 : 0].imm);
        m.target_known = b.to_file(m.seg, m.off).has_value();
        // dcc's model rule: 3 words = near data, 5 = far data
        if (pushes <= 3)
            m.model = far_call ? "medium model" : "small model";
        else
            m.model = far_call ? "large/huge model" : "compact model";
        return m;
    }
    return std::nullopt;
}

// OMF COMENT translator records name the compiler outright.
std::optional<CompilerInfo> from_omf_comments(const Binary& b)
{
    if (!b.omf || b.omf->comments.empty())
        return std::nullopt;

    std::map<std::string, int> translators;
    std::string model;
    for (const std::string& c : b.omf->comments) {
        if (c.starts_with("translator: "))
            ++translators[c.substr(12)];
        else if (c.starts_with("memory model: "))
            model = c.substr(14);
    }
    if (translators.empty())
        return std::nullopt;

    // The most common translator; ties keep the first seen
    std::string best;
    int best_count = 0;
    for (const auto& [name, count] : translators)
        if (count > best_count) {
            best = name;
            best_count = count;
        }

    CompilerInfo info;
    info.name = best;
    if (!model.empty())
        info.name += ", " + model;
    if (translators.size() > 1)
        info.name += std::format(" (+{} other translator{})", translators.size() - 1,
                                 translators.size() == 2 ? "" : "s");
    info.evidence = "OMF COMENT translator record";
    info.confidence = 95;
    return info;
}

} // namespace

std::optional<CompilerInfo> identify_compiler(const Binary& b)
{
    if (auto info = from_omf_comments(b))
        return info;

    const Disasm::Disassembler d;

    // Token stream at the entry point. A leading unconditional jump
    // (Watcom jumps over its strings) or a far call to the runtime
    // initialisation (Pascal) is followed for the signatures that
    // say so; both streams are tried.
    std::vector<std::vector<Tok>> streams;
    streams.push_back(decode_from(b, d, b.entry_seg, b.entry_off, 48));
    if (!streams[0].empty()) {
        const Tok& first = streams[0][0];
        if ((first.mnemonic == "jmp" || first.mnemonic == "ljmp") &&
            !first.ops.empty() && first.ops[0].type == X86_OP_IMM) {
            const uint16_t seg = first.ops.size() > 1
                                     ? static_cast<uint16_t>(first.ops[0].imm)
                                     : first.seg;
            const uint16_t off =
                static_cast<uint16_t>(first.ops[first.ops.size() > 1 ? 1 : 0].imm);
            streams.push_back(decode_from(b, d, seg, off, 48));
        }
    }
    // Far calls at the entry point: a Pascal program starts with a
    // run of them (System initialisation first in DOS; INITTASK,
    // System, then unit initialisations in Windows NE), so follow
    // each of the consecutive ones and let the pattern say which.
    std::vector<std::vector<Tok>> call_streams;
    for (const Tok& t : streams[0]) {
        if (t.mnemonic != "lcall" || t.ops.size() <= 1 || call_streams.size() >= 8)
            break;
        call_streams.push_back(decode_from(
            b, d, static_cast<uint16_t>(t.ops[0].imm),
            static_cast<uint16_t>(t.ops[1].imm), 48));
    }

    struct Hit {
        const Signature *sig;
        int matched;
    };
    std::vector<Hit> hits;
    for (const Signature& sig : signatures) {
        if (sig.ne_only != static_cast<bool>(b.ne))
            continue;
        int matched = -1;
        if (sig.follow_call) {
            for (const std::vector<Tok>& toks : call_streams)
                matched = std::max(matched, match_pattern(sig.pattern, toks));
        } else {
            matched = match_pattern(sig.pattern, streams.back());
            // Also try the entry stream itself for jump-over-strings
            // signatures when the jump was followed.
            if (matched < 0 && streams.size() > 1)
                matched = match_pattern(sig.pattern, streams[0]);
        }
        if (matched > 0)
            hits.push_back({&sig, matched});
    }
    if (hits.empty())
        return std::nullopt;

    std::ranges::sort(hits, [](const Hit& a, const Hit& c) {
        return a.matched > c.matched;
    });
    const Hit& best = hits[0];

    CompilerInfo info;
    info.name = best.sig->name;
    info.evidence = "startup signature";
    info.confidence = std::min(90, 40 + best.matched * 4);

    // Ambiguity: another family matched just as well
    for (const Hit& h : hits)
        if (h.matched == best.matched && h.sig->family != best.sig->family) {
            info.name += std::format(" / {}", h.sig->name);
            info.evidence += " (ambiguous)";
            info.confidence = std::min(info.confidence, 50);
            break;
        }

    // Banner refinement: the runtime string carries the version year
    const std::string_view family = best.sig->family;
    for (const Banner& banner : banners) {
        // Borland's banner year means the same in DOS, tiny and NE
        // startups, and Microsoft's across its CRT variants; Turbo
        // Pascal for Windows carries the DOS version it derives from
        // (TPW 1.0 says "1983,90"), so its banner must not rename it.
        const bool family_matches =
            family == banner.family ||
            (banner.family == "borland" &&
             (family == "borland-tiny" || family == "borland-ne")) ||
            (banner.family == "microsoft" && family.starts_with("microsoft"));
        if (family_matches && image_contains(b, banner.text)) {
            info.name = banner.name;
            if (best.sig->ne_only)
                info.name += " (Windows NE)";
            else if (family == "microsoft-com")
                info.name += " (.COM, tiny model)";
            info.evidence += " + runtime banner";
            info.confidence = std::min(97, info.confidence + 10);
            break;
        }
    }

    // Memory model and main, for the C startups that call it the
    // usual way. The main call is searched in a longer decode of the
    // entry stream; Pascal/BASIC startups do not call a C main.
    if (!b.ne && (family == "borland" || family.starts_with("microsoft") ||
                  family == "zortech" || family == "watcom")) {
        const std::vector<Tok> startup =
            decode_from(b, d, b.entry_seg, b.entry_off, 256);
        if (const auto main = find_main(b, startup)) {
            // Zortech pushes three argument words in every model, so
            // dcc's push-count rule cannot split small from compact
            // or medium from large there; only the call distance can.
            if (!info.name.contains("model"))
                info.name += ", " + (family == "zortech"
                                          ? std::string{main->model.starts_with("medium") ||
                                                                main->model.starts_with("large")
                                                            ? "medium/large model"
                                                            : "small/compact model"}
                                          : main->model);
            if (main->target_known)
                info.main = std::pair{main->seg, main->off};
            info.evidence += ", main call recognised";
        }
    }
    if (family == "borland-tiny" && !info.name.contains("model"))
        info.name += ", tiny model";

    return info;
}
