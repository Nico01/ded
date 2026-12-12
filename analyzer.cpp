#include <algorithm>
#include <deque>
#include <cstdio>
#include <utility>
#include <vector>

#include "analyzer.h"
#include "core.h"

namespace {

struct Flow {
    bool call;    // call: the target is a function, execution comes back
    bool branch;  // jump of any kind
    bool uncond;  // unconditional jump: execution does not fall through
    bool ret;
};

Flow get_flow(csh handle, const cs_insn *insn)
{
    Flow f;

    f.call = cs_insn_group(handle, insn, CS_GRP_CALL);
    f.uncond = (insn->id == X86_INS_JMP || insn->id == X86_INS_LJMP);

    switch (insn->id) {
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_JCXZ:
    case X86_INS_JECXZ:
        f.branch = true;
        break;
    default:
        f.branch = f.uncond || cs_insn_group(handle, insn, CS_GRP_JUMP);
        break;
    }

    f.ret = cs_insn_group(handle, insn, CS_GRP_RET) || cs_insn_group(handle, insn, CS_GRP_IRET);

    return f;
}

struct Loc {
    uint16_t seg;
    uint16_t off;
};

// Target of a direct branch or call. Return false if it is not known
// (indirect branch) or if it is outside the file.
bool get_target(const Binary& b, const cs_insn& insn, uint16_t seg, Loc& target, uint64_t& file, bool indirect = true)
{
    const cs_x86& x = insn.detail->x86;
    Loc t;

    if (insn.id == X86_INS_LCALL || insn.id == X86_INS_LJMP) {
        // A .COM has no relocations: an absolute segment means nothing there
        if (b.type != Bin_type::Exe)
            return false;

        if (x.op_count != 2 || x.operands[0].type != X86_OP_IMM || x.operands[1].type != X86_OP_IMM)
            return false;

        t.seg = x.operands[0].imm;
        t.off = x.operands[1].imm;
    } else if (!indirect && x.op_count == 1 && x.operands[0].type != X86_OP_IMM) {
        return false;
    } else if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
        // Near: the target stays in the segment and wraps around at 64K
        t.seg = seg;
        t.off = x.operands[0].imm;
    } else {
        return false;
    }

    if (!b.to_file(t.seg, t.off, file))
        return false;

    target = t;
    return true;
}

void add_label(Analyzer::Result& r, csh handle, const cs_insn& insn, uint64_t from, uint16_t seg, Loc target,
               uint64_t file, Analyzer::Address_type type)
{
    auto [it, ok] = r.labels.try_emplace(file, Analyzer::Address(file, target.seg, target.off, false, type));

    it->second.xref.push_back(Analyzer::XRef(from, seg, insn.address, insn.id, cs_insn_name(handle, insn.id)));

    // An address reached by a call is a function, whatever else jumps to it
    if (!ok && type == Analyzer::Address_type::Call && it->second.type != Analyzer::Address_type::Start)
        it->second.type = Analyzer::Address_type::Call;
}

// Decode the single instruction at file offset `file`, running at offset `off`
// of its segment. An instruction cannot run past the end of the segment.
bool decode(const Binary& b, csh handle, uint64_t file, uint16_t off, cs_insn *insn)
{
    const uint8_t *code = &b.data[file];
    size_t size = std::min<size_t>(b.fsize - file, 0x10000 - off);
    uint64_t addr = off;

    return cs_disasm_iter(handle, &code, &size, &addr, insn) && insn->id != 0; // id 0: SKIPDATA
}

// Follow the control flow from every address in the work list. Each
// instruction is decoded once: a path stops when it reaches one already seen.
void explore(const Binary& b, csh handle, Analyzer::Result& r, std::vector<bool>& owned, std::deque<Loc>& work)
{
    cs_insn *insn = cs_malloc(handle);

    while (!work.empty()) {
        Loc loc = work.front();
        work.pop_front();

        Registers reg {}; // nothing is known about AH at the start of a path

        uint64_t addr;

        while (b.to_file(loc.seg, loc.off, addr)) {
            if (r.code.count(addr))
                break;

            if (owned[addr]) {
                ++r.overlaps;
                break;
            }

            if (!decode(b, handle, addr, loc.off, insn)) {
                ++r.invalid;
                break;
            }

            bool clash = false;

            for (uint64_t i = addr + 1; i < addr + insn->size && !clash; ++i)
                clash = owned[i];

            if (clash) {
                ++r.overlaps;
                break;
            }

            // A label is a join point: AH depends on the path taken to get here
            if (r.labels.count(addr))
                reg.invalidate();

            reg.set_reg(*insn);

            bool is_int = (insn->id == X86_INS_INT);
            uint8_t ah = reg.ah_value();
            bool exit = Analyzer::is_exit(*insn, ah);
            Flow f = get_flow(handle, insn);

            r.code.emplace(addr, Analyzer::Insn { loc.seg, loc.off, insn->size, static_cast<uint8_t>(is_int ? ah : 0xff), exit, std::string() });
            r.segs.insert(loc.seg);

            for (uint64_t i = addr; i < addr + insn->size; ++i)
                owned[i] = true;

            // DOS/BIOS services and subroutines can return anything in AX
            if (is_int || f.call)
                reg.invalidate();

            if (f.call || f.branch) {
                Loc target;
                uint64_t file;

                if (get_target(b, *insn, loc.seg, target, file, false)) {
                    Analyzer::Address_type type = f.call ? Analyzer::Address_type::Call
                                                : f.uncond ? Analyzer::Address_type::Jump
                                                : Analyzer::Address_type::JmpX;

                    add_label(r, handle, *insn, addr, loc.seg, target, file, type);
                    work.push_back(target);
                }
                // An indirect branch is left to annotate(), which knows what
                // the registers hold and can read a jump table.
            }

            if (f.uncond || f.ret || exit)
                break;

            // Execution does not continue past the end of the segment
            if (loc.off + insn->size > 0xffff)
                break;

            loc.off += insn->size;
        }
    }

    cs_free(insn, 1);
}

// Registers whose value is known inside a block, and registers that hold a
// scaled copy of another one (scale * reg + add). The second is what a jump
// table index looks like after `add bx, bx` or `shl bx, 1`, and it is known
// even when the value being scaled is not.
struct Value {
    bool known = false;
    uint16_t value = 0;
    int src = -1;      // register this is derived from, -1 if none
    uint16_t scale = 1;
    uint16_t add = 0;
    bool segment = false; // a segment of the program, from a relocated word
};

struct Values {
    Value r[8];
    Value ds; // segment registers, when known
    Value es;

    void clear() { *this = Values(); }
};

int reg_index(unsigned int reg)
{
    switch (reg) {
    case X86_REG_AX: return 0;
    case X86_REG_CX: return 1;
    case X86_REG_DX: return 2;
    case X86_REG_BX: return 3;
    case X86_REG_SP: return 4;
    case X86_REG_BP: return 5;
    case X86_REG_SI: return 6;
    case X86_REG_DI: return 7;
    default: return -1;
    }
}

// Value of a byte register, if the word register is known
bool byte_value(const Values& v, unsigned int reg, uint8_t& out)
{
    int i = reg_index(reg);

    if (i >= 0)
        return false;

    unsigned int word = 0;
    bool high = false;

    switch (reg) {
    case X86_REG_AL: word = X86_REG_AX; break;
    case X86_REG_AH: word = X86_REG_AX; high = true; break;
    case X86_REG_CL: word = X86_REG_CX; break;
    case X86_REG_CH: word = X86_REG_CX; high = true; break;
    case X86_REG_DL: word = X86_REG_DX; break;
    case X86_REG_DH: word = X86_REG_DX; high = true; break;
    case X86_REG_BL: word = X86_REG_BX; break;
    case X86_REG_BH: word = X86_REG_BX; high = true; break;
    default: return false;
    }

    const Value& w = v.r[reg_index(word)];

    if (!w.known)
        return false;

    out = high ? w.value >> 8 : w.value;
    return true;
}

bool imm_value(const cs_x86_op& op, uint16_t& out)
{
    if (op.type != X86_OP_IMM)
        return false;

    out = static_cast<uint16_t>(op.imm);
    return true;
}

// Track what the registers hold. Anything not understood makes them unknown.
void track(Values& v, const cs_insn& insn, uint64_t addr, const Binary& b, uint16_t cs)
{
    const cs_x86& x = insn.detail->x86;
    uint16_t imm;
    uint8_t byte;

    auto set = [&](int i, uint16_t value, int src = -1, uint16_t scale = 1, uint16_t add = 0)
    {
        v.r[i] = Value { true, value, src, scale, add };
    };

    // reg = factor * reg, whatever reg held
    auto scale = [&](int i, uint16_t factor)
    {
        Value old = v.r[i];
        v.r[i] = Value { old.known, static_cast<uint16_t>(old.value * factor),
                         old.src < 0 ? i : old.src, static_cast<uint16_t>(old.scale * factor),
                         static_cast<uint16_t>(old.add * factor), false };
    };

    auto offset = [&](int i, uint16_t delta)
    {
        Value old = v.r[i];
        v.r[i] = Value { old.known, static_cast<uint16_t>(old.value + delta), old.src, old.scale,
                         static_cast<uint16_t>(old.add + delta), false };
    };

    if (x.op_count == 2 && x.operands[0].type == X86_OP_REG && reg_index(x.operands[0].reg) >= 0) {
        int d = reg_index(x.operands[0].reg);
        int s = x.operands[1].type == X86_OP_REG ? reg_index(x.operands[1].reg) : -1;

        switch (insn.id) {
        case X86_INS_MOV:
            if (imm_value(x.operands[1], imm)) {
                set(d, imm);
                // DOS adds the load segment to this word: it is a segment
                v.r[d].segment = b.reloc.count(addr + insn.size - 2) != 0;
            }
            else if (s >= 0) {
                v.r[d] = v.r[s];

                if (v.r[d].src < 0)
                    v.r[d].src = s;
            }
            else if (x.operands[1].type == X86_OP_REG && x.operands[1].reg == X86_REG_CS)
                v.r[d] = Value { true, cs, -1, 1, 0, true };
            else if (x.operands[1].type == X86_OP_REG && x.operands[1].reg == X86_REG_DS)
                v.r[d] = v.ds;
            else if (x.operands[1].type == X86_OP_REG && x.operands[1].reg == X86_REG_ES)
                v.r[d] = v.es;
            else if (byte_value(v, x.operands[1].reg, byte))
                set(d, byte);
            else
                v.r[d] = Value();
            return;
        case X86_INS_LEA:
            if (x.operands[1].type == X86_OP_MEM && x.operands[1].mem.base == X86_REG_INVALID &&
                x.operands[1].mem.index == X86_REG_INVALID)
                set(d, static_cast<uint16_t>(x.operands[1].mem.disp));
            else
                v.r[d] = Value();
            return;
        case X86_INS_XOR:
            if (s == d) {
                set(d, 0);
                return;
            }
            break;
        case X86_INS_ADD:
            if (s == d) {
                scale(d, 2);
                return;
            }
            if (imm_value(x.operands[1], imm)) {
                offset(d, imm);
                return;
            }
            break;
        case X86_INS_SUB:
            if (s == d) {
                set(d, 0);
                return;
            }
            if (imm_value(x.operands[1], imm)) {
                offset(d, -imm);
                return;
            }
            break;
        case X86_INS_SHL:
        case X86_INS_SAL:
            if (imm_value(x.operands[1], imm) && imm <= 4) {
                scale(d, 1 << imm);
                return;
            }
            break;
        default:
            break;
        }
    }

    if (insn.id == X86_INS_MOV && x.op_count == 2 && x.operands[0].type == X86_OP_REG &&
        x.operands[1].type == X86_OP_REG) {
        unsigned int dst = x.operands[0].reg;
        unsigned int src = x.operands[1].reg;
        int s = reg_index(src);
        int d = reg_index(dst);

        if (dst == X86_REG_DS || dst == X86_REG_ES) {
            Value& seg = dst == X86_REG_DS ? v.ds : v.es;

            if (s >= 0 && v.r[s].known && v.r[s].segment)
                seg = v.r[s];
            else if (src == X86_REG_CS)
                seg = Value { true, cs, -1, 1, 0, true };
            else
                seg = Value();

            return;
        }

        if (d >= 0 && (src == X86_REG_DS || src == X86_REG_ES || src == X86_REG_CS)) {
            const Value& seg = src == X86_REG_DS ? v.ds : src == X86_REG_ES ? v.es : Value();

            v.r[d] = src == X86_REG_CS ? Value { true, cs, -1, 1, 0, true } : seg;
            return;
        }
    }

    // push seg / pop reg, and the other way round
    if (x.op_count == 1 && x.operands[0].type == X86_OP_REG) {
        unsigned int reg = x.operands[0].reg;

        if (insn.id == X86_INS_POP && (reg == X86_REG_DS || reg == X86_REG_ES)) {
            (reg == X86_REG_DS ? v.ds : v.es) = Value();
            return;
        }
    }

    if (x.op_count == 1 && x.operands[0].type == X86_OP_REG && reg_index(x.operands[0].reg) >= 0) {
        int d = reg_index(x.operands[0].reg);

        if (insn.id == X86_INS_INC || insn.id == X86_INS_DEC) {
            offset(d, insn.id == X86_INS_INC ? 1 : 0xffff);
            return;
        }

        if (insn.id == X86_INS_SHL || insn.id == X86_INS_SAL) {
            scale(d, 2);
            return;
        }
    }

    // Anything else that writes a register makes it unknown. Reading it from
    // Capstone's list catches the implicit writes too (mul, div, string ops).
    const cs_detail *detail = insn.detail;

    for (int i = 0; i < detail->regs_write_count; ++i) {
        int d = reg_index(detail->regs_write[i]);

        if (d >= 0)
            v.r[d] = Value();
    }

    for (int i = 0; i < x.op_count; ++i) {
        if (x.operands[i].type == X86_OP_REG && (x.operands[i].access & CS_AC_WRITE)) {
            int d = reg_index(x.operands[i].reg);

            if (d >= 0)
                v.r[d] = Value();
        }
    }
}

struct Past {
    uint64_t addr;
    uint32_t id;
    uint16_t size;
    uint8_t op_count;
    cs_x86_op operands[8];
};

// How many entries the table has, from the range check before the jump:
// `cmp reg, N` followed by `ja`/`jae` past the jump. 0 if there is none.
size_t table_size(const std::vector<Past>& past, int index_reg, int src_reg)
{
    for (size_t i = past.size(); i-- > 0 && past.size() - i <= 8; ) {
        if (past[i].id != X86_INS_JA && past[i].id != X86_INS_JAE)
            continue;

        if (past[i].op_count != 1 || past[i].operands[0].type != X86_OP_IMM)
            continue;

        uint64_t to = past[i].operands[0].imm; // in the same segment as the jump
        uint64_t at = past[i].addr + past[i].size;

        if (to <= at || to - at > 0x40) // must land just past the jump
            continue;

        // the compare feeding it, right before
        for (size_t j = i; j > 0 && i - j < 3; ) {
            --j;
            uint16_t n;

            if (past[j].id != X86_INS_CMP || past[j].op_count != 2 || past[j].operands[0].type != X86_OP_REG ||
                !imm_value(past[j].operands[1], n))
                continue;

            int reg = reg_index(past[j].operands[0].reg);

            if (reg != index_reg && reg != src_reg)
                continue;

            size_t count = n + (past[i].id == X86_INS_JA ? 1 : 0);

            if (count >= 1 && count <= 1024)
                return count;
        }
    }

    return 0;
}

uint16_t read16(const Binary& b, uint64_t file)
{
    return b.data[file] | (b.data[file + 1] << 8);
}

// Follow an indirect branch through a jump table. Returns the entries added.
uint16_t read16(const Binary& b, uint64_t file);

size_t follow_table(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work,
                    const cs_insn& insn, uint64_t addr, const Values& v, const std::vector<Past>& past,
                    Analyzer::Insn& in)
{
    const cs_x86& x = insn.detail->x86;

    if (x.op_count != 1 || x.operands[0].type != X86_OP_MEM)
        return 0;

    const x86_op_mem& m = x.operands[0].mem;
    size_t entry = x.operands[0].size; // 2 = near, 4 = far

    if (entry != 2 && entry != 4)
        return 0;

    // Which segment the table is in. Without an override it is DS, except
    // when BP is involved and it is SS.
    uint16_t seg;
    bool assumed = false;

    if (m.segment == X86_REG_CS) {
        seg = in.seg;
    } else if (m.segment == X86_REG_DS || m.segment == X86_REG_INVALID) {
        if (m.base == X86_REG_BP || m.index == X86_REG_BP)
            return 0; // SS, which is not tracked

        if (b.type == Bin_type::Com)
            seg = 0; // DS = CS in a .COM
        else if (v.ds.known)
            seg = v.ds.value;
        else {
            // DS is not known. Tables in the code segment are common enough
            // to be worth trying, and the note says it is an assumption.
            seg = in.seg;
            assumed = true;
        }
    } else if (m.segment == X86_REG_ES) {
        if (!v.es.known)
            return 0;

        seg = v.es.value;
    } else {
        return 0;
    }

    int first = reg_index(m.base);
    int second = reg_index(m.index);
    uint32_t table = static_cast<uint32_t>(m.disp) & 0xffff;
    int scaled;

    if (first < 0 && second < 0) {
        return 0;
    } else if (second < 0) {
        // [bx + table]: the register is the index, the displacement the table,
        // which may well be at offset 0. A register that is not scaled holds
        // the address of the entry instead.
        scaled = first;

        if (v.r[scaled].scale != entry) {
            if (!v.r[scaled].known)
                return 0;

            table = (table + v.r[scaled].value) & 0xffff;
        }
    } else if (first < 0) {
        scaled = second;
    } else if (v.r[first].known && v.r[first].scale == 1) {
        table = (table + v.r[first].value) & 0xffff; // [bx + si], bx = table
        scaled = second;
    } else if (v.r[second].known && v.r[second].scale == 1) {
        table = (table + v.r[second].value) & 0xffff;
        scaled = first;
    } else {
        return 0;
    }

    const Value& idx = v.r[scaled];

    if (idx.scale != entry)
        return 0;

    uint64_t file;

    if (!b.to_file(seg, static_cast<uint16_t>(table + idx.add), file))
        return 0;

    size_t count = table_size(past, scaled, idx.src);

    if (count == 0)
        count = 64; // no range check: read on while the entries look like code

    std::vector<std::pair<Loc, uint64_t>> targets;
    bool checked = table_size(past, scaled, idx.src) != 0;

    for (size_t i = 0; i < count; ++i) {
        uint64_t at = file + i * entry;
        Loc target;
        uint64_t to;

        if (at + entry > b.fsize)
            break;

        if (entry == 2) {
            target = Loc { in.seg, read16(b, at) };
        } else {
            if (b.type != Bin_type::Exe)
                return 0;

            target = Loc { read16(b, at + 2), read16(b, at) };
        }

        if (!b.to_file(target.seg, target.off, to))
            break;

        // Without a range check the table is read until an entry stops
        // looking like code: the bytes after it are usually data.
        if (!checked && r.code.count(to))
            break;

        targets.push_back({ target, to });
    }

    if (targets.empty() || (!checked && targets.size() < 2))
        return 0;

    char note[160];
    snprintf(note, sizeof(note), "; jump table at %s, %zu entries%s%s", b.addr_str(seg, table + idx.add).c_str(),
             targets.size(), checked ? "" : " (no range check, guessed)",
             assumed ? " (DS unknown, table assumed in the code segment)" : "");
    in.note = note;

    Analyzer::Address_type type = (insn.id == X86_INS_CALL || insn.id == X86_INS_LCALL)
                                ? Analyzer::Address_type::Call : Analyzer::Address_type::Jump;

    for (auto& [target, to] : targets) {
        add_label(r, handle, insn, addr, in.seg, target, to, type);
        work.push_back(target);
    }

    r.tables += 1;
    r.table_entries += targets.size();

    return targets.size();
}

// A far branch or call through a pointer in the data: `lcall [ptr]`, or
// `call dword ptr [bx]` with bx known. The segment word is relocated, which
// is what makes the pointer recognisable.
bool follow_far(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work,
                const cs_insn& insn, uint64_t addr, const Values& v, Analyzer::Insn& in)
{
    const cs_x86& x = insn.detail->x86;

    if (b.type != Bin_type::Exe || x.op_count != 1 || x.operands[0].type != X86_OP_MEM ||
        x.operands[0].size != 4)
        return false;

    const x86_op_mem& m = x.operands[0].mem;
    uint32_t off = static_cast<uint32_t>(m.disp) & 0xffff;
    int base = reg_index(m.base);
    int index = reg_index(m.index);

    if (base >= 0) {
        if (!v.r[base].known)
            return false;

        off = (off + v.r[base].value) & 0xffff;
    }

    if (index >= 0) {
        if (!v.r[index].known)
            return false;

        off = (off + v.r[index].value) & 0xffff;
    }

    uint16_t seg;

    if (m.segment == X86_REG_CS)
        seg = in.seg;
    else if (m.segment == X86_REG_ES && v.es.known)
        seg = v.es.value;
    else if ((m.segment == X86_REG_DS || m.segment == X86_REG_INVALID) && v.ds.known)
        seg = v.ds.value;
    else
        return false;

    uint64_t file;

    if (!b.to_file(seg, static_cast<uint16_t>(off), file) || file + 4 > b.fsize)
        return false;

    if (!b.reloc.count(file + 2)) // the segment word must be relocated
        return false;

    Loc target { read16(b, file + 2), read16(b, file) };
    uint64_t to;

    if (!b.to_file(target.seg, target.off, to))
        return false;

    char note[160];
    snprintf(note, sizeof(note), "; far pointer at %s -> %s", b.addr_str(seg, off).c_str(),
             b.addr_str(target.seg, target.off).c_str());
    in.note = note;

    add_label(r, handle, insn, addr, in.seg, target, to,
              insn.id == X86_INS_LCALL ? Analyzer::Address_type::Call : Analyzer::Address_type::Jump);
    work.push_back(target);

    return true;
}


// DOS calls that take a pointer in DS:DX. With AH, DX and DS known, the
// string they point at can be marked as such, and a handler installed with
// AH=25h is code that nothing else reaches. Returns true if new code was
// queued, so the traversal has to run again.
bool follow_dos(const Binary& b, Analyzer::Result& r, std::deque<Loc>& work, uint64_t addr,
                Analyzer::Insn& in, uint8_t ah, int al, const Values& v)
{
    uint16_t seg;

    if (b.type == Bin_type::Com)
        seg = 0; // DS = CS in a .COM
    else if (v.ds.known)
        seg = v.ds.value;
    else
        return false;

    if (!v.r[2].known) // DX
        return false;

    uint16_t off = v.r[2].value;
    uint64_t file;

    if (!b.to_file(seg, off, file))
        return false;

    if (ah == 0x25) { // set interrupt vector: DS:DX is the handler, AL the vector
        if (al < 0)
            return false;

        auto [it, ok] = r.labels.try_emplace(file, Analyzer::Address(file, seg, off, false,
                                                                     Analyzer::Address_type::Handler));

        if (!ok && it->second.type != Analyzer::Address_type::Start &&
            it->second.type != Analyzer::Address_type::Call)
            it->second.type = Analyzer::Address_type::Handler;

        if (it->second.vector < 0)
            it->second.vector = al;

        char what[32];
        snprintf(what, sizeof(what), "set int 0x%02x vector", al);
        it->second.xref.push_back(Analyzer::XRef(addr, in.seg, in.off, X86_INS_INT, what));

        char note[96];
        snprintf(note, sizeof(note), "; int 0x%02x handler at %s", al, b.addr_str(seg, off).c_str());
        in.note = note;

        work.push_back(Loc { seg, off });
        ++r.handlers;
        return true;
    }

    // AH=09h prints a '$'-terminated string; the file and directory calls
    // take a NUL-terminated name.
    uint8_t term;
    const char *what;

    switch (ah) {
    case 0x09: term = '$'; what = "string"; break;
    case 0x39: case 0x3a: case 0x3b: // mkdir, rmdir, chdir
    case 0x3c: case 0x3d:            // create, open
    case 0x41: case 0x43:            // delete, get/set attributes
    case 0x4e: case 0x5b:            // find first, create new file
        term = 0; what = "filename"; break;
    default:
        return false;
    }

    // The string ends at the terminator, at the end of the segment, or at the
    // end of the file. Bytes that are not text mean DX was not a string.
    uint64_t limit = std::min<uint64_t>(b.fsize, file + (0x10000 - off));
    uint64_t end = file;

    while (end < limit && b.data[end] != term) {
        uint8_t c = b.data[end];

        if (!(c >= 0x20 && c < 0x7f) && c != '\r' && c != '\n' && c != '\t')
            return false;

        ++end;
    }

    if (end >= limit || end == file)
        return false;

    size_t len = end - file + 1; // including the terminator
    auto [it, ok] = r.strings.try_emplace(file, Analyzer::Str { seg, off, len });

    if (!ok && len > it->second.len)
        it->second.len = len;

    char note[96];
    snprintf(note, sizeof(note), "; %s at %s", what, b.addr_str(seg, off).c_str());
    in.note = note;
    return false;
}

// Recompute the value of AH at every `int` now that all the labels are known,
// and resolve indirect branches through jump tables. A label found after its
// instruction was decoded makes the registers unknown there: if that turns an
// exit into an ordinary call, the code after it must be explored.
bool annotate(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work)
{
    cs_insn *insn = cs_malloc(handle);

    Registers reg {};
    Values values;
    std::vector<Past> past;
    uint64_t expected = 0;
    bool falls = false;
    bool changed = false;
    size_t unresolved = 0;

    for (auto& [addr, in] : r.code) {
        if (!falls || addr != expected || r.labels.count(addr)) {
            reg.invalidate();
            values.clear();
            past.clear();
        }

        if (!decode(b, handle, addr, in.off, insn))
            continue;

        reg.set_reg(*insn);
        track(values, *insn, addr, b, in.seg);

        Flow f = get_flow(handle, insn);

        if (insn->id == X86_INS_INT) {
            uint8_t ah = reg.ah_value();
            bool exit = Analyzer::is_exit(*insn, ah);

            if (in.exit && !exit) {
                if (in.off + in.size <= 0xffff)
                    work.push_back(Loc { in.seg, static_cast<uint16_t>(in.off + in.size) });

                changed = true;
            }

            in.ah = ah;
            in.exit = exit;

            if (insn->detail->x86.operands[0].imm == 0x21 && in.note.empty() &&
                follow_dos(b, r, work, addr, in, ah, reg.al_value(), values))
                changed = true;
        }

        if (f.call || f.branch) {
            Loc target;
            uint64_t file;

            if (!get_target(b, *insn, in.seg, target, file)) {
                if (in.note.empty() &&
                    (follow_table(b, handle, r, work, *insn, addr, values, past, in) > 0 ||
                     follow_far(b, handle, r, work, *insn, addr, values, in)))
                    changed = true;

                if (in.note.empty())
                    ++unresolved;
            }
        }

        // DOS/BIOS services and subroutines can return anything in the
        // general registers. Segment registers survive an `int` (DOS and
        // the BIOS preserve them), but not a call.
        if (insn->id == X86_INS_INT || f.call) {
            reg.invalidate();
            Value ds = values.ds;
            Value es = values.es;
            values.clear();

            if (insn->id == X86_INS_INT) {
                values.ds = ds;
                values.es = es;
            }
        }

        Past p { in.off, insn->id, insn->size, insn->detail->x86.op_count, {} };

        for (int i = 0; i < p.op_count && i < 8; ++i)
            p.operands[i] = insn->detail->x86.operands[i];

        past.push_back(p);

        if (past.size() > 16)
            past.erase(past.begin());

        falls = !(f.uncond || f.ret || in.exit);
        expected = addr + in.size;
    }

    cs_free(insn, 1);

    r.unresolved = unresolved;

    return changed;
}

} // namespace

bool Analyzer::is_exit(const cs_insn& insn, uint8_t ah)
{
    if (insn.id != X86_INS_INT)
        return false;

    switch (insn.detail->x86.operands[0].imm) {
    case 0x20: // terminate
    case 0x27: // terminate and stay resident
        return true;
    case 0x21:
        return ah == 0x00 || ah == 0x31 || ah == 0x4c;
    default:
        return false;
    }
}

Analyzer::Result Analyzer::analyze(const Binary& b, Disasm::Disassembler& d)
{
    Analyzer::Result r;

    r.labels.emplace(b.entry, Analyzer::Address(b.entry, b.entry_seg, b.entry_off, false, Analyzer::Address_type::Start));
    r.segs.insert(b.entry_seg);

    std::vector<bool> owned(b.fsize, false); // bytes that belong to a decoded instruction
    std::deque<Loc> work { Loc { b.entry_seg, b.entry_off } };

    // A relocated word with a word before it is a far pointer in the data:
    // a function pointer table, a handler, a vtable. Follow it.
    for (uint64_t file : b.reloc) {
        if (file < b.image + 2)
            continue;

        Loc target { read16(b, file), read16(b, file - 2) };
        uint64_t to;

        if (!b.to_file(target.seg, target.off, to) || to == b.entry)
            continue;

        auto [it, ok] = r.labels.try_emplace(to, Analyzer::Address(to, target.seg, target.off, false,
                                                                    Analyzer::Address_type::Call));

        uint32_t linear = b.to_linear(file - 2);
        it->second.xref.push_back(Analyzer::XRef(file - 2, linear >> 4, linear & 0xf, 0, "far pointer"));
        work.push_back(target);
        ++r.far_ptrs;
    }

    do {
        explore(b, d.handle, r, owned, work);
    } while (annotate(b, d.handle, r, work));

    for (auto& [addr, label] : r.labels) {
        label.visited = (r.code.count(addr) != 0);

        std::sort(label.xref.begin(), label.xref.end(), [](const Analyzer::XRef& x, const Analyzer::XRef& y)
        {
            return x.address < y.address;
        });
    }

    return r;
}
