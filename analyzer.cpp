#include <algorithm>
#include <array>
#include <cctype>
#include <deque>
#include <format>
#include <iterator>
#include <ranges>
#include <utility>
#include <vector>

#include "analyzer.h"
#include "core.h"
#include "reader.h"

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

// Target of a direct branch or call, with its file offset. Nothing if it is
// not known (indirect branch) or if it is outside the file.
std::optional<std::pair<Loc, uint64_t>> get_target(const Binary& b, const cs_insn& insn, uint16_t seg,
                                                   bool indirect = true)
{
    const cs_x86& x = insn.detail->x86;
    Loc t;

    if (insn.id == X86_INS_LCALL || insn.id == X86_INS_LJMP) {
        // A .COM has no relocations: an absolute segment means nothing there
        if (b.type != Bin_type::Exe)
            return std::nullopt;

        if (x.op_count != 2 || x.operands[0].type != X86_OP_IMM || x.operands[1].type != X86_OP_IMM)
            return std::nullopt;

        t.seg = static_cast<uint16_t>(x.operands[0].imm);
        t.off = static_cast<uint16_t>(x.operands[1].imm);
    } else if (!indirect && x.op_count == 1 && x.operands[0].type != X86_OP_IMM) {
        return std::nullopt;
    } else if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
        // Near: the target stays in the segment and wraps around at 64K
        t.seg = seg;
        t.off = static_cast<uint16_t>(x.operands[0].imm);
    } else {
        return std::nullopt;
    }

    if (const auto file = b.to_file(t.seg, t.off))
        return std::pair{t, *file};

    return std::nullopt;
}

// The name of an unresolved OMF external fixed up inside this instruction,
// if any. A near call to an external holds only the addend, so its apparent
// target is meaningless and must not be followed or labelled.
// Note for an import/external fixup: an OMF symbol resolved in another
// segment is named plainly, only unresolved ones are "extern".
std::string import_note(const Binary& b, const std::string& name)
{
    if (b.omf && !std::ranges::contains(b.omf->externs, name))
        return std::format("; {}", name);
    return std::format("; {} {}", b.omf ? "extern" : "import", name);
}

const std::string *omf_extern_in(const Binary& b, uint64_t addr, size_t size)
{
    if (!b.omf)
        return nullptr;
    for (uint64_t i = addr + 1; i < addr + size; ++i)
        if (const std::string *name = b.import_name(i))
            return name;
    return nullptr;
}

void add_label(Analyzer::Result& r, csh handle, const cs_insn& insn, uint64_t from, uint16_t seg, Loc target,
               uint64_t file, Analyzer::Address_type type)
{
    auto [it, ok] = r.labels.try_emplace(
        file, Analyzer::Address{.value = file, .seg = target.seg, .off = target.off, .type = type, .name = {}, .library = {}, .sig_candidates = {}, .inferred_proto = {}, .inferred_evidence = {}, .user_name = {}, .user_code = false});

    it->second.xref.push_back(
        Analyzer::XRef{from, seg, static_cast<uint16_t>(insn.address), insn.id, cs_insn_name(handle, insn.id)});

    // An address reached by a call is a function, whatever else jumps to it
    if (!ok && type == Analyzer::Address_type::Call && it->second.type != Analyzer::Address_type::Start)
        it->second.type = Analyzer::Address_type::Call;
}

// Decode the single instruction at file offset `file`, running at offset `off`
// of its segment. An instruction cannot run past the end of the segment.
bool decode(const Binary& b, csh handle, uint64_t file, uint16_t off, cs_insn *insn)
{
    const uint8_t *code = &b.data[file];
    size_t size = std::min<size_t>(b.fsize() - file, 0x10000 - off);
    uint64_t addr = off;

    return cs_disasm_iter(handle, &code, &size, &addr, insn) && insn->id != 0; // id 0: SKIPDATA
}

// Follow the control flow from every address in the work list. Each
// instruction is decoded once: a path stops when it reaches one already seen.
void explore(const Binary& b, const Disasm::Disassembler& d, Analyzer::Result& r,
             std::vector<uint8_t>& owned, std::deque<Loc>& work,
             const Annot::Resolved *annot = nullptr)
{
    const csh handle = d.handle;
    const auto insn = d.make_insn();

    while (!work.empty()) {
        Loc loc = work.front();
        work.pop_front();

        Registers reg {}; // nothing is known about AH at the start of a path

        while (const auto at = b.to_file(loc.seg, loc.off)) {
            const uint64_t addr = *at;
            if (r.code.contains(addr))
                break;

            if (owned[addr]) {
                ++r.overlaps;
                break;
            }

            // User-forced data wins over reachability: a path that
            // runs into it stops, and so does an instruction that
            // would run across its start.
            if (annot && annot->is_data(addr))
                break;

            if (!decode(b, handle, addr, loc.off, insn.get())) {
                ++r.invalid;
                break;
            }

            if (annot && annot->touches_data(addr, insn->size))
                break;

            bool clash = false;

            for (uint64_t i = addr + 1; i < addr + insn->size && !clash; ++i)
                clash = owned[i];

            if (clash) {
                ++r.overlaps;
                break;
            }

            // A label is a join point: AH depends on the path taken to get here
            if (r.labels.contains(addr))
                reg.invalidate();

            reg.set_reg(*insn);

            bool is_int = (insn->id == X86_INS_INT);
            uint8_t ah = reg.ah_value();
            bool exit = Analyzer::is_exit(*insn, ah);
            const Flow f = get_flow(handle, insn.get());

            r.code.emplace(addr, Analyzer::Insn { loc.seg, loc.off, insn->size, static_cast<uint8_t>(is_int ? ah : 0xff), exit, std::string() });
            r.segs.insert(loc.seg);

            for (uint64_t i = addr; i < addr + insn->size; ++i)
                owned[i] = true;

            // DOS/BIOS services and subroutines can return anything in AX
            if (is_int || f.call)
                reg.invalidate();

            if (f.call || f.branch) {
                if (omf_extern_in(b, addr, insn->size)) {
                    // Call/jump to an unresolved external: annotate() names it
                } else if (const auto target = get_target(b, *insn, loc.seg, false)) {
                    const Analyzer::Address_type type = f.call ? Analyzer::Address_type::Call
                                                      : f.uncond ? Analyzer::Address_type::Jump
                                                                 : Analyzer::Address_type::JmpX;

                    add_label(r, handle, *insn, addr, loc.seg, target->first, target->second, type);
                    work.push_back(target->first);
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
    // Where a known value was loaded from (`mov reg, imm` / `lea reg, [..]`),
    // so a pointer used later can label that operand. set_at is a file
    // offset, empty when the value did not come from such an instruction.
    std::optional<uint64_t> set_at;
    int set_op = -1;
    std::string set_mnemonic;
};

struct Values {
    std::array<Value, 8> r{};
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

    out = static_cast<uint8_t>(high ? w.value >> 8 : w.value);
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

    // xchg swaps the tracked values whole, scale included: the
    // `shl ax, 1 / xchg ax, bx / jmp cs:[bx+table]` idiom depends on it
    if (insn.id == X86_INS_XCHG && x.op_count == 2 &&
        x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG &&
        reg_index(x.operands[0].reg) >= 0 && reg_index(x.operands[1].reg) >= 0) {
        const int a = reg_index(x.operands[0].reg);
        const int c = reg_index(x.operands[1].reg);
        // src stays the register the value was derived from, so a
        // range check on it still matches after the swap
        std::swap(v.r[a], v.r[c]);
        return;
    }

    auto set = [&](int i, uint16_t value, int src = -1, uint16_t scale = 1, uint16_t add = 0)
    {
        v.r[i] = Value { true, value, src, scale, add, false, std::nullopt, -1, {} };
    };

    // reg = factor * reg, whatever reg held. Any addend from before
    // the scaling (`sub ax, 'c'` then `shl ax, 1`) is an index bias
    // the table displacement already compensates, so it is dropped;
    // addends after scaling accumulate through offset() below.
    auto scale = [&](int i, uint16_t factor)
    {
        Value old = v.r[i];
        v.r[i] = Value { old.known, static_cast<uint16_t>(old.value * factor),
                         old.src < 0 ? i : old.src, static_cast<uint16_t>(old.scale * factor),
                         0, false, std::nullopt, -1, {} };
    };

    auto offset = [&](int i, uint16_t delta)
    {
        Value old = v.r[i];
        v.r[i] = Value { old.known, static_cast<uint16_t>(old.value + delta), old.src, old.scale,
                         static_cast<uint16_t>(old.add + delta), false, std::nullopt, -1, {} };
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
                v.r[d].set_at = addr;
                v.r[d].set_op = 1;
                v.r[d].set_mnemonic = insn.mnemonic;
            }
            else if (s >= 0) {
                v.r[d] = v.r[s];

                if (v.r[d].src < 0)
                    v.r[d].src = s;
            }
            else if (x.operands[1].type == X86_OP_REG && x.operands[1].reg == X86_REG_CS)
                v.r[d] = Value { true, cs, -1, 1, 0, true, std::nullopt, -1, {} };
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
                x.operands[1].mem.index == X86_REG_INVALID) {
                set(d, static_cast<uint16_t>(x.operands[1].mem.disp));
                v.r[d].set_at = addr;
                v.r[d].set_op = 1;
                v.r[d].set_mnemonic = insn.mnemonic;
            } else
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
                offset(d, static_cast<uint16_t>(-imm));
                return;
            }
            break;
        case X86_INS_SHL:
        case X86_INS_SAL:
            if (imm_value(x.operands[1], imm) && imm <= 4) {
                scale(d, static_cast<uint16_t>(1 << imm));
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
                seg = Value { true, cs, -1, 1, 0, true, std::nullopt, -1, {} };
            else
                seg = Value();

            return;
        }

        if (d >= 0 && (src == X86_REG_DS || src == X86_REG_ES || src == X86_REG_CS)) {
            const Value& seg = src == X86_REG_DS ? v.ds : src == X86_REG_ES ? v.es : Value();

            v.r[d] = src == X86_REG_CS ? Value { true, cs, -1, 1, 0, true, std::nullopt, -1, {} } : seg;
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
    std::array<cs_x86_op, 8> operands{};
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

        uint64_t to = static_cast<uint64_t>(past[i].operands[0].imm); // in the same segment as the jump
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
    return Reader::le16(b.data.data() + file);
}

// The instructions just before `addr` in the same segment, nearest
// last, decoded again. The block tracking in annotate() forgets
// everything at a label, which is exactly where a dispatch branch
// sits; the idioms that set it up (linear search, repne scasb) are
// recognised from this instead.
std::vector<Past> backward(const Binary& b, csh handle, const Analyzer::Result& r,
                           uint64_t addr, size_t max_insns)
{
    std::vector<Past> out;
    auto it = r.code.find(addr);
    if (it == r.code.begin() || it == r.code.end())
        return out;
    const Disasm::Disassembler::InsnPtr probe{cs_malloc(handle)};
    uint64_t expected = addr;
    while (it != r.code.begin() && out.size() < max_insns) {
        --it;
        if (it->first + it->second.size != expected)
            break;
        expected = it->first;
        if (!decode(b, handle, it->first, it->second.off, probe.get()))
            break;
        Past p{it->second.off, probe->id, probe->size, probe->detail->x86.op_count, {}};
        for (int i = 0; i < p.op_count && i < 8; ++i)
            p.operands[i] = probe->detail->x86.operands[i];
        out.push_back(p);
    }
    std::ranges::reverse(out);
    return out;
}

// The DGROUP segment value of an MZ program, from the startup: the
// relocated immediate loaded into DS (`mov dx, DGROUP / mov ds, dx`,
// the Microsoft `mov ss, di / push ss / pop ds`, or `mov ds, [word]`
// with the word relocated). NE/OMF have it in the header instead.
// With DS unknown at a reference, DGROUP is the assumption that makes
// near slots and dispatch tables readable; the code segment is not.
std::optional<uint16_t> establish_dgroup(const Binary& b, csh handle)
{
    if (const auto seg = b.data_seg())
        return seg;
    if (b.type != Bin_type::Exe)
        return std::nullopt;
    std::map<uint16_t, int> votes;
    std::array<std::optional<uint16_t>, 8> regs{};
    std::optional<uint16_t> ss;
    std::vector<std::optional<uint16_t>> stack;
    const Disasm::Disassembler::InsnPtr probe{cs_malloc(handle)};
    uint16_t off = b.entry_off;
    for (int n = 0; n < 128; ++n) {
        const auto at = b.to_file(b.entry_seg, off);
        if (!at || !decode(b, handle, *at, off, probe.get()))
            break;
        const cs_x86& x = probe->detail->x86;
        const uint64_t addr = *at;
        auto reloc_imm = [&]() -> std::optional<uint16_t> {
            if (x.op_count == 2 && x.operands[1].type == X86_OP_IMM &&
                b.reloc.contains(addr + probe->size - 2))
                return static_cast<uint16_t>(x.operands[1].imm);
            return std::nullopt;
        };
        if (probe->id == X86_INS_MOV && x.op_count == 2 &&
            x.operands[0].type == X86_OP_REG && reg_index(x.operands[0].reg) >= 0)
            regs[reg_index(x.operands[0].reg)] = reloc_imm();
        else if (probe->id == X86_INS_MOV && x.op_count == 2 &&
                 x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_DS &&
                 x.operands[1].type == X86_OP_REG && reg_index(x.operands[1].reg) >= 0) {
            if (const auto v = regs[reg_index(x.operands[1].reg)])
                ++votes[*v];
        } else if (probe->id == X86_INS_MOV && x.op_count == 2 &&
                   x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_SS &&
                   x.operands[1].type == X86_OP_REG && reg_index(x.operands[1].reg) >= 0)
            ss = regs[reg_index(x.operands[1].reg)];
        else if (probe->id == X86_INS_MOV && x.op_count == 2 &&
                 x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_DS &&
                 x.operands[1].type == X86_OP_MEM &&
                 x.operands[1].mem.base == X86_REG_INVALID &&
                 x.operands[1].mem.index == X86_REG_INVALID) {
            if (const auto w = b.to_file(b.entry_seg,
                                         static_cast<uint16_t>(x.operands[1].mem.disp));
                w && b.reloc.contains(*w) && *w + 2 <= b.fsize())
                ++votes[read16(b, *w)];
        } else if (probe->id == X86_INS_PUSH && x.op_count == 1 &&
                   x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_SS)
            stack.push_back(ss);
        else if (probe->id == X86_INS_POP && x.op_count == 1 &&
                 x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_DS) {
            if (!stack.empty() && stack.back())
                ++votes[*stack.back()];
            if (!stack.empty())
                stack.pop_back();
        }
        if (off + probe->size > 0xffff)
            break;
        off += probe->size;
    }
    // A zero vote is the load segment itself, not DGROUP: large-model
    // startups load DS with per-module segments and the vote lands on
    // a relocated zero. Seeding slots from segment 0 is garbage.
    votes.erase(0);
    if (votes.empty())
        return std::nullopt;
    return std::ranges::max_element(votes, {}, &decltype(votes)::value_type::second)->first;
}

// ---- Data cross-references ----

// Label names must be one token
std::string sanitize_name(std::string name)
{
    for (char& c : name)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '@' && c != '$')
            c = '_';
    return name;
}

void add_operand_label(Analyzer::Result& r, uint64_t insn, int operand, uint16_t value,
                       uint64_t target, const std::string& suffix = "")
{
    auto& labels = r.operand_labels[insn];
    for (const auto& l : labels)
        if (l.operand == operand && l.target == target && l.suffix == suffix)
            return;
    labels.push_back(Analyzer::Operand_label{operand, value, target, suffix});
}

// Record a reference to the data location at file offset `target`. A
// reference into the middle of a recognised string attaches to the string
// label instead, with the offset noted; the returned suffix lets an
// operand print `str_...+0x3`. Returns the labelled location and suffix.
std::pair<uint64_t, std::string> add_data_ref(Analyzer::Result& r, uint64_t target, uint16_t seg,
                                              uint16_t off, Analyzer::DataXRef xref,
                                              const std::string& name = "",
                                              bool is_string = false, size_t str_len = 0)
{
    std::string suffix;

    if (!is_string && !r.strings.empty()) {
        auto it = r.strings.upper_bound(target);
        if (it != r.strings.begin()) {
            --it;
            if (target > it->first && target < it->first + it->second.len) {
                suffix = std::format("+{:#x}", target - it->first);
                xref.istr += suffix;
                seg = it->second.seg;
                off = it->second.off;
                is_string = true;
                str_len = it->second.len;
                target = it->first;
            }
        }
    }

    auto [it, ok] = r.data.try_emplace(
        target, Analyzer::DataLabel{.value = target, .seg = seg, .off = off,
                                    .name = sanitize_name(name),
                                    .assumed = xref.assumed, .is_string = is_string,
                                    .str_len = str_len, .type_note = {}, .type_evidence = {}, .xref = {}, .user_name = {}});
    Analyzer::DataLabel& label = it->second;

    if (!ok) {
        // A reference with a known segment names the location better than
        // one that had to assume it
        if (label.assumed && !xref.assumed) {
            label.seg = seg;
            label.off = off;
            label.assumed = false;
        }
        if (label.name.empty() && !name.empty())
            label.name = sanitize_name(name);
        if (is_string && !label.is_string) {
            label.is_string = true;
            label.str_len = str_len;
        } else if (is_string && str_len > label.str_len) {
            label.str_len = str_len;
        }
    }

    for (const auto& x : label.xref)
        if (x.address == xref.address && x.istr == xref.istr && x.kind == xref.kind &&
            x.assumed == xref.assumed)
            return {target, suffix};

    label.xref.push_back(std::move(xref));
    return {target, suffix};
}

// Which segment a data reference is in, from its override and what the
// block tracking knows about DS/ES. Unknown DS is assumed, as for jump
// tables: the NE automatic data segment / OMF DGROUP when there is one,
// else the code segment. Unknown ES and stack references (SS, BP-based)
// cannot be placed and are not ok.
struct Seg_res {
    bool ok = false;
    uint16_t seg = 0;
    bool assumed = false;
};

Seg_res data_segment(const Binary& b, unsigned int override_reg, const Values& v, uint16_t cs,
                     bool bp_based)
{
    if (override_reg == X86_REG_CS)
        return {true, cs, false};
    if (override_reg == X86_REG_ES) {
        if (v.es.known)
            return {true, v.es.value, false};
        // In a .COM ES starts out equal to CS; it may have been changed
        // since, so the segment is an assumption
        if (b.type == Bin_type::Com)
            return {true, 0, true};
        return {};
    }
    if (override_reg != X86_REG_DS && override_reg != X86_REG_INVALID)
        return {}; // SS/FS/GS: not tracked

    if (bp_based)
        return {}; // SS, which is not tracked
    if (b.type == Bin_type::Com)
        return {true, 0, false}; // DS = CS in a .COM
    if (v.ds.known)
        return {true, v.ds.value, false};
    if (const auto data_seg = b.data_seg())
        return {true, *data_seg, true};
    return {true, cs, true};
}

// Follow an indirect branch through a jump table. Returns the entries added.
uint16_t read16(const Binary& b, uint64_t file);

size_t follow_table(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work,
                    const cs_insn& insn, uint64_t addr, const Values& v, const std::vector<Past>& past,
                    Analyzer::Insn& in, std::optional<uint16_t> try_seg = std::nullopt,
                    const Annot::Resolved *annot = nullptr)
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
    const char *assumed = "";

    if (m.segment == X86_REG_CS) {
        seg = in.seg;
    } else if (m.segment == X86_REG_DS || m.segment == X86_REG_INVALID) {
        if (m.base == X86_REG_BP || m.index == X86_REG_BP)
            return 0; // SS, which is not tracked

        if (b.type == Bin_type::Com)
            seg = 0; // DS = CS in a .COM
        else if (v.ds.known)
            seg = v.ds.value;
        else if (const auto data_seg = b.data_seg()) {
            // DS is the automatic data segment (NE) or DGROUP (OMF)
            // unless the code changed it
            seg = *data_seg;
            assumed = b.ne ? " (DS unknown, table assumed in the automatic data segment)"
                           : " (DS unknown, table assumed in DGROUP)";
        } else if (try_seg) {
            // DGROUP established from the startup: dispatch tables live
            // there, and the entries validate the assumption
            seg = *try_seg;
            assumed = " (DS unknown, table assumed in DGROUP)";
        } else {
            // DS is not known. Tables in the code segment are common enough
            // to be worth trying, and the note says it is an assumption.
            seg = in.seg;
            assumed = " (DS unknown, table assumed in the code segment)";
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

    const auto at = b.to_file(seg, static_cast<uint16_t>(table + idx.add));

    if (!at)
        return 0;

    const uint64_t file = *at;

    size_t count = table_size(past, scaled, idx.src);
    bool checked = count != 0;

    if (count == 0) {
        // The bound may sit before the label the branch is at, where
        // the block tracking forgot it: a cmp/jae range check, or the
        // printf dispatch shape `mov cx, N / repne scasb` whose count
        // becomes the index
        const std::vector<Past> before = backward(b, handle, r, addr, 24);
        count = table_size(before, scaled, idx.src);
        for (size_t i = 0; count == 0 && i < before.size(); ++i) {
            if (before[i].id != X86_INS_SCASB)
                continue;
            for (size_t j = i; j-- > 0 && i - j <= 4;) {
                uint16_t n;
                if (before[j].id == X86_INS_MOV && before[j].op_count == 2 &&
                    before[j].operands[0].type == X86_OP_REG &&
                    before[j].operands[0].reg == X86_REG_CX &&
                    imm_value(before[j].operands[1], n) && n >= 1 && n <= 1024)
                    count = n;
            }
        }
        checked = count != 0;
    }

    if (count == 0)
        count = 64; // no range check: read on while the entries look like code

    std::vector<std::pair<Loc, uint64_t>> targets;

    for (size_t i = 0; i < count; ++i) {
        uint64_t at = file + i * entry;
        Loc target;

        if (at + entry > b.fsize())
            break;

        // An entry the user marked as data seeds nothing, even
        // when the rest of the table is not marked
        if (annot && annot->touches_data(at, entry))
            continue;

        if (entry == 2) {
            target = Loc { in.seg, read16(b, at) };
        } else {
            if (b.type != Bin_type::Exe)
                return 0;

            target = Loc { read16(b, at + 2), read16(b, at) };
        }

        const auto to = b.to_file(target.seg, target.off);

        if (!to)
            break;

        // Without a range check the table is read until an entry stops
        // looking like code: the bytes after it are usually data.
        if (!checked && r.code.count(*to))
            break;

        targets.emplace_back(target, *to);
    }

    if (targets.empty() || (!checked && targets.size() < 2))
        return 0;

    in.note = std::format("; jump table at {}, {} entries{}{}", b.addr_str(seg, static_cast<uint16_t>(table + idx.add)),
                          targets.size(), checked ? "" : " (no range check, guessed)", assumed);

    // The table itself is data this instruction refers to
    add_data_ref(r, file, seg, static_cast<uint16_t>(table + idx.add),
                 Analyzer::DataXRef{addr, in.seg, in.off,
                                    std::string(cs_insn_name(handle, insn.id)) +
                                        (checked ? "" : " guessed"),
                                    Analyzer::Data_ref::Table, assumed[0] != '\0'});
    if ((static_cast<uint32_t>(m.disp) & 0xffff) == ((table + idx.add) & 0xffff))
        add_operand_label(r, addr, 0, static_cast<uint16_t>(m.disp), file);

    Analyzer::Address_type type = (insn.id == X86_INS_CALL || insn.id == X86_INS_LCALL)
                                ? Analyzer::Address_type::Call : Analyzer::Address_type::Jump;

    for (auto& [target, to] : targets) {
        add_label(r, handle, insn, addr, in.seg, target, to, type);
        work.push_back(target);
    }

    r.tables += 1;
    r.table_entries += targets.size();

    // A near table's certainty (slot written or not) is graded once the
    // data references are known; see grade_near()
    if (entry == 2)
        r.near_res.push_back(Analyzer::Near_resolution{addr, file, targets.size() * 2,
                                                       assumed[0] != '\0'});

    return targets.size();
}

// A far branch or call through a pointer in the data: `lcall [ptr]`, or
// `call dword ptr [bx]` with bx known. The segment word is relocated, which
// is what makes the pointer recognisable.
bool follow_far(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work,
                const cs_insn& insn, uint64_t addr, const Values& v, Analyzer::Insn& in,
                const Annot::Resolved *annot = nullptr)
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
    bool assumed = false;

    if (m.segment == X86_REG_CS)
        seg = in.seg;
    else if (m.segment == X86_REG_ES && v.es.known)
        seg = v.es.value;
    else if ((m.segment == X86_REG_DS || m.segment == X86_REG_INVALID) && v.ds.known)
        seg = v.ds.value;
    else if ((m.segment == X86_REG_DS || m.segment == X86_REG_INVALID) && b.data_seg()) {
        seg = *b.data_seg(); // DS unless changed
        assumed = true;
    } else
        return false;

    const auto at = b.to_file(seg, static_cast<uint16_t>(off));

    if (!at || *at + 4 > b.fsize() || (annot && annot->touches_data(*at, 4)))
        return false; // a pointer the user marked as data seeds nothing

    const uint64_t file = *at;

    // A far pointer to an imported NE function or an unresolved OMF
    // external: name it, do not follow it
    if (const std::string *name = b.import_name(file)) {
        in.note = import_note(b, *name);
        return true;
    }

    if (!b.reloc.contains(file + 2)) // the segment word must be relocated
        return false;

    const Loc target{read16(b, file + 2), read16(b, file)};
    const auto to = b.to_file(target.seg, target.off);

    if (!to)
        return false;

    in.note = std::format("; far pointer at {} -> {}", b.addr_str(seg, static_cast<uint16_t>(off)),
                          b.addr_str(target.seg, target.off));

    // The pointer itself is data this instruction refers to
    add_data_ref(r, file, seg, static_cast<uint16_t>(off),
                 Analyzer::DataXRef{addr, in.seg, in.off, cs_insn_name(handle, insn.id),
                                    Analyzer::Data_ref::Pointer, assumed});
    if (base < 0 && index < 0)
        add_operand_label(r, addr, 0, static_cast<uint16_t>(m.disp), file);

    add_label(r, handle, insn, addr, in.seg, target, *to,
              insn.id == X86_INS_LCALL ? Analyzer::Address_type::Call : Analyzer::Address_type::Jump);
    work.push_back(target);

    return true;
}


// The linear-search dispatch idiom: a key table is scanned with
// `mov bx, keys / mov cx, N / loop: cmp cs:[bx], ax / je hit /
// add bx, 2 / loop`, and the hit jumps through the parallel target
// table right after the keys: `jmp cs:[bx + 2*N]`. The register's
// value at the branch is one of N known slots, so every target is
// static. Recognised from the instructions before the branch, since
// the block tracking forgets the setup at the loop label.
bool follow_linear(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work,
                   const cs_insn& insn, uint64_t addr, const Values& v, Analyzer::Insn& in,
                   const std::vector<uint8_t>& owned, std::optional<uint16_t> dgroup,
                   const Annot::Resolved *annot = nullptr)
{
    const cs_x86& x = insn.detail->x86;
    if ((insn.id != X86_INS_JMP && insn.id != X86_INS_CALL) || x.op_count != 1 ||
        x.operands[0].type != X86_OP_MEM || x.operands[0].size != 2)
        return false;
    const x86_op_mem& m = x.operands[0].mem;
    const int base = reg_index(m.base);
    if (base < 0 || reg_index(m.index) >= 0 || m.disp < 0 || m.disp > 0x1000)
        return false;

    uint16_t seg;
    bool assumed = false;
    if (m.segment == X86_REG_CS)
        seg = in.seg;
    else if (m.segment == X86_REG_DS || m.segment == X86_REG_INVALID) {
        if (b.type == Bin_type::Com)
            seg = 0;
        else if (v.ds.known)
            seg = v.ds.value;
        else if (dgroup) {
            seg = *dgroup;
            assumed = true;
        } else
            return false;
    } else
        return false;

    std::optional<uint16_t> table_base;
    uint16_t step = 0;
    size_t count = 0;
    bool looped = false;
    for (const Past& p : backward(b, handle, r, addr, 16)) {
        uint16_t imm;
        if (p.id == X86_INS_MOV && p.op_count == 2 && p.operands[0].type == X86_OP_REG &&
            reg_index(p.operands[0].reg) == base && imm_value(p.operands[1], imm))
            table_base = imm;
        else if (p.id == X86_INS_MOV && p.op_count == 2 &&
                 p.operands[0].type == X86_OP_REG && p.operands[0].reg == X86_REG_CX &&
                 imm_value(p.operands[1], imm) && imm >= 1 && imm <= 1024)
            count = imm;
        else if (p.id == X86_INS_ADD && p.op_count == 2 &&
                 p.operands[0].type == X86_OP_REG && reg_index(p.operands[0].reg) == base &&
                 imm_value(p.operands[1], imm) && (imm == 2 || imm == 4))
            step = imm;
        else if (p.id == X86_INS_LOOP || p.id == X86_INS_LOOPE || p.id == X86_INS_LOOPNE)
            looped = true;
    }
    if (!table_base || !step || !count || !looped)
        return false;

    std::vector<std::pair<Loc, uint64_t>> targets;
    uint64_t first_slot = 0;
    for (size_t i = 0; i < count; ++i) {
        const uint16_t slot_off = static_cast<uint16_t>(*table_base + m.disp + i * step);
        const auto slot = b.to_file(seg, slot_off);
        if (!slot || *slot + 2 > b.fsize() || *slot < b.image ||
            (annot && annot->touches_data(*slot, 2)))
            return false; // a table the user marked as data seeds nothing
        if (i == 0)
            first_slot = *slot;
        const Loc target{in.seg, read16(b, *slot)};
        const auto to = b.to_file(target.seg, target.off);
        if (!to || *to < b.image || target.off == 0 ||
            (owned[*to] && !r.code.contains(*to)) || r.data.contains(*to) ||
            r.strings.contains(*to))
            return false;
        if (!r.code.contains(*to)) {
            const Disasm::Disassembler::InsnPtr probe{cs_malloc(handle)};
            const bool ok = decode(b, handle, *to, target.off, probe.get());
            if (!ok)
                return false;
        }
        targets.emplace_back(target, *to);
    }
    if (targets.size() < 2)
        return false;

    in.note = std::format("; linear-search table at {}, {} entries",
                          b.addr_str(seg, static_cast<uint16_t>(*table_base + m.disp)),
                          targets.size());
    add_data_ref(r, first_slot, seg, static_cast<uint16_t>(*table_base + m.disp),
                 Analyzer::DataXRef{addr, in.seg, in.off, cs_insn_name(handle, insn.id),
                                    Analyzer::Data_ref::Table, assumed});
    r.near_res.push_back(Analyzer::Near_resolution{addr, first_slot, targets.size() * 2,
                                                   assumed});
    for (auto& [target, to] : targets) {
        add_label(r, handle, insn, addr, in.seg, target, to,
                  insn.id == X86_INS_CALL ? Analyzer::Address_type::Call
                                          : Analyzer::Address_type::Jump);
        work.push_back(target);
    }
    r.tables += 1;
    r.table_entries += targets.size();
    return true;
}

// A near branch or call through a pointer whose static contents are
// known: `call word ptr [addr]`, `call [bx+2]` with bx holding a known
// table address (the vtable shape), `call [bx+si]` with both known, or
// `call reg` with a known value. The word in the slot is the target
// offset in the current segment (DCC thesis 4.1.3). It is followed only
// when it lands on plausible code: a zero slot, a target in known data
// or in the middle of a decoded instruction, or bytes that do not
// decode are reported and not seeded. Whether the slot is ever written
// (certain vs probable) is graded later, in grade_near().
bool follow_near(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work,
                 const cs_insn& insn, uint64_t addr, const Values& v, Analyzer::Insn& in,
                 const std::vector<uint8_t>& owned, std::optional<uint16_t> dgroup,
                 const Annot::Resolved *annot = nullptr)
{
    const cs_x86& x = insn.detail->x86;
    const bool is_call = insn.id == X86_INS_CALL;
    if (!is_call && insn.id != X86_INS_JMP)
        return false;
    if (x.op_count != 1)
        return false;

    uint16_t target_off;
    std::string via;
    std::optional<uint64_t> slot_file;
    uint16_t slot_seg = 0;
    uint16_t slot_off = 0;
    bool assumed = false;
    bool direct = false;

    if (x.operands[0].type == X86_OP_REG) {
        const int reg = reg_index(x.operands[0].reg);
        if (reg < 0 || !v.r[reg].known || v.r[reg].segment)
            return false;
        target_off = v.r[reg].value;
        via = std::format("register {}", cs_reg_name(handle, x.operands[0].reg));
    } else if (x.operands[0].type == X86_OP_MEM && x.operands[0].size == 2) {
        const x86_op_mem& m = x.operands[0].mem;
        const int base = reg_index(m.base);
        const int index = reg_index(m.index);
        if (m.base == X86_REG_SP || m.index == X86_REG_SP)
            return false; // stack slot: contents are runtime state
        uint32_t off = static_cast<uint32_t>(m.disp) & 0xffff;
        for (const int reg : {base, index}) {
            if (reg < 0)
                continue;
            // An unknown or scaled register is a table index, which
            // follow_table() already had its chance at
            if (!v.r[reg].known || v.r[reg].segment)
                return false;
            off = (off + v.r[reg].value) & 0xffff;
        }
        direct = base < 0 && index < 0;
        const bool bp_based = m.base == X86_REG_BP || m.index == X86_REG_BP;
        Seg_res sr = data_segment(b, m.segment, v, in.seg, bp_based);
        // An ss: slot with no BP/SP involved is a DGROUP variable in
        // the small model (SS = DGROUP), not stack state
        if (!sr.ok && m.segment == X86_REG_SS && dgroup && !bp_based)
            sr = Seg_res{true, *dgroup, true};
        if (!sr.ok)
            return false;
        // DS unknown: DGROUP established from the startup is where the
        // slot lives, not the code segment data_segment() assumed
        if (sr.assumed && dgroup && !b.data_seg() &&
            (m.segment == X86_REG_DS || m.segment == X86_REG_INVALID))
            sr.seg = *dgroup;
        slot_seg = sr.seg;
        slot_off = static_cast<uint16_t>(off);
        assumed = sr.assumed;
        const auto at = b.to_file(slot_seg, slot_off);
        if (!at || *at + 2 > b.fsize() || *at < b.image ||
            (annot && annot->touches_data(*at, 2)))
            return false; // a slot the user marked as data seeds nothing
        slot_file = *at;
        target_off = read16(b, *at);
        via = std::format("near pointer at {}", b.addr_str(slot_seg, slot_off));
    } else {
        return false;
    }

    const Loc target{in.seg, target_off};
    const auto to = b.to_file(target.seg, target.off);

    // Why the static target is not followed, if it is not. A rejection is
    // only reported when the slot itself is certainly placed: with an
    // assumed segment the word read may not be the pointer at all.
    const char *reject = nullptr;
    if (slot_file && target_off == 0)
        reject = "is zero";
    else if (!to || *to < b.image)
        reject = "points outside the image";
    else if (owned[*to] && !r.code.contains(*to))
        reject = "points into the middle of an instruction";
    else if (r.data.contains(*to) || r.strings.contains(*to))
        reject = "points into data";
    else if (!r.code.contains(*to) && [&] {
                 // Printable text ending in a terminator is a string the
                 // DOS tracking has not seen, not a function prologue
                 size_t n = 0;
                 while (*to + n < b.fsize() && b.data[*to + n] >= 0x20 &&
                        b.data[*to + n] < 0x7f)
                     ++n;
                 return n >= 4 && *to + n < b.fsize() &&
                        (b.data[*to + n] == 0 || b.data[*to + n] == '$');
             }())
        reject = "points into text data";
    else if (!r.code.contains(*to) && *to + 4 <= b.fsize() &&
             read16(b, *to) == 0 && read16(b, *to + 2) == 0)
        reject = "points into zero-filled data";
    else if (assumed && !b.data_seg() && !dgroup && !r.code.contains(*to))
        // DS unknown and assumed to be the code segment: the word read
        // may be code bytes reinterpreted, not a pointer. Only a target
        // already known to be code is evidence enough. (NE autodata /
        // OMF DGROUP is where DS points unless changed: a slot there is
        // real data and needs no such guard.)
        reject = "rests on an assumed segment";
    else if (!r.code.contains(*to)) {
        const Disasm::Disassembler::InsnPtr probe{cs_malloc(handle)};
        const bool ok = decode(b, handle, *to, target_off, probe.get());
        if (!ok)
            reject = "does not decode as an instruction";
    }

    if (reject) {
        if (!assumed) {
            in.note = slot_file && target_off == 0
                ? std::format("; {} is zero, not followed", via)
                : std::format("; {} {} -> {}, not followed", via, reject,
                              b.addr_str(target.seg, target.off));
            ++r.near_rejected;
            return true;
        }
        return false;
    }

    in.note = std::format("; {} -> {}", via, b.addr_str(target.seg, target.off));

    if (slot_file) {
        add_data_ref(r, *slot_file, slot_seg, slot_off,
                     Analyzer::DataXRef{addr, in.seg, in.off, cs_insn_name(handle, insn.id),
                                        Analyzer::Data_ref::Pointer, assumed});
        if (direct)
            add_operand_label(r, addr, 0,
                              static_cast<uint16_t>(x.operands[0].mem.disp), *slot_file);
        r.near_res.push_back(Analyzer::Near_resolution{addr, *slot_file, 2, assumed});
    } else {
        // A register value tracked in the block: no slot to be written
        r.near_res.push_back(Analyzer::Near_resolution{addr, 0, 0, false});
    }

    add_label(r, handle, insn, addr, in.seg, target, *to,
              is_call ? Analyzer::Address_type::Call : Analyzer::Address_type::Jump);
    work.push_back(target);
    return true;
}

// Grade the near resolutions now that every data reference is known: a
// slot/table no analysed instruction writes is certain; a written one,
// or one whose segment had to be assumed, is probable. The grade goes
// on the instruction's note and into the -v counts.
void grade_near(Analyzer::Result& r)
{
    for (const Analyzer::Near_resolution& res : r.near_res) {
        bool probable = res.assumed;
        if (res.slot_size > 0) {
            // Writes to the slot, to a table entry, or overlapping the
            // slot from just before it
            const uint64_t from = res.slot > 3 ? res.slot - 3 : 0;
            for (auto it = r.data.lower_bound(from);
                 it != r.data.end() && it->first < res.slot + res.slot_size; ++it)
                for (const Analyzer::DataXRef& x : it->second.xref)
                    if (x.address != res.insn &&
                        (x.kind == Analyzer::Data_ref::Write ||
                         x.kind == Analyzer::Data_ref::ReadWrite))
                        probable = true;
        }
        auto in = r.code.find(res.insn);
        if (in != r.code.end())
            in->second.note += probable ? " (probable)" : " (certain)";
        ++(probable ? r.near_probable : r.near_certain);
    }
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

    const uint16_t off = v.r[2].value;
    const auto at = b.to_file(seg, off);

    if (!at)
        return false;

    const uint64_t file = *at;

    if (ah == 0x25) { // set interrupt vector: DS:DX is the handler, AL the vector
        if (al < 0)
            return false;

        auto [it, ok] = r.labels.try_emplace(
            file, Analyzer::Address{.value = file, .seg = seg, .off = off,
                                    .type = Analyzer::Address_type::Handler, .name = {}, .library = {}, .sig_candidates = {}, .inferred_proto = {}, .inferred_evidence = {}, .user_name = {}, .user_code = false});

        if (!ok && it->second.type != Analyzer::Address_type::Start &&
            it->second.type != Analyzer::Address_type::Call)
            it->second.type = Analyzer::Address_type::Handler;

        if (it->second.vector < 0)
            it->second.vector = al;

        it->second.xref.push_back(Analyzer::XRef{
            addr, in.seg, in.off, X86_INS_INT, std::format("set int {:#04x} vector", al)});

        in.note = std::format("; int {:#04x} handler at {}", al, b.addr_str(seg, off));

        // Label the operand that loaded DX with the handler's offset
        if (v.r[2].set_at && !v.r[2].segment)
            add_operand_label(r, *v.r[2].set_at, v.r[2].set_op, off, file);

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
    uint64_t limit = std::min<uint64_t>(b.fsize(), file + (0x10000 - off));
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

    add_data_ref(r, file, seg, off,
                 Analyzer::DataXRef{addr, in.seg, in.off, "int 21h",
                                    Analyzer::Data_ref::Address, false},
                 "", true, it->second.len);
    // Label the operand that loaded DX with the string's offset
    if (v.r[2].set_at && !v.r[2].segment)
        add_operand_label(r, *v.r[2].set_at, v.r[2].set_op, off, file);

    in.note = std::format("; {} at {}", what, b.addr_str(seg, off));
    return false;
}

// Recompute the value of AH at every `int` now that all the labels are known,
// and resolve indirect branches through jump tables. A label found after its
// instruction was decoded makes the registers unknown there: if that turns an
// exit into an ordinary call, the code after it must be explored.
bool annotate(const Binary& b, const Disasm::Disassembler& d, Analyzer::Result& r, std::deque<Loc>& work,
              const std::vector<uint8_t>& owned, std::optional<uint16_t> dgroup,
              const Annot::Resolved *annot = nullptr)
{
    const csh handle = d.handle;
    const auto insn = d.make_insn();

    Registers reg {};
    Values values;
    std::vector<Past> past;
    uint64_t expected = 0;
    bool falls = false;
    bool changed = false;
    size_t unresolved = 0;

    for (auto& [addr, in] : r.code) {
        // A dispatch branch often sits on a label, where the tracking
        // is reset; the fallthrough values that set it up are kept for
        // one retry below, graded probable since other paths join here
        Values fall_values;
        std::vector<Past> fall_past;
        const bool at_label = falls && addr == expected && r.labels.contains(addr);
        if (at_label) {
            fall_values = values;
            fall_past = past;
        }
        if (!falls || addr != expected || r.labels.contains(addr)) {
            reg.invalidate();
            values.clear();
            past.clear();
        }

        if (!decode(b, handle, addr, in.off, insn.get()))
            continue;

        reg.set_reg(*insn);
        track(values, *insn, addr, b, in.seg);

        const Flow f = get_flow(handle, insn.get());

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
            if (!get_target(b, *insn, in.seg)) {
                // A direct far call to an imported NE function: the far
                // pointer is the instruction operand, at addr + 1
                if (in.note.empty()) {
                    if (const std::string *name = b.import_name(addr + 1))
                        in.note = import_note(b, *name);
                }

                auto resolve = [&](const Values& vals, const std::vector<Past>& hist) {
                    return (dgroup && !vals.ds.known &&
                            follow_table(b, handle, r, work, *insn, addr, vals, hist, in, dgroup, annot) > 0) ||
                           follow_table(b, handle, r, work, *insn, addr, vals, hist, in, std::nullopt, annot) > 0 ||
                           follow_far(b, handle, r, work, *insn, addr, vals, in, annot) ||
                           follow_linear(b, handle, r, work, *insn, addr, vals, in, owned, dgroup, annot) ||
                           follow_near(b, handle, r, work, *insn, addr, vals, in, owned, dgroup, annot);
                };
                if (in.note.empty() && resolve(values, past))
                    changed = true;
                else if (in.note.empty() && at_label && resolve(fall_values, fall_past)) {
                    changed = true;
                    if (!r.near_res.empty() && r.near_res.back().insn == addr)
                        r.near_res.back().assumed = true; // fallthrough path only
                }

                if (in.note.empty())
                    ++unresolved;
            }
        }

        // An OMF fixup against an unresolved external anywhere in the
        // instruction (near call, mov ax, offset extern, ...): name it.
        if (in.note.empty()) {
            if (const std::string *name = omf_extern_in(b, addr, insn->size))
                in.note = import_note(b, *name);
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

        Past p{in.off, insn->id, insn->size, insn->detail->x86.op_count, {}};

        for (int i = 0; i < p.op_count && i < 8; ++i)
            p.operands[i] = insn->detail->x86.operands[i];

        past.push_back(p);

        if (past.size() > 16)
            past.erase(past.begin());

        falls = !(f.uncond || f.ret || in.exit);
        expected = addr + in.size;
    }

    r.unresolved = unresolved;

    return changed;
}

// Collect references to data locations, now that the code is final: direct
// memory operands, memory operands through a register whose value the block
// tracking knows, far pointers in the data whose target is not code, and
// OMF publics in data segments. Jump tables, far-pointer operands and DOS
// strings were recorded by annotate() as it resolved them. References whose
// segment cannot be known are assumed and marked, or skipped when even an
// assumption would be invention (unknown ES, stack). A reference landing
// inside a decoded instruction is not data and is dropped: with an assumed
// segment that is usually a wrong segment, not a variable in the code.
void collect_data_refs(const Binary& b, const Disasm::Disassembler& d, Analyzer::Result& r,
                       const std::vector<uint8_t>& owned)
{
    // Strings found through different DOS calls can overlap (a string and
    // a suffix of it): merge them into the earliest, longest one, and
    // point references and operand labels at it with a +offset suffix
    {
        std::map<uint64_t, Analyzer::Str> merged;
        for (const auto& [at, str] : r.strings) {
            if (!merged.empty()) {
                auto& [start, cur] = *merged.rbegin();
                if (at < start + cur.len) {
                    cur.len = std::max(cur.len, at + str.len - start);
                    continue;
                }
            }
            merged.emplace(at, str);
        }
        r.strings = std::move(merged);

        for (auto it = r.data.begin(); it != r.data.end();) {
            const auto sit = r.strings.upper_bound(it->first);
            bool inside = false;
            if (sit != r.strings.begin()) {
                auto prev = std::prev(sit);
                inside = it->first > prev->first &&
                         it->first < prev->first + prev->second.len;
                if (inside) {
                    for (auto& x : it->second.xref) {
                        x.istr += std::format("+{:#x}", it->first - prev->first);
                        auto& dest = r.data[prev->first];
                        dest.value = prev->first; // if just default-built
                        dest.is_string = true;
                        dest.str_len = prev->second.len;
                        if (dest.seg == 0 && dest.off == 0) {
                            dest.seg = prev->second.seg;
                            dest.off = prev->second.off;
                        }
                        bool dup = false;
                        for (const auto& y : dest.xref)
                            dup = dup || (y.address == x.address && y.istr == x.istr &&
                                          y.kind == x.kind && y.assumed == x.assumed);
                        if (!dup)
                            dest.xref.push_back(x);
                    }
                }
            }
            it = inside ? r.data.erase(it) : std::next(it);
        }

        for (auto& [addr, labels] : r.operand_labels)
            for (auto& l : labels) {
                const auto sit = r.strings.upper_bound(l.target);
                if (sit == r.strings.begin())
                    continue;
                auto prev = std::prev(sit);
                if (l.target > prev->first && l.target < prev->first + prev->second.len &&
                    l.suffix.empty()) {
                    l.suffix = std::format("+{:#x}", l.target - prev->first);
                    l.target = prev->first;
                }
            }
    }

    const csh handle = d.handle;
    const auto insn = d.make_insn();

    Values values;
    uint64_t expected = 0;
    bool falls = false;

    for (auto& [addr, in] : r.code) {
        if (!falls || addr != expected || r.labels.contains(addr))
            values.clear();

        if (!decode(b, handle, addr, in.off, insn.get())) {
            falls = false;
            continue;
        }

        const Values before = values; // segment state at the instruction
        track(values, *insn, addr, b, in.seg);
        const Flow f = get_flow(handle, insn.get());
        const cs_x86& x = insn->detail->x86;

        // A fixup inside the instruction (NE import, OMF external) means
        // its displacement/immediate is an addend, not an address
        bool fixup_inside = false;
        for (uint64_t i = addr + 1; i < addr + insn->size && !fixup_inside; ++i)
            fixup_inside = b.import_name(i) != nullptr;

        if (!fixup_inside) {
            for (int i = 0; i < x.op_count; ++i) {
                const cs_x86_op& op = x.operands[i];
                if (op.type != X86_OP_MEM)
                    continue;

                const x86_op_mem& m = op.mem;
                const int base = reg_index(m.base);
                const int index = reg_index(m.index);
                const bool direct = base < 0 && index < 0;
                uint32_t off = static_cast<uint32_t>(m.disp) & 0xffff;
                bool known = true;

                // [bx+0x1234] with bx unknown may be an array base or a
                // struct offset: only a known register places it
                for (const int reg : {base, index}) {
                    if (reg < 0)
                        continue;
                    if (!before.r[reg].known || before.r[reg].segment)
                        known = false;
                    else
                        off = (off + before.r[reg].value) & 0xffff;
                }
                if (!known || m.base == X86_REG_SP || m.index == X86_REG_SP)
                    continue;

                const bool bp_based = m.base == X86_REG_BP || m.index == X86_REG_BP;
                const Seg_res sr = data_segment(b, m.segment, before, in.seg, bp_based);
                if (!sr.ok)
                    continue;

                const auto at = b.to_file(sr.seg, static_cast<uint16_t>(off));
                if (!at || *at < b.image || owned[*at])
                    continue;

                Analyzer::Data_ref kind;
                if (insn->id == X86_INS_LEA)
                    kind = Analyzer::Data_ref::Address;
                else if (f.call || f.branch || insn->id == X86_INS_LDS ||
                         insn->id == X86_INS_LES)
                    kind = Analyzer::Data_ref::Pointer;
                else if ((op.access & CS_AC_READ) && (op.access & CS_AC_WRITE))
                    kind = Analyzer::Data_ref::ReadWrite;
                else if (op.access & CS_AC_WRITE)
                    kind = Analyzer::Data_ref::Write;
                else
                    kind = Analyzer::Data_ref::Read;

                const auto [target, suffix] = add_data_ref(
                    r, *at, sr.seg, static_cast<uint16_t>(off),
                    Analyzer::DataXRef{addr, in.seg, in.off, cs_insn_name(handle, insn->id),
                                       kind, sr.assumed});
                if (direct)
                    add_operand_label(r, addr, i, static_cast<uint16_t>(m.disp), target, suffix);

                // A base register loaded with an offset in this block
                // (`mov bx, table` / `mov ax, [bx+2]`) is an address
                // taken there: label that operand too. Only with a small
                // displacement, so an index register loaded with a count
                // (`mov bx, 2` / `mov ax, [bx+table]`) is not labelled.
                if (!direct && (m.disp & 0xffff) < 0x100) {
                    for (const int reg : {base, index}) {
                        if (reg < 0)
                            continue;
                        const Value& v = before.r[reg];
                        if (!v.set_at || v.segment)
                            continue;
                        const auto base_at = b.to_file(sr.seg, v.value);
                        if (!base_at || *base_at < b.image || owned[*base_at])
                            continue;
                        const auto [base_target, base_suffix] = add_data_ref(
                            r, *base_at, sr.seg, v.value,
                            Analyzer::DataXRef{*v.set_at, in.seg,
                                               static_cast<uint16_t>(in.off - (addr - *v.set_at)),
                                               v.set_mnemonic, Analyzer::Data_ref::Address,
                                               sr.assumed});
                        add_operand_label(r, *v.set_at, v.set_op, v.value, base_target,
                                          base_suffix);
                    }
                }
            }
        }

        if (insn->id == X86_INS_INT || f.call) {
            const Value ds = values.ds;
            const Value es = values.es;
            values.clear();
            if (insn->id == X86_INS_INT) {
                values.ds = ds;
                values.es = es;
            }
        }

        falls = !(f.uncond || f.ret || in.exit);
        expected = addr + in.size;
    }

    // Far pointers in the data whose target turned out not to be code are
    // references to data; code targets already carry a "far pointer" xref
    for (const uint64_t file : b.far_reloc) {
        if (file < b.image + 2)
            continue;
        const Loc target{read16(b, file), read16(b, file - 2)};
        const auto to = b.to_file(target.seg, target.off);
        if (!to || *to < b.image || owned[*to])
            continue;
        if (const auto label = r.labels.find(*to);
            label != r.labels.end() && label->second.visited)
            continue;

        uint16_t xseg = 0;
        uint16_t xoff = 0;
        if (b.segmented()) {
            uint64_t best = 0;
            for (const Binary::SegView& s : b.segment_views())
                if (file - 2 >= s.image_off && file - 2 < s.image_off + s.alloc &&
                    s.image_off >= best) {
                    best = s.image_off;
                    xseg = s.seg_value;
                    xoff = static_cast<uint16_t>(file - 2 - s.image_off);
                }
        } else {
            const uint32_t linear = b.to_linear(file - 2);
            xseg = static_cast<uint16_t>(linear >> 4);
            xoff = static_cast<uint16_t>(linear & 0xf);
        }
        add_data_ref(r, *to, target.seg, target.off,
                     Analyzer::DataXRef{file - 2, xseg, xoff, "far pointer",
                                        Analyzer::Data_ref::Pointer, false});
    }

    // OMF publics in data segments are definitions, labelled with their
    // name whether or not anything in the module refers to them
    if (b.omf) {
        for (const OmfPublic& p : b.omf->publics) {
            if (p.code || p.off > 0xffff)
                continue;
            const auto at = b.to_file(p.seg, static_cast<uint16_t>(p.off));
            if (!at || *at < b.image || owned[*at])
                continue;
            add_data_ref(r, *at, p.seg, static_cast<uint16_t>(p.off),
                         Analyzer::DataXRef{*at, p.seg, static_cast<uint16_t>(p.off),
                                            p.local ? "local public" : "public",
                                            Analyzer::Data_ref::Address, false},
                         p.name);
        }
    }

    // Drop anything that landed in code or before the load image (a table
    // or string recorded while the code was still growing, an assumed
    // segment that was wrong), then count what is left
    for (auto it = r.data.begin(); it != r.data.end();) {
        if (it->first < b.image || owned[it->first])
            it = r.data.erase(it);
        else
            ++it;
    }

    r.data_refs = 0;
    for (auto& [addr, label] : r.data) {
        std::ranges::sort(label.xref, {}, &Analyzer::DataXRef::address);
        r.data_refs += label.xref.size();
    }
    for (auto& [addr, labels] : r.operand_labels)
        std::ranges::sort(labels, {}, &Analyzer::Operand_label::operand);
}

} // namespace

std::optional<uint64_t> Analyzer::direct_target(csh handle, const Binary& b, const cs_insn& insn,
                                                uint16_t seg)
{
    const Flow f = get_flow(handle, &insn);

    if (!f.call && !f.branch)
        return std::nullopt;

    if (const auto target = get_target(b, insn, seg, false))
        return target->second;

    return std::nullopt;
}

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

Analyzer::Result Analyzer::analyze(const Binary& b, const Disasm::Disassembler& d,
                                   const std::vector<Binary::SeedEntry>& seeds,
                                   const Annot::Resolved *annot)
{
    Analyzer::Result r;

    if (annot) {
        r.forced_data = annot->data_ranges;
        r.annot_code = annot->code.size();
        r.annot_data = annot->data_ranges.size();
        r.annot_names = annot->name_count;
        r.annot_comments = annot->comment_count;
        r.annot_warnings = annot->warnings.size();
    }

    r.labels.emplace(b.entry, Analyzer::Address{.value = b.entry, .seg = b.entry_seg,
                                                .off = b.entry_off, .type = Analyzer::Address_type::Start, .name = {}, .library = {}, .sig_candidates = {}, .inferred_proto = {}, .inferred_evidence = {}, .user_name = {}, .user_code = false});
    r.segs.insert(b.entry_seg);

    // Bytes that belong to a decoded instruction. Not vector<bool>: its
    // bit-packed proxy is slow, and this is indexed for every byte.
    std::vector<uint8_t> owned(b.fsize(), false);
    std::deque<Loc> work{{b.entry_seg, b.entry_off}};

    // NE entry table entries (exported functions, window procedures, ...)
    // and OMF publics in code segments are entry points nothing in the
    // file necessarily calls.
    std::vector<Binary::SeedEntry> all_seeds = b.seed_entries();
    all_seeds.insert(all_seeds.end(), seeds.begin(), seeds.end());
    for (const Binary::SeedEntry& e : all_seeds) {
        const auto file = b.to_file(e.seg, e.off);
        if (!file)
            continue;
        if (annot && annot->is_data(*file)) {
            ++r.annot_blocked; // user data wins over every seed
            continue;
        }
        auto [it, ok] = r.labels.try_emplace(
            *file, Analyzer::Address{.value = *file, .seg = e.seg, .off = e.off,
                                     .type = Analyzer::Address_type::Call, .name = {}, .library = {}, .sig_candidates = {}, .inferred_proto = {}, .inferred_evidence = {}, .user_name = {}, .user_code = false});
        if (!e.name.empty() && it->second.name.empty()) {
            // Label names must be one token
            std::string name = e.name;
            for (char& c : name)
                if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '@' && c != '$')
                    c = '_';
            it->second.name = name;
        }
        it->second.xref.push_back(Analyzer::XRef{*file, e.seg, e.off, 0, e.xref});
        work.push_back(Loc{e.seg, e.off});
    }

    // User-forced code entries (`code` annotations): seeded as
    // functions, marked as such, explored like any other entry.
    if (annot)
        for (const Annot::Resolved::Seed& seed : annot->code) {
            auto [it, ok] = r.labels.try_emplace(
                seed.file,
                Analyzer::Address{.value = seed.file, .seg = seed.seg, .off = seed.off,
                                  .type = Analyzer::Address_type::Call, .name = {},
                                  .library = {}, .sig_candidates = {},
                                  .inferred_proto = {}, .inferred_evidence = {}, .user_name = {}, .user_code = false});
            if (it->second.type != Analyzer::Address_type::Start)
                it->second.type = Analyzer::Address_type::Call;
            it->second.user_code = true;
            it->second.xref.push_back(
                Analyzer::XRef{seed.file, seed.seg, seed.off, 0, "user annotation"});
            work.push_back(Loc{seed.seg, seed.off});
        }

    // A relocated word with a word before it is a far pointer in the data:
    // a function pointer table, a handler, a vtable. Follow it.
    for (uint64_t file : b.far_reloc) {
        if (file < b.image + 2 ||
            (annot && annot->touches_data(file - 2, 4)))
            continue; // a pointer the user marked as data seeds nothing

        const Loc target{read16(b, file), read16(b, file - 2)};
        const auto to = b.to_file(target.seg, target.off);

        if (!to || *to == b.entry || (annot && annot->is_data(*to)))
            continue;

        auto [it, ok] = r.labels.try_emplace(
            *to, Analyzer::Address{.value = *to, .seg = target.seg, .off = target.off,
                                   .type = Analyzer::Address_type::Call, .name = {}, .library = {}, .sig_candidates = {}, .inferred_proto = {}, .inferred_evidence = {}, .user_name = {}, .user_code = false});

        uint16_t xseg;
        uint16_t xoff;
        if (b.segmented()) {
            // The pointer sits in some segment; name it by that segment.
            // With group-extended ranges the containing segment is the
            // last one starting at or before the pointer.
            xseg = 0;
            xoff = 0;
            uint64_t best = 0;
            for (const Binary::SegView& s : b.segment_views())
                if (file - 2 >= s.image_off && file - 2 < s.image_off + s.alloc &&
                    s.image_off >= best) {
                    best = s.image_off;
                    xseg = s.seg_value;
                    xoff = static_cast<uint16_t>(file - 2 - s.image_off);
                }
        } else {
            const uint32_t linear = b.to_linear(file - 2);
            xseg = static_cast<uint16_t>(linear >> 4);
            xoff = static_cast<uint16_t>(linear & 0xf);
        }
        it->second.xref.push_back(Analyzer::XRef{file - 2, xseg, xoff, 0, "far pointer"});
        work.push_back(target);
        ++r.far_ptrs;
    }

    const std::optional<uint16_t> dgroup = establish_dgroup(b, d.handle);
    do {
        explore(b, d, r, owned, work, annot);
    } while (annotate(b, d, r, work, owned, dgroup, annot));

    // Branches and calls into forced data: reported, not followed.
    // (Seeds blocked above are already counted.)
    if (annot)
        for (const auto& [addr, label] : r.labels)
            if (!label.visited && annot->is_data(addr))
                for (const Analyzer::XRef& x : label.xref)
                    if (x.istr != "user annotation")
                        ++r.annot_blocked;

    for (auto& [addr, label] : r.labels) {
        label.visited = r.code.contains(addr);
        std::ranges::sort(label.xref, {}, &Analyzer::XRef::address);
    }

    collect_data_refs(b, d, r, owned);
    grade_near(r);

    return r;
}
