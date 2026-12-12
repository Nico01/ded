#include <algorithm>
#include <deque>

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
bool get_target(const Binary& b, const cs_insn& insn, uint16_t seg, Loc& target, uint64_t& file)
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

            r.code.emplace(addr, Analyzer::Insn { loc.seg, loc.off, insn->size, static_cast<uint8_t>(is_int ? ah : 0xff), exit });
            r.segs.insert(loc.seg);

            for (uint64_t i = addr; i < addr + insn->size; ++i)
                owned[i] = true;

            // DOS/BIOS services and subroutines can return anything in AX
            if (is_int || f.call)
                reg.invalidate();

            if (f.call || f.branch) {
                Loc target;
                uint64_t file;

                if (get_target(b, *insn, loc.seg, target, file)) {
                    Analyzer::Address_type type = f.call ? Analyzer::Address_type::Call
                                                : f.uncond ? Analyzer::Address_type::Jump
                                                : Analyzer::Address_type::JmpX;

                    add_label(r, handle, *insn, addr, loc.seg, target, file, type);
                    work.push_back(target);
                } else {
                    ++r.unresolved;
                }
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

// Recompute the value of AH at every `int` now that all the labels are known.
// A label found after its instruction was decoded makes AH unknown there: if
// that turns an exit into an ordinary call, the code after it must be explored.
bool annotate(const Binary& b, csh handle, Analyzer::Result& r, std::deque<Loc>& work)
{
    cs_insn *insn = cs_malloc(handle);

    Registers reg {};
    uint64_t expected = 0;
    bool falls = false;
    bool changed = false;

    for (auto& [addr, in] : r.code) {
        if (!falls || addr != expected || r.labels.count(addr))
            reg.invalidate();

        if (!decode(b, handle, addr, in.off, insn))
            continue;

        reg.set_reg(*insn);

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
        }

        if (insn->id == X86_INS_INT || f.call)
            reg.invalidate();

        falls = !(f.uncond || f.ret || in.exit);
        expected = addr + in.size;
    }

    cs_free(insn, 1);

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
