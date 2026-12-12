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

// Target of a direct branch or call. Return false if it is not known
// (indirect branch) or if it is outside the listing.
bool get_target(const Binary& b, const Analyzer::Result& r, const cs_insn& insn, uint64_t& target)
{
    const cs_x86& x = insn.detail->x86;
    uint64_t addr;

    if (insn.id == X86_INS_LCALL || insn.id == X86_INS_LJMP) { // TODO Experimental
        if (x.op_count != 2 || x.operands[0].type != X86_OP_IMM || x.operands[1].type != X86_OP_IMM)
            return false;

        uint64_t seg = x.operands[0].imm & 0xffff;
        uint64_t off = x.operands[1].imm & 0xffff;

        if (b.type == Bin_type::Exe)
            seg += b.get_paragraphs();

        addr = (seg << 4) + off;
    } else if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
        addr = x.operands[0].imm;
    } else {
        return false;
    }

    if (addr < r.start || addr >= b.fsize)
        return false;

    target = addr;
    return true;
}

void add_label(Analyzer::Result& r, csh handle, const cs_insn& insn, uint64_t target, Analyzer::Address_type type)
{
    auto [it, ok] = r.labels.try_emplace(target, Analyzer::Address(target, false, type));

    it->second.xref.push_back(Analyzer::XRef(insn.address, insn.id, cs_insn_name(handle, insn.id)));

    // An address reached by a call is a function, whatever else jumps to it
    if (!ok && type == Analyzer::Address_type::Call && it->second.type != Analyzer::Address_type::Start)
        it->second.type = Analyzer::Address_type::Call;
}

// Decode the single instruction at addr
bool decode(const Binary& b, csh handle, uint64_t addr, cs_insn *insn)
{
    const uint8_t *code = &b.data[addr];
    size_t size = b.fsize - addr;

    return cs_disasm_iter(handle, &code, &size, &addr, insn) && insn->id != 0; // id 0: SKIPDATA
}

// Follow the control flow from every address in the work list. Each
// instruction is decoded once: a path stops when it reaches one already seen.
void explore(const Binary& b, csh handle, Analyzer::Result& r, std::vector<bool>& owned, std::deque<uint64_t>& work)
{
    cs_insn *insn = cs_malloc(handle);

    while (!work.empty()) {
        uint64_t addr = work.front();
        work.pop_front();

        Registers reg {}; // nothing is known about AH at the start of a path

        while (addr < b.fsize) {
            if (r.code.count(addr))
                break;

            if (owned[addr]) {
                ++r.overlaps;
                break;
            }

            if (!decode(b, handle, addr, insn)) {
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

            r.code.emplace(addr, Analyzer::Insn { insn->size, static_cast<uint8_t>(is_int ? ah : 0xff), exit });

            for (uint64_t i = addr; i < addr + insn->size; ++i)
                owned[i] = true;

            // DOS/BIOS services and subroutines can return anything in AX
            if (is_int || f.call)
                reg.invalidate();

            if (f.call || f.branch) {
                uint64_t target;

                if (get_target(b, r, *insn, target)) {
                    Analyzer::Address_type type = f.call ? Analyzer::Address_type::Call
                                                : f.uncond ? Analyzer::Address_type::Jump
                                                : Analyzer::Address_type::JmpX;

                    add_label(r, handle, *insn, target, type);
                    work.push_back(target);
                } else {
                    ++r.unresolved;
                }
            }

            if (f.uncond || f.ret || exit)
                break;

            addr += insn->size;
        }
    }

    cs_free(insn, 1);
}

// Recompute the value of AH at every `int` now that all the labels are known.
// A label found after its instruction was decoded makes AH unknown there: if
// that turns an exit into an ordinary call, the code after it must be explored.
bool annotate(const Binary& b, csh handle, Analyzer::Result& r, std::deque<uint64_t>& work)
{
    cs_insn *insn = cs_malloc(handle);

    Registers reg {};
    uint64_t expected = 0;
    bool falls = false;
    bool changed = false;

    for (auto& [addr, in] : r.code) {
        if (!falls || addr != expected || r.labels.count(addr))
            reg.invalidate();

        if (!decode(b, handle, addr, insn))
            continue;

        reg.set_reg(*insn);

        Flow f = get_flow(handle, insn);

        if (insn->id == X86_INS_INT) {
            uint8_t ah = reg.ah_value();
            bool exit = Analyzer::is_exit(*insn, ah);

            if (in.exit && !exit) {
                work.push_back(addr + in.size);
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

    // The listing starts at the first byte of the load image
    if (b.type == Bin_type::Exe)
        r.start = static_cast<uint64_t>(b.get_paragraphs()) * 16;

    if (r.start > b.entry)
        r.start = b.entry;

    r.labels.emplace(b.entry, Analyzer::Address(b.entry, false, Analyzer::Address_type::Start));

    std::vector<bool> owned(b.fsize, false); // bytes that belong to a decoded instruction
    std::deque<uint64_t> work { b.entry };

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
