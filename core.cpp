#include "core.h"
#include "utils.h"
#include "insnfmt.h"

#include <algorithm>
#include <set>


static bool is_ah_or_ax(unsigned int r)
{
    return r == X86_REG_AH || r == X86_REG_AX || r == X86_REG_EAX;
}

static bool is_al_or_ax(unsigned int r)
{
    return r == X86_REG_AL || r == X86_REG_AX || r == X86_REG_EAX;
}

// Return true if the instruction writes the register, explicitly or implicitly
template <typename Pred>
static bool writes_reg(const cs_insn& insn, Pred pred)
{
    const cs_detail *d = insn.detail;

    for (int i = 0; i < d->regs_write_count; ++i)
        if (pred(d->regs_write[i]))
            return true;

    for (int i = 0; i < d->x86.op_count; ++i) {
        const cs_x86_op& op = d->x86.operands[i];

        if (op.type == X86_OP_REG && (op.access & CS_AC_WRITE) && pred(op.reg))
            return true;
    }

    return false;
}

void Registers::set_reg(const cs_insn& insn)
{
    const cs_x86& x = insn.detail->x86;

    // Only `mov reg, imm` gives a known value. `cmp ah, 0x4c` or `add ax, 1`
    // have the same operand layout but are not assignments: anything else
    // that writes AH just makes its value unknown.
    if (insn.id != X86_INS_MOV || x.op_count != 2 ||
        x.operands[0].type != X86_OP_REG || x.operands[1].type != X86_OP_IMM) {
        if (writes_reg(insn, is_ah_or_ax))
            this->ah_known = false;

        if (writes_reg(insn, is_al_or_ax))
            this->al_known = false;

        return;
    }

    if (insn.detail->x86.op_count == 2) {
        if (insn.detail->x86.operands[0].type == X86_OP_REG && insn.detail->x86.operands[1].type == X86_OP_IMM) {
            uint16_t value = insn.detail->x86.operands[1].imm;

            switch (insn.detail->x86.operands[0].reg) {
            case X86_REG_AL:
                this->al = value;
                this->al_known = true;
                break;
            case X86_REG_AH:
                this->ah = value;
                this->ah_known = true;
                break;
            case X86_REG_AX:
                this->ax = value;
                this->ah_known = true;
                this->al_known = true;
                break;
            case X86_REG_BL:
                this->bl = value;
                break;
            case X86_REG_BH:
                this->bh = value;
                break;
            case X86_REG_BX:
                this->bx = value;
                break;
            case X86_REG_CL:
                this->cl = value;
                break;
            case X86_REG_CH:
                this->ch = value;
                break;
            case X86_REG_CX:
                this->cx = value;
                break;
            case X86_REG_DL:
                this->dl = value;
                break;
            case X86_REG_DH:
                this->dh = value;
                break;
            case X86_REG_DX:
                this->dx = value;
                break;
            default:
                break;

            }
        }
    }
}


// A string the analysis recognised, printed as text instead of hex
static void print_string(const Binary& b, uint64_t from, const Analyzer::Str& str, uint64_t to)
{
    printf("\n; str_%s: \"", b.addr_str(str.seg, str.off).c_str());

    for (uint64_t i = from; i < to; ++i) {
        uint8_t c = b.data[i];

        switch (c) {
        case '\r': printf("\\r"); break;
        case '\n': printf("\\n"); break;
        case '\t': printf("\\t"); break;
        case '"': printf("\\\""); break;
        case '\\': printf("\\\\"); break;
        default:
            if (c >= 0x20 && c < 0x7f)
                putchar(c);
            else
                printf("\\x%02x", c);
        }
    }

    printf("\"\n");
}

// Print bytes [from, to) of the file as data. Data has no segment of its own:
// it is shown relative to the nearest code segment that can address it.
static void dump_hex(const Binary& b, const std::set<uint16_t>& segs, uint64_t from, uint64_t to)
{
    while (from < to) {
        uint32_t linear = b.to_linear(from);
        uint32_t base = linear & ~0xffffu;
        uint32_t best = 0x10000;

        // Segments wrap around at 1 MiB, like the addresses built from them
        for (uint16_t seg : segs) {
            uint32_t dist = (linear - seg * 16u) & 0xfffff;

            if (linear <= 0xfffff && dist < best) {
                best = dist;
                base = seg * 16u;
            }
        }

        uint32_t off = (linear - base) & 0xfffff;
        size_t size = std::min<uint64_t>(to - from, 0x10000 - off);

        hexdump(b, &b.data[from], base >> 4, off, size);

        from += size;
    }
}

static void dump_data(const Binary& b, const Analyzer::Result& r, uint64_t from, uint64_t to)
{
    while (from < to) {
        auto it = r.strings.lower_bound(from);

        if (it == r.strings.end() || it->first >= to) {
            dump_hex(b, r.segs, from, to);
            return;
        }

        if (it->first > from)
            dump_hex(b, r.segs, from, it->first);

        uint64_t end = std::min(to, it->first + it->second.len);
        print_string(b, it->first, it->second, end);
        from = end;
    }
}

// Print the result of the analysis: the instructions reached by the traversal
// as code, everything in between as data.
void rt_print(const Binary& b, Disasm::Disassembler& d, const Analyzer::Result& r)
{
    cs_insn *insn = cs_malloc(d.handle);

    uint64_t pos = b.image; // first byte not printed yet

    for (auto& [address, in] : r.code) {
        if (address > pos)
            dump_data(b, r, pos, address);

        auto label = r.labels.find(address);

        if (label != r.labels.end())
            print_label(b, label->second);

        uint64_t addr = in.off;
        const uint8_t *code = &b.data[address];
        size_t size = b.fsize - address;

        if (cs_disasm_iter(d.handle, &code, &size, &addr, insn))
            print_insn_r(*insn, b.addr_str(in.seg, in.off), in.ah, in.exit, in.note);

        pos = address + in.size;
    }

    if (b.fsize > pos)
        dump_data(b, r, pos, b.fsize);

    cs_free(insn, 1);
}

void ls_disasm(const Binary& b, Disasm::Disassembler& d)
{
    printf(".start:\n");

    uint64_t file = b.entry;
    uint32_t seg = b.entry_seg;
    uint32_t off = b.entry_off;

    cs_insn *insn = cs_malloc(d.handle);

    while (file < b.fsize) {
        // Past the end of the segment: go on in the next 64K
        if (off > 0xffff) {
            seg = (seg + 0x1000) & 0xffff;
            off -= 0x10000;
        }

        uint64_t addr = off;
        const uint8_t *code = &b.data[file];
        size_t size = std::min<size_t>(b.fsize - file, 0x10000 - off); // bytes left in the file and in the segment

        if (!cs_disasm_iter(d.handle, &code, &size, &addr, insn))
            break;

        print_insn(*insn, b.addr_str(seg, off));

        file += insn->size;
        off += insn->size;
    }

    cs_free(insn, 1);
}
