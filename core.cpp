#include "core.h"
#include "utils.h"
#include "insnfmt.h"


static bool is_ah_or_ax(unsigned int r)
{
    return r == X86_REG_AH || r == X86_REG_AX || r == X86_REG_EAX;
}

// Return true if the instruction writes AH, explicitly or implicitly
static bool writes_ah(const cs_insn& insn)
{
    const cs_detail *d = insn.detail;

    for (int i = 0; i < d->regs_write_count; ++i)
        if (is_ah_or_ax(d->regs_write[i]))
            return true;

    for (int i = 0; i < d->x86.op_count; ++i) {
        const cs_x86_op& op = d->x86.operands[i];

        if (op.type == X86_OP_REG && (op.access & CS_AC_WRITE) && is_ah_or_ax(op.reg))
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
        if (writes_ah(insn))
            this->ah_known = false;

        return;
    }

    if (insn.detail->x86.op_count == 2) {
        if (insn.detail->x86.operands[0].type == X86_OP_REG && insn.detail->x86.operands[1].type == X86_OP_IMM) {
            uint16_t value = insn.detail->x86.operands[1].imm;

            switch (insn.detail->x86.operands[0].reg) {
            case X86_REG_AL:
                this->al = value;
                break;
            case X86_REG_AH:
                this->ah = value;
                this->ah_known = true;
                break;
            case X86_REG_AX:
                this->ax = value;
                this->ah_known = true;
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


// Print the result of the analysis: the instructions reached by the traversal
// as code, everything in between as data.
void rt_print(const Binary& b, Disasm::Disassembler& d, const Analyzer::Result& r)
{
    cs_insn *insn = cs_malloc(d.handle);

    uint64_t pos = r.start; // first byte not printed yet

    for (auto& [address, in] : r.code) {
        if (address > pos)
            hexdump(&b.data[pos], pos, address - pos);

        auto label = r.labels.find(address);

        if (label != r.labels.end())
            print_label(label->second);

        uint64_t addr = address;
        const uint8_t *code = &b.data[addr];
        size_t size = b.fsize - addr;

        if (cs_disasm_iter(d.handle, &code, &size, &addr, insn))
            print_insn_r(*insn, in.ah, in.exit);

        pos = address + in.size;
    }

    if (b.fsize > pos)
        hexdump(&b.data[pos], pos, b.fsize - pos);

    cs_free(insn, 1);
}

void ls_disasm(const Binary& b, Disasm::Disassembler& d)
{
    printf(".start:\n");


    uint64_t addr = b.entry;
    const uint8_t *code = &b.data.at(addr); // throws if addr is outside the file
    size_t size = b.fsize - addr;           // bytes left from addr, not the image size

    cs_insn *insn = cs_malloc(d.handle);

    while (cs_disasm_iter(d.handle, &code, &size, &addr, insn)) {
        print_insn(*insn);
    }

    cs_free(insn, 1);
}
