#include <algorithm>
#include <set>
#include <span>

#include "core.h"
#include "insnfmt.h"
#include "utils.h"

namespace {

// Return true if the instruction writes one of the registers, explicitly or
// implicitly (Capstone lists the implicit writes too).
template <typename Pred>
bool writes_reg(const cs_insn& insn, Pred pred)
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

bool is_ah_or_ax(unsigned int r) { return r == X86_REG_AH || r == X86_REG_AX || r == X86_REG_EAX; }
bool is_al_or_ax(unsigned int r) { return r == X86_REG_AL || r == X86_REG_AX || r == X86_REG_EAX; }

// A string the analysis recognised, printed as text instead of hex
void print_string(const Binary& b, uint64_t from, const Analyzer::Str& str, uint64_t to)
{
    std::string text;

    for (const uint8_t c : std::span{b.data}.subspan(from, to - from)) {
        switch (c) {
        case '\r': text += "\\r"; break;
        case '\n': text += "\\n"; break;
        case '\t': text += "\\t"; break;
        case '"': text += "\\\""; break;
        case '\\': text += "\\\\"; break;
        default:
            if (c >= 0x20 && c < 0x7f)
                text += static_cast<char>(c);
            else
                text += std::format("\\x{:02x}", c);
        }
    }

    out("\n; str_{}: \"{}\"\n", b.addr_str(str.seg, str.off), text);
}

// Print bytes [from, to) of the file as data. Data has no segment of its own:
// it is shown relative to the nearest code segment that can address it.
void dump_hex(const Binary& b, const std::set<uint16_t>& segs, uint64_t from, uint64_t to)
{
    if (b.segmented()) {
        // Data belongs to a segment; address it by segment number. The
        // containing segment is the last one starting at or before the
        // offset, which stays right when an OMF group's first segment
        // addressably spans the group.
        const std::vector<Binary::SegView> views = b.segment_views();
        while (from < to) {
            const Binary::SegView *seg = nullptr;
            for (const Binary::SegView& v : views)
                if (from >= v.image_off && from < v.image_off + v.alloc &&
                    (!seg || v.image_off >= seg->image_off))
                    seg = &v;
            if (!seg) { // cannot happen: the image is the segments
                ++from;
                continue;
            }
            const uint64_t end = std::min(to, seg->image_off + seg->alloc);
            hexdump(b, std::span{b.data}.subspan(from, end - from), seg->seg_value,
                    static_cast<uint32_t>(from - seg->image_off));
            from = end;
        }
        return;
    }

    while (from < to) {
        const uint32_t linear = b.to_linear(from);
        uint32_t base = linear & ~0xffffu;
        uint32_t best = 0x10000;

        // Segments wrap around at 1 MiB, like the addresses built from them
        for (const uint16_t seg : segs) {
            const uint32_t dist = (linear - seg * 16u) & 0xfffff;

            if (linear <= 0xfffff && dist < best) {
                best = dist;
                base = seg * 16u;
            }
        }

        const uint32_t off = (linear - base) & 0xfffff;
        const size_t size = std::min<uint64_t>(to - from, 0x10000 - off);

        hexdump(b, std::span{b.data}.subspan(from, size), static_cast<uint16_t>(base >> 4), off);

        from += size;
    }
}

void dump_data(const Binary& b, const Analyzer::Result& r, uint64_t from, uint64_t to)
{
    while (from < to) {
        const auto it = r.strings.lower_bound(from);

        if (it == r.strings.end() || it->first >= to) {
            dump_hex(b, r.segs, from, to);
            return;
        }

        if (it->first > from)
            dump_hex(b, r.segs, from, it->first);

        const uint64_t end = std::min(to, it->first + it->second.len);
        print_string(b, it->first, it->second, end);
        from = end;
    }
}

} // namespace

void Registers::set_reg(const cs_insn& insn)
{
    const cs_x86& x = insn.detail->x86;

    // Only `mov reg, imm` gives a known value. `cmp ah, 0x4c` or `add ax, 1`
    // have the same operand layout but are not assignments: anything else
    // that writes AH or AL just makes its value unknown.
    if (insn.id != X86_INS_MOV || x.op_count != 2 ||
        x.operands[0].type != X86_OP_REG || x.operands[1].type != X86_OP_IMM) {
        if (writes_reg(insn, is_ah_or_ax))
            ah.reset();

        if (writes_reg(insn, is_al_or_ax))
            al.reset();

        return;
    }

    const auto value = static_cast<uint16_t>(x.operands[1].imm);

    switch (x.operands[0].reg) {
    case X86_REG_AL:
        al = static_cast<uint8_t>(value);
        break;
    case X86_REG_AH:
        ah = static_cast<uint8_t>(value);
        break;
    case X86_REG_AX:
        al = static_cast<uint8_t>(value);
        ah = static_cast<uint8_t>(value >> 8);
        break;
    default:
        break;
    }
}

// Print the result of the analysis: the instructions reached by the traversal
// as code, everything in between as data.
void rt_print(const Binary& b, const Disasm::Disassembler& d, const Analyzer::Result& r)
{
    const auto insn = d.make_insn();
    uint64_t pos = b.image; // first byte not printed yet

    for (const auto& [address, in] : r.code) {
        if (address > pos)
            dump_data(b, r, pos, address);

        if (const auto label = r.labels.find(address); label != r.labels.end())
            print_label(b, label->second);

        uint64_t addr = in.off;
        const uint8_t *code = &b.data[address];
        size_t size = b.fsize() - address;

        if (cs_disasm_iter(d.handle, &code, &size, &addr, insn.get())) {
            std::string operand;

            // A call to an unresolved OMF external holds only the addend:
            // its apparent target is not a label, whatever sits there
            bool extern_fixup = false;
            if (b.omf)
                for (uint64_t i = address + 1; i < address + in.size; ++i)
                    extern_fixup = extern_fixup || b.import_name(i) != nullptr;

            if (!extern_fixup) {
                if (const auto target = Analyzer::direct_target(d.handle, b, *insn, in.seg)) {
                // Only name a target an instruction actually starts at: one
                // landing inside another instruction has no label line in
                // the listing, and its raw address says so more honestly
                if (const auto label = r.labels.find(*target);
                    label != r.labels.end() && label->second.visited)
                    operand = label_name(b, label->second);
                }
            }

            print_insn_r(*insn, b.addr_str(in.seg, in.off), in.ah, in.exit, in.note, operand);
        }

        pos = address + in.size;
    }

    if (b.fsize() > pos)
        dump_data(b, r, pos, b.fsize());
}

void ls_disasm(const Binary& b, const Disasm::Disassembler& d)
{
    const auto insn = d.make_insn();

    if (b.segmented()) {
        // Linear sweep, one code segment at a time
        for (const Binary::SegView& s : b.segment_views()) {
            if (!s.code)
                continue;
            if (s.name.empty())
                out("\n; segment {} ({} bytes)\n", s.number, s.file_len);
            else
                out("\n; segment {} {} ({} bytes)\n", s.number, s.name, s.file_len);
            uint64_t file = s.image_off;
            const uint64_t end = s.image_off + s.file_len;
            while (file < end) {
                uint64_t addr = file - s.image_off;
                const uint8_t *code = &b.data[file];
                size_t size = end - file;
                if (!cs_disasm_iter(d.handle, &code, &size, &addr, insn.get()))
                    break;
                print_insn(*insn, b.addr_str(s.seg_value,
                                             static_cast<uint16_t>(file - s.image_off)));
                file += insn->size;
            }
        }
        return;
    }

    out(".start:\n");

    uint64_t file = b.entry;
    uint32_t seg = b.entry_seg;
    uint32_t off = b.entry_off;

    while (file < b.fsize()) {
        // Past the end of the segment: go on in the next 64K
        if (off > 0xffff) {
            seg = (seg + 0x1000) & 0xffff;
            off -= 0x10000;
        }

        uint64_t addr = off;
        const uint8_t *code = &b.data[file];
        // bytes left in the file and in the segment
        size_t size = std::min<size_t>(b.fsize() - file, 0x10000 - off);

        if (!cs_disasm_iter(d.handle, &code, &size, &addr, insn.get()))
            break;

        print_insn(*insn, b.addr_str(static_cast<uint16_t>(seg), static_cast<uint16_t>(off)));

        file += insn->size;
        off += insn->size;
    }
}
