#include <algorithm>
#include <array>
#include <cctype>
#include <set>
#include <span>

#include "core.h"
#include "insnfmt.h"
#include "utils.h"

namespace {

// Installs the LineInfo collector for one listing print and
// detaches it afterwards, trailing partial line included. With no
// vector (the CLI) every mark is a no-op.
struct LineGuard {
    explicit LineGuard(std::vector<LineInfo> *lines) { set_line_collector(lines); }
    ~LineGuard() { finish_line_collector(); }
    LineGuard(const LineGuard&) = delete;
    LineGuard& operator=(const LineGuard&) = delete;
};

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

// A string the analysis recognised, printed as text instead of hex, with
// the references to it when it has a data label
void print_string(const Binary& b, const Analyzer::Result& r, uint64_t from,
                  const Analyzer::Str& str, uint64_t to)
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

    // A user rename is the definition name, as in operands; the
    // generated str_ name otherwise (a public name at the same
    // offset keeps the str_ line it has always had)
    const auto label = r.data.find(from);
    out("\n");
    mark_line({from, LineInfo::Definition});
    if (label != r.data.end() && !label->second.user_name.empty())
        out("; {}: \"{}\" (renamed by user annotation)",
            label->second.user_name, text);
    else
        out("; str_{}: \"{}\"", b.addr_str(str.seg, str.off), text);
    if (label != r.data.end()) {
        if (!label->second.type_note.empty())
            out(" : {}", label->second.type_note);
        print_data_xref(b, label->second);
    }
    out("\n");
}

// Print bytes [from, to) of the file as data. Data has no segment of its own:
// it is shown relative to the nearest code segment that can address it.
void dump_hex(const Binary& b, const std::set<uint16_t>& segs, uint64_t from, uint64_t to,
              bool header = true)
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
                    static_cast<uint32_t>(from - seg->image_off), header, from);
            header = false;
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

        hexdump(b, std::span{b.data}.subspan(from, size), static_cast<uint16_t>(base >> 4), off,
                header, from);
        header = false;

        from += size;
    }
}

bool in_forced_data(const Analyzer::Result& r, uint64_t at)
{
    for (const auto& [begin, end] : r.forced_data)
        if (at >= begin && at < end)
            return true;
    return false;
}

// Print a gap between instructions as data: recognised strings as text,
// referenced locations with their label and cross-references, the rest as
// hex. A string's label line is its text line, with the xrefs appended.
void dump_data(const Binary& b, const Analyzer::Result& r, uint64_t from, uint64_t to)
{
    bool header = true; // "; Data:" once per hex run, not once per label

    while (from < to) {
        // A user comment, and the start of a forced-data range, get
        // their own line where they fall in the gap
        if (const auto cit = r.user_comments.find(from);
            cit != r.user_comments.end()) {
            out("\n; user comment: {}\n", cit->second);
            header = true;
        }
        for (const auto& [begin, end] : r.forced_data)
            if (begin == from) {
                out("\n; user annotation: data ({} bytes)\n", end - begin);
                header = true;
            }

        const auto sit = r.strings.lower_bound(from);
        const auto dit = r.data.lower_bound(from);
        // A string inside forced data prints as the hex it was
        // marked as, not as text
        const bool have_string = sit != r.strings.end() && sit->first < to &&
                                 !in_forced_data(r, sit->first);
        const bool have_label = dit != r.data.end() && dit->first < to;

        uint64_t next = to;
        if (have_string)
            next = std::min(next, sit->first);
        if (have_label)
            next = std::min(next, dit->first);
        if (const auto cit = r.user_comments.upper_bound(from);
            cit != r.user_comments.end() && cit->first < to)
            next = std::min(next, cit->first);
        for (const auto& [begin, end] : r.forced_data)
            if (begin > from && begin < to)
                next = std::min(next, begin);

        if (next > from) {
            dump_hex(b, r.segs, from, next, header);
            header = false;
            from = next;
            continue;
        }

        // Next user comment / forced-data start inside this gap:
        // hex and string runs stop there so their line prints
        uint64_t boundary = to;
        if (const auto cit = r.user_comments.upper_bound(from);
            cit != r.user_comments.end())
            boundary = std::min(boundary, cit->first);
        // A user-named location inside a string gets its label
        // line there, splitting the string like a comment does,
        // instead of vanishing inside it
        if (const auto dit2 = r.data.upper_bound(from);
            dit2 != r.data.end() && !dit2->second.user_name.empty())
            boundary = std::min(boundary, dit2->first);
        for (const auto& [begin, end] : r.forced_data)
            if (begin > from)
                boundary = std::min(boundary, begin);

        if (have_string && sit->first == from) {
            const uint64_t end =
                std::min({to, boundary, sit->first + sit->second.len});
            print_string(b, r, sit->first, sit->second, end);
            header = true;
            from = end;
            continue;
        }

        // A data label: its line, then hex up to the next string or label
        print_data_label(b, dit->second);
        uint64_t end = to;
        if (const auto s = r.strings.upper_bound(from); s != r.strings.end())
            end = std::min(end, s->first);
        if (const auto l = r.data.upper_bound(from); l != r.data.end())
            end = std::min(end, l->first);
        end = std::min({end, to, boundary});
        dump_hex(b, r.segs, from, end, header);
        header = false;
        from = end;
    }
}

// Replace the number Capstone printed for an operand with a label name.
// The spellings differ by syntax (0x1234 intel/att, 1234h masm, plain
// decimal for small values); the token must stand alone, so the 2 in
// 0x12 is not a match for the value 2.
bool replace_value(std::string& text, uint16_t value, const std::string& name)
{
    const std::array<std::string, 4> candidates{
        std::format("{:#x}", value), std::format("{:x}h", value),
        std::format("0{:x}h", value), std::format("{}", value)};

    for (const std::string& cand : candidates) {
        size_t pos = 0;
        while ((pos = text.find(cand, pos)) != std::string::npos) {
            const bool before_ok = pos == 0 ||
                !(std::isalnum(static_cast<unsigned char>(text[pos - 1])) ||
                  text[pos - 1] == '_');
            const size_t after = pos + cand.size();
            const bool after_ok = after >= text.size() ||
                !(std::isalnum(static_cast<unsigned char>(text[after])) ||
                  text[after] == '_');
            if (before_ok && after_ok) {
                text.replace(pos, cand.size(), name);
                return true;
            }
            ++pos;
        }
    }
    return false;
}

// The operand text of an instruction with data labels substituted for the
// raw numbers, mirroring labels in branch operands. Operands are matched
// to the comma-separated parts of Capstone's text (reversed in AT&T
// syntax), so `cmp word ptr [0x1234], 0x1234` labels only the memory
// operand. Empty when nothing could be substituted.
std::string labelled_operands(const Binary& b, const Analyzer::Result& r, const cs_insn& insn,
                              const std::vector<Analyzer::Operand_label>& labels, bool att)
{
    // Split on top-level commas: [bx + si] and 0x1234(%bx,%si,2) keep theirs
    std::vector<std::string> parts;
    std::string part;
    int depth = 0;
    for (const char c : std::string_view(insn.op_str)) {
        if (c == '[' || c == '(')
            ++depth;
        else if (c == ']' || c == ')')
            --depth;
        if (c == ',' && depth == 0) {
            parts.push_back(part);
            part.clear();
        } else {
            part += c;
        }
    }
    parts.push_back(part);

    const int op_count = insn.detail->x86.op_count;
    if (static_cast<int>(parts.size()) != op_count)
        return {};

    bool changed = false;
    for (const Analyzer::Operand_label& l : labels) {
        std::string name;
        if (const auto it = r.data.find(l.target); it != r.data.end())
            name = data_label_name(b, it->second) + l.suffix;
        else if (const auto it = r.labels.find(l.target);
                 it != r.labels.end() && it->second.visited)
            name = label_name(b, it->second) + l.suffix;
        if (name.empty())
            continue;

        std::string& text = parts[att ? op_count - 1 - l.operand : l.operand];
        changed = replace_value(text, l.value, name) || changed;
    }

    if (!changed)
        return {};

    std::string joined;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i)
            joined += ',';
        joined += parts[i];
    }
    return joined;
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
void rt_print(const Binary& b, const Disasm::Disassembler& d, const Analyzer::Result& r,
              bool att_syntax, std::vector<LineInfo> *lines)
{
    const LineGuard guard(lines);
    const auto insn = d.make_insn();
    uint64_t pos = b.image; // first byte not printed yet

    for (const auto& [address, in] : r.code) {
        if (address > pos)
            dump_data(b, r, pos, address);

        if (const auto cit = r.user_comments.find(address);
            cit != r.user_comments.end())
            out("\n; user comment: {}\n", cit->second);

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
                // direct_target expects Intel operand order; in AT&T
                // syntax Capstone reverses the detail operands too
                std::optional<uint64_t> target;
                if (att_syntax) {
                    const auto intel = d.make_insn();
                    d.set_syntax(CS_OPT_SYNTAX_INTEL);
                    uint64_t a2 = in.off;
                    const uint8_t *c2 = &b.data[address];
                    size_t s2 = b.fsize() - address;
                    if (cs_disasm_iter(d.handle, &c2, &s2, &a2, intel.get()))
                        target = Analyzer::direct_target(d.handle, b, *intel, in.seg);
                    d.set_syntax(CS_OPT_SYNTAX_ATT);
                } else {
                    target = Analyzer::direct_target(d.handle, b, *insn, in.seg);
                }
                if (target) {
                // Only name a target an instruction actually starts at: one
                // landing inside another instruction has no label line in
                // the listing, and its raw address says so more honestly
                if (const auto label = r.labels.find(*target);
                    label != r.labels.end() && label->second.visited)
                    operand = label_name(b, label->second);
                }
            }

            // Operands referring to labelled data print the label
            if (operand.empty()) {
                if (const auto it = r.operand_labels.find(address); it != r.operand_labels.end())
                    operand = labelled_operands(b, r, *insn, it->second, att_syntax);
            }

            print_insn_r(*insn, b.addr_str(in.seg, in.off), address, in.ah, in.exit, in.note,
                         operand);
        }

        pos = address + in.size;
    }

    if (b.fsize() > pos)
        dump_data(b, r, pos, b.fsize());
}

void ls_disasm(const Binary& b, const Disasm::Disassembler& d,
               std::vector<LineInfo> *lines)
{
    const LineGuard guard(lines);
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
                                             static_cast<uint16_t>(file - s.image_off)),
                           file);
                file += insn->size;
            }
        }
        return;
    }

    mark_line({b.entry, LineInfo::Definition});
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

        print_insn(*insn, b.addr_str(static_cast<uint16_t>(seg), static_cast<uint16_t>(off)),
                   file);

        file += insn->size;
        off += insn->size;
    }
}
