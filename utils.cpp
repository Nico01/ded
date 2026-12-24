#include <cctype>
#include <ranges>

#include "utils.h"

namespace {
std::function<void(std::string_view)> output_sink;

// The LineInfo collector (lineinfo.h): the vector being filled, the
// mark for the line currently being printed, and whether any of
// that line has been emitted yet.
std::vector<LineInfo> *line_collector = nullptr;
LineInfo current_line;
bool line_started = false;
} // namespace

void set_output_sink(std::function<void(std::string_view)> sink)
{
    output_sink = std::move(sink);
}

void set_line_collector(std::vector<LineInfo> *lines)
{
    line_collector = lines;
    current_line = {};
    line_started = false;
    if (lines)
        lines->clear();
}

void mark_line(LineInfo info)
{
    if (line_collector)
        current_line = info;
}

void feed_output_lines(std::string_view text)
{
    if (!line_collector)
        return;
    for (const char c : text) {
        if (c == '\n') {
            line_collector->push_back(current_line);
            current_line = {};
            line_started = false;
        } else {
            line_started = true;
        }
    }
}

void finish_line_collector()
{
    if (line_collector && line_started)
        line_collector->push_back(current_line);
    set_line_collector(nullptr);
}

void write_output(std::string_view text, bool error)
{
    // Only the listing is line-mapped; diagnostics (err) are not
    // part of it, wherever the sink sends them.
    if (!error && line_collector)
        feed_output_lines(text);
    if (output_sink)
        output_sink(text);
    else
        std::fwrite(text.data(), 1, text.size(), error ? stderr : stdout);
}

// Modified version of http://grapsus.net/blog/post/Hexadecimal-dump-in-C
void hexdump(const Binary& b, std::span<const uint8_t> data, uint16_t seg, uint32_t off,
             bool header, uint64_t file_off)
{
    if (header)
        out("\n; Data:\n");

    const size_t size = data.size();
    const size_t padded = size + (size % 16 ? 16 - size % 16 : 0);

    // One write per row: the row is built in a buffer instead of a
    // std::format and fwrite per byte. mark_line still precedes the
    // row, and the row's single newline registers one LineInfo.
    static constexpr char hex[] = "0123456789abcdef";
    std::string row;
    row.reserve(96);
    for (size_t i = 0; i < padded; i += 16) {
        const size_t n = std::min<size_t>(16, size - i);
        mark_line({file_off + i, LineInfo::Data});
        row.clear();
        row += ';';
        row += b.addr_str(seg, static_cast<uint16_t>(off + i));
        row += ": ";
        for (size_t j = 0; j < 16; ++j) {
            if (j < n) {
                row += hex[data[i + j] >> 4];
                row += hex[data[i + j] & 0xf];
                row += ' ';
            } else {
                row += "   ";
            }
        }
        row += "| ";
        for (size_t j = 0; j < n; ++j) {
            const uint8_t c = data[i + j];
            row += std::isprint(c) ? static_cast<char>(c) : '.';
        }
        row.append(16 - n, ' ');
        row += " |\n";
        write_output(row, false);
    }
}

void print_stats(const Binary& bin, const Analyzer::Result& r)
{
    const auto& labels = r.labels;

    err("\n\n; Statistics: Address list size {}\n\n", labels.size());

    size_t functions = 0, branches = 0, conditional = 0;

    auto xref = [&bin](const Analyzer::Address& l) {
        err(";\t \t ~ xref: {{\n;\t\t\t");

        for (const auto& x : l.xref)
            err("'{}, {}' ", bin.addr_str(x.seg, x.off), x.istr);

        err("\n;\t\t}}\n\n");
    };

    for (const auto& val : labels | std::views::values) {
        using enum Analyzer::Address_type;
        const std::string addr = bin.addr_str(val.seg, val.off);

        switch (val.type) {
        case Start:
            err(";\t {}: Start function (entry point )\n", addr);
            functions += val.visited; // forced data can block even the entry
            break;
        case Call:
            err(";\t {}: function                  \t(visited: {})\n", addr, val.visited);
            xref(val);
            functions += val.visited;
            break;
        case Handler:
            err(";\t {}: int {:#04x} handler         \t(visited: {})\n", addr, val.vector, val.visited);
            xref(val);
            break;
        case Jump:
            err(";\t {}: branch address            \t(visited: {})\n", addr, val.visited);
            xref(val);
            branches += val.visited;
            break;
        case JmpX:
            err(";\t {}: conditional branch address\t(visited: {})\n", addr, val.visited);
            xref(val);
            conditional += val.visited;
            break;
        default:
            break;
        }
    }

    err("\n; Reached: {} function - {} branch address - {} conditional branch address\n",
        functions, branches, conditional);

    size_t bytes = 0;

    for (const auto& in : r.code | std::views::values)
        bytes += in.size;

    err("; Code: {} instructions, {} bytes\n", r.code.size(), bytes);
    err("; Jump tables: {}, {} entries followed - far pointers in the data: {}\n",
        r.tables, r.table_entries, r.far_ptrs);
    if (!r.near_res.empty() || r.near_rejected)
        err("; Near indirect: {} resolved ({} certain, {} probable), {} not followed\n",
            r.near_res.size(), r.near_certain, r.near_probable, r.near_rejected);
    err("; Strings: {} - interrupt handlers installed: {}\n", r.strings.size(), r.handlers);
    err("; Data labels: {} - data references: {}\n", r.data.size(), r.data_refs);
    if (r.sig_used)
        err("; Library signatures: {} recognised, {} ambiguous\n",
            r.sig_recognised, r.sig_ambiguous);
    if (r.proto_used)
        err("; Prototypes: {} call sites annotated, {} arguments, {} strings "
            "labelled via stack, {} unresolved ({})\n",
            r.proto_calls, r.proto_args, r.proto_strings, r.proto_unresolved,
            r.proto_model);
    if (r.annot_code || r.annot_data || r.annot_names || r.annot_comments ||
        r.annot_warnings)
        err("; User annotations: {} code, {} data ranges, {} names, {} comments"
            " - {} branches/seeds into forced data not followed, {} warnings\n",
            r.annot_code, r.annot_data, r.annot_names, r.annot_comments,
            r.annot_blocked, r.annot_warnings);
    if (r.infer_used)
        err("; Type inference: {} variables typed, {} user functions with an "
            "inferred prototype, {} conflicting\n",
            r.infer_vars, r.infer_funcs, r.infer_conflicts);
    if (bin.ne)
        err("; NE: {} segments, {} entry table entries, {} imports from {} modules\n",
            bin.ne->segments.size(), bin.ne->entries.size(), bin.ne->imports.size(),
            bin.ne->modules.size());
    if (bin.omf)
        err("; OMF: {} module{}, {} segments, {} publics, {} unresolved externs, "
            "{} fixups\n",
            bin.omf->modules.size(), bin.omf->modules.size() == 1 ? "" : "s", bin.omf->segments.size(), bin.omf->publics.size(),
            bin.omf->externs.size(), bin.omf->fixup_count);
    err("; Not followed: {} indirect or out of file branches - {} paths into the middle of an instruction"
        " - {} paths into invalid opcodes\n\n", r.unresolved, r.overlaps, r.invalid);
}
