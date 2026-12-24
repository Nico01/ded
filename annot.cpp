#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <fstream>
#include <ranges>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

#include "analyzer.h"
#include "annot.h"

namespace Annot {
namespace {

[[noreturn]] void fail(const std::string& source, const std::string& what)
{
    throw std::runtime_error{std::format("{}: {}", source, what)};
}

std::string trim(const std::string& s)
{
    const size_t begin = s.find_first_not_of(" \t\r");
    if (begin == std::string::npos)
        return {};
    const size_t end = s.find_last_not_of(" \t\r");
    return s.substr(begin, end - begin + 1);
}

// One hex number, optionally 0x-prefixed, fitting in 16 bits
uint16_t parse_hex16(const std::string& text, const std::string& source,
                     const std::string& what)
{
    std::string digits = text;
    if (digits.starts_with("0x") || digits.starts_with("0X"))
        digits = digits.substr(2);
    uint32_t value = 0;
    const auto [ptr, ec] =
        std::from_chars(digits.data(), digits.data() + digits.size(), value, 16);
    if (digits.empty() || ec != std::errc{} || ptr != digits.data() + digits.size() ||
        value > 0xffff)
        fail(source, std::format("bad {} '{}'", what, text));
    return static_cast<uint16_t>(value);
}

uint32_t parse_length(const std::string& text, const std::string& source)
{
    const bool hex = text.starts_with("0x") || text.starts_with("0X");
    const std::string digits = hex ? text.substr(2) : text;
    uint32_t value = 0;
    const auto [ptr, ec] = std::from_chars(digits.data(),
                                           digits.data() + digits.size(), value,
                                           hex ? 16 : 10);
    if (digits.empty() || ec != std::errc{} || ptr != digits.data() + digits.size() ||
        value == 0)
        fail(source, std::format("bad data length '{}'", text));
    return value;
}

} // namespace

bool valid_name(const std::string& name)
{
    if (name.empty() || name.size() > 128)
        return false;
    const auto first_ok = [](char c) {
        return std::isalpha(static_cast<unsigned char>(c)) || c == '_' || c == '@' ||
               c == '$' || c == '.';
    };
    if (!first_ok(name[0]))
        return false;
    for (const char c : name)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '@' &&
            c != '$' && c != '.')
            return false;
    return true;
}

Entry parse_entry(Kind kind, const std::string& address, const std::string& text,
                  uint32_t length, const std::string& source)
{
    Entry entry;
    entry.kind = kind;
    entry.source = source;
    entry.length = length;

    const std::string addr = trim(address);
    if (const size_t colon = addr.find(':'); colon != std::string::npos) {
        entry.seg = parse_hex16(addr.substr(0, colon), source, "segment");
        entry.off = parse_hex16(addr.substr(colon + 1), source, "offset");
    } else {
        // A plain offset, as ded prints .COM addresses: 0x000295.
        // The 0x is required, so a bare number is never ambiguous
        // with a decimal length or a segment.
        if (!addr.starts_with("0x") && !addr.starts_with("0X"))
            fail(source, std::format("bad address '{}' (want segment:offset or "
                                     "0xoffset)",
                                     addr));
        entry.seg = 0;
        entry.off = parse_hex16(addr, source, "offset");
        entry.plain = true;
    }

    switch (kind) {
    case Kind::Code:
        break;
    case Kind::Data:
        if (length == 0)
            fail(source, "data length must be at least 1");
        break;
    case Kind::Name:
        entry.text = trim(text);
        if (!valid_name(entry.text))
            fail(source, std::format("bad name '{}' (want an identifier)", entry.text));
        break;
    case Kind::Comment:
        entry.text = trim(text);
        if (entry.text.empty())
            fail(source, "empty comment");
        break;
    }
    return entry;
}

void load_file(const std::string& path, Set& set)
{
    std::ifstream f{path};
    if (!f.is_open())
        throw std::runtime_error{std::format("Error {}: No such file or directory", path)};

    // Indexes over the entries already loaded (this file and any
    // --annot files before it), so loading stays linear however
    // many annotations there are. Segment aliases of one location
    // cannot be told apart here -- that needs the binary -- so
    // resolve() warns about those instead.
    struct NameAt {
        uint16_t seg;
        uint16_t off;
        std::string text;
        std::string source;
    };
    std::unordered_set<std::string> seen;
    std::unordered_map<std::string, NameAt> name_by_text;
    std::unordered_map<uint32_t, NameAt> name_by_addr;
    const auto entry_key = [](const Entry& e) {
        return std::format("{}:{}:{}:{}:{}", static_cast<int>(e.kind), e.seg, e.off,
                           e.length, e.text);
    };
    const auto index = [&](const Entry& e) {
        seen.insert(entry_key(e));
        if (e.kind == Kind::Name) {
            name_by_text.emplace(e.text, NameAt{e.seg, e.off, e.text, e.source});
            name_by_addr.emplace((uint32_t{e.seg} << 16) | e.off,
                                 NameAt{e.seg, e.off, e.text, e.source});
        }
    };
    for (const Entry& e : set.entries)
        index(e);

    std::string line;
    size_t lineno = 0;
    while (std::getline(f, line)) {
        ++lineno;
        if (lineno == 1 && line.starts_with("\xef\xbb\xbf"))
            line.erase(0, 3); // a BOM from a Windows editor
        const std::string source = std::format("{}:{}", path, lineno);
        const std::string stripped = trim(line);
        if (stripped.empty() || stripped.starts_with('#'))
            continue;

        // Tab-separated fields, like --sig/--proto. A comment may
        // contain tabs: everything after the address is the text.
        std::vector<std::string> fields;
        size_t at = 0;
        while (true) {
            const size_t tab = line.find('\t', at);
            fields.push_back(line.substr(at, tab == std::string::npos
                                                 ? std::string::npos
                                                 : tab - at));
            if (tab == std::string::npos)
                break;
            at = tab + 1;
        }
        for (std::string& field : fields)
            field = trim(field);

        const std::string& kind = fields[0];
        Entry entry;
        if (kind == "code") {
            if (fields.size() != 2)
                fail(source, "want: code<TAB>address");
            entry = parse_entry(Kind::Code, fields[1], {}, 1, source);
        } else if (kind == "data") {
            if (fields.size() < 2 || fields.size() > 3)
                fail(source, "want: data<TAB>address[<TAB>length]");
            const uint32_t length =
                fields.size() == 3 ? parse_length(fields[2], source) : 1;
            entry = parse_entry(Kind::Data, fields[1], {}, length, source);
        } else if (kind == "name") {
            if (fields.size() != 3)
                fail(source, "want: name<TAB>address<TAB>identifier");
            entry = parse_entry(Kind::Name, fields[1], fields[2], 1, source);
        } else if (kind == "comment") {
            if (fields.size() < 3)
                fail(source, "want: comment<TAB>address<TAB>text");
            std::string text = fields[2];
            for (size_t i = 3; i < fields.size(); ++i)
                text += "\t" + fields[i];
            entry = parse_entry(Kind::Comment, fields[1], text, 1, source);
        } else {
            fail(source, std::format("unknown annotation '{}' "
                                     "(want code, data, name or comment)",
                                     kind));
        }

        if (entry.kind == Kind::Name) {
            if (const auto it = name_by_text.find(entry.text);
                it != name_by_text.end() &&
                (it->second.seg != entry.seg || it->second.off != entry.off))
                fail(entry.source,
                     std::format("duplicate name '{}' (already used at {})",
                                 entry.text, it->second.source));
            if (const auto it =
                    name_by_addr.find((uint32_t{entry.seg} << 16) | entry.off);
                it != name_by_addr.end() && it->second.text != entry.text)
                fail(entry.source,
                     std::format("address already named '{}' at {}",
                                 it->second.text, it->second.source));
        }
        // The same annotation twice is one annotation
        if (seen.insert(entry_key(entry)).second) {
            index(entry);
            set.entries.push_back(std::move(entry));
        }
    }
    set.files.push_back(path);
}

void save_file(const std::string& path, const Set& set)
{
    std::ofstream f{path, std::ios::trunc};
    if (!f.is_open())
        throw std::runtime_error{std::format("Error {}: cannot write annotations", path)};
    f << "# ded user annotations: code/data/name/comment, "
         "tab-separated\n";
    for (const Entry& e : set.entries) {
        const std::string addr =
            e.plain ? std::format("{:#08x}", e.off)
                    : std::format("{:04x}:{:04x}", e.seg, e.off);
        switch (e.kind) {
        case Kind::Code:
            f << "code\t" << addr << '\n';
            break;
        case Kind::Data:
            f << "data\t" << addr << '\t' << e.length << '\n';
            break;
        case Kind::Name:
            f << "name\t" << addr << '\t' << e.text << '\n';
            break;
        case Kind::Comment:
            f << "comment\t" << addr << '\t' << e.text << '\n';
            break;
        }
    }
    f.flush();
    if (!f)
        throw std::runtime_error{std::format("Error {}: cannot write annotations", path)};
}

bool Resolved::is_data(uint64_t file) const
{
    // data_ranges is merged and sorted: only the last range
    // starting at or before `file` can contain it
    const auto it = std::ranges::upper_bound(
        data_ranges, file, {}, &std::pair<uint64_t, uint64_t>::first);
    return it != data_ranges.begin() && file < std::prev(it)->second;
}

bool Resolved::touches_data(uint64_t file, uint64_t size) const
{
    const auto it = std::ranges::upper_bound(
        data_ranges, file, {}, &std::pair<uint64_t, uint64_t>::first);
    if (it != data_ranges.begin() && file < std::prev(it)->second)
        return true;
    return it != data_ranges.end() && it->first < file + size;
}

Resolved resolve(const Binary& b, const Set& set)
{
    Resolved out;
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    std::unordered_set<uint64_t> code_seen;

    for (const Entry& e : set.entries) {
        const auto file = b.to_file(e.seg, e.off);
        if (!file || *file < b.image) {
            out.warnings.push_back(std::format(
                "{}: address {} is outside the image, annotation skipped",
                e.source, b.addr_str(e.seg, e.off)));
            continue;
        }
        switch (e.kind) {
        case Kind::Code:
            // The same location through a segment alias is one seed
            if (code_seen.insert(*file).second)
                out.code.push_back({*file, e.seg, e.off, e.source});
            break;
        case Kind::Data: {
            const uint64_t end = std::min<uint64_t>(*file + e.length, b.fsize());
            if (end <= *file) {
                out.warnings.push_back(std::format(
                    "{}: data range at {} is empty, annotation skipped", e.source,
                    b.addr_str(e.seg, e.off)));
                break;
            }
            if (*file + e.length > b.fsize())
                out.warnings.push_back(std::format(
                    "{}: data range at {} runs past the end of the image, "
                    "clipped",
                    e.source, b.addr_str(e.seg, e.off)));
            ranges.emplace_back(*file, end);
            break;
        }
        case Kind::Name: {
            // One file cannot name an address twice (load_file
            // rejects it), but the GUI merges a sidecar over
            // --annot files and segment aliases reach here too:
            // the later name wins, and says so
            if (const auto it = out.names.find(*file);
                it != out.names.end() && it->second.text != e.text)
                out.warnings.push_back(std::format(
                    "{}: name '{}' at {} overrides '{}' from {}", e.source, e.text,
                    b.addr_str(e.seg, e.off), it->second.text, it->second.source));
            out.names[*file] = {e.seg, e.off, e.text, e.source};
            break;
        }
        case Kind::Comment: {
            auto [it, inserted] = out.comments.try_emplace(
                *file, Resolved::Text{e.seg, e.off, e.text, e.source});
            if (!inserted && it->second.text != e.text)
                it->second.text += " / " + e.text;
            break;
        }
        }
    }

    // Merge overlapping/adjacent forced-data ranges
    std::ranges::sort(ranges);
    for (const auto& range : ranges) {
        if (!out.data_ranges.empty() && range.first <= out.data_ranges.back().second)
            out.data_ranges.back().second =
                std::max(out.data_ranges.back().second, range.second);
        else
            out.data_ranges.push_back(range);
    }

    // A user name used at two locations can only arrive through
    // the GUI's sidecar/--annot merge (load_file rejects it in one
    // set): warn here, apply() makes the later one unique
    {
        std::map<std::string, const Resolved::Text *> by_text;
        for (const Resolved::Text& name : out.names | std::views::values) {
            if (const auto [it, inserted] = by_text.emplace(name.text, &name);
                !inserted)
                out.warnings.push_back(std::format(
                    "{}: duplicate name '{}' (already used at {} from {}), "
                    "made unique with an address suffix",
                    name.source, name.text,
                    b.addr_str(it->second->seg, it->second->off),
                    it->second->source));
        }
    }
    out.name_count = out.names.size();
    out.comment_count = out.comments.size();

    // User data wins over a user code seed on the same address
    std::erase_if(out.code, [&](const Resolved::Seed& seed) {
        if (!out.is_data(seed.file))
            return false;
        out.warnings.push_back(std::format(
            "{}: code annotation at {} conflicts with a data annotation, "
            "data wins",
            seed.source, b.addr_str(seed.seg, seed.off)));
        return true;
    });

    return out;
}

std::vector<std::string> apply(const Binary& b, Analyzer::Result& r,
                               const Resolved& resolved)
{
    std::vector<std::string> warnings;

    // The instruction covering `at`, when `at` falls inside one
    // rather than at its start: a name or comment there has no
    // line to print on
    const auto inside_code = [&](uint64_t at) -> const Analyzer::Insn * {
        const auto it = r.code.upper_bound(at);
        if (it == r.code.begin())
            return nullptr;
        const auto& [start, in] = *std::prev(it);
        return at > start && at < start + in.size ? &in : nullptr;
    };

    // Names already printed for other locations, generated ones
    // included (`sub_0x000120` in a .COM, `.start`): a user name
    // colliding with one is made unique with an address suffix,
    // the way duplicate library functions are. Every user name is
    // reserved up front, so a suffix never steals the explicit
    // name of another annotation.
    std::set<std::string> taken;
    for (const auto& [at, label] : r.labels) {
        if (resolved.names.contains(at))
            continue;
        if (!label.name.empty()) {
            taken.insert(label.name);
            continue;
        }
        using enum Analyzer::Address_type;
        const char *prefix = label.type == Start    ? nullptr
                             : label.type == Call   ? "sub_"
                             : label.type == Handler ? "handler_"
                             : label.type == Jump || label.type == JmpX ? "loc_"
                                                                        : "";
        if (prefix == nullptr)
            taken.insert(".start");
        else if (prefix[0] != '\0')
            taken.insert(prefix + b.addr_str(label.seg, label.off));
    }
    for (const auto& [at, label] : r.data) {
        if (resolved.names.contains(at))
            continue;
        taken.insert(label.name.empty()
                         ? (label.is_string ? "str_" : "data_") +
                               b.addr_str(label.seg, label.off)
                         : label.name);
    }
    for (const auto& [at, str] : r.strings)
        if (!resolved.names.contains(at))
            taken.insert("str_" + b.addr_str(str.seg, str.off));
    std::set<std::string> user_texts;
    for (const auto& [at, name] : resolved.names)
        user_texts.insert(name.text);

    std::set<std::string> used;
    for (const auto& [at, name] : resolved.names) {
        if (const Analyzer::Insn *in = inside_code(at)) {
            warnings.push_back(std::format(
                "{}: name '{}' at {} is inside the instruction at {}, "
                "not printed",
                name.source, name.text, b.addr_str(name.seg, name.off),
                b.addr_str(in->seg, in->off)));
            if (r.annot_names > 0)
                --r.annot_names;
            continue;
        }

        std::string unique = name.text;
        if (taken.contains(unique) || used.contains(unique)) {
            unique = std::format("{}_{:04x}_{:04x}", name.text, name.seg, name.off);
            for (int n = 2; taken.contains(unique) || used.contains(unique) ||
                            user_texts.contains(unique);
                 ++n)
                unique = std::format("{}_{:04x}_{:04x}_{}", name.text, name.seg,
                                     name.off, n);
        }
        used.insert(unique);
        taken.insert(unique);

        if (const auto it = r.labels.find(at);
            it != r.labels.end() && it->second.visited) {
            it->second.user_name = unique;
        } else if (r.code.contains(at)) {
            // An instruction starts here but nothing labelled it
            const Analyzer::Insn& in = r.code.at(at);
            Analyzer::Address label;
            label.value = at;
            label.seg = in.seg;
            label.off = in.off;
            label.visited = true;
            label.type = Analyzer::Address_type::Jump;
            label.user_name = unique;
            label.xref.push_back(
                Analyzer::XRef{at, name.seg, name.off, 0, "user annotation"});
            r.labels[at] = std::move(label);
        } else {
            auto [it, inserted] = r.data.try_emplace(at);
            Analyzer::DataLabel& label = it->second;
            if (inserted) {
                label.value = at;
                label.seg = name.seg;
                label.off = name.off;
                label.xref.push_back(Analyzer::DataXRef{
                    at, name.seg, name.off, "user annotation",
                    Analyzer::Data_ref::Address, false});
            }
            label.user_name = unique;
            // A data label inside forced data or unreached bytes
            // still prints: dump_data covers every gap.
        }
    }

    for (const auto& [at, comment] : resolved.comments) {
        if (const Analyzer::Insn *in = inside_code(at)) {
            warnings.push_back(std::format(
                "{}: comment at {} is inside the instruction at {}, "
                "not printed",
                comment.source, b.addr_str(comment.seg, comment.off),
                b.addr_str(in->seg, in->off)));
            if (r.annot_comments > 0)
                --r.annot_comments;
            continue;
        }
        r.user_comments[at] = comment.text;
    }

    // A `code` seed that produced no code -- inside an instruction
    // another path decoded, running into forced data, undecodable
    // bytes -- must not pass as applied
    for (const Resolved::Seed& seed : resolved.code)
        if (!r.code.contains(seed.file)) {
            warnings.push_back(std::format(
                "{}: code annotation at {} produced no code (inside an "
                "instruction, in forced data, or undecodable)",
                seed.source, b.addr_str(seed.seg, seed.off)));
            if (r.annot_code > 0)
                --r.annot_code;
        }

    r.annot_warnings += warnings.size();
    return warnings;
}

} // namespace Annot
