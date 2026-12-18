#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <fstream>
#include <set>
#include <stdexcept>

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

void check_duplicate_name(const Set& set, const Entry& entry)
{
    if (entry.kind != Kind::Name)
        return;
    for (const Entry& old : set.entries)
        if (old.kind == Kind::Name && old.text == entry.text &&
            (old.seg != entry.seg || old.off != entry.off))
            fail(entry.source,
                 std::format("duplicate name '{}' (already used at {})", entry.text,
                             old.source));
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

    std::string line;
    size_t lineno = 0;
    while (std::getline(f, line)) {
        ++lineno;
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

        check_duplicate_name(set, entry);
        // The same annotation twice is one annotation
        bool duplicate = false;
        for (const Entry& old : set.entries)
            duplicate = duplicate || (old.kind == entry.kind && old.seg == entry.seg &&
                                      old.off == entry.off && old.text == entry.text &&
                                      old.length == entry.length);
        if (!duplicate)
            set.entries.push_back(std::move(entry));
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
    for (const auto& [begin, end] : data_ranges)
        if (file >= begin && file < end)
            return true;
    return false;
}

bool Resolved::touches_data(uint64_t file, uint64_t size) const
{
    for (const auto& [begin, end] : data_ranges)
        if (file < end && begin < file + size)
            return true;
    return false;
}

Resolved resolve(const Binary& b, const Set& set)
{
    Resolved out;
    std::vector<std::pair<uint64_t, uint64_t>> ranges;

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
            out.code.push_back({*file, e.seg, e.off});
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
        case Kind::Name:
            out.names[*file] = {e.seg, e.off, e.text};
            ++out.name_count;
            break;
        case Kind::Comment: {
            auto [it, inserted] = out.comments.try_emplace(
                *file, Resolved::Text{e.seg, e.off, e.text});
            if (!inserted)
                it->second.text += " / " + e.text;
            ++out.comment_count;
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

    // User data wins over a user code seed on the same address
    std::erase_if(out.code, [&](const Resolved::Seed& seed) {
        if (!out.is_data(seed.file))
            return false;
        out.warnings.push_back(std::format(
            "code annotation at {} conflicts with a data annotation, "
            "data wins",
            b.addr_str(seed.seg, seed.off)));
        return true;
    });

    return out;
}

void apply(const Binary& b, Analyzer::Result& r, const Resolved& resolved)
{
    // Names already printed for other locations: a user name that
    // collides with one is made unique with an address suffix, the
    // way duplicate library functions are. Duplicate user names
    // were rejected when the file was loaded.
    std::set<std::string> taken;
    for (const auto& [at, label] : r.labels)
        if (!resolved.names.contains(at) && !label.name.empty())
            taken.insert(label.name);
    for (const auto& [at, label] : r.data)
        if (!resolved.names.contains(at) && !label.name.empty())
            taken.insert(label.name);

    for (const auto& [at, name] : resolved.names) {
        std::string unique = name.text;
        if (taken.contains(unique))
            unique = std::format("{}_{:04x}_{:04x}", name.text, name.seg, name.off);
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

    for (const auto& [at, comment] : resolved.comments)
        r.user_comments[at] = comment.text;

    (void)b;
}

} // namespace Annot
