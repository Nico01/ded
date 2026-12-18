#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>

#include "flirt.h"

namespace Flirt {
namespace {

[[noreturn]] void bad(const std::string& path, size_t line, const std::string& what)
{
    throw std::runtime_error{std::format("{}:{}: {}", path, line, what)};
}

std::vector<std::string> split(const std::string& s, char sep)
{
    std::vector<std::string> out;
    size_t at = 0;
    for (;;) {
        const size_t next = s.find(sep, at);
        out.push_back(s.substr(at, next == std::string::npos ? next : next - at));
        if (next == std::string::npos)
            return out;
        at = next + 1;
    }
}

uint32_t parse_u32(const std::string& path, size_t line, const std::string& text,
                   int base, const char *what)
{
    if (text.empty() || text.size() > 10)
        bad(path, line, std::format("bad {}", what));
    uint64_t value = 0;
    for (const char c : text) {
        const int digit = std::isdigit(static_cast<unsigned char>(c)) ? c - '0'
                          : c >= 'a' && c <= 'f' ? c - 'a' + 10
                          : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                                 : -1;
        if (digit < 0 || digit >= base)
            bad(path, line, std::format("bad {}", what));
        value = value * static_cast<uint64_t>(base) + static_cast<uint64_t>(digit);
        if (value > 0xffffffffull)
            bad(path, line, std::format("{} out of range", what));
    }
    return static_cast<uint32_t>(value);
}

int hex_digit(char c)
{
    return std::isdigit(static_cast<unsigned char>(c)) ? c - '0'
           : c >= 'a' && c <= 'f' ? c - 'a' + 10
           : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                  : -1;
}

bool matches(const Binary& b, uint64_t at, const Signature& sig)
{
    if (at + sig.length > b.data.size())
        return false;
    for (size_t i = 0; i < sig.pattern.size(); ++i)
        if (sig.pattern[i] && b.data[at + i] != *sig.pattern[i])
            return false;
    if (sig.length <= sig.pattern.size())
        return true;
    // CRC of the remainder, skipping linker-patched bytes
    std::vector<bool> mask(sig.length - sig.pattern.size(), false);
    for (const auto& [off, size] : sig.fixups)
        for (uint32_t i = off; i < off + size && i < sig.length; ++i)
            if (i >= sig.pattern.size())
                mask[i - sig.pattern.size()] = true;
    return crc32(&b.data[at + sig.pattern.size()], mask.size(), mask) == sig.crc;
}

std::string origin(const Signature& sig)
{
    std::string out = sig.library;
    std::string detail;
    if (sig.compiler != "-")
        detail += sig.compiler;
    if (sig.model != "-")
        detail += (detail.empty() ? "" : ", ") + sig.model;
    if (!detail.empty())
        out += std::format(" ({})", detail);
    return out;
}

} // namespace

uint32_t crc32(const uint8_t *bytes, size_t size, const std::vector<bool>& mask)
{
    static const std::array<uint32_t, 256> table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < size; ++i) {
        if (i < mask.size() && mask[i])
            continue;
        crc = table[(crc ^ bytes[i]) & 0xff] ^ (crc >> 8);
    }
    return crc ^ 0xffffffffu;
}

void load_database(const std::string& path, Database& db)
{
    std::ifstream in{path};
    if (!in)
        throw std::runtime_error{std::format("cannot open signature database {}", path)};
    std::string line;
    size_t lineno = 0;
    bool header = false;
    while (std::getline(in, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty() || line[0] == '#')
            continue;
        if (!header) {
            if (line != "ded-sig 1")
                bad(path, lineno, "expected 'ded-sig 1' header");
            header = true;
            continue;
        }
        const std::vector<std::string> f = split(line, '\t');
        if (f.size() != 10 || f[0] != "sig")
            bad(path, lineno, "expected a sig line with 10 tab-separated fields");
        Signature sig;
        sig.names = split(f[1], ',');
        for (const std::string& name : sig.names)
            if (name.empty() || name.find_first_of(" \t") != std::string::npos)
                bad(path, lineno, "bad function name");
        sig.length = parse_u32(path, lineno, f[2], 10, "length");
        if (sig.length < 8 || sig.length > 0x10000)
            bad(path, lineno, "length out of range (8..65536)");
        const std::string& pattern = f[3];
        if (pattern.size() % 2 != 0 || pattern.size() / 2 != std::min<uint32_t>(32, sig.length))
            bad(path, lineno, "pattern must be min(32, length) bytes of hex");
        size_t invariant = 0;
        for (size_t i = 0; i < pattern.size(); i += 2) {
            if (pattern[i] == '?' && pattern[i + 1] == '?') {
                sig.pattern.push_back(std::nullopt);
                continue;
            }
            const int hi = hex_digit(pattern[i]), lo = hex_digit(pattern[i + 1]);
            if (hi < 0 || lo < 0)
                bad(path, lineno, "bad pattern byte");
            sig.pattern.push_back(static_cast<uint8_t>(hi * 16 + lo));
            ++invariant;
        }
        if (invariant < 6)
            bad(path, lineno, "pattern has fewer than 6 invariant bytes");
        sig.crc = parse_u32(path, lineno, f[4], 16, "crc32");
        if (f[5] != "-") {
            for (const std::string& range : split(f[5], ',')) {
                const std::vector<std::string> parts = split(range, ':');
                if (parts.size() != 2)
                    bad(path, lineno, "bad fixup range");
                const uint32_t off = parse_u32(path, lineno, parts[0], 10, "fixup offset");
                const uint32_t size = parse_u32(path, lineno, parts[1], 10, "fixup size");
                if (size == 0 || off >= sig.length || size > sig.length - off)
                    bad(path, lineno, "fixup range out of bounds");
                sig.fixups.emplace_back(off, size);
            }
        }
        sig.compiler = f[6];
        sig.model = f[7];
        sig.library = f[8];
        sig.module = f[9];
        for (const std::string *field : {&sig.compiler, &sig.model, &sig.library, &sig.module})
            if (field->empty() || field->find_first_of(" \t") != std::string::npos)
                bad(path, lineno, "bad metadata field");
        db.signatures.push_back(std::move(sig));
    }
    if (!header)
        bad(path, lineno, "missing 'ded-sig 1' header");
    db.files.push_back(path);
}

std::string format_signature(const Signature& sig)
{
    std::string names;
    for (size_t i = 0; i < sig.names.size(); ++i)
        names += (i ? "," : "") + sig.names[i];
    std::string pattern;
    for (const auto byte : sig.pattern)
        pattern += byte ? std::format("{:02x}", *byte) : "??";
    std::string fixups = "-";
    if (!sig.fixups.empty()) {
        fixups.clear();
        for (size_t i = 0; i < sig.fixups.size(); ++i)
            fixups += std::format("{}{}:{}", i ? "," : "", sig.fixups[i].first,
                                  sig.fixups[i].second);
    }
    return std::format("sig\t{}\t{}\t{}\t{:08x}\t{}\t{}\t{}\t{}\t{}", names, sig.length,
                       pattern, sig.crc, fixups, sig.compiler, sig.model, sig.library,
                       sig.module);
}

void recognise(const Binary& b, Analyzer::Result& r, const Database& db)
{
    r.sig_used = true;
    // Chosen name per label, before making duplicates unique
    std::map<uint64_t, std::string> chosen;
    std::map<std::string, size_t> name_count;
    for (auto& [at, label] : r.labels) {
        if (!label.visited || !label.name.empty())
            continue;
        // Group matches by their name set: the same function in two
        // libraries is one answer, different names are ambiguous
        std::map<std::vector<std::string>, std::vector<const Signature *>> groups;
        for (const Signature& sig : db.signatures)
            if (matches(b, at, sig))
                groups[sig.names].push_back(&sig);
        if (groups.empty())
            continue;
        if (groups.size() > 1) {
            std::set<std::string> candidates;
            for (const auto& [names, sigs] : groups)
                candidates.insert(names.begin(), names.end());
            label.sig_candidates.assign(candidates.begin(), candidates.end());
            ++r.sig_ambiguous;
            continue;
        }
        const auto& [names, sigs] = *groups.begin();
        chosen[at] = names[0];
        ++name_count[names[0]];
        std::set<std::string> origins;
        for (const Signature *sig : sigs)
            origins.insert(origin(*sig));
        label.library.clear();
        for (const std::string& o : origins)
            label.library += (label.library.empty() ? "" : ", ") + o;
        if (names.size() > 1) {
            label.library += "; aliases:";
            for (size_t i = 1; i < names.size(); ++i)
                label.library += " " + names[i];
        }
        ++r.sig_recognised;
    }
    for (const auto& [at, name] : chosen) {
        Analyzer::Address& label = r.labels[at];
        // Two copies of one library function in a program would print
        // with the same name; keep label names unique in the listing
        label.name = name_count[name] > 1
                         ? std::format("{}_{:04x}_{:04x}", name, label.seg, label.off)
                         : name;
    }
}

} // namespace Flirt
