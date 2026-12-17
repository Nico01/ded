#include <algorithm>
#include <cstring>
#include <format>
#include <map>
#include <set>
#include <stdexcept>

#include "ne.h"

namespace {

[[noreturn]] void corrupt(const std::string& what)
{
    throw std::runtime_error{std::format("NE executable: {}", what)};
}

struct Reader {
    const std::vector<uint8_t>& d;

    [[nodiscard]] bool fits(uint64_t at, uint64_t len) const
    {
        return at <= d.size() && len <= d.size() - at;
    }
    [[nodiscard]] uint16_t u16(uint64_t at) const
    {
        if (!fits(at, 2))
            corrupt("table runs past the end of the file");
        return static_cast<uint16_t>(d[at] | (d[at + 1] << 8));
    }
    [[nodiscard]] uint32_t u32(uint64_t at) const
    {
        return u16(at) | (static_cast<uint32_t>(u16(at + 2)) << 16);
    }
    // Pascal string at `at`; `limit` bounds it (usually the file size)
    [[nodiscard]] std::string pascal(uint64_t at, uint64_t limit) const
    {
        if (at >= limit || at >= d.size())
            corrupt("name string outside the file");
        const size_t len = d[at];
        if (at + 1 + len > limit || !fits(at + 1, len))
            corrupt("name string runs past the end of its table");
        std::string s;
        for (size_t i = 0; i < len; ++i) {
            const uint8_t c = d[at + 1 + i];
            s += (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?';
        }
        return s;
    }
};

std::string target_os_name(int os)
{
    switch (os) {
    case 1: return "OS/2";
    case 2: return "Windows";
    case 3: return "DOS 4.x";
    case 4: return "Windows 386";
    case 5: return "BOSS";
    default: return "unknown OS";
    }
}

// Segment flags (see ne.h)
constexpr uint16_t SEG_DATA = 0x0001;
constexpr uint16_t SEG_ITERATED = 0x0008;
constexpr uint16_t SEG_RELOC = 0x0100;
constexpr uint16_t SEG_SELFLOAD = 0x0800;
constexpr uint16_t SEG_32BIT = 0x2000;

struct SegRaw {
    uint32_t file_off = 0; // 0: no data in the file (pure BSS)
    uint32_t file_len = 0;
    uint16_t flags = 0;
    uint32_t alloc = 0;
    std::vector<uint8_t> bytes; // expanded segment contents
};

} // namespace

std::optional<NeLoaded> try_load_ne(const std::vector<uint8_t>& data)
{
    const Reader r{data};

    if (data.size() < 0x40 || data[0] != 'M' || data[1] != 'Z')
        return std::nullopt;

    const uint32_t lfanew = r.u32(0x3c);
    if (lfanew < 0x40 || !r.fits(lfanew, 2))
        return std::nullopt; // a plain DOS executable

    const std::string sig{static_cast<char>(data[lfanew]), static_cast<char>(data[lfanew + 1])};
    if (sig == "PE" || sig == "LE" || sig == "LX")
        throw std::runtime_error{
            std::format("{} executable: not supported (only DOS MZ/COM and NE)", sig)};
    if (sig != "NE")
        return std::nullopt;

    if (!r.fits(lfanew, 64))
        corrupt("header is truncated");
    const uint64_t ne = lfanew;
    auto field = [&](uint64_t off) { return r.u16(ne + off); };

    NeLoaded out;
    NeInfo& info = out.info;
    info.flags = field(0x0c);
    info.dll = (info.flags & 0x8000) != 0;
    info.autodata = field(0x0e);
    info.target_os = data[ne + 0x36];
    const uint16_t ip = field(0x14);
    const uint16_t cs = field(0x16);
    const uint16_t sp = field(0x18);
    const uint16_t ss = field(0x1a);
    const int seg_count = field(0x1c);
    const int mod_count = field(0x1e);
    int align = field(0x32);
    if (align == 0)
        align = 9;
    if (align > 16)
        corrupt(std::format("implausible alignment shift {}", align));
    if (seg_count == 0)
        corrupt("no segments");
    if (info.autodata > seg_count)
        corrupt("automatic data segment out of range");

    info.description = std::format("NE ({} {})", target_os_name(info.target_os),
                                   info.dll ? "DLL" : "executable");

    // Segment table
    const uint64_t segtab = ne + field(0x22);
    if (!r.fits(segtab, static_cast<uint64_t>(seg_count) * 8))
        corrupt("segment table runs past the end of the file");

    std::vector<SegRaw> segs(seg_count);
    for (int i = 0; i < seg_count; ++i) {
        const uint64_t at = segtab + 8ull * i;
        SegRaw& s = segs[i];
        const uint32_t sector = r.u16(at);
        const uint32_t len = r.u16(at + 2);
        s.flags = r.u16(at + 4);
        const uint32_t min_alloc = r.u16(at + 6);
        s.alloc = min_alloc ? min_alloc : 0x10000;
        if (sector != 0) {
            s.file_off = sector << align;
            s.file_len = len ? len : 0x10000;
            if (!r.fits(s.file_off, s.file_len))
                corrupt(std::format("segment {} data runs past the end of the file", i + 1));
        }
        if (s.flags & SEG_SELFLOAD)
            info.warnings.push_back(
                std::format("segment {} is self-loading; its raw bytes are shown", i + 1));
        if (s.flags & SEG_32BIT)
            info.warnings.push_back(
                std::format("segment {} is marked 32-bit; ded decodes 16-bit code", i + 1));

        // Expand iterated data: (count, length, bytes) records
        if (s.file_off && (s.flags & SEG_ITERATED)) {
            uint64_t at2 = s.file_off;
            const uint64_t end = s.file_off + s.file_len;
            while (at2 < end) {
                if (at2 + 4 > end)
                    corrupt(std::format("segment {} iterated data is truncated", i + 1));
                const uint32_t count = r.u16(at2);
                const uint32_t blen = r.u16(at2 + 2);
                at2 += 4;
                if (at2 + blen > end)
                    corrupt(std::format("segment {} iterated data is truncated", i + 1));
                if (s.bytes.size() + static_cast<uint64_t>(count) * blen > 0x10000)
                    corrupt(std::format("segment {} expands past 64K", i + 1));
                for (uint32_t k = 0; k < count; ++k)
                    s.bytes.insert(s.bytes.end(), data.begin() + at2, data.begin() + at2 + blen);
                at2 += blen;
            }
        } else if (s.file_off) {
            s.bytes.assign(data.begin() + s.file_off, data.begin() + s.file_off + s.file_len);
        }
        if (s.alloc < s.bytes.size())
            s.alloc = static_cast<uint32_t>(s.bytes.size());
    }

    // Lay the segments out in the image, BSS zero-filled
    info.segments.reserve(seg_count);
    for (int i = 0; i < seg_count; ++i) {
        NeSegment ns;
        ns.number = i + 1;
        ns.image_off = out.image.size();
        ns.file_len = static_cast<uint32_t>(segs[i].bytes.size());
        ns.alloc = segs[i].alloc;
        ns.flags = segs[i].flags;
        ns.code = !(segs[i].flags & SEG_DATA);
        info.segments.push_back(ns);
        out.image.resize(out.image.size() + ns.alloc, 0);
        std::copy(segs[i].bytes.begin(), segs[i].bytes.end(),
                  out.image.begin() + static_cast<std::ptrdiff_t>(ns.image_off));
    }

    // Name tables: resident (relative to the NE header) and nonresident
    // (absolute file offset). The first resident name is the module name;
    // the rest name exported ordinals.
    std::map<int, std::string> names;
    auto read_names = [&](uint64_t at, uint64_t limit, bool module_first) {
        bool first = module_first;
        while (at < limit && at < data.size() && data[at] != 0) {
            const std::string name = r.pascal(at, limit);
            const uint64_t ord_at = at + 1 + data[at];
            const int ordinal = r.u16(ord_at);
            if (first && ordinal == 0)
                info.module_name = name;
            else if (ordinal != 0 && !names.contains(ordinal))
                names[ordinal] = name;
            first = false;
            at = ord_at + 2;
        }
    };
    if (field(0x26))
        read_names(ne + field(0x26), data.size(), true);
    const uint32_t nonres = r.u32(ne + 0x2c);
    const uint32_t nonres_size = field(0x20);
    if (nonres && nonres_size) {
        if (!r.fits(nonres, nonres_size))
            corrupt("nonresident name table runs past the end of the file");
        read_names(nonres, nonres + nonres_size, false);
    }

    // Entry table: bundles of exported/internal entry points by ordinal
    std::map<int, NeEntryPoint> by_ordinal;
    {
        uint64_t at = ne + field(0x04);
        const uint64_t end = at + field(0x06);
        if (field(0x06) && !r.fits(at, field(0x06)))
            corrupt("entry table runs past the end of the file");
        int ordinal = 1;
        while (at + 2 <= end) {
            const int count = data[at];
            const int indicator = data[at + 1];
            at += 2;
            if (count == 0)
                break;
            if (indicator == 0) {
                ordinal += count;
                continue;
            }
            for (int k = 0; k < count; ++k, ++ordinal) {
                NeEntryPoint e;
                e.ordinal = ordinal;
                if (indicator == 0xff) { // movable segment entry
                    if (at + 6 > end)
                        corrupt("entry table is truncated");
                    e.exported = data[at] & 1;
                    e.seg = data[at + 3];
                    e.off = r.u16(at + 4);
                    at += 6;
                } else {
                    if (at + 3 > end)
                        corrupt("entry table is truncated");
                    e.exported = data[at] & 1;
                    e.seg = static_cast<uint16_t>(indicator);
                    e.off = r.u16(at + 1);
                    at += 3;
                }
                if (e.seg < 1 || e.seg > seg_count)
                    corrupt(std::format("entry {} names segment {}, out of range", ordinal, e.seg));
                if (e.off >= info.segments[e.seg - 1].alloc)
                    corrupt(std::format("entry {} offset is outside its segment", ordinal));
                if (const auto it = names.find(ordinal); it != names.end())
                    e.name = it->second;
                by_ordinal[ordinal] = e;
                // Only code entries are analysis entry points; a global-data
                // entry names data, not code.
                if (info.segments[e.seg - 1].code)
                    info.entries.push_back(e);
            }
        }
    }

    // Module reference and imported name tables
    const uint64_t modtab = ne + field(0x28);
    const uint64_t imptab = ne + field(0x2a);
    if (mod_count && !r.fits(modtab, static_cast<uint64_t>(mod_count) * 2))
        corrupt("module reference table runs past the end of the file");
    for (int i = 0; i < mod_count; ++i)
        info.modules.push_back(r.pascal(imptab + r.u16(modtab + 2ull * i), data.size()));

    auto import_name = [&](int mod_index, bool by_name, uint16_t what) {
        if (mod_index < 1 || mod_index > mod_count)
            corrupt(std::format("import names module {}, out of range", mod_index));
        const std::string& mod = info.modules[mod_index - 1];
        if (by_name)
            return std::format("{}.{}", mod, r.pascal(imptab + what, data.size()));
        return std::format("{}.#{}", mod, what);
    };

    // Relocations, segment by segment. Records follow the segment data in
    // the file; non-additive fixups form a chain through the patched words.
    std::set<std::string> seen_imports;
    for (int i = 0; i < seg_count; ++i) {
        const SegRaw& s = segs[i];
        if (!(s.flags & SEG_RELOC) || !s.file_off)
            continue;
        uint64_t at = static_cast<uint64_t>(s.file_off) + s.file_len;
        const int count = r.u16(at);
        at += 2;
        if (!r.fits(at, static_cast<uint64_t>(count) * 8))
            corrupt(std::format("segment {} relocation table runs past the end of the file", i + 1));
        const uint64_t base = info.segments[i].image_off;

        for (int j = 0; j < count; ++j, at += 8) {
            const int source = data[at];
            const int flags = data[at + 1];
            const int target = flags & 3;
            const bool additive = flags & 4;
            const uint16_t chain = r.u16(at + 2);
            const uint16_t a = r.u16(at + 4);
            const uint16_t b = r.u16(at + 6);
            ++info.reloc_count;

            const int width = source == 0 ? 1 : source == 3 ? 4 : (source == 2 || source == 5) ? 2 : 0;
            if (width == 0) {
                info.warnings.push_back(std::format(
                    "segment {}: unsupported relocation source type {}", i + 1, source));
                continue;
            }

            // Resolve the target once: a segment number and offset inside
            // this module, an import name, or an OS fixup.
            int tseg = 0;
            uint16_t toff = 0;
            std::string import;
            if (target == 0) { // internal reference
                if ((a & 0xff) == 0xff) { // movable: b is an entry ordinal
                    const auto it = by_ordinal.find(b);
                    if (it == by_ordinal.end())
                        corrupt(std::format("relocation names entry {}, which does not exist", b));
                    tseg = it->second.seg;
                    toff = it->second.off;
                } else {
                    tseg = a & 0xff;
                    toff = b;
                    if (tseg < 1 || tseg > seg_count)
                        corrupt(std::format("relocation names segment {}, out of range", tseg));
                }
            } else if (target == 1 || target == 2) {
                import = import_name(a, target == 2, b);
                if (seen_imports.insert(import).second)
                    info.imports.push_back(import);
            } else { // OS fixup (floating-point emulation and friends)
                ++info.osfixups;
                continue; // the bytes are left as the linker wrote them
            }

            // Walk the chain of locations to patch
            std::set<uint16_t> visited;
            uint16_t loc = chain;
            while (loc != 0xffff) {
                if (!visited.insert(loc).second)
                    corrupt(std::format("segment {} relocation chain loops", i + 1));
                if (static_cast<uint32_t>(loc) + width > s.alloc)
                    corrupt(std::format("segment {} relocation at {:#x} is outside the segment",
                                        i + 1, loc));
                const uint64_t img = base + loc;
                const uint16_t next = additive ? 0xffff
                    : static_cast<uint16_t>(out.image[img] | (out.image[img + 1] << 8));
                auto word = [&](uint64_t at2) {
                    return static_cast<uint16_t>(out.image[at2] | (out.image[at2 + 1] << 8));
                };
                auto put16 = [&](uint64_t at2, uint16_t v) {
                    out.image[at2] = static_cast<uint8_t>(v);
                    out.image[at2 + 1] = static_cast<uint8_t>(v >> 8);
                };

                if (!import.empty()) {
                    info.import_at.emplace(img, import);
                    if (source == 3) { // far pointer to the imported function
                        if (!additive)
                            put16(img, 0);
                        put16(img + 2, 0xffff); // no such segment: not followed
                        out.reloc.insert(img + 2);
                    } else if (source == 2) {
                        put16(img, 0xffff);
                        out.reloc.insert(img);
                    } else if (source == 5) {
                        if (!additive)
                            put16(img, 0);
                    } else if (!additive) {
                        out.image[img] = 0;
                    }
                } else if (source == 3) { // far pointer into this module
                    put16(img, static_cast<uint16_t>(toff + (additive ? word(img) : 0)));
                    put16(img + 2, static_cast<uint16_t>(tseg));
                    out.reloc.insert(img + 2);
                    // Only a far pointer in a data segment is a function
                    // pointer to follow; in code it is a call operand.
                    if (s.flags & SEG_DATA)
                        out.far_reloc.insert(img + 2);
                } else if (source == 2) { // segment number alone
                    put16(img, static_cast<uint16_t>(tseg + (additive ? word(img) : 0)));
                    out.reloc.insert(img);
                } else if (source == 5) { // offset alone
                    put16(img, static_cast<uint16_t>(toff + (additive ? word(img) : 0)));
                } else { // low byte of the offset
                    out.image[img] = static_cast<uint8_t>(
                        (toff & 0xff) + (additive ? out.image[img] : 0));
                }
                loc = next;
            }
        }
    }

    // Entry point: CS is a segment number. A DLL may have none, in which
    // case the first entry-table entry is where analysis starts.
    out.ss = ss;
    out.sp = sp;
    if (cs != 0) {
        if (cs > seg_count)
            corrupt(std::format("entry segment {} out of range", cs));
        if (ip >= info.segments[cs - 1].alloc)
            corrupt("entry offset is outside its segment");
        out.cs = cs;
        out.ip = ip;
    } else if (!info.entries.empty()) {
        out.cs = info.entries.front().seg;
        out.ip = info.entries.front().off;
    } else {
        corrupt("no entry point and no entry table entries");
    }
    if (ss > seg_count)
        info.warnings.push_back(std::format("stack segment {} out of range", ss));

    return out;
}
