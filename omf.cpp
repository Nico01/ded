#include <algorithm>
#include <ranges>
#include <cctype>
#include <cstring>
#include <format>
#include <map>
#include <set>
#include <stdexcept>

#include "omf.h"

namespace {

[[noreturn]] void corrupt(const std::string& what)
{
    throw std::runtime_error{std::format("OMF object file: {}", what)};
}

std::string upper(std::string s)
{
    for (char& c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

bool printable(const std::string& s)
{
    return std::ranges::all_of(s, [](unsigned char c) { return c >= 0x20 && c < 0x7f; });
}

// One record's contents, with a cursor. All reads are bounds-checked
// against the record end; running past it is a corrupt file.
struct Cursor {
    const uint8_t *p;
    const uint8_t *end;

    [[nodiscard]] bool done() const { return p >= end; }
    [[nodiscard]] size_t left() const { return static_cast<size_t>(end - p); }

    uint8_t u8()
    {
        if (left() < 1)
            corrupt("record is truncated");
        return *p++;
    }
    uint16_t u16()
    {
        if (left() < 2)
            corrupt("record is truncated");
        const uint16_t v = static_cast<uint16_t>(p[0] | (p[1] << 8));
        p += 2;
        return v;
    }
    uint32_t u32()
    {
        if (left() < 4)
            corrupt("record is truncated");
        const uint32_t v = p[0] | (p[1] << 8) | (p[2] << 16) |
                           (static_cast<uint32_t>(p[3]) << 24);
        p += 4;
        return v;
    }
    // Offset/length field: 2 bytes in an even record type, 4 in the odd
    uint32_t field(bool is32) { return is32 ? u32() : u16(); }
    // Index: 1 byte under 128, else 2 bytes with the top bit set
    int index()
    {
        const uint8_t b = u8();
        if (!(b & 0x80))
            return b;
        return ((b & 0x7f) << 8) | u8();
    }
    std::string name()
    {
        const size_t len = u8();
        if (left() < len)
            corrupt("name runs past the end of its record");
        std::string s;
        for (size_t i = 0; i < len; ++i) {
            const uint8_t c = *p++;
            s += (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?';
        }
        return s;
    }
    // Communal length: 0x00-0x80 is the value, 0x81/0x84/0x88 introduce
    // a 2/3/4-byte little-endian value
    uint32_t communal_length()
    {
        const uint8_t b = u8();
        if (b <= 0x80)
            return b;
        const int n = b == 0x81 ? 2 : b == 0x84 ? 3 : b == 0x88 ? 4 : 0;
        if (n == 0)
            corrupt(std::format("bad communal length byte {:#04x}", b));
        uint32_t v = 0;
        for (int i = 0; i < n; ++i)
            v |= static_cast<uint32_t>(u8()) << (8 * i);
        return v;
    }
};

struct Seg {
    std::string name, cls, overlay;
    int align = 0, combine = 0;
    bool big = false, use32 = false, absolute = false;
    uint16_t frame = 0;
    uint32_t length = 0; // declared length
    std::vector<uint8_t> bytes;
    uint32_t extent = 0; // highest byte placed by a data record
    bool synthetic = false;
    // Filled in at layout time
    int number = 0;
    uint64_t image_off = 0;
    uint32_t alloc = 0;
};

struct Group {
    std::string name;
    std::vector<int> members; // segment indexes in this module, 1-based
};

struct Extern {
    std::string name;
    enum class Kind { Ext, Communal, LocalCommunal, Comdat } kind = Kind::Ext;
    uint64_t size = 0; // communal size in bytes
    bool far = false;  // far communal: gets its own segment
    int seg = 0;       // communal allocation: segment index in this module
    uint32_t off = 0;  // ... and offset in it
};

struct Public {
    std::string name;
    int group = 0, seg = 0; // indexes in this module, 0 = none
    uint16_t frame = 0;     // absolute frame, when group and seg are both 0
    uint32_t off = 0;
    bool local = false;
};

struct Fixup {
    int seg = 0;          // segment index in this module holding the location
    uint32_t loc = 0;     // offset of the location in that segment
    int location = 0;     // Locat location type
    bool self_rel = false;
    int frame_method = 5, frame_datum = 0;
    int target_method = 0, target_datum = 0;
    int32_t disp = 0;     // target displacement (addend)
};

struct Bakpat {
    int seg = 0; // segment index in this module
    int loctype = 1;
    uint32_t off = 0, value = 0;
};

struct Module {
    std::string name;
    std::vector<std::string> lnames{""};  // index 0 unused: indexes count from 1
    std::vector<std::string> llnames{""};
    std::vector<Seg> segs;                // SEGDEF index - 1
    std::vector<Seg> extra_segs;          // synthetic (COMDAT/communal), index -1, -2, ...
    std::vector<Group> groups;
    std::vector<Extern> externs;          // external index - 1
    std::vector<Public> publics;
    std::vector<Fixup> fixups;
    std::vector<Bakpat> bakpats;
    std::vector<std::pair<std::string, std::string>> aliases;
    // COMDAT symbol -> (segment index, offset) of its instance in this module
    std::map<std::string, std::pair<int, uint32_t>> comdats;
    bool has_start = false;
    Fixup start{}; // frame/target of the MODEND start address
};

struct Loader {
    explicit Loader(const std::vector<uint8_t>& d) : data{d} {}
    const std::vector<uint8_t>& data;
    OmfInfo info;
    std::vector<Module> modules;
    std::set<int> unknown_records;

    void warn(const std::string& what) { info.warnings.push_back(what); }

    // The data record a FIXUPP applies to: segment, offset of its data in
    // the segment, and its data length. For LIDATA, `map` translates an
    // offset in the record's content field to the expanded offsets.
    struct DataCtx {
        bool valid = false;
        bool skipped = false; // duplicate COMDAT: fixups are dropped
        int seg = 0;
        uint32_t base = 0;
        uint32_t rec_len = 0;
        std::map<uint32_t, std::vector<uint32_t>> map;
    };

    // Expand an LIDATA iterated block. Returns the expanded bytes and,
    // through `map`, where each content byte of the record landed (keyed
    // by offset in the record's data field, as FIXUPP locations are).
    std::vector<uint8_t> expand_lidata(Cursor& c, bool is32, const uint8_t *data_start,
                                       std::map<uint32_t, std::vector<uint32_t>>& map,
                                       int depth = 0)
    {
        if (depth > 16)
            corrupt("LIDATA blocks nest too deep");
        const uint32_t repeat = c.field(is32);
        const uint16_t blocks = c.u16();
        std::vector<uint8_t> out;
        if (blocks == 0) {
            const uint32_t content_at = static_cast<uint32_t>(c.p - data_start);
            const size_t len = c.u8();
            if (c.left() < len)
                corrupt("LIDATA content runs past the end of its record");
            const uint8_t *bytes = c.p;
            c.p += len;
            if (static_cast<uint64_t>(repeat) * len > 0x100000)
                corrupt("LIDATA expands past 1 MiB");
            for (uint32_t r = 0; r < repeat; ++r) {
                for (size_t i = 0; i < len; ++i)
                    map[content_at + 1 + static_cast<uint32_t>(i)].push_back(
                        static_cast<uint32_t>(out.size() + i));
                out.insert(out.end(), bytes, bytes + len);
            }
            return out;
        }
        std::vector<uint8_t> inner;
        for (int i = 0; i < blocks; ++i) {
            std::map<uint32_t, std::vector<uint32_t>> sub;
            std::vector<uint8_t> part = expand_lidata(c, is32, data_start, sub, depth + 1);
            for (const auto& [at, offs] : sub)
                for (const uint32_t o : offs)
                    map[at].push_back(static_cast<uint32_t>(inner.size()) + o);
            inner.insert(inner.end(), part.begin(), part.end());
            if (inner.size() > 0x100000)
                corrupt("LIDATA expands past 1 MiB");
        }
        if (static_cast<uint64_t>(repeat) * inner.size() > 0x100000)
            corrupt("LIDATA expands past 1 MiB");
        std::map<uint32_t, std::vector<uint32_t>> base_map = map;
        map.clear();
        for (uint32_t r = 0; r < repeat; ++r) {
            for (const auto& [at, offs] : base_map)
                for (const uint32_t o : offs)
                    map[at].push_back(static_cast<uint32_t>(out.size()) + o);
            out.insert(out.end(), inner.begin(), inner.end());
        }
        return out;
    }

    static Seg& seg_at(Module& m, int seg_index)
    {
        if (seg_index > 0 && seg_index <= static_cast<int>(m.segs.size()))
            return m.segs[seg_index - 1];
        if (seg_index < 0 && -seg_index <= static_cast<int>(m.extra_segs.size()))
            return m.extra_segs[-seg_index - 1];
        corrupt(std::format("segment {} does not exist", seg_index));
    }

    void place(Module& m, int seg_index, uint32_t off, const std::vector<uint8_t>& bytes)
    {
        Seg& s = seg_at(m, seg_index);
        const uint64_t end = static_cast<uint64_t>(off) + bytes.size();
        if (end > 0x10000) {
            warn(std::format("module {}: data past 64K in segment {} ignored",
                             m.name, s.name));
            if (off >= 0x10000)
                return;
        }
        const size_t n = static_cast<size_t>(std::min<uint64_t>(end, 0x10000) - off);
        if (s.bytes.size() < off + n)
            s.bytes.resize(off + n, 0);
        std::copy_n(bytes.begin(), n, s.bytes.begin() + off);
        s.extent = std::max(s.extent, off + static_cast<uint32_t>(n));
    }

    static std::string lname(const Module& m, int index, const char *what)
    {
        if (index < 1 || index >= static_cast<int>(m.lnames.size()))
            corrupt(std::format("{} name index {} out of range", what, index));
        return m.lnames[index];
    }

    // Parse one module starting at `pos` (a THEADR/LHEADR record);
    // returns the offset just past its MODEND.
    size_t parse_module(size_t pos, size_t limit)
    {
        Module m;
        DataCtx ctx;
        // Thread state for FIXUPP: frame threads 0-3, target threads 0-3
        int frame_thread[4] = {5, 5, 5, 5}, frame_thread_datum[4] = {};
        int target_thread[4] = {}, target_thread_datum[4] = {};
        bool first = true;
        for (;;) {
            if (pos + 3 > limit)
                corrupt("module ends before MODEND");
            const uint8_t type = data[pos];
            const size_t len = data[pos + 1] | (data[pos + 2] << 8);
            if (len < 1 || pos + 3 + len > limit)
                corrupt(std::format("record {:#04x} at {:#x} runs past the file",
                                    type, pos));
            const uint8_t *body = &data[pos + 3];
            const size_t body_len = len - 1;
            // Checksum: the whole record sums to zero, or the byte is 0
            // when the producer did not compute one. A mismatch is a
            // warning, not an error: the records still parse.
            unsigned sum = 0;
            for (size_t i = 0; i < 3 + len; ++i)
                sum += data[pos + i];
            if ((sum & 0xff) != 0 && data[pos + 3 + len - 1] != 0)
                ++info.checksum_errors;
            Cursor c{body, body + body_len};
            const bool is32 = type & 1;
            const size_t next = pos + 3 + len;
            bool modend = false;

            switch (type) {
            case 0x80: case 0x82: // THEADR / LHEADR
                if (!first)
                    corrupt("THEADR inside a module");
                m.name = c.name();
                break;
            case 0x88: { // COMENT: translator, memory model, library search, ...
                // Class 0 names the translator (compiler/assembler and
                // version), class 0x9d the memory model, class 0x9f a
                // default library. Keep the printable ones: they are
                // how an object file says what produced it.
                if (c.left() >= 2) {
                    c.u8(); // comment type flags
                    const uint8_t cls = c.u8();
                    std::vector<uint8_t> raw;
                    while (!c.done())
                        raw.push_back(c.u8());
                    // Microsoft writes a leading NUL before the text
                    while (!raw.empty() && raw[0] == 0)
                        raw.erase(raw.begin());
                    if (const auto nul = std::ranges::find(raw, 0); nul != raw.end())
                        raw.erase(nul, raw.end());
                    // Some producers (NASM) length-prefix the text
                    if (raw.size() > 1 && raw[0] == raw.size() - 1)
                        raw.erase(raw.begin());
                    std::string text;
                    for (const uint8_t ch : raw)
                        text += (ch >= 0x20 && ch < 0x7f) ? static_cast<char>(ch) : '?';
                    while (!text.empty() && text.back() == ' ')
                        text.pop_back();
                    const char *kind = cls == 0x00 ? "translator"
                                       : cls == 0x9d ? "memory model"
                                       : cls == 0x9f ? "default library"
                                       : cls == 0xdb ? "compiler"
                                       : cls == 0x9b ? "processor/model"
                                                     : nullptr;
                    if (kind && !text.empty() &&
                        !std::ranges::contains(info.comments,
                                               std::format("{}: {}", kind, text)))
                        info.comments.push_back(std::format("{}: {}", kind, text));
                }
                break;
            }
            case 0x8a: case 0x8b: { // MODEND
                const uint8_t mod_type = c.u8();
                if (mod_type & 0x40) { // start address follows
                    const uint8_t fixdat = c.u8();
                    m.has_start = true;
                    m.start.frame_method = (fixdat >> 4) & 7;
                    m.start.target_method = fixdat & 3;
                    if (!(fixdat & 0x80) && m.start.frame_method < 3)
                        m.start.frame_datum = c.index();
                    if (!(fixdat & 0x08))
                        m.start.target_datum = c.index();
                    if (!(fixdat & 0x04))
                        m.start.disp = static_cast<int32_t>(c.field(is32));
                }
                modend = true;
                break;
            }
            case 0x8c: case 0xb4: case 0xb5: // EXTDEF / LEXTDEF
                while (!c.done()) {
                    Extern e;
                    e.name = c.name();
                    c.index(); // type index
                    m.externs.push_back(std::move(e));
                }
                break;
            case 0x90: case 0x91: case 0xb6: case 0xb7: { // PUBDEF / LPUBDEF
                const int group = c.index();
                const int seg = c.index();
                const uint16_t frame = seg == 0 ? c.u16() : 0;
                while (!c.done()) {
                    Public p;
                    p.name = c.name();
                    p.off = c.field(is32);
                    c.index(); // type index
                    p.group = group;
                    p.seg = seg;
                    p.frame = frame;
                    p.local = type >= 0xb6;
                    m.publics.push_back(std::move(p));
                }
                break;
            }
            case 0x96: // LNAMES
                while (!c.done())
                    m.lnames.push_back(c.name());
                break;
            case 0xca: // LLNAMES
                while (!c.done())
                    m.llnames.push_back(c.name());
                break;
            case 0x98: case 0x99: { // SEGDEF
                const uint8_t acbp = c.u8();
                Seg s;
                s.align = acbp >> 5;
                s.combine = (acbp >> 2) & 7;
                s.big = acbp & 2;
                s.use32 = acbp & 1;
                if (s.align == 0) {
                    s.absolute = true;
                    s.frame = c.u16();
                    c.u8(); // offset within the frame
                }
                s.length = c.field(is32);
                if (s.big && s.length == 0)
                    s.length = is32 ? 0xffffffffu : 0x10000u;
                s.name = lname(m, c.index(), "segment");
                s.cls = lname(m, c.index(), "segment class");
                const int overlay = c.index();
                if (overlay != 0)
                    s.overlay = lname(m, overlay, "overlay");
                if (s.align >= 6)
                    warn(std::format("module {}: segment {} has unsupported "
                                     "alignment {}", m.name, s.name, s.align));
                m.segs.push_back(std::move(s));
                break;
            }
            case 0x9a: { // GRPDEF
                Group g;
                g.name = lname(m, c.index(), "group");
                while (!c.done()) {
                    if (c.u8() != 0xff)
                        corrupt("GRPDEF component is not a segment");
                    g.members.push_back(c.index());
                }
                m.groups.push_back(std::move(g));
                break;
            }
            case 0x9c: case 0x9d: { // FIXUPP
                while (!c.done()) {
                    const uint8_t b0 = c.u8();
                    if (!(b0 & 0x80)) { // thread subrecord
                        const int method = (b0 >> 2) & 7;
                        const int thread = b0 & 3;
                        const bool needs_datum =
                            (b0 & 0x40) ? method < 3 : (method & 3) != 3;
                        const int datum = needs_datum ? c.index() : 0;
                        if (b0 & 0x40) {
                            frame_thread[thread] = method;
                            frame_thread_datum[thread] = datum;
                        } else {
                            target_thread[thread] = method;
                            target_thread_datum[thread] = datum;
                        }
                        continue;
                    }
                    const uint8_t b1 = c.u8();
                    Fixup f;
                    f.self_rel = !(b0 & 0x40);
                    f.location = ((b0 & 0x3c) >> 2);
                    const uint32_t rec_off = ((b0 & 3) << 8) | b1;
                    const uint8_t fixdat = c.u8();
                    if (fixdat & 0x80) {
                        f.frame_method = frame_thread[(fixdat >> 4) & 3];
                        f.frame_datum = frame_thread_datum[(fixdat >> 4) & 3];
                    } else {
                        f.frame_method = (fixdat >> 4) & 7;
                        if (f.frame_method < 3)
                            f.frame_datum = c.index();
                    }
                    bool no_disp;
                    if (fixdat & 0x08) {
                        const int t = target_thread[fixdat & 3];
                        f.target_method = ((fixdat & 4) ? 4 : 0) | (t & 3);
                        f.target_datum = target_thread_datum[fixdat & 3];
                        no_disp = f.target_method >= 4;
                    } else {
                        f.target_method = fixdat & 7;
                        if (f.target_method != 3 && f.target_method != 7)
                            f.target_datum = c.index();
                        no_disp = f.target_method >= 4;
                    }
                    if (!no_disp)
                        f.disp = static_cast<int32_t>(c.field(is32));
                    if (!ctx.valid) {
                        warn(std::format("module {}: FIXUPP with no preceding "
                                         "data record ignored", m.name));
                        continue;
                    }
                    if (ctx.skipped)
                        continue;
                    if (rec_off >= ctx.rec_len)
                        corrupt(std::format("module {}: fixup offset {} is outside "
                                            "its data record", m.name, rec_off));
                    f.seg = ctx.seg;
                    if (ctx.map.empty()) {
                        f.loc = ctx.base + rec_off;
                        m.fixups.push_back(f);
                    } else {
                        const auto it = ctx.map.find(rec_off);
                        if (it == ctx.map.end())
                            corrupt(std::format("module {}: fixup offset {} is not "
                                                "LIDATA content", m.name, rec_off));
                        for (const uint32_t o : it->second) {
                            f.loc = ctx.base + o;
                            m.fixups.push_back(f);
                        }
                    }
                }
                break;
            }
            case 0xa0: case 0xa1: { // LEDATA
                const int seg = c.index();
                const uint32_t off = c.field(is32);
                std::vector<uint8_t> bytes(c.p, c.end);
                place(m, seg, off, bytes);
                ctx = DataCtx{true, false, seg, off,
                              static_cast<uint32_t>(bytes.size()), {}};
                break;
            }
            case 0xa2: case 0xa3: { // LIDATA
                const int seg = c.index();
                const uint32_t off = c.field(is32);
                const uint8_t *data_start = c.p;
                std::map<uint32_t, std::vector<uint32_t>> map;
                std::vector<uint8_t> bytes;
                while (!c.done()) {
                    std::map<uint32_t, std::vector<uint32_t>> sub;
                    std::vector<uint8_t> part = expand_lidata(c, is32, data_start, sub);
                    for (const auto& [at, offs] : sub)
                        for (const uint32_t o : offs)
                            map[at].push_back(static_cast<uint32_t>(bytes.size()) + o);
                    bytes.insert(bytes.end(), part.begin(), part.end());
                    if (bytes.size() > 0x100000)
                        corrupt("LIDATA expands past 1 MiB");
                }
                place(m, seg, off, bytes);
                ctx = DataCtx{true, false, seg, off,
                              static_cast<uint32_t>(c.end - data_start), std::move(map)};
                break;
            }
            case 0xb0: case 0xb8: { // COMDEF / LCOMDEF
                while (!c.done()) {
                    Extern e;
                    e.name = c.name();
                    c.index(); // type index
                    const uint8_t data_type = c.u8();
                    e.kind = type == 0xb0 ? Extern::Kind::Communal
                                          : Extern::Kind::LocalCommunal;
                    if (data_type == 0x61) { // far: element count x element size
                        e.far = true;
                        e.size = static_cast<uint64_t>(c.communal_length()) *
                                 c.communal_length();
                    } else if (data_type == 0x62) { // near
                        e.size = c.communal_length();
                    } else {
                        corrupt(std::format("bad communal data type {:#04x}", data_type));
                    }
                    m.externs.push_back(std::move(e));
                }
                break;
            }
            case 0xb2: case 0xb3: { // BAKPAT
                const int seg = c.index();
                const int loctype = c.u8();
                while (!c.done()) {
                    Bakpat bp;
                    bp.seg = seg;
                    bp.loctype = loctype;
                    bp.off = c.field(is32);
                    bp.value = c.field(is32);
                    m.bakpats.push_back(bp);
                }
                break;
            }
            case 0xc8: case 0xc9: { // NBKPAT: backpatch in a COMDAT symbol
                const std::string sym = lname(m, c.index(), "COMDAT");
                const int loctype = c.u8();
                const auto it = m.comdats.find(sym);
                if (it == m.comdats.end())
                    warn(std::format("module {}: NBKPAT for unknown COMDAT {}",
                                     m.name, sym));
                while (!c.done()) {
                    Bakpat bp;
                    bp.loctype = loctype;
                    bp.off = c.field(is32);
                    bp.value = c.field(is32);
                    if (it != m.comdats.end()) {
                        bp.seg = it->second.first;
                        bp.off += it->second.second;
                        m.bakpats.push_back(bp);
                    }
                }
                break;
            }
            case 0xbc: { // CEXTDEF: external defined by a COMDAT
                while (!c.done()) {
                    Extern e;
                    e.name = lname(m, c.index(), "COMDAT external");
                    c.index(); // type index
                    e.kind = Extern::Kind::Comdat;
                    m.externs.push_back(std::move(e));
                }
                break;
            }
            case 0xc2: case 0xc3: { // COMDAT
                const uint8_t flags = c.u8();
                const uint8_t attr = c.u8();
                const int alloc = attr & 0x0f;
                c.u8(); // alignment
                const uint32_t enum_off = c.field(is32);
                c.index(); // type index
                int base_group = 0, base_seg = 0;
                if (alloc == 0) {
                    base_group = c.index();
                    base_seg = c.index();
                    if (base_group == 0 && base_seg == 0)
                        c.u16(); // base frame
                }
                const std::string sym = lname(m, c.index(), "COMDAT");
                const bool continuation = flags & 1;
                const bool iterated = flags & 2;
                const auto known = m.comdats.find(sym);
                int seg;
                uint32_t sym_off;
                bool duplicate = false;
                if (known != m.comdats.end() && !continuation) {
                    duplicate = true;
                    seg = known->second.first;
                    sym_off = known->second.second;
                    warn(std::format("module {}: duplicate COMDAT {} ignored",
                                     m.name, sym));
                } else if (alloc == 0) {
                    seg = base_seg;
                    if (seg == 0 && base_group >= 1 &&
                        base_group <= static_cast<int>(m.groups.size()) &&
                        !m.groups[base_group - 1].members.empty())
                        seg = m.groups[base_group - 1].members[0];
                    if (seg < 1 || seg > static_cast<int>(m.segs.size()))
                        corrupt(std::format("COMDAT {} has no base segment", sym));
                    sym_off = enum_off;
                } else if (known != m.comdats.end()) {
                    seg = known->second.first;
                    sym_off = known->second.second;
                } else {
                    Seg s;
                    s.name = sym;
                    s.cls = (alloc == 1 || alloc == 3) ? "CODE" : "DATA";
                    s.use32 = alloc >= 3;
                    s.synthetic = true;
                    m.extra_segs.push_back(std::move(s));
                    seg = -static_cast<int>(m.extra_segs.size());
                    sym_off = 0;
                }
                if (known == m.comdats.end())
                    m.comdats[sym] = {seg, sym_off};
                const uint8_t *data_start = c.p;
                std::map<uint32_t, std::vector<uint32_t>> map;
                std::vector<uint8_t> bytes;
                if (iterated) {
                    while (!c.done()) {
                        std::map<uint32_t, std::vector<uint32_t>> sub;
                        std::vector<uint8_t> part =
                            expand_lidata(c, is32, data_start, sub);
                        for (const auto& [at, offs] : sub)
                            for (const uint32_t o : offs)
                                map[at].push_back(static_cast<uint32_t>(bytes.size()) + o);
                        bytes.insert(bytes.end(), part.begin(), part.end());
                    }
                } else {
                    bytes.assign(c.p, c.end);
                }
                const uint32_t place_off = alloc == 0 ? enum_off : sym_off + enum_off;
                if (!duplicate) {
                    place(m, seg, place_off, bytes);
                    Seg& s = seg_at(m, seg);
                    s.length = std::max(s.length, s.extent);
                }
                ctx = DataCtx{true, duplicate, seg, place_off,
                              static_cast<uint32_t>(c.end - data_start), std::move(map)};
                break;
            }
            case 0xc6: { // ALIAS
                while (!c.done()) {
                    std::string alias = c.name();
                    std::string substitute = c.name();
                    m.aliases.emplace_back(std::move(alias), std::move(substitute));
                }
                break;
            }
            default:
                // Known records we do not need: TYPDEF, LINNUM, LINSYM,
                // VERNUM, VENDEXT, and anything else is skipped with a
                // warning once per type.
                static const std::set<int> known = {0x8e, 0x94, 0x95, 0xcc, 0xce,
                                                    0xc4, 0xc5};
                if (!known.contains(type) && unknown_records.insert(type).second)
                    warn(std::format("unknown OMF record {:#04x} skipped", type));
                break;
            }
            first = false;
            pos = next;
            if (modend)
                break;
        }
        if (m.segs.empty() && m.extra_segs.empty())
            // A library member can carry only publics/externs (Microsoft's
            // SLIBCE has one): nothing to lay out, not a corrupt file
            warn(std::format("module {} defines no segments", m.name));
        modules.push_back(std::move(m));
        return pos;
    }

    static bool is_code_segment(const Seg& s)
    {
        const std::string name = upper(s.name), cls = upper(s.cls);
        if (cls.contains("CODE") || name == "_TEXT" || name == "TEXT" || name == "CODE")
            return true;
        if (cls == "DATA" || cls == "BSS" || cls == "STACK" || cls == "CONST" ||
            cls == "DEBSYM" || name.starts_with("$$") || name == "_DATA" ||
            name == "_BSS" || name == "STACK" || name == "CONST")
            return false;
        return true; // unclassified: assume code, publics will confirm
    }
    static bool is_debug_segment(const Seg& s)
    {
        return upper(s.cls) == "DEBSYM" || upper(s.name).starts_with("$$");
    }

    // A resolved frame or target: where it is in the image, and the
    // segment value an address in it carries.
    struct Place {
        bool known = false;    // resolved inside the image
        bool external = false; // unresolved external
        std::string ext_name;
        int64_t image = 0;     // image offset of the target/frame base
        uint16_t seg_value = 0xffff;
        int seg_number = 0;    // global segment number, 0 if none
    };

    // Global symbol table for resolving externs across modules:
    // name -> (segment number, offset)
    std::map<std::string, std::pair<int, uint32_t>> symbols;

    Place seg_place(Module& m, int seg_index, int32_t disp)
    {
        Seg& s = seg_at(m, seg_index);
        Place p;
        p.known = true;
        p.image = static_cast<int64_t>(s.image_off) + disp;
        p.seg_value = info.segments[s.number - 1].seg_value;
        p.seg_number = s.number;
        return p;
    }

    Place group_place(Module& m, int group_index, int32_t disp)
    {
        if (group_index < 1 || group_index > static_cast<int>(m.groups.size()) ||
            m.groups[group_index - 1].members.empty())
            corrupt(std::format("module {}: group {} does not exist",
                                m.name, group_index));
        const int first = m.groups[group_index - 1].members[0];
        Place p = seg_place(m, first, 0);
        p.image += disp;
        return p;
    }

    Place extern_place(Module& m, int ext_index, int32_t disp, bool count_resolved)
    {
        if (ext_index < 1 || ext_index > static_cast<int>(m.externs.size()))
            corrupt(std::format("module {}: external {} does not exist",
                                m.name, ext_index));
        const Extern& e = m.externs[ext_index - 1];
        if (e.kind == Extern::Kind::Communal || e.kind == Extern::Kind::LocalCommunal) {
            Place p = seg_place(m, e.seg, static_cast<int32_t>(e.off));
            p.image += disp;
            return p;
        }
        const auto it = symbols.find(e.name);
        if (it != symbols.end()) {
            if (count_resolved)
                ++info.resolved_externs;
            const OmfSegment& s = info.segments[it->second.first - 1];
            Place p;
            p.known = true;
            p.ext_name = e.name;
            p.image = static_cast<int64_t>(s.image_off) + it->second.second + disp;
            p.seg_value = s.seg_value;
            p.seg_number = s.number;
            return p;
        }
        Place p;
        p.external = true;
        p.ext_name = e.name;
        return p;
    }

    Place resolve_target(Module& m, const Fixup& f, bool count_resolved = true)
    {
        switch (f.target_method) {
        case 0: return seg_place(m, f.target_datum, f.disp);
        case 1: return group_place(m, f.target_datum, f.disp);
        case 2: return extern_place(m, f.target_datum, f.disp, count_resolved);
        case 4: return seg_place(m, f.target_datum, 0);
        case 5: return group_place(m, f.target_datum, 0);
        case 6: return extern_place(m, f.target_datum, 0, count_resolved);
        default:
            warn(std::format("module {}: unsupported fixup target method {}",
                             m.name, f.target_method));
            return Place{};
        }
    }

    Place resolve_frame(Module& m, const Fixup& f, const Place& target)
    {
        switch (f.frame_method) {
        case 0: return seg_place(m, f.frame_datum, 0);
        case 1: return group_place(m, f.frame_datum, 0);
        case 2: { // frame is the segment containing the external
            Place p = extern_place(m, f.frame_datum, 0, false);
            if (p.known && p.seg_number > 0) {
                const OmfSegment& s = info.segments[p.seg_number - 1];
                p.image = static_cast<int64_t>(s.image_off);
            }
            return p;
        }
        case 4: return seg_place(m, f.seg, 0); // segment holding the location
        case 5: { // frame of the target
            if (!target.known)
                return target;
            Place p = target;
            if (p.seg_number > 0)
                p.image = static_cast<int64_t>(info.segments[p.seg_number - 1].image_off);
            return p;
        }
        default:
            warn(std::format("module {}: unsupported fixup frame method {}",
                             m.name, f.frame_method));
            return Place{};
        }
    }

    OmfLoaded build()
    {
        // Communal (COMDEF) allocation: near communals share one BSS
        // segment per module, far communals get a segment each, as a
        // linker would lay them out.
        for (Module& m : modules) {
            int near_seg = 0;
            uint32_t near_off = 0;
            for (Extern& e : m.externs) {
                if (e.kind != Extern::Kind::Communal &&
                    e.kind != Extern::Kind::LocalCommunal)
                    continue;
                if (e.size > 0x10000)
                    warn(std::format("module {}: communal {} is larger than 64K",
                                     m.name, e.name));
                if (e.far) {
                    Seg s;
                    s.name = e.name;
                    s.cls = "BSS";
                    s.synthetic = true;
                    s.length = static_cast<uint32_t>(std::min<uint64_t>(e.size, 0x10000));
                    m.extra_segs.push_back(std::move(s));
                    e.seg = -static_cast<int>(m.extra_segs.size());
                    e.off = 0;
                } else {
                    if (near_seg == 0) {
                        Seg s;
                        s.name = "_COMMUNAL";
                        s.cls = "BSS";
                        s.synthetic = true;
                        m.extra_segs.push_back(std::move(s));
                        near_seg = -static_cast<int>(m.extra_segs.size());
                    }
                    near_off = (near_off + 1) & ~1u;
                    e.seg = near_seg;
                    e.off = near_off;
                    near_off += static_cast<uint32_t>(std::min<uint64_t>(e.size, 0x10000));
                    Seg& s = seg_at(m, near_seg);
                    s.length = std::max(s.length, std::min(near_off, 0x10000u));
                }
            }
        }

        // Number segments across all modules and lay them out in the
        // image: group members together in group order (so group-relative
        // offsets are the layout offsets), then the rest, module by module.
        std::vector<std::pair<Module *, int>> layout;
        int number = 0;
        for (Module& m : modules) {
            for (Seg& s : m.segs)
                s.number = ++number;
            for (Seg& s : m.extra_segs)
                s.number = ++number;
        }
        for (Module& m : modules) {
            std::set<int> placed;
            for (const Group& g : m.groups)
                for (const int member : g.members)
                    if (placed.insert(member).second)
                        layout.emplace_back(&m, member);
            for (size_t i = 1; i <= m.segs.size(); ++i)
                if (!placed.contains(static_cast<int>(i)))
                    layout.emplace_back(&m, static_cast<int>(i));
            for (size_t i = 1; i <= m.extra_segs.size(); ++i)
                layout.emplace_back(&m, -static_cast<int>(i));
        }
        uint64_t image_size = 0;
        for (auto& [mp, index] : layout) {
            Seg& s = seg_at(*mp, index);
            if (s.length > 0x10000)
                warn(std::format("module {}: segment {} is {} bytes; only the "
                                 "first 64K are addressed", mp->name, s.name, s.length));
            s.alloc = std::min(std::max(s.length, s.extent), 0x10000u);
            s.image_off = image_size;
            image_size += s.alloc;
            if (image_size > 64u * 1024 * 1024)
                corrupt("segments add up to more than 64 MiB");
        }
        OmfLoaded loaded;
        loaded.image.assign(static_cast<size_t>(image_size), 0);
        info.segments.resize(number);
        for (Module& m : modules) {
            auto fill = [&](Seg& s) {
                OmfSegment& os = info.segments[s.number - 1];
                os.number = s.number;
                os.seg_value = s.absolute ? s.frame
                                          : static_cast<uint16_t>(s.number);
                os.image_off = s.image_off;
                os.file_len = s.extent;
                os.alloc = s.alloc;
                os.addr_alloc = s.alloc;
                os.name = s.name;
                os.class_name = s.cls;
                os.module = m.name;
                os.align = s.align;
                os.combine = s.combine;
                os.code = is_code_segment(s);
                os.use32 = s.use32;
                os.debug = is_debug_segment(s);
                std::copy_n(s.bytes.begin(),
                            std::min<size_t>(s.bytes.size(), s.alloc),
                            loaded.image.begin() + static_cast<size_t>(s.image_off));
            };
            for (Seg& s : m.segs)
                fill(s);
            for (Seg& s : m.extra_segs)
                fill(s);
            for (const Group& g : m.groups) {
                OmfGroup og;
                og.name = g.name;
                for (const int member : g.members)
                    og.members.push_back(seg_at(m, member).number);
                info.groups.push_back(std::move(og));
                // DS:offset addressing through a group reaches the whole
                // group span from its first segment.
                if (!g.members.empty()) {
                    Seg& first = seg_at(m, g.members[0]);
                    uint64_t span_end = first.image_off;
                    for (const int member : g.members) {
                        const Seg& ms = seg_at(m, member);
                        span_end = std::max(span_end, ms.image_off + ms.alloc);
                    }
                    OmfSegment& os = info.segments[first.number - 1];
                    os.addr_alloc = std::max(os.addr_alloc,
                        static_cast<uint32_t>(std::min<uint64_t>(
                            span_end - first.image_off, 0x10000)));
                    if (upper(g.name) == "DGROUP" && info.dgroup_seg == 0)
                        info.dgroup_seg = os.seg_value;
                }
            }
        }

        // Publics and COMDAT symbols, for seeding and for resolving
        // externs between library members. First definition wins.
        for (Module& m : modules) {
            for (const Public& p : m.publics) {
                OmfPublic op;
                op.name = p.name;
                op.local = p.local;
                op.module = m.name;
                if (p.seg > 0) {
                    const Seg& s = seg_at(m, p.seg);
                    op.seg = info.segments[s.number - 1].seg_value;
                    op.off = p.off;
                    op.code = info.segments[s.number - 1].code;
                    op.seg_number = s.number;
                    op.image_off = s.image_off + p.off;
                } else if (p.group > 0) {
                    const Place place = group_place(m, p.group, static_cast<int32_t>(p.off));
                    op.seg = place.seg_value;
                    op.off = p.off;
                    op.code = info.segments[place.seg_number - 1].code;
                    op.seg_number = place.seg_number;
                    op.image_off = static_cast<uint64_t>(place.image);
                } else {
                    op.seg = p.frame;
                    op.off = p.off;
                }
                info.publics.push_back(op);
                if (!p.local && p.seg > 0) {
                    const int num = seg_at(m, p.seg).number;
                    if (!symbols.emplace(p.name, std::pair{num, p.off}).second)
                        warn(std::format("duplicate public {} ignored", p.name));
                }
            }
            for (const auto& [sym, where] : m.comdats) {
                const Seg& s = seg_at(m, where.first);
                OmfPublic op;
                op.name = sym;
                op.seg = info.segments[s.number - 1].seg_value;
                op.off = where.second;
                op.code = info.segments[s.number - 1].code;
                op.seg_number = s.number;
                op.image_off = s.image_off + where.second;
                op.module = m.name;
                if (std::ranges::none_of(info.publics, [&](const OmfPublic& q) {
                        return q.name == sym && q.seg == op.seg && q.off == op.off;
                    }))
                    info.publics.push_back(op);
                symbols.emplace(sym, std::pair{s.number, where.second});
            }
            for (const auto& [alias, substitute] : m.aliases) {
                info.aliases.emplace_back(alias, substitute);
                const auto it = symbols.find(substitute);
                if (it != symbols.end())
                    symbols.emplace(alias, it->second);
            }
        }

        // Apply fixups, then backpatches.
        std::set<std::string> unresolved;
        for (Module& m : modules) {
            for (const Fixup& f : m.fixups)
                apply_fixup(m, f, loaded, unresolved);
            for (const Bakpat& bp : m.bakpats)
                apply_bakpat(m, bp, loaded);
        }
        info.externs.assign(unresolved.begin(), unresolved.end());
        // Encounter order, not alphabetical: rebuild from the modules
        info.externs.clear();
        for (Module& m : modules)
            for (const Extern& e : m.externs)
                if (unresolved.contains(e.name) &&
                    !std::ranges::contains(info.externs, e.name))
                    info.externs.push_back(e.name);
        info.fixup_count = 0;
        info.bakpat_count = 0;
        for (Module& m : modules) {
            info.fixup_count += m.fixups.size();
            info.bakpat_count += m.bakpats.size();
            info.modules.push_back(m.name);
        }
        if (info.checksum_errors > 0)
            warn(std::format("{} record checksum{} wrong",
                             info.checksum_errors,
                             info.checksum_errors == 1 ? "" : "s"));

        // Entry point: MODEND start address, else first public in a code
        // segment, else the first code segment.
        bool have_entry = false;
        for (Module& m : modules) {
            if (!m.has_start)
                continue;
            Fixup f = m.start;
            f.seg = 1;
            const Place target = resolve_target(m, f, false);
            const Place frame = resolve_frame(m, f, target);
            if (target.known && frame.known) {
                loaded.cs = frame.seg_value;
                loaded.ip = static_cast<uint16_t>(target.image - frame.image);
                have_entry = true;
                break;
            }
            warn(std::format("module {}: start address does not resolve", m.name));
        }
        if (!have_entry) {
            // The lowest public in a code segment: usually the first
            // function in the module, whatever order PUBDEF listed them in
            const OmfPublic *first = nullptr;
            for (const OmfPublic& p : info.publics)
                if (p.code && (!first || p.seg < first->seg ||
                               (p.seg == first->seg && p.off < first->off)))
                    first = &p;
            if (first) {
                loaded.cs = first->seg;
                loaded.ip = static_cast<uint16_t>(first->off);
                have_entry = true;
            }
        }
        if (!have_entry) {
            for (const OmfSegment& s : info.segments) {
                if (s.code && !s.debug) {
                    loaded.cs = s.seg_value;
                    loaded.ip = 0;
                    have_entry = true;
                    break;
                }
            }
        }
        if (!have_entry && !info.segments.empty()) {
            loaded.cs = info.segments[0].seg_value;
            loaded.ip = 0;
        }
        loaded.info = std::move(info);
        return loaded;
    }

    void apply_fixup(Module& m, const Fixup& f, OmfLoaded& loaded,
                     std::set<std::string>& unresolved)
    {
        Seg& loc_seg = seg_at(m, f.seg);
        const int size = f.location == 0 || f.location == 4 ? 1
                       : f.location == 1 || f.location == 2 || f.location == 5 ? 2
                       : f.location == 3 ? 4
                       : f.location == 9 || f.location == 13 ? 4
                       : f.location == 11 ? 6 : 0;
        if (size == 0) {
            warn(std::format("module {}: unsupported fixup location type {}",
                             m.name, f.location));
            return;
        }
        if (static_cast<uint64_t>(f.loc) + size > loc_seg.alloc) {
            if (f.loc >= 0x10000)
                return; // past the addressed 64K, already warned
            corrupt(std::format("module {}: fixup at {}:{:#x} is outside the segment",
                                m.name, loc_seg.name, f.loc));
        }
        const uint64_t at = loc_seg.image_off + f.loc;
        const Place target = resolve_target(m, f);
        const Place frame = resolve_frame(m, f, target);
        const bool external = target.external || frame.external;
        const std::string& ext_name = target.external ? target.ext_name : frame.ext_name;
        info.fixups.push_back(OmfFixup{at, loc_seg.number, f.loc, size, f.location,
                                       f.self_rel, target.seg_number, external});
        if (external) {
            unresolved.insert(ext_name);
            info.import_at[at] = ext_name;
        } else if (f.self_rel && target.known && !target.ext_name.empty() &&
                   target.seg_number != loc_seg.number) {
            // A near branch to a symbol in another segment (a far COMDAT,
            // say) cannot be followed as a near branch: name it instead.
            info.import_at[at] = target.ext_name;
        }
        // The value the location holds: target offset from the frame
        // base, or, for an unresolved external, just the addend the
        // linker would have added to the external's address. The addend
        // may be in the record's displacement field (Microsoft style,
        // location zero) or already in the location (Borland/NASM
        // style, no displacement field): adding the location's current
        // contents handles both.
        int64_t value;
        if (f.self_rel) {
            value = target.known
                        ? target.image - static_cast<int64_t>(at) - size
                        : static_cast<int64_t>(f.disp) - size;
        } else if (target.known && frame.known) {
            value = target.image - frame.image;
        } else {
            value = f.disp;
        }
        auto get16 = [&](uint64_t off) {
            return static_cast<uint16_t>(loaded.image[off] |
                                         (loaded.image[off + 1] << 8));
        };
        auto get32 = [&](uint64_t off) {
            return static_cast<uint32_t>(get16(off)) |
                   (static_cast<uint32_t>(get16(off + 2)) << 16);
        };
        switch (f.location) {
        case 0: value += loaded.image[at]; break;
        case 4: value += static_cast<int64_t>(loaded.image[at]) << 8; break;
        case 1: case 5: case 3: value += get16(at); break;
        case 9: case 13: case 11: value += get32(at); break;
        default: break;
        }
        auto put16 = [&](uint64_t off, uint16_t v) {
            loaded.image[off] = static_cast<uint8_t>(v);
            loaded.image[off + 1] = static_cast<uint8_t>(v >> 8);
        };
        auto put32 = [&](uint64_t off, uint32_t v) {
            put16(off, static_cast<uint16_t>(v));
            put16(off + 2, static_cast<uint16_t>(v >> 16));
        };
        switch (f.location) {
        case 0: // low byte
            loaded.image[at] = static_cast<uint8_t>(value);
            break;
        case 4: // high byte
            loaded.image[at] = static_cast<uint8_t>(value >> 8);
            break;
        case 1: case 5: // offset
            put16(at, static_cast<uint16_t>(value));
            break;
        case 9: case 13: // 32-bit offset
            put32(at, static_cast<uint32_t>(value));
            break;
        case 2: // segment base
            put16(at, frame.seg_value);
            if (frame.known)
                loaded.reloc.insert(at);
            break;
        case 3: // far pointer 16:16
            put16(at, static_cast<uint16_t>(value));
            put16(at + 2, frame.seg_value);
            if (frame.known) {
                loaded.reloc.insert(at + 2);
                if (!info.segments[loc_seg.number - 1].code)
                    loaded.far_reloc.insert(at + 2);
            }
            break;
        case 11: // far pointer 16:32
            put32(at, static_cast<uint32_t>(value));
            put16(at + 4, frame.seg_value);
            if (frame.known) {
                loaded.reloc.insert(at + 4);
                if (!info.segments[loc_seg.number - 1].code)
                    loaded.far_reloc.insert(at + 4);
            }
            break;
        }
    }

    void apply_bakpat(Module& m, const Bakpat& bp, OmfLoaded& loaded)
    {
        Seg& s = seg_at(m, bp.seg);
        const int size = bp.loctype == 0 ? 1 : bp.loctype == 1 ? 2 : 4;
        if (static_cast<uint64_t>(bp.off) + size > s.alloc) {
            warn(std::format("module {}: backpatch outside segment {} ignored",
                             m.name, s.name));
            return;
        }
        const uint64_t at = s.image_off + bp.off;
        info.bakpats.push_back(OmfBakpat{at, s.number, bp.off, size});
        uint32_t v = 0;
        for (int i = 0; i < size; ++i)
            v |= static_cast<uint32_t>(loaded.image[at + i]) << (8 * i);
        v += bp.value;
        for (int i = 0; i < size; ++i)
            loaded.image[at + i] = static_cast<uint8_t>(v >> (8 * i));
    }
};

// Is there a plausible module header at `pos`? THEADR/LHEADR whose
// content is exactly a printable name, with a correct or zero checksum,
// followed by a known record type. Strict enough that a DOS program
// starting with the same bytes does not match.
bool module_header_at(const std::vector<uint8_t>& data, size_t pos, size_t limit)
{
    if (pos + 3 > limit)
        return false;
    const uint8_t type = data[pos];
    if (type != 0x80 && type != 0x82)
        return false;
    const size_t len = data[pos + 1] | (data[pos + 2] << 8);
    if (len < 3 || pos + 3 + len > limit)
        return false;
    const size_t name_len = data[pos + 3];
    if (name_len == 0 || len != name_len + 2)
        return false;
    const std::string name(reinterpret_cast<const char *>(&data[pos + 4]), name_len);
    if (!printable(name))
        return false;
    unsigned sum = 0;
    for (size_t i = 0; i < 3 + len; ++i)
        sum += data[pos + i];
    if ((sum & 0xff) != 0 && data[pos + 3 + len - 1] != 0)
        return false;
    const size_t next = pos + 3 + len;
    if (next >= limit)
        return false;
    static const std::set<int> known = {
        0x88, 0x8a, 0x8b, 0x8c, 0x8e, 0x90, 0x91, 0x94, 0x95, 0x96, 0x98, 0x99,
        0x9a, 0x9c, 0x9d, 0xa0, 0xa1, 0xa2, 0xa3, 0xb0, 0xb2, 0xb3, 0xb4, 0xb5,
        0xb6, 0xb7, 0xb8, 0xbc, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc8, 0xc9, 0xca};
    return known.contains(data[next]);
}

} // namespace

std::optional<OmfLoaded> try_load_omf(const std::vector<uint8_t>& data)
{
    Loader loader{data};
    if (!data.empty() && data[0] == 0xf0 && data.size() >= 16) {
        // Library: header record padded to the page size, modules on
        // page boundaries, a dictionary at the end (ignored here).
        const size_t page = (data[1] | (data[2] << 8)) + 3;
        const uint32_t dict_off = data[3] | (data[4] << 8) | (data[5] << 16) |
                                  (static_cast<uint32_t>(data[6]) << 24);
        const bool page_ok = page >= 16 && page <= 4096 && (page & (page - 1)) == 0;
        if (page_ok && dict_off <= data.size() &&
            module_header_at(data, page, data.size())) {
            loader.info.library = true;
            loader.info.description = "OMF library";
            size_t pos = page;
            while (pos < data.size() && pos < dict_off && data[pos] != 0xf1) {
                if (!module_header_at(data, pos, data.size()))
                    corrupt(std::format("library member at {:#x} is not an "
                                        "object module", pos));
                const size_t end = loader.parse_module(pos, data.size());
                pos = (end + page - 1) / page * page;
            }
            if (loader.modules.empty())
                return std::nullopt;
            return loader.build();
        }
        return std::nullopt;
    }
    if (!module_header_at(data, 0, data.size()))
        return std::nullopt;
    loader.info.description = "OMF object module";
    size_t pos = loader.parse_module(0, data.size());
    // Further modules may follow in the same file, after zero padding
    while (pos < data.size()) {
        size_t p = pos;
        while (p < data.size() && data[p] == 0)
            ++p;
        if (p >= data.size())
            break;
        if (!module_header_at(data, p, data.size()))
            corrupt(std::format("trailing data at {:#x} after MODEND", p));
        pos = loader.parse_module(p, data.size());
    }
    return loader.build();
}
