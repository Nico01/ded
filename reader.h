#pragma once

#include <cstdint>
#include <span>

// Little-endian readers shared by the format loaders. The unchecked
// primitives are for callers that have already bounds-checked (the
// analyzer's read16 sites); the checked forms take the caller's own
// error action, because each loader reports truncation in its own
// words and that wording is part of its output.

namespace Reader {

[[nodiscard]] inline uint16_t le16(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

[[nodiscard]] inline uint32_t le32(const uint8_t *p)
{
    return le16(p) | (static_cast<uint32_t>(le16(p + 2)) << 16);
}

// Random access over a byte span. `fail` is called (and must not
// return) when a read runs past the end.
template <typename Fail>
struct Checked {
    std::span<const uint8_t> d;
    Fail fail;

    [[nodiscard]] bool fits(uint64_t at, uint64_t len) const
    {
        return at <= d.size() && len <= d.size() - at;
    }
    [[nodiscard]] uint16_t u16(uint64_t at) const
    {
        if (!fits(at, 2))
            fail();
        return le16(d.data() + at);
    }
    [[nodiscard]] uint32_t u32(uint64_t at) const
    {
        return u16(at) | (static_cast<uint32_t>(u16(at + 2)) << 16);
    }
};

// Sequential cursor over one record. `fail` is called (and must not
// return) when a read runs past the record end.
template <typename Fail>
struct Cursor {
    const uint8_t *p;
    const uint8_t *end;
    Fail fail;

    [[nodiscard]] bool done() const { return p >= end; }
    [[nodiscard]] size_t left() const { return static_cast<size_t>(end - p); }

    uint8_t u8()
    {
        if (left() < 1)
            fail();
        return *p++;
    }
    uint16_t u16()
    {
        if (left() < 2)
            fail();
        const uint16_t v = le16(p);
        p += 2;
        return v;
    }
    uint32_t u32()
    {
        if (left() < 4)
            fail();
        const uint32_t v = le32(p);
        p += 4;
        return v;
    }
};

} // namespace Reader
