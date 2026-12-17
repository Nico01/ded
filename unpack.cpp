#include <algorithm>
#include <cstring>
#include <format>
#include <stdexcept>
#include <utility>

#include "unpack.h"

namespace {

constexpr size_t max_image = 16u << 20; // sanity cap, DOS programs are smaller

[[noreturn]] void fail(const std::string& msg)
{
    throw std::runtime_error{msg + " (use -U/--no-unpack to analyse the packed file as-is)"};
}

uint16_t rd16(const std::vector<uint8_t>& d, size_t pos)
{
    if (pos + 2 > d.size())
        fail("packed executable is truncated");
    return static_cast<uint16_t>(d[pos] | (d[pos + 1] << 8));
}

// Tag-bit reader shared by both formats: bits come from 16-bit little-endian
// words interleaved in the byte stream, least significant bit first. The
// next tag word is loaded as soon as the current one runs out, even if the
// following items are plain bytes; that is how the original decompressors
// behave and the stream layout depends on it.
struct Bit_reader {
    const std::vector<uint8_t>& data;
    size_t pos;          // next unread byte
    size_t end;          // one past the last byte of the compressed stream
    uint16_t tag = 0;
    int bits = 0;        // bits left in tag, 1..16 once started

    Bit_reader(const std::vector<uint8_t>& d, size_t start, size_t e)
        : data{d}, pos{start}, end{e}
    {
        refill();
    }

    void refill()
    {
        // Tolerate a short final word; byte() and the end-of-stream checks
        // still catch genuinely truncated streams.
        tag = 0;
        if (pos < end)
            tag = data[pos];
        if (pos + 1 < end)
            tag |= static_cast<uint16_t>(data[pos + 1] << 8);
        pos += 2;
        bits = 16;
    }

    int bit()
    {
        const int b = tag & 1;
        tag >>= 1;
        if (--bits == 0)
            refill();
        return b;
    }

    uint8_t byte()
    {
        if (pos >= end)
            fail("compressed stream is truncated");
        return data[pos++];
    }

    uint16_t word()
    {
        const uint16_t lo = byte();
        return static_cast<uint16_t>(lo | (byte() << 8));
    }
};

void copy_match(std::vector<uint8_t>& out, size_t offset, size_t length, const char* who)
{
    if (offset == 0 || offset > out.size())
        fail(std::format("{}: match offset {} with only {} bytes decompressed",
                         who, offset, out.size()));
    if (out.size() + length > max_image)
        fail(std::format("{}: decompressed image is implausibly large", who));
    for (size_t i = 0; i < length; ++i)
        out.push_back(out[out.size() - offset]);
}

void check_relocs(const Unpacked& u, const char* who)
{
    for (const uint64_t r : u.reloc)
        if (r + 2 > u.image.size())
            fail(std::format("{}: relocation at {:#x} is outside the decompressed image",
                             who, r));
    // The entry linear address wraps at 20 bits like a real 8086: a
    // COM-derived program packed as MZ can legitimately start at
    // fff0:0100, which is linear 0 (the PSP-relative COM entry).
    const uint32_t entry = (static_cast<uint32_t>(u.cs) * 16 + u.ip) & 0xfffff;
    if (entry >= u.image.size() && !u.image.empty())
        fail(std::format("{}: original entry point {:04x}:{:04x} is outside the "
                         "decompressed image", who, u.cs, u.ip));
}

// Bytes past the end of the packed structure are an overlay: data the
// packed program (typically an installer) reads from its own file, which
// decompression does not touch. Neither packer emits trailing padding:
// in every genuine sample the packed structure ends exactly at the size
// declared in the MZ header, and at the end of the file when there is
// no overlay. Any byte past that point, zero or not, is therefore
// reported rather than silently dropped. `packed_end` is one past the
// last packed byte. The one exception is a nested level (see
// try_unpack): the inner program's load image comes out of the outer
// decompression paragraph-padded, so up to 15 zero bytes past the
// inner packed structure are that padding, not an overlay.
std::string overlay_note(const std::vector<uint8_t>& data, size_t packed_end,
                         bool nested)
{
    if (packed_end >= data.size())
        return {};
    const size_t overlay = data.size() - packed_end;
    if (nested && overlay < 16 &&
        std::all_of(data.begin() + packed_end, data.end(),
                    [](uint8_t b) { return b == 0; }))
        return {};
    return std::format(", {} overlay byte{} not analysed", overlay,
                       overlay == 1 ? "" : "s");
}

// ---------------------------------------------------------------- LZEXE ---

std::vector<uint8_t> lzexe_decompress(const std::vector<uint8_t>& data, size_t start, size_t end,
                                      size_t* stream_end = nullptr)
{
    Bit_reader in{data, start, end};
    std::vector<uint8_t> out;

    for (;;) {
        if (in.bit()) { // 1: literal byte
            if (out.size() >= max_image)
                fail("LZEXE: decompressed image is implausibly large");
            out.push_back(in.byte());
            continue;
        }
        if (!in.bit()) { // 00xx: short match, length 2..5, offset 1..256
            const size_t length = 2 + static_cast<size_t>((in.bit() << 1) | in.bit());
            const size_t offset = 256 - in.byte();
            copy_match(out, offset, length, "LZEXE");
            continue;
        }
        // 01: combined distance/length word
        const uint16_t w = in.word();
        const size_t offset = 8192 - (((w >> 11) & 0x1f) << 8 | (w & 0xff));
        const unsigned length_code = (w >> 8) & 7;
        if (length_code) {
            copy_match(out, offset, length_code + 2, "LZEXE");
            continue;
        }
        const uint8_t b = in.byte();
        if (b == 0)
            break; // end of stream
        if (b == 1)
            continue; // segment-normalisation marker, nothing to do here
        copy_match(out, offset, static_cast<size_t>(b) + 1, "LZEXE");
    }
    if (stream_end)
        *stream_end = in.pos;
    return out;
}

// First and last 32 bytes of the fixed decompressor code of each LZEXE
// version (the code between the private stub header and the relocation
// table is byte-identical in every genuine sample). Used only to detect
// files whose "LZ09"/"LZ91" signature at 0x1c has been scrubbed, which
// does happen in the wild; see the structural checks in try_lzexe below.
constexpr uint8_t lzexe_stub91_head[] = {
    0x06, 0x0e, 0x1f, 0x8b, 0x0e, 0x0c, 0x00, 0x8b, 0xf1, 0x4e, 0x89, 0xf7,
    0x8c, 0xdb, 0x03, 0x1e, 0x0a, 0x00, 0x8e, 0xc3, 0xfd, 0xf3, 0xa4, 0x53,
    0xb8, 0x2b, 0x00, 0x50, 0xcb, 0x2e, 0x8b, 0x2e,
};
constexpr uint8_t lzexe_stub91_tail[] = {
    0x8b, 0x3e, 0x04, 0x00, 0x8b, 0x36, 0x06, 0x00, 0x01, 0xc6, 0x01, 0x06,
    0x02, 0x00, 0x2d, 0x10, 0x00, 0x8e, 0xd8, 0x8e, 0xc0, 0x31, 0xdb, 0xfa,
    0x8e, 0xd6, 0x8b, 0xe7, 0xfb, 0x2e, 0xff, 0x2f,
};
constexpr uint8_t lzexe_stub90_head[] = {
    0x06, 0x0e, 0x1f, 0x8b, 0x0e, 0x0c, 0x00, 0x8b, 0xf1, 0x4e, 0x89, 0xf7,
    0x8c, 0xdb, 0x03, 0x1e, 0x0a, 0x00, 0x8e, 0xc3, 0xb4, 0x00, 0x31, 0xed,
    0xfd, 0xac, 0x01, 0xc5, 0xaa, 0xe2, 0xfa, 0x8b,
};
constexpr uint8_t lzexe_stub90_tail[] = {
    0x02, 0x00, 0x2d, 0x10, 0x00, 0x8e, 0xd8, 0x8e, 0xc0, 0x31, 0xdb, 0xfa,
    0x8e, 0xd6, 0x8b, 0xe7, 0xfb, 0x2e, 0xff, 0x2f, 0x43, 0x52, 0x43, 0x20,
    0x45, 0x72, 0x72, 0x6f, 0x72, 0x0d, 0x0a, 0x24,
};

std::optional<Unpacked> try_lzexe(const std::vector<uint8_t>& data, size_t image,
                                  uint16_t cs, uint16_t ip, bool nested)
{
    if (data.size() < 0x20)
        return std::nullopt;
    bool v91 = std::memcmp(&data[0x1c], "LZ91", 4) == 0;
    bool v90 = std::memcmp(&data[0x1c], "LZ09", 4) == 0;
    const size_t stub = image + static_cast<size_t>(cs) * 16;

    // Without the signature, accept the file as LZEXE only if it matches
    // the packer's output layout exactly: a 2-paragraph header with no
    // relocations of its own, entry at the fixed stub code (matched at
    // both ends), the compressed module ending exactly where the stub
    // begins, the initial SS the packer computes from the stub header,
    // and the declared file size ending exactly at the end of the stub.
    // The decompression below then has to end exactly at the stub (zero
    // paragraph padding aside) and the relocation table exactly at the
    // end of the stub, with entry point and relocations inside the
    // image. An ordinary executable does not satisfy this; one that
    // does is an LZEXE file in everything but the signature. Anything
    // failing a check here is simply not LZEXE and is analysed as-is,
    // while a file passing them all is treated as LZEXE, so a corrupt
    // one is reported instead of silently analysing its stub.
    bool scrubbed = false;
    if (!v91 && !v90) {
        if (image != 0x20 || rd16(data, 6) != 0 || rd16(data, 0x10) != 0x80 ||
            rd16(data, 0x18) != 0x1c || rd16(data, 0x1a) != 0)
            return std::nullopt;
        const size_t reloc_offset = ip == 14 ? 344 : ip == 18 ? 413 : 0;
        if (reloc_offset == 0 || stub + reloc_offset > data.size())
            return std::nullopt;
        const uint8_t* head = ip == 14 ? lzexe_stub91_head : lzexe_stub90_head;
        const uint8_t* tail = ip == 14 ? lzexe_stub91_tail : lzexe_stub90_tail;
        if (std::memcmp(&data[stub + ip], head, 32) != 0 ||
            std::memcmp(&data[stub + reloc_offset - 32], tail, 32) != 0)
            return std::nullopt;
        const uint16_t compressed_paragraphs = rd16(data, stub + 8);
        const uint16_t grow = rd16(data, stub + 10);
        const uint16_t stub_size = rd16(data, stub + 12);
        const size_t declared = rd16(data, 2) == 0
            ? static_cast<size_t>(rd16(data, 4)) * 512
            : static_cast<size_t>(rd16(data, 4) - 1) * 512 + rd16(data, 2);
        // At a nested level the declared size is the paragraph-padded
        // inner load image (see try_unpack), so it may run up to 15
        // zero bytes past the end of the stub.
        const bool size_ok = declared == stub + stub_size ||
            (nested && declared > stub + stub_size &&
             declared < stub + stub_size + 16 &&
             std::all_of(data.begin() + stub + stub_size,
                         data.begin() + declared,
                         [](uint8_t b) { return b == 0; }));
        if (compressed_paragraphs != cs || stub_size < reloc_offset ||
            stub + stub_size > data.size() || !size_ok ||
            rd16(data, 0x0e) != static_cast<uint16_t>(
                cs + grow + (stub_size + 15) / 16))
            return std::nullopt;
        v91 = ip == 14;
        v90 = !v91;
        scrubbed = true;
    }

    const std::string who = (v91 ? "LZEXE 0.91" : "LZEXE 0.90") +
        std::string{scrubbed && !nested
                        ? " (signature missing, detected from the decompressor stub)"
                        : ""};
    const size_t hdr_size = v91 ? 14 : 18;
    if (ip < hdr_size || stub + hdr_size > data.size())
        fail(std::format("{}: decompressor stub is outside the file", who));

    Unpacked u;
    u.description = who;
    u.ip = rd16(data, stub);
    u.cs = rd16(data, stub + 2);
    u.sp = rd16(data, stub + 4);
    u.ss = rd16(data, stub + 6);
    const size_t compressed = static_cast<size_t>(rd16(data, stub + 8)) * 16;
    const size_t stub_size = rd16(data, stub + 12);
    if (compressed == 0 || image + compressed > data.size())
        fail(std::format("{}: compressed size in the stub header is implausible", who));

    size_t stream_end = 0;
    u.image = lzexe_decompress(data, image,
                               scrubbed ? stub
                                        : std::min(data.size(), image + compressed + 16),
                               &stream_end);
    if (scrubbed) {
        // The stream must terminate in the last paragraph before the
        // stub, with only the packer's zero padding after it.
        bool padding = stream_end <= stub && stub - stream_end < 16;
        for (size_t i = stream_end; padding && i < stub; ++i)
            padding = data[i] == 0;
        if (!padding || u.image.empty())
            fail(std::format("{}: compressed stream does not end at the "
                             "decompressor stub", who));
    }

    // Compressed relocation table, right after the decompressor code.
    size_t pos = stub + (v91 ? 344 : 413);
    const size_t reloc_end = std::min(data.size(), stub + stub_size);
    if (pos >= reloc_end)
        fail(std::format("{}: relocation table is outside the file", who));

    if (v91) {
        // Distances from the previous fixup; 0 + word is a long distance,
        // 0 + 0 steps the segment by 0xfff paragraphs, 0 + 1 ends the table.
        uint64_t cur = 0;
        for (;;) {
            if (pos >= reloc_end)
                fail("LZEXE 0.91: relocation table is truncated");
            const uint8_t b = data[pos++];
            if (b) {
                cur += b;
                u.reloc.insert(cur);
                continue;
            }
            const uint16_t w = rd16(data, pos);
            pos += 2;
            if (w == 1)
                break;
            if (w == 0) {
                cur += 0xfff0;
                continue;
            }
            cur += w;
            u.reloc.insert(cur);
        }
    } else {
        // The 0.90 table is 16 fixed frames, one per 64K of image, with
        // no segment word: for frame f, a u16 count followed by that
        // many u16 offsets, each relocation at linear f*0x10000+offset.
        // (Verified against genuine 0.90 samples; this differs from the
        // 0.91 delta scheme above and from EXEPACK-style groups.)
        for (uint64_t frame = 0; frame < 16; ++frame) {
            if (pos + 2 > reloc_end)
                fail("LZEXE 0.90: relocation table is truncated");
            const uint16_t count = rd16(data, pos);
            pos += 2;
            if (pos + static_cast<size_t>(count) * 2 > reloc_end)
                fail("LZEXE 0.90: relocation table is truncated");
            for (uint16_t i = 0; i < count; ++i) {
                const uint16_t offset = rd16(data, pos);
                pos += 2;
                u.reloc.insert(frame * 0x10000 + offset);
            }
        }
    }
    if (scrubbed && pos != stub + stub_size)
        fail(std::format("{}: relocation table does not end at the end of "
                         "the decompressor stub", who));

    check_relocs(u, who.c_str());
    // The packed file ends at the end of the stub (the relocation table
    // ends there too in genuine files; take the later of the two so a
    // stub_size understating the table cannot turn its tail into a
    // phantom overlay). Anything past it is an overlay. This also
    // covers the signature-less path above, whose checks already pin
    // the declared MZ size to the end of the stub while allowing the
    // file itself to be longer.
    u.description += overlay_note(data, std::max(stub + stub_size, pos), nested);
    return u;
}

// --------------------------------------------------------------- PKLITE ---

// Prefix codebooks. Each entry is the codeword (first bit read is the most
// significant digit shown) and the value it decodes to; -1 is "special".
struct Code {
    const char* bits;
    int value;
};

constexpr Code pklite_lengths_small[] = {
    {"010", 2}, {"00", 3}, {"100", 4}, {"101", 5}, {"1100", 6},
    {"1101", 7}, {"1110", 8}, {"1111", 9}, {"011", -1},
};

constexpr Code pklite_lengths_large[] = {
    {"10", 2}, {"11", 3}, {"000", 4}, {"0010", 5}, {"0011", 6},
    {"0100", 7}, {"01010", 8}, {"01011", 9}, {"01100", 10},
    {"011010", 11}, {"011011", 12}, {"0111010", 13}, {"0111011", 14},
    {"0111100", 15}, {"01111010", 16}, {"01111011", 17},
    {"01111100", 18}, {"011111010", 19}, {"011111011", 20},
    {"011111100", 21}, {"011111101", 22}, {"011111110", 23},
    {"011111111", 24}, {"011100", -1},
};

constexpr Code pklite_offsets[] = {
    {"1", 0}, {"0000", 1}, {"0001", 2}, {"00100", 3}, {"00101", 4},
    {"00110", 5}, {"00111", 6}, {"010000", 7}, {"010001", 8},
    {"010010", 9}, {"010011", 10}, {"010100", 11}, {"010101", 12},
    {"010110", 13}, {"0101110", 14}, {"0101111", 15}, {"0110000", 16},
    {"0110001", 17}, {"0110010", 18}, {"0110011", 19}, {"0110100", 20},
    {"0110101", 21}, {"0110110", 22}, {"0110111", 23}, {"0111000", 24},
    {"0111001", 25}, {"0111010", 26}, {"0111011", 27}, {"0111100", 28},
    {"0111101", 29}, {"0111110", 30}, {"0111111", 31},
};

template <size_t N>
int decode(Bit_reader& in, const Code (&table)[N])
{
    char bits[16];
    size_t n = 0;
    for (;;) {
        if (n >= sizeof(bits) - 1)
            fail("PKLITE: invalid Huffman code in compressed stream");
        bits[n++] = static_cast<char>('0' + in.bit());
        bits[n] = '\0';
        for (const Code& c : table)
            if (std::strcmp(bits, c.bits) == 0)
                return c.value;
    }
}

// The first bytes of the decompressor stub, which starts at the load
// image, for each PKLITE era (the two wildcard words are sizes that vary
// per file). Used only to detect files whose copyright string at 0x1e
// has been scrubbed or changed to hide the packer, which does happen in
// the wild; see the structural checks in try_pklite below. Patterns from
// the identification section of the PKLITE page at
// fileformats.archiveteam.org.
constexpr int pklite_stub_patterns[][16] = {
    // 1.00-1.05 (and the PKWARE-internal 1.10)
    {0xb8, -1, -1, 0xba, -1, -1, 0x8c, 0xdb, 0x03, 0xd8,
     0x3b, 0x1e, 0x02, 0x00, 0x73, -1},
    // 1.12-1.13 (and some PKWARE-internal 1.20)
    {0xb8, -1, -1, 0xba, -1, -1, 0x05, 0x00, 0x00, 0x3b,
     0x06, 0x02, 0x00, 0x73, -1, -1},
    // 1.14-1.15 (and some PKWARE-internal 1.20)
    {0xb8, -1, -1, 0xba, -1, -1, 0x05, 0x00, 0x00, 0x3b,
     0x06, 0x02, 0x00, 0x72, -1, -1},
    // 1.50-2.01
    {0x50, 0xb8, -1, -1, 0xba, -1, -1, 0x05, 0x00, 0x00,
     0x3b, 0x06, 0x02, 0x00, 0x72, -1},
};

// Index into pklite_stub_patterns, or -1 if the stub does not match.
int pklite_stub_era(const std::vector<uint8_t>& data, size_t image)
{
    for (size_t era = 0; era < std::size(pklite_stub_patterns); ++era) {
        bool match = image + 16 <= data.size();
        for (size_t i = 0; match && i < 16; ++i) {
            const int want = pklite_stub_patterns[era][i];
            match = want < 0 || data[image + i] == want;
        }
        if (match)
            return static_cast<int>(era);
    }
    return -1;
}

// Whether a version descriptor is consistent with a stub era, so that it
// can be trusted when the copyright string is missing. A descriptor that
// is absent, scrubbed or inconsistent is not trusted: the extra/large
// combination is then inferred from the unique exact decoding instead,
// and the version is reported as unknown rather than invented.
bool pklite_descriptor_consistent(unsigned major, unsigned minor, int era)
{
    switch (era) {
    case 0:
        return major == 1 && (minor <= 5 || minor == 10);
    case 1:
        return major == 1 && (minor == 12 || minor == 13 || minor == 20);
    case 2:
        return major == 1 && (minor == 14 || minor == 15 || minor == 20);
    default:
        return (major == 1 && minor == 50) ||
               (major == 2 && (minor == 0 || minor == 1));
    }
}

std::optional<Unpacked> try_pklite(const std::vector<uint8_t>& data, size_t image,
                                   uint16_t header_paragraphs, bool nested)
{
    if (data.size() < 0x24)
        return std::nullopt;
    // Version descriptor at 0x1c, copyright string at 0x1e.
    const unsigned minor = data[0x1c];
    const unsigned major = data[0x1d] & 0x0f;
    const bool copyright =
        std::memcmp(&data[0x1e], "PKLITE", 6) == 0 ||
        std::memcmp(&data[0x1e], "PKlite", 6) == 0;

    // Without the copyright string, accept the file as PKLITE only if it
    // matches the packer's output layout exactly: the fixed entry point
    // fff0:0100, at most one relocation of its own, and a decompressor
    // stub of one of the known eras at the start of the load image. The
    // decoding below then has to end exactly at the end of the packed
    // structure (stream, relocation table and 8-byte footer), with
    // entry point and relocations inside the image, and be the only
    // candidate that does; bytes past the footer are an overlay (see
    // overlay_note), accepted under the exactness rules at decode_at
    // below. An ordinary executable does not satisfy this; one that does
    // is a PKLITE file in everything but the copyright string (and
    // possibly the version descriptor, which is trusted only if it is
    // consistent with the stub era). Anything failing the layout checks
    // here is simply not PKLITE and is analysed as-is, while a file
    // passing them is treated as PKLITE, so a corrupt or unsupported
    // one is reported instead of silently analysing its stub.
    bool scrubbed = false;
    bool descriptor_known = copyright && (major == 1 || major == 2);
    if (!copyright) {
        const int era = pklite_stub_era(data, image);
        if (rd16(data, 6) > 1 || rd16(data, 0x14) != 0x100 ||
            rd16(data, 0x16) != 0xfff0 || era < 0)
            return std::nullopt;
        scrubbed = true;
        descriptor_known = (data[0x1d] & 0xc0) == 0 &&
                           pklite_descriptor_consistent(major, minor, era);
    } else if (!descriptor_known) {
        return std::nullopt;
    }

    const std::string version = descriptor_known
        ? std::format("PKLITE {}.{:02}", major, minor)
        : "PKLITE";
    const std::string who = version +
        (scrubbed && !nested ? (descriptor_known
                         ? " (copyright missing, detected from the decompressor stub)"
                         : " (copyright and version descriptor missing, "
                           "detected from the decompressor stub)")
                  : "");
    if (descriptor_known && major == 1 && (minor == 10 || minor == 20))
        fail(who + ": this variant (PKWARE-internal 1.10/1.20) uses different "
                   "codebooks and is not supported");

    // The compressed data follows the decompressor's lookup tables, whose
    // tail is a distinctive byte sequence; search for it near the entry
    // point. With "extra" compression in v1.15 the tables are scrambled
    // and the signature is absent; see the trial decoding below.
    static constexpr uint8_t signature[] = {
        0x01, 0x02, 0x00, 0x00, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    };
    size_t start = 0;
    const size_t search_from = std::min(data.size(), image + 336);
    const size_t search_to = std::min(data.size(), image + 850);
    for (size_t i = search_from; i + sizeof(signature) <= search_to; ++i) {
        if (std::memcmp(&data[i], signature, sizeof(signature)) == 0) {
            start = (i + 23 + 15) & ~size_t{15};
            break;
        }
    }
    // PKLITE 1.15 with "extra" compression scrambles the stub tables, so
    // the signature above is not present and the paragraph count at
    // image+0x4e (the documented fallback) points into scrambled data.
    // In that case (and when the copyright string is missing and the
    // version descriptor cannot be trusted) the compressed data is
    // located by trial below: every paragraph-aligned offset in the
    // stub area is decoded, and a candidate is accepted only if the
    // stream, the relocation table and the 8-byte footer together end
    // exactly at the end of the packed file, with entry point and
    // relocations inside the image.
    //
    // The packed file normally ends at the end of the file, but an
    // overlay may follow the footer. Where the candidate is uniquely
    // determined (signature and descriptor present, scrubbed or not)
    // the overlay is simply whatever follows the footer. Where the
    // candidate is found by trial, the exact end is the discriminator
    // between offsets and extra/large combinations, so it is kept
    // exact: the footer must end at the end of the file or at the size
    // declared in the MZ header, which is where an overlay appended
    // without rewriting the header begins. A trial-decoded file whose
    // header was rewritten to include its overlay therefore still
    // fails to decode, as before.
    const size_t declared_size = rd16(data, 2) == 0
        ? static_cast<size_t>(rd16(data, 4)) * 512
        : static_cast<size_t>(rd16(data, 4) - 1) * 512 + rd16(data, 2);
    auto decode_at = [&](size_t start, bool require_exact_end, bool extra,
                         bool large) -> Unpacked {
        Bit_reader in{data, start, data.size()};
        Unpacked u;
        u.description = version + (extra ? ", extra" : "") +
                        (large ? ", large" : ", small") +
                        (scrubbed && !nested ? (descriptor_known
                                         ? " (copyright missing, detected from "
                                           "the decompressor stub)"
                                         : " (copyright and version descriptor "
                                           "missing, detected from the "
                                           "decompressor stub)")
                                  : "");

        for (;;) {
            if (!in.bit()) { // 0: literal byte
                uint8_t b = in.byte();
                if (extra)
                    b ^= static_cast<uint8_t>(in.bits); // bits left in tag word
                if (u.image.size() >= max_image)
                    fail(who + ": decompressed image is implausibly large");
                u.image.push_back(b);
                continue;
            }
            const int code = large ? decode(in, pklite_lengths_large)
                                   : decode(in, pklite_lengths_small);
            size_t length;
            if (code >= 0) {
                length = static_cast<size_t>(code);
            } else { // special length
                const uint8_t b = in.byte();
                if (b == 0xff)
                    break; // end of stream
                if (b == 0xfe && large)
                    continue; // segment-normalisation marker
                if (b > 252)
                    fail(who + ": uncompressed-region feature is not supported");
                length = static_cast<size_t>(b) + (large ? 25 : 10);
            }
            const size_t high = (length == 2) ? 0 : static_cast<size_t>(decode(in, pklite_offsets));
            const size_t offset = (high << 8) | in.byte();
            copy_match(u.image, offset, length, who.c_str());
        }

        // Compressed relocation table, then an 8-byte footer with the original
        // SS:SP and CS:IP.
        size_t pos = in.pos;
        if (extra) {
            uint32_t segment = 0;
            for (;;) {
                const uint16_t count = rd16(data, pos);
                pos += 2;
                if (count == 0xffff)
                    break;
                for (uint16_t i = 0; i < count; ++i) {
                    const uint16_t offset = rd16(data, pos);
                    pos += 2;
                    u.reloc.insert(static_cast<uint64_t>(segment) * 16 + offset);
                }
                segment += 0xfff;
            }
        } else {
            for (;;) {
                if (pos >= data.size())
                    fail(who + ": relocation table is truncated");
                const uint8_t count = data[pos++];
                if (count == 0)
                    break;
                const uint16_t segment = rd16(data, pos);
                pos += 2;
                for (uint8_t i = 0; i < count; ++i) {
                    const uint16_t offset = rd16(data, pos);
                    pos += 2;
                    u.reloc.insert(static_cast<uint64_t>(segment) * 16 + offset);
                }
            }
        }
        u.ss = rd16(data, pos);
        u.sp = rd16(data, pos + 2);
        u.cs = rd16(data, pos + 4);
        u.ip = rd16(data, pos + 6);
        // At a nested level the footer may be followed by up to 15
        // zero bytes of paragraph padding (see try_unpack).
        const bool padding = nested && pos + 8 < data.size() &&
            data.size() - (pos + 8) < 16 &&
            std::all_of(data.begin() + pos + 8, data.end(),
                        [](uint8_t b) { return b == 0; });
        if (require_exact_end && pos + 8 != data.size() &&
            pos + 8 != declared_size && !padding)
            fail(who + ": trailing data after the PKLITE footer");
        check_relocs(u, who.c_str());
        u.description += overlay_note(data, pos + 8, nested);
        return u;
    };

    const bool extra = (data[0x1d] & 0x10) != 0;
    const bool large = (data[0x1d] & 0x20) != 0;
    if (start != 0 && !scrubbed)
        return decode_at(start, false, extra, large);
    if (start != 0 && descriptor_known) {
        // Copyright missing but descriptor and table signature present:
        // the candidate is uniquely determined, so decode it and report
        // any bytes past the footer as an overlay, as in the signed
        // case above. The structural checks so far (stub era, entry
        // point, descriptor consistent with the era, table signature,
        // valid stream, entry and relocations inside the image) are
        // what keep an ordinary executable out; trailing bytes cannot
        // create any of them.
        Unpacked u = decode_at(start, false, extra, large);
        if (u.image.empty())
            fail(who + ": decompressed image is empty");
        return u;
    }

    // Trial decoding: the table signature is absent (scrambled tables),
    // or the version descriptor is missing or untrusted, so the
    // extra/large combination is unknown and all four are tried. A
    // candidate is accepted only if it ends exactly at the end of the
    // packed file (see declared_size above), and only if it is the
    // single distinct result.
    std::vector<Unpacked> found;
    auto try_candidate = [&](size_t candidate, bool cand_extra, bool cand_large) {
        if (candidate <= image || candidate >= data.size() || found.size() > 1)
            return;
        try {
            Unpacked u = decode_at(candidate, true, cand_extra, cand_large);
            if (u.image.empty())
                return;
            for (const Unpacked& other : found)
                if (other.description == u.description &&
                    other.image == u.image && other.reloc == u.reloc &&
                    other.cs == u.cs && other.ip == u.ip &&
                    other.ss == u.ss && other.sp == u.sp)
                    return;
            found.push_back(std::move(u));
        } catch (const std::runtime_error&) {
            // Not a valid decoding; keep looking.
        }
    };
    std::vector<size_t> candidates;
    if (start != 0)
        candidates.push_back(start);
    if (image + 0x4f <= data.size()) {
        const long paras = static_cast<long>(header_paragraphs) + data[image + 0x4e] - 0x10;
        if (paras > 0)
            candidates.push_back(static_cast<size_t>(paras) * 16);
    }
    for (size_t candidate = image + 256;
         candidate < data.size() && candidate <= image + 1024; candidate += 16)
        candidates.push_back(candidate);
    for (const size_t candidate : candidates) {
        if (descriptor_known) {
            try_candidate(candidate, extra, large);
        } else {
            for (const bool cand_extra : {false, true})
                for (const bool cand_large : {false, true})
                    try_candidate(candidate, cand_extra, cand_large);
        }
        if (found.size() > 1)
            break;
    }
    if (found.size() == 1)
        return found.front();
    if (found.size() > 1)
        fail(who + (descriptor_known
                        ? ": compressed data location is ambiguous"
                        : ": decompression is ambiguous"));
    if (scrubbed)
        fail(who + ": cannot decode the compressed data (unsupported "
                   "variant, overlay or corrupt file)");
    fail(who + ": cannot locate the compressed data");
}

// -------------------------------------------------------------- EXEPACK ---

// Microsoft EXEPACK (LINK /EXEPACK, or the standalone EXEPACK.EXE) does
// not put its header at a fixed file offset: the packed data comes
// first in the load image, then a small variable block, then the
// decompressor stub, its "Packed file is corrupt" message and the
// packed relocation table. The MZ entry point is the stub, and the
// variable block immediately precedes it, so the MZ IP field is the
// size of the variable block: 16 or 18 bytes in the common variants
// (the 16-byte form has no skip_len), 20 in one known Microsoft
// LINK.EXE/LIB.EXE variant with an extra zero word. The block ends
// with the signature "RB" (Reuben Borman), which together with the IP
// value identifies the format; the remaining fields are read from the
// end of the block so all three sizes parse the same way:
//
//   +0  real IP, +2 real CS, +4 mem_start (zero in the file),
//   +6  exepack_size: variable block + stub + message + relocation
//       table, in bytes,
//   then, from the end: "RB", skip_len (absent in the 16-byte form,
//       where it is 1), dest_len, real SS, real SP. dest_len is the
//       unpacked size in paragraphs plus skip_len-1: the stub sets
//       its source segment to the variable block's segment minus
//       skip_len and its destination segment to mem_start+dest_len
//       minus skip_len, both at offset 15, so the stream ends
//       skip_len-1 paragraphs before the variable block and the
//       unpacked image is dest_len-(skip_len-1) paragraphs. skip_len
//       above 1 is rare (the packer uses it when the packed and
//       unpacked sizes are close, so in-place decompression cannot
//       overwrite the stream before reading it), but genuine: a
//       fresh EXEPACK 4.06 packing of Zortech MAKE.EXE has
//       skip_len 2.
//
// The packed stream is read backwards from just before the variable
// block (skip_len-1 paragraphs of gap may intervene): 0xff padding to a
// paragraph boundary, then commands, each a marker byte 0xb0/0xb1 (fill
// run) or 0xb2/0xb3 (literal run) preceded in the file by a length word
// and, for a fill, the fill byte; the low bit of the marker marks the
// last command. Decompression also runs backwards, onto the packed
// image itself: when the last command is done, the bytes before the
// source and destination positions are the uncompressed prefix of the
// program, already in place, so the two remaining counts must agree
// exactly. The relocation table is 16 groups, one per 64K frame, each
// a count word followed by that many offset words. Its start is not
// stored anywhere (it depends on the stub variant), so it is located
// by exact-end validation: the start whose 16 groups end exactly at
// the end of the packed structure, with every relocation inside the
// unpacked image. That is unique in every genuine sample; the error
// message and the stub epilogue that precedes it are used only to
// break a tie, so a translated or erased message does not matter.
// One genuine exception to "inside the image": a program whose MZ
// relocation table points outside its declared load image (the
// Microsoft C 5.0 sample LIFE.EXE, whose relocations reach into the
// CodeView debug data EXEPACK omits) keeps those relocations in the
// packed table. They are inert -- the stub adds the load segment to
// memory past the image -- so if no start validates with every
// relocation inside, a start validating on exact end alone is
// accepted, the outside relocations are dropped, and the banner
// says how many.
//
// Without the "RB" signature the file is accepted only if the whole
// structure validates exactly (layout, stream, prefix agreement,
// unique relocation table, declared MZ size ending at the packed
// structure or at the end of the file), and is reported as detected
// structurally. An ordinary executable does not satisfy this.
Unpacked exepack_decode(const std::vector<uint8_t>& data, size_t image,
                        uint16_t cs, uint16_t ip, bool scrubbed, bool nested)
{
    const std::string who = "EXEPACK" +
        std::string{scrubbed && !nested
                        ? " (signature missing, detected from the decompressor stub)"
                        : ""};
    const size_t entry = image + static_cast<size_t>(cs) * 16 + ip;
    const size_t vars = entry - ip;
    const uint16_t exepack_size = rd16(data, vars + 6);
    const size_t packed_end_of_file = vars + exepack_size;
    const uint16_t skip_len = ip >= 18 ? rd16(data, vars + ip - 4) : 1;
    // dest_len, real SS and real SP sit just before skip_len (or
    // before "RB" in the 16-byte form, which has no skip_len).
    const size_t tail = vars + ip - (ip >= 18 ? 4 : 2);
    const size_t dest_len = static_cast<size_t>(rd16(data, tail - 2)) * 16;
    const size_t skip_bytes = static_cast<size_t>(skip_len - 1) * 16;

    Unpacked u;
    u.ip = rd16(data, vars);
    u.cs = rd16(data, vars + 2);
    u.ss = rd16(data, tail - 4);
    u.sp = rd16(data, tail - 6);
    if (skip_len == 0 || dest_len <= skip_bytes ||
        dest_len - skip_bytes > max_image ||
        packed_end_of_file > data.size() || vars < image ||
        skip_bytes >= vars - image)
        fail(who + ": header fields are implausible");
    const size_t image_len = dest_len - skip_bytes;
    const size_t packed_end = vars - skip_bytes;

    // Decompress backwards. src and dst are one-past-the-end positions.
    u.image.assign(image_len, 0);
    size_t src = packed_end;
    while (src > image && data[src - 1] == 0xff)
        --src; // paragraph padding after the last command
    size_t dst = image_len;
    for (;;) {
        if (src <= image)
            fail(who + ": compressed stream is truncated");
        const uint8_t command = data[--src];
        if ((command & 0xfe) != 0xb0 && (command & 0xfe) != 0xb2)
            fail(std::format("{}: invalid command byte {:#04x} in compressed stream",
                             who, command));
        if (src < image + 2)
            fail(who + ": compressed stream is truncated");
        const size_t length = (static_cast<size_t>(data[src - 1]) << 8) | data[src - 2];
        src -= 2;
        if (length > dst)
            fail(who + ": compressed stream overruns the unpacked image");
        if ((command & 0xfe) == 0xb0) {
            if (src <= image)
                fail(who + ": compressed stream is truncated");
            const uint8_t fill = data[--src];
            dst -= length;
            std::fill_n(u.image.begin() + dst, length, fill);
        } else {
            if (length > src - image)
                fail(who + ": compressed stream is truncated");
            src -= length;
            dst -= length;
            std::copy_n(data.begin() + src, length, u.image.begin() + dst);
        }
        if (command & 1)
            break;
    }
    // The uncompressed prefix is already in place at the start of the
    // load image; source and destination must have the same amount of
    // it left.
    if (src - image != dst)
        fail(who + ": compressed stream does not end at the start of the image");
    std::copy_n(data.begin() + image, dst, u.image.begin());

    // Locate the relocation table by exact-end validation (see above):
    // first requiring every relocation inside the image, then, only
    // if that finds nothing, on exact end alone.
    auto find_candidates = [&](bool strict) {
        std::vector<size_t> found;
        for (size_t start = entry; start + 32 <= packed_end_of_file; ++start) {
            size_t pos = start;
            bool ok = true;
            for (uint64_t frame = 0; ok && frame < 16; ++frame) {
                if (pos + 2 > packed_end_of_file)
                    ok = false;
                else {
                    const uint16_t count = rd16(data, pos);
                    pos += 2;
                    if (pos + static_cast<size_t>(count) * 2 > packed_end_of_file)
                        ok = false;
                    else
                        for (uint16_t i = 0; ok && i < count; ++i, pos += 2)
                            ok = !strict ||
                                 frame * 0x10000 + rd16(data, pos) + 2 <= image_len;
                }
            }
            if (ok && pos == packed_end_of_file)
                found.push_back(start);
        }
        return found;
    };
    std::vector<size_t> candidates = find_candidates(true);
    if (candidates.empty())
        candidates = find_candidates(false);
    if (candidates.empty())
        fail(who + ": relocation table not found");
    size_t reloc_start = candidates.front();
    if (candidates.size() > 1) {
        // Tie-break with the error message, or the epilogue byte
        // sequence that precedes it in every known stub variant: the
        // table starts right after the 22-byte message.
        static constexpr char message[] = "Packed file is corrupt";
        static constexpr uint8_t epilog[] = {0xcd, 0x21, 0xb8, 0xff, 0x4c, 0xcd, 0x21};
        size_t hint = 0;
        for (size_t i = entry; i + sizeof(message) - 1 <= packed_end_of_file; ++i)
            if (std::memcmp(&data[i], message, sizeof(message) - 1) == 0)
                hint = i + sizeof(message) - 1;
        if (hint == 0)
            for (size_t i = entry; i + sizeof(epilog) <= packed_end_of_file; ++i)
                if (std::memcmp(&data[i], epilog, sizeof(epilog)) == 0)
                    hint = i + sizeof(epilog) + 22;
        if (std::count(candidates.begin(), candidates.end(), hint) != 1)
            fail(who + ": relocation table location is ambiguous");
        reloc_start = hint;
    }
    size_t pos = reloc_start;
    size_t outside = 0;
    for (uint64_t frame = 0; frame < 16; ++frame) {
        const uint16_t count = rd16(data, pos);
        pos += 2;
        for (uint16_t i = 0; i < count; ++i, pos += 2) {
            const uint64_t reloc = frame * 0x10000 + rd16(data, pos);
            if (reloc + 2 <= image_len)
                u.reloc.insert(reloc);
            else
                ++outside;
        }
    }

    check_relocs(u, who.c_str());
    u.description = std::format("EXEPACK ({}-byte decompressor stub){}",
                                reloc_start - entry,
                                scrubbed && !nested
                                    ? " (signature missing, detected from "
                                      "the decompressor stub)"
                                    : "");
    if (outside)
        u.description += std::format(
            ", {} relocation{} outside the unpacked image ignored",
            outside, outside == 1 ? "" : "s");
    u.description += overlay_note(data, packed_end_of_file, nested);
    return u;
}

std::optional<Unpacked> try_exepack(const std::vector<uint8_t>& data, size_t image,
                                    uint16_t cs, uint16_t ip, bool nested)
{
    if (ip != 16 && ip != 18 && ip != 20)
        return std::nullopt;
    const size_t entry = image + static_cast<size_t>(cs) * 16 + ip;
    if (entry > data.size() || entry < ip || entry - ip < image)
        return std::nullopt;
    const bool signature = std::memcmp(&data[entry - 2], "RB", 2) == 0;
    if (signature) {
        // "RB" before an entry point 16/18/20 bytes into its segment is
        // the documented identification; still require the layout to
        // be sane before committing, so an ordinary executable that
        // happens to have those bytes is analysed as-is. A file that
        // passes and then fails to decode is a corrupt EXEPACK file
        // and is reported, never silently analysed as its stub.
        const size_t vars = entry - ip;
        const uint16_t exepack_size = rd16(data, vars + 6);
        if (rd16(data, 6) != 0 || exepack_size < ip + 200)
            return std::nullopt;
        if (vars + exepack_size > data.size())
            fail("EXEPACK: packed file is truncated");
        return exepack_decode(data, image, cs, ip, false, nested);
    }
    // No signature: trial-decode, accepting only an exact structural
    // match (see exepack_decode), with the packed file's usual MZ
    // fields and the declared size ending at the packed structure or
    // at the end of the file (an overlay the header does or does not
    // declare). Anything else is simply not EXEPACK.
    if (rd16(data, 6) != 0 || rd16(data, 0x10) != 0x80)
        return std::nullopt;
    const size_t declared = rd16(data, 2) == 0
        ? static_cast<size_t>(rd16(data, 4)) * 512
        : static_cast<size_t>(rd16(data, 4) - 1) * 512 + rd16(data, 2);
    try {
        Unpacked u = exepack_decode(data, image, cs, ip, true, nested);
        const size_t packed_end = entry - ip + rd16(data, entry - ip + 6);
        if (declared != packed_end && declared != data.size())
            return std::nullopt;
        return u;
    } catch (const std::runtime_error&) {
        return std::nullopt;
    }
}

// One level of unpacking. `nested` is set for levels past the first
// (see try_unpack): the inner program's MZ header is synthesised
// there, so the header signatures LZEXE and PKLITE put in it are
// gone and those formats are recognised structurally, exactly as
// for a scrubbed file, but without reporting the signature as
// missing -- at a nested level its absence is expected, not
// scrubbing. The entry point, stack and relocation count in the
// synthesised header are the outer level's restored values, which
// are the inner program's own, so the structural checks that use
// them (LZEXE's initial SS, PKLITE's fixed entry point and single
// relocation, EXEPACK's zero relocations and SP of 128) remain
// genuine evidence.
std::optional<Unpacked> unpack_once(const std::vector<uint8_t>& data, bool nested)
{
    if (data.size() < 0x20 || data[0] != 'M' || data[1] != 'Z')
        return std::nullopt;
    const uint16_t header_paragraphs = rd16(data, 8);
    const uint16_t ip = rd16(data, 0x14);
    const uint16_t cs = rd16(data, 0x16);
    const size_t image = static_cast<size_t>(header_paragraphs) * 16;
    if (image >= data.size())
        return std::nullopt;

    try {
        if (auto u = try_lzexe(data, image, cs, ip, nested))
            return u;
        if (auto u = try_pklite(data, image, header_paragraphs, nested))
            return u;
    } catch (const std::runtime_error&) {
        // EXEPACK keeps the bytes at 0x1c.. of the header it was
        // given, so an EXEPACK-packed LZEXE or PKLITE file still
        // carries the inner packer's signature there (genuine
        // EXEPACK 4.06 does pack some LZEXE files; the Zortech
        // FG samples are an example). That signature is not the
        // outer format: if the file is a valid EXEPACK file, that
        // is the outer level and the signature's format is the
        // inner one, found by the recursion in try_unpack. Only
        // if it is not EXEPACK either is the original error --
        // a corrupt file of the signed format -- reported.
        if (auto u = try_exepack(data, image, cs, ip, nested))
            return u;
        throw;
    }
    return try_exepack(data, image, cs, ip, nested);
}

} // namespace

std::optional<Unpacked> try_unpack(const std::vector<uint8_t>& data)
{
    auto u = unpack_once(data, false);
    if (!u)
        return std::nullopt;

    // A packed program may itself be packed: EXEPACK over LZEXE is
    // produced by the genuine packer (above), and the other orders
    // are constructible the same way, so follow the chain. The
    // inner program's load image is what the outer level restored;
    // its MZ header is not part of that image, so synthesise the
    // 2-paragraph header the structural detectors expect, carrying
    // the restored entry point, stack and relocation count. Each
    // level then has to validate exactly as a scrubbed file does
    // (stub bytes, stream ending exactly at the stub or footer,
    // relocation table ending exactly, entry and relocations
    // inside the image), with up to 15 zero bytes of paragraph
    // padding allowed past the inner packed structure, since the
    // outer image is paragraph-padded. A level that does not
    // validate is the original program and ends the chain; a level
    // that is recognised but corrupt or unsupported is reported,
    // as at the top level, rather than silently analysing its
    // stub. Four levels is far past anything genuine and bounds
    // the work on a crafted file.
    auto synthesise = [](const Unpacked& level) {
        std::vector<uint8_t> inner(0x20, 0);
        inner[0] = 'M';
        inner[1] = 'Z';
        const size_t total = 0x20 + level.image.size();
        auto put16 = [&inner](size_t pos, uint16_t value) {
            inner[pos] = static_cast<uint8_t>(value);
            inner[pos + 1] = static_cast<uint8_t>(value >> 8);
        };
        put16(2, static_cast<uint16_t>(total % 512));
        put16(4, static_cast<uint16_t>((total + 511) / 512));
        put16(6, static_cast<uint16_t>(std::min<size_t>(level.reloc.size(), 0xffff)));
        put16(8, 2); // header paragraphs
        put16(0x0e, level.ss);
        put16(0x10, level.sp);
        put16(0x14, level.ip);
        put16(0x16, level.cs);
        put16(0x18, 0x1c); // relocation table offset
        inner.insert(inner.end(), level.image.begin(), level.image.end());
        return inner;
    };
    for (int level = 1; level < 4; ++level) {
        auto next = unpack_once(synthesise(*u), true);
        if (!next)
            return u;
        next->description = u->description + ", then " + next->description;
        u = std::move(next);
    }
    // Four levels followed; say so if there is a fifth, rather than
    // presenting the fourth level's stub as the original program.
    try {
        if (unpack_once(synthesise(*u), true))
            u->description += ", further packing not followed";
    } catch (const std::runtime_error&) {
        u->description += ", further packing not followed";
    }
    return u;
}
