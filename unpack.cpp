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
// last packed byte.
std::string overlay_note(size_t packed_end, size_t file_size)
{
    if (packed_end >= file_size)
        return {};
    const size_t overlay = file_size - packed_end;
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
                                  uint16_t cs, uint16_t ip)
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
        if (compressed_paragraphs != cs || stub_size < reloc_offset ||
            stub + stub_size > data.size() || declared != stub + stub_size ||
            rd16(data, 0x0e) != static_cast<uint16_t>(
                cs + grow + (stub_size + 15) / 16))
            return std::nullopt;
        v91 = ip == 14;
        v90 = !v91;
        scrubbed = true;
    }

    const std::string who = (v91 ? "LZEXE 0.91" : "LZEXE 0.90") +
        std::string{scrubbed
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
    u.description += overlay_note(std::max(stub + stub_size, pos), data.size());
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
                                   uint16_t header_paragraphs)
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
        (scrubbed ? (descriptor_known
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
                        (scrubbed ? (descriptor_known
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
        if (require_exact_end && pos + 8 != data.size() &&
            pos + 8 != declared_size)
            fail(who + ": trailing data after the PKLITE footer");
        check_relocs(u, who.c_str());
        u.description += overlay_note(pos + 8, data.size());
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

} // namespace

std::optional<Unpacked> try_unpack(const std::vector<uint8_t>& data)
{
    if (data.size() < 0x20 || data[0] != 'M' || data[1] != 'Z')
        return std::nullopt;
    const uint16_t header_paragraphs = rd16(data, 8);
    const uint16_t ss = rd16(data, 0x0e);
    const uint16_t ip = rd16(data, 0x14);
    const uint16_t cs = rd16(data, 0x16);
    (void)ss;
    const size_t image = static_cast<size_t>(header_paragraphs) * 16;
    if (image >= data.size())
        return std::nullopt;

    if (auto u = try_lzexe(data, image, cs, ip))
        return u;
    return try_pklite(data, image, header_paragraphs);
}
