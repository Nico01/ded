#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "options.h"

struct Relocation {
    uint16_t offset;
    uint16_t segment;
};

enum class Bin_type {
    Com,
    Exe,
};

class Binary {
public:
    Bin_type type = Bin_type::Com;
    std::vector<uint8_t> data;
    size_t size = 0;              // size of the load image, from the header
    uint64_t entry = 0;           // file offset of the entry point
    uint16_t entry_seg = 0;       // entry point as segment:offset
    uint16_t entry_off = 0;
    uint64_t image = 0;           // file offset of the first byte of the load image
    uint32_t org = 0x100;         // address that byte is loaded at (0x100 for a .COM)

    // File offsets of the words DOS adds the load segment to. A word listed
    // here holds a segment; the word before it, if any, is its offset.
    std::set<uint64_t> reloc;

    // Set when the file was packed (LZEXE/PKLITE) and has been decompressed:
    // `data` then holds the decompressed load image, not the file contents.
    std::string packed;
    size_t packed_size = 0; // size of the packed file, when packed

    explicit Binary(const Options& o);

    [[nodiscard]] size_t fsize() const noexcept { return data.size(); }

    // Addresses are segment:offset, relative to the segment the program is
    // loaded at. Linear addresses are seg * 16 + off, wrapped at 1 MiB.
    // Nothing if the address is outside the file.
    [[nodiscard]] std::optional<uint64_t> to_file(uint16_t seg, uint16_t off) const;
    [[nodiscard]] uint32_t to_linear(uint64_t file) const noexcept
    {
        return static_cast<uint32_t>(file - image + org);
    }
    [[nodiscard]] std::string addr_str(uint16_t seg, uint16_t off) const;

private:
    static constexpr uint16_t MZ_Signature = 0x5A4D;

    struct MzHeader {
        uint16_t signature;
        uint16_t bytes_in_last_block;
        uint16_t blocks_in_file;
        uint16_t num_relocs;
        uint16_t header_paragraphs;
        uint16_t min_extra_paragraphs;
        uint16_t max_extra_paragraphs;
        uint16_t ss;
        uint16_t sp;
        uint16_t checksum;
        uint16_t ip;
        uint16_t cs;
        uint16_t reloc_table_offset;
        uint16_t overlay_number;
    };

    MzHeader header{};
    std::vector<Relocation> relocations;

    void set_entry(const Options& o);
    void set_exe_size(const Options& o);
    void relocate();
    void disp_header() const;
};
