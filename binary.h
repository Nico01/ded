#pragma once

#include <cstdint>
#include <map>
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

// NE (16-bit Windows/OS/2) metadata, when the file is an NE executable.
// Segment numbers are used as segment values throughout ded, so an address
// like 0003:0123 is offset 0x123 in NE segment 3.
struct NeSegment {
    int number = 0;          // 1-based segment number
    uint64_t image_off = 0;  // offset of the segment in the load image
    uint32_t file_len = 0;   // bytes present in the file (after expansion)
    uint32_t alloc = 0;      // bytes in the image, BSS zero fill included
    uint16_t flags = 0;
    bool code = true;
};

struct NeEntryPoint {
    uint16_t seg = 0; // segment number
    uint16_t off = 0;
    int ordinal = 0;
    bool exported = false;
    std::string name; // from the resident/nonresident name tables, if any
};

struct NeInfo {
    std::string description; // e.g. "NE (Windows DLL)"
    std::string module_name;
    bool dll = false;
    uint16_t flags = 0;
    int target_os = 0;
    int autodata = 0; // automatic data segment number, 0 if none
    std::vector<NeSegment> segments;
    std::vector<NeEntryPoint> entries;
    std::vector<std::string> modules; // imported module names
    std::vector<std::string> imports; // unique imported names, encounter order
    // Image offset of an import fixup location -> "MODULE.Function"/"MODULE.#123"
    std::map<uint64_t, std::string> import_at;
    std::vector<std::string> warnings;
    size_t reloc_count = 0;
    size_t osfixups = 0;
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

    // Subset of `reloc`: segment words of far pointers in the data, which
    // the analysis follows as function pointers. For DOS this is all of
    // `reloc`, as before; for NE it excludes segment immediates in code
    // (`mov ax, DGROUP`), whose preceding word is an opcode, not an offset.
    std::set<uint64_t> far_reloc;

    // Set when the file was packed (LZEXE/PKLITE) and has been decompressed:
    // `data` then holds the decompressed load image, not the file contents.
    std::string packed;
    size_t packed_size = 0; // size of the packed file, when packed

    // Set when the file is an NE executable: `data` then holds the NE load
    // image (segments concatenated), not the file contents.
    std::optional<NeInfo> ne;
    size_t ne_file_size = 0; // size of the NE file, when NE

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
