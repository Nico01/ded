#ifndef DED_BINARY_H
#define DED_BINARY_H

#include <set>
#include <string>
#include <vector>
#include <cstdint>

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
    Bin_type type;
    std::vector<uint8_t> data;
    size_t fsize;
    size_t size;
    uint64_t entry;       // file offset of the entry point
    uint16_t entry_seg;   // entry point as segment:offset
    uint16_t entry_off;
    uint64_t image;       // file offset of the first byte of the load image
    uint32_t org;         // address that byte is loaded at (0x100 for a .COM)

    Binary(const Options &o);

    // Addresses are segment:offset, relative to the segment the program is
    // loaded at. Linear addresses are seg * 16 + off, wrapped at 1 MiB.
    bool to_file(uint16_t seg, uint16_t off, uint64_t& file) const;
    uint32_t to_linear(uint64_t file) const { return file - image + org; }
    std::string addr_str(uint16_t seg, uint16_t off) const;

    // File offsets of the words DOS adds the load segment to. A word listed
    // here holds a segment; the word before it, if any, is its offset.
    std::set<uint64_t> reloc;

    int get_paragraphs() const {
        return Header.header_paragraphs;
    }

private:
    const uint16_t MZ_Signature = 0x5A4D;

    struct {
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
    } Header;

    std::vector<Relocation> Reloc;

    void set_entry(const Options &o);
    void set_exe_size(const Options &o);
    void relocate(std::ifstream& f);
    void disp_header() const;
};


#endif // DED_BINARY_H
