#include <fstream>
#include <cstdio>
#include <cstring>

#include "binary.h"

Binary::Binary(const Options &o)
{
    std::ifstream f(o.filename, std::ifstream::binary);

    if (!f.is_open()) {
        fprintf(stderr, "Error %s: No such file or directory\n", o.filename.c_str());
        exit(EXIT_FAILURE);
    }

    f.seekg (0, f.end);
    fsize = f.tellg();
    f.seekg (0, f.beg);

    if (fsize == 0) {
        fprintf(stderr, "Error %s: empty file\n", o.filename.c_str());
        f.close();
        exit(EXIT_FAILURE);
    }

    data.resize(fsize);

    f.read(reinterpret_cast<char*>(data.data()), fsize);

    if (!f) {
        fprintf(stderr, "Error %s: cannot read file\n", o.filename.c_str());
        exit(EXIT_FAILURE);
    }

    if (o.mz) {
        if (fsize < sizeof(Header)) {
            fprintf(stderr, "%s: File too small for a DOS MZ header\n", o.filename.c_str());
            exit(EXIT_FAILURE);
        }

        memcpy(&Header, data.data(), sizeof(Header));

        if (Header.signature != MZ_Signature) {
            fprintf(stderr, "%s: File format not recognized\n", o.filename.c_str());
            f.close();
            exit(EXIT_FAILURE);
        }

    }

    type = (o.mz ? Bin_type::Exe : Bin_type::Com);

    set_entry(o); // sets image and org, which relocate() needs
    set_exe_size(o);

    if (o.mz && Header.num_relocs)
        relocate(f);

    if (o.mz && o.hdr)
        disp_header();

    f.close();
}

void Binary::set_entry(const Options &o)
{
    image = 0;
    org = 0x100; // a .COM is loaded after the PSP

    if (o.mz) {
        image = static_cast<uint64_t>(Header.header_paragraphs) * 16;
        org = 0;

        if (image >= fsize) {
            fprintf(stderr, "%s: the MZ header covers the whole file\n", o.filename.c_str());
            exit(EXIT_FAILURE);
        }
    }

    if (o.entry) {
        // -e is an offset in the file
        if (o.ep >= fsize) {
            fprintf(stderr, "Entry point must be less than binary size\n");
            exit(EXIT_FAILURE);
        }

        if (o.ep < image) {
            fprintf(stderr, "Entry point is inside the MZ header\n");
            exit(EXIT_FAILURE);
        }

        entry = o.ep;

        uint32_t linear = to_linear(entry);
        uint32_t base = o.mz ? Header.cs * 16u : 0;

        // Keep the segment of the program if the address can be reached from it
        if (linear < base || linear - base > 0xffff)
            base = linear & ~0xffffu;

        entry_seg = base >> 4;
        entry_off = linear - base;
    } else if (o.mz) {
        entry_seg = Header.cs;
        entry_off = Header.ip;

        if (!to_file(entry_seg, entry_off, entry)) {
            fprintf(stderr, "Warning: entry point %04x:%04x is outside the file, using 0000:0000\n", entry_seg, entry_off);
            entry_seg = 0;
            entry_off = 0;
            entry = image;
        }
    } else {
        entry_seg = 0;
        entry_off = 0x100;
        entry = 0;
    }
}

bool Binary::to_file(uint16_t seg, uint16_t off, uint64_t& file) const
{
    uint32_t linear = (seg * 16u + off) & 0xfffff;

    if (linear < org)
        return false;

    uint64_t f = linear - org + image;

    if (f >= fsize)
        return false;

    file = f;
    return true;
}

std::string Binary::addr_str(uint16_t seg, uint16_t off) const
{
    char buf[16];

    if (type == Bin_type::Com && seg == 0)
        snprintf(buf, sizeof(buf), "0x%06x", off);
    else
        snprintf(buf, sizeof(buf), "%04x:%04x", seg, off);

    return buf;
}

void Binary::set_exe_size(const Options &o)
{
    if (o.mz) {
        // Computed step by step: a malformed header must not wrap around
        size_t image = Header.blocks_in_file * 512;
        size_t hdr_size = Header.header_paragraphs * 16;

        if (Header.bytes_in_last_block && Header.bytes_in_last_block < 512 && image >= 512)
            image -= (512 - Header.bytes_in_last_block);

        size = (image > hdr_size) ? image - hdr_size : 0;

        if (size > fsize)
            size = fsize;
    } else {
        size = fsize;
    }
}

void Binary::relocate(std::ifstream&)
{
    size_t count = Header.num_relocs;
    size_t rsize = count * sizeof(Relocation);

    // The table must lie inside the file, which is already loaded in `data`
    if (Header.reloc_table_offset > fsize || rsize > fsize - Header.reloc_table_offset) {
        fprintf(stderr, "Warning: relocation table is outside the file, ignored\n");
        return;
    }

    Reloc.resize(count);
    memcpy(Reloc.data(), &data[Header.reloc_table_offset], rsize);

    for (auto& x : Reloc) {
        uint64_t file = image + (x.segment << 4) + x.offset;

        if (file + 2 <= fsize)
            reloc.insert(file);
    }
}

void Binary::disp_header() const
{
    fprintf(stderr, "DOS Header:\n");
    fprintf(stderr, "Magic number                    0x%x\n", Header.signature);
    fprintf(stderr, "Bytes in last pages             0x%x\n", Header.bytes_in_last_block);
    fprintf(stderr, "Pages in file                   0x%x\n", Header.blocks_in_file);
    fprintf(stderr, "Relocations                     0x%x\n", Header.num_relocs);
    fprintf(stderr, "Size of header                  0x%x\n", Header.header_paragraphs);
    fprintf(stderr, "Minimum extra paragraphs        0x%x\n", Header.min_extra_paragraphs);
    fprintf(stderr, "Maximum extra paragraphs        0x%x\n", Header.max_extra_paragraphs);
    fprintf(stderr, "Initial ss:sp                   0x%x:0x%x\n", Header.ss, Header.sp);
    fprintf(stderr, "Checksum                        0x%x\n", Header.checksum);
    fprintf(stderr, "Initial cs:ip                   0x%x:0x%x\n", Header.cs, Header.ip);
    fprintf(stderr, "Address of relocation table     0x%x\n", Header.reloc_table_offset);
    fprintf(stderr, "Overlay number                  0x%x\n\n", Header.overlay_number);

    if (Header.num_relocs) {
        fprintf(stderr, "Relocations table:\n");
        fprintf(stderr, "\toffset:segment\n");

        for (auto& x : Reloc)
            fprintf(stderr, "\t0x%04x:0x%04x\n", x.offset, x.segment);

        fprintf(stderr, "Relocated words (file offsets):\n");
        for (auto& x : reloc)
            fprintf(stderr, "\t0x%06lx\n", x);

        fprintf(stderr, "_________________________________________\n\n");
    }
}
