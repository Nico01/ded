#include <cstring>
#include <format>
#include <fstream>
#include <stdexcept>
#include <type_traits>

#include "binary.h"
#include "unpack.h"
#include "utils.h"

namespace {

std::vector<uint8_t> read_file(const std::string& filename)
{
    std::ifstream f{filename, std::ifstream::binary};

    if (!f.is_open())
        throw std::runtime_error{std::format("Error {}: No such file or directory", filename)};

    f.seekg(0, f.end);
    const std::streamoff length = f.tellg();
    f.seekg(0, f.beg);

    if (length == 0)
        throw std::runtime_error{std::format("Error {}: empty file", filename)};

    std::vector<uint8_t> data(static_cast<size_t>(length));
    f.read(reinterpret_cast<char *>(data.data()), length);

    if (!f)
        throw std::runtime_error{std::format("Error {}: cannot read file", filename)};

    return data;
}

} // namespace

Binary::Binary(const Options& o)
    : type{o.mz ? Bin_type::Exe : Bin_type::Com}
    , data{read_file(o.filename)}
{
    if (o.mz) {
        if (fsize() < sizeof(MzHeader))
            throw std::runtime_error{std::format("{}: File too small for a DOS MZ header", o.filename)};

        static_assert(std::is_trivially_copyable_v<MzHeader>);
        std::memcpy(&header, data.data(), sizeof(header));

        if (header.signature != MZ_Signature)
            throw std::runtime_error{std::format("{}: File format not recognized", o.filename)};

        // An explicit -e points into the file as given, so it also turns
        // unpacking off; -U/--no-unpack does the same on its own.
        if (!o.no_unpack && !o.entry) {
            if (auto u = try_unpack(data)) {
                packed = u->description;
                packed_size = fsize();
                data = std::move(u->image);
                reloc = std::move(u->reloc);
                header.cs = u->cs;
                header.ip = u->ip;
                header.ss = u->ss;
                header.sp = u->sp;
                header.num_relocs = static_cast<uint16_t>(reloc.size());
            }
        }
    }

    set_entry(o); // sets image and org, which relocate() needs
    set_exe_size(o);

    if (o.mz && header.num_relocs && packed.empty())
        relocate();

    if (o.mz && o.hdr)
        disp_header();
}

void Binary::set_entry(const Options& o)
{
    image = 0;
    org = 0x100; // a .COM is loaded after the PSP

    if (o.mz) {
        // A decompressed image has no header in front of it any more.
        image = packed.empty() ? static_cast<uint64_t>(header.header_paragraphs) * 16 : 0;
        org = 0;

        if (image >= fsize())
            throw std::runtime_error{std::format("{}: the MZ header covers the whole file", o.filename)};
    }

    if (o.entry) {
        // -e is an offset in the file
        if (o.ep >= fsize())
            throw std::runtime_error{"Entry point must be less than binary size"};

        if (o.ep < image)
            throw std::runtime_error{"Entry point is inside the MZ header"};

        entry = o.ep;

        const uint32_t linear = to_linear(entry);
        uint32_t base = o.mz ? header.cs * 16u : 0;

        // Keep the segment of the program if the address can be reached from it
        if (linear < base || linear - base > 0xffff)
            base = linear & ~0xffffu;

        entry_seg = static_cast<uint16_t>(base >> 4);
        entry_off = static_cast<uint16_t>(linear - base);
    } else if (o.mz) {
        entry_seg = header.cs;
        entry_off = header.ip;

        if (const auto file = to_file(entry_seg, entry_off)) {
            entry = *file;
        } else {
            err("Warning: entry point {:04x}:{:04x} is outside the file, using 0000:0000\n",
                entry_seg, entry_off);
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

std::optional<uint64_t> Binary::to_file(uint16_t seg, uint16_t off) const
{
    const uint32_t linear = (seg * 16u + off) & 0xfffff;

    if (linear < org)
        return std::nullopt;

    const uint64_t file = linear - org + image;

    if (file >= fsize())
        return std::nullopt;

    return file;
}

std::string Binary::addr_str(uint16_t seg, uint16_t off) const
{
    if (type == Bin_type::Com && seg == 0)
        return std::format("{:#08x}", off); // 0x000100, as before

    return std::format("{:04x}:{:04x}", seg, off);
}

void Binary::set_exe_size(const Options& o)
{
    if (!o.mz || !packed.empty()) {
        size = fsize();
        return;
    }

    // Computed step by step: a malformed header must not wrap around
    size_t image_size = header.blocks_in_file * 512;
    const size_t hdr_size = header.header_paragraphs * 16;

    if (header.bytes_in_last_block && header.bytes_in_last_block < 512 && image_size >= 512)
        image_size -= (512 - header.bytes_in_last_block);

    size = (image_size > hdr_size) ? image_size - hdr_size : 0;

    if (size > fsize())
        size = fsize();
}

void Binary::relocate()
{
    const size_t count = header.num_relocs;
    const size_t rsize = count * sizeof(Relocation);

    // The table must lie inside the file, which is already loaded in `data`
    if (header.reloc_table_offset > fsize() || rsize > fsize() - header.reloc_table_offset) {
        err("Warning: relocation table is outside the file, ignored\n");
        return;
    }

    relocations.resize(count);
    std::memcpy(relocations.data(), &data[header.reloc_table_offset], rsize);

    for (const auto& x : relocations) {
        const uint64_t file = image + (x.segment << 4) + x.offset;

        if (file + 2 <= fsize())
            reloc.insert(file);
    }
}

void Binary::disp_header() const
{
    if (!packed.empty())
        err("Packed with {}, decompressed to {} bytes; header values below are "
            "the original program's\n\n", packed, fsize());
    err("DOS Header:\n"
        "Magic number                    {:#x}\n"
        "Bytes in last pages             {:#x}\n"
        "Pages in file                   {:#x}\n"
        "Relocations                     {:#x}\n"
        "Size of header                  {:#x}\n"
        "Minimum extra paragraphs        {:#x}\n"
        "Maximum extra paragraphs        {:#x}\n"
        "Initial ss:sp                   {:#x}:{:#x}\n"
        "Checksum                        {:#x}\n"
        "Initial cs:ip                   {:#x}:{:#x}\n"
        "Address of relocation table     {:#x}\n"
        "Overlay number                  {:#x}\n\n",
        header.signature, header.bytes_in_last_block, header.blocks_in_file, header.num_relocs,
        header.header_paragraphs, header.min_extra_paragraphs, header.max_extra_paragraphs,
        header.ss, header.sp, header.checksum, header.cs, header.ip,
        header.reloc_table_offset, header.overlay_number);

    if (!header.num_relocs)
        return;

    if (!packed.empty()) {
        err("Relocated words (offsets in the decompressed image):\n");
        for (const uint64_t x : reloc)
            err("\t{:#08x}\n", x);
        err("_________________________________________\n\n");
        return;
    }

    err("Relocations table:\n\toffset:segment\n");

    for (const auto& x : relocations)
        err("\t{:#06x}:{:#06x}\n", x.offset, x.segment);

    err("Relocated words (file offsets):\n");

    for (const uint64_t x : reloc)
        err("\t{:#08x}\n", x);

    err("_________________________________________\n\n");
}
