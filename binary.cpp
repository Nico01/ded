#include <cstring>
#include <format>
#include <fstream>
#include <stdexcept>
#include <type_traits>

#include "binary.h"
#include "ne.h"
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
        // unpacking (and NE loading) off; -U/--no-unpack does the same on
        // its own, analysing the DOS stub of an NE file.
        if (!o.no_unpack && !o.entry) {
            if (auto n = try_load_ne(data)) {
                ne = std::move(n->info);
                ne_file_size = fsize();
                data = std::move(n->image);
                reloc = std::move(n->reloc);
                far_reloc = std::move(n->far_reloc);
                header.cs = n->cs;
                header.ip = n->ip;
                header.ss = n->ss;
                header.sp = n->sp;
                header.num_relocs = static_cast<uint16_t>(reloc.size());
            } else if (auto u = try_unpack(data)) {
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

    if (o.mz && header.num_relocs && packed.empty() && !ne)
        relocate();

    // For DOS every relocated word may be the segment half of a far pointer
    if (!ne)
        far_reloc = reloc;

    if (o.mz && o.hdr)
        disp_header();
}

void Binary::set_entry(const Options& o)
{
    image = 0;
    org = 0x100; // a .COM is loaded after the PSP

    if (o.mz) {
        // A decompressed or NE load image has no header in front of it
        image = (packed.empty() && !ne) ? static_cast<uint64_t>(header.header_paragraphs) * 16 : 0;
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
    if (ne) {
        // Segment values are NE segment numbers, not paragraphs: the image
        // is the segments concatenated, however large the total is.
        if (seg < 1 || seg > ne->segments.size())
            return std::nullopt;
        const NeSegment& s = ne->segments[seg - 1];
        if (off >= s.alloc)
            return std::nullopt;
        return s.image_off + off;
    }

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
    if (!o.mz || !packed.empty() || ne) {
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
    if (ne) {
        err("{} header:\n"
            "Module                          {}\n"
            "Flags                           {:#06x}{}\n"
            "Automatic data segment          {}\n"
            "Entry point (segment:offset)    {:04x}:{:04x}\n"
            "Initial stack (segment:offset)  {:04x}:{:04x}\n"
            "Relocation records              {} ({} OS fixups)\n\n",
            ne->description, ne->module_name.empty() ? "(unnamed)" : ne->module_name,
            ne->flags, ne->dll ? " (DLL)" : "", ne->autodata, header.cs, header.ip,
            header.ss, header.sp, ne->reloc_count, ne->osfixups);

        err("Segments:\n\t#\ttype\tfile bytes\talloc\tflags\n");
        for (const NeSegment& s : ne->segments)
            err("\t{}\t{}\t{}\t\t{}\t{:#06x}\n", s.number, s.code ? "code" : "data",
                s.file_len, s.alloc, s.flags);

        if (!ne->modules.empty()) {
            err("\nImported modules:\n");
            for (const std::string& m : ne->modules)
                err("\t{}\n", m);
        }
        if (!ne->imports.empty()) {
            err("\nImports ({}):\n", ne->imports.size());
            for (const std::string& i : ne->imports)
                err("\t{}\n", i);
        }
        if (!ne->entries.empty()) {
            err("\nEntry table ({} entries):\n", ne->entries.size());
            for (const NeEntryPoint& e : ne->entries)
                err("\t#{}\t{:04x}:{:04x}\t{}{}\n", e.ordinal, e.seg, e.off,
                    e.name.empty() ? "" : e.name, e.exported ? " (exported)" : "");
        }
        for (const std::string& w : ne->warnings)
            err("\nWarning: {}\n", w);
        err("_________________________________________\n\n");
        return;
    }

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
