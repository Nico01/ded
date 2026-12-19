#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "compiler.h"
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

// OMF (.obj/.lib) metadata, when the file is an object module or library.
// As with NE, a segment's index is used as its segment value (numbered
// across all modules of a library), so 0003:0123 is offset 0x123 in the
// third segment. Absolute segments keep their frame number instead.
struct OmfSegment {
    int number = 0;          // 1-based segment index across all modules
    uint16_t seg_value = 0;  // segment value used in addresses
    uint64_t image_off = 0;  // offset of the segment in the load image
    uint32_t file_len = 0;   // bytes of data placed in the segment
    uint32_t alloc = 0;      // bytes in the image, BSS zero fill included
    uint32_t addr_alloc = 0; // alloc, extended over its group for DS:offset
    std::string name;
    std::string class_name;
    std::string module;
    int align = 0;   // ACBP alignment field
    int combine = 0; // ACBP combination field
    bool code = true;
    bool use32 = false;
    bool debug = false;
};

struct OmfPublic {
    std::string name;
    uint16_t seg = 0; // segment value
    uint32_t off = 0;
    bool local = false;
    bool code = false; // in a code segment: seeded as an entry point
    int seg_number = 0; // global segment number, 0 for an absolute public
    uint64_t image_off = 0; // offset in the load image, when seg_number != 0
    std::string module;
};

// A linker-patched location, exposed for ded-siggen: the bytes a fixup
// covers are exactly the bytes that may differ once a library function
// is linked into a program, so they become wildcards in its signature.
struct OmfFixup {
    uint64_t image_off = 0;
    int seg_number = 0;        // segment holding the location
    uint32_t off = 0;          // offset of the location in that segment
    int size = 0;              // bytes the fixup patches
    int location = 0;          // OMF location type
    bool self_rel = false;
    int target_seg_number = 0; // segment of the target, 0 if external/none
    bool external = false;
};

struct OmfBakpat {
    uint64_t image_off = 0;
    int seg_number = 0;
    uint32_t off = 0;
    int size = 0;
};

struct OmfGroup {
    std::string name;
    std::vector<int> members; // segment numbers
};

struct OmfInfo {
    std::string description; // e.g. "OMF object module" / "OMF library"
    bool library = false;
    std::vector<std::string> modules; // module names, in order
    std::vector<OmfSegment> segments;
    std::vector<OmfGroup> groups;
    std::vector<OmfPublic> publics;
    std::vector<std::string> externs; // unresolved external names, encounter order
    // Image offset of an extern fixup location -> external name
    std::map<uint64_t, std::string> import_at;
    std::vector<std::string> warnings;
    std::vector<std::string> comments; // COMENT translator/model records
    std::vector<OmfFixup> fixups;      // every applied fixup location
    std::vector<OmfBakpat> bakpats;     // every applied backpatch location
    // ALIAS records: (alias name, substitute name)
    std::vector<std::pair<std::string, std::string>> aliases;
    int dgroup_seg = 0; // segment value of DGROUP's first segment, 0 if none
    size_t fixup_count = 0;
    size_t bakpat_count = 0;
    size_t resolved_externs = 0; // externs satisfied by another module
    size_t checksum_errors = 0;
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

    // Set when the file is an OMF object module or library: `data` then
    // holds the load image built from its segments, fixups applied.
    std::optional<OmfInfo> omf;
    size_t omf_file_size = 0; // size of the OMF file, when OMF

    // Compiler that produced the file, when the startup code, runtime
    // banner or OMF comment records identify it.
    std::optional<CompilerInfo> compiler;

    explicit Binary(const Options& o);

    // True when addresses are segment numbers into a concatenated segment
    // image (NE or OMF) rather than paragraphs of a DOS load image.
    [[nodiscard]] bool segmented() const noexcept { return ne || omf; }

    // A segment of a segmented image, for printing and linear sweep.
    struct SegView {
        int number;
        uint16_t seg_value;
        uint64_t image_off;
        uint32_t file_len;
        uint32_t alloc;
        bool code;
        std::string name; // "NAME CLASS" for OMF, empty for NE
    };
    [[nodiscard]] std::vector<SegView> segment_views() const;

    // Entry points nothing in the file necessarily calls: NE entry table
    // entries, OMF publics in code segments.
    struct SeedEntry {
        uint16_t seg;
        uint16_t off;
        std::string name;
        std::string xref;
    };
    [[nodiscard]] std::vector<SeedEntry> seed_entries() const;

    // Segment DS is assumed to hold when nothing sets it: the NE automatic
    // data segment, or the first segment of an OMF DGROUP.
    [[nodiscard]] std::optional<uint16_t> data_seg() const;

    // Name of the imported/external function fixed up at an image offset.
    [[nodiscard]] const std::string *import_name(uint64_t image_off) const;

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
