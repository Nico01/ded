#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binary.h"

// Support for NE (New Executable) files: the 16-bit segmented format of
// Windows 1.0-3.x and OS/2 1.x. An NE file starts with a DOS MZ stub whose
// e_lfanew field (offset 0x3c) points at the NE header; the program itself
// is a set of numbered code/data segments, with imports from other modules,
// exported entry points, and per-segment relocation records.
//
// The loader below builds a load image the rest of ded can analyse with its
// existing segment:offset machinery: segments are concatenated (each with
// its BSS zero fill up to the minimum allocation), a segment's number is
// used as its segment value, and relocations are applied to the image:
// internal far references point at the target segment number, imported
// far references get segment 0xffff (outside the image) and are remembered
// in NeInfo::import_at so calls through them can be annotated with the
// imported name instead of being followed.
//
// Implemented from the published format descriptions (OSDev wiki "NE"
// page and Microsoft's segmented executable header documentation).
// Resources are not parsed. PE/LE/LX signatures are recognised and
// reported as unsupported rather than analysed as a DOS stub.

struct NeLoaded {
    NeInfo info;
    std::vector<uint8_t> image; // segments concatenated, BSS zero-filled
    uint16_t cs = 0, ip = 0;    // entry point, cs is a segment number
    uint16_t ss = 0, sp = 0;    // initial stack, ss is a segment number
    std::set<uint64_t> reloc;     // image offsets of relocated segment words
    std::set<uint64_t> far_reloc; // subset: segment word of a far pointer
};

// If `data` is an NE executable, load it. Returns nothing for a plain DOS
// MZ executable. Throws std::runtime_error for a corrupt NE file and for
// PE/LE/LX files, so the caller never silently analyses the DOS stub.
std::optional<NeLoaded> try_load_ne(const std::vector<uint8_t>& data);
