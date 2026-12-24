#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binary.h"

// Support for OMF object modules (.obj) and libraries (.lib): the
// relocatable format of Intel/Microsoft/Borland 16-bit compilers and
// assemblers. A module is a chain of records (THEADR, LNAMES, SEGDEF,
// GRPDEF, EXTDEF, PUBDEF, LEDATA/LIDATA, FIXUPP, MODEND, ...); a library
// is a page-sized header, modules on page boundaries, and a dictionary.
//
// The loader builds a load image the rest of ded can analyse with its
// existing segment:offset machinery, the same way the NE loader does:
// segments are concatenated (BSS and communal data zero-filled, iterated
// data expanded), a segment's index is used as its segment value, and
// fixups are applied to the image. Internal far references point at the
// target segment index, so calls between segments resolve; references to
// unresolved externals get segment 0xffff (outside the image) and are
// remembered in OmfInfo::import_at so call sites can be annotated with
// the external name instead of being followed. In a library, an external
// satisfied by a public in another member resolves to that public, as the
// linker would. Publics in code segments and the MODEND start address
// seed the analysis.
//
// Implemented from the published format descriptions (TIS Portable
// Formats Specification 1.1, "Relocatable Object Module Format", and
// Microsoft's OMF application note). Primarily 16-bit OMF: 32-bit record
// variants are parsed, but a Use32 segment is still decoded as 16-bit
// code and only its first 64K are addressed. Debug records (LINNUM,
// LINSYM, TYPDEF, CodeView $$SYMBOLS/$$TYPES segments) are not interpreted.

struct OmfLoaded {
    OmfInfo info;
    std::vector<uint8_t> image; // segments concatenated, BSS zero-filled
    uint16_t cs = 0, ip = 0;    // entry point, cs is a segment value
    std::set<uint64_t> reloc;     // image offsets of relocated segment words
    std::set<uint64_t> far_reloc; // subset: segment word of a far pointer
};

// If `data` is an OMF object module or library, load it. Returns nothing
// for anything else. Throws std::runtime_error for a file that is
// recognisably OMF but corrupt, so the caller never silently analyses
// the records as code.
std::optional<OmfLoaded> try_load_omf(const std::vector<uint8_t>& data);
