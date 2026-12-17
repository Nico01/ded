#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Decompression of executables packed with LZEXE (0.90/0.91, including
// files whose signature has been scrubbed, detected structurally and
// reported as such) or PKLITE (1.00-2.01, small/large mode, with or
// without "extra" compression, including files whose copyright string
// and possibly version descriptor have been scrubbed, likewise detected
// structurally and reported as such). Bytes past the end of the packed
// structure (an overlay) are not analysed and are reported in the
// description, with their size.
// Implemented from the published format descriptions:
//   - LZEXE: the compressed-data format documented in the LZEXE manual
//     (pushbx.org/ecm/doc/lzexe.htm, section 8.2) and the stub/relocation
//     layout described at cosmodoc.org/topics/lzexe.
//   - PKLITE: J. Summers' "Notes on PKLITE format" (entropymine.wordpress.com,
//     parts 1-3 and 5), the ModdingWiki PKLite page and the OpenTESArena
//     PKLITE 1.12 specification (codebooks and stream layout); the stub
//     patterns used to detect copyright-scrubbed files are from the
//     identification section of fileformats.archiveteam.org/wiki/PKLITE.
// No code was taken from other unpackers.

struct Unpacked {
    std::string description;        // e.g. "LZEXE 0.91"
    std::vector<uint8_t> image;     // decompressed load image
    uint16_t cs = 0, ip = 0;        // original entry point
    uint16_t ss = 0, sp = 0;        // original stack
    std::set<uint64_t> reloc;       // offsets in image of relocated words
};

// If `data` is an MZ executable packed with a supported packer, decompress
// it. Returns nothing if it is not packed. Throws std::runtime_error if it
// is packed but corrupt, truncated or of an unsupported variant, so the
// caller never silently analyses the decompressor stub instead.
std::optional<Unpacked> try_unpack(const std::vector<uint8_t>& data);
