#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "analyzer.h"
#include "binary.h"

// FLIRT-style library function recognition.
//
// A signature database is a text file, one signature per line, so it can
// be inspected, diffed and merged by hand:
//
//   ded-sig 1
//   # comment lines start with '#'
//   sig<TAB>names<TAB>length<TAB>pattern<TAB>crc32<TAB>fixups<TAB>
//       compiler<TAB>model<TAB>library<TAB>module
//
// `names` is a comma-separated list: several names only when they are
// known aliases of one function (publics at the same address, or an OMF
// ALIAS record). `length` is the function's total length in bytes.
// `pattern` is the first min(32, length) bytes in hex, with `??` for a
// byte the linker patches (a fixup location: near call displacement,
// far pointer, segment word, DGROUP offset, ...), which may therefore
// differ in a linked program. `crc32` is the standard CRC-32 of the
// invariant bytes after the pattern, linker-patched bytes excluded;
// `fixups` lists those patched ranges as comma-separated `offset:size`
// relative to the function start (or `-` when there are none), so the
// matcher knows which bytes of the remainder to skip. The last four
// fields are provenance metadata with spaces written as underscores.
//
// A label matches a signature when the pattern matches at the label,
// the whole function length fits in the image, and the CRC of the
// remainder agrees. ded-siggen generates databases from OMF .lib/.obj
// files, reusing ded's OMF loader: the FIXUPP records say exactly which
// bytes to wildcard.

namespace Flirt {

struct Signature {
    std::vector<std::string> names;
    uint32_t length = 0;
    std::vector<std::optional<uint8_t>> pattern; // nullopt = wildcard
    uint32_t crc = 0;
    std::vector<std::pair<uint32_t, uint32_t>> fixups; // (offset, size)
    std::string compiler;
    std::string model;
    std::string library;
    std::string module;
};

struct Database {
    std::vector<Signature> signatures;
    std::vector<std::string> files;
};

// CRC-32 (IEEE, as in zlib) of a byte range, skipping masked positions.
// `mask` may be empty; otherwise it is indexed like `bytes`.
uint32_t crc32(const uint8_t *bytes, size_t size, const std::vector<bool>& mask = {});

// Load one database file, appending to `db`. Throws std::runtime_error
// naming the file and line on anything malformed.
void load_database(const std::string& path, Database& db);

// One signature as a database line (no trailing newline).
std::string format_signature(const Signature& sig);

// Match signatures at the visited labels of an analysis result, renaming
// a label when exactly one name (or one alias set) matches. Several
// different names matching leaves the label alone and records the
// candidates. Labels that already have a name (main, NE exports, OMF
// publics) are not renamed. Only reached code is considered: a library
// function nothing reaches gets no label and is not reported.
void recognise(const Binary& b, Analyzer::Result& r, const Database& db);

} // namespace Flirt
