#pragma once

// User annotations, Ghidra-style: mark data as code, mark code as
// data, rename a label, attach a comment. They live in a text file,
// one annotation per line, tab-separated like the --sig and --proto
// formats, so the file is diffable and editable by hand:
//
//   code<TAB>0000:0295
//   data<TAB>0000:1000<TAB>64
//   name<TAB>0000:0295<TAB>my_main
//   comment<TAB>0000:0295<TAB>entry point of the installer
//
// Addresses are written as ded prints them: segment:offset in hex
// (for NE/OMF the segment is the segment number), or a plain 0x
// offset for a .COM (segment 0). The data length is decimal or 0x
// hex and defaults to 1 byte. Blank lines and lines starting with
// '#' are ignored. Anything malformed is rejected with file:line.
//
// Semantics (see README): `code` seeds the traversal at the address
// as a function entry, marked as a user annotation; `data` forces a
// byte range to print as data even when reached -- user data wins
// over reachability, over seeds and over a `code` annotation on the
// same address; `name` renames the label everywhere and wins over
// FLIRT, inferred and compiler names (the library provenance stays
// in the comment); `comment` prints above the address. Duplicate
// user names are rejected; a user name colliding with an existing
// label -- a library, export, public or generated name (`sub_...`,
// `.start`) -- is made unique with an address suffix, without ever
// taking another user name. Two names for one address are rejected
// when loaded together; through segment aliases (or a GUI sidecar
// over a --annot file) the later one wins with a warning. An address
// outside the image is a warning, not an error: the annotation is
// skipped and reported, the rest still applies.

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "binary.h"

namespace Analyzer {
struct Result;
}

namespace Annot {

enum class Kind { Code, Data, Name, Comment };

struct Entry {
    Kind kind;
    uint16_t seg = 0;
    uint16_t off = 0;
    bool plain = false;      // address was a plain 0x offset (segment 0)
    uint32_t length = 1;     // Data only
    std::string text;        // Name: identifier; Comment: the comment
    std::string source;      // "file:line" it came from, for errors
};

struct Set {
    std::vector<Entry> entries;
    std::vector<std::string> files; // files loaded, in order

    [[nodiscard]] bool empty() const { return entries.empty(); }
};

// Parse and append one annotation file. Throws std::runtime_error
// with "file:line: ..." on anything malformed, including a duplicate
// user name. A missing file throws like the other loaders.
void load_file(const std::string& path, Set& set);

// Parse one annotation from its fields (the GUI builds entries this
// way). `source` labels errors. Throws on malformed input.
Entry parse_entry(Kind kind, const std::string& address, const std::string& text,
                  uint32_t length, const std::string& source);

// True when `name` is a label identifier ded can print as one token.
bool valid_name(const std::string& name);

// Write the set back out in the file format (the GUI sidecar).
// Throws std::runtime_error when the file cannot be written.
void save_file(const std::string& path, const Set& set);

// Annotations resolved against one binary image: file offsets, ready
// for the analyser. Entries whose address is outside the image land
// in `warnings` and are skipped.
struct Resolved {
    struct Seed {
        uint64_t file;
        uint16_t seg;
        uint16_t off;
        std::string source; // "file:line", for warnings
    };
    struct Text {
        uint16_t seg;
        uint16_t off;
        std::string text;
        std::string source; // "file:line", for warnings
    };

    std::vector<Seed> code; // user-forced function entries
    // Forced-data byte ranges [begin, end) in the image, merged
    std::vector<std::pair<uint64_t, uint64_t>> data_ranges;
    std::map<uint64_t, Text> names;    // file offset -> user name
    std::map<uint64_t, Text> comments; // file offset -> user comment
    std::vector<std::string> warnings;
    size_t name_count = 0;
    size_t comment_count = 0;

    [[nodiscard]] bool empty() const
    {
        return code.empty() && data_ranges.empty() && names.empty() &&
               comments.empty();
    }
    [[nodiscard]] bool is_data(uint64_t file) const;
    // True when [file, file+size) touches a forced-data range
    [[nodiscard]] bool touches_data(uint64_t file, uint64_t size) const;
};

Resolved resolve(const Binary& b, const Set& set);

// Apply names and comments to a finished analysis, returning a
// warning for every annotation that could not take effect (a name or
// comment inside a decoded instruction, a `code` seed that produced
// no code): those are not counted in the result's annotation
// statistics either. Called after
// FLIRT recognition and prototype annotation, so those still see the
// original names (a renamed _printf keeps its call-site annotation,
// a renamed main keeps its startup prototype); the user name then
// wins everywhere it is printed. A name at an address with no label
// creates one (a code label when an instruction starts there, a
// data label otherwise).
std::vector<std::string> apply(const Binary& b, Analyzer::Result& r,
                               const Resolved& resolved);

} // namespace Annot
