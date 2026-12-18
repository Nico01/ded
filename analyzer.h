#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "annot.h"
#include "binary.h"
#include "disassembler.h"

namespace Analyzer {

enum class Address_type { Nccf, Start, Call, Jump, JmpX, Handler, Undef };

// Addresses are kept twice: as an offset in the file, which is unique and is
// the key of every map, and as the segment:offset the code runs at.

struct XRef {
    uint64_t address;
    uint16_t seg;
    uint16_t off;
    uint32_t insn_id;
    std::string istr;
};

struct Address {
    uint64_t value = 0;
    uint16_t seg = 0;
    uint16_t off = 0;
    bool visited = false; // true if an instruction reached by the traversal starts here
    Address_type type = Address_type::Undef;
    int vector = -1;      // interrupt vector, for a handler installed with AH=25h
    std::vector<XRef> xref{};
    std::string name;     // NE entry point name, if it has one
    std::string library;  // signature database origin, when recognised
    std::vector<std::string> sig_candidates; // ambiguous library matches
    std::string inferred_proto;              // inferred prototype, when established
    std::vector<std::string> inferred_evidence; // per-parameter/return evidence
    std::string user_name;  // name from a user annotation, wins over `name`
    bool user_code = false; // seeded by a `code` user annotation
};

// One instruction reached by the traversal
struct Insn {
    uint16_t seg;
    uint16_t off;
    uint16_t size;
    uint8_t ah;       // value of AH at an `int`, 0xff if unknown
    bool exit;        // the instruction terminates the program
    std::string note; // jump table it was resolved through, string it points at, ...
};

// A string in the data, found through a DOS call that takes DS:DX
struct Str {
    uint16_t seg;
    uint16_t off;
    size_t len; // including the terminator
};

// How an instruction (or a pointer in the data) refers to a data location
enum class Data_ref { Read, Write, ReadWrite, Address, Table, Pointer };

// One reference to a data location. `assumed` means the segment was not
// known at the reference and was assumed (the code segment, or the NE
// automatic data segment / OMF DGROUP), as jump tables already do.
struct DataXRef {
    uint64_t address; // file offset of the referencing instruction/pointer
    uint16_t seg;
    uint16_t off;
    std::string istr; // mnemonic, or "far pointer", "public", ...
    Data_ref kind;
    bool assumed = false;
};

// A referenced data location, labelled in the listing
struct DataLabel {
    uint64_t value = 0; // file offset
    uint16_t seg = 0;
    uint16_t off = 0;
    std::string name;   // OMF public name, if it has one
    bool assumed = false; // seg:off rests on an assumed segment (see DataXRef)
    bool is_string = false;
    size_t str_len = 0; // including the terminator, when is_string
    std::string type_note; // C type from a prototype argument or inference
    std::string type_evidence; // where the inferred type came from
    std::vector<DataXRef> xref{};
    std::string user_name; // name from a user annotation, wins over `name`
};

// An operand that refers to a labelled location, so the listing can print
// the label instead of the raw number. `value` is the number Capstone
// prints for the operand (displacement or immediate); `suffix` is added
// to the label name for a reference into the middle of a string.
struct Operand_label {
    int operand;
    uint16_t value;
    uint64_t target; // file offset of the labelled location
    std::string suffix;
};

// A near indirect branch resolved from the static contents of a slot or
// table (call/jmp word ptr [addr], [bx+table], [reg]). Certainty is
// graded after the data references are collected: a slot no analysed
// instruction writes is certain, a written one (or an assumed segment)
// is probable. Writes from code that was not reached cannot be seen, so
// the grade is evidence, not proof.
struct Near_resolution {
    uint64_t insn;      // file offset of the branch instruction
    uint64_t slot;      // file offset of the slot/table read
    size_t slot_size;   // bytes read (2 for a slot, entries*2 for a table)
    bool assumed;       // the slot's segment was assumed
};

struct Result {
    std::map<uint64_t, Address> labels; // branch and call targets
    std::map<uint64_t, Insn> code;      // every instruction reached, by file offset
    std::set<uint16_t> segs;            // code segments found
    std::map<uint64_t, Str> strings;    // strings found through DOS calls, by file offset
    std::map<uint64_t, DataLabel> data; // referenced data locations, by file offset
    // Operands referring to labelled data, by instruction file offset
    std::map<uint64_t, std::vector<Operand_label>> operand_labels;
    size_t data_refs = 0;               // references to data locations found
    size_t unresolved = 0;              // branches whose target is unknown or outside the file
    size_t tables = 0;                  // jump tables resolved
    size_t table_entries = 0;           // entries followed through them
    size_t far_ptrs = 0;                // far pointers found in the data
    std::vector<Near_resolution> near_res; // near indirect branches resolved statically
    size_t near_certain = 0;            // ... through a slot never written
    size_t near_probable = 0;           // ... through a written slot / assumed segment
    size_t near_rejected = 0;           // slots read but not followed (zero, data, mid-insn)
    size_t handlers = 0;                // interrupt handlers installed with AH=25h
    size_t overlaps = 0;                // paths running into the middle of a decoded instruction
    size_t invalid = 0;                 // paths running into bytes that are not a valid instruction
    bool sig_used = false;              // a signature database was supplied
    size_t sig_recognised = 0;          // labels renamed from signatures
    size_t sig_ambiguous = 0;           // labels with several candidate names
    bool proto_used = false;            // prototype annotation ran
    std::string proto_model;            // pointer model it assumed, and why
    size_t proto_calls = 0;             // call sites annotated
    size_t proto_args = 0;              // arguments annotated
    size_t proto_strings = 0;           // strings labelled via stack arguments
    size_t proto_unresolved = 0;        // known prototypes, arguments not recovered
    bool infer_used = false;            // type inference ran
    size_t infer_vars = 0;              // variables (global/local) typed
    size_t infer_funcs = 0;             // user functions with an inferred prototype
    size_t infer_conflicts = 0;         // locations with conflicting type evidence
    // User annotations (--annot / GUI sidecar), when any applied
    std::vector<std::pair<uint64_t, uint64_t>> forced_data; // byte ranges
    std::map<uint64_t, std::string> user_comments;          // by file offset
    size_t annot_code = 0;     // user-forced function entries seeded
    size_t annot_data = 0;     // forced-data ranges
    size_t annot_names = 0;    // user names applied
    size_t annot_comments = 0; // user comments applied
    size_t annot_blocked = 0;  // branches/seeds into forced data, not followed
    size_t annot_warnings = 0; // annotations skipped or clipped
};

// `seeds` are extra entry points (function-pointer arguments found by
// prototype annotation) explored like NE entries and OMF publics.
// `annot` carries the user annotations resolved against this image
// (code seeds, forced-data ranges); names and comments are applied
// afterwards with Annot::apply, once FLIRT/prototype annotation has
// seen the original names.
Result analyze(const Binary& b, const Disasm::Disassembler& d,
               const std::vector<Binary::SeedEntry>& seeds = {},
               const Annot::Resolved *annot = nullptr);

// Return true if the instruction terminates the program (ah: 0xff if unknown)
bool is_exit(const cs_insn& insn, uint8_t ah);

// File offset a direct branch or call goes to, when it lands inside the file.
// Nothing for other instructions, indirect branches and targets outside.
std::optional<uint64_t> direct_target(csh handle, const Binary& b, const cs_insn& insn,
                                      uint16_t seg);

} // Analyzer
