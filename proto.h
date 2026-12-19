#pragma once

#include <string>
#include <vector>

#include "analyzer.h"
#include "binary.h"
#include "disassembler.h"

// Prototype-based call-site annotation.
//
// FLIRT recognition says which library function a label is; a prototype
// says what it expects. For a call to a recognised function with a known
// prototype, the argument pushes before the call are walked back
// (cdecl: arguments are pushed right to left, the caller cleans up) and
// each push is annotated with the parameter name and type. A
// `const char *` argument whose value is known labels the string it
// points at, even though it arrived on the stack -- the case DOS-call
// string marking cannot see. A `char *` destination labels the buffer.
// Variadic printf/scanf-family calls have their format string parsed to
// type the following arguments.
//
// When the arguments cannot be recovered (computed pushes, register
// arguments, a cleanup that does not match the pushes found) the call
// is marked as such instead of guessing.
//
// On top of the annotation, types propagate (see the inference phase
// in proto.cpp): through registers, globals and stack slots within a
// function, and across the call graph to a fixpoint, giving user
// functions inferred prototypes with the evidence for each type.
//
// Prototypes for the common C library are built in. More can be loaded
// with --proto, one per line, tab-separated:
//
//   proto<TAB>name<TAB>return type<TAB>parameter, parameter, ...
//
// A parameter is `type name`, or `...` for variadic. Types: void, char,
// int, unsigned, long, unsigned long, size_t, float, double, and pointers
// to them (`char *`, `const char *`, `void *`, `FILE *`, `int *`, ...),
// plus `funcptr` for a function pointer. A user prototype replaces the
// built-in one of the same name.

namespace Proto {

struct Table {
    struct Entry; // opaque; defined in proto.cpp
    std::vector<Entry> entries;
    std::vector<std::string> files;

    Table();
    [[nodiscard]] size_t known() const; // prototypes in the table
    ~Table();
    Table(const Table&) = delete;
    Table& operator=(const Table&) = delete;
};

// Load user prototypes, appending to (and overriding in) `table`.
// Throws std::runtime_error naming file and line on anything malformed.
void load_prototypes(const std::string& path, Table& table);

// Annotate calls to recognised/named functions with known prototypes.
// Returns seed entries for function-pointer arguments (a qsort
// comparator, a signal handler) that point at code the analysis has not
// reached, so the caller can re-analyse with them seeded and annotate
// again; empty when there is nothing new to reach.
std::vector<Binary::SeedEntry> annotate(const Binary& b, const Disasm::Disassembler& d,
                                        Analyzer::Result& r, const Table& table);

} // namespace Proto
