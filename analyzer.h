/* analyzer.h
 *
 * Copyright 2018 Nico01 <nicola.onorata@gmail.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef DED_ANALYZER_H
#define DED_ANALYZER_H

#include <map>
#include <set>
#include <string>
#include <vector>
#include <cstdint>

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

    XRef(uint64_t addr, uint16_t sg, uint16_t of, uint32_t id, std::string s)
		: address(addr), seg(sg), off(of), insn_id(id), istr(s){}
};

struct Address {
    uint64_t value;
    uint16_t seg;
    uint16_t off;
    bool visited; // true if an instruction reached by the traversal starts here
    Address_type type;
    int vector = -1; // interrupt vector, for a handler installed with AH=25h
    std::vector<XRef> xref;

	Address(const uint64_t a, uint16_t sg, uint16_t of, bool b, Address_type t)
		: value(a), seg(sg), off(of), visited(b), type(t){}
};

// One instruction reached by the traversal
struct Insn {
    uint16_t seg;
    uint16_t off;
    uint16_t size;
    uint8_t ah;   // value of AH at an `int`, 0xff if unknown
    bool exit;    // the instruction terminates the program
    std::string note; // jump table it was resolved through
};

// A string in the data, found through a DOS call that takes DS:DX
struct Str {
    uint16_t seg;
    uint16_t off;
    size_t len; // including the terminator
};

struct Result {
    std::map<uint64_t, Address> labels; // branch and call targets
    std::map<uint64_t, Insn> code;      // every instruction reached, by file offset
    std::set<uint16_t> segs;            // code segments found
    size_t unresolved = 0;              // branches whose target is unknown or outside the file
    size_t tables = 0;                  // jump tables resolved
    size_t table_entries = 0;           // entries followed through them
    size_t far_ptrs = 0;                // far pointers found in the data
    std::map<uint64_t, Str> strings;    // strings found through DOS calls, by file offset
    size_t handlers = 0;                // interrupt handlers installed with AH=25h
    size_t overlaps = 0;                // paths running into the middle of a decoded instruction
    size_t invalid = 0;                 // paths running into bytes that are not a valid instruction
};

Result analyze(const Binary& b, Disasm::Disassembler& d);

// Return true if the instruction terminates the program (ah: 0xff if unknown)
bool is_exit(const cs_insn& insn, uint8_t ah);


struct BB { // Basic Block
    uint64_t s_addr; //Entry
    uint64_t e_addr; //Exit
    std::vector<Disasm::Instruction> insn;
};

} // Analyzer

#endif //DED_ANALYZER_H
