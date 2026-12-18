#pragma once

#include <cstdint>
#include <string>
#include <capstone/capstone.h>

#include "analyzer.h"
#include "binary.h"

// `file_off` is the instruction's file offset, recorded in the
// line metadata (lineinfo.h).
void print_insn(const cs_insn& insn, const std::string& addr, uint64_t file_off);
void print_insn_r(const cs_insn& insn, const std::string& addr, uint64_t file_off,
                  uint8_t r_ah, bool exit, const std::string& note,
                  const std::string& operand);

// Name a label is printed with ("sub_...", "loc_...", ".start"), so a branch
// operand can use the same name. Empty for a label that is not printed.
std::string label_name(const Binary& b, const Analyzer::Address& a);
void print_label(const Binary& b, const Analyzer::Address& a);

// Name a data label is printed with ("data_...", "str_...", a public name),
// so an operand can use the same name.
std::string data_label_name(const Binary& b, const Analyzer::DataLabel& a);
void print_data_label(const Binary& b, const Analyzer::DataLabel& a);
// " ~ xref: [ 'addr, mov read' ... ]" for a data label, no newline
void print_data_xref(const Binary& b, const Analyzer::DataLabel& a);
