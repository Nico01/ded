#pragma once

#include <cstdint>
#include <string>
#include <capstone/capstone.h>

#include "analyzer.h"
#include "binary.h"

void print_insn(const cs_insn& insn, const std::string& addr);
void print_insn_r(const cs_insn& insn, const std::string& addr, uint8_t r_ah, bool exit,
                  const std::string& note, const std::string& operand);

// Name a label is printed with ("sub_...", "loc_...", ".start"), so a branch
// operand can use the same name. Empty for a label that is not printed.
std::string label_name(const Binary& b, const Analyzer::Address& a);
void print_label(const Binary& b, const Analyzer::Address& a);
