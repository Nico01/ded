#ifndef DED_INSN_FMT_H
#define DED_INSN_FMT_H

#include <string>
#include <capstone/capstone.h>
#include "analyzer.h"

void print_insn(const cs_insn& insn, const std::string& addr);
void print_insn_r(const cs_insn& insn, const std::string& addr, const uint8_t r_ah, bool exit, const std::string& note);
void print_label(const Binary& b, const Analyzer::Address &a);

#endif // DED_INSN_FMT_H
