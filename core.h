#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "analyzer.h"
#include "binary.h"
#include "disassembler.h"
#include "lineinfo.h"

// What is known about AH and AL inside a block: nothing, until a
// `mov ah/al/ax, imm` is seen.
struct Registers {
    std::optional<uint8_t> ah;
    std::optional<uint8_t> al;

    void set_reg(const cs_insn& insn);
    void invalidate() noexcept { ah.reset(); al.reset(); }

    // 0xff means "unknown" to print_insn_r
    [[nodiscard]] uint8_t ah_value() const noexcept { return ah.value_or(0xff); }
    [[nodiscard]] int al_value() const noexcept { return al ? *al : -1; }
};

// Print the listing. When `lines` is given it is filled with one
// LineInfo per printed line (lineinfo.h), so a front end can map
// lines to file offsets without parsing the text; the command line
// tool passes nothing and the output is unchanged.
void rt_print(const Binary& b, const Disasm::Disassembler& d, const Analyzer::Result& r,
              bool att_syntax, std::vector<LineInfo> *lines = nullptr);
void ls_disasm(const Binary& b, const Disasm::Disassembler& d,
               std::vector<LineInfo> *lines = nullptr);
