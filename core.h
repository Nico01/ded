#pragma once

#include <cstdint>
#include <optional>

#include "analyzer.h"
#include "binary.h"
#include "disassembler.h"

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

void rt_print(const Binary& b, const Disasm::Disassembler& d, const Analyzer::Result& r,
              bool att_syntax);
void ls_disasm(const Binary& b, const Disasm::Disassembler& d);
