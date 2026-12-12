#pragma once

#include <memory>
#include <capstone/capstone.h>

namespace Disasm {

// Owns the Capstone handle. Instructions decoded with it are handed out as
// unique_ptrs, so nothing has to remember to call cs_free.
struct Disassembler {
    csh handle{};

    Disassembler();
    ~Disassembler();

    Disassembler(const Disassembler&) = delete;
    Disassembler& operator=(const Disassembler&) = delete;

    void set_syntax(cs_opt_value syntax) const;

    struct InsnDeleter {
        void operator()(cs_insn *insn) const noexcept { cs_free(insn, 1); }
    };

    using InsnPtr = std::unique_ptr<cs_insn, InsnDeleter>;

    [[nodiscard]] InsnPtr make_insn() const { return InsnPtr{cs_malloc(handle)}; }
};

} // Disasm
