#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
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

// Decode the single instruction at `code` (at most `size` bytes, running
// at offset `addr`), like cs_disasm_iter but without advancing the
// pointers: callers step by insn->size. False when Capstone cannot
// decode the bytes at all; SKIPDATA pseudo-instructions (.byte,
// id 0) decode as they do with cs_disasm_iter.
//
// 8087 emulation interrupts are decoded as the instruction they
// emulate. Microsoft, Borland and other DOS language runtimes reserve
// int 34h-3Eh for their floating-point emulator (Ralf Brown's
// interrupt list, INT 34-3E): int 34h-3Bh stands for the ESC opcode
// D8h-DFh and is followed by its ModR/M byte and displacement, int 3Ch
// is the form with a segment override (CD 3C xy mm..., xy encoding the
// segment in its top two bits and the ESC opcode in its low three),
// int 3Dh is a standalone FWAIT, and int 3Eh is Borland's shortcut
// call, followed by a subcode byte and a NOP (or a register count).
// The equivalent x87 instruction is synthesised and decoded with
// Capstone, so mnemonic, operands and length are the real ones; the
// bytes and size reported are the emulated form's. Anything that does
// not fit the scheme (a truncated operand, an xy byte outside the
// documented encodings, an unknown 3Eh subcode, an ESC Capstone
// rejects) decodes as the plain `int` it literally is.
bool decode(csh handle, const uint8_t *code, size_t size, uint64_t addr, cs_insn *insn);

// The emulation interrupt vector (0x34-0x3e) an instruction decoded by
// decode() stands for, when it is an emulated 8087 instruction rather
// than a literal `int`. Nothing for ordinary instructions.
std::optional<uint8_t> emulated_8087_int(const cs_insn& insn);

} // Disasm
