#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <capstone/capstone.h>

namespace Disasm {

// Which decoding library fills in the instructions. Capstone is the
// default and always available; Zydis is an optional build-time
// extra (make ZYDIS=1, CMake -DDED_ZYDIS=ON, see README) and
// selecting it in a build without it is an error, not a fallback.
enum class Backend { Capstone, Zydis };

// Listing syntax, whichever backend prints it. Analysis always runs
// in Intel syntax (operand order in the detail is Intel order with
// both backends); syntax is a printing choice.
enum class Syntax { Intel, Att, Masm };

// "capstone" / "zydis", nothing for anything else.
[[nodiscard]] std::optional<Backend> parse_backend(std::string_view name);
// "intel" / "att" / "masm", nothing for anything else.
[[nodiscard]] std::optional<Syntax> parse_syntax(std::string_view name);

// Was Zydis compiled in? (DED_HAVE_ZYDIS, set by the build system.)
[[nodiscard]] constexpr bool zydis_available()
{
#ifdef DED_HAVE_ZYDIS
    return true;
#else
    return false;
#endif
}

// Owns the decoding engine. Instructions decoded with it are handed
// out as unique_ptrs, so nothing has to remember to free them.
//
// Whichever backend is selected, decode() fills a cs_insn: the
// analysis, the prototype annotator and the printers all consume
// Capstone's instruction structure (id, detail operands, groups,
// regs_write), and the Zydis backend translates into that same
// structure instead of growing a second one through the whole
// program. What differs between backends is then only what the
// libraries themselves decide: which byte sequences decode at all,
// the mnemonic/operand text, and details like implicit operands.
// Capstone stays linked either way -- its enums are the shared
// vocabulary, and its name tables name instructions and registers
// for cross-references -- but with Zydis selected no instruction is
// decoded by it.
struct Disassembler {
    explicit Disassembler(Backend backend = Backend::Capstone);
    ~Disassembler();

    Disassembler(const Disassembler&) = delete;
    Disassembler& operator=(const Disassembler&) = delete;

    [[nodiscard]] Backend backend() const { return backend_; }

    void set_syntax(Syntax syntax) const;
    [[nodiscard]] Syntax syntax() const { return syntax_; }

    struct InsnDeleter {
        Backend backend = Backend::Capstone;
        void operator()(cs_insn *insn) const noexcept;
    };

    using InsnPtr = std::unique_ptr<cs_insn, InsnDeleter>;

    [[nodiscard]] InsnPtr make_insn() const;

    // Decode the single instruction at `code` (at most `size` bytes,
    // running at offset `addr`) without advancing any pointer:
    // callers step by insn->size. False when the backend cannot
    // decode the bytes at all. Undecodable bytes decode as a
    // SKIPDATA pseudo-instruction (.byte, id 0, one byte) with
    // either backend -- Capstone's own, synthesised for Zydis,
    // which has none -- so the linear sweep steps through data
    // and the recursive analysis rejects id 0 as it always has.
    //
    // 8087 emulation interrupts are decoded as the instruction they
    // emulate. Microsoft, Borland and other DOS language runtimes
    // reserve int 34h-3Eh for their floating-point emulator (Ralf
    // Brown's interrupt list, INT 34-3E): int 34h-3Bh stands for the
    // ESC opcode D8h-DFh and is followed by its ModR/M byte and
    // displacement, int 3Ch is the form with a segment override
    // (CD 3C xy mm..., xy encoding the segment in its top two bits
    // and the ESC opcode in its low three), int 3Dh is a standalone
    // FWAIT, and int 3Eh is Borland's shortcut call, followed by a
    // subcode byte and a NOP (or a register count). The equivalent
    // x87 instruction is synthesised and decoded with the selected
    // backend, so mnemonic, operands and length are the real ones;
    // the bytes and size reported are the emulated form's. Anything
    // that does not fit the scheme (a truncated operand, an xy byte
    // outside the documented encodings, an unknown 3Eh subcode, an
    // ESC the backend rejects) decodes as the plain `int` it
    // literally is.
    bool decode(const uint8_t *code, size_t size, uint64_t addr, cs_insn *insn) const;

    // Canonical (Intel) name of an instruction, for cross-references:
    // Capstone's name for its id, whichever backend decoded it, so
    // the same code cross-references the same way. The printed
    // mnemonic when the id has no Capstone name.
    [[nodiscard]] std::string insn_name(const cs_insn& insn) const;

    // Name of a register id in the shared vocabulary, "" for none.
    [[nodiscard]] std::string reg_name(unsigned reg) const;

private:
    Backend backend_;
    csh handle{}; // Capstone handle, opened for either backend
    mutable Syntax syntax_ = Syntax::Intel;

    bool plain_decode(const uint8_t *code, size_t size, uint64_t addr,
                      cs_insn *insn) const;
};

// Is the instruction in a Capstone group (CS_GRP_CALL, CS_GRP_JUMP,
// CS_GRP_RET, CS_GRP_IRET)? Read from the detail both backends
// fill, not through cs_insn_group, which would ask Capstone about
// an instruction it may not have decoded.
[[nodiscard]] bool in_group(const cs_insn& insn, unsigned group);

// The emulation interrupt vector (0x34-0x3e) an instruction decoded by
// decode() stands for, when it is an emulated 8087 instruction rather
// than a literal `int`. Nothing for ordinary instructions.
std::optional<uint8_t> emulated_8087_int(const cs_insn& insn);

} // Disasm
