#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <stdexcept>

#include "disassembler.h"

Disasm::Disassembler::Disassembler()
{
    if (const cs_err e = cs_open(CS_ARCH_X86, CS_MODE_16, &handle); e != CS_ERR_OK)
        throw std::runtime_error{std::format("ERROR: Failed to initialize engine!\ncs_open: {}", cs_strerror(e))};

    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
}

Disasm::Disassembler::~Disassembler()
{
    cs_close(&handle);
}

void Disasm::Disassembler::set_syntax(cs_opt_value syntax) const
{
    cs_option(handle, CS_OPT_SYNTAX, syntax);
}

namespace {

bool is_prefix(uint8_t byte)
{
    switch (byte) {
    case 0x26: // ES:
    case 0x2e: // CS:
    case 0x36: // SS:
    case 0x3e: // DS:
    case 0x64: // FS:
    case 0x65: // GS:
    case 0x66: // operand size
    case 0x67: // address size
    case 0xf0: // LOCK
    case 0xf2: // REPNE
    case 0xf3: // REP
        return true;
    default:
        return false;
    }
}

// Prefix bytes before an emulated instruction, and the vector it uses,
// when `code` starts with one. The bytes after the CD xx are not
// examined here: decode() validates them per vector.
struct Emulated {
    size_t prefixes;
    uint8_t vector;
};

std::optional<Emulated> emulated_at(const uint8_t *code, size_t size)
{
    size_t p = 0;
    while (p < size && is_prefix(code[p]))
        ++p;

    if (p + 2 > size || code[p] != 0xcd || code[p + 1] < 0x34 || code[p + 1] > 0x3e)
        return std::nullopt;

    return Emulated{p, code[p + 1]};
}

bool plain_decode(csh handle, const uint8_t *code, size_t size, uint64_t addr, cs_insn *insn)
{
    const uint8_t *p = code;
    size_t left = size;
    uint64_t at = addr;

    // SKIPDATA pseudo-instructions (.byte, id 0) count as decoded:
    // the linear sweep steps through data with them. Callers that
    // only want real instructions check the id themselves.
    return cs_disasm_iter(handle, &p, &left, &at, insn);
}

} // namespace

bool Disasm::decode(csh handle, const uint8_t *code, size_t size, uint64_t addr, cs_insn *insn)
{
    const std::optional<Emulated> emu = emulated_at(code, size);
    if (!emu)
        return plain_decode(handle, code, size, addr, insn);

    const size_t p = emu->prefixes;
    const uint8_t vector = emu->vector;

    // Borland's shortcut call: CD 3E subcode 90h, except subcodes
    // DCh/DEh, whose second byte is a register count (01h-08h). The
    // subcodes are the even bytes DCh-FEh (RBIL table 03195). There
    // is no single x87 instruction to synthesise, so the instruction
    // stays an `int` and only grows to its real four bytes, which
    // keeps the register tracking honest: several subcodes return a
    // value in AX and the condition codes in FLAGS.
    if (vector == 0x3e) {
        if (size < p + 4 || p + 4 > sizeof(insn->bytes))
            return plain_decode(handle, code, size, addr, insn);

        const uint8_t subcode = code[p + 2];
        const uint8_t second = code[p + 3];
        const bool known = subcode >= 0xdc && !(subcode & 1) &&
                           (second == 0x90 ||
                            ((subcode == 0xdc || subcode == 0xde) && second >= 1 && second <= 8));
        if (!known)
            return plain_decode(handle, code, size, addr, insn);
        if (!plain_decode(handle, code, size, addr, insn))
            return false;

        insn->size = static_cast<uint16_t>(p + 4);
        std::memcpy(insn->bytes, code, p + 4);
        return true;
    }

    // The equivalent real instruction, one byte shorter than the
    // emulated form: the CD xx pair collapses to the single ESC (or
    // FWAIT) byte it stands for. For int 3Ch the xy byte expands to a
    // segment override prefix plus the ESC byte, so the ModR/M and
    // displacement that follow it shift by the same one byte.
    std::array<uint8_t, 16> synth{};
    size_t synth_size = 0;
    const auto push = [&](uint8_t byte) { synth[synth_size++] = byte; };

    if (p + 1 > synth.size())
        return plain_decode(handle, code, size, addr, insn);
    for (size_t i = 0; i < p; ++i)
        push(code[i]);

    size_t rest = 0; // first byte of the ModR/M and displacement
    if (vector == 0x3d) {
        push(0x9b); // FWAIT
        rest = p + 2;
    } else if (vector == 0x3c) {
        if (size < p + 4) // CD 3C xy mm at the very least
            return plain_decode(handle, code, size, addr, insn);

        const uint8_t xy = code[p + 2];
        // Documented encodings are ss011xxx and ss000xxx, where ss
        // picks the segment (00 DS, 01 SS, 10 CS, 11 ES) and xxx is
        // the ESC opcode's low three bits. Anything else is not the
        // emulator scheme and stays a literal int 3Ch.
        if (((xy >> 3) & 7) != 3 && ((xy >> 3) & 7) != 0)
            return plain_decode(handle, code, size, addr, insn);

        constexpr std::array<uint8_t, 4> segment_prefix{0x3e, 0x36, 0x2e, 0x26};
        push(segment_prefix[xy >> 6]);
        push(static_cast<uint8_t>(0xd8 + (xy & 7)));
        rest = p + 3;
    } else {
        if (size < p + 3) // CD xx mm at the very least
            return plain_decode(handle, code, size, addr, insn);

        push(static_cast<uint8_t>(0xd8 + (vector - 0x34)));
        rest = p + 2;
    }

    const size_t tail = std::min(size - rest, synth.size() - synth_size);
    std::memcpy(&synth[synth_size], &code[rest], tail);
    synth_size += tail;

    if (!plain_decode(handle, synth.data(), synth_size, addr, insn) || insn->id == 0)
        return plain_decode(handle, code, size, addr, insn);

    // The synthesised instruction must fit in the bytes present: its
    // emulated form is one byte longer, prefixes included.
    const size_t emulated_size = static_cast<size_t>(insn->size) + 1;
    if (emulated_size > size || emulated_size > sizeof(insn->bytes))
        return plain_decode(handle, code, size, addr, insn);

    // Report the emulated bytes, not the synthesised ones. The
    // encoding offsets Capstone recorded point into the synthesised
    // form, one byte earlier than the ModR/M and displacement sit in
    // the emulated one.
    cs_x86_encoding& encoding = insn->detail->x86.encoding;
    for (uint8_t *offset : {&encoding.modrm_offset, &encoding.disp_offset, &encoding.imm_offset})
        if (*offset)
            ++*offset;

    insn->address = addr;
    insn->size = static_cast<uint16_t>(emulated_size);
    std::memcpy(insn->bytes, code, emulated_size);
    return true;
}

std::optional<uint8_t> Disasm::emulated_8087_int(const cs_insn& insn)
{
    const std::optional<Emulated> emu = emulated_at(insn.bytes, insn.size);
    if (!emu)
        return std::nullopt;

    // A literal int 34h-3Dh that decode() left alone (truncated or
    // outside the scheme) is not an emulated instruction. The 3Eh
    // shortcut stays an `int` by design, at its full four bytes.
    if (insn.id == X86_INS_INT &&
        !(emu->vector == 0x3e && insn.size == emu->prefixes + 4))
        return std::nullopt;

    return emu->vector;
}
