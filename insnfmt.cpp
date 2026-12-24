#include <array>
#include <span>
#include <string_view>

#include "disassembler.h"
#include "insnfmt.h"
#include "utils.h"

namespace {

// DOS int 21h functions, by AH
constexpr std::array<std::string_view, 109> int21h{
    "Terminate process", // 0x00,
    "Character input with echo", // 0x01,
    "Character output", // 0x02,
    "Auxiliary input", // 0x03,
    "Auxiliary output", // 0x04,
    "Printer output", // 0x05,
    "Direct console i/o", // 0x06,
    "Unfiltered char i w/o echo", // 0x07,
    "Character input without echo", // 0x08,
    "Display string", // 0x09,
    "Buffered keyboard input", // 0x0a,
    "Check input status", // 0x0b,
    "Flush input buffer and then input", // 0x0c,
    "Disk reset", // 0x0d,
    "Select disk", // 0x0e,
    "Open file", // 0x0f,
    "Close file", // 0x10,
    "Find first file", // 0x11,
    "Find next file", // 0x12,
    "Delete file", // 0x13,
    "Sequential read", // 0x14,
    "Sequential write", // 0x15,
    "Create file", // 0x16,
    "Rename file", // 0x17,
    "Reserved", // 0x18,
    "Get current disk", // 0x19,
    "Set DTA address", // 0x1a,
    "Get default drive data", // 0x1b,
    "Get drive data", // 0x1c,
    "Reserved", // 0x1d,
    "Reserved", // 0x1e,
    "Get disk parameter block for default drive", // 0x1f,
    "Reserved", // 0x20,
    "Random read", // 0x21,
    "Random write", // 0x22,
    "Get file size", // 0x23,
    "Set relative record number", // 0x24,
    "Set interrupt vector", // 0x25,
    "Create new PSP", // 0x26,
    "Random block read", // 0x27,
    "Random block write", // 0x28,
    "Parse filename", // 0x29,
    "Get date", // 0x2a,
    "Set date", // 0x2b,
    "Get time", // 0x2c,
    "Set time", // 0x2d,
    "Set verify flag", // 0x2e,
    "Get DTA address", // 0x2f,
    "Get MSDOS version number", // 0x30,
    "Terminate and stay resident", // 0x31,
    "Get disk parameter block for specified drive", // 0x32,
    "Get or set break flag", // 0x33,
    "Get InDOS flag pointer", // 0x34,
    "Get interrupt vector", // 0x35,
    "Get drive allocation info", // 0x36,
    "Get or set switch character", // 0x37,
    "Get or set country info", // 0x38,
    "Create directory", // 0x39,
    "Delete directory", // 0x3a,
    "Set current directory", // 0x3b,
    "Create file", // 0x3c,
    "Open file", // 0x3d,
    "Close file", // 0x3e,
    "Read file or device", // 0x3f,
    "Write file or device", // 0x40,
    "Delete file", // 0x41,
    "Set file pointer", // 0x42,
    "Get or set file attributes", // 0x43,
    "IOCTL (i/o control)", // 0x44,
    "Duplicate handle", // 0x45,
    "Redirect handle", // 0x46,
    "Get current directory", // 0x47,
    "Alloate memory block", // 0x48,
    "Release memory block", // 0x49,
    "Resize memory block", // 0x4a,
    "Execute program (exec)", // 0x4b,
    "Terminate process with return code", // 0x4c,
    "Get return code", // 0x4d,
    "Find first file", // 0x4e,
    "Find next file", // 0x4f,
    "Set current PSP", // 0x50,
    "Get current PSP", // 0x51,
    "Get DOS internal pointers (SYSVARS)", // 0x52,
    "Create disk parameter block", // 0x53,
    "Get verify flag", // 0x54,
    "Create program PSP", // 0x55,
    "Rename file", // 0x56,
    "Get or set file date & time", // 0x57,
    "Get or set allocation strategy", // 0x58,
    "Get extended error information", // 0x59,
    "Create temporary file", // 0x5a,
    "Create new file", // 0x5b,
    "Lock or unlock file region", // 0x5c,
    "File sharing functions", // 0x5d,
    "Get machine name", // 0x5e,
    "Device redirection", // 0x5f,
    "Qualify filename", // 0x60,
    "Reserved", // 0x61,
    "Get PSP address", // 0x62,
    "Get DBCS lead byte table", // 0x63,
    "Set wait for external event flag", // 0x64,
    "Get extended country information", // 0x65,
    "Get or set code page", // 0x66,
    "Set handle count", // 0x67,
    "Commit file", // 0x68,
    "Get or set media id", // 0x69,
    "Commit file", // 0x6a,
    "Reserved", // 0x6b,
    "Extended open file", // 0x6c,
};

// Borland int 3Eh shortcut subcodes (RBIL table 03195), by subcode
constexpr std::array<std::string_view, 18> shortcut_3e{
    "load 8086 stack with 8087 registers", // 0xdc, + register count
    "load 8087 registers from 8086 stack", // 0xde, + register count
    "compare TOS/R1, single precision, pop twice", // 0xe0
    "compare TOS/R1, double precision, pop twice", // 0xe2
    "compare TOS/R1, pop twice",                   // 0xe4
    "compare TOS/R1, pop",                         // 0xe6
    "ftst",                                        // 0xe8
    "fxam",                                        // 0xea
    "sin(ST0)",                                    // 0xec
    "cos(ST0)",                                    // 0xee
    "tan(ST0)",                                    // 0xf0
    "atan(ST0)",                                   // 0xf2
    "ln(ST0)",                                     // 0xf4
    "log2(ST0)",                                   // 0xf6
    "log10(ST0)",                                  // 0xf8
    "e**ST0",                                      // 0xfa
    "2**ST0",                                      // 0xfc
    "10**ST0",                                     // 0xfe
};

// "; emulated 8087 (int 35h)" for an instruction the floating-point
// emulator would execute, empty for a literal instruction
std::string emulated_comment(const cs_insn& insn)
{
    const std::optional<uint8_t> vector = Disasm::emulated_8087_int(insn);
    if (!vector)
        return {};

    if (*vector == 0x3e) {
        // The subcode is the byte before the trailing NOP/count,
        // wherever any prefixes left it
        const uint8_t subcode = insn.bytes[insn.size - 2];
        return std::format("; Borland 8087 shortcut (int 3eh {:#04x}): {}",
                           subcode, shortcut_3e[(subcode - 0xdc) / 2]);
    }

    return std::format("; emulated 8087 (int {:#04x})", *vector);
}

std::string opcodes_str(const cs_insn& insn)
{
    std::string s;

    for (const uint8_t byte : std::span{insn.bytes, insn.size})
        s += std::format("{:02x} ", byte);

    return s;
}

} // namespace

void print_insn(const cs_insn& insn, const std::string& addr, uint64_t file_off)
{
    mark_line({file_off, LineInfo::Instruction});
    const std::string comment = emulated_comment(insn);
    out("{}:\t {:<20}\t{}  {} {}\n", addr, opcodes_str(insn), insn.mnemonic,
        insn.op_str, comment);
}

void print_insn_r(const cs_insn& insn, const std::string& addr, uint64_t file_off,
                  uint8_t r_ah, bool exit, const std::string& note,
                  const std::string& operand)
{
    std::string comment;

    if (insn.id == X86_INS_INT) {
        switch (insn.detail->x86.operands[0].imm) {
        case 0x20:
            comment = "; exit()";
            break;
        case 0x21:
            // Unknown AH (0xff) or a function outside the table: no comment
            if (r_ah < int21h.size())
                comment = std::format("; {}", int21h[r_ah]);
            break;
        case 0x27:
            comment = "; Terminate and stay resident";
            break;
        default:
            break;
        }
    }

    if (comment.empty())
        comment = emulated_comment(insn);

    if (comment.empty())
        comment = note;
    else if (!note.empty())
        comment += "," + note.substr(1); // "; Display string, string at ..."

    // A direct branch or call shows the name of its target label, when the
    // target has one, instead of the raw address Capstone decoded
    mark_line({file_off, LineInfo::Instruction});
    out("{}:\t {:<20}\t{}  {} {}\n", addr, opcodes_str(insn), insn.mnemonic,
        operand.empty() ? insn.op_str : operand.c_str(), comment);

    if (exit)
        out("========\n");
}

std::string label_name(const Binary& b, const Analyzer::Address& a)
{
    if (!a.user_name.empty())
        return a.user_name; // a user rename wins over every other name
    if (!a.name.empty())
        return a.name;

    using enum Analyzer::Address_type;

    switch (a.type) {
    case Start:
        return ".start";
    case Call:
        return "sub_" + b.addr_str(a.seg, a.off);
    case Handler:
        return "handler_" + b.addr_str(a.seg, a.off);
    case Jump:
    case JmpX:
        return "loc_" + b.addr_str(a.seg, a.off);
    default:
        return {};
    }
}

void print_label(const Binary& b, const Analyzer::Address& a)
{
    auto xref = [&] {
        out("xref: [ ");

        for (const auto& x : a.xref)
            out("'{}, {}' ", b.addr_str(x.seg, x.off), x.istr);

        out("]\n");
    };

    const std::string name = label_name(b, a);

    using enum Analyzer::Address_type;

    auto library = [&] {
        if (!a.user_name.empty())
            out("; renamed by user annotation\n");
        if (a.user_code)
            out("; code forced by user annotation\n");
        if (!a.inferred_proto.empty()) {
            out("; inferred prototype: {}\n", a.inferred_proto);
            for (const std::string& e : a.inferred_evidence)
                out(";   {}\n", e);
        }
        if (!a.library.empty())
            out("; library: {}\n", a.library);
        if (!a.sig_candidates.empty()) {
            out("; library candidates:");
            for (const std::string& c : a.sig_candidates)
                out(" {}", c);
            out(" (ambiguous, not renamed)\n");
        }
    };

    // The definition line is marked with the label's file offset;
    // the blank lines before it and the library notes after it are
    // commentary and stay unmarked.
    switch (a.type) {
    case Start:
        mark_line({a.value, LineInfo::Definition});
        out("; {}:\n", name);
        library();
        break;
    case Call:
        out("\n\n");
        mark_line({a.value, LineInfo::Definition});
        out("; {} ~ ", name);
        xref();
        library();
        break;
    case Handler:
        out("\n\n");
        mark_line({a.value, LineInfo::Definition});
        out("; {} (int {:#04x}) ~ ", name, a.vector);
        xref();
        library();
        break;
    case Jump:
    case JmpX:
        out("\n");
        mark_line({a.value, LineInfo::Definition});
        out("; {} ~ ", name);
        xref();
        library();
        break;
    default:
        break;
    }
}

std::string data_label_name(const Binary& b, const Analyzer::DataLabel& a)
{
    if (!a.user_name.empty())
        return a.user_name;
    if (!a.name.empty())
        return a.name;
    return (a.is_string ? "str_" : "data_") + b.addr_str(a.seg, a.off);
}

namespace {

const char *data_ref_word(Analyzer::Data_ref kind)
{
    using enum Analyzer::Data_ref;
    switch (kind) {
    case Read: return "read";
    case Write: return "write";
    case ReadWrite: return "read-write";
    case Address: return "address";
    case Table: return "table";
    case Pointer: return "pointer";
    }
    return "";
}

} // namespace

void print_data_xref(const Binary& b, const Analyzer::DataLabel& a)
{
    out(" ~ xref: [ ");
    for (const auto& x : a.xref) {
        // "far pointer" already says what kind of reference it is
        if (x.istr == "far pointer")
            out("'{}, {}' ", b.addr_str(x.seg, x.off), x.istr);
        else
            out("'{}, {} {}{}' ", b.addr_str(x.seg, x.off), x.istr,
                data_ref_word(x.kind), x.assumed ? ", DS assumed" : "");
    }
    out("]");
}

void print_data_label(const Binary& b, const Analyzer::DataLabel& a)
{
    out("\n");
    mark_line({a.value, LineInfo::Definition});
    out("; {}", data_label_name(b, a));
    if (!a.user_name.empty())
        out(" (renamed by user annotation)");
    if (!a.type_note.empty())
        out(" : {}", a.type_note);
    if (!a.type_evidence.empty())
        out(" ({})", a.type_evidence);
    print_data_xref(b, a);
    out("\n");
}
