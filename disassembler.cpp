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
