#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

struct Options {
    std::string filename;
    std::string syntax_name;
    std::string disasm_name = "capstone"; // --disasm capstone|zydis
    bool mz = false;
    bool recursive = false;
    bool hdr = false;
    bool verbose = false;
    bool entry = false;
    bool syntax = false;
    bool no_unpack = false;
    std::vector<std::string> sig_files; // --sig signature databases
    std::vector<std::string> proto_files; // --proto prototype files
    std::vector<std::string> annot_files; // --annot user annotation files
    uint64_t ep = 0;

    Options(int argc, char *argv[]);
};

[[noreturn]] void usage(std::string_view program);
