#pragma once

#include <cstdint>
#include <string>
#include <string_view>

struct Options {
    std::string filename;
    std::string syntax_name;
    bool mz = false;
    bool recursive = false;
    bool hdr = false;
    bool verbose = false;
    bool entry = false;
    bool syntax = false;
    bool no_unpack = false;
    uint64_t ep = 0;

    Options(int argc, char *argv[]);
};

[[noreturn]] void usage(std::string_view program);
