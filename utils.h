#pragma once

#include <cstdio>
#include <format>
#include <span>
#include <string_view>
#include <utility>

#include "analyzer.h"
#include "binary.h"

// std::print is C++23, but not every standard library has it yet; these two
// helpers are the same idea on top of std::format.
template <typename... Args>
void out(std::format_string<Args...> fmt, Args&&... args)
{
    const std::string s = std::format(fmt, std::forward<Args>(args)...);
    std::fwrite(s.data(), 1, s.size(), stdout);
}

template <typename... Args>
void err(std::format_string<Args...> fmt, Args&&... args)
{
    const std::string s = std::format(fmt, std::forward<Args>(args)...);
    std::fwrite(s.data(), 1, s.size(), stderr);
}

void hexdump(const Binary& b, std::span<const uint8_t> data, uint16_t seg, uint32_t off,
             bool header = true);
void print_stats(const Binary& b, const Analyzer::Result& r);
