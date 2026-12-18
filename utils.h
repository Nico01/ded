#pragma once

#include <cstdio>
#include <format>
#include <functional>
#include <span>
#include <string_view>
#include <utility>

#include "analyzer.h"
#include "binary.h"

// Where out() and err() write. By default that is stdout and stderr, as
// the command line tool has always done; the GUI (gui/) installs a sink
// to capture the listing, header and statistics in-process instead of
// shelling out to the CLI and parsing its output. Passing an empty
// function restores the default. Not thread-safe: one analysis at a
// time, which is all either front end runs.
void set_output_sink(std::function<void(std::string_view)> sink);
void write_output(std::string_view text, bool error);

// std::print is C++23, but not every standard library has it yet; these two
// helpers are the same idea on top of std::format.
template <typename... Args>
void out(std::format_string<Args...> fmt, Args&&... args)
{
    write_output(std::format(fmt, std::forward<Args>(args)...), false);
}

template <typename... Args>
void err(std::format_string<Args...> fmt, Args&&... args)
{
    write_output(std::format(fmt, std::forward<Args>(args)...), true);
}

void hexdump(const Binary& b, std::span<const uint8_t> data, uint16_t seg, uint32_t off,
             bool header = true);
void print_stats(const Binary& b, const Analyzer::Result& r);
