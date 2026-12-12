#ifndef DED_UTILS_H
#define DED_UTILS_H

#include <cstdio>
#include <cctype>
#include <map>

#include "analyzer.h"
#include "binary.h"

void hexdump(const uint8_t *data, uint64_t address, size_t size);

void print_stats(const Analyzer::Result& r);

#endif // DED_UTILS_H
