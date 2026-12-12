#ifndef DED_UTILS_H
#define DED_UTILS_H

#include <cstdio>
#include <cctype>
#include <map>

#include "analyzer.h"
#include "binary.h"

void hexdump(const Binary& b, const uint8_t *data, uint16_t seg, uint32_t off, size_t size);

void print_stats(const Binary& b, const Analyzer::Result& r);

#endif // DED_UTILS_H
