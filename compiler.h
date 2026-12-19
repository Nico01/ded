#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

class Binary;

// What produced this file, as far as the startup code and the runtime
// banner in it can tell. Identification is evidence, not proof: the
// name is only as precise as the evidence allows ("Borland C++ 3.x,
// small model", not a guessed point release), and `evidence` says what
// it rests on. Nothing is reported when nothing matches.
struct CompilerInfo {
    std::string name;     // e.g. "Borland C++ 3.x, small model"
    std::string evidence; // e.g. "startup signature + runtime banner"
    int confidence = 0;   // 0-100, strength of the match, not a probability

    // The program's main function, when the recognised startup calls it
    // in the usual way (arguments pushed, return value passed to exit).
    // Labelled "main" in the listing.
    std::optional<std::pair<uint16_t, uint16_t>> main;
};

// Identify the compiler from the entry point startup code, runtime
// banner strings, and (for OMF) COMENT translator records. Runs on the
// load image, so a packed file is identified by its decompressed
// startup. Nothing when no signature matches.
std::optional<CompilerInfo> identify_compiler(const Binary& b);
