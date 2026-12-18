#pragma once

// Structured metadata for the lines of a listing, produced by the
// printer while it prints (rt_print / ls_disasm in core.h) instead of
// reconstructed afterwards by parsing the listing text.
//
// The GUI used to rebuild its line <-> address map with regular
// expressions over its own listing: three regexes per line, a queue
// to tell duplicate label names apart, and a segment:offset to file
// offset reconversion for every address it matched. That was slow
// on large files and fragile -- every new shape of printed line
// (library names, NE exports, OMF publics, .COM names, renamed data
// labels) was a chance to navigate to the wrong line, or nowhere.
// The printer knows all of it as it emits each line, so it records
// it here: one LineInfo per printed line, in order.

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

struct LineInfo {
    // File offset the line belongs to: the instruction, the data
    // row, or the labelled location a definition line defines.
    // Nothing for blank lines, banners and other commentary.
    std::optional<uint64_t> offset;
    enum Kind {
        Other,       // blank, banner, comment, library note, ...
        Instruction, // one disassembled instruction
        Data,        // one hexdump row
        Definition,  // a label, data label or string definition line
    } kind = Other;
};

// The collector the printer marks lines into. It sits next to the
// output sink (utils.h) and is fed from write_output, so every
// newline the printer emits registers exactly one LineInfo, however
// the line was assembled from fragments and whatever text it
// contains: lines.size() is the number of '\n' printed, plus one
// for a trailing partial line. mark_line() names the line currently
// being printed; the next newline completes it and the mark resets
// to Other with no offset, so commentary lines need no mark at all.
//
// With no collector installed -- the command line tool -- mark_line
// and the feed are no-ops and the listing is byte-identical.
// Not thread-safe, like the output sink: one listing at a time.
void set_line_collector(std::vector<LineInfo> *lines);
void mark_line(LineInfo info);
void feed_output_lines(std::string_view text); // called by write_output
void finish_line_collector(); // trailing partial line, then detach
