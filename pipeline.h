#pragma once

// The recursive analysis pipeline both front ends run: load the
// signature database, the user annotations and the extra prototypes,
// analyse, recognise library functions, annotate prototypes (seeding
// function-pointer callbacks and analysing once more when annotation
// finds new code), then apply the user names/comments last.
//
// The CLI (main.cpp) and the GUI (gui/session.cpp) used to each carry
// their own copy of this sequence; they are now thin adapters over
// run(). What genuinely differs between them stays in the adapters,
// reached through the hooks in Config:
//
// - reporting: the CLI prints ";Signatures: ..." and friends to
//   stderr as each database loads; the GUI shows annotation warnings
//   in its banner/panels and prints no load reports at all;
// - annotations: the CLI loads --annot files here, in load order
//   between the signatures and the prototypes; the GUI merges its
//   --annot files with the sidecar next to the binary and resolves
//   them itself, before the signatures load, so a malformed sidecar
//   is the error reported even when a signature file is bad too. It
//   passes the merged set and its resolution in preloaded;
// - the raw-image warning: with -U/--no-unpack (or -e on the CLI)
//   annotations address the image as given, not the decompressed,
//   NE or OMF image they may have been written for. The wording and
//   the condition are the adapter's; run() hands the text to the
//   annotations hook and otherwise leaves it alone;
// - printing: the CLI prints the listing once, in the requested
//   syntax, then the statistics when verbose. The GUI keeps the
//   result, captures the statistics for its panel, and prints (and
//   re-prints, on a syntax change) the listing itself, so it asks
//   run() not to print.
//
// The linear sweep is not part of the pipeline: with no analysis
// there is nothing to recognise or annotate, and each front end
// prints it in its own way (ls_disasm).

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "analyzer.h"
#include "annot.h"
#include "binary.h"
#include "disassembler.h"
#include "flirt.h"
#include "lineinfo.h"
#include "proto.h"

namespace Pipeline {

struct Config {
    // Database files to load, in order. --sig/--proto/--annot imply
    // the recursive analysis on the command line; the GUI forces it
    // the same way, so run() always analyses recursively.
    std::vector<std::string> sig_files;
    std::vector<std::string> proto_files;
    std::vector<std::string> annot_files; // CLI only, see preloaded

    // Annotations the adapter already loaded and resolved (the GUI's
    // --annot files merged with its sidecar). When set, annot_files
    // is not loaded here and the annotations hook still runs, at the
    // same point in the sequence.
    struct Preloaded {
        const Annot::Set& set;
        const Annot::Resolved& resolved;
    };
    std::optional<Preloaded> preloaded;

    // Warning text for annotations addressing the raw image under
    // -U/-e, when the adapter's condition for it holds. Passed to
    // on_annotations; counting it in the result's annotation
    // warnings is the adapter's, through after_first_analyze (the
    // CLI) or after_annotations_applied (the GUI) -- the two front ends
    // have always counted it at those different points, and a
    // callback re-analysis in between drops the CLI's count.
    std::optional<std::string> raw_image_warning;

    // Print the listing at the end of the run, in this syntax when
    // set (the disassembler's current syntax otherwise). Analysis
    // always runs in Intel syntax whatever the listing syntax:
    // Capstone's AT&T mode reverses the operands in the detail too,
    // which the analysis does not expect. Syntax is a printing
    // choice, applied only here, after the analysis.
    bool print_listing = false;
    std::optional<Disasm::Syntax> listing_syntax;
    bool att_syntax = false; // rt_print's AT&T operand handling
    // When set and the listing is printed here, filled with one
    // LineInfo per printed line (lineinfo.h). The CLI leaves it
    // null; the GUI prints the listing itself and collects there.
    std::vector<LineInfo> *listing_lines = nullptr;

    // Reporting hooks, called at the point in the sequence where
    // the front ends have always reported. Any may be empty.
    std::function<void(const Flirt::Database&)> on_signatures;
    std::function<void(const Annot::Set&, const Annot::Resolved&,
                       const std::optional<std::string>& raw_image_warning)>
        on_annotations;
    std::function<void(const Proto::Table&)> on_prototypes;
    // After the first analysis, before recognition/annotation and
    // any callback re-analysis replaces the result.
    std::function<void(Analyzer::Result&)> after_first_analyze;
    // One call per annotation that could not take effect, as
    // Annot::apply reports them.
    std::function<void(const std::string& warning)> on_annotation_warning;
    // After the user names/comments are applied, before printing
    // and statistics: the GUI counts its raw-image warning in the
    // result here, where it always has.
    std::function<void(Analyzer::Result&)> after_annotations_applied;
    // Statistics reporting, after the listing when one is printed.
    std::function<void(const Analyzer::Result&)> report_stats;
};

// Run the pipeline over one loaded binary. Throws std::runtime_error
// from the database loaders, in load order: signatures, annotations
// (unless preloaded), prototypes.
Analyzer::Result run(const Binary& b, const Disasm::Disassembler& d,
                     const Config& config);

} // namespace Pipeline
