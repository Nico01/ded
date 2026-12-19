// DOS Executable Disassembler

#include <array>
#include <cstdlib>
#include <ranges>
#include <stdexcept>
#include <string_view>
#include <utility>

#include "binary.h"
#include "core.h"
#include "disassembler.h"
#include "options.h"
#include "pipeline.h"
#include "utils.h"

namespace {

cs_opt_value str_to_opt(std::string_view s)
{
    static constexpr std::array<std::pair<std::string_view, cs_opt_value>, 3> syntaxes{{
        {"intel", CS_OPT_SYNTAX_INTEL},
        {"att", CS_OPT_SYNTAX_ATT},
        {"masm", CS_OPT_SYNTAX_MASM},
    }};

    for (const auto& [name, value] : syntaxes)
        if (s == name)
            return value;

    return CS_OPT_SYNTAX_INTEL;
}

// The CLI adapter over Pipeline::run: database load reports and
// annotation warnings to stderr as they happen, the listing in the
// requested syntax, statistics when verbose. The pipeline itself
// (pipeline.h) is shared with the GUI.
void disasm(const Options& o, const Binary& b)
{
    const Disasm::Disassembler d;

    if (!o.recursive) {
        if (o.syntax)
            d.set_syntax(str_to_opt(o.syntax_name));
        ls_disasm(b, d);
        return;
    }

    Pipeline::Config config;
    config.sig_files = o.sig_files;
    config.proto_files = o.proto_files;
    config.annot_files = o.annot_files;
    if (!o.annot_files.empty() && (o.no_unpack || o.entry))
        config.raw_image_warning =
            std::string{o.no_unpack ? "-U/--no-unpack" : "-e"} +
            " applies, so annotations address the image as given, not "
            "a decompressed, NE or OMF image they may have been "
            "written for";
    config.print_listing = true;
    if (o.syntax)
        config.listing_syntax = str_to_opt(o.syntax_name);
    config.att_syntax = o.syntax && o.syntax_name == "att";

    config.on_signatures = [](const Flirt::Database& db) {
        std::string files;
        for (const std::string& path : db.files)
            files += (files.empty() ? "" : ", ") + path;
        err(";Signatures: {} loaded from {}\n\n", db.signatures.size(), files);
    };
    config.on_annotations =
        [&o](const Annot::Set& annotations, const Annot::Resolved& resolved,
             const std::optional<std::string>& raw_image_warning) {
            if (o.annot_files.empty())
                return;
            std::string files;
            for (const std::string& path : annotations.files)
                files += (files.empty() ? "" : ", ") + path;
            err(";Annotations: {} loaded from {}\n", annotations.entries.size(),
                files);
            for (const std::string& warning : resolved.warnings)
                err(";Annotation warning: {}\n", warning);
            if (raw_image_warning)
                err(";Annotation warning: {}\n", *raw_image_warning);
            err("\n");
        };
    config.on_prototypes = [](const Proto::Table& prototypes) {
        std::string files;
        for (const std::string& path : prototypes.files)
            files += (files.empty() ? "" : ", ") + path;
        err(";Prototypes: {} known, extra loaded from {}\n\n",
            prototypes.known(), files);
    };
    if (config.raw_image_warning)
        config.after_first_analyze = [](Analyzer::Result& r) {
            ++r.annot_warnings; // the -U/-e warning above
        };
    config.on_annotation_warning = [](const std::string& warning) {
        err(";Annotation warning: {}\n", warning);
    };
    if (o.verbose)
        config.report_stats = [&b](const Analyzer::Result& r) {
            print_stats(b, r);
        };

    Pipeline::run(b, d, config);
}

} // namespace

int main(int argc, char *argv[])
{
    if (argc < 2)
        usage(argv[0]);

    const Options opts{argc, argv};

    if (opts.filename.empty()) {
        err("Invalid file name\n");
        usage(argv[0]);
    }

    try {
        const Binary bin{opts};

        const size_t file_size = bin.ne ? bin.ne_file_size
                               : bin.omf ? bin.omf_file_size
                               : bin.packed.empty() ? bin.fsize() : bin.packed_size;
        err(";File {}\t Size {} ({:#x}) bytes\n\n", opts.filename, file_size, file_size);

        if (bin.ne)
            err(";{}: analysing {} segments ({} bytes, entry {:04x}:{:04x}), "
                "not the DOS stub\n\n",
                bin.ne->description, bin.ne->segments.size(), bin.fsize(),
                bin.entry_seg, bin.entry_off);
        else if (bin.omf)
            err(";{}: analysing {} module{}, {} segment{} ({} bytes, entry "
                "{:04x}:{:04x}), fixups applied, not the raw records\n\n",
                bin.omf->description, bin.omf->modules.size(),
                bin.omf->modules.size() == 1 ? "" : "s", bin.omf->segments.size(),
                bin.omf->segments.size() == 1 ? "" : "s",
                bin.fsize(), bin.entry_seg, bin.entry_off);
        else if (!bin.packed.empty())
            err(";Packed with {}: analysing the decompressed image "
                "({} bytes, entry {:04x}:{:04x}), not the packed file\n\n",
                bin.packed, bin.fsize(), bin.entry_seg, bin.entry_off);

        if (bin.compiler)
            err(";Compiler: {} ({})\n\n", bin.compiler->name, bin.compiler->evidence);

        disasm(opts, bin);
    } catch (const std::runtime_error& e) {
        err("{}\n", e.what());
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
