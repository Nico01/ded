// DOS Executable Disassembler

#include <array>
#include <cstdlib>
#include <ranges>
#include <stdexcept>
#include <string_view>
#include <utility>

#include "analyzer.h"
#include "annot.h"
#include "binary.h"
#include "core.h"
#include "disassembler.h"
#include "flirt.h"
#include "options.h"
#include "proto.h"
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

void disasm(const Options& o, const Binary& b)
{
    const Disasm::Disassembler d;

    if (!o.recursive) {
        if (o.syntax)
            d.set_syntax(str_to_opt(o.syntax_name));
        ls_disasm(b, d);
        return;
    }

    // Analyse in Intel syntax whatever the listing syntax: Capstone's
    // AT&T mode reverses the operands in the detail too, which the
    // analysis does not expect. Syntax is a printing choice.
    Flirt::Database db;
    for (const std::string& path : o.sig_files)
        Flirt::load_database(path, db);
    if (!o.sig_files.empty()) {
        std::string files;
        for (const std::string& path : db.files)
            files += (files.empty() ? "" : ", ") + path;
        err(";Signatures: {} loaded from {}\n\n", db.signatures.size(), files);
    }

    Annot::Set annotations;
    for (const std::string& path : o.annot_files)
        Annot::load_file(path, annotations);
    const Annot::Resolved resolved = Annot::resolve(b, annotations);
    if (!o.annot_files.empty()) {
        std::string files;
        for (const std::string& path : annotations.files)
            files += (files.empty() ? "" : ", ") + path;
        err(";Annotations: {} loaded from {}\n", annotations.entries.size(), files);
        for (const std::string& warning : resolved.warnings)
            err(";Annotation warning: {}\n", warning);
        if (o.no_unpack || o.entry)
            err(";Annotation warning: {} applies, so annotations address "
                "the image as given, not a decompressed, NE or OMF image "
                "they may have been written for\n",
                o.no_unpack ? "-U/--no-unpack" : "-e");
        err("\n");
    }

    Proto::Table prototypes;
    for (const std::string& path : o.proto_files)
        Proto::load_prototypes(path, prototypes);
    if (!o.proto_files.empty()) {
        std::string files;
        for (const std::string& path : prototypes.files)
            files += (files.empty() ? "" : ", ") + path;
        err(";Prototypes: {} known, extra loaded from {}\n\n",
            prototypes.known(), files);
    }

    Analyzer::Result r = Analyzer::analyze(b, d, {}, &resolved);
    if (!o.annot_files.empty() && (o.no_unpack || o.entry))
        ++r.annot_warnings; // the -U/-e warning above
    if (!o.sig_files.empty() || !o.proto_files.empty()) {
        // Prototype annotation can find function-pointer arguments
        // (a qsort comparator, a signal handler) pointing at code
        // nothing else reaches: seed those and analyse once more, so
        // the callback is disassembled and labelled too
        std::vector<Binary::SeedEntry> seeds;
        for (int pass = 0; pass < 2; ++pass) {
            if (!o.sig_files.empty())
                Flirt::recognise(b, r, db);
            std::vector<Binary::SeedEntry> found = Proto::annotate(b, d, r, prototypes);
            bool fresh = false;
            for (const Binary::SeedEntry& seed : found) {
                bool known = false;
                for (const Binary::SeedEntry& old : seeds)
                    known = known || (old.seg == seed.seg && old.off == seed.off);
                if (!known) {
                    seeds.push_back(seed);
                    fresh = true;
                }
            }
            if (!fresh || pass == 1)
                break;
            r = Analyzer::analyze(b, d, seeds, &resolved);
        }
    }

    // User names/comments last: FLIRT and prototype annotation saw
    // the original names, the user rename then wins everywhere
    for (const std::string& warning : Annot::apply(b, r, resolved))
        err(";Annotation warning: {}\n", warning);

    if (o.syntax)
        d.set_syntax(str_to_opt(o.syntax_name));

    rt_print(b, d, r, o.syntax && o.syntax_name == "att");

    if (o.verbose)
        print_stats(b, r);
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
