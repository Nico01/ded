#include "pipeline.h"

#include "core.h"

namespace Pipeline {

Analyzer::Result run(const Binary& b, const Disasm::Disassembler& d,
                     const Config& config)
{
    Flirt::Database db;
    for (const std::string& path : config.sig_files)
        Flirt::load_database(path, db);
    if (config.on_signatures && !config.sig_files.empty())
        config.on_signatures(db);

    Annot::Set loaded;
    std::optional<Annot::Resolved> resolved_storage;
    const Annot::Set *annotations = nullptr;
    const Annot::Resolved *resolved = nullptr;
    if (config.preloaded) {
        annotations = &config.preloaded->set;
        resolved = &config.preloaded->resolved;
    } else {
        for (const std::string& path : config.annot_files)
            Annot::load_file(path, loaded);
        resolved_storage = Annot::resolve(b, loaded);
        annotations = &loaded;
        resolved = &*resolved_storage;
    }
    if (config.on_annotations)
        config.on_annotations(*annotations, *resolved,
                              config.raw_image_warning);

    Proto::Table prototypes;
    for (const std::string& path : config.proto_files)
        Proto::load_prototypes(path, prototypes);
    if (config.on_prototypes && !config.proto_files.empty())
        config.on_prototypes(prototypes);

    Analyzer::Result r = Analyzer::analyze(b, d, {}, resolved);
    if (config.after_first_analyze)
        config.after_first_analyze(r);

    if (!config.sig_files.empty() || !config.proto_files.empty()) {
        // Prototype annotation can find function-pointer arguments
        // (a qsort comparator, a signal handler) pointing at code
        // nothing else reaches: seed those and analyse once more, so
        // the callback is disassembled and labelled too
        std::vector<Binary::SeedEntry> seeds;
        for (int pass = 0; pass < 2; ++pass) {
            if (!config.sig_files.empty())
                Flirt::recognise(b, r, db);
            std::vector<Binary::SeedEntry> found =
                Proto::annotate(b, d, r, prototypes);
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
            r = Analyzer::analyze(b, d, seeds, resolved);
        }
    }

    // User names/comments last: FLIRT and prototype annotation saw
    // the original names, the user rename then wins everywhere
    for (const std::string& warning : Annot::apply(b, r, *resolved))
        if (config.on_annotation_warning)
            config.on_annotation_warning(warning);
    if (config.after_annotations_applied)
        config.after_annotations_applied(r);

    if (config.print_listing) {
        if (config.listing_syntax)
            d.set_syntax(*config.listing_syntax);
        rt_print(b, d, r, config.att_syntax, config.listing_lines);
    }

    if (config.report_stats)
        config.report_stats(r);

    return r;
}

} // namespace Pipeline
