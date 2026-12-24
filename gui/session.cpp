#include "session.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <stdexcept>

#include <QFileInfo>
#include <getopt.h>

#include "../core.h"
#include "../insnfmt.h"
#include "../pipeline.h"
#include "../utils.h"

namespace {

// Capture everything the core prints while `fn` runs.
template <typename Fn>
std::string capture_bytes(Fn&& fn)
{
    std::string text;
    set_output_sink([&text](std::string_view chunk) { text += chunk; });
    try {
        fn();
    } catch (...) {
        set_output_sink(nullptr);
        throw;
    }
    set_output_sink(nullptr);
    return text;
}

template <typename Fn>
QString capture(Fn&& fn)
{
    return QString::fromStdString(capture_bytes(fn));
}

Disasm::Syntax syntax_value(const QString& syntax)
{
    return Disasm::parse_syntax(syntax.toStdString())
        .value_or(Disasm::Syntax::Intel);
}

bool looks_like_mz(const QString& path)
{
    std::ifstream f{path.toStdString(), std::ios::binary};
    char magic[2] = {};
    f.read(magic, 2);
    return f.gcount() == 2 &&
           ((magic[0] == 'M' && magic[1] == 'Z') || (magic[0] == 'Z' && magic[1] == 'M'));
}

QString qs(const std::string& s) { return QString::fromStdString(s); }

} // namespace

bool Session::load(const QString& path, const GuiOptions& requested, QString& error)
{
    // Signature/prototype files need the analysis, as on the command
    // line, where --sig/--proto imply -r: never silently ignore them
    // because the Recursive box happens to be off.
    GuiOptions options = requested;
    if (!options.sig_files.empty() || !options.proto_files.empty() ||
        !options.annot_files.empty())
        options.recursive = true;
    try {
        // The core's Options is built from argv, exactly as the CLI
        // builds it; the GUI fabricates the equivalent argument list.
        // -h makes Binary print its header, captured for the header
        // panel; it changes nothing else.
        std::vector<std::string> args{"ded-gui"};
        // MZ magic, or an .exe/.dll name: let the core reject a file
        // that claims to be an executable but is not MZ, instead of
        // silently disassembling it as a .COM.
        const QString suffix = QFileInfo(path).suffix().toLower();
        if (looks_like_mz(path) || suffix == "exe" || suffix == "dll")
            args.emplace_back("-m");
        args.emplace_back("-h");
        if (options.recursive)
            args.emplace_back("-r");
        if (options.no_unpack)
            args.emplace_back("-U");
        args.emplace_back("-f");
        args.push_back(path.toStdString());

        std::vector<char *> argv;
        for (std::string& a : args)
            argv.push_back(a.data());
        optind = 0; // getopt keeps global state between loads
        const Options core_options{static_cast<int>(argv.size()), argv.data()};

        std::unique_ptr<Binary> bin;
        QString header = capture([&] { bin = std::make_unique<Binary>(core_options); });

        const std::optional<Disasm::Backend> backend =
            Disasm::parse_backend(options.disasm.toStdString());
        if (!backend)
            throw std::runtime_error{"unknown disassembler '" +
                                     options.disasm.toStdString() + "'"};
        auto dis = std::make_unique<Disasm::Disassembler>(*backend);
        std::optional<Analyzer::Result> result;
        QString stats;

        // User annotations: --annot files plus the sidecar next to
        // the binary, when one exists. A malformed sidecar is an
        // error like any other malformed database: reported, never
        // silently ignored.
        Annot::Set file_annot;
        for (const QString& file : options.annot_files)
            Annot::load_file(file.toStdString(), file_annot);
        Annot::Set sidecar;
        const QString sidecar_path = path + ".ded-annot";
        if (QFileInfo::exists(sidecar_path))
            Annot::load_file(sidecar_path.toStdString(), sidecar);
        Annot::Set annot = file_annot;
        annot.entries.insert(annot.entries.end(), sidecar.entries.begin(),
                             sidecar.entries.end());
        annot.files.insert(annot.files.end(), sidecar.files.begin(),
                           sidecar.files.end());
        if (!annot.empty())
            options.recursive = true;
        const Annot::Resolved resolved = Annot::resolve(*bin, annot);
        std::vector<QString> annot_warnings;

        if (options.recursive) {
            // The shared pipeline (pipeline.h), as the CLI runs it:
            // analyse in Intel syntax, recognise library functions,
            // annotate prototypes, seed function-pointer callbacks
            // and analyse once more when annotation found new code,
            // user names/comments last. The GUI adapter differs
            // where the front ends genuinely do: annotations are
            // the merged --annot + sidecar set resolved above,
            // warnings are collected for the banner instead of
            // printed, statistics are captured for their panel, and
            // the listing is printed (and re-printed on a syntax
            // change) by print_listing() below, not by the run.
            Pipeline::Config config;
            for (const QString& sig : options.sig_files)
                config.sig_files.push_back(sig.toStdString());
            for (const QString& proto : options.proto_files)
                config.proto_files.push_back(proto.toStdString());
            config.preloaded.emplace(annot, resolved);
            if (!annot.empty() && options.no_unpack)
                config.raw_image_warning =
                    "no-unpack is on, so annotations address the image "
                    "as given, not a decompressed, NE or OMF image "
                    "they may have been written for";
            config.on_annotations =
                [&annot_warnings](
                    const Annot::Set&, const Annot::Resolved& resolved_annot,
                    const std::optional<std::string>& raw_image_warning) {
                    for (const std::string& warning : resolved_annot.warnings)
                        annot_warnings.push_back(qs(warning));
                    if (raw_image_warning)
                        annot_warnings.push_back(qs(*raw_image_warning));
                };
            config.on_annotation_warning =
                [&annot_warnings](const std::string& warning) {
                    annot_warnings.push_back(qs(warning));
                };
            if (config.raw_image_warning)
                config.after_annotations_applied =
                    [](Analyzer::Result& r) {
                        ++r.annot_warnings; // the no-unpack warning above
                    };
            config.report_stats = [&stats, &bin](const Analyzer::Result& r) {
                stats = capture([&] { print_stats(*bin, r); });
            };
            result = Pipeline::run(*bin, *dis, config);
        }

        // The previous session stays on screen if anything below
        // throws (the banner, the listing print): keep it whole
        // until the new one is complete, then drop it.
        auto old_bin = std::move(bin_);
        auto old_dis = std::move(dis_);
        auto old_result = std::move(result_);
        const GuiOptions old_options = options_;
        const QString old_path = path_;
        const QString old_banner = banner_;
        const QString old_listing = listing_;
        const std::string old_listing_bytes = listing_bytes_;
        const std::vector<LineInfo> old_lines = lines_;
        const QString old_header = header_;
        const QString old_stats = stats_;
        const auto old_name_map = name_map_;
        const Annot::Set old_annot = annot_;
        const std::vector<QString> old_annot_warnings = annot_warnings_;
        const Annot::Set old_sidecar = sidecar_;
        const Annot::Set old_file_annot = file_annot_;
        const size_t old_function_count = function_count;
        const size_t old_instruction_count = instruction_count;
        const size_t old_label_count = label_count;
        const QString old_main_address = main_address;
        try {
            annot_ = std::move(annot);
            annot_warnings_ = std::move(annot_warnings);
            sidecar_ = std::move(sidecar);
            file_annot_ = std::move(file_annot);
            bin_ = std::move(bin);
            dis_ = std::move(dis);
            result_ = std::move(result);
            options_ = options;
            path_ = path;
            header_ = header;
            stats_ = stats;

            // Banner: format/packer, compiler, main, counts.
            QStringList parts;
            parts << QFileInfo(path).fileName();
            if (bin_->ne)
                parts << qs(bin_->ne->description);
            else if (bin_->omf)
                parts << qs(bin_->omf->description);
            else if (!bin_->packed.empty())
                parts << QString("MZ, packed with %1 (decompressed)").arg(qs(bin_->packed));
            else
                parts << (bin_->type == Bin_type::Exe ? "MZ executable" : "COM executable");
            if (bin_->compiler)
                parts << qs(bin_->compiler->name);
            main_address.clear();
            if (bin_->compiler && bin_->compiler->main) {
                // The compiler can name a main that is not in this file
                // (the startup object of a library, where _main is an
                // unresolved external): in recursive mode only claim a
                // main the analysis actually reached and labelled. In
                // linear mode there is no analysis to check against, so
                // the compiler's word stands.
                if (!result_)
                    main_address = qs(bin_->addr_str(bin_->compiler->main->first,
                                                     bin_->compiler->main->second));
                else
                    for (const auto& [off, label] : result_->labels)
                        if (label.visited && label.name == "main")
                            main_address = qs(bin_->addr_str(label.seg, label.off));
            }
            if (!main_address.isEmpty())
                parts << QString("main %1").arg(main_address);

            function_count = instruction_count = label_count = 0;
            if (result_) {
                instruction_count = result_->code.size();
                label_count = result_->labels.size();
                for (const auto& [off, label] : result_->labels)
                    if (label.visited &&
                        (label.type == Analyzer::Address_type::Call ||
                         label.type == Analyzer::Address_type::Start))
                        ++function_count; // entry included, unless data blocks it
                parts << QString("%1 functions · %2 instructions · %3 labels")
                             .arg(function_count)
                             .arg(instruction_count)
                             .arg(label_count);
                if (result_->sig_used)
                    parts << QString("%1 library functions recognised")
                                 .arg(result_->sig_recognised);
                if (!annot_.empty())
                    parts << QString("%1 user annotations").arg(annot_.entries.size());
                if (!annot_warnings_.empty())
                    parts << QString("%1 annotation warnings")
                                 .arg(annot_warnings_.size());
            }
            banner_ = parts.join("  —  ");

            name_map_.clear();
            print_listing(options_.syntax);
        } catch (...) {
            bin_ = std::move(old_bin);
            dis_ = std::move(old_dis);
            result_ = std::move(old_result);
            options_ = old_options;
            path_ = old_path;
            banner_ = old_banner;
            listing_ = old_listing;
            listing_bytes_ = old_listing_bytes;
            lines_ = old_lines;
            header_ = old_header;
            stats_ = old_stats;
            name_map_ = old_name_map;
            annot_ = old_annot;
            annot_warnings_ = old_annot_warnings;
            sidecar_ = old_sidecar;
            file_annot_ = old_file_annot;
            function_count = old_function_count;
            instruction_count = old_instruction_count;
            label_count = old_label_count;
            main_address = old_main_address;
            throw;
        }
        return true;
    } catch (const std::exception& e) {
        // Not only runtime_error: a corrupt file must be reported,
        // never take the window down with it.
        error = qs(e.what());
        return false;
    }
}

void Session::set_syntax(const QString& syntax)
{
    if (loaded())
        print_listing(syntax);
    options_.syntax = syntax; // only once the listing matches it
}

void Session::print_listing(const QString& syntax)
{
    dis_->set_syntax(syntax_value(syntax));
    // Collected beside the text and only kept with it, so a failed
    // print cannot leave lines_ describing another listing.
    std::vector<LineInfo> lines;
    std::string bytes;
    try {
        bytes = capture_bytes([&] {
            if (result_)
                rt_print(*bin_, *dis_, *result_, syntax == "att", &lines);
            else
                ls_disasm(*bin_, *dis_, &lines);
        });
    } catch (...) {
        dis_->set_syntax(Disasm::Syntax::Intel);
        throw;
    }
    dis_->set_syntax(Disasm::Syntax::Intel); // analysis/CFG decode in Intel
    QString listing = QString::fromStdString(bytes);
    // The line map indexes the document by block number, and Qt
    // breaks a block not only at '\n' but also at a lone '\r' and
    // at U+2029, which hostile text can carry into the listing (a
    // user comment, a signature or prototype name: none of those
    // inputs rejects them). Each such character would shift every
    // later line against its LineInfo, so the displayed copy --
    // not the exported bytes -- shows a space instead.
    listing.replace('\r', ' ');
    listing.replace(QChar(0x2029), ' ');
    listing_bytes_ = std::move(bytes);
    lines_ = std::move(lines);
    listing_ = std::move(listing);
}

std::vector<FunctionInfo> Session::functions() const
{
    std::vector<FunctionInfo> out;
    if (!result_)
        return out;
    using enum Analyzer::Address_type;
    for (const auto& [off, label] : result_->labels) {
        if (!label.visited || (label.type != Call && label.type != Start &&
                               label.type != Handler))
            continue;
        FunctionInfo info;
        info.name = qs(label_name(*bin_, label));
        if (label.type == Handler)
            info.name += QString(" (int 0x%1)").arg(label.vector, 2, 16, QChar('0'));
        info.address = qs(bin_->addr_str(label.seg, label.off));
        info.file_off = off;
        info.library = !label.library.empty();
        info.user_code = label.user_code;
        info.renamed = !label.user_name.empty();
        QStringList detail;
        if (label.user_code)
            detail << "code forced by user annotation";
        if (!label.user_name.empty())
            detail << "renamed by user annotation";
        if (!label.library.empty())
            detail << QString("library: %1").arg(qs(label.library));
        if (!label.inferred_proto.empty())
            detail << qs(label.inferred_proto);
        if (!label.sig_candidates.empty()) {
            QStringList candidates;
            for (const std::string& c : label.sig_candidates)
                candidates << qs(c);
            detail << QString("library candidates: %1 (ambiguous)")
                          .arg(candidates.join(", "));
        }
        info.detail = detail.join("\n");
        out.push_back(info);
    }
    return out;
}

std::vector<StringInfo> Session::strings() const
{
    std::vector<StringInfo> out;
    if (!result_)
        return out;
    // DOS-call strings, plus string data labels (e.g. const char *
    // arguments labelled through the stack by prototype annotation)
    std::map<uint64_t, std::pair<uint16_t, uint16_t>> found;
    std::map<uint64_t, size_t> lengths;
    for (const auto& [off, str] : result_->strings) {
        found[off] = {str.seg, str.off};
        lengths[off] = str.len;
    }
    for (const auto& [off, label] : result_->data)
        if (label.is_string && !found.count(off)) {
            found[off] = {label.seg, label.off};
            lengths[off] = label.str_len;
        }
    for (const auto& [off, seg_off] : found) {
        StringInfo info;
        info.address = qs(bin_->addr_str(seg_off.first, seg_off.second));
        info.file_off = off;
        const size_t len = off < bin_->data.size()
                               ? std::min(lengths[off], bin_->data.size() - off)
                               : 0;
        QString text;
        for (size_t i = 0; i < len; ++i) {
            const uint8_t c = bin_->data[off + i];
            if (c == 0)
                break;
            text += (c >= 0x20 && c < 0x7f) ? QChar(c) : QChar('.');
        }
        // A '$' is stripped only when it is the terminator the length
        // includes, not when a NUL-terminated string contains one.
        if (len > 0 && bin_->data[off + len - 1] == '$' && text.endsWith('$'))
            text.chop(1);
        info.text = text;
        out.push_back(info);
    }
    return out;
}

std::vector<XrefInfo> Session::xrefs_to(uint64_t file_off) const
{
    std::vector<XrefInfo> out;
    if (!result_)
        return out;
    if (const auto it = result_->labels.find(file_off); it != result_->labels.end())
        for (const Analyzer::XRef& x : it->second.xref)
            out.push_back({qs(bin_->addr_str(x.seg, x.off)), qs(x.istr), x.address});
    if (const auto it = result_->data.find(file_off); it != result_->data.end())
        for (const Analyzer::DataXRef& x : it->second.xref) {
            QString what = qs(x.istr);
            if (x.assumed)
                what += ", DS assumed";
            out.push_back({qs(bin_->addr_str(x.seg, x.off)), what, x.address});
        }
    return out;
}

QString Session::name_at(uint64_t file_off) const
{
    if (!result_)
        return {};
    const auto label = result_->labels.find(file_off);
    const auto data = result_->data.find(file_off);
    // A renamed data location (forced data over a function, a
    // string) shows its user name, not the unvisited code label's
    if (data != result_->data.end() && !data->second.user_name.empty() &&
        (label == result_->labels.end() || !label->second.visited))
        return qs(data->second.user_name);
    if (label != result_->labels.end())
        return qs(label_name(*bin_, label->second));
    if (data != result_->data.end())
        return qs(data_label_name(*bin_, data->second));
    return {};
}

std::optional<uint64_t> Session::offset_of_name(const QString& name) const
{
    if (!result_ || name.isEmpty())
        return std::nullopt;
    if (name_map_.empty()) {
        // Built once: go-to and label resolution ask by name, and a
        // linear scan per ask is wasteful on large files.
        for (const auto& [off, label] : result_->labels)
            if (label.visited && !label_name(*bin_, label).empty())
                name_map_.emplace(qs(label_name(*bin_, label)), off);
        for (const auto& [off, label] : result_->data)
            name_map_.emplace(qs(data_label_name(*bin_, label)), off);
        // A string line prints str_<address> even when the data label
        // at the same offset carries a public name.
        for (const auto& [off, str] : result_->strings)
            name_map_.emplace(
                QString("str_%1").arg(qs(bin_->addr_str(str.seg, str.off))), off);
    }
    const auto it = name_map_.find(name);
    return it == name_map_.end() ? std::nullopt
                                 : std::optional<uint64_t>(it->second);
}

int Session::count_name(const QString& name) const
{
    if (!result_ || name.isEmpty())
        return 0;
    int count = 0;
    for (const auto& [off, label] : result_->labels)
        if (label.visited && qs(label_name(*bin_, label)) == name)
            ++count;
    for (const auto& [off, label] : result_->data)
        if (qs(data_label_name(*bin_, label)) == name)
            ++count;
    return count;
}

std::optional<uint64_t> Session::target_at_insn(uint64_t file_off,
                                                const QString& name) const
{
    if (!result_)
        return std::nullopt;
    if (const auto it = result_->operand_labels.find(file_off);
        it != result_->operand_labels.end())
        for (const Analyzer::Operand_label& label : it->second)
            if (name_at(label.target) == name)
                return label.target;
    const auto insn_it = result_->code.find(file_off);
    if (insn_it == result_->code.end())
        return std::nullopt;
    // A call to an unresolved external holds only the addend: its
    // apparent target is not a label, whatever sits there (as in
    // rt_print).
    for (uint64_t i = file_off + 1; i < file_off + insn_it->second.size; ++i)
        if (bin_->import_name(i))
            return std::nullopt;
    const auto insn = dis_->make_insn();
    uint64_t addr = insn_it->second.off;
    const uint8_t *code = &bin_->data[file_off];
    size_t size = bin_->fsize() - file_off;
    if (!dis_->decode(code, size, addr, insn.get()))
        return std::nullopt;
    if (const auto target = Analyzer::direct_target(*bin_, *insn,
                                                    insn_it->second.seg);
        target && name_at(*target) == name)
        return target;
    return std::nullopt;
}

QString Session::address_text(uint64_t file_off) const
{
    if (!bin_)
        return {};
    if (result_) {
        if (const auto it = result_->code.find(file_off); it != result_->code.end())
            return qs(bin_->addr_str(it->second.seg, it->second.off));
        if (const auto it = result_->labels.find(file_off);
            it != result_->labels.end())
            return qs(bin_->addr_str(it->second.seg, it->second.off));
        if (const auto it = result_->data.find(file_off); it != result_->data.end())
            return qs(bin_->addr_str(it->second.seg, it->second.off));
    }
    if (bin_->segmented()) {
        for (const Binary::SegView& seg : bin_->segment_views())
            if (file_off >= seg.image_off && file_off < seg.image_off + seg.alloc)
                return qs(bin_->addr_str(
                    seg.seg_value,
                    static_cast<uint16_t>(file_off - seg.image_off)));
        return {};
    }
    if (bin_->type == Bin_type::Com)
        return QString("0x%1").arg(bin_->to_linear(file_off), 6, 16, QChar('0'));
    const uint32_t linear = bin_->to_linear(file_off);
    return qs(bin_->addr_str(static_cast<uint16_t>(linear >> 4),
                             static_cast<uint16_t>(linear & 0xf)));
}

bool Session::add_annotation(Annot::Entry entry, QString& error)
{
    if (!loaded()) {
        error = "nothing loaded";
        return false;
    }
    try {
        const auto entry_file = bin_->to_file(entry.seg, entry.off);
        if (!entry_file || *entry_file < bin_->image)
            throw std::runtime_error{
                "address " + bin_->addr_str(entry.seg, entry.off) +
                " is outside the image"};
        // Addresses compare by location, not spelling: segment
        // aliases (and the GUI's paragraph address for an MZ) name
        // the same byte as the listing's segment:offset
        const auto file_of = [&](const Annot::Entry& e) {
            return bin_->to_file(e.seg, e.off);
        };
        const auto same_addr = [&](const Annot::Entry& e) {
            const auto at = file_of(e);
            return at && *at == *entry_file;
        };
        // What the --annot files already force: a sidecar edit
        // that cannot take effect against them is an error here,
        // not a silent no-op saved to the sidecar
        const Annot::Resolved file_resolved = Annot::resolve(*bin_, file_annot_);
        const auto file_has = [&](Annot::Kind kind) {
            return std::ranges::any_of(file_annot_.entries, [&](const Annot::Entry& e) {
                return e.kind == kind && same_addr(e);
            });
        };

        Annot::Set next = sidecar_;
        switch (entry.kind) {
        case Annot::Kind::Name:
            if (entry.text.empty() && file_has(Annot::Kind::Name))
                throw std::runtime_error{
                    "the name at this address comes from a --annot file "
                    "and cannot be cleared from the GUI"};
            std::erase_if(next.entries, [&](const Annot::Entry& e) {
                return e.kind == Annot::Kind::Name && same_addr(e);
            });
            if (!entry.text.empty()) {
                // Duplicate user names are rejected, as in the file
                for (const Annot::Entry& e : file_annot_.entries)
                    if (e.kind == Annot::Kind::Name && e.text == entry.text &&
                        !same_addr(e))
                        throw std::runtime_error{
                            "name '" + entry.text +
                            "' is already used by another annotation"};
                for (const Annot::Entry& e : next.entries)
                    if (e.kind == Annot::Kind::Name && e.text == entry.text)
                        throw std::runtime_error{
                            "name '" + entry.text +
                            "' is already used by another annotation"};
                next.entries.push_back(entry);
            }
            break;
        case Annot::Kind::Code:
            if (file_resolved.is_data(*entry_file))
                throw std::runtime_error{
                    "this address is forced as data by a --annot file; "
                    "marking it as code in the sidecar would have no "
                    "effect"};
            std::erase_if(next.entries, [&](const Annot::Entry& e) {
                if (e.kind == Annot::Kind::Code)
                    return same_addr(e);
                if (e.kind != Annot::Kind::Data)
                    return false;
                // A data range covering the address, wherever it
                // starts, would win over the code seed
                const auto at = file_of(e);
                return at && *entry_file >= *at &&
                       *entry_file < *at + e.length;
            });
            next.entries.push_back(entry);
            break;
        case Annot::Kind::Data:
            if (std::ranges::any_of(
                    file_resolved.data_ranges, [&](const auto& range) {
                        return range.first <= *entry_file &&
                               *entry_file + entry.length <= range.second;
                    }))
                throw std::runtime_error{
                    "these bytes are already forced as data by a "
                    "--annot file"};
            std::erase_if(next.entries, [&](const Annot::Entry& e) {
                if (e.kind == Annot::Kind::Data)
                    return same_addr(e);
                if (e.kind != Annot::Kind::Code)
                    return false;
                const auto at = file_of(e);
                return at && *at >= *entry_file &&
                       *at < *entry_file + entry.length;
            });
            next.entries.push_back(entry);
            break;
        case Annot::Kind::Comment:
            if (file_has(Annot::Kind::Comment))
                throw std::runtime_error{
                    "the comment at this address comes from a --annot "
                    "file and cannot be replaced or cleared from the GUI"};
            std::erase_if(next.entries, [&](const Annot::Entry& e) {
                return e.kind == Annot::Kind::Comment && same_addr(e);
            });
            if (!entry.text.empty())
                next.entries.push_back(entry);
            break;
        }
        Annot::save_file(sidecar_path().toStdString(), next);
        sidecar_ = std::move(next);
        return true;
    } catch (const std::exception& e) {
        error = qs(e.what());
        return false;
    }
}
