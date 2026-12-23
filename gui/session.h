#pragma once

// One loaded file and its analysis, driven in-process through the same
// core the CLI uses (Binary, Analyzer, Flirt, Proto, rt_print). The
// listing text is captured through the output sink in utils.h, so it is
// byte-identical to what the CLI prints, and the printer records one
// LineInfo per listing line alongside it (lineinfo.h); functions,
// cross-references and strings come from the structured
// Analyzer::Result. Nothing parses the listing text.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <map>
#include <utility>
#include <vector>

#include <QString>
#include <QStringList>

#include "../analyzer.h"
#include "../annot.h"
#include "../binary.h"
#include "../disassembler.h"
#include "../lineinfo.h"

struct GuiOptions {
    bool recursive = true;
    bool no_unpack = false;
    QString syntax = "intel"; // intel, masm or att
    QString disasm = "capstone"; // capstone or zydis (build permitting)
    QStringList sig_files;
    QStringList proto_files;
    QStringList annot_files; // --annot user annotation files
};

struct FunctionInfo {
    QString name;
    QString address; // segment:offset as printed
    uint64_t file_off = 0;
    QString detail; // library origin / inferred prototype, for the tooltip
    bool library = false;
    bool user_code = false; // seeded by a `code` user annotation
    bool renamed = false;   // named by a user annotation
};

struct StringInfo {
    QString address;
    QString text;
    uint64_t file_off = 0;
};

struct XrefInfo {
    QString from; // address of the referencing instruction/pointer
    QString what; // "call", "jmp", "read", "far pointer", ...
    uint64_t file_off = 0;
};

class Session {
public:
    // Load and analyse `path`. On failure returns false and sets
    // `error` to the core's message; the previous session is kept.
    bool load(const QString& path, const GuiOptions& options, QString& error);

    // Re-print the listing in another syntax (no re-analysis).
    void set_syntax(const QString& syntax);

    [[nodiscard]] bool loaded() const { return bin_ != nullptr; }
    [[nodiscard]] const Binary& binary() const { return *bin_; }
    [[nodiscard]] const Analyzer::Result *result() const
    {
        return result_ ? &*result_ : nullptr;
    }
    [[nodiscard]] const Disasm::Disassembler& disassembler() const { return *dis_; }

    [[nodiscard]] const QString& path() const { return path_; }
    [[nodiscard]] const QString& banner() const { return banner_; }
    [[nodiscard]] const QString& listing() const { return listing_; }
    // The listing exactly as the core printed it, for export: the
    // QString form cannot hold every byte a name might contain.
    [[nodiscard]] const std::string& listing_bytes() const { return listing_bytes_; }
    // One LineInfo per listing line, in order: the line <-> file
    // offset map's source, recorded by the printer as it printed.
    [[nodiscard]] const std::vector<LineInfo>& listing_lines() const
    {
        return lines_;
    }
    [[nodiscard]] const QString& header() const { return header_; }
    [[nodiscard]] const QString& stats() const { return stats_; }
    [[nodiscard]] const GuiOptions& options() const { return options_; }

    // User annotations: files from --annot plus the sidecar
    // "<file>.ded-annot" next to the binary, loaded automatically
    // when present. GUI edits go to the sidecar, saved on change;
    // the caller reloads to re-analyse.
    [[nodiscard]] const Annot::Set& annotations() const { return annot_; }
    // Annotations that were skipped, clipped, overridden or had
    // no effect, as the CLI prints them: never silent in the GUI
    [[nodiscard]] const std::vector<QString>& annotation_warnings() const
    {
        return annot_warnings_;
    }
    [[nodiscard]] QString sidecar_path() const { return path_ + ".ded-annot"; }
    // Add/replace one annotation in the sidecar and save it.
    // A name entry replaces any name at that address (empty text
    // clears it); `code` drops data ranges covering the address and
    // `data` drops a code entry at it, so the two never fight.
    bool add_annotation(Annot::Entry entry, QString& error);
    // segment:offset (or plain 0x offset for a .COM) naming a file
    // offset, as an annotation address is written
    [[nodiscard]] QString address_text(uint64_t file_off) const;

    [[nodiscard]] std::vector<FunctionInfo> functions() const;
    [[nodiscard]] std::vector<StringInfo> strings() const;
    // Incoming references to a file offset (code label or data label).
    [[nodiscard]] std::vector<XrefInfo> xrefs_to(uint64_t file_off) const;
    // Name shown for a location, empty when it has none.
    [[nodiscard]] QString name_at(uint64_t file_off) const;
    // File offset of a label/data name as printed, when known. A name
    // can occur more than once (the same public in two library
    // modules); this returns the first, count_name() says how many.
    [[nodiscard]] std::optional<uint64_t> offset_of_name(const QString& name) const;
    [[nodiscard]] int count_name(const QString& name) const;
    // The labelled target of the instruction at `file_off` when it is
    // called `name` (a branch/call target or a labelled operand):
    // resolves a clicked name in context, which is the only way to
    // tell duplicate names apart.
    [[nodiscard]] std::optional<uint64_t> target_at_insn(uint64_t file_off,
                                                         const QString& name) const;

    size_t function_count = 0;
    size_t instruction_count = 0;
    size_t label_count = 0;
    QString main_address; // empty when main was not recognised

private:
    void print_listing(const QString& syntax);

    std::unique_ptr<Binary> bin_;
    std::unique_ptr<Disasm::Disassembler> dis_;
    std::optional<Analyzer::Result> result_;
    GuiOptions options_;
    QString path_;
    QString banner_;
    QString listing_;
    std::string listing_bytes_;
    std::vector<LineInfo> lines_; // parallel to the listing's lines
    QString header_;
    QString stats_;
    mutable std::map<QString, uint64_t> name_map_; // label/data name -> offset
    Annot::Set annot_;        // every annotation in effect
    std::vector<QString> annot_warnings_; // skipped/ineffective annotations
    Annot::Set sidecar_;      // the sidecar file's entries (GUI edits)
    Annot::Set file_annot_;   // entries from --annot files
};
