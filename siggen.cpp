// ded-siggen: generate a ded signature database from OMF .lib/.obj files.
//
// For every public in a code segment, the function's bytes are taken from
// the load image ded's OMF loader builds, with the bytes the linker
// patches (FIXUPP and BAKPAT locations) wildcarded: those are the bytes
// that may differ once the function is linked into a program. A
// self-relative fixup whose target is in the same segment is the one
// exception: its displacement survives linking unchanged, so it stays
// invariant and keeps the signature specific.
//
// Function boundaries are heuristic, as they must be from OMF alone: a
// function runs from its public to the next distinct public in the same
// segment, or to the end of the segment's placed data. A module whose
// last public is followed by static helpers therefore signs those bytes
// too; they are normally linked in with it, so the signature still
// matches, but a program that pulls the module in differently may miss.
// Publics at the same address, and ALIAS records, become one signature
// with several names. Functions under 8 bytes, or with fewer than 8
// invariant bytes (6 in the pattern), are skipped: a generic prologue
// that short would match everywhere.

#include <algorithm>
#include <cstdio>
#include <format>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "flirt.h"
#include "omf.h"

namespace {

void err_line(const std::string& s)
{
    std::fwrite(s.data(), 1, s.size(), stderr);
    std::fputc('\n', stderr);
}

std::string token(std::string s)
{
    if (s.empty())
        return "-";
    for (char& c : s)
        if (c == ' ' || c == '\t' || c == ',')
            c = '_';
    return s;
}

std::string basename(const std::string& path)
{
    const size_t slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::vector<uint8_t> read_file(const std::string& path)
{
    std::ifstream in{path, std::ios::binary};
    if (!in)
        throw std::runtime_error{std::format("cannot open {}", path)};
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

struct Stats {
    size_t signatures = 0;
    size_t skipped_tiny = 0;
    size_t skipped_weak = 0;
    size_t skipped_noncode = 0;
};

void generate(const std::string& path, const std::string& compiler,
              const std::string& model, const std::string& library_override,
              std::vector<Flirt::Signature>& out, Stats& stats)
{
    const std::vector<uint8_t> data = read_file(path);
    const std::optional<OmfLoaded> loaded = try_load_omf(data);
    if (!loaded)
        throw std::runtime_error{std::format("{}: not an OMF object module or library", path)};
    const OmfInfo& info = loaded->info;
    const std::string library = token(library_override.empty() ? basename(path)
                                                               : library_override);

    // Alias name by substitute name
    std::map<std::string, std::vector<std::string>> aliases;
    for (const auto& [alias, substitute] : info.aliases)
        aliases[substitute].push_back(alias);

    // Code publics grouped by segment, then by address: several publics
    // at one address are aliases of one function
    std::map<int, std::map<uint32_t, std::vector<const OmfPublic *>>> by_segment;
    for (const OmfPublic& p : info.publics) {
        if (p.seg_number == 0)
            continue;
        const OmfSegment& seg = info.segments[p.seg_number - 1];
        if (!seg.code || seg.debug || seg.use32) {
            ++stats.skipped_noncode;
            continue;
        }
        // Locate by image offset: a group public's offset is from the
        // group base, not from the segment it lands in
        const OmfSegment *containing = nullptr;
        for (const OmfSegment& s : info.segments)
            if (p.image_off >= s.image_off && p.image_off < s.image_off + s.file_len &&
                (!containing || s.image_off >= containing->image_off))
                containing = &s;
        if (!containing || !containing->code || containing->debug || containing->use32) {
            ++stats.skipped_noncode;
            continue;
        }
        const uint32_t off = static_cast<uint32_t>(p.image_off - containing->image_off);
        by_segment[containing->number][off].push_back(&p);
    }

    for (const auto& [seg_number, functions] : by_segment) {
        const OmfSegment& seg = info.segments[seg_number - 1];
        for (auto it = functions.begin(); it != functions.end(); ++it) {
            const uint32_t off = it->first;
            const uint32_t end = std::next(it) != functions.end()
                                     ? std::next(it)->first
                                     : seg.file_len;
            if (end <= off)
                continue;
            const uint32_t length = end - off;
            if (length < 8) {
                ++stats.skipped_tiny;
                continue;
            }
            const uint64_t at = seg.image_off + off;
            std::vector<bool> mask(length, false);
            auto apply_mask = [&](uint64_t image_off, int size) {
                for (int i = 0; i < size; ++i) {
                    const int64_t rel = static_cast<int64_t>(image_off) + i -
                                        static_cast<int64_t>(at);
                    if (rel >= 0 && rel < length)
                        mask[static_cast<size_t>(rel)] = true;
                }
            };
            for (const OmfFixup& f : info.fixups) {
                // A self-relative branch within the segment keeps its
                // displacement when linked; everything else is patched
                if (f.self_rel && f.target_seg_number == seg_number)
                    continue;
                apply_mask(f.image_off, f.size);
            }
            for (const OmfBakpat& bp : info.bakpats)
                apply_mask(bp.image_off, bp.size);

            const size_t pattern_len = std::min<uint32_t>(32, length);
            size_t invariant = 0, pattern_invariant = 0;
            for (uint32_t i = 0; i < length; ++i)
                if (!mask[i]) {
                    ++invariant;
                    if (i < pattern_len)
                        ++pattern_invariant;
                }
            if (invariant < 8 || pattern_invariant < 6) {
                ++stats.skipped_weak;
                continue;
            }

            Flirt::Signature sig;
            for (const OmfPublic *p : it->second) {
                if (!std::ranges::contains(sig.names, p->name))
                    sig.names.push_back(p->name);
                for (const std::string& alias : aliases[p->name])
                    if (!std::ranges::contains(sig.names, alias))
                        sig.names.push_back(alias);
            }
            sig.length = length;
            for (uint32_t i = 0; i < pattern_len; ++i)
                sig.pattern.push_back(mask[i] ? std::nullopt
                                              : std::optional{loaded->image[at + i]});
            std::vector<bool> rest_mask(mask.begin() + pattern_len, mask.end());
            sig.crc = Flirt::crc32(&loaded->image[at + pattern_len],
                                   length - pattern_len, rest_mask);
            for (uint32_t i = 0; i < length;) {
                if (!mask[i]) {
                    ++i;
                    continue;
                }
                const uint32_t start = i;
                while (i < length && mask[i])
                    ++i;
                sig.fixups.emplace_back(start, i - start);
            }
            sig.compiler = token(compiler);
            sig.model = token(model);
            sig.library = library;
            sig.module = token(seg.module);
            out.push_back(std::move(sig));
            ++stats.signatures;
        }
    }
}

[[noreturn]] void usage(const char *program, int code = 2)
{
    err_line(std::format(
        "Usage: {} [--compiler NAME] [--model MODEL] [--library NAME]\n"
        "          [-o FILE] <library.lib|module.obj>...\n"
        "\n"
        "Generate a ded signature database (FLIRT-style library function\n"
        "signatures) from OMF libraries or object modules. The database\n"
        "goes to stdout, or to FILE with -o. --compiler and --model tag\n"
        "every signature (e.g. --compiler \"Borland C++ 3.1\" --model small);\n"
        "--library overrides the library name taken from each file name.\n"
        "Use the result with: ded -r --sig FILE -f program.exe",
        program));
    std::exit(code);
}

} // namespace

int main(int argc, char *argv[])
{
    std::string compiler, model, library, output;
    std::vector<std::string> inputs;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto value = [&]() -> std::string {
            if (++i >= argc)
                usage(argv[0]);
            return argv[i];
        };
        if (arg == "--compiler")
            compiler = value();
        else if (arg == "--model")
            model = value();
        else if (arg == "--library")
            library = value();
        else if (arg == "-o" || arg == "--output")
            output = value();
        else if (arg == "-h" || arg == "--help")
            usage(argv[0], 0);
        else if (!arg.empty() && arg[0] == '-')
            usage(argv[0]);
        else
            inputs.push_back(arg);
    }
    if (inputs.empty())
        usage(argv[0]);

    try {
        std::vector<Flirt::Signature> signatures;
        Stats stats;
        for (const std::string& path : inputs)
            generate(path, compiler, model, library, signatures, stats);

        // Drop exact duplicates (the same library given twice, a module
        // repeated in a library), keep distinct names with identical
        // bytes: those are genuinely ambiguous and ded says so
        std::set<std::string> seen;
        std::vector<std::string> lines;
        for (const Flirt::Signature& sig : signatures) {
            std::string line = Flirt::format_signature(sig);
            if (seen.insert(line).second)
                lines.push_back(std::move(line));
        }
        std::ranges::sort(lines);

        std::string text =
            "# ded signature database: FLIRT-style library function signatures\n"
            "# generated by ded-siggen from OMF .lib/.obj files; "
            "see flirt.h for the format\n"
            "ded-sig 1\n";
        for (const std::string& line : lines)
            text += line + "\n";

        if (output.empty()) {
            std::fwrite(text.data(), 1, text.size(), stdout);
        } else {
            std::ofstream out{output};
            if (!out)
                throw std::runtime_error{std::format("cannot write {}", output)};
            out << text;
        }
        err_line(std::format(
            "ded-siggen: {} signatures from {} file{} "
            "({} tiny, {} weak, {} non-code publics skipped)",
            lines.size(), inputs.size(), inputs.size() == 1 ? "" : "s",
            stats.skipped_tiny, stats.skipped_weak, stats.skipped_noncode));
        return lines.empty() ? 1 : 0;
    } catch (const std::runtime_error& e) {
        err_line(std::format("ded-siggen: {}", e.what()));
        return 1;
    }
}
