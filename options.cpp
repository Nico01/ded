#include <charconv>
#include <cstdlib>
#include <getopt.h>

#include "options.h"
#include "utils.h"

Options::Options(int argc, char *argv[])
{
    int c;

    static const option long_options[] = {
        {"no-unpack", no_argument, nullptr, 'U'},
        {"sig", required_argument, nullptr, 'S'},
        {"proto", required_argument, nullptr, 'P'},
        {"annot", required_argument, nullptr, 'A'},
        {"disasm", required_argument, nullptr, 'D'},
        {nullptr, 0, nullptr, 0},
    };

    while ((c = getopt_long(argc, argv, "Hmhrve:s:f:U", long_options, nullptr)) != -1) {
        switch (c) {
        case 'H':
            usage(argv[0]);
        case 'm':
            mz = true;
            break;
        case 'h':
            hdr = true;
            break;
        case 'r':
            recursive = true;
            break;
        case 'v':
            verbose = true;
            break;
        case 'e': {
            entry = true;
            const std::string_view text{optarg};
            std::from_chars(text.data(), text.data() + text.size(), ep, 16);
            break;
        }
        case 's':
            syntax = true;
            syntax_name = optarg;
            break;
        case 'f':
            filename = optarg;
            break;
        case 'U':
            no_unpack = true;
            break;
        case 'S':
            sig_files.emplace_back(optarg);
            recursive = true; // recognition needs the analysis
            break;
        case 'P':
            proto_files.emplace_back(optarg);
            recursive = true; // annotation needs the analysis
            break;
        case 'A':
            annot_files.emplace_back(optarg);
            recursive = true; // user annotations need the analysis
            break;
        case 'D':
            disasm_name = optarg;
            break;
        default:
            usage(argv[0]);
        }
    }
}

[[noreturn]] void usage(std::string_view program)
{
    err("\nUsage: {} <option> -f <file>\n"
        "\n\tOptions:\n"
        "\n\t-H    display this information\n"
        "\n\t-m    disassemble DOS MZ 16 bits executable\n"
        "\n\t-h    if -m display the DOS MZ header\n"
        "\n\t-r    disassemble file using recursive traversal algorithm (experimental)\n"
        "\n\t-v    verbose mode: if -r display the list of addresses found\n"
        "\n\t-e    specifies an entry point (offset in the file, hex)\n\n"
        "\n\t-s    specifies instructions syntax (att, intel, masm) - default is 'intel'\n\n"
        "\t--disasm NAME\n"
        "\t      disassembler backend: capstone (default) or zydis.\n"
        "\t      Zydis is optional at build time (make ZYDIS=1);\n"
        "\t      asking for it in a build without it is an error.\n\n"
        "\n\t-f    input file\n"
        "\t--sig FILE\n"
        "\t      library function signature database (repeatable, implies -r):\n"
        "\t      functions matching a signature are named after it.\n"
        "\t      Generate one from a .lib/.obj with ded-siggen. Calls to\n"
        "\t      recognised functions are annotated from built-in C library\n"
        "\t      prototypes (argument pushes, string arguments labelled)\n"
        "\t--proto FILE\n"
        "\t      extra function prototypes (repeatable, implies -r):\n"
        "\t      proto<TAB>name<TAB>return type<TAB>type name, type name, ...\n"
        "\t--annot FILE\n"
        "\t      user annotations (repeatable, implies -r), one per line,\n"
        "\t      tab-separated: code<TAB>address, data<TAB>address[<TAB>length],\n"
        "\t      name<TAB>address<TAB>identifier, comment<TAB>address<TAB>text.\n"
        "\t      Addresses as printed (0000:0295, or 0x295 for a .COM).\n"
        "\t      code seeds a function entry, data forces bytes to print\n"
        "\t      as data even when reached, name renames a label everywhere.\n"
        "\t-U, --no-unpack\n"
        "\t      do not decompress LZEXE/PKLITE/EXEPACK-packed executables, and\n"
        "\t      analyse the DOS stub of an NE (16-bit Windows/OS/2) file,\n"
        "\t      or the raw records of an OMF object module/library\n\n"
        "\n\tNote:"
        "\n\tif no flags are given the input file is treated as a headerless 16 bits\n"
        "\texecutable (.COM) and the linear sweep algorithm is used.\n\n",
        program);

    std::exit(EXIT_FAILURE);
}
