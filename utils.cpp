#include "utils.h"

// Modified version of http://grapsus.net/blog/post/Hexadecimal-dump-in-C
void hexdump(const Binary& b, const uint8_t *data, uint16_t seg, uint32_t off, size_t size)
{
    printf("\n; Data:\n");

    for (uint64_t i = 0; i < size + ((size % 16) ? (16 - size % 16) : 0); i++) {
        /* print offset */
        if (i % 16 == 0) {
            printf(";%s: ", b.addr_str(seg, off + i).c_str());
        }

        /* print hex data */
        if (i < size) {
            printf("%02x ", 0xFF & data[i]);
        }
        else /* end of block, just aligning for ASCII dump */
        {
            printf("   ");
        }

        /* print ASCII dump */
        if (i % 16 == (16 - 1)) {
            printf("| ");
            for (uint64_t j = i - (16 - 1); j <= i; j++) {
                if (j >= size) /* end of block, not really printing */
                {
                    putchar(' ');
                }
                else if (isprint(data[j])) /* printable char */
                {
                    putchar(0xFF & data[j]);
                }
                else /* other char */
                {
                    putchar('.');
                }
            }
            printf(" |\n");
        }
    }
}

void print_stats(const Binary& bin, const Analyzer::Result& r)
{
    const std::map<uint64_t, Analyzer::Address>& l = r.labels;

    fprintf(stderr, "\n\n; Statistics: Address list size %zu\n\n", l.size());

    int a = 0, b = 0, c = 0;

    auto f = [&bin](const Analyzer::Address& l)
    {
        fprintf(stderr, ";\t \t ~ xref: {\n;\t\t\t");
        for (auto& x: l.xref)
            fprintf(stderr, "'%s, %s' ", bin.addr_str(x.seg, x.off).c_str(), x.istr.c_str());
        fprintf(stderr, "\n;\t\t}\n\n");
    };

    for (auto& [addr, val] : l) {
        switch (val.type) {
        case Analyzer::Address_type::Start:
            fprintf(stderr, ";\t %s: Start function (entry point )\n",
                bin.addr_str(val.seg, val.off).c_str());
            break;
        case Analyzer::Address_type::Call:
            fprintf(stderr, ";\t %s: function                  \t(visited: %s)\n",
                bin.addr_str(val.seg, val.off).c_str(), val.visited ? "true" : "false");
            f(val);
            a += (val.visited ? 1 : 0);
            break;
        case Analyzer::Address_type::Handler:
            fprintf(stderr, ";\t %s: int 0x%02x handler         \t(visited: %s)\n",
                bin.addr_str(val.seg, val.off).c_str(), val.vector, val.visited ? "true" : "false");
            f(val);
            break;
        case Analyzer::Address_type::Jump:
            fprintf(stderr, ";\t %s: branch address            \t(visited: %s)\n",
                bin.addr_str(val.seg, val.off).c_str(), val.visited ? "true" : "false");
            f(val);
            b += (val.visited ? 1 : 0);
            break;
        case Analyzer::Address_type::JmpX:
            fprintf(stderr, ";\t %s: conditional branch address\t(visited: %s)\n",
                bin.addr_str(val.seg, val.off).c_str(), val.visited ? "true" : "false");
            f(val);
            c += (val.visited ? 1 : 0);
            break;
        default:
            break;
        }
    }
    fprintf(stderr, "\n; Reached: %d function - %d branch address - %d conditional branch address\n", a + 1, b, c);

    size_t bytes = 0;

    for (auto& [addr, in] : r.code)
        bytes += in.size;

    fprintf(stderr, "; Code: %zu instructions, %zu bytes\n", r.code.size(), bytes);
    fprintf(stderr, "; Jump tables: %zu, %zu entries followed - far pointers in the data: %zu\n",
            r.tables, r.table_entries, r.far_ptrs);
    fprintf(stderr, "; Strings: %zu - interrupt handlers installed: %zu\n", r.strings.size(), r.handlers);
    fprintf(stderr, "; Not followed: %zu indirect or out of file branches - %zu paths into the middle of an instruction"
                    " - %zu paths into invalid opcodes\n\n", r.unresolved, r.overlaps, r.invalid);
}
