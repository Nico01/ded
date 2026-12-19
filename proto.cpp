#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>

#include "proto.h"

namespace Proto {
namespace {

enum class Type {
    Unknown,  // inference only; never in a prototype
    Void,
    Char,     // pushed as a word, like every small integer
    Int,
    UInt,
    Long,
    ULong,
    SizeT,
    Float,    // 4 bytes as a parameter, promoted to double when variadic
    Double,   // 8 bytes
    PtrChar,
    PtrConstChar,
    PtrVoid,
    PtrConstVoid,
    PtrFile,
    PtrInt,
    PtrUInt,
    PtrLong,
    PtrFloat,
    PtrDouble,
    PtrPtrChar,
    PtrStruct, // pointer to a struct: fields at nonzero offsets, kind unknown
    FuncPtr,  // code pointer: near or far with the code model
    VaList,   // a pointer-sized opaque
};

bool is_pointer(Type t)
{
    return t >= Type::PtrChar;
}

bool is_string_ptr(Type t)
{
    return t == Type::PtrChar || t == Type::PtrConstChar;
}

const char *type_name(Type t)
{
    switch (t) {
    case Type::Unknown: return "?";
    case Type::Void: return "void";
    case Type::Char: return "char";
    case Type::Int: return "int";
    case Type::UInt: return "unsigned";
    case Type::Long: return "long";
    case Type::ULong: return "unsigned long";
    case Type::SizeT: return "size_t";
    case Type::Float: return "float";
    case Type::Double: return "double";
    case Type::PtrChar: return "char *";
    case Type::PtrConstChar: return "const char *";
    case Type::PtrVoid: return "void *";
    case Type::PtrConstVoid: return "const void *";
    case Type::PtrFile: return "FILE *";
    case Type::PtrInt: return "int *";
    case Type::PtrUInt: return "unsigned *";
    case Type::PtrLong: return "long *";
    case Type::PtrFloat: return "float *";
    case Type::PtrDouble: return "double *";
    case Type::PtrPtrChar: return "char **";
    case Type::PtrStruct: return "struct *";
    case Type::FuncPtr: return "function pointer";
    case Type::VaList: return "va_list";
    }
    return "?";
}

struct Param {
    Type type;
    std::string name;
};

} // namespace

struct Table::Entry {
    std::string name; // without leading underscores
    Type ret = Type::Void;
    std::vector<Param> params;
    bool variadic = false;
    int format_param = -1; // index of the printf/scanf format parameter
    bool scanf_family = false;
};

namespace {

using T = Type;

// The built-in prototypes: the common C library (stdio, stdlib, string,
// ctype, math, time, signal) and the DOS-era extras every Borland and
// Microsoft program of the period uses (conio, io, dos). Parameter names
// follow the headers. Adding a function is adding a row.
struct Builtin {
    const char *name;
    Type ret;
    std::vector<Param> params;
    bool variadic = false;
    int format_param = -1;
    bool scanf_family = false;
};

const std::vector<Builtin>& builtins()
{
    static const std::vector<Builtin> table = {
        // stdio
        {"printf", T::Int, {{T::PtrConstChar, "fmt"}}, true, 0},
        {"fprintf", T::Int, {{T::PtrFile, "stream"}, {T::PtrConstChar, "fmt"}}, true, 1},
        {"sprintf", T::Int, {{T::PtrChar, "buf"}, {T::PtrConstChar, "fmt"}}, true, 1},
        {"snprintf", T::Int, {{T::PtrChar, "buf"}, {T::SizeT, "size"}, {T::PtrConstChar, "fmt"}}, true, 2},
        {"vprintf", T::Int, {{T::PtrConstChar, "fmt"}, {T::VaList, "ap"}}},
        {"vfprintf", T::Int, {{T::PtrFile, "stream"}, {T::PtrConstChar, "fmt"}, {T::VaList, "ap"}}},
        {"vsprintf", T::Int, {{T::PtrChar, "buf"}, {T::PtrConstChar, "fmt"}, {T::VaList, "ap"}}},
        {"scanf", T::Int, {{T::PtrConstChar, "fmt"}}, true, 0, true},
        {"fscanf", T::Int, {{T::PtrFile, "stream"}, {T::PtrConstChar, "fmt"}}, true, 1, true},
        {"sscanf", T::Int, {{T::PtrConstChar, "str"}, {T::PtrConstChar, "fmt"}}, true, 1, true},
        {"fopen", T::PtrFile, {{T::PtrConstChar, "path"}, {T::PtrConstChar, "mode"}}},
        {"freopen", T::PtrFile, {{T::PtrConstChar, "path"}, {T::PtrConstChar, "mode"}, {T::PtrFile, "stream"}}},
        {"fclose", T::Int, {{T::PtrFile, "stream"}}},
        {"fread", T::SizeT, {{T::PtrVoid, "ptr"}, {T::SizeT, "size"}, {T::SizeT, "n"}, {T::PtrFile, "stream"}}},
        {"fwrite", T::SizeT, {{T::PtrConstVoid, "ptr"}, {T::SizeT, "size"}, {T::SizeT, "n"}, {T::PtrFile, "stream"}}},
        {"fgets", T::PtrChar, {{T::PtrChar, "buf"}, {T::Int, "size"}, {T::PtrFile, "stream"}}},
        {"fputs", T::Int, {{T::PtrConstChar, "str"}, {T::PtrFile, "stream"}}},
        {"fputc", T::Int, {{T::Int, "c"}, {T::PtrFile, "stream"}}},
        {"putc", T::Int, {{T::Int, "c"}, {T::PtrFile, "stream"}}},
        {"fgetc", T::Int, {{T::PtrFile, "stream"}}},
        {"getc", T::Int, {{T::PtrFile, "stream"}}},
        {"ungetc", T::Int, {{T::Int, "c"}, {T::PtrFile, "stream"}}},
        {"feof", T::Int, {{T::PtrFile, "stream"}}},
        {"ferror", T::Int, {{T::PtrFile, "stream"}}},
        {"clearerr", T::Void, {{T::PtrFile, "stream"}}},
        {"fflush", T::Int, {{T::PtrFile, "stream"}}},
        {"fseek", T::Int, {{T::PtrFile, "stream"}, {T::Long, "offset"}, {T::Int, "whence"}}},
        {"ftell", T::Long, {{T::PtrFile, "stream"}}},
        {"rewind", T::Void, {{T::PtrFile, "stream"}}},
        {"fgetpos", T::Int, {{T::PtrFile, "stream"}, {T::PtrLong, "pos"}}},
        {"fsetpos", T::Int, {{T::PtrFile, "stream"}, {T::PtrLong, "pos"}}},
        {"setvbuf", T::Int, {{T::PtrFile, "stream"}, {T::PtrChar, "buf"}, {T::Int, "mode"}, {T::SizeT, "size"}}},
        {"setbuf", T::Void, {{T::PtrFile, "stream"}, {T::PtrChar, "buf"}}},
        {"perror", T::Void, {{T::PtrConstChar, "msg"}}},
        {"remove", T::Int, {{T::PtrConstChar, "path"}}},
        {"rename", T::Int, {{T::PtrConstChar, "old"}, {T::PtrConstChar, "new"}}},
        {"tmpnam", T::PtrChar, {{T::PtrChar, "buf"}}},
        {"tmpfile", T::PtrFile, {}},
        {"puts", T::Int, {{T::PtrConstChar, "str"}}},
        {"putchar", T::Int, {{T::Int, "c"}}},
        {"getchar", T::Int, {}},
        {"gets", T::PtrChar, {{T::PtrChar, "buf"}}},
        // stdlib
        {"malloc", T::PtrVoid, {{T::SizeT, "size"}}},
        {"calloc", T::PtrVoid, {{T::SizeT, "n"}, {T::SizeT, "size"}}},
        {"realloc", T::PtrVoid, {{T::PtrVoid, "ptr"}, {T::SizeT, "size"}}},
        {"free", T::Void, {{T::PtrVoid, "ptr"}}},
        {"exit", T::Void, {{T::Int, "status"}}},
        {"_exit", T::Void, {{T::Int, "status"}}},
        {"abort", T::Void, {}},
        {"atexit", T::Int, {{T::FuncPtr, "func"}}},
        {"atoi", T::Int, {{T::PtrConstChar, "str"}}},
        {"atol", T::Long, {{T::PtrConstChar, "str"}}},
        {"atof", T::Double, {{T::PtrConstChar, "str"}}},
        {"strtol", T::Long, {{T::PtrConstChar, "str"}, {T::PtrPtrChar, "end"}, {T::Int, "base"}}},
        {"strtoul", T::ULong, {{T::PtrConstChar, "str"}, {T::PtrPtrChar, "end"}, {T::Int, "base"}}},
        {"strtod", T::Double, {{T::PtrConstChar, "str"}, {T::PtrPtrChar, "end"}}},
        {"rand", T::Int, {}},
        {"srand", T::Void, {{T::UInt, "seed"}}},
        {"qsort", T::Void, {{T::PtrVoid, "base"}, {T::SizeT, "n"}, {T::SizeT, "size"}, {T::FuncPtr, "compare"}}},
        {"bsearch", T::PtrVoid, {{T::PtrConstVoid, "key"}, {T::PtrConstVoid, "base"}, {T::SizeT, "n"}, {T::SizeT, "size"}, {T::FuncPtr, "compare"}}},
        {"abs", T::Int, {{T::Int, "x"}}},
        {"labs", T::Long, {{T::Long, "x"}}},
        {"getenv", T::PtrChar, {{T::PtrConstChar, "name"}}},
        {"putenv", T::Int, {{T::PtrConstChar, "str"}}},
        {"system", T::Int, {{T::PtrConstChar, "command"}}},
        // string
        {"strcpy", T::PtrChar, {{T::PtrChar, "dest"}, {T::PtrConstChar, "src"}}},
        {"strncpy", T::PtrChar, {{T::PtrChar, "dest"}, {T::PtrConstChar, "src"}, {T::SizeT, "n"}}},
        {"strcat", T::PtrChar, {{T::PtrChar, "dest"}, {T::PtrConstChar, "src"}}},
        {"strncat", T::PtrChar, {{T::PtrChar, "dest"}, {T::PtrConstChar, "src"}, {T::SizeT, "n"}}},
        {"strcmp", T::Int, {{T::PtrConstChar, "a"}, {T::PtrConstChar, "b"}}},
        {"strncmp", T::Int, {{T::PtrConstChar, "a"}, {T::PtrConstChar, "b"}, {T::SizeT, "n"}}},
        {"stricmp", T::Int, {{T::PtrConstChar, "a"}, {T::PtrConstChar, "b"}}},
        {"strnicmp", T::Int, {{T::PtrConstChar, "a"}, {T::PtrConstChar, "b"}, {T::SizeT, "n"}}},
        {"strchr", T::PtrChar, {{T::PtrConstChar, "str"}, {T::Int, "c"}}},
        {"strrchr", T::PtrChar, {{T::PtrConstChar, "str"}, {T::Int, "c"}}},
        {"strstr", T::PtrChar, {{T::PtrConstChar, "haystack"}, {T::PtrConstChar, "needle"}}},
        {"strlen", T::SizeT, {{T::PtrConstChar, "str"}}},
        {"strtok", T::PtrChar, {{T::PtrChar, "str"}, {T::PtrConstChar, "delim"}}},
        {"strspn", T::SizeT, {{T::PtrConstChar, "str"}, {T::PtrConstChar, "accept"}}},
        {"strcspn", T::SizeT, {{T::PtrConstChar, "str"}, {T::PtrConstChar, "reject"}}},
        {"strpbrk", T::PtrChar, {{T::PtrConstChar, "str"}, {T::PtrConstChar, "accept"}}},
        {"strdup", T::PtrChar, {{T::PtrConstChar, "str"}}},
        {"strupr", T::PtrChar, {{T::PtrChar, "str"}}},
        {"strlwr", T::PtrChar, {{T::PtrChar, "str"}}},
        {"strrev", T::PtrChar, {{T::PtrChar, "str"}}},
        {"strerror", T::PtrChar, {{T::Int, "errnum"}}},
        {"memcpy", T::PtrVoid, {{T::PtrVoid, "dest"}, {T::PtrConstVoid, "src"}, {T::SizeT, "n"}}},
        {"memmove", T::PtrVoid, {{T::PtrVoid, "dest"}, {T::PtrConstVoid, "src"}, {T::SizeT, "n"}}},
        {"memcmp", T::Int, {{T::PtrConstVoid, "a"}, {T::PtrConstVoid, "b"}, {T::SizeT, "n"}}},
        {"memchr", T::PtrVoid, {{T::PtrConstVoid, "ptr"}, {T::Int, "c"}, {T::SizeT, "n"}}},
        {"memset", T::PtrVoid, {{T::PtrVoid, "ptr"}, {T::Int, "c"}, {T::SizeT, "n"}}},
        // ctype
        {"isalpha", T::Int, {{T::Int, "c"}}},
        {"isdigit", T::Int, {{T::Int, "c"}}},
        {"isalnum", T::Int, {{T::Int, "c"}}},
        {"isspace", T::Int, {{T::Int, "c"}}},
        {"isupper", T::Int, {{T::Int, "c"}}},
        {"islower", T::Int, {{T::Int, "c"}}},
        {"isprint", T::Int, {{T::Int, "c"}}},
        {"ispunct", T::Int, {{T::Int, "c"}}},
        {"iscntrl", T::Int, {{T::Int, "c"}}},
        {"isxdigit", T::Int, {{T::Int, "c"}}},
        {"toupper", T::Int, {{T::Int, "c"}}},
        {"tolower", T::Int, {{T::Int, "c"}}},
        // math
        {"sin", T::Double, {{T::Double, "x"}}},
        {"cos", T::Double, {{T::Double, "x"}}},
        {"tan", T::Double, {{T::Double, "x"}}},
        {"asin", T::Double, {{T::Double, "x"}}},
        {"acos", T::Double, {{T::Double, "x"}}},
        {"atan", T::Double, {{T::Double, "x"}}},
        {"atan2", T::Double, {{T::Double, "y"}, {T::Double, "x"}}},
        {"sinh", T::Double, {{T::Double, "x"}}},
        {"cosh", T::Double, {{T::Double, "x"}}},
        {"tanh", T::Double, {{T::Double, "x"}}},
        {"exp", T::Double, {{T::Double, "x"}}},
        {"log", T::Double, {{T::Double, "x"}}},
        {"log10", T::Double, {{T::Double, "x"}}},
        {"pow", T::Double, {{T::Double, "x"}, {T::Double, "y"}}},
        {"sqrt", T::Double, {{T::Double, "x"}}},
        {"ceil", T::Double, {{T::Double, "x"}}},
        {"floor", T::Double, {{T::Double, "x"}}},
        {"fabs", T::Double, {{T::Double, "x"}}},
        {"fmod", T::Double, {{T::Double, "x"}, {T::Double, "y"}}},
        {"frexp", T::Double, {{T::Double, "x"}, {T::PtrInt, "exp"}}},
        {"ldexp", T::Double, {{T::Double, "x"}, {T::Int, "exp"}}},
        {"modf", T::Double, {{T::Double, "x"}, {T::PtrDouble, "intpart"}}},
        // time
        {"time", T::Long, {{T::PtrLong, "timer"}}},
        {"clock", T::Long, {}},
        {"ctime", T::PtrChar, {{T::PtrLong, "timer"}}},
        {"asctime", T::PtrChar, {{T::PtrVoid, "tm"}}},
        {"localtime", T::PtrVoid, {{T::PtrLong, "timer"}}},
        {"gmtime", T::PtrVoid, {{T::PtrLong, "timer"}}},
        {"mktime", T::Long, {{T::PtrVoid, "tm"}}},
        {"difftime", T::Double, {{T::Long, "end"}, {T::Long, "start"}}},
        {"strftime", T::SizeT, {{T::PtrChar, "buf"}, {T::SizeT, "size"}, {T::PtrConstChar, "fmt"}, {T::PtrVoid, "tm"}}},
        // signal / setjmp
        {"signal", T::FuncPtr, {{T::Int, "sig"}, {T::FuncPtr, "handler"}}},
        {"raise", T::Int, {{T::Int, "sig"}}},
        {"setjmp", T::Int, {{T::PtrVoid, "env"}}},
        {"longjmp", T::Void, {{T::PtrVoid, "env"}, {T::Int, "value"}}},
        // io / dos / conio (Borland and Microsoft)
        {"open", T::Int, {{T::PtrConstChar, "path"}, {T::Int, "flags"}}},
        {"creat", T::Int, {{T::PtrConstChar, "path"}, {T::Int, "mode"}}},
        {"close", T::Int, {{T::Int, "handle"}}},
        {"read", T::Int, {{T::Int, "handle"}, {T::PtrVoid, "buf"}, {T::UInt, "count"}}},
        {"write", T::Int, {{T::Int, "handle"}, {T::PtrConstVoid, "buf"}, {T::UInt, "count"}}},
        {"lseek", T::Long, {{T::Int, "handle"}, {T::Long, "offset"}, {T::Int, "whence"}}},
        {"access", T::Int, {{T::PtrConstChar, "path"}, {T::Int, "mode"}}},
        {"unlink", T::Int, {{T::PtrConstChar, "path"}}},
        {"mkdir", T::Int, {{T::PtrConstChar, "path"}}},
        {"rmdir", T::Int, {{T::PtrConstChar, "path"}}},
        {"chdir", T::Int, {{T::PtrConstChar, "path"}}},
        {"getcwd", T::PtrChar, {{T::PtrChar, "buf"}, {T::Int, "size"}}},
        {"filelength", T::Long, {{T::Int, "handle"}}},
        {"kbhit", T::Int, {}},
        {"getch", T::Int, {}},
        {"getche", T::Int, {}},
        {"putch", T::Int, {{T::Int, "c"}}},
        {"cputs", T::Int, {{T::PtrConstChar, "str"}}},
        {"cprintf", T::Int, {{T::PtrConstChar, "fmt"}}, true, 0},
        {"cscanf", T::Int, {{T::PtrConstChar, "fmt"}}, true, 0, true},
        {"gotoxy", T::Void, {{T::Int, "x"}, {T::Int, "y"}}},
        {"wherex", T::Int, {}},
        {"wherey", T::Int, {}},
        {"clrscr", T::Void, {}},
        {"textcolor", T::Void, {{T::Int, "color"}}},
        {"textbackground", T::Void, {{T::Int, "color"}}},
        {"delay", T::Void, {{T::UInt, "ms"}}},
        {"sleep", T::Void, {{T::UInt, "seconds"}}},
        {"sound", T::Void, {{T::UInt, "hz"}}},
        {"nosound", T::Void, {}},
        {"findfirst", T::Int, {{T::PtrConstChar, "path"}, {T::PtrVoid, "ffblk"}, {T::Int, "attrib"}}},
        {"findnext", T::Int, {{T::PtrVoid, "ffblk"}}},
        {"dos_findfirst", T::UInt, {{T::PtrConstChar, "path"}, {T::UInt, "attrib"}, {T::PtrVoid, "find"}}},
        {"dos_findnext", T::UInt, {{T::PtrVoid, "find"}}},
        {"int86", T::Int, {{T::Int, "intno"}, {T::PtrVoid, "inregs"}, {T::PtrVoid, "outregs"}}},
        {"int86x", T::Int, {{T::Int, "intno"}, {T::PtrVoid, "inregs"}, {T::PtrVoid, "outregs"}, {T::PtrVoid, "segregs"}}},
        {"intdos", T::Int, {{T::PtrVoid, "inregs"}, {T::PtrVoid, "outregs"}}},
        {"intdosx", T::Int, {{T::PtrVoid, "inregs"}, {T::PtrVoid, "outregs"}, {T::PtrVoid, "segregs"}}},
        {"geninterrupt", T::Void, {{T::Int, "intno"}}},
        {"setvect", T::Void, {{T::Int, "intno"}, {T::FuncPtr, "handler"}}},
        {"getvect", T::FuncPtr, {{T::Int, "intno"}}},
        {"enable", T::Void, {}},
        {"disable", T::Void, {}},
        {"inport", T::Int, {{T::Int, "port"}}},
        {"inportb", T::Int, {{T::Int, "port"}}},
        {"outport", T::Void, {{T::Int, "port"}, {T::Int, "value"}}},
        {"outportb", T::Void, {{T::Int, "port"}, {T::Int, "value"}}},
        {"peek", T::Int, {{T::UInt, "seg"}, {T::UInt, "off"}}},
        {"peekb", T::Int, {{T::UInt, "seg"}, {T::UInt, "off"}}},
        {"poke", T::Void, {{T::UInt, "seg"}, {T::UInt, "off"}, {T::Int, "value"}}},
        {"pokeb", T::Void, {{T::UInt, "seg"}, {T::UInt, "off"}, {T::Int, "value"}}},
        {"movedata", T::Void, {{T::UInt, "srcseg"}, {T::UInt, "srcoff"}, {T::UInt, "dstseg"}, {T::UInt, "dstoff"}, {T::SizeT, "n"}}},
        {"farmalloc", T::PtrVoid, {{T::ULong, "size"}}},
        {"farfree", T::Void, {{T::PtrVoid, "ptr"}}},
        {"allocmem", T::Int, {{T::UInt, "paragraphs"}, {T::PtrUInt, "seg"}}},
        {"freemem", T::Int, {{T::UInt, "seg"}}},
        {"coreleft", T::ULong, {}},
        {"spawnl", T::Int, {{T::Int, "mode"}, {T::PtrConstChar, "path"}, {T::PtrConstChar, "arg0"}}, true},
        {"execl", T::Int, {{T::PtrConstChar, "path"}, {T::PtrConstChar, "arg0"}}, true},
    };
    return table;
}

std::string strip_underscores(std::string name)
{
    size_t i = 0;
    while (i < name.size() && name[i] == '_')
        ++i;
    return name.substr(i);
}

} // namespace

Table::Table()
{
    for (const Builtin& b : builtins()) {
        Entry e;
        e.name = strip_underscores(b.name);
        e.ret = b.ret;
        e.params = b.params;
        e.variadic = b.variadic;
        e.format_param = b.format_param;
        e.scanf_family = b.scanf_family;
        entries.push_back(std::move(e));
    }
}

Table::~Table() = default;

size_t Table::known() const { return entries.size(); }

namespace {

[[noreturn]] void bad(const std::string& path, size_t line, const std::string& what)
{
    throw std::runtime_error{std::format("{}:{}: {}", path, line, what)};
}

std::vector<std::string> split(const std::string& s, char sep)
{
    std::vector<std::string> out;
    size_t at = 0;
    for (;;) {
        const size_t next = s.find(sep, at);
        out.push_back(s.substr(at, next == std::string::npos ? next : next - at));
        if (next == std::string::npos)
            return out;
        at = next + 1;
    }
}

std::string trim(std::string s)
{
    const size_t first = s.find_first_not_of(" \t");
    if (first == std::string::npos)
        return {};
    const size_t last = s.find_last_not_of(" \t");
    return s.substr(first, last - first + 1);
}

std::optional<Type> parse_type(std::string text)
{
    text = trim(text);
    // Normalise pointer spelling: "char*" and "char *" are one type
    std::string norm;
    for (const char c : text) {
        if (c == '*') {
            if (!norm.empty() && norm.back() != ' ')
                norm += ' ';
            norm += '*';
        } else if (c != ' ' || (!norm.empty() && norm.back() != ' ')) {
            norm += c;
        }
    }
    norm = trim(norm);
    static const std::map<std::string, Type> types = {
        {"void", T::Void}, {"char", T::Char}, {"int", T::Int},
        {"unsigned", T::UInt}, {"unsigned int", T::UInt},
        {"long", T::Long}, {"unsigned long", T::ULong},
        {"size_t", T::SizeT}, {"float", T::Float}, {"double", T::Double},
        {"char *", T::PtrChar}, {"const char *", T::PtrConstChar},
        {"void *", T::PtrVoid}, {"const void *", T::PtrConstVoid},
        {"FILE *", T::PtrFile}, {"int *", T::PtrInt},
        {"unsigned *", T::PtrUInt}, {"long *", T::PtrLong},
        {"float *", T::PtrFloat}, {"double *", T::PtrDouble},
        {"char **", T::PtrPtrChar}, {"funcptr", T::FuncPtr},
        {"va_list", T::VaList},
    };
    const auto it = types.find(norm);
    if (it == types.end())
        return std::nullopt;
    return it->second;
}

} // namespace

void load_prototypes(const std::string& path, Table& table)
{
    std::ifstream in{path};
    if (!in)
        throw std::runtime_error{std::format("cannot open prototype file {}", path)};
    std::string line;
    size_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty() || line[0] == '#')
            continue;
        const std::vector<std::string> f = split(line, '\t');
        if (f.size() != 4 || f[0] != "proto")
            bad(path, lineno, "expected a proto line with 4 tab-separated fields");
        Table::Entry e;
        e.name = strip_underscores(trim(f[1]));
        if (e.name.empty() || e.name.find_first_of(" \t") != std::string::npos)
            bad(path, lineno, "bad function name");
        const auto ret = parse_type(f[2]);
        if (!ret)
            bad(path, lineno, std::format("unknown return type '{}'", trim(f[2])));
        e.ret = *ret;
        const std::string params = trim(f[3]);
        if (!params.empty() && params != "void") {
            for (const std::string& piece : split(params, ',')) {
                const std::string p = trim(piece);
                if (p == "...") {
                    e.variadic = true;
                    continue;
                }
                if (e.variadic)
                    bad(path, lineno, "parameter after ...");
                // "type name": the name is the last word, unless the
                // whole piece is a type (unnamed parameter)
                std::string type_text = p;
                std::string name;
                if (const size_t space = p.find_last_of(" \t"); space != std::string::npos &&
                    !parse_type(p)) {
                    type_text = p.substr(0, space);
                    name = trim(p.substr(space + 1));
                    // `const char *fmt`: the star belongs to the type
                    while (!name.empty() && name[0] == '*') {
                        type_text += " *";
                        name.erase(name.begin());
                    }
                }
                const auto type = parse_type(type_text);
                if (!type || *type == T::Void)
                    bad(path, lineno, std::format("unknown parameter type in '{}'", p));
                if (name.empty())
                    name = std::format("arg{}", e.params.size() + 1);
                e.params.push_back(Param{*type, name});
            }
        }
        // A printf-style format parameter is recognised by name, so user
        // prototypes for printf-like functions get format typing too
        for (size_t i = 0; i < e.params.size(); ++i)
            if (e.variadic && e.params[i].type == T::PtrConstChar &&
                (e.params[i].name == "fmt" || e.params[i].name == "format"))
                e.format_param = static_cast<int>(i);
        const auto old = std::ranges::find(table.entries, e.name, &Table::Entry::name);
        if (old != table.entries.end())
            *old = std::move(e);
        else
            table.entries.push_back(std::move(e));
    }
    table.files.push_back(path);
}

namespace {

// Pointer sizes from the memory model: data pointers are far in
// compact/large/huge, code pointers far in medium/large/huge. The model
// comes from compiler identification, else from the signature database
// metadata recorded on a recognised label, else near pointers are
// assumed and the assumption is reported.
struct Model {
    bool far_data = false;
    bool far_code = false;
    std::string source = "assumed near pointers (model unknown)";
};

std::optional<Model> model_from_text(const std::string& text, const char *source)
{
    const auto has = [&](const char *word) { return text.contains(word); };
    Model m;
    m.source = source;
    if (has("tiny") || has("small/compact")) {
        // small/compact cannot be split by the startup; near data is
        // the common case and far arguments still recover as pairs
        // when the pushes say so (see argument recovery)
        return m;
    }
    if (has("small"))
        return m;
    if (has("medium/large")) {
        m.far_code = true;
        return m;
    }
    if (has("medium")) {
        m.far_code = true;
        return m;
    }
    if (has("compact")) {
        m.far_data = true;
        return m;
    }
    if (has("large") || has("huge")) {
        m.far_data = true;
        m.far_code = true;
        return m;
    }
    return std::nullopt;
}

Model detect_model(const Binary& b, const Analyzer::Result& r)
{
    if (b.compiler)
        if (const auto m = model_from_text(b.compiler->name, "compiler identification"))
            return *m;
    for (const auto& [at, label] : r.labels)
        if (!label.library.empty())
            if (const auto m = model_from_text(label.library, "signature database"))
                return *m;
    return Model{};
}

int type_size(Type t, const Model& m)
{
    switch (t) {
    case Type::Long:
    case Type::ULong:
    case Type::Float:
        return 4;
    case Type::Double:
        return 8;
    case Type::FuncPtr:
        return m.far_code ? 4 : 2;
    default:
        if (is_pointer(t) || t == Type::VaList)
            return m.far_data ? 4 : 2;
        return 2;
    }
}

// One decoded instruction of the analysis, operands copied out of the
// reusable Capstone buffer.
struct Decoded {
    uint64_t addr;
    uint16_t seg;
    uint16_t off;
    uint16_t size;
    uint32_t id;
    std::string mnemonic;
    std::vector<cs_x86_op> ops;
};

bool decode_all(const Binary& b, const Disasm::Disassembler& d, const Analyzer::Result& r,
                std::vector<Decoded>& out)
{
    const auto insn = d.make_insn();
    for (const auto& [addr, in] : r.code) {
        const uint8_t *code = &b.data[addr];
        size_t size = std::min<size_t>(b.fsize() - addr, 0x10000 - in.off);
        uint64_t at = in.off;
        if (!cs_disasm_iter(d.handle, &code, &size, &at, insn.get()))
            return false;
        Decoded dec{addr, in.seg, in.off, in.size, insn->id, insn->mnemonic, {}};
        for (int i = 0; i < insn->detail->x86.op_count; ++i)
            dec.ops.push_back(insn->detail->x86.operands[i]);
        out.push_back(std::move(dec));
    }
    return true;
}

int reg_index(unsigned int reg)
{
    switch (reg) {
    case X86_REG_AX: return 0;
    case X86_REG_CX: return 1;
    case X86_REG_DX: return 2;
    case X86_REG_BX: return 3;
    case X86_REG_SP: return 4;
    case X86_REG_BP: return 5;
    case X86_REG_SI: return 6;
    case X86_REG_DI: return 7;
    default: return -1;
    }
}

// What a register is known to hold inside the window before a call
struct RegVal {
    bool known = false;
    uint16_t value = 0;
    bool segment = false;   // value is a segment (relocated word, CS, DS...)
    bool dgroup = false;    // value is DGROUP, numeric value may be unknown
    std::optional<uint64_t> set_at; // instruction that loaded it
    int set_op = -1;
};

// The DGROUP segment value, when it can be established: the NE automatic
// data segment / OMF DGROUP, a .COM's CS, or the relocated segment
// immediate the startup loads into DS (`mov dx, DGROUP` / `mov ds, dx`).
std::optional<uint16_t> dgroup_seg(const Binary& b, const std::vector<Decoded>& code)
{
    if (const auto seg = b.data_seg())
        return seg;
    if (b.type == Bin_type::Com)
        return uint16_t{0};
    std::map<uint16_t, int> votes;
    std::array<RegVal, 8> regs{};
    RegVal ss;
    std::vector<RegVal> stack;
    uint64_t expected = 0;
    for (const Decoded& in : code) {
        if (in.addr != expected) {
            regs = {};
            ss = RegVal{};
            stack.clear();
        }
        expected = in.addr + in.size;
        // push/pop segment plumbing: `mov di, DGROUP / mov ss, di /
        // push ss / pop ds` is the Microsoft small-model startup
        if (in.id == X86_INS_PUSH && in.ops.size() == 1) {
            RegVal v;
            const cs_x86_op& op = in.ops[0];
            if (op.type == X86_OP_REG && reg_index(op.reg) >= 0)
                v = regs[reg_index(op.reg)];
            else if (op.type == X86_OP_REG && op.reg == X86_REG_SS)
                v = ss;
            else if (op.type == X86_OP_IMM && b.reloc.contains(in.addr + in.size - 2)) {
                v.known = true;
                v.segment = true;
                v.value = static_cast<uint16_t>(op.imm);
            }
            stack.push_back(v);
            continue;
        }
        if (in.id == X86_INS_POP && in.ops.size() == 1 &&
            in.ops[0].type == X86_OP_REG) {
            RegVal v;
            if (!stack.empty()) {
                v = stack.back();
                stack.pop_back();
            }
            if (in.ops[0].reg == X86_REG_DS) {
                if (v.known && v.segment)
                    ++votes[v.value];
            } else if (reg_index(in.ops[0].reg) >= 0) {
                regs[reg_index(in.ops[0].reg)] = v;
            }
            continue;
        }
        if (in.id == X86_INS_MOV && in.ops.size() == 2 &&
            in.ops[0].type == X86_OP_REG && in.ops[0].reg == X86_REG_SS &&
            in.ops[1].type == X86_OP_REG && reg_index(in.ops[1].reg) >= 0) {
            ss = regs[reg_index(in.ops[1].reg)];
            continue;
        }
        if (in.id == X86_INS_MOV && in.ops.size() == 2 &&
            in.ops[0].type == X86_OP_REG && reg_index(in.ops[0].reg) >= 0 &&
            in.ops[1].type == X86_OP_IMM) {
            RegVal v;
            v.known = true;
            v.value = static_cast<uint16_t>(in.ops[1].imm);
            v.segment = b.reloc.contains(in.addr + in.size - 2);
            regs[reg_index(in.ops[0].reg)] = v;
        } else if (in.id == X86_INS_MOV && in.ops.size() == 2 &&
                   in.ops[0].type == X86_OP_REG && in.ops[0].reg == X86_REG_DS &&
                   in.ops[1].type == X86_OP_REG && reg_index(in.ops[1].reg) >= 0) {
            const RegVal& v = regs[reg_index(in.ops[1].reg)];
            if (v.known && v.segment)
                ++votes[v.value];
            regs = {};
        } else if (in.id == X86_INS_MOV && in.ops.size() == 2 &&
                   in.ops[0].type == X86_OP_REG && in.ops[0].reg == X86_REG_DS &&
                   in.ops[1].type == X86_OP_MEM &&
                   in.ops[1].mem.base == X86_REG_INVALID &&
                   in.ops[1].mem.index == X86_REG_INVALID) {
            // Microsoft startup: DGROUP is a relocated word in the
            // image, loaded with `mov ds, [addr]`
            if (const auto at = b.to_file(in.seg, static_cast<uint16_t>(in.ops[1].mem.disp));
                at && b.reloc.contains(*at) && *at + 2 <= b.fsize())
                ++votes[static_cast<uint16_t>(b.data[*at] | (b.data[*at + 1] << 8))];
            regs = {};
        } else if (in.id == X86_INS_MOV && in.ops.size() == 2 &&
                   in.ops[0].type == X86_OP_REG && reg_index(in.ops[0].reg) >= 0 &&
                   in.ops[1].type == X86_OP_MEM &&
                   in.ops[1].mem.base == X86_REG_INVALID &&
                   in.ops[1].mem.index == X86_REG_INVALID) {
            RegVal v;
            if (const auto at = b.to_file(in.seg, static_cast<uint16_t>(in.ops[1].mem.disp));
                at && b.reloc.contains(*at) && *at + 2 <= b.fsize()) {
                v.known = true;
                v.segment = true;
                v.value = static_cast<uint16_t>(b.data[*at] | (b.data[*at + 1] << 8));
            }
            regs[reg_index(in.ops[0].reg)] = v;
        } else if (in.id == X86_INS_CALL || in.id == X86_INS_LCALL ||
                   in.id == X86_INS_JMP || in.id == X86_INS_LJMP) {
            regs = {};
        }
    }
    if (votes.empty())
        return std::nullopt;
    return std::ranges::max_element(votes, {}, &decltype(votes)::value_type::second)->first;
}

// Segment values that appear as relocated immediates, as candidates for
// placing a string when DGROUP itself is not established.
std::set<uint16_t> segment_candidates(const Binary& b, const std::vector<Decoded>& code)
{
    std::set<uint16_t> out;
    for (const Decoded& in : code)
        if ((in.id == X86_INS_MOV || in.id == X86_INS_PUSH) && in.ops.size() >= 1 &&
            in.ops.back().type == X86_OP_IMM && b.reloc.contains(in.addr + in.size - 2))
            out.insert(static_cast<uint16_t>(in.ops.back().imm));
    return out;
}

bool in_code(const Analyzer::Result& r, uint64_t file, size_t len)
{
    auto it = r.code.upper_bound(file);
    if (it != r.code.begin()) {
        auto prev = std::prev(it);
        if (file < prev->first + prev->second.size)
            return true;
    }
    return it != r.code.end() && it->first < file + len;
}

// A NUL-terminated printable string at seg:off, or nothing. The bytes
// must validate: a pointer argument alone does not make a string.
std::optional<std::pair<uint64_t, size_t>> string_at(const Binary& b,
                                                     const Analyzer::Result& r,
                                                     uint16_t seg, uint16_t off,
                                                     bool allow_code = false)
{
    const auto at = b.to_file(seg, off);
    if (!at || *at < b.image)
        return std::nullopt;
    const uint64_t limit = std::min<uint64_t>(b.fsize(), *at + (0x10000 - off));
    uint64_t end = *at;
    while (end < limit && b.data[end] != 0) {
        const uint8_t c = b.data[end];
        if (!(c >= 0x20 && c < 0x7f) && c != '\r' && c != '\n' && c != '\t')
            return std::nullopt;
        ++end;
    }
    if (end >= limit || end == *at || (!allow_code && in_code(r, *at, end - *at + 1)))
        return std::nullopt;
    return std::pair{*at, static_cast<size_t>(end - *at + 1)};
}

std::string escape_string(const Binary& b, uint64_t file, size_t len)
{
    std::string text;
    for (size_t i = 0; i + 1 < len && text.size() < 48; ++i) {
        const uint8_t c = b.data[file + i];
        switch (c) {
        case '\r': text += "\\r"; break;
        case '\n': text += "\\n"; break;
        case '\t': text += "\\t"; break;
        case '"': text += "\\\""; break;
        case '\\': text += "\\\\"; break;
        default: text += static_cast<char>(c);
        }
    }
    if (len - 1 > 48)
        text += "...";
    return text;
}

void append_note(Analyzer::Insn& in, const std::string& note)
{
    if (in.note.empty())
        in.note = "; " + note;
    else if (!in.note.contains(note))
        in.note += "; " + note;
}

// One push of the argument sequence, evaluated as far as possible
struct Push {
    size_t insn;                 // index into the decoded code
    bool known = false;          // value known
    uint16_t value = 0;
    bool segment = false;        // value is a segment
    bool dgroup = false;         // value is DGROUP (segment push)
    bool is_seg_reg = false;     // push ds/es/cs/ss
    unsigned int seg_reg = 0;
    std::optional<uint64_t> set_at; // mov/lea that loaded the value
    int set_op = -1;
    uint16_t set_value = 0;
    // Where the pushed value came from, for type inference: a register,
    // a stack slot ([bp+disp]), or a direct memory word ([disp] with a
    // segment override, 0 for the default DS)
    enum class Src { None, Imm, Reg, BpSlot, MemDirect } src = Src::None;
    int src_reg = -1;
    int src_disp = 0;
    unsigned int src_seg = 0;
};

// Track register values forward over [begin, end) and evaluate the
// pushes in that window, in execution order.
std::vector<Push> evaluate_pushes(const Binary& b, const std::vector<Decoded>& code,
                                  size_t begin, size_t end, uint16_t cs,
                                  std::optional<uint16_t> dgroup)
{
    std::array<RegVal, 8> regs{};
    std::vector<Push> pushes;
    for (size_t i = begin; i < end; ++i) {
        const Decoded& in = code[i];
        if (in.id == X86_INS_PUSH && in.ops.size() == 1) {
            Push p;
            p.insn = i;
            const cs_x86_op& op = in.ops[0];
            if (op.type == X86_OP_IMM) {
                p.src = Push::Src::Imm;
                p.known = true;
                p.value = static_cast<uint16_t>(op.imm);
                p.segment = b.reloc.contains(in.addr + in.size - 2);
            } else if (op.type == X86_OP_REG && reg_index(op.reg) >= 0) {
                p.src = Push::Src::Reg;
                p.src_reg = reg_index(op.reg);
                const RegVal& v = regs[reg_index(op.reg)];
                p.known = v.known;
                p.value = v.value;
                p.segment = v.segment;
                p.dgroup = v.dgroup;
                p.set_at = v.set_at;
                p.set_op = v.set_op;
                p.set_value = v.value;
            } else if (op.type == X86_OP_REG &&
                       (op.reg == X86_REG_DS || op.reg == X86_REG_ES ||
                        op.reg == X86_REG_CS || op.reg == X86_REG_SS)) {
                p.is_seg_reg = true;
                p.seg_reg = op.reg;
                p.segment = true;
                if (op.reg == X86_REG_CS) {
                    p.known = true;
                    p.value = cs;
                } else if (op.reg == X86_REG_DS) {
                    p.dgroup = true;
                    if (dgroup) {
                        p.known = true;
                        p.value = *dgroup;
                    }
                }
            } else if (op.type == X86_OP_MEM && op.mem.base == X86_REG_BP &&
                       op.mem.index == X86_REG_INVALID) {
                p.src = Push::Src::BpSlot;
                p.src_disp = static_cast<int>(op.mem.disp);
            } else if (op.type == X86_OP_MEM && op.mem.base == X86_REG_INVALID &&
                       op.mem.index == X86_REG_INVALID) {
                p.src = Push::Src::MemDirect;
                p.src_disp = static_cast<int>(op.mem.disp);
                p.src_seg = op.mem.segment;
            }
            // push imm32 / push reg32 (66h prefix) is two stack words:
            // high word first, as two pushes would lay them out
            if (op.size == 4 && op.type == X86_OP_IMM) {
                Push high = p;
                high.value = static_cast<uint16_t>(op.imm >> 16);
                high.segment = false;
                p.value = static_cast<uint16_t>(op.imm);
                pushes.push_back(high);
            } else if (op.size == 4) {
                Push high = p;
                high.known = false;
                high.segment = false;
                high.set_at.reset();
                pushes.push_back(high);
            }
            pushes.push_back(p);
            continue;
        }
        // Register tracking, mirroring the analyser's block tracking
        if (in.ops.size() == 2 && in.ops[0].type == X86_OP_REG &&
            reg_index(in.ops[0].reg) >= 0) {
            const int dst = reg_index(in.ops[0].reg);
            const cs_x86_op& src = in.ops[1];
            if (in.id == X86_INS_MOV && src.type == X86_OP_IMM) {
                RegVal v;
                v.known = true;
                v.value = static_cast<uint16_t>(src.imm);
                v.segment = b.reloc.contains(in.addr + in.size - 2);
                v.set_at = in.addr;
                v.set_op = 1;
                regs[dst] = v;
                continue;
            }
            if (in.id == X86_INS_LEA && src.type == X86_OP_MEM &&
                src.mem.base == X86_REG_INVALID && src.mem.index == X86_REG_INVALID) {
                RegVal v;
                v.known = true;
                v.value = static_cast<uint16_t>(src.mem.disp);
                v.set_at = in.addr;
                v.set_op = 1;
                regs[dst] = v;
                continue;
            }
            if (in.id == X86_INS_MOV && src.type == X86_OP_REG &&
                reg_index(src.reg) >= 0) {
                regs[dst] = regs[reg_index(src.reg)];
                continue;
            }
            if (in.id == X86_INS_MOV && src.type == X86_OP_REG &&
                (src.reg == X86_REG_DS || src.reg == X86_REG_CS)) {
                RegVal v;
                v.segment = true;
                if (src.reg == X86_REG_CS) {
                    v.known = true;
                    v.value = cs;
                } else {
                    v.dgroup = true;
                    if (dgroup) {
                        v.known = true;
                        v.value = *dgroup;
                    }
                }
                regs[dst] = v;
                continue;
            }
            if (in.id == X86_INS_XOR && src.type == X86_OP_REG &&
                reg_index(src.reg) == dst) {
                RegVal v;
                v.known = true;
                regs[dst] = v;
                continue;
            }
            if ((in.id == X86_INS_ADD || in.id == X86_INS_SUB) &&
                src.type == X86_OP_IMM && regs[dst].known && !regs[dst].segment) {
                const auto delta = static_cast<uint16_t>(src.imm);
                regs[dst].value = static_cast<uint16_t>(
                    in.id == X86_INS_ADD ? regs[dst].value + delta
                                         : regs[dst].value - delta);
                regs[dst].set_at.reset();
                continue;
            }
            regs[dst] = RegVal{};
            continue;
        }
        if (in.ops.size() == 1 && in.ops[0].type == X86_OP_REG &&
            reg_index(in.ops[0].reg) >= 0 &&
            (in.id == X86_INS_INC || in.id == X86_INS_DEC)) {
            RegVal& v = regs[reg_index(in.ops[0].reg)];
            if (v.known && !v.segment) {
                v.value = static_cast<uint16_t>(v.value + (in.id == X86_INS_INC ? 1 : 0xffff));
                v.set_at.reset();
            }
            continue;
        }
        // Anything else writing a general register makes it unknown.
        // (The window contains no calls or branches by construction.)
        for (const cs_x86_op& op : in.ops)
            if (op.type == X86_OP_REG && (op.access & CS_AC_WRITE) &&
                reg_index(op.reg) >= 0)
                regs[reg_index(op.reg)] = RegVal{};
    }
    return pushes;
}

// Where the argument window before a call starts: walk back over
// contiguous instructions until a label join, a control transfer, a
// stack manipulation that is not a push, or the window limit. Pushes
// before that point are not this call's arguments.
size_t window_begin(const Analyzer::Result& r, const std::vector<Decoded>& code, size_t call)
{
    size_t begin = call;
    while (begin > 0 && call - begin < 48) {
        const Decoded& prev = code[begin - 1];
        if (prev.addr + prev.size != code[begin].addr)
            break;
        switch (prev.id) {
        case X86_INS_CALL:
        case X86_INS_LCALL:
        case X86_INS_JMP:
        case X86_INS_LJMP:
        case X86_INS_RET:
        case X86_INS_RETF:
        case X86_INS_INT:
        case X86_INS_POP:
        case X86_INS_POPF:
        case X86_INS_PUSHF:
        case X86_INS_PUSHAL:
        case X86_INS_POPAL:
        case X86_INS_ENTER:
        case X86_INS_LEAVE:
            return begin;
        default:
            break;
        }
        if (!prev.mnemonic.empty() &&
            (prev.mnemonic[0] == 'j' || prev.mnemonic.starts_with("loop")))
            return begin; // conditional jumps: a join, not fall-through
        // add/sub sp is a previous call's cleanup or a frame adjustment
        if ((prev.id == X86_INS_ADD || prev.id == X86_INS_SUB) && prev.ops.size() == 2 &&
            prev.ops[0].type == X86_OP_REG && prev.ops[0].reg == X86_REG_SP)
            return begin;
        --begin;
        if (r.labels.contains(prev.addr))
            break; // include the labelled instruction, stop before it
    }
    return begin;
}

// Caller cleanup after the call, in bytes: add sp,N, or pop cx style
// discards. -1 when none is visible (the compiler may clean up later,
// combined with the next call's arguments).
int cleanup_bytes(const std::vector<Decoded>& code, size_t call)
{
    int bytes = 0;
    for (size_t i = call + 1; i < code.size() && i <= call + 3; ++i) {
        const Decoded& in = code[i];
        if (in.addr != code[i - 1].addr + code[i - 1].size)
            break;
        if (in.id == X86_INS_ADD && in.ops.size() == 2 &&
            in.ops[0].type == X86_OP_REG && in.ops[0].reg == X86_REG_SP &&
            in.ops[1].type == X86_OP_IMM)
            return bytes + static_cast<int>(in.ops[1].imm & 0xffff);
        if (in.id == X86_INS_POP && in.ops.size() == 1 &&
            in.ops[0].type == X86_OP_REG && in.ops[0].reg == X86_REG_CX) {
            bytes += 2;
            continue;
        }
        break;
    }
    return bytes ? bytes : -1;
}

std::string prototype_text(const Table::Entry& e)
{
    std::string text = std::format("{} {}(", type_name(e.ret), e.name);
    for (size_t i = 0; i < e.params.size(); ++i)
        text += std::format("{}{} {}", i ? ", " : "", type_name(e.params[i].type),
                            e.params[i].name);
    if (e.variadic)
        text += e.params.empty() ? "..." : ", ...";
    return text + ")";
}

// Types of the variadic arguments a format string implies, in order.
// Width/precision `*` consume an int each. %n is an int *. Unknown or
// positional conversions stop the typing: later arguments stay untyped
// rather than wrong. scanf-family conversions are pointers.
std::vector<std::pair<Type, std::string>> format_types(const std::string& fmt, bool scanf_family)
{
    std::vector<std::pair<Type, std::string>> out;
    for (size_t i = 0; i < fmt.size(); ++i) {
        if (fmt[i] != '%')
            continue;
        ++i;
        if (i >= fmt.size())
            break;
        if (fmt[i] == '%')
            continue;
        const size_t conv_start = i - 1;
        if (scanf_family && fmt[i] == '*') { // assignment suppression
            while (i < fmt.size() && !std::isalpha(static_cast<unsigned char>(fmt[i])) &&
                   fmt[i] != '[')
                ++i;
            continue;
        }
        while (i < fmt.size() && std::string{"-+ #0'"}.contains(fmt[i]))
            ++i;
        if (i < fmt.size() && fmt[i] == '*') {
            out.emplace_back(Type::Int, "width");
            ++i;
        } else {
            while (i < fmt.size() && std::isdigit(static_cast<unsigned char>(fmt[i])))
                ++i;
        }
        if (i < fmt.size() && fmt[i] == '.') {
            ++i;
            if (i < fmt.size() && fmt[i] == '*') {
                out.emplace_back(Type::Int, "precision");
                ++i;
            } else {
                while (i < fmt.size() && std::isdigit(static_cast<unsigned char>(fmt[i])))
                    ++i;
            }
        }
        bool long_mod = false;
        if (i < fmt.size() && (fmt[i] == 'h' || fmt[i] == 'l' || fmt[i] == 'L')) {
            long_mod = fmt[i] != 'h';
            ++i;
            if (i < fmt.size() && fmt[i] == 'l') // ll: not a DOS type, stop
                return out;
        }
        if (i >= fmt.size())
            break;
        const char conv = fmt[i];
        const std::string spec = fmt.substr(conv_start, i - conv_start + 1);
        if (scanf_family) {
            switch (conv) {
            case 'd': case 'i': case 'u': case 'x': case 'X': case 'o':
                out.emplace_back(long_mod ? Type::PtrLong : Type::PtrInt, spec);
                break;
            case 'f': case 'e': case 'E': case 'g': case 'G':
                out.emplace_back(long_mod ? Type::PtrDouble : Type::PtrFloat, spec);
                break;
            case 's': case 'c': case '[':
                out.emplace_back(Type::PtrChar, spec);
                if (conv == '[')
                    while (i < fmt.size() && fmt[i] != ']')
                        ++i;
                break;
            case 'p':
                out.emplace_back(Type::PtrVoid, spec);
                break;
            case 'n':
                out.emplace_back(Type::PtrInt, spec);
                break;
            default:
                return out;
            }
            continue;
        }
        switch (conv) {
        case 'd': case 'i':
            out.emplace_back(long_mod ? Type::Long : Type::Int, spec);
            break;
        case 'u': case 'x': case 'X': case 'o':
            out.emplace_back(long_mod ? Type::ULong : Type::UInt, spec);
            break;
        case 'c':
            out.emplace_back(Type::Int, spec);
            break;
        case 's':
            out.emplace_back(Type::PtrConstChar, spec);
            break;
        case 'p':
            out.emplace_back(Type::PtrVoid, spec);
            break;
        case 'f': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A':
            out.emplace_back(Type::Double, spec);
            break;
        case 'n':
            out.emplace_back(Type::PtrInt, spec);
            break;
        default:
            return out;
        }
    }
    return out;
}

} // namespace

namespace {

// Label a data location reached through a typed pointer argument, with
// the type recorded on the label. Returns the labelled file offset.
std::optional<uint64_t> label_typed_data(const Binary& b, Analyzer::Result& r,
                                         uint16_t seg, uint16_t off, Type type,
                                         const std::string& func,
                                         const Decoded& call, bool assumed,
                                         bool is_string, size_t str_len)
{
    const auto at = b.to_file(seg, off);
    if (!at || *at < b.image || in_code(r, *at, is_string ? str_len : 1))
        return std::nullopt;
    // A string overlapping an existing label in its interior would
    // split the data dump oddly; leave such locations to the xref
    // machinery that found them first
    if (is_string) {
        for (const auto& [addr, label] : r.data)
            if (addr > *at && addr < *at + str_len)
                return std::nullopt;
        auto [it, ok] = r.strings.try_emplace(*at, Analyzer::Str{seg, off, str_len});
        if (!ok && str_len > it->second.len)
            it->second.len = str_len;
    }
    auto [it, ok] = r.data.try_emplace(
        *at, Analyzer::DataLabel{.value = *at, .seg = seg, .off = off, .name = {},
                                 .assumed = assumed, .is_string = is_string,
                                 .str_len = str_len, .type_note = {}, .type_evidence = {}, .xref = {}, .user_name = {}});
    Analyzer::DataLabel& label = it->second;
    if (label.assumed && !assumed) {
        label.seg = seg;
        label.off = off;
        label.assumed = false;
    }
    if (is_string && !label.is_string) {
        label.is_string = true;
        label.str_len = str_len;
    }
    if (label.type_note.empty())
        label.type_note = type_name(type);
    const Analyzer::DataXRef xref{call.addr, call.seg, call.off,
                                  std::format("call {}", func),
                                  Analyzer::Data_ref::Address, assumed};
    bool dup = false;
    for (const auto& x : label.xref)
        dup = dup || (x.address == xref.address && x.istr == xref.istr);
    if (!dup)
        label.xref.push_back(xref);
    return *at;
}

void add_operand_label(Analyzer::Result& r, uint64_t insn, int operand, uint16_t value,
                       uint64_t target)
{
    auto& labels = r.operand_labels[insn];
    for (const auto& l : labels)
        if (l.operand == operand && l.target == target)
            return;
    labels.push_back(Analyzer::Operand_label{operand, value, target, {}});
}

// ---- Type inference: data typing and interprocedural prototypes ----
//
// Level 1 annotation says what a recognised library function expects.
// This phase propagates those types through the program:
//
//   level 2 (data): a prototyped return value stored to a variable
//   types the variable (FILE * from fopen, void * from malloc); a
//   variable passed as a typed argument is typed likewise; assignments
//   between registers and variables propagate. Buffer sizes from
//   memset/strncpy/fread-style counts become char[N] where established.
//
//   level 3 (user functions): parameter types are inferred from use
//   inside the function (forwarded to a prototyped call, dereferenced)
//   and from call sites (a string address or a typed variable passed);
//   the return type from the value in AX at ret. Callback parameters
//   come from the function-pointer prototype (qsort comparator,
//   signal handler); main's from the startup.
//
// Dataflow model: per-function value tracking over the instructions the
// traversal reached (registers reset at label joins, variable types
// persist), iterated over the call graph to a fixpoint (bounded
// rounds; types only merge upward or into conflict, so it terminates,
// mutual recursion included). Every inferred type carries evidence and
// a certain/probable flag: certain means a direct prototyped use,
// probable a single weaker observation (a dereference, a constant).
// Conflicting evidence makes the location unknown, with both sides
// recorded, instead of picking one.
//
// Limits: aliasing through memory is not tracked (a pointer stored and
// loaded through another pointer loses its type), indirect calls are
// not followed, register-parameter functions get no parameter
// inference, and struct fields are not inferred beyond a struct *
// note. Pascal-convention functions (ret imm) are read in logical
// argument order; a variadic user function is typed only up to the
// argument words every call passes.

struct Arg {
    Type type;
    std::string name;
    std::vector<Push> pushes; // execution order
    bool variadic = false;
};

// One call site, collected during annotation for the inference phase.
// A prototyped call has `proto` set and typed `args`; a call to a user
// function has `target` set and the raw window `pushes`.
struct CallSite {
    size_t ci = 0;
    const Table::Entry *proto = nullptr;
    std::string func_name;
    std::optional<uint64_t> target;
    std::vector<Arg> args;
    std::vector<Push> pushes;
    int cleanup = -1;
    Model model;
    bool recovered = false;
};

// Parameter/return types a callback gets from the prototype of the
// function it was passed to
struct CallbackPreset {
    std::vector<std::pair<Type, std::string>> params;
    Type ret = Type::Void;
    std::string evidence;
};

struct TypeState {
    Type type = Type::Unknown;
    bool certain = false;
    bool conflict = false;
    std::string evidence;
    size_t array_size = 0;
};

bool is_int_family(Type t)
{
    return t == Type::Char || t == Type::Int || t == Type::UInt ||
           t == Type::SizeT || t == Type::Long || t == Type::ULong;
}

int int_rank(Type t)
{
    switch (t) {
    case Type::Char: return 1;
    case Type::Int:
    case Type::UInt: return 2;
    case Type::SizeT: return 3;
    default: return 4; // long family
    }
}

// The least type both observations agree on, or Unknown for a conflict
Type merge_types(Type a, Type b)
{
    if (a == b)
        return a;
    if (a == Type::Unknown)
        return b;
    if (b == Type::Unknown)
        return a;
    if (is_pointer(a) && is_pointer(b)) {
        if (a == Type::PtrVoid || a == Type::PtrConstVoid)
            return b;
        if (b == Type::PtrVoid || b == Type::PtrConstVoid)
            return a;
        if (a == Type::PtrStruct)
            return b;
        if (b == Type::PtrStruct)
            return a;
        if ((a == Type::PtrChar && b == Type::PtrConstChar) ||
            (a == Type::PtrConstChar && b == Type::PtrChar))
            return Type::PtrChar;
        if (a == Type::VaList || b == Type::VaList) {
            const Type other = a == Type::VaList ? b : a;
            return other == Type::PtrChar || other == Type::PtrConstChar
                       ? Type::VaList
                       : Type::Unknown;
        }
        return Type::Unknown; // FILE * vs char *: a real conflict
    }
    if (is_int_family(a) && is_int_family(b)) {
        if (int_rank(a) != int_rank(b))
            return int_rank(a) > int_rank(b) ? a : b;
        return a == Type::ULong || b == Type::ULong ? Type::Long : Type::Int;
    }
    if ((a == Type::Float && b == Type::Double) ||
        (a == Type::Double && b == Type::Float))
        return Type::Double;
    return Type::Unknown;
}

int type_words(Type t, const Model& m)
{
    return std::max(1, type_size(t, m) / 2);
}

Type pointee_type(Type t)
{
    switch (t) {
    case Type::PtrChar:
    case Type::PtrConstChar: return Type::Char;
    case Type::PtrInt: return Type::Int;
    case Type::PtrUInt: return Type::UInt;
    case Type::PtrLong: return Type::Long;
    case Type::PtrFloat: return Type::Float;
    case Type::PtrDouble: return Type::Double;
    case Type::PtrPtrChar: return Type::PtrChar;
    default: return Type::Unknown;
    }
}

Type ptr_to_type(Type t)
{
    switch (t) {
    case Type::Char: return Type::PtrChar;
    case Type::Int: return Type::PtrInt;
    case Type::UInt: return Type::PtrUInt;
    case Type::Long: return Type::PtrLong;
    case Type::Float: return Type::PtrFloat;
    case Type::Double: return Type::PtrDouble;
    case Type::PtrChar: return Type::PtrPtrChar;
    default: return Type::Unknown;
    }
}

struct Infer {
    const Binary& b;
    Analyzer::Result& r;
    const std::vector<Decoded>& code;
    Model model;
    std::optional<uint16_t> dgroup;
    const std::vector<CallSite>& sites;
    const std::map<uint64_t, CallbackPreset>& callbacks;

    Infer(const Binary& b_, Analyzer::Result& r_, const std::vector<Decoded>& code_,
          Model model_, std::optional<uint16_t> dgroup_,
          const std::vector<CallSite>& sites_,
          const std::map<uint64_t, CallbackPreset>& callbacks_)
        : b(b_), r(r_), code(code_), model(model_), dgroup(dgroup_), sites(sites_),
          callbacks(callbacks_)
    {
    }

    // A typed location: a global (file offset) or a stack slot of one
    // function ([bp+disp]; parameters are the positive slots)
    using LocKey = std::tuple<int, uint64_t, int>; // kind, file/func, disp
    std::map<LocKey, TypeState> locs;
    std::map<uint64_t, std::pair<uint16_t, uint16_t>> global_seg_off;
    bool changed = false;
    bool final_pass = false;

    struct Func {
        uint64_t entry = 0;
        std::string name;
        bool user = false;
        bool scan = false;
        bool present = false; // show an inferred prototype
        bool is_main = false;
        int param_base = 4;
        std::vector<size_t> body; // instruction indices, address order
        TypeState ret;
        int max_param_disp = 0;   // highest parameter slot observed
        bool pascal = false;      // ret imm: arguments pushed left to
                                  // right, arg1 at the highest slot
        int pascal_words = 0;     // argument words the ret pops
        int arg_cap_words = -1;   // varying cleanup: fixed words only
    };
    std::map<uint64_t, Func> funcs;
    std::map<uint64_t, const CallSite *> site_by_addr;
    std::map<uint64_t, size_t> index_of;

    static LocKey global_loc(uint64_t file) { return {0, file, 0}; }
    static LocKey local_loc(uint64_t func, int disp) { return {1, func, disp}; }

    std::string at(const Decoded& in) const
    {
        return b.addr_str(in.seg, in.off);
    }

    void add_evidence(TypeState& st, const std::string& evidence)
    {
        if (evidence.empty() || st.evidence.contains(evidence))
            return;
        if (st.evidence.size() > 140)
            return;
        if (!st.evidence.empty())
            st.evidence += "; ";
        st.evidence += evidence;
    }

    void merge_into(TypeState& st, Type type, bool certain, const std::string& evidence)
    {
        if (type == Type::Unknown || type == Type::Void || st.conflict)
            return;
        if (st.type == Type::Unknown) {
            st.type = type;
            st.certain = certain;
            add_evidence(st, evidence);
            changed = true;
            return;
        }
        const Type merged = merge_types(st.type, type);
        if (merged == Type::Unknown) {
            // A probable guess yields to certain evidence, and a
            // probable integer against a pointer is a NULL, not a
            // conflict; the rest is a real disagreement
            if (!certain && st.certain)
                return;
            if (!certain && !st.certain && is_pointer(type) &&
                is_pointer(st.type)) {
                // Two weak dereference guesses (byte here, word
                // there): a struct/void pointer, not a conflict
                st.type = Type::PtrStruct;
                add_evidence(st, evidence);
                changed = true;
                return;
            }
            if (!certain && is_int_family(type) && is_pointer(st.type))
                return;
            if (certain && !st.certain) {
                st.type = type;
                st.certain = true;
                add_evidence(st, evidence);
                changed = true;
                return;
            }
            if (is_pointer(type) && is_int_family(st.type) && !st.certain) {
                st.type = type;
                st.certain = certain;
                add_evidence(st, evidence);
                changed = true;
                return;
            }
            st.conflict = true;
            add_evidence(st, std::format("conflicting {} vs {} ({})",
                                         type_name(st.type), type_name(type),
                                         evidence));
            changed = true;
            return;
        }
        // A probable observation neither refines nor adds evidence
        // to a type already established for certain (a qsort
        // comparator's const void * stays const void * however it is
        // dereferenced)
        if (!certain && st.certain)
            return;
        if (merged != st.type) {
            st.type = merged;
            changed = true;
        }
        if (certain && !st.certain) {
            st.certain = true;
            changed = true;
        }
        add_evidence(st, evidence);
    }

    void merge_loc(const LocKey& key, Type type, bool certain, const std::string& evidence)
    {
        merge_into(locs[key], type, certain, evidence);
    }

    TypeState *loc_state(const LocKey& key)
    {
        const auto it = locs.find(key);
        return it == locs.end() ? nullptr : &it->second;
    }

    // An abstract register/stack value
    struct Val {
        Type type = Type::Unknown;
        bool certain = false;
        std::optional<LocKey> origin;   // loaded from this location
        std::optional<LocKey> addr_loc; // lea/offset of this location
        std::optional<uint32_t> constant;
        bool segment = false;
        std::optional<uint16_t> seg_value;
        bool pair_high = false; // DX half of a DX:AX result: not the value
    };

    void build_functions()
    {
        for (size_t i = 0; i < code.size(); ++i)
            index_of[code[i].addr] = i;
        for (const CallSite& s : sites)
            site_by_addr[code[s.ci].addr] = &s;

        for (const auto& [addr, label] : r.labels) {
            if (!label.visited)
                continue;
            const bool is_main = label.name == "main";
            const bool user = label.library.empty() && label.sig_candidates.empty();
            if (label.type != Analyzer::Address_type::Call &&
                label.type != Analyzer::Address_type::Handler &&
                label.type != Analyzer::Address_type::Start && !is_main)
                continue;
            Func f;
            f.entry = addr;
            f.name = label.name;
            f.is_main = is_main;
            f.user = user || is_main;
            // The startup is scanned for evidence (it calls main) but
            // never presented; library functions are not scanned, so
            // their internals cannot type the program's variables
            f.present = f.user && label.type != Analyzer::Address_type::Start;
            f.scan = f.user || label.type == Analyzer::Address_type::Start;
            f.param_base = model.far_code ? 6 : 4;
            funcs[addr] = std::move(f);
        }
        // A far call to a function means a far return address, whatever
        // the model said
        for (const CallSite& s : sites)
            if (s.target && code[s.ci].id == X86_INS_LCALL)
                if (const auto it = funcs.find(*s.target); it != funcs.end())
                    it->second.param_base = 6;

        for (auto& [addr, f] : funcs)
            f.body = body_of(addr);

        // A ret with an immediate pops the arguments in the callee:
        // the Pascal convention pushes them left to right, so arg1
        // sits at the highest parameter slot, the reverse of cdecl.
        // (Most user functions in INSTALL/ILINK are Pascal; treating
        // them as cdecl names every multi-argument prototype
        // backwards.) A plain ret in the same body means the ret imm
        // belongs to a shared tail, not to this function.
        for (auto& [addr, f] : funcs) {
            int imm = 0;
            bool plain = false;
            for (const size_t i : f.body) {
                const Decoded& in = code[i];
                if (in.id != X86_INS_RET && in.id != X86_INS_RETF)
                    continue;
                if (in.ops.size() == 1 && in.ops[0].type == X86_OP_IMM &&
                    in.ops[0].imm != 0)
                    imm = std::max(imm, static_cast<int>(in.ops[0].imm));
                else
                    plain = true;
            }
            if (imm != 0 && !plain) {
                f.pascal = true;
                f.pascal_words = imm / 2;
                f.max_param_disp =
                    std::max(f.max_param_disp,
                             f.param_base + f.pascal_words * 2 - 2);
            }
        }
        // A callee whose callers clean up different amounts is
        // variadic (or K&R optional arguments): only the words every
        // call passes are fixed parameters; the rest belong to that
        // call alone and must not type the parameter or, backwards,
        // another call's argument
        {
            std::map<uint64_t, std::pair<int, int>> cleanups; // min, max
            for (const CallSite& site : sites) {
                if (!site.target || site.cleanup < 0)
                    continue;
                auto [it, inserted] = cleanups.try_emplace(
                    *site.target, site.cleanup, site.cleanup);
                it->second.first = std::min(it->second.first, site.cleanup);
                it->second.second = std::max(it->second.second, site.cleanup);
            }
            for (const auto& [addr, range] : cleanups)
                if (range.second > range.first)
                    if (const auto it = funcs.find(addr); it != funcs.end())
                        it->second.arg_cap_words = range.first / 2;
        }

        // main's parameters come from the startup that calls it
        for (auto& [addr, f] : funcs) {
            if (!f.is_main)
                continue;
            merge_loc(local_loc(addr, f.param_base), Type::Int, true, "argc from startup");
            merge_loc(local_loc(addr, f.param_base + 2), Type::PtrPtrChar, true,
                      "argv from startup");
            merge_loc(local_loc(addr, f.param_base + 4), Type::PtrPtrChar, true,
                      "envp from startup");
            f.max_param_disp = f.param_base + 4;
            merge_into(f.ret, Type::Int, true, "exit code taken by startup");
        }
        // Callback parameters come from the function-pointer prototype
        for (const auto& [addr, preset] : callbacks) {
            const auto it = funcs.find(addr);
            if (it == funcs.end())
                continue;
            Func& f = it->second;
            f.user = true;
            f.scan = true;
            f.present = true;
            int disp = f.param_base;
            for (const auto& [type, name] : preset.params) {
                merge_loc(local_loc(addr, disp), type, true, preset.evidence);
                f.max_param_disp = std::max(f.max_param_disp, disp);
                disp += type_words(type, model) * 2;
            }
            if (preset.ret != Type::Void)
                merge_into(f.ret, preset.ret, true, preset.evidence);
            else {
                f.ret.type = Type::Void;
                f.ret.certain = true;
                add_evidence(f.ret, preset.evidence);
            }
        }
    }

    // Instructions reachable from an entry by fall-through and direct
    // jumps (not calls): the function's own code, shared tails included
    std::vector<size_t> body_of(uint64_t entry)
    {
        std::vector<size_t> body;
        const auto start = index_of.find(entry);
        if (start == index_of.end())
            return body;
        std::set<size_t> seen;
        std::vector<size_t> work{start->second};
        while (!work.empty()) {
            const size_t i = work.back();
            work.pop_back();
            if (!seen.insert(i).second)
                continue;
            body.push_back(i);
            const Decoded& in = code[i];
            const bool fall = i + 1 < code.size() &&
                              code[i + 1].addr == in.addr + in.size;
            auto jump_target = [&]() -> std::optional<size_t> {
                std::optional<uint64_t> file;
                if ((in.id == X86_INS_JMP || in.mnemonic.starts_with('j') ||
                     in.mnemonic.starts_with("loop")) &&
                    in.ops.size() == 1 && in.ops[0].type == X86_OP_IMM)
                    file = b.to_file(in.seg, static_cast<uint16_t>(in.ops[0].imm));
                else if (in.id == X86_INS_LJMP && in.ops.size() == 2 &&
                         in.ops[0].type == X86_OP_IMM && in.ops[1].type == X86_OP_IMM)
                    file = b.to_file(static_cast<uint16_t>(in.ops[0].imm),
                                     static_cast<uint16_t>(in.ops[1].imm));
                if (!file)
                    return std::nullopt;
                const auto it = index_of.find(*file);
                return it == index_of.end() ? std::nullopt
                                            : std::optional<size_t>{it->second};
            };
            const bool is_jump = in.id == X86_INS_JMP || in.id == X86_INS_LJMP ||
                                 in.mnemonic.starts_with('j') ||
                                 in.mnemonic.starts_with("loop");
            if (in.id == X86_INS_RET || in.id == X86_INS_RETF)
                continue;
            if (const auto it = r.code.find(in.addr);
                it != r.code.end() && it->second.exit)
                continue;
            if (is_jump) {
                if (const auto t = jump_target())
                    work.push_back(*t);
                if (in.id != X86_INS_JMP && in.id != X86_INS_LJMP && fall)
                    work.push_back(i + 1);
                continue;
            }
            if (fall)
                work.push_back(i + 1);
        }
        std::ranges::sort(body, {}, [&](size_t i) { return code[i].addr; });
        return body;
    }

    // Resolve a memory operand to a location, when it names one
    struct MemRef {
        std::optional<LocKey> loc;
        int base_reg = -1; // dereference through this register
        int disp = 0;
        int size = 2;
    };

    MemRef mem_ref(const cs_x86_op& op, const Decoded& in, uint64_t func,
                   std::optional<uint16_t> ds_seg, std::optional<uint16_t> es_seg)
    {
        MemRef m;
        m.size = op.size;
        m.disp = static_cast<int>(op.mem.disp);
        if (op.mem.base == X86_REG_BP && op.mem.index == X86_REG_INVALID) {
            m.loc = local_loc(func, m.disp);
            return m;
        }
        if (op.mem.base == X86_REG_INVALID && op.mem.index == X86_REG_INVALID) {
            std::optional<uint16_t> seg;
            switch (op.mem.segment) {
            case X86_REG_CS: seg = in.seg; break;
            case X86_REG_ES: seg = es_seg; break;
            case X86_REG_SS: break;
            default: seg = ds_seg; break; // DS set to an unknown
                                          // segment is not DGROUP
            }
            if (seg) {
                if (const auto file = b.to_file(*seg, static_cast<uint16_t>(m.disp))) {
                    m.loc = global_loc(*file);
                    global_seg_off.try_emplace(
                        *file, std::pair{*seg, static_cast<uint16_t>(m.disp)});
                }
            }
            return m;
        }
        m.base_reg = reg_index(op.mem.base);
        if (m.base_reg < 0)
            m.base_reg = reg_index(op.mem.index);
        return m;
    }

    // Evidence that a register holds a pointer, from dereferencing it
    void deref_evidence(Val& v, const MemRef& m, const Decoded& in)
    {
        Type ptr = Type::PtrStruct;
        if (m.disp == 0 && m.size == 1)
            ptr = Type::PtrChar;
        else if (m.disp == 0 && m.size == 2)
            ptr = Type::PtrInt;
        else if (m.disp == 0 && m.size == 4)
            ptr = Type::PtrLong;
        if (v.type == Type::Unknown) {
            v.type = ptr;
            v.certain = false;
        }
        if (v.origin)
            merge_loc(*v.origin, ptr, false,
                      std::format("dereferenced at {}", at(in)));
    }

    void scan(Func& f)
    {
        std::array<Val, 8> regs{};
        std::optional<uint16_t> ds_seg = dgroup;
        std::optional<uint16_t> es_seg;
        std::vector<Val> stack;
        std::set<int> noted_locals;

        auto note_local = [&](const Decoded& in, int disp, bool store) {
            if (!final_pass || disp >= 0)
                return;
            const TypeState *st = loc_state(local_loc(f.entry, disp));
            if (!st || (st->type == Type::Unknown && st->array_size == 0 &&
                        !st->conflict))
                return;
            if (!store && !noted_locals.insert(disp).second)
                return;
            if (st->conflict) {
                append_note(r.code[in.addr],
                            std::format("[bp{:+d}]: conflicting types ({})",
                                        disp, st->evidence));
                return;
            }
            append_note(r.code[in.addr],
                        std::format("[bp{:+d}]: {}{}", disp,
                                    st->array_size != 0
                                        ? std::format("char[{}]", st->array_size)
                                        : std::string{type_name(st->type)},
                                    st->certain ? "" : " (probable)"));
        };

        for (const size_t idx : f.body) {
            const Decoded& in = code[idx];
            if (in.addr != f.entry && r.labels.contains(in.addr)) {
                regs = {};
                stack.clear();
                ds_seg = dgroup;
                es_seg.reset();
            }

            auto load = [&](const cs_x86_op& op) -> Val {
                Val v;
                if (op.type == X86_OP_IMM) {
                    v.constant = static_cast<uint32_t>(op.imm);
                    if (b.reloc.contains(in.addr + in.size - 2)) {
                        v.segment = true;
                        v.seg_value = static_cast<uint16_t>(op.imm);
                    }
                    return v;
                }
                if (op.type == X86_OP_REG) {
                    if (reg_index(op.reg) >= 0)
                        return regs[reg_index(op.reg)];
                    if (op.reg == X86_REG_DS || op.reg == X86_REG_ES ||
                        op.reg == X86_REG_CS || op.reg == X86_REG_SS) {
                        v.segment = true;
                        if (op.reg == X86_REG_CS)
                            v.seg_value = in.seg;
                        else if (op.reg == X86_REG_DS)
                            v.seg_value = ds_seg;
                        else if (op.reg == X86_REG_ES)
                            v.seg_value = es_seg;
                    }
                    return v;
                }
                if (op.type == X86_OP_MEM) {
                    MemRef m = mem_ref(op, in, f.entry, ds_seg, es_seg);
                    if (m.loc) {
                        if (op.size == 1) {
                            // A byte of the variable, not the variable
                            v.type = Type::Char;
                            v.certain = false;
                        } else {
                            v.origin = m.loc;
                            if (const TypeState *st = loc_state(*m.loc);
                                st && !st->conflict) {
                                v.type = st->type;
                                v.certain = st->certain;
                            }
                        }
                        if (std::get<0>(*m.loc) == 1) {
                            const int disp = std::get<2>(*m.loc);
                            if (disp >= f.param_base)
                                f.max_param_disp = std::max(f.max_param_disp, disp);
                            note_local(in, disp, false);
                        }
                        return v;
                    }
                    if (m.base_reg >= 0) {
                        Val& base = regs[m.base_reg];
                        deref_evidence(base, m, in);
                        v.type = pointee_type(base.type);
                        v.certain = base.certain;
                        return v;
                    }
                }
                return v;
            };

            auto store = [&](const cs_x86_op& op, const Val& v,
                             const std::string& evidence) {
                if (op.type == X86_OP_REG && reg_index(op.reg) >= 0) {
                    regs[reg_index(op.reg)] = v;
                    return;
                }
                if (op.type == X86_OP_REG &&
                    (op.reg == X86_REG_DS || op.reg == X86_REG_ES)) {
                    if (op.reg == X86_REG_DS)
                        ds_seg = v.seg_value;
                    else
                        es_seg = v.seg_value;
                    return;
                }
                if (op.type != X86_OP_MEM)
                    return;
                MemRef m = mem_ref(op, in, f.entry, ds_seg, es_seg);
                if (m.loc) {
                    if (v.pair_high) {
                        // The high word of a long/far result stored
                        // beside the low word: the slot is not itself
                        // a long/pointer
                    } else if (op.size == 1 && v.type != Type::Unknown) {
                        merge_loc(*m.loc, Type::Char, false, evidence);
                    } else if (v.type != Type::Unknown)
                        merge_loc(*m.loc, v.type, v.certain, evidence);
                    else if (v.addr_loc && std::get<0>(*v.addr_loc) == 0) {
                        // Storing the address of a string/variable
                        const uint64_t file = std::get<1>(*v.addr_loc);
                        if (r.strings.contains(file))
                            merge_loc(*m.loc, Type::PtrConstChar, true, evidence);
                        else if (const TypeState *st = loc_state(*v.addr_loc);
                                 st && st->type == Type::Char)
                            merge_loc(*m.loc, Type::PtrChar, st->certain, evidence);
                    } else if (v.constant && dgroup && op.size == 2) {
                        if (string_at(b, r, *dgroup,
                                      static_cast<uint16_t>(*v.constant)))
                            merge_loc(*m.loc, Type::PtrConstChar, false, evidence);
                    }
                    if (std::get<0>(*m.loc) == 1) {
                        const int disp = std::get<2>(*m.loc);
                        if (disp >= f.param_base)
                            f.max_param_disp = std::max(f.max_param_disp, disp);
                        note_local(in, disp, true);
                    }
                    return;
                }
                if (m.base_reg >= 0)
                    deref_evidence(regs[m.base_reg], m, in);
            };

            const auto& ops = in.ops;
            if ((in.id == X86_INS_MOV || in.id == X86_INS_MOVZX ||
                 in.id == X86_INS_MOVSX) &&
                ops.size() == 2) {
                Val v = load(ops[1]);
                if (ops[0].type == X86_OP_REG && ops[0].size == 1) {
                    // Byte register write: the word register now holds a
                    // char-ish value, origin lost
                    static const std::map<unsigned int, int> byte_reg{
                        {X86_REG_AL, 0}, {X86_REG_AH, 0}, {X86_REG_CL, 1},
                        {X86_REG_CH, 1}, {X86_REG_DL, 2}, {X86_REG_DH, 2},
                        {X86_REG_BL, 3}, {X86_REG_BH, 3}};
                    if (const auto it = byte_reg.find(ops[0].reg); it != byte_reg.end()) {
                        Val bv;
                        bv.type = Type::Char;
                        bv.certain = false;
                        bv.constant = v.constant;
                        regs[it->second] = bv;
                    }
                    continue;
                }
                store(ops[0], v, std::format("stored at {}", at(in)));
                continue;
            }
            if (in.id == X86_INS_LEA && ops.size() == 2 &&
                ops[0].type == X86_OP_REG && reg_index(ops[0].reg) >= 0 &&
                ops[1].type == X86_OP_MEM) {
                Val v;
                MemRef m = mem_ref(ops[1], in, f.entry, ds_seg, es_seg);
                if (m.loc) {
                    v.addr_loc = m.loc;
                    if (std::get<0>(*m.loc) == 1)
                        note_local(in, std::get<2>(*m.loc), false);
                    if (const TypeState *st = loc_state(*m.loc);
                        st && !st->conflict)
                        v.type = ptr_to_type(st->type);
                    if (v.type == Type::Unknown &&
                        std::get<0>(*m.loc) == 0 &&
                        r.strings.contains(std::get<1>(*m.loc)))
                        v.type = Type::PtrConstChar;
                    v.certain = v.type != Type::Unknown &&
                                ((loc_state(*m.loc) &&
                                  loc_state(*m.loc)->certain) ||
                                 (std::get<0>(*m.loc) == 0 &&
                                  r.strings.contains(std::get<1>(*m.loc))));
                } else if (m.base_reg >= 0) {
                    v = regs[m.base_reg]; // pointer arithmetic keeps type
                    v.origin.reset();
                    if (v.addr_loc && std::get<0>(*v.addr_loc) == 0 && m.disp != 0)
                        v.addr_loc = global_loc(
                            static_cast<uint64_t>(std::get<1>(*v.addr_loc) + m.disp));
                }
                regs[reg_index(ops[0].reg)] = v;
                continue;
            }
            if (in.id == X86_INS_PUSH && ops.size() == 1) {
                stack.push_back(load(ops[0]));
                continue;
            }
            if (in.id == X86_INS_POP && ops.size() == 1) {
                Val v;
                if (!stack.empty()) {
                    v = stack.back();
                    stack.pop_back();
                }
                store(ops[0], v, std::format("stored at {}", at(in)));
                continue;
            }
            if (in.id == X86_INS_XCHG && ops.size() == 2) {
                Val a = load(ops[0]);
                Val c = load(ops[1]);
                store(ops[0], c, std::format("stored at {}", at(in)));
                store(ops[1], a, std::format("stored at {}", at(in)));
                continue;
            }
            if ((in.id == X86_INS_ADD || in.id == X86_INS_SUB) && ops.size() == 2 &&
                ops[0].type == X86_OP_REG && reg_index(ops[0].reg) >= 0) {
                Val& dst = regs[reg_index(ops[0].reg)];
                Val src = load(ops[1]);
                const bool both_const = dst.constant && src.constant;
                if (is_pointer(dst.type) && is_pointer(src.type) &&
                    in.id == X86_INS_SUB) {
                    dst = Val{};
                    dst.type = Type::Int; // pointer difference
                    dst.certain = false;
                } else if (dst.type == Type::Unknown &&
                           is_pointer(src.type) &&
                           in.id == X86_INS_ADD) {
                    dst = src;
                } else if (is_pointer(dst.type) &&
                           (is_int_family(src.type) ||
                            src.type == Type::Unknown)) {
                    // pointer +/- offset keeps the pointer type
                } else if (!both_const) {
                    dst.type = Type::Unknown;
                    dst.certain = false;
                }
                if (both_const)
                    dst.constant = in.id == X86_INS_ADD
                                       ? *dst.constant + *src.constant
                                       : *dst.constant - *src.constant;
                else
                    dst.constant.reset();
                // The result is not the variable it came from: an
                // argument made from it must not type that variable
                dst.origin.reset();
                dst.addr_loc.reset();
                dst.pair_high = false;
                continue;
            }
            if ((in.id == X86_INS_INC || in.id == X86_INS_DEC) && ops.size() == 1 &&
                ops[0].type == X86_OP_REG && reg_index(ops[0].reg) >= 0) {
                Val& v = regs[reg_index(ops[0].reg)];
                if (v.constant)
                    v.constant = *v.constant + (in.id == X86_INS_INC ? 1u : ~0u);
                continue;
            }
            if (in.id == X86_INS_XOR && ops.size() == 2 &&
                ops[0].type == X86_OP_REG && ops[1].type == X86_OP_REG &&
                ops[0].reg == ops[1].reg && reg_index(ops[0].reg) >= 0) {
                Val v;
                v.constant = 0;
                regs[reg_index(ops[0].reg)] = v;
                continue;
            }
            if (in.id == X86_INS_CMP || in.id == X86_INS_TEST) {
                for (const cs_x86_op& op : ops)
                    if (op.type == X86_OP_MEM)
                        (void)load(op); // dereference evidence
                continue;
            }
            if (in.id == X86_INS_CALL || in.id == X86_INS_LCALL) {
                handle_call(f, in, regs, stack);
                stack.clear();
                continue;
            }
            if (in.id == X86_INS_RET || in.id == X86_INS_RETF) {
                const Val& ax = regs[0];
                if (ax.type != Type::Unknown)
                    merge_into(f.ret, ax.type, ax.certain,
                               std::format("returned at {}", at(in)));
                else if (ax.addr_loc && std::get<0>(*ax.addr_loc) == 0 &&
                         r.strings.contains(std::get<1>(*ax.addr_loc)))
                    merge_into(f.ret, Type::PtrConstChar, true,
                               std::format("string returned at {}", at(in)));
                else if (ax.constant)
                    merge_into(f.ret, Type::Int, false,
                               std::format("constant returned at {}", at(in)));
                continue;
            }
            if (in.id == X86_INS_INT) {
                regs[0] = Val{};
                continue;
            }
            // Anything else writing a register makes it unknown;
            // memory writes through a register are dereference evidence
            for (const cs_x86_op& op : ops) {
                if (op.type == X86_OP_MEM && (op.access & CS_AC_WRITE)) {
                    MemRef m = mem_ref(op, in, f.entry, ds_seg, es_seg);
                    if (m.base_reg >= 0)
                        deref_evidence(regs[m.base_reg], m, in);
                }
                if (op.type == X86_OP_REG && (op.access & CS_AC_WRITE) &&
                    reg_index(op.reg) >= 0)
                    regs[reg_index(op.reg)] = Val{};
            }
        }
    }

    // The location an argument value came from, and its abstract value:
    // from the scan stack when it lines up, else from the push source
    std::optional<LocKey> arg_loc(Func& f, const Push& p, const Val *stack_val)
    {
        if (stack_val) {
            if (stack_val->origin)
                return stack_val->origin;
            if (stack_val->addr_loc)
                return stack_val->addr_loc;
        }
        if (p.src == Push::Src::BpSlot)
            return local_loc(f.entry, p.src_disp);
        if (p.src == Push::Src::MemDirect) {
            std::optional<uint16_t> seg;
            if (p.src_seg == X86_REG_CS)
                seg = code[p.insn].seg;
            else if (p.src_seg == 0 || p.src_seg == X86_REG_DS)
                seg = dgroup;
            if (seg)
                if (const auto file = b.to_file(*seg, static_cast<uint16_t>(p.src_disp))) {
                    global_seg_off.try_emplace(
                        *file, std::pair{*seg, static_cast<uint16_t>(p.src_disp)});
                    return global_loc(*file);
                }
        }
        return std::nullopt;
    }

    void handle_call(Func& f, const Decoded& in, std::array<Val, 8>& regs,
                     const std::vector<Val>& stack)
    {
        const auto sit = site_by_addr.find(in.addr);
        const CallSite *site = sit == site_by_addr.end() ? nullptr : sit->second;
        // Caller-saved registers die at every call; BX/SI/DI are
        // preserved by the Borland/Microsoft conventions
        auto clobber = [&] {
            regs[0] = Val{};
            regs[1] = Val{};
            regs[2] = Val{};
        };
        if (!site) {
            clobber();
            return;
        }

        if (site->proto) {
            // Argument words on the scan stack, top = first parameter
            size_t total_words = 0;
            for (const Arg& arg : site->args)
                total_words += arg.pushes.size();
            const bool stack_ok = stack.size() >= total_words && total_words > 0;
            size_t consumed = 0; // words from the top
            std::map<std::string, std::optional<LocKey>> arg_locs;
            std::map<std::string, std::optional<uint32_t>> arg_consts;
            for (const Arg& arg : site->args) {
                const Push& off_push = arg.pushes.back();
                const Val *sv = nullptr;
                if (stack_ok)
                    sv = &stack[stack.size() - 1 - consumed];
                consumed += arg.pushes.size();
                const std::optional<LocKey> loc = arg_loc(f, off_push, sv);
                arg_locs[arg.name] = loc;
                if (sv && sv->constant)
                    arg_consts[arg.name] = sv->constant;
                else if (off_push.known)
                    arg_consts[arg.name] = off_push.value;
                if (!loc)
                    continue;
                const bool address_of = sv && sv->addr_loc && sv->addr_loc == loc &&
                                        !sv->origin;
                if (address_of && std::get<0>(*loc) == 1) {
                    // &local passed as char * etc: the local is the
                    // pointee, not the pointer
                    if (const Type pointee = pointee_type(arg.type);
                        pointee != Type::Unknown)
                        merge_loc(*loc, pointee, true,
                                  std::format("address passed to _{} {} at {}",
                                              strip_underscores(site->func_name),
                                              arg.name, at(in)));
                } else if (address_of && std::get<0>(*loc) == 0) {
                    // Global buffer/string: the location holds the
                    // pointee, not the pointer. A void * destination
                    // (memset/memcpy) says only that it is a buffer
                    const Type pointee = arg.type == Type::PtrVoid ||
                                                 arg.type == Type::PtrConstVoid
                                             ? Type::Char
                                             : pointee_type(arg.type);
                    if (pointee != Type::Unknown)
                        merge_loc(*loc, pointee, true,
                                  std::format("buffer passed to _{} {} at {}",
                                              strip_underscores(site->func_name),
                                              arg.name, at(in)));
                } else {
                    merge_loc(*loc, arg.type, true,
                              std::format("passed to _{} {} at {}",
                                          strip_underscores(site->func_name),
                                          arg.name, at(in)));
                }
            }
            buffer_size(site, arg_locs, arg_consts, in);
            clobber();
            if (site->proto->ret != Type::Void &&
                site->proto->ret != Type::Float &&
                site->proto->ret != Type::Double) {
                // float/double return in the x87 stack, not AX
                Val v;
                v.type = site->proto->ret;
                v.certain = true;
                regs[0] = v;
                if (type_size(site->proto->ret, site->model) >= 4) {
                    regs[2] = v; // DX:AX pair
                    regs[2].pair_high = true;
                }
            }
            return;
        }

        if (site->target) {
            const auto fit = funcs.find(*site->target);
            if (fit != funcs.end() && fit->second.user) {
                Func& callee = fit->second;
                size_t words = site->pushes.size();
                if (site->cleanup >= 0)
                    words = std::min(words, static_cast<size_t>(site->cleanup) / 2);
                else {
                    // Without a cleanup the earliest pushes may be
                    // saved registers, not arguments; they sit below
                    // the arguments, so dropping them keeps the stack
                    // offsets of the rest
                    while (words > 0) {
                        const Push& first = site->pushes[site->pushes.size() - words];
                        if (first.src != Push::Src::Reg || first.known ||
                            (first.src_reg != 3 && first.src_reg != 5 &&
                             first.src_reg != 6 && first.src_reg != 7))
                            break;
                        --words;
                    }
                }
                if (callee.pascal && callee.pascal_words > 0)
                    words = std::min(words,
                                     static_cast<size_t>(callee.pascal_words));
                else if (callee.arg_cap_words >= 0)
                    words = std::min(words,
                                     static_cast<size_t>(callee.arg_cap_words));
                const bool stack_ok = stack.size() >= words && words > 0;
                for (size_t i = 0; i < words; ++i) {
                    // Execution order: the last push is the first
                    // argument word, at the lowest parameter slot
                    const Push& p = site->pushes[site->pushes.size() - words + i];
                    const size_t stack_off = words - 1 - i;
                    // cdecl: last push is arg1 at the lowest slot.
                    // Pascal: first push is arg1 at the highest slot
                    // the ret pops, so count down from there
                    const int disp =
                        callee.pascal
                            ? callee.param_base +
                                  (callee.pascal_words - 1 -
                                   static_cast<int>(i)) *
                                      2
                            : callee.param_base +
                                  static_cast<int>(stack_off) * 2;
                    if (site->cleanup >= 0)
                        callee.max_param_disp = std::max(callee.max_param_disp, disp);
                    const Val *sv = stack_ok ? &stack[stack.size() - 1 - stack_off]
                                             : nullptr;
                    const std::optional<LocKey> loc = arg_loc(f, p, sv);
                    const LocKey param = local_loc(callee.entry, disp);
                    // &variable passed: the location holds the
                    // pointee, the argument is a pointer to it
                    const bool address_of = sv && loc && sv->addr_loc &&
                                            sv->addr_loc == loc && !sv->origin;
                    // Source type -> parameter type
                    Type src_type = Type::Unknown;
                    bool src_certain = false;
                    if (sv && sv->pair_high) {
                        // DX half of a long/far result is not a value
                        // of that type on its own
                    } else if (sv && sv->type != Type::Unknown) {
                        src_type = sv->type;
                        src_certain = sv->certain;
                    } else if (loc) {
                        if (const TypeState *st = loc_state(*loc);
                            st && !st->conflict) {
                            src_type = address_of ? ptr_to_type(st->type)
                                                  : st->type;
                            src_certain = st->certain;
                        }
                        if (src_type == Type::Unknown && address_of &&
                            std::get<0>(*loc) == 0 &&
                            r.strings.contains(std::get<1>(*loc))) {
                            src_type = Type::PtrConstChar;
                            src_certain = true;
                        }
                    }
                    if (src_type == Type::Unknown && p.known && dgroup &&
                        string_at(b, r, *dgroup, p.value)) {
                        // A small integer is pushed as imm8 (6a xx);
                        // a string offset as imm16 (68 xx xx) or loaded
                        // with a word move. The imm8 encoding is an
                        // error code/count that happens to land on a
                        // printable run, not a string address
                        const Decoded& push_in = code[p.insn];
                        const bool imm8 =
                            (p.src == Push::Src::Imm && push_in.size == 2) ||
                            (p.set_at && [&] {
                                const auto it = index_of.find(*p.set_at);
                                return it != index_of.end() &&
                                       code[it->second].ops.size() == 2 &&
                                       code[it->second].ops[1].type ==
                                           X86_OP_IMM &&
                                       code[it->second].ops[1].size == 1;
                            }());
                        if (!imm8) {
                            src_type = Type::PtrConstChar;
                            src_certain = true;
                        }
                    }
                    if (src_type != Type::Unknown) {
                        callee.max_param_disp = std::max(callee.max_param_disp, disp);
                        merge_loc(param, src_type, src_certain,
                                  std::format("passed at {}", at(in)));
                    }
                    // Parameter type -> source location type; for
                    // &variable that is the pointee type
                    if (loc && !(sv && sv->pair_high)) {
                        if (const TypeState *st = loc_state(param);
                            st && st->type != Type::Unknown && !st->conflict) {
                            const Type back = address_of
                                                  ? pointee_type(st->type)
                                                  : st->type;
                            if (back != Type::Unknown)
                                merge_loc(*loc, back, st->certain,
                                          std::format("passed as parameter at {}",
                                                      at(in)));
                        }
                    }
                }
                clobber();
                if (callee.ret.type != Type::Unknown && !callee.ret.conflict) {
                    Val v;
                    v.type = callee.ret.type;
                    v.certain = callee.ret.certain;
                    regs[0] = v;
                    if (type_size(v.type, model) >= 4) {
                        regs[2] = v;
                        regs[2].pair_high = true;
                    }
                }
                return;
            }
        }
        clobber();
    }

    // char[N] from a counted buffer operation with a constant count
    void buffer_size(const CallSite *site,
                     const std::map<std::string, std::optional<LocKey>>& arg_locs,
                     const std::map<std::string, std::optional<uint32_t>>& arg_consts,
                     const Decoded& in)
    {
        const std::string name = strip_underscores(site->func_name);
        const auto loc_of = [&](const char *arg) -> std::optional<LocKey> {
            const auto it = arg_locs.find(arg);
            return it == arg_locs.end() ? std::nullopt : it->second;
        };
        const auto const_of = [&](const char *arg) -> std::optional<uint32_t> {
            const auto it = arg_consts.find(arg);
            return it == arg_consts.end() ? std::nullopt : it->second;
        };
        std::optional<LocKey> dest;
        std::optional<uint32_t> size;
        if (name == "memset" || name == "memcpy" || name == "memmove") {
            dest = loc_of("dest");
            if (!dest)
                dest = loc_of("ptr");
            size = const_of("n");
        } else if (name == "strncpy" || name == "strncat") {
            dest = loc_of("dest");
            size = const_of("n");
        } else if (name == "fgets") {
            dest = loc_of("buf");
            size = const_of("size");
        } else if (name == "snprintf" || name == "strftime") {
            dest = loc_of("buf");
            size = const_of("size");
        } else if (name == "fread" || name == "fwrite") {
            dest = loc_of("ptr");
            if (const auto s = const_of("size"); s && const_of("n"))
                size = *s * *const_of("n");
        } else if (name == "read" || name == "write") {
            dest = loc_of("buf");
            size = const_of("count");
        }
        if (!dest || !size || *size == 0 || *size > 0x10000)
            return;
        TypeState& st = locs[*dest];
        if (*size > st.array_size) {
            // A later, smaller counted operation touches part of
            // the buffer; the largest count bounds it best
            st.array_size = *size;
            add_evidence(st, std::format("char[{}] from _{} at {}", *size, name, at(in)));
            changed = true;
        }
    }

    void run()
    {
        build_functions();
        for (int round = 0; round < 10; ++round) {
            changed = false;
            for (auto& [addr, f] : funcs)
                if (f.scan)
                    scan(f);
            if (!changed)
                break;
        }
        final_pass = true;
        for (auto& [addr, f] : funcs)
            if (f.user)
                scan(f);
        present();
    }

    void present()
    {
        r.infer_used = true;
        // Globals: type on the data label, creating the label when the
        // location was only found through inference
        for (const auto& [key, st] : locs) {
            if (std::get<0>(key) != 0)
                continue;
            if (st.type == Type::Unknown && !st.conflict && st.array_size == 0)
                continue;
            const uint64_t file = std::get<1>(key);
            if (file < b.image || file >= b.fsize() || in_code(r, file, 1))
                continue;
            ++r.infer_vars;
            if (st.conflict)
                ++r.infer_conflicts;
            std::string note;
            if (st.conflict)
                note = "conflicting types";
            else if (st.array_size != 0 &&
                     (st.type == Type::Char || st.type == Type::PtrChar ||
                      st.type == Type::PtrVoid || st.type == Type::Unknown))
                note = std::format("char[{}]", st.array_size);
            else
                note = type_name(st.type);
            const auto it = r.data.find(file);
            if (it != r.data.end()) {
                Analyzer::DataLabel& label = it->second;
                // A specific inferred type replaces a generic
                // annotation type; a string keeps its const char *
                if (label.type_note.empty() || label.type_note == "void *" ||
                    label.type_note == "const void *" || st.conflict)
                    label.type_note = note;
                if (label.type_evidence.empty())
                    label.type_evidence = st.evidence;
            } else if (const auto so = global_seg_off.find(file);
                       so != global_seg_off.end()) {
                label_typed_data(b, r, so->second.first, so->second.second,
                                 st.type == Type::Unknown ? Type::PtrVoid : st.type,
                                 "inference", code.empty() ? Decoded{} : code.front(), false, false, 0);
                if (const auto lit = r.data.find(file); lit != r.data.end()) {
                    lit->second.type_note = note;
                    lit->second.type_evidence = st.evidence;
                    // The synthetic xref from label_typed_data would
                    // claim a call that never happened
                    lit->second.xref.clear();
                }
            }
        }
        // Locals counted, conflicts counted
        for (const auto& [key, st] : locs) {
            if (std::get<0>(key) != 1)
                continue;
            const int disp = std::get<2>(key);
            if (disp == 0 || disp == 2)
                continue; // saved BP / return address
            if (st.type != Type::Unknown || st.conflict || st.array_size != 0)
                ++r.infer_vars;
            if (st.conflict)
                ++r.infer_conflicts;
        }

        for (auto& [addr, f] : funcs) {
            if (!f.present)
                continue;
            const auto label_it = r.labels.find(addr);
            if (label_it == r.labels.end())
                continue;
            Analyzer::Address& label = label_it->second;
            // Parameter slots, grouped by type size, lowest slot
            // first; names are assigned in logical order below
            struct ParamOut {
                std::string type_text;
                std::string evidence;
                bool certain;
            };
            std::vector<ParamOut> params;
            bool any_certain = f.ret.certain && f.ret.type != Type::Unknown;
            bool any_typed = f.ret.type != Type::Unknown;
            for (int disp = f.param_base; disp <= f.max_param_disp;) {
                const TypeState *st = loc_state(local_loc(addr, disp));
                if (st && st->conflict) {
                    any_typed = true; // the conflict itself is shown
                    params.push_back(
                        {"?", std::format("conflicting ({})", st->evidence),
                         false});
                    disp += 2;
                    continue;
                }
                if (!st || st->type == Type::Unknown) {
                    params.push_back({"int?", "untyped word", false});
                    disp += 2;
                    continue;
                }
                any_typed = true;
                any_certain = any_certain || st->certain;
                params.push_back(
                    {std::format("{}{}", type_name(st->type),
                                 st->certain ? "" : "?"),
                     std::format("{}{} ({})", type_name(st->type),
                                 st->certain ? "" : ", probable", st->evidence),
                     st->certain});
                disp += type_words(st->type, model) * 2;
            }
            // Pascal pushes left to right: the lowest slot is the
            // last argument, so logical order is slot order reversed
            if (f.pascal)
                std::ranges::reverse(params);
            if (!any_typed && params.empty())
                continue;
            if (!any_typed)
                continue; // only untyped words: nothing established
            std::string ret_text;
            std::string ret_evidence;
            if (f.ret.conflict) {
                ret_text = "?";
                ret_evidence = std::format("return: conflicting ({})", f.ret.evidence);
            } else if (f.ret.type != Type::Unknown) {
                ret_text = f.ret.type == Type::Void
                               ? "void"
                               : std::format("{}{}", type_name(f.ret.type),
                                             f.ret.certain ? "" : "?");
                ret_evidence = std::format("return: {}{} ({})",
                                           type_name(f.ret.type),
                                           f.ret.certain ? "" : ", probable",
                                           f.ret.evidence);
            } else {
                ret_text = "int?";
                ret_evidence = "return: untyped";
            }
            std::string proto = std::format("{} {}(", ret_text,
                                            label.name.empty()
                                                ? std::format("sub_{}", b.addr_str(label.seg, label.off))
                                                : label.name);
            const auto param_name = [&](size_t i) {
                if (f.is_main)
                    return std::string{i == 0   ? "argc"
                                       : i == 1 ? "argv"
                                                : "envp"};
                if (const auto cb = callbacks.find(addr);
                    cb != callbacks.end() && i < cb->second.params.size())
                    return cb->second.params[i].second;
                return std::format("arg{}", i + 1);
            };
            for (size_t i = 0; i < params.size(); ++i)
                proto += (i ? ", " : "") + params[i].type_text + " " +
                         param_name(i);
            if (params.empty())
                proto += "void";
            proto += ")";
            if (!any_certain)
                proto += " (probable)";
            label.inferred_proto = proto;
            for (size_t i = 0; i < params.size(); ++i)
                label.inferred_evidence.push_back(
                    std::format("{}: {}", param_name(i), params[i].evidence));
            label.inferred_evidence.push_back(ret_evidence);
            ++r.infer_funcs;
        }
    }
};

void infer_types(const Binary& b, Analyzer::Result& r,
                 const std::vector<Decoded>& code, const Model& model,
                 std::optional<uint16_t> dgroup,
                 const std::vector<CallSite>& sites,
                 const std::map<uint64_t, CallbackPreset>& callbacks)
{
    Infer infer{b, r, code, model, dgroup, sites, callbacks};
    infer.run();
}

} // namespace

std::vector<Binary::SeedEntry> annotate(const Binary& b, const Disasm::Disassembler& d,
                                        Analyzer::Result& r, const Table& table)
{
    std::vector<Binary::SeedEntry> seeds;
    std::vector<Decoded> code;
    if (!decode_all(b, d, r, code))
        return seeds;

    const Model model = detect_model(b, r);
    const std::optional<uint16_t> dgroup = dgroup_seg(b, code);
    const std::set<uint16_t> candidates = segment_candidates(b, code);
    r.proto_used = true;
    r.proto_model = std::format("{} data pointers, {} code pointers ({})",
                                model.far_data ? "far" : "near",
                                model.far_code ? "far" : "near", model.source);

    // Call sites and callback presets collected for type inference
    std::vector<CallSite> sites;
    std::map<uint64_t, CallbackPreset> callbacks;

    const auto lookup = [&](const std::string& label_name) -> const Table::Entry * {
        std::string name = strip_underscores(label_name);
        // Duplicate library functions were made unique with a
        // _ssss_oooo suffix; the prototype is the base name's
        if (name.size() > 10 && name[name.size() - 10] == '_' &&
            name[name.size() - 5] == '_')
            name = name.substr(0, name.size() - 10);
        for (const Table::Entry& e : table.entries)
            if (e.name == name)
                return &e;
        return nullptr;
    };

    for (size_t ci = 0; ci < code.size(); ++ci) {
        const Decoded& call = code[ci];
        if (call.id != X86_INS_CALL && call.id != X86_INS_LCALL)
            continue;

        // Which function is called, and is it one we may type? A
        // FLIRT-recognised label, a named label (OMF public, export), or
        // an OMF external fixed up in the call instruction.
        std::string func_name;
        const Table::Entry *proto = nullptr;
        std::optional<uint64_t> target_file;
        if (call.id == X86_INS_CALL && call.ops.size() == 1 &&
            call.ops[0].type == X86_OP_IMM) {
            if (const auto at = b.to_file(call.seg, static_cast<uint16_t>(call.ops[0].imm)))
                target_file = at;
        } else if (call.id == X86_INS_LCALL && call.ops.size() == 2 &&
                   call.ops[0].type == X86_OP_IMM && call.ops[1].type == X86_OP_IMM &&
                   b.type == Bin_type::Exe) {
            if (const auto at = b.to_file(static_cast<uint16_t>(call.ops[0].imm),
                                          static_cast<uint16_t>(call.ops[1].imm)))
                target_file = at;
        }
        if (target_file) {
            const auto label = r.labels.find(*target_file);
            if (label != r.labels.end() && label->second.visited &&
                !label->second.name.empty() &&
                (!label->second.library.empty() || lookup(label->second.name))) {
                func_name = label->second.name;
                proto = lookup(func_name);
            }
        }
        if (!proto && b.omf) {
            for (uint64_t i = call.addr + 1; i < call.addr + call.size && !proto; ++i)
                if (const std::string *name = b.import_name(i)) {
                    proto = lookup(*name);
                    if (proto)
                        func_name = *name;
                }
        }
        if (!proto) {
            // A call to a user function: no annotation, but the site
            // feeds interprocedural inference
            if (target_file) {
                const auto label = r.labels.find(*target_file);
                if (label != r.labels.end() && label->second.visited &&
                    label->second.library.empty() &&
                    label->second.sig_candidates.empty() &&
                    (label->second.type == Analyzer::Address_type::Call ||
                     label->second.type == Analyzer::Address_type::Handler ||
                     label->second.name == "main")) {
                    const size_t begin = window_begin(r, code, ci);
                    sites.push_back(CallSite{
                        ci, nullptr, label->second.name, target_file, {},
                        evaluate_pushes(b, code, begin, ci, call.seg, dgroup),
                        cleanup_bytes(code, ci), model, true});
                }
            }
            continue;
        }

        Analyzer::Insn& call_insn = r.code[call.addr];
        const size_t begin = window_begin(r, code, ci);
        std::vector<Push> pushes = evaluate_pushes(b, code, begin, ci, call.seg, dgroup);
        const int cleanup = cleanup_bytes(code, ci);

        // Fixed parameters consume pushes from the top of the stack
        // down. A far pointer is two pushes, segment first.
        std::vector<Arg> args;
        // The pushes and the cleanup can overrule the model for this
        // call: a cleanup larger than the near-pointer argument bytes
        // by two per pointer means far pointers were pushed (a
        // small/compact program the startup could not split, or a
        // far-pointer variant of the function)
        Model call_model = model;
        const auto fixed_size = [&](const Model& m) {
            size_t bytes = 0;
            for (const Param& p : proto->params)
                bytes += static_cast<size_t>(type_size(p.type, m));
            return bytes;
        };
        if (cleanup >= 0 && !proto->variadic &&
            static_cast<size_t>(cleanup) != fixed_size(call_model)) {
            for (const bool far_data : {true, false})
                for (const bool far_code : {true, false}) {
                    Model alt = model;
                    alt.far_data = far_data;
                    alt.far_code = far_code;
                    if (fixed_size(alt) == static_cast<size_t>(cleanup))
                        call_model = alt;
                }
        }
        const size_t fixed_bytes = fixed_size(call_model);
        bool recovered = pushes.size() * 2 >= fixed_bytes;
        // A visible cleanup that disagrees with the fixed arguments
        // (and, for non-variadic calls, with all pushes consumed) means
        // the pushes found are not this call's arguments
        if (recovered && cleanup >= 0) {
            if (static_cast<size_t>(cleanup) < fixed_bytes)
                recovered = false;
            if (!proto->variadic && static_cast<size_t>(cleanup) != fixed_bytes &&
                pushes.size() * 2 < static_cast<size_t>(cleanup))
                recovered = false;
        }
        if (recovered) {
            // cdecl pushes right to left, so the first parameter is
            // on top of the stack: parameters consume pushes from the
            // end, in parameter order
            size_t at = pushes.size();
            for (const Param& p : proto->params) {
                const size_t words = static_cast<size_t>(type_size(p.type, call_model)) / 2;
                Arg arg{p.type, p.name, {}, false};
                for (size_t w = 0; w < words; ++w)
                    arg.pushes.push_back(pushes[at - words + w]);
                at -= words;
                args.push_back(std::move(arg));
            }
            // Remaining pushes are the variadic arguments, in order.
            // With a visible cleanup they are exactly cleanup-fixed
            // bytes; without one, only pushes after the last fixed
            // argument's first push can be told apart from saved
            // registers, which in practice means none: variadic
            // arguments are pushed before the fixed ones, so take the
            // pushes immediately preceding them, typed by the format.
            if (proto->variadic && at > 0) {
                // Format string, when the format argument is a known
                // string, types the variadic arguments
                std::vector<std::pair<Type, std::string>> types;
                if (proto->format_param >= 0 &&
                    static_cast<size_t>(proto->format_param) < args.size()) {
                    const Arg& fmt_arg = args[proto->format_param];
                    const Push& off_push = fmt_arg.pushes.back();
                    std::optional<uint16_t> seg = dgroup;
                    if (fmt_arg.pushes.size() == 2 && fmt_arg.pushes[0].known)
                        seg = fmt_arg.pushes[0].value;
                    if (off_push.known && seg)
                        if (const auto str = string_at(b, r, *seg, off_push.value, true))
                            types = format_types(
                                std::string{reinterpret_cast<const char *>(&b.data[str->first]),
                                            str->second - 1},
                                proto->scanf_family);
                }
                // How many of the remaining pushes are variadic
                // arguments: exactly cleanup-fixed bytes when the
                // cleanup is visible; otherwise only as many as the
                // format string justifies, since earlier pushes may be
                // saved registers
                size_t var_words = 0;
                if (cleanup >= 0)
                    var_words = std::min(at, (static_cast<size_t>(cleanup) - fixed_bytes) / 2);
                else
                    for (const auto& [type, spec] : types)
                        var_words += static_cast<size_t>(type_size(type, call_model)) / 2;
                var_words = std::min(var_words, at);
                const std::vector<Push> var_pushes(
                    pushes.begin() + static_cast<long>(at - var_words),
                    pushes.begin() + static_cast<long>(at));
                // Variadic arguments are pushed right to left too:
                // the first one is nearest the format argument, so
                // they consume var_pushes from the end, in order
                size_t vi = 0;
                size_t at_var = var_pushes.size();
                while (at_var > 0) {
                    Type type = Type::Int;
                    std::string name = std::format("arg{}", args.size() + 1);
                    if (vi < types.size()) {
                        type = types[vi].first;
                        name = std::format("arg{} ({})", args.size() + 1, types[vi].second);
                    }
                    size_t words = static_cast<size_t>(type_size(type, call_model)) / 2;
                    if (vi >= types.size())
                        words = 1; // untyped: one word at a time
                    if (words > at_var)
                        break;
                    Arg arg{type, name, {}, true};
                    for (size_t w = 0; w < words; ++w)
                        arg.pushes.push_back(var_pushes[at_var - words + w]);
                    at_var -= words;
                    ++vi;
                    args.push_back(std::move(arg));
                }
            }
        }

        if (!recovered) {
            append_note(call_insn, std::format("prototype: {}; arguments not recovered",
                                               prototype_text(*proto)));
            ++r.proto_unresolved;
            sites.push_back(CallSite{ci, proto, func_name, target_file, {},
                                     pushes, cleanup, call_model, false});
            continue;
        }

        ++r.proto_calls;
        if (proto->ret != Type::Void)
            append_note(call_insn, std::format("returns {}", type_name(proto->ret)));

        for (const Arg& arg : args) {
            ++r.proto_args;
            const Push& off_push = arg.pushes.back();
            std::string value_text;
            std::optional<uint64_t> labelled;

            if (is_pointer(arg.type) && off_push.known && !off_push.segment &&
                off_push.value != 0) {
                // Segment of the pointer: the segment push of a far
                // pointer, else DGROUP for data, CS for code
                std::optional<uint16_t> seg;
                bool assumed = false;
                if (arg.pushes.size() == 2) {
                    const Push& seg_push = arg.pushes[0];
                    if (seg_push.known)
                        seg = seg_push.value;
                    else if (seg_push.dgroup)
                        seg = dgroup;
                } else if (arg.type == Type::FuncPtr) {
                    seg = call.seg;
                } else {
                    seg = dgroup;
                }
                if (is_string_ptr(arg.type)) {
                    std::optional<std::pair<uint64_t, size_t>> str;
                    uint16_t str_seg = 0;
                    if (seg) {
                        str = string_at(b, r, *seg, off_push.value, true);
                        str_seg = *seg;
                    }
                    if (!str && arg.pushes.size() == 1) {
                        // DGROUP not established: a unique candidate
                        // segment where a string validates is evidence,
                        // marked as assumed
                        for (const uint16_t cand : candidates) {
                            if (const auto s = string_at(b, r, cand, off_push.value);
                                s && s->second >= 4) {
                                if (str) {
                                    str.reset();
                                    break;
                                }
                                str = s;
                                str_seg = cand;
                                assumed = true;
                            }
                        }
                    }
                    if (str) {
                        labelled = label_typed_data(b, r, str_seg, off_push.value,
                                                    arg.type, func_name, call, assumed,
                                                    true, str->second);
                        // The contents annotate the argument even when
                        // the bytes were also decoded as code and so
                        // cannot carry a data label in the dump
                        value_text = std::format(" = \"{}\"",
                                                 escape_string(b, str->first, str->second));
                        if (labelled)
                            ++r.proto_strings;
                    } else if (arg.type == Type::PtrChar && seg) {
                        // A destination buffer need not hold a string yet
                        labelled = label_typed_data(b, r, *seg, off_push.value,
                                                    arg.type, func_name, call, assumed,
                                                    false, 0);
                    }
                } else if (arg.type == Type::FuncPtr && seg) {
                    if (const auto at = b.to_file(*seg, off_push.value)) {
                        const auto label = r.labels.find(*at);
                        const bool visited = label != r.labels.end() && label->second.visited;
                        std::string seed_name = std::format(
                            "{}_{}_{:04x}_{:04x}", strip_underscores(func_name), arg.name,
                            *seg, off_push.value);
                        if (visited && label->second.name.empty())
                            label->second.name = seed_name;
                        if (!visited && !in_code(r, *at, 1))
                            seeds.push_back(Binary::SeedEntry{*seg, off_push.value,
                                                              seed_name,
                                                              std::format("call {} {}",
                                                                          func_name, arg.name)});
                        labelled = at;
                        value_text = std::format(" = {}", b.addr_str(*seg, off_push.value));
                        // The callback's own prototype, for inference
                        const std::string base = strip_underscores(func_name);
                        CallbackPreset preset;
                        preset.evidence =
                            std::format("{} {} callback", base, arg.name);
                        if ((base == "qsort" || base == "bsearch") &&
                            arg.name == "compare") {
                            preset.params = {{Type::PtrConstVoid, "a"},
                                             {Type::PtrConstVoid, "b"}};
                            preset.ret = Type::Int;
                            callbacks[*at] = preset;
                        } else if (base == "signal" && arg.name == "handler") {
                            preset.params = {{Type::Int, "sig"}};
                            preset.ret = Type::Void;
                            callbacks[*at] = preset;
                        } else if ((base == "atexit" && arg.name == "func") ||
                                   ((base == "setvect" || base == "dos_setvect") &&
                                    arg.name == "handler")) {
                            preset.ret = Type::Void;
                            callbacks[*at] = preset;
                        }
                    }
                } else if (seg) {
                    labelled = label_typed_data(b, r, *seg, off_push.value, arg.type,
                                                func_name, call, assumed, false, 0);
                }
                if (labelled && arg.type != Type::FuncPtr) {
                    if (off_push.set_at)
                        add_operand_label(r, *off_push.set_at, off_push.set_op,
                                          off_push.set_value, *labelled);
                    else
                        add_operand_label(r, code[off_push.insn].addr, 0,
                                          off_push.value, *labelled);
                }
            } else if (off_push.known && !is_pointer(arg.type) && arg.pushes.size() == 1) {
                value_text = std::format(" = {:#x}", off_push.value);
            } else if (off_push.known && arg.pushes.size() == 2 &&
                       (arg.type == Type::Long || arg.type == Type::ULong) &&
                       arg.pushes[0].known) {
                const uint32_t value = (static_cast<uint32_t>(arg.pushes[0].value) << 16) |
                                       off_push.value;
                value_text = std::format(" = {:#x}", value);
            }

            for (size_t pi = 0; pi < arg.pushes.size(); ++pi) {
                const Push& p = arg.pushes[pi];
                Analyzer::Insn& insn = r.code[code[p.insn].addr];
                const bool segment_push = arg.pushes.size() == 2 && pi == 0 &&
                                          is_pointer(arg.type);
                append_note(insn, std::format("{}: {}{}{}", arg.name, type_name(arg.type),
                                              segment_push ? " (segment)" : "",
                                              segment_push ? "" : value_text));
            }
        }
        sites.push_back(CallSite{ci, proto, func_name, target_file, args,
                                 pushes, cleanup, call_model, true});
    }

    infer_types(b, r, code, model, dgroup, sites, callbacks);

    r.data_refs = 0;
    for (const auto& [addr, label] : r.data)
        r.data_refs += label.xref.size();
    return seeds;
}

} // namespace Proto
