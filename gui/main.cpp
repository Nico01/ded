// ded-gui: Qt Widgets front end for the ded DOS disassembler.
// The analysis is the CLI's core, in-process (see session.cpp).
//
// Usage: ded-gui [--sig FILE]... [--proto FILE]... [executable]
//        ded-gui --screenshot OUT.png [--sig FILE]... executable
//        ded-gui --dump-state [--sig FILE]... executable
// The last two are headless verification hooks: they load the file,
// navigate to main, then save a screenshot / print the banner and
// counts, and exit. With QT_QPA_PLATFORM=offscreen they need no
// display.

#include <cstdio>

#include <QApplication>
#include <QPalette>
#include <QStyleFactory>

#include "mainwindow.h"

namespace {

void apply_dark_theme(QApplication& app)
{
    app.setStyle(QStyleFactory::create("Fusion"));
    QPalette palette;
    palette.setColor(QPalette::Window, QColor(0x1e, 0x22, 0x2b));
    palette.setColor(QPalette::WindowText, QColor(0xd6, 0xde, 0xeb));
    palette.setColor(QPalette::Base, QColor(0x16, 0x1a, 0x21));
    palette.setColor(QPalette::AlternateBase, QColor(0x23, 0x27, 0x33));
    palette.setColor(QPalette::Text, QColor(0xd6, 0xde, 0xeb));
    palette.setColor(QPalette::PlaceholderText, QColor(0x89, 0x9a, 0xa8));
    palette.setColor(QPalette::Button, QColor(0x2a, 0x2f, 0x3a));
    palette.setColor(QPalette::ButtonText, QColor(0xd6, 0xde, 0xeb));
    palette.setColor(QPalette::Highlight, QColor(0x3a, 0x4a, 0x6b));
    palette.setColor(QPalette::HighlightedText, Qt::white);
    palette.setColor(QPalette::ToolTipBase, QColor(0x2a, 0x2f, 0x3a));
    palette.setColor(QPalette::ToolTipText, QColor(0xd6, 0xde, 0xeb));
    app.setPalette(palette);
    app.setStyleSheet(
        "QDockWidget::title{background:#232733;padding:4px 8px;}"
        "QTabBar::tab{background:#232733;color:#d6deeb;padding:5px 14px;}"
        "QTabBar::tab:selected{background:#3a4a6b;}"
        "QToolBar{background:#232733;border:none;spacing:6px;padding:4px;}"
        "QStatusBar{background:#232733;color:#899aa8;}");
}

} // namespace

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    apply_dark_theme(app);

    QString file;
    QString screenshot;
    bool dump_state = false;
    bool graph = false;
    QStringList sig_files;
    QStringList proto_files;
    const QStringList args = app.arguments().mid(1);
    for (int i = 0; i < args.size(); ++i) {
        if (args[i] == "--sig" && i + 1 < args.size())
            sig_files << args[++i];
        else if (args[i] == "--proto" && i + 1 < args.size())
            proto_files << args[++i];
        else if (args[i] == "--screenshot" && i + 1 < args.size())
            screenshot = args[++i];
        else if (args[i] == "--graph")
            graph = true;
        else if (args[i] == "--dump-state")
            dump_state = true;
        else
            file = args[i];
    }

    MainWindow window;
    window.set_sig_files(sig_files);
    window.set_proto_files(proto_files);
    window.show();

    if (!file.isEmpty() && !window.open_file(file, dump_state || !screenshot.isEmpty())) {
        if (dump_state || !screenshot.isEmpty()) {
            std::fprintf(stderr, "ded-gui: cannot open %s\n", qPrintable(file));
            return 1;
        }
    }

    if (dump_state) {
        const Session& session = window.session();
        std::printf("banner: %s\n", qPrintable(session.banner()));
        std::printf("functions: %zu (list %zu)\n", session.function_count,
                    session.functions().size());
        std::printf("instructions: %zu\n", session.instruction_count);
        std::printf("main: %s\n", qPrintable(session.main_address));
        std::printf("current function: %s\n",
                    qPrintable(window.current_function_name()));
        std::printf("strings: %zu\n", session.strings().size());
        if (const auto main_off = session.offset_of_name("main"))
            std::printf("xrefs to main: %zu\n", session.xrefs_to(*main_off).size());
        int named = 0;
        for (const FunctionInfo& function : session.functions())
            if (!function.name.startsWith("sub_") && function.name != ".start")
                ++named;
        std::printf("named functions: %d\n", named);
        std::printf("graph blocks (main): %d\n", window.graph_blocks());
        return 0;
    }

    if (!screenshot.isEmpty()) {
        window.resize(1600, 1000);
        if (graph)
            window.show_graph();
        app.processEvents();
        const bool saved = window.grab().save(screenshot);
        std::fprintf(stderr, "ded-gui: screenshot %s %s\n", qPrintable(screenshot),
                     saved ? "saved" : "FAILED");
        return saved ? 0 : 1;
    }

    return app.exec();
}
