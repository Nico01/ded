#include "mainwindow.h"

#include <algorithm>

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QDockWidget>
#include <QDragEnterEvent>
#include <QFile>
#include <QFileDialog>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QRegularExpression>
#include <QShortcut>
#include <QStandardItemModel>
#include <QStatusBar>
#include <QTabWidget>
#include <QTextBlock>
#include <QTextEdit>
#include <QToolBar>
#include <QVBoxLayout>

#include "widgets.h"

#include "../flirt.h"
#include "../proto.h"

namespace {
constexpr uint64_t no_offset = UINT64_MAX;

// segment:offset, each part hex with an optional 0x
const QRegularExpression& seg_off_pattern()
{
    static const QRegularExpression pattern(
        R"(^(?:0x)?([0-9a-fA-F]{1,4}):(?:0x)?([0-9a-fA-F]{1,4})$)");
    return pattern;
}
} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    setWindowTitle("ded — DOS disassembler");
    resize(1500, 950);
    setAcceptDrops(true);
    build_ui();
}

void MainWindow::build_ui()
{
    // Banner across the top
    banner_ = new QLabel("Open a DOS executable (Ctrl+O), or drop it here");
    banner_->setStyleSheet(
        "background:#232733;color:#d6deeb;padding:7px 10px;font-weight:bold;");
    auto *central = new QWidget;
    auto *layout = new QVBoxLayout(central);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addWidget(banner_);

    listing_ = new ListingEdit;
    graph_ = new CfgView;
    centre_ = new QTabWidget;
    centre_->addTab(listing_, "Listing");
    centre_->addTab(graph_, "Graph");
    layout->addWidget(centre_);

    // Find bar, hidden until Ctrl+F
    find_bar_ = new QWidget;
    auto *find_layout = new QHBoxLayout(find_bar_);
    find_layout->setContentsMargins(6, 3, 6, 3);
    find_edit_ = new QLineEdit;
    find_edit_->setPlaceholderText("Find in listing…");
    find_layout->addWidget(new QLabel("Find:"));
    find_layout->addWidget(find_edit_);
    find_bar_->hide();
    layout->addWidget(find_bar_);
    setCentralWidget(central);

    // Left: searchable function list
    auto *left = new QWidget;
    auto *left_layout = new QVBoxLayout(left);
    left_layout->setContentsMargins(4, 4, 4, 4);
    function_search_ = new QLineEdit;
    function_search_->setPlaceholderText("Filter functions…");
    function_search_->setClearButtonEnabled(true);
    functions_ = new QListWidget;
    left_layout->addWidget(function_search_);
    left_layout->addWidget(functions_);
    auto *functions_dock = new QDockWidget("Functions", this);
    functions_dock->setWidget(left);
    addDockWidget(Qt::LeftDockWidgetArea, functions_dock);

    // Right: xrefs, strings, header/statistics
    xrefs_ = new QListWidget;
    strings_ = new QListWidget;
    header_ = new QTextEdit;
    header_->setReadOnly(true);
    QFont mono("monospace");
    mono.setStyleHint(QFont::Monospace);
    mono.setPointSize(9);
    header_->setFont(mono);
    auto *right_tabs = new QTabWidget;
    right_tabs->addTab(xrefs_, "Xrefs");
    right_tabs->addTab(strings_, "Strings");
    right_tabs->addTab(header_, "Header");
    auto *right_dock = new QDockWidget("References", this);
    right_dock->setWidget(right_tabs);
    addDockWidget(Qt::RightDockWidgetArea, right_dock);

    // Bottom: hex dump
    hex_ = new HexView;
    auto *hex_dock = new QDockWidget("Hex", this);
    hex_dock->setWidget(hex_);
    addDockWidget(Qt::BottomDockWidgetArea, hex_dock);
    resizeDocks({functions_dock, right_dock}, {300, 340}, Qt::Horizontal);
    resizeDocks({hex_dock}, {170}, Qt::Vertical);

    // Toolbar and menus
    QToolBar *toolbar = addToolBar("Main");
    toolbar->setMovable(false);
    QAction *open = toolbar->addAction("Open…");
    open->setShortcut(QKeySequence::Open);
    back_action_ = toolbar->addAction("← Back");
    back_action_->setShortcut(QKeySequence(Qt::ALT | Qt::Key_Left));
    // Esc also goes back, but only while the listing has focus: in
    // the find bar and the function filter it closes/clears those
    // instead (their own widget shortcuts below).
    auto *listing_escape = new QShortcut(QKeySequence(Qt::Key_Escape), listing_);
    listing_escape->setContext(Qt::WidgetShortcut);
    connect(listing_escape, &QShortcut::activated, this, &MainWindow::go_back);
    forward_action_ = toolbar->addAction("Forward →");
    forward_action_->setShortcut(QKeySequence(Qt::ALT | Qt::Key_Right));
    QAction *go_to = toolbar->addAction("Go to…");
    go_to->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_G));
    QAction *find = toolbar->addAction("Find");
    find->setShortcut(QKeySequence::Find);
    toolbar->addSeparator();
    toolbar->addWidget(new QLabel(" Syntax: "));
    syntax_ = new QComboBox;
    syntax_->addItems({"intel", "masm", "att"});
    toolbar->addWidget(syntax_);
    toolbar->addWidget(new QLabel(" Disasm: "));
    disasm_ = new QComboBox;
    disasm_->addItems({"capstone", "zydis"});
    if (!Disasm::zydis_available()) {
        // Still listed, so the choice is discoverable, but not
        // selectable in a build without the library.
        auto *model = qobject_cast<QStandardItemModel *>(disasm_->model());
        if (model && model->item(1))
            model->item(1)->setEnabled(false);
        disasm_->setToolTip("Zydis support is not compiled in "
                            "(CMake -DDED_ZYDIS=ON)");
    }
    toolbar->addWidget(disasm_);
    recursive_ = new QCheckBox("Recursive");
    recursive_->setChecked(true);
    toolbar->addWidget(recursive_);
    no_unpack_ = new QCheckBox("No unpack");
    toolbar->addWidget(no_unpack_);
    toolbar->addSeparator();
    QAction *sig = toolbar->addAction("Signatures…");
    QAction *proto = toolbar->addAction("Prototypes…");
    QAction *export_listing = toolbar->addAction("Export listing…");

    QMenu *file_menu = menuBar()->addMenu("&File");
    file_menu->addAction(open);
    file_menu->addAction(export_listing);
    file_menu->addSeparator();
    QAction *clear_databases = file_menu->addAction("Clear signature/prototype files");
    file_menu->addAction("Quit", QKeySequence::Quit, this, &QWidget::close);
    QMenu *view_menu = menuBar()->addMenu("&View");
    view_menu->addAction(functions_dock->toggleViewAction());
    view_menu->addAction(right_dock->toggleViewAction());
    view_menu->addAction(hex_dock->toggleViewAction());

    connect(open, &QAction::triggered, this, [this] {
        const QString path = QFileDialog::getOpenFileName(
            this, "Open executable", QString(),
            "Executables (*.exe *.EXE *.com *.COM *.dll *.DLL *.obj *.OBJ *.lib *.LIB);;"
            "All files (*)");
        if (!path.isEmpty())
            open_file(path);
    });
    connect(back_action_, &QAction::triggered, this, &MainWindow::go_back);
    connect(forward_action_, &QAction::triggered, this, &MainWindow::go_forward);
    connect(go_to, &QAction::triggered, this, [this] {
        bool ok = false;
        const QString text = QInputDialog::getText(
            this, "Go to", "Label name, segment:offset, or 0x file offset (1234h works too):",
            QLineEdit::Normal, QString(), &ok);
        if (!ok || text.trimmed().isEmpty() || !session_.loaded())
            return;
        const QString wanted = text.trimmed();
        if (const auto off = session_.offset_of_name(wanted)) {
            if (navigate_to_offset(*off) && session_.count_name(wanted) > 1)
                statusBar()->showMessage(
                    QString("%1 labels are named %2; showing the first")
                        .arg(session_.count_name(wanted))
                        .arg(wanted),
                    4000);
            return;
        }
        if (wanted == ".start") {
            navigate_to_offset(session_.binary().entry);
            return;
        }
        if (wanted == "main" && !session_.main_address.isEmpty()) {
            if (const auto match = seg_off_pattern().match(session_.main_address);
                match.hasMatch())
                if (const auto off = session_.binary().to_file(
                        match.captured(1).toUShort(nullptr, 16),
                        match.captured(2).toUShort(nullptr, 16))) {
                    navigate_to_offset(*off);
                    return;
                }
        }
        if (const auto match = seg_off_pattern().match(wanted); match.hasMatch()) {
            const auto off = session_.binary().to_file(
                match.captured(1).toUShort(nullptr, 16),
                match.captured(2).toUShort(nullptr, 16));
            if (off && navigate_to_offset(*off))
                return;
        }
        bool number_ok = false;
        QString number = wanted;
        int base = 0;
        if (number.endsWith('h') || number.endsWith('H')) {
            number.chop(1);
            base = 16;
        }
        const qulonglong off = number.toULongLong(&number_ok, base);
        if (number_ok && off < session_.binary().fsize()) {
            if (navigate_to_offset(off) && off < session_.binary().image)
                statusBar()->showMessage(
                    "That offset is in the file header; showing the entry point",
                    4000);
            return;
        }
        statusBar()->showMessage(QString("Not found: %1").arg(wanted), 4000);
    });
    connect(find, &QAction::triggered, this, [this] {
        find_bar_->show();
        find_edit_->setFocus();
        find_edit_->selectAll();
    });
    connect(find_edit_, &QLineEdit::returnPressed, this, [this] {
        if (find_edit_->text().isEmpty())
            return;
        const QTextCursor saved = listing_->textCursor();
        if (!listing_->find(find_edit_->text())) {
            QTextCursor cursor = listing_->textCursor();
            cursor.movePosition(QTextCursor::Start);
            listing_->setTextCursor(cursor);
            if (!listing_->find(find_edit_->text())) {
                listing_->setTextCursor(saved); // keep the reader's place
                statusBar()->showMessage("Not found", 3000);
            }
        }
    });
    auto *find_escape = new QShortcut(QKeySequence(Qt::Key_Escape), find_edit_);
    find_escape->setContext(Qt::WidgetShortcut);
    connect(find_escape, &QShortcut::activated, this, [this] {
        find_bar_->hide();
        listing_->setFocus();
    });
    connect(syntax_, &QComboBox::currentTextChanged, this, [this](const QString& syntax) {
        if (!session_.loaded())
            return;
        // Keep the reader's place: the cursor line's offset when it
        // has one, else the current history point.
        uint64_t at = history_.empty() ? no_offset : history_[history_at_];
        const int line = listing_->textCursor().blockNumber();
        if (line >= 0 && line < static_cast<int>(line_offset_.size()) &&
            line_offset_[line] != no_offset)
            at = line_offset_[line];
        try {
            session_.set_syntax(syntax);
        } catch (const std::exception& e) {
            // The old listing is still on screen; put the controls
            // back to describing it instead of taking the window down
            options_ = session_.options();
            sync_controls();
            QMessageBox::critical(this, "Syntax", e.what());
            return;
        }
        options_.syntax = syntax;
        // Map before text: setPlainText moves the cursor, and the
        // cursor handler must read the new listing's map, not the
        // previous one's
        build_line_map();
        listing_->setPlainText(session_.listing());
        if (at != no_offset)
            navigate_to_offset(at, false);
    });
    connect(disasm_, &QComboBox::currentTextChanged, this,
            [this](const QString& disasm) {
                options_.disasm = disasm;
                reload(); // the backend decodes everything: re-analyse
            });
    connect(recursive_, &QCheckBox::toggled, this, [this](bool on) {
        options_.recursive = on;
        reload();
    });
    connect(no_unpack_, &QCheckBox::toggled, this, [this](bool on) {
        options_.no_unpack = on;
        reload();
    });
    connect(sig, &QAction::triggered, this, [this] {
        const QStringList files = QFileDialog::getOpenFileNames(
            this, "Signature databases (ded-siggen output)", QString(),
            "Signature databases (*.sig);;All files (*)");
        // Validate before remembering the files: a malformed database
        // must be reported now, not poison every later open.
        for (const QString& file : files) {
            try {
                Flirt::Database db;
                Flirt::load_database(file.toStdString(), db);
            } catch (const std::exception& e) {
                QMessageBox::critical(this, "Signature database", e.what());
                return;
            }
        }
        if (!files.isEmpty()) {
            options_.sig_files += files;
            options_.recursive = true; // recognition needs the analysis
            sync_controls();
            reload();
        }
    });
    connect(proto, &QAction::triggered, this, [this] {
        const QStringList files = QFileDialog::getOpenFileNames(
            this, "Prototype files", QString(), "Prototype files (*.proto *.txt);;"
                                                 "All files (*)");
        for (const QString& file : files) {
            try {
                Proto::Table table;
                Proto::load_prototypes(file.toStdString(), table);
            } catch (const std::exception& e) {
                QMessageBox::critical(this, "Prototype file", e.what());
                return;
            }
        }
        if (!files.isEmpty()) {
            options_.proto_files += files;
            options_.recursive = true; // annotation needs the analysis
            sync_controls();
            reload();
        }
    });
    connect(clear_databases, &QAction::triggered, this, [this] {
        options_.sig_files.clear();
        options_.proto_files.clear();
        reload();
    });
    connect(export_listing, &QAction::triggered, this, [this] {
        if (!session_.loaded())
            return;
        const QString path = QFileDialog::getSaveFileName(
            this, "Export listing", current_path_ + ".txt", "Text (*.txt)");
        if (path.isEmpty())
            return;
        QFile file(path);
        const std::string& bytes = session_.listing_bytes();
        if (file.open(QIODevice::WriteOnly) &&
            file.write(bytes.data(), static_cast<qint64>(bytes.size())) ==
                static_cast<qint64>(bytes.size()) &&
            file.flush()) {
            statusBar()->showMessage(QString("Listing written to %1").arg(path), 4000);
        } else {
            QMessageBox::warning(this, "Export listing",
                                 QString("Cannot write %1").arg(path));
        }
    });

    auto *search_escape = new QShortcut(QKeySequence(Qt::Key_Escape), function_search_);
    search_escape->setContext(Qt::WidgetShortcut);
    connect(search_escape, &QShortcut::activated, this, [this] {
        function_search_->clear();
        listing_->setFocus();
    });
    connect(function_search_, &QLineEdit::textChanged, this,
            [this](const QString& filter) {
                for (int i = 0; i < functions_->count(); ++i) {
                    QListWidgetItem *item = functions_->item(i);
                    item->setHidden(!item->text().contains(filter, Qt::CaseInsensitive));
                }
            });
    const auto item_clicked = [this](QListWidgetItem *item) {
        // Placeholder items ("(no references)") carry no offset:
        // clicking one must not navigate to offset 0.
        if (item->data(Qt::UserRole).isValid())
            navigate_to_offset(item->data(Qt::UserRole).toULongLong());
    };
    connect(functions_, &QListWidget::itemClicked, this, item_clicked);
    connect(xrefs_, &QListWidget::itemClicked, this, item_clicked);
    connect(strings_, &QListWidget::itemClicked, this, item_clicked);
    listing_->set_label_resolver([this](const QString& name, int line) {
        return resolve_label(name, line).has_value();
    });
    connect(listing_, &ListingEdit::labelActivated, this,
            [this](const QString& name, int line) {
                if (const auto off = resolve_label(name, line))
                    navigate_to_offset(*off);
            });
    connect(listing_, &QPlainTextEdit::cursorPositionChanged, this,
            &MainWindow::on_cursor_moved);

    // User annotations: context menu and shortcuts on the listing
    // and the function list (Ghidra-style rename / mark code/data).
    // Plain C/D are widget shortcuts, so typing in the search and
    // find boxes is unaffected.
    const auto annot_menu = [this](QWidget *widget, const QPoint& pos) {
        if (!session_.loaded() || !current_offset())
            return;
        QMenu menu(this);
        menu.addAction("Rename…\tF2", this, &MainWindow::annot_rename);
        menu.addAction("Mark as code\tC", this, &MainWindow::annot_mark_code);
        menu.addAction("Mark as data…\tD", this, &MainWindow::annot_mark_data);
        menu.addAction("Add comment…\t;", this, &MainWindow::annot_comment);
        menu.exec(widget->mapToGlobal(pos));
    };
    for (QWidget *widget : {static_cast<QWidget *>(listing_),
                            static_cast<QWidget *>(functions_)}) {
        widget->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(widget, &QWidget::customContextMenuRequested, this,
                [annot_menu, widget](const QPoint& pos) { annot_menu(widget, pos); });
        const auto shortcut = [this, widget](Qt::Key key, auto slot) {
            auto *sc = new QShortcut(QKeySequence(key), widget);
            sc->setContext(Qt::WidgetShortcut);
            connect(sc, &QShortcut::activated, this, slot);
        };
        shortcut(Qt::Key_F2, &MainWindow::annot_rename);
        shortcut(Qt::Key_C, &MainWindow::annot_mark_code);
        shortcut(Qt::Key_D, &MainWindow::annot_mark_data);
        shortcut(Qt::Key_Semicolon, &MainWindow::annot_comment);
    }
    connect(graph_, &CfgView::blockActivated, this, [this](uint64_t off) {
        centre_->setCurrentWidget(listing_);
        navigate_to_offset(off);
    });
    connect(centre_, &QTabWidget::currentChanged, this, [this](int index) {
        if (centre_->widget(index) == graph_ && !history_.empty())
            update_graph(history_[history_at_]);
    });
    back_action_->setEnabled(false);
    forward_action_->setEnabled(false);
}

bool MainWindow::open_file(const QString& path, bool quiet)
{
    QString error;
    const GuiOptions before = options_;
    options_.syntax = syntax_->currentText();
    options_.disasm = disasm_->currentText();
    if (!session_.load(path, options_, error)) {
        // The previous session is still on screen, so the controls
        // must go back to describing it: a failed reload (a toggled
        // box, a malformed database) must not leave the options
        // pointing at a state nothing is showing, or every later
        // open would fail the same way.
        options_ = session_.loaded() ? session_.options() : before;
        if (!session_.loaded())
            drop_invalid_databases();
        sync_controls();
        if (!quiet)
            QMessageBox::critical(this, "Cannot open file",
                                  QString("%1\n\n%2").arg(path, error));
        else
            statusBar()->showMessage(error, 6000);
        return false;
    }
    options_ = session_.options(); // sig/proto may have forced recursive
    sync_controls();
    if (!session_.annotation_warnings().empty())
        statusBar()->showMessage(
            QString("Annotation warning: %1")
                .arg(session_.annotation_warnings().front()),
            10000);
    current_path_ = path;
    setWindowTitle(QString("ded — %1").arg(path));
    refresh_panels();
    go_to_main();
    return true;
}

void MainWindow::sync_controls()
{
    const QSignalBlocker block_recursive(recursive_);
    const QSignalBlocker block_unpack(no_unpack_);
    const QSignalBlocker block_syntax(syntax_);
    const QSignalBlocker block_disasm(disasm_);
    recursive_->setChecked(options_.recursive);
    no_unpack_->setChecked(options_.no_unpack);
    syntax_->setCurrentText(options_.syntax);
    disasm_->setCurrentText(options_.disasm);
}

void MainWindow::drop_invalid_databases()
{
    QStringList sig_files;
    for (const QString& file : options_.sig_files) {
        try {
            Flirt::Database db;
            Flirt::load_database(file.toStdString(), db);
            sig_files << file;
        } catch (const std::exception&) {
        }
    }
    options_.sig_files = sig_files;
    QStringList proto_files;
    for (const QString& file : options_.proto_files) {
        try {
            Proto::Table table;
            Proto::load_prototypes(file.toStdString(), table);
            proto_files << file;
        } catch (const std::exception&) {
        }
    }
    options_.proto_files = proto_files;
    QStringList annot_files;
    for (const QString& file : options_.annot_files) {
        try {
            Annot::Set set;
            Annot::load_file(file.toStdString(), set);
            annot_files << file;
        } catch (const std::exception&) {
        }
    }
    options_.annot_files = annot_files;
}

std::optional<uint64_t> MainWindow::resolve_label(const QString& name, int line) const
{
    if (!session_.loaded() || name.isEmpty())
        return std::nullopt;
    if (line >= 0 && line < static_cast<int>(line_offset_.size()) &&
        line_offset_[line] != no_offset) {
        const uint64_t at = line_offset_[line];
        if (session_.name_at(at) == name)
            return at; // the definition itself
        if (const auto target = session_.target_at_insn(at, name))
            return target; // duplicate names, told apart in context
    }
    if (const auto off = session_.offset_of_name(name))
        return off;
    if (name == ".start")
        return session_.binary().entry;
    if (name == "main" && !session_.main_address.isEmpty())
        if (const auto match = seg_off_pattern().match(session_.main_address);
            match.hasMatch())
            return session_.binary().to_file(
                match.captured(1).toUShort(nullptr, 16),
                match.captured(2).toUShort(nullptr, 16));
    if (const auto match = seg_off_pattern().match(name); match.hasMatch())
        return session_.binary().to_file(
            match.captured(1).toUShort(nullptr, 16),
            match.captured(2).toUShort(nullptr, 16));
    return std::nullopt;
}

void MainWindow::set_sig_files(const QStringList& files) { options_.sig_files = files; }
void MainWindow::set_proto_files(const QStringList& files) { options_.proto_files = files; }
void MainWindow::set_annot_files(const QStringList& files)
{
    options_.annot_files = files;
}

std::optional<uint64_t> MainWindow::current_offset() const
{
    if (!session_.loaded())
        return std::nullopt;
    // The function list selection wins when it has focus; otherwise
    // the listing cursor line.
    if (functions_->hasFocus())
        if (QListWidgetItem *item = functions_->currentItem();
            item && item->data(Qt::UserRole).isValid())
            return item->data(Qt::UserRole).toULongLong();
    const int line = listing_->textCursor().blockNumber();
    if (line >= 0 && line < static_cast<int>(line_offset_.size()) &&
        line_offset_[line] != no_offset)
        return line_offset_[line];
    if (QListWidgetItem *item = functions_->currentItem();
        item && item->data(Qt::UserRole).isValid())
        return item->data(Qt::UserRole).toULongLong();
    return std::nullopt;
}

bool MainWindow::annot_apply(Annot::Entry entry)
{
    QString error;
    if (!session_.add_annotation(std::move(entry), error)) {
        QMessageBox::warning(this, "User annotation", error);
        return false;
    }
    reload(); // re-analyse with the sidecar, keeping the reader's place
    return true;
}

void MainWindow::annot_rename()
{
    const auto off = current_offset();
    if (!off)
        return;
    const QString address = session_.address_text(*off);
    bool ok = false;
    const QString name = QInputDialog::getText(
        this, "Rename", QString("Name for %1 (empty clears the rename):").arg(address),
        QLineEdit::Normal, session_.name_at(*off), &ok);
    if (!ok)
        return;
    try {
        Annot::Entry entry = Annot::parse_entry(
            Annot::Kind::Name, address.toStdString(),
            name.trimmed().isEmpty() ? std::string{"placeholder"}
                                     : name.trimmed().toStdString(),
            1, "rename");
        if (name.trimmed().isEmpty())
            entry.text.clear(); // clear the rename at this address
        annot_apply(std::move(entry));
    } catch (const std::exception& e) {
        QMessageBox::warning(this, "Rename", e.what());
    }
}

void MainWindow::annot_mark_code()
{
    const auto off = current_offset();
    if (!off)
        return;
    try {
        annot_apply(Annot::parse_entry(Annot::Kind::Code,
                                       session_.address_text(*off).toStdString(),
                                       {}, 1, "mark code"));
    } catch (const std::exception& e) {
        QMessageBox::warning(this, "Mark as code", e.what());
    }
}

void MainWindow::annot_mark_data()
{
    const auto off = current_offset();
    if (!off)
        return;
    // Default length: the whole function when on one, else the
    // instruction, else a hex row
    uint32_t length = 16;
    if (const Analyzer::Result *result = session_.result()) {
        if (const auto function = function_at(*off);
            function && *function == *off)
            length = static_cast<uint32_t>(function_end(*off) - *off);
        else if (const auto it = result->code.find(*off); it != result->code.end())
            length = it->second.size;
    }
    bool ok = false;
    const int wanted = QInputDialog::getInt(
        this, "Mark as data",
        QString("Bytes at %1 to force as data:").arg(session_.address_text(*off)),
        static_cast<int>(length), 1, 1 << 24, 1, &ok);
    if (!ok)
        return;
    try {
        annot_apply(Annot::parse_entry(Annot::Kind::Data,
                                       session_.address_text(*off).toStdString(),
                                       {}, static_cast<uint32_t>(wanted),
                                       "mark data"));
    } catch (const std::exception& e) {
        QMessageBox::warning(this, "Mark as data", e.what());
    }
}

void MainWindow::annot_comment()
{
    const auto off = current_offset();
    if (!off)
        return;
    bool ok = false;
    const QString text = QInputDialog::getText(
        this, "Comment",
        QString("Comment at %1 (empty clears it):").arg(session_.address_text(*off)),
        QLineEdit::Normal, QString(), &ok);
    if (!ok)
        return;
    try {
        Annot::Entry entry = Annot::parse_entry(
            Annot::Kind::Comment, session_.address_text(*off).toStdString(),
            text.trimmed().isEmpty() ? std::string{"placeholder"}
                                     : text.trimmed().toStdString(),
            1, "comment");
        if (text.trimmed().isEmpty())
            entry.text.clear();
        annot_apply(std::move(entry));
    } catch (const std::exception& e) {
        QMessageBox::warning(this, "Comment", e.what());
    }
}

bool MainWindow::apply_annot_op(const QString& op, QString& error)
{
    // "rename <address> <name>" / "code <address>" /
    // "data <address> [length]" / "comment <address> <text>"
    const QStringList parts = op.split(' ', Qt::SkipEmptyParts);
    if (parts.size() < 2) {
        error = "bad annotation operation: " + op;
        return false;
    }
    try {
        Annot::Entry entry;
        if (parts[0] == "rename" && parts.size() == 3)
            entry = Annot::parse_entry(Annot::Kind::Name,
                                       parts[1].toStdString(),
                                       parts[2].toStdString(), 1, "annot-op");
        else if (parts[0] == "code" && parts.size() == 2)
            entry = Annot::parse_entry(Annot::Kind::Code,
                                       parts[1].toStdString(), {}, 1, "annot-op");
        else if (parts[0] == "data" && (parts.size() == 2 || parts.size() == 3))
            entry = Annot::parse_entry(
                Annot::Kind::Data, parts[1].toStdString(), {},
                parts.size() == 3 ? parts[2].toUInt() : 1, "annot-op");
        else if (parts[0] == "comment" && parts.size() >= 3)
            entry = Annot::parse_entry(
                Annot::Kind::Comment, parts[1].toStdString(),
                op.section(' ', 2).toStdString(), 1, "annot-op");
        else {
            error = "bad annotation operation: " + op;
            return false;
        }
        if (!session_.add_annotation(std::move(entry), error))
            return false;
        reload();
        return true;
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
}

void MainWindow::reload()
{
    if (current_path_.isEmpty())
        return;
    // Re-analysis (a toggle, a database) keeps the reader's place
    // when the image is the same one; unpacking changes what an
    // offset means, so then it does not.
    uint64_t at = history_.empty() ? no_offset : history_[history_at_];
    const int line = listing_->textCursor().blockNumber();
    if (line >= 0 && line < static_cast<int>(line_offset_.size()) &&
        line_offset_[line] != no_offset)
        at = line_offset_[line];
    const QString packed = session_.loaded()
                               ? QString::fromStdString(session_.binary().packed)
                               : QString();
    const size_t image_size = session_.loaded() ? session_.binary().fsize() : 0;
    if (!open_file(current_path_))
        return;
    if (at != no_offset && at < session_.binary().fsize() &&
        session_.binary().fsize() == image_size &&
        QString::fromStdString(session_.binary().packed) == packed)
        navigate_to_offset(at);
}

void MainWindow::go_to_main()
{
    if (const auto off = session_.offset_of_name("main")) {
        navigate_to_offset(*off);
        return;
    }
    if (!session_.main_address.isEmpty())
        // main renamed by a user annotation: go by address
        if (const auto match = seg_off_pattern().match(session_.main_address);
            match.hasMatch())
            if (const auto off = session_.binary().to_file(
                    match.captured(1).toUShort(nullptr, 16),
                    match.captured(2).toUShort(nullptr, 16))) {
                navigate_to_offset(*off);
                return;
            }
    if (session_.loaded())
        navigate_to_offset(session_.binary().entry);
}

void MainWindow::show_graph()
{
    centre_->setCurrentWidget(graph_);
    if (!history_.empty())
        update_graph(history_[history_at_]);
}

int MainWindow::graph_blocks()
{
    show_graph();
    return graph_->block_count();
}

QString MainWindow::current_function_name() const
{
    if (history_.empty())
        return {};
    const auto function = function_at(history_[history_at_]);
    return function ? session_.name_at(*function) : QString{};
}

void MainWindow::refresh_panels()
{
    banner_->setText(session_.banner());
    build_line_map(); // before the text: see the syntax handler
    listing_->setPlainText(session_.listing());

    function_list_ = session_.functions();
    functions_->clear();
    for (const FunctionInfo& function : function_list_) {
        auto *item = new QListWidgetItem(
            QString("%1  %2%3")
                .arg(function.address, function.name,
                     function.user_code ? "  [user code]" : ""),
            functions_);
        item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(function.file_off));
        if (!function.detail.isEmpty())
            item->setToolTip(function.detail);
        if (function.library)
            item->setForeground(QColor(0xc3, 0xe8, 0x8d));
        if (function.user_code || function.renamed)
            item->setForeground(QColor(0xff, 0xcb, 0x6b));
    }
    function_search_->clear();

    strings_->clear();
    for (const StringInfo& string : session_.strings()) {
        auto *item = new QListWidgetItem(
            QString("%1  \"%2\"").arg(string.address, string.text), strings_);
        item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(string.file_off));
    }

    header_->setPlainText(session_.header() + session_.stats());

    std::map<uint64_t, QString> labels;
    if (const Analyzer::Result *result = session_.result())
        for (const auto& [off, label] : result->data)
            labels[off] = session_.name_at(off);
    hex_->set_image(session_.binary().data, labels);

    history_.clear();
    history_at_ = 0;
    graph_function_ = no_offset;
    graph_->clear_graph();
    back_action_->setEnabled(false);
    forward_action_->setEnabled(false);
}

void MainWindow::build_line_map()
{
    line_offset_.clear();
    offset_line_.clear();
    label_line_.clear();
    if (!session_.loaded())
        return;
    // The printer recorded one LineInfo per listing line as it
    // printed (lineinfo.h): a definition line maps to the location
    // it defines, an instruction or hexdump line to its file
    // offset, commentary to nothing. No parsing the listing back,
    // so duplicate names, library/export/public names and .COM
    // names each land on their own line by construction.
    const std::vector<LineInfo>& lines = session_.listing_lines();
    line_offset_.assign(lines.size(), no_offset);
    for (int i = 0; i < static_cast<int>(lines.size()); ++i) {
        if (!lines[i].offset)
            continue;
        line_offset_[i] = *lines[i].offset;
        // Definitions are kept apart from instruction/data lines:
        // navigation prefers the definition, and the nearest-line
        // fallback searches instruction/data lines only, as it
        // always has. First line at an offset wins in both maps.
        if (lines[i].kind == LineInfo::Definition)
            label_line_.emplace(*lines[i].offset, i);
        else
            offset_line_.emplace(*lines[i].offset, i);
    }
}

bool MainWindow::navigate_to_offset(uint64_t file_off, bool record)
{
    if (!session_.loaded() || offset_line_.empty())
        return false;
    int line = -1;
    if (const auto it = label_line_.find(file_off); it != label_line_.end())
        line = it->second;
    else if (const auto it = offset_line_.find(file_off); it != offset_line_.end())
        line = it->second;
    else {
        // Nearest line at or after the offset (data between
        // instructions), else the last line before it: an offset in
        // the trailing data, past the last line's start, still has
        // somewhere to land instead of silently doing nothing.
        const auto after = offset_line_.lower_bound(file_off);
        if (after != offset_line_.end())
            line = after->second;
        else
            line = offset_line_.rbegin()->second;
    }
    if (record) {
        history_.resize(history_at_ + (history_.empty() ? 0 : 1));
        if (history_.empty() || history_.back() != file_off)
            history_.push_back(file_off);
        history_at_ = history_.size() - 1;
    }
    back_action_->setEnabled(history_at_ > 0);
    forward_action_->setEnabled(history_at_ + 1 < history_.size());
    navigate_to_line(line);
    update_xrefs(file_off);
    uint64_t size = 1;
    if (const Analyzer::Result *result = session_.result())
        if (const auto it = result->code.find(file_off); it != result->code.end())
            size = it->second.size;
    hex_->show_offset(file_off, size);
    if (centre_->currentWidget() == graph_)
        update_graph(file_off);
    return true;
}

void MainWindow::navigate_to_line(int line)
{
    navigating_ = true;
    QTextCursor cursor(listing_->document()->findBlockByNumber(line));
    listing_->setTextCursor(cursor);
    listing_->centerCursor();
    // Highlight the current line
    QTextEdit::ExtraSelection selection;
    selection.cursor = cursor;
    selection.format.setBackground(QColor(0x2e, 0x3a, 0x52));
    selection.format.setProperty(QTextFormat::FullWidthSelection, true);
    listing_->setExtraSelections({selection});
    navigating_ = false;
}

void MainWindow::go_back()
{
    if (history_at_ > 0 && navigate_to_offset(history_[history_at_ - 1], false)) {
        --history_at_;
        back_action_->setEnabled(history_at_ > 0);
        forward_action_->setEnabled(history_at_ + 1 < history_.size());
    }
}

void MainWindow::go_forward()
{
    if (history_at_ + 1 < history_.size() &&
        navigate_to_offset(history_[history_at_ + 1], false)) {
        ++history_at_;
        back_action_->setEnabled(history_at_ > 0);
        forward_action_->setEnabled(history_at_ + 1 < history_.size());
    }
}

void MainWindow::on_cursor_moved()
{
    if (navigating_ || !session_.loaded())
        return;
    const int line = listing_->textCursor().blockNumber();
    if (line < 0 || line >= static_cast<int>(line_offset_.size()))
        return;
    const uint64_t off = line_offset_[line];
    if (off == no_offset)
        return;
    update_xrefs(off);
    uint64_t size = 1;
    if (const Analyzer::Result *result = session_.result())
        if (const auto it = result->code.find(off); it != result->code.end())
            size = it->second.size;
    hex_->show_offset(off, size);
    const QString name = session_.name_at(off);
    statusBar()->showMessage(
        name.isEmpty() ? QString("offset 0x%1").arg(off, 0, 16)
                       : QString("%1  (offset 0x%2)").arg(name).arg(off, 0, 16));
}

void MainWindow::update_xrefs(uint64_t file_off)
{
    xrefs_->clear();
    const QString name = session_.name_at(file_off);
    const std::vector<XrefInfo> xrefs = session_.xrefs_to(file_off);
    if (xrefs.empty()) {
        xrefs_->addItem(name.isEmpty() ? "(no references)"
                                       : QString("%1: no references").arg(name));
        return;
    }
    for (const XrefInfo& xref : xrefs) {
        auto *item = new QListWidgetItem(
            QString("%1  %2").arg(xref.from, xref.what), xrefs_);
        item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(xref.file_off));
    }
}

std::optional<uint64_t> MainWindow::function_at(uint64_t file_off) const
{
    std::optional<uint64_t> found;
    for (const FunctionInfo& function : function_list_) {
        if (function.file_off <= file_off)
            found = function.file_off;
        else
            break;
    }
    return found;
}

uint64_t MainWindow::function_end(uint64_t function_off) const
{
    for (const FunctionInfo& function : function_list_)
        if (function.file_off > function_off)
            return function.file_off;
    return session_.binary().fsize();
}

void MainWindow::update_graph(uint64_t file_off)
{
    const auto function = function_at(file_off);
    if (!function) {
        graph_->clear_graph(); // never show the previous file's graph
        graph_function_ = no_offset;
        return;
    }
    if (*function == graph_function_)
        return;
    graph_function_ = *function;
    const int blocks = graph_->build(session_, *function, function_end(*function));
    statusBar()->showMessage(
        QString("Graph: %1, %2 blocks").arg(session_.name_at(*function)).arg(blocks),
        4000);
}

void MainWindow::dragEnterEvent(QDragEnterEvent *event)
{
    if (event->mimeData()->hasUrls())
        event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent *event)
{
    const QList<QUrl> urls = event->mimeData()->urls();
    if (!urls.isEmpty() && !urls.first().toLocalFile().isEmpty())
        open_file(urls.first().toLocalFile());
    else
        statusBar()->showMessage("Drop a local file", 3000);
}
