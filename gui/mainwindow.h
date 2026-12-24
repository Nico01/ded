#pragma once

#include <cstdint>
#include <optional>
#include <map>
#include <vector>

#include <QMainWindow>

#include "session.h"

class QAction;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QTabWidget;
class QTextEdit;
class ListingEdit;
class HexView;
class CfgView;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

    // Load a file (also used for the command-line argument and the
    // screenshot/dump-state modes). Returns false on error, after
    // showing the core's message unless `quiet`.
    bool open_file(const QString& path, bool quiet = false);
    void set_sig_files(const QStringList& files);
    void set_proto_files(const QStringList& files);
    void set_annot_files(const QStringList& files);
    // Apply one annotation operation, as the context menu does:
    // "rename <address> <name>", "code <address>",
    // "data <address> [length]", "comment <address> <text>".
    // Saves the sidecar and re-analyses. Test hook and menu share it.
    bool apply_annot_op(const QString& op, QString& error);
    void go_to_main();
    void show_graph(); // switch to the Graph tab (screenshot hook)
    [[nodiscard]] int graph_blocks();
    [[nodiscard]] const Session& session() const { return session_; }
    [[nodiscard]] QString current_function_name() const;

protected:
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;

private:
    void build_ui();
    void reload();
    void refresh_panels();
    void build_line_map();
    // False when there is nowhere to go (nothing loaded, no lines);
    // an offset between lines lands on the nearest line at or after
    // it, or the last line before it at the end of the image.
    bool navigate_to_offset(uint64_t file_off, bool record = true);
    // Resolve a clicked word in the context of its listing line:
    // the definition on that line, the labelled target of the
    // instruction on that line (which tells duplicate names apart),
    // a label name, or a segment:offset address.
    [[nodiscard]] std::optional<uint64_t> resolve_label(const QString& name,
                                                        int line) const;
    void sync_controls();
    void drop_invalid_databases();
    void navigate_to_line(int line);
    void go_back();
    void go_forward();
    void on_cursor_moved();
    // User annotations (rename / mark code / mark data / comment)
    [[nodiscard]] std::optional<uint64_t> current_offset() const;
    void annot_rename();
    void annot_mark_code();
    void annot_mark_data();
    void annot_comment();
    bool annot_apply(Annot::Entry entry); // save sidecar + reload
    void update_xrefs(uint64_t file_off);
    void update_graph(uint64_t file_off);
    [[nodiscard]] uint64_t function_end(uint64_t function_off) const;
    [[nodiscard]] std::optional<uint64_t> function_at(uint64_t file_off) const;

    Session session_;
    GuiOptions options_;
    QString current_path_;

    QLabel *banner_ = nullptr;
    ListingEdit *listing_ = nullptr;
    CfgView *graph_ = nullptr;
    QTabWidget *centre_ = nullptr;
    QLineEdit *function_search_ = nullptr;
    QListWidget *functions_ = nullptr;
    QListWidget *xrefs_ = nullptr;
    QListWidget *strings_ = nullptr;
    QTextEdit *header_ = nullptr;
    HexView *hex_ = nullptr;
    QWidget *find_bar_ = nullptr;
    QLineEdit *find_edit_ = nullptr;
    QComboBox *syntax_ = nullptr;
    QComboBox *disasm_ = nullptr;
    QCheckBox *recursive_ = nullptr;
    QCheckBox *no_unpack_ = nullptr;
    QAction *back_action_ = nullptr;
    QAction *forward_action_ = nullptr;

    // Listing line <-> file offset, built from the LineInfo the
    // printer recorded for each line (lineinfo.h).
    std::vector<uint64_t> line_offset_; // UINT64_MAX when the line has none
    std::map<uint64_t, int> offset_line_;      // first line at an offset
    std::map<uint64_t, int> label_line_;       // label definition line
    std::vector<FunctionInfo> function_list_;

    std::vector<uint64_t> history_;
    size_t history_at_ = 0;
    uint64_t graph_function_ = UINT64_MAX;
    bool navigating_ = false;
};
