#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <vector>

#include <QGraphicsView>
#include <QPlainTextEdit>
#include <QSyntaxHighlighter>
#include <QWidget>

#include "session.h"

// Syntax highlighting for the listing: addresses, mnemonics, labels,
// comments, strings, numbers. Colours match the dark theme.
class ListingHighlighter : public QSyntaxHighlighter {
public:
    explicit ListingHighlighter(QTextDocument *parent);

protected:
    void highlightBlock(const QString& text) override;
};

// The listing. Double-clicking (or Ctrl+clicking) a label name emits
// labelActivated; the main window resolves and navigates to it. The
// resolver tells the edit whether a word is a label it can follow:
// when it is, the click is consumed here, because letting the base
// class handle it after the navigation would re-select whatever word
// the scroll put under the mouse and undo the jump.
class ListingEdit : public QPlainTextEdit {
    Q_OBJECT
public:
    explicit ListingEdit(QWidget *parent = nullptr);

    void set_label_resolver(std::function<bool(const QString&, int)> resolver)
    {
        resolver_ = std::move(resolver);
    }

signals:
    void labelActivated(const QString& name, int line);

protected:
    void mouseDoubleClickEvent(QMouseEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;

private:
    QString word_at(const QPoint& pos) const;
    std::function<bool(const QString&, int)> resolver_;
};

// Hex dump of the load image, synchronised with the listing selection:
// the selected instruction's bytes are highlighted and data labels are
// named in the margin.
class HexView : public QWidget {
    Q_OBJECT
public:
    explicit HexView(QWidget *parent = nullptr);

    void set_image(const std::vector<uint8_t>& data,
                   const std::map<uint64_t, QString>& labels);
    void show_offset(uint64_t file_off, uint64_t size);
    void clear();

protected:
    void paintEvent(QPaintEvent *event) override;
    void wheelEvent(QWheelEvent *event) override;

private:
    std::vector<uint8_t> data_;
    std::map<uint64_t, QString> labels_; // file offset -> label name
    uint64_t first_row_ = 0;             // file offset of the first row, /16
    uint64_t highlight_off_ = UINT64_MAX;
    uint64_t highlight_size_ = 0;
};

// Basic per-function control-flow graph: basic blocks and the edges
// between them (fallthrough, conditional and unconditional branches;
// calls stay inside their block). Clicking a block jumps the listing
// to it. Layout is a simple layered drawing, not a graphviz.
class CfgView : public QGraphicsView {
    Q_OBJECT
public:
    explicit CfgView(QWidget *parent = nullptr);

    // Build the graph of the function starting at `function_off`
    // (ending at `function_end`, exclusive). Returns the block count.
    int build(const Session& session, uint64_t function_off, uint64_t function_end);
    void clear_graph();
    [[nodiscard]] int block_count() const { return block_count_; }

signals:
    void blockActivated(uint64_t file_off);

protected:
    void mousePressEvent(QMouseEvent *event) override;
    void wheelEvent(QWheelEvent *event) override;

private:
    int block_count_ = 0;
};
