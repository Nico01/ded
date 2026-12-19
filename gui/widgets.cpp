#include "widgets.h"

#include <algorithm>
#include <queue>
#include <set>

#include <QGraphicsRectItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QMouseEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QScrollBar>
#include <QTextBlock>
#include <QWheelEvent>

#include "../insnfmt.h"

// ---------------------------------------------------------------- listing

ListingHighlighter::ListingHighlighter(QTextDocument *parent)
    : QSyntaxHighlighter(parent)
{
}

void ListingHighlighter::highlightBlock(const QString& text)
{
    struct Rule {
        QRegularExpression pattern;
        QColor color;
        bool bold = false;
    };
    // Later rules paint over earlier ones, so comments go first:
    // a label definition or a data address inside a comment line
    // keeps its own colour instead of being greyed out whole.
    static const std::vector<Rule> rules = {
        // comments
        {QRegularExpression(R"(;.*$)"), QColor(0x89, 0x9a, 0xa8)},
        // segment:offset and COM addresses at the start of a line
        {QRegularExpression(R"(^;?[0-9a-f]{4}:[0-9a-f]{4}:|^;?0x[0-9a-f]+:)"),
         QColor(0x7f, 0xdb, 0xca)},
        // mnemonic, after the opcode bytes column
        {QRegularExpression(R"(\t([a-z][a-z0-9.]*)\s)"), QColor(0x82, 0xaa, 0xff), true},
        // numbers
        {QRegularExpression(R"(\b0x[0-9a-f]+\b|\b[0-9][0-9a-f]*h\b)"),
         QColor(0xf7, 0x8c, 0x6c)},
        // label operands and definitions, .COM 0x forms and the
        // underscore names library/public recognition produces
        {QRegularExpression(
             R"(\b(?:sub|loc|handler|data|str)_(?:0x[0-9a-f]+|[0-9a-f]+(?::[0-9a-f]+)?)\b|\bmain\b|\b_[A-Za-z][\w@$]*\b)"),
         QColor(0xff, 0xcb, 0x6b), true},
        // strings, also inside comments
        {QRegularExpression(R"("[^"]*")"), QColor(0xc3, 0xe8, 0x8d)},
    };
    for (const Rule& rule : rules) {
        QTextCharFormat format;
        format.setForeground(rule.color);
        format.setFontWeight(rule.bold ? QFont::Bold : QFont::Normal);
        auto it = rule.pattern.globalMatch(text);
        while (it.hasNext()) {
            const QRegularExpressionMatch match = it.next();
            const int group = match.lastCapturedIndex() >= 1 ? 1 : 0;
            setFormat(match.capturedStart(group), match.capturedLength(group), format);
        }
    }
}

ListingEdit::ListingEdit(QWidget *parent)
    : QPlainTextEdit(parent)
{
    setReadOnly(true);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    QFont font("monospace");
    font.setStyleHint(QFont::Monospace);
    font.setPointSize(10);
    setFont(font);
    new ListingHighlighter(document());
}

QString ListingEdit::word_at(const QPoint& pos) const
{
    QTextCursor cursor = cursorForPosition(pos);
    const QString line = cursor.block().text();
    int at = cursor.positionInBlock();
    if (at >= line.size())
        at = line.size() - 1;
    if (at < 0)
        return {};
    const auto word_char = [](QChar c) {
        // '@' and '$' occur in public names (_foo@4, _bar$baz)
        return c.isLetterOrNumber() || c == '_' || c == ':' || c == '.' ||
               c == '@' || c == '$';
    };
    if (!word_char(line[at]))
        return {};
    int begin = at, end = at;
    while (begin > 0 && word_char(line[begin - 1]))
        --begin;
    while (end + 1 < line.size() && word_char(line[end + 1]))
        ++end;
    QString word = line.mid(begin, end - begin + 1);
    while (word.endsWith(':') || word.endsWith('.'))
        word.chop(1);
    return word;
}

void ListingEdit::mouseDoubleClickEvent(QMouseEvent *event)
{
    const QString word = word_at(event->pos());
    const int line = cursorForPosition(event->pos()).blockNumber();
    if (!word.isEmpty() && resolver_ && resolver_(word, line)) {
        emit labelActivated(word, line);
        return; // consumed: see the class comment
    }
    QPlainTextEdit::mouseDoubleClickEvent(event);
}

void ListingEdit::mousePressEvent(QMouseEvent *event)
{
    if (event->modifiers() & Qt::ControlModifier) {
        const QString word = word_at(event->pos());
        const int line = cursorForPosition(event->pos()).blockNumber();
        if (!word.isEmpty() && resolver_ && resolver_(word, line)) {
            emit labelActivated(word, line);
            return;
        }
    }
    QPlainTextEdit::mousePressEvent(event);
}

// ---------------------------------------------------------------- hex view

HexView::HexView(QWidget *parent)
    : QWidget(parent)
{
    QFont font("monospace");
    font.setStyleHint(QFont::Monospace);
    font.setPointSize(10);
    setFont(font);
    setMinimumHeight(120);
}

void HexView::set_image(const std::vector<uint8_t>& data,
                        const std::map<uint64_t, QString>& labels)
{
    data_ = data;
    labels_ = labels;
    first_row_ = 0;
    highlight_off_ = UINT64_MAX;
    update();
}

void HexView::show_offset(uint64_t file_off, uint64_t size)
{
    if (file_off >= data_.size()) {
        highlight_off_ = UINT64_MAX;
        highlight_size_ = 0;
        update();
        return;
    }
    highlight_off_ = file_off;
    highlight_size_ = std::min(size, data_.size() - file_off);
    const uint64_t row = file_off / 16;
    const int visible = std::max(1, height() / std::max(1, fontMetrics().height()));
    if (row < first_row_ || row >= first_row_ + static_cast<uint64_t>(visible))
        first_row_ = row > 2 ? row - 2 : 0;
    update();
}

void HexView::clear()
{
    data_.clear();
    labels_.clear();
    highlight_off_ = UINT64_MAX;
    update();
}

void HexView::wheelEvent(QWheelEvent *event)
{
    const int rows = event->angleDelta().y() / 120 * 3;
    if (rows > 0)
        first_row_ = first_row_ > static_cast<uint64_t>(rows)
                         ? first_row_ - rows
                         : 0;
    else if (!data_.empty())
        first_row_ = std::min<uint64_t>(first_row_ - rows, (data_.size() - 1) / 16);
    update();
}

void HexView::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.fillRect(rect(), palette().base());
    if (data_.empty()) {
        painter.setPen(palette().placeholderText().color());
        painter.drawText(rect(), Qt::AlignCenter, "No file loaded");
        return;
    }
    const QFontMetrics metrics(font());
    const int line_h = metrics.height();
    const int char_w = metrics.horizontalAdvance('0');
    const int addr_w = char_w * 9;
    const int hex_x = addr_w + char_w;
    const int ascii_x = hex_x + char_w * 49;
    const int label_x = ascii_x + char_w * 18;

    const int rows = height() / line_h + 1;
    for (int r = 0; r < rows; ++r) {
        const uint64_t base = (first_row_ + r) * 16;
        if (base >= data_.size())
            break;
        const int y = (r + 1) * line_h - metrics.descent();
        painter.setPen(QColor(0x7f, 0xdb, 0xca));
        painter.drawText(4, y, QString("%1:").arg(base, 8, 16, QChar('0')));
        QString ascii;
        for (int i = 0; i < 16 && base + i < data_.size(); ++i) {
            const uint64_t off = base + i;
            const uint8_t byte = data_[off];
            const int x = hex_x + i * char_w * 3 + (i >= 8 ? char_w : 0);
            if (off >= highlight_off_ && off < highlight_off_ + highlight_size_) {
                painter.fillRect(x - 2, y - metrics.ascent(), char_w * 2 + 4, line_h,
                                 QColor(0x3a, 0x4a, 0x6b));
                painter.setPen(Qt::white);
            } else {
                painter.setPen(palette().text().color());
            }
            painter.drawText(x, y, QString("%1").arg(byte, 2, 16, QChar('0')));
            ascii += (byte >= 0x20 && byte < 0x7f) ? QChar(byte) : QChar('.');
        }
        painter.setPen(QColor(0x89, 0x9a, 0xa8));
        painter.drawText(ascii_x, y, ascii);
        // Data labels starting in this row
        QStringList names;
        for (auto it = labels_.lower_bound(base);
             it != labels_.end() && it->first < base + 16; ++it)
            names << it->second;
        if (!names.isEmpty()) {
            painter.setPen(QColor(0xff, 0xcb, 0x6b));
            painter.drawText(label_x, y, names.join(", "));
        }
    }
}

// ---------------------------------------------------------------- CFG view

CfgView::CfgView(QWidget *parent)
    : QGraphicsView(parent)
{
    setScene(new QGraphicsScene(this));
    setRenderHint(QPainter::Antialiasing);
    setDragMode(QGraphicsView::ScrollHandDrag);
}

void CfgView::clear_graph()
{
    scene()->clear();
    block_count_ = 0;
    resetTransform(); // a zoom must not leak into the next graph
    horizontalScrollBar()->setValue(0);
    verticalScrollBar()->setValue(0);
}

int CfgView::build(const Session& session, uint64_t function_off, uint64_t function_end)
{
    clear_graph();
    const Analyzer::Result *result = session.result();
    if (!result)
        return 0;
    const Binary& bin = session.binary();

    // Instructions of this function, in order
    std::vector<uint64_t> insns;
    for (auto it = result->code.lower_bound(function_off);
         it != result->code.end() && it->first < function_end; ++it)
        insns.push_back(it->first);
    if (insns.empty())
        return 0;
    const std::set<uint64_t> in_function(insns.begin(), insns.end());

    // Decode each instruction once: mnemonic text, branch target, kind
    struct Decoded {
        QString text;
        std::optional<uint64_t> target;
        uint64_t size = 0;
        bool conditional = false;
        bool unconditional = false;
        bool returns = false;
    };
    std::map<uint64_t, Decoded> decoded;
    const auto insn = session.disassembler().make_insn();
    for (const uint64_t off : insns) {
        const Analyzer::Insn& in = result->code.at(off);
        uint64_t addr = in.off;
        const uint8_t *code = &bin.data[off];
        size_t size = bin.fsize() - off;
        Decoded d;
        d.size = in.size;
        if (cs_disasm_iter(session.disassembler().handle, &code, &size, &addr,
                           insn.get())) {
            d.text = QString("%1 %2").arg(insn->mnemonic, insn->op_str).trimmed();
            d.target = Analyzer::direct_target(session.disassembler().handle, bin,
                                               *insn, in.seg);
            // A call to an unresolved external holds only the addend
            for (uint64_t i = off + 1; i < off + in.size; ++i)
                if (bin.import_name(i))
                    d.target = std::nullopt;
            if (d.target && !session.name_at(*d.target).isEmpty())
                d.text = QString("%1 %2").arg(insn->mnemonic,
                                              session.name_at(*d.target));
            d.conditional = cs_insn_group(session.disassembler().handle, insn.get(),
                                          CS_GRP_JUMP) &&
                            insn->id != X86_INS_JMP;
            d.unconditional = insn->id == X86_INS_JMP;
            d.returns = cs_insn_group(session.disassembler().handle, insn.get(),
                                      CS_GRP_RET) ||
                        in.exit;
        }
        decoded[off] = d;
    }

    // Block leaders: entry, branch targets inside the function, and
    // fallthroughs after branches and returns
    std::set<uint64_t> leaders{function_off};
    for (size_t i = 0; i < insns.size(); ++i) {
        const Decoded& d = decoded[insns[i]];
        if (d.target && in_function.count(*d.target))
            leaders.insert(*d.target);
        if ((d.conditional || d.unconditional || d.returns) && i + 1 < insns.size())
            leaders.insert(insns[i + 1]);
        // A gap (data between instructions) also starts a block: a
        // block must not span bytes that are not part of it.
        if (i + 1 < insns.size() && insns[i] + d.size != insns[i + 1])
            leaders.insert(insns[i + 1]);
    }

    struct Block {
        uint64_t start;
        std::vector<uint64_t> insns;
        std::vector<uint64_t> edges; // successor block starts
    };
    std::map<uint64_t, Block> blocks;
    for (const uint64_t off : insns) {
        if (leaders.count(off))
            blocks[off] = Block{off, {}, {}};
        if (!blocks.empty())
            blocks.rbegin()->second.insns.push_back(off);
    }
    constexpr size_t max_blocks = 200;
    bool truncated = false;
    if (blocks.size() > max_blocks) {
        auto it = std::next(blocks.begin(), max_blocks);
        blocks.erase(it, blocks.end());
        truncated = true;
    }
    for (auto& [start, block] : blocks) {
        const uint64_t last = block.insns.back();
        const Decoded& d = decoded[last];
        const auto next = std::next(result->code.find(last));
        // Fallthrough only to the instruction that actually follows:
        // after a gap the next decoded instruction is not reached by
        // falling through the data in between.
        const std::optional<uint64_t> fall =
            next != result->code.end() && blocks.count(next->first) &&
                    next->first == last + d.size
                ? std::optional<uint64_t>(next->first)
                : std::nullopt;
        if (d.returns) {
            // no successor
        } else if (d.unconditional) {
            if (d.target && blocks.count(*d.target))
                block.edges.push_back(*d.target);
        } else if (d.conditional) {
            if (d.target && blocks.count(*d.target))
                block.edges.push_back(*d.target);
            if (fall)
                block.edges.push_back(*fall);
        } else if (fall) {
            block.edges.push_back(*fall);
        }
    }

    // Layered layout: breadth-first depth from the entry block
    std::map<uint64_t, int> layer;
    std::queue<uint64_t> queue;
    layer[function_off] = 0;
    queue.push(function_off);
    while (!queue.empty()) {
        const uint64_t at = queue.front();
        queue.pop();
        for (const uint64_t edge : blocks[at].edges)
            if (!layer.count(edge)) {
                layer[edge] = layer[at] + 1;
                queue.push(edge);
            }
    }
    int max_layer = 0;
    for (const auto& [start, block] : blocks) {
        if (!layer.count(start))
            layer[start] = ++max_layer + 1; // unreachable from entry: below
        max_layer = std::max(max_layer, layer[start]);
    }

    QFont font("monospace");
    font.setStyleHint(QFont::Monospace);
    font.setPointSize(9);
    const QFontMetrics metrics(font);
    const int line_h = metrics.height();
    constexpr int max_lines = 7;
    std::map<uint64_t, QRectF> rects;
    std::map<int, int> layer_x;
    for (const auto& [start, block] : blocks) {
        QStringList lines;
        lines << QString::fromStdString(
            bin.addr_str(result->code.at(start).seg, result->code.at(start).off));
        for (size_t i = 0; i < block.insns.size() && lines.size() <= max_lines; ++i)
            lines << decoded[block.insns[i]].text;
        if (block.insns.size() > max_lines)
            lines << QString("… %1 more").arg(block.insns.size() - max_lines);
        int width = 0;
        for (const QString& line : lines)
            width = std::max(width, metrics.horizontalAdvance(line));
        width += 16;
        const int height = line_h * lines.size() + 10;
        const int lay = layer[start];
        const int x = layer_x[lay];
        layer_x[lay] += width + 40;
        const QRectF rect(x, lay * 170, width, height);
        rects[start] = rect;

        auto *item = new QGraphicsRectItem(rect);
        item->setBrush(QColor(0x2a, 0x2f, 0x3a));
        item->setPen(QColor(0x4a, 0x55, 0x68));
        item->setData(0, QVariant::fromValue<qulonglong>(start));
        item->setToolTip(session.name_at(start));
        scene()->addItem(item);
        auto *text = new QGraphicsSimpleTextItem(lines.join("\n"), item);
        text->setFont(font);
        text->setBrush(QColor(0xd6, 0xde, 0xeb));
        text->setPos(rect.x() + 8, rect.y() + 5);
        text->setData(0, QVariant::fromValue<qulonglong>(start));
    }
    for (const auto& [start, block] : blocks) {
        for (const uint64_t edge : block.edges) {
            const QRectF from = rects[start];
            const QRectF to = rects[edge];
            const QPointF p1(from.center().x(), from.bottom());
            const QPointF p2(to.center().x(), to.top());
            auto *line = scene()->addLine(QLineF(p1, p2),
                                          QPen(QColor(0x82, 0xaa, 0xff), 1.2));
            line->setZValue(-1);
            // Arrow head
            const double angle = std::atan2(p2.y() - p1.y(), p2.x() - p1.x());
            for (const double spread : {2.8, -2.8}) {
                const QPointF tip = p2 - QPointF(std::cos(angle + spread) * 9,
                                                 std::sin(angle + spread) * 9);
                scene()->addLine(QLineF(p2, tip), QPen(QColor(0x82, 0xaa, 0xff), 1.2))
                    ->setZValue(-1);
            }
        }
    }
    if (truncated) {
        auto *note = scene()->addSimpleText(
            QString("Graph truncated at %1 blocks").arg(max_blocks));
        note->setBrush(QColor(0xf7, 0x8c, 0x6c));
        note->setPos(0, (max_layer + 1) * 170);
    }
    scene()->setSceneRect(scene()->itemsBoundingRect().adjusted(-20, -20, 20, 20));
    block_count_ = static_cast<int>(blocks.size());
    return block_count_;
}

void CfgView::mousePressEvent(QMouseEvent *event)
{
    if (QGraphicsItem *item = itemAt(event->pos())) {
        const QVariant data = item->data(0);
        if (data.isValid())
            emit blockActivated(data.toULongLong());
    }
    QGraphicsView::mousePressEvent(event);
}

void CfgView::wheelEvent(QWheelEvent *event)
{
    if (event->modifiers() & Qt::ControlModifier) {
        const double factor = event->angleDelta().y() > 0 ? 1.15 : 1 / 1.15;
        const double zoom = transform().m11() * factor;
        if (zoom >= 0.1 && zoom <= 5.0)
            scale(factor, factor);
        return;
    }
    QGraphicsView::wheelEvent(event);
}
