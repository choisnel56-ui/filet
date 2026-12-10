"""Filet — analyseur de trafic réseau : fenêtre principale."""

import bisect
import os
import sys
from collections import Counter, defaultdict

from PySide6.QtCore import (QAbstractTableModel, QLibraryInfo, QLocale, QModelIndex,
                            Qt, QTimer, QTranslator)
from PySide6.QtGui import (QAction, QColor, QFont, QFontDatabase, QIcon, QKeySequence,
                           QTextCharFormat, QTextCursor)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QComboBox, QCompleter,
                               QDialog, QDialogButtonBox, QFileDialog, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu,
                               QMessageBox, QPlainTextEdit, QProgressDialog, QPushButton,
                               QSplitter, QTableView, QTableWidget, QTableWidgetItem,
                               QTabWidget, QTextEdit, QToolBar, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)

from . import capture
from .dissect import _DISPLAY, details, tcp_payload
from .filtre import FIELDS, PROTOCOLS, FilterError, compile_filter

APP_NAME = "Filet"


def resource(*parts):
    """Chemin d'un fichier fourni avec Filet (dossier source ou programme Windows)."""
    base = getattr(sys, "_MEIPASS", None) or \
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, *parts)

PROTO_KEYS = {v: k for k, v in _DISPLAY.items()}
MAX_BATCH = 4000

COLORS = {
    "TCP": "#e4ecf9", "TLS": "#ece4f8", "HTTP": "#dcf3dc", "SSH": "#e2e2f2",
    "UDP": "#dff2f2", "QUIC": "#e9e3f5", "DNS": "#fff3d1", "mDNS": "#fff7e0",
    "LLMNR": "#fff7e0", "DHCP": "#e9f2d8", "BOOTP": "#e9f2d8", "NTP": "#eef6e6",
    "ARP": "#fbe5d2", "ICMP": "#fce4ec", "ICMPv6": "#fce4ec", "SSDP": "#f1f1e1",
    "IGMP": "#f0e9e0", "STP": "#eeeeee",
}
ALERT_COLOR = "#f6c4bf"
DEFAULT_COLOR = "#f7f7f7"


# --------------------------------------------------------------------------
# Modèle de la liste de paquets

class PacketModel(QAbstractTableModel):
    """Liste des paquets, avec filtre d'affichage et tri faits en Python.

    Le filtre et le tri parcourent la liste en une seule passe Python. On évite
    ainsi QSortFilterProxyModel, qui rappelle Python pour chaque ligne et chaque
    comparaison : pendant une capture, chacun de ces centaines de milliers
    d'appels attend que le fil de capture lâche l'interpréteur, et la fenêtre
    se figeait plusieurs minutes sur une grosse capture."""

    HEADERS = ["N°", "Temps", "Source", "Destination", "Protocole", "Longueur", "Infos"]
    SORT_KEYS = (lambda r: r.no, lambda r: r.ts, lambda r: r.src, lambda r: r.dst,
                 lambda r: r.proto, lambda r: r.wirelen, lambda r: r.info)

    def __init__(self):
        super().__init__()
        self.records = []     # tous les paquets, dans l'ordre de capture
        self._rows = []       # paquets affichés, toujours en ordre croissant
        self.fn = None
        self.sort_col = 0
        self.descending = False
        self.t0 = None
        self.colorize = True
        self._brushes = {}

    # ---- accès -------------------------------------------------------------
    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.HEADERS)

    def record_at(self, row):
        """Paquet affiché à la ligne « row » de la liste."""
        return self._rows[-1 - row] if self.descending else self._rows[row]

    def visible_records(self):
        """Paquets affichés, dans l'ordre de capture."""
        if self.fn is None:
            return list(self.records)
        return [r for r in self.records if self._accept(r)]

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.HEADERS[section]
        return None

    def _color(self, name):
        if name not in self._brushes:
            self._brushes[name] = QColor(name)
        return self._brushes[name]

    def data(self, index, role=Qt.DisplayRole):
        r = self.record_at(index.row())
        col = index.column()
        if role == Qt.DisplayRole:
            if col == 0:
                return str(r.no)
            if col == 1:
                return f"{r.ts - self.t0:.6f}"
            if col == 2:
                return r.src
            if col == 3:
                return r.dst
            if col == 4:
                return r.proto
            if col == 5:
                return str(r.wirelen)
            return r.info
        if role == Qt.BackgroundRole and self.colorize:
            if r.alert:
                return self._color(ALERT_COLOR)
            return self._color(COLORS.get(r.proto, DEFAULT_COLOR))
        if role == Qt.ForegroundRole and self.colorize:
            return self._color("#1b1b1b")
        if role == Qt.TextAlignmentRole and col in (0, 1, 5):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None

    # ---- filtre et tri -----------------------------------------------------
    def _accept(self, r):
        if self.fn is None:
            return True
        try:
            return bool(self.fn(r))
        except Exception:
            return False

    def _key(self):
        k = self.SORT_KEYS[self.sort_col]
        return lambda r: (k(r), r.no)

    def _rebuild(self):
        rows = self.records if self.fn is None else [r for r in self.records if self._accept(r)]
        if self.sort_col == 0:
            self._rows = list(rows)       # déjà dans l'ordre des numéros
        else:
            self._rows = sorted(rows, key=self._key())

    def _relayout(self):
        """Recalcule la liste affichée en gardant la sélection et la ligne courante."""
        self.layoutAboutToBeChanged.emit()
        old = self.persistentIndexList()
        kept = [(self.record_at(i.row()), i.column()) if i.row() < len(self._rows) else (None, 0)
                for i in old]
        self._rebuild()
        n = len(self._rows)
        pos = {id(r): (n - 1 - i if self.descending else i) for i, r in enumerate(self._rows)}
        new = [self.index(pos[id(r)], c) if r is not None and id(r) in pos else QModelIndex()
               for r, c in kept]
        self.changePersistentIndexList(old, new)
        self.layoutChanged.emit()

    def set_filter(self, fn):
        self.fn = fn
        self._relayout()

    def sort(self, column, order=Qt.AscendingOrder):
        if not 0 <= column < len(self.SORT_KEYS):
            return
        self.sort_col = column
        self.descending = order == Qt.DescendingOrder
        self._relayout()

    # ---- ajout -------------------------------------------------------------
    def add(self, recs):
        if not recs:
            return
        if self.t0 is None:
            self.t0 = recs[0].ts
        n = len(self.records)
        for i, r in enumerate(recs):
            r.no = n + i + 1
        self.records.extend(recs)
        new = recs if self.fn is None else [r for r in recs if self._accept(r)]
        if not new:
            return
        if self.sort_col == 0 or not self._rows:
            if self.sort_col != 0:
                new = sorted(new, key=self._key())
            first = 0 if self.descending else len(self._rows)
            self.beginInsertRows(QModelIndex(), first, first + len(new) - 1)
            self._rows.extend(new)
            self.endInsertRows()
            return
        key = self._key()
        for r in new:      # quelques paquets à la fois pendant une capture
            pos = bisect.bisect_right(self._rows, key(r), key=key)
            row = len(self._rows) - pos if self.descending else pos
            self.beginInsertRows(QModelIndex(), row, row)
            self._rows.insert(pos, r)
            self.endInsertRows()

    def reset(self):
        self.beginResetModel()
        self.records = []
        self._rows = []
        self.t0 = None
        self.endResetModel()


# --------------------------------------------------------------------------
# Vue hexadécimale

HEX_PREFIX = 6                 # "0000  "
HEX_WIDTH = 16 * 3 + 1         # 16 octets "xx " + espace au milieu
LINE_LEN = HEX_PREFIX + HEX_WIDTH + 1 + 16


def hex_dump(data: bytes) -> str:
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hx = ""
        for i in range(16):
            hx += (f"{chunk[i]:02x} " if i < len(chunk) else "   ")
            if i == 7:
                hx += " "
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}  {hx} {asc}")
    return "\n".join(lines)


def _hex_pos(i):
    return HEX_PREFIX + (i % 16) * 3 + (1 if i % 16 >= 8 else 0)


class HexView(QPlainTextEdit):
    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.setLineWrapMode(QPlainTextEdit.NoWrap)

    def show_bytes(self, data):
        self.setPlainText(hex_dump(data))
        self.setExtraSelections([])

    def highlight(self, offset, length):
        sels = []
        fmt = QTextCharFormat()
        fmt.setBackground(QColor("#7aa7e0"))
        fmt.setForeground(QColor("#ffffff"))
        size = len(self.toPlainText())
        end = offset + length
        pos = offset
        first_line = None
        asc0 = HEX_PREFIX + HEX_WIDTH + 1
        while pos < end:
            line = pos // 16
            last = min(end, (line + 1) * 16) - 1
            base = line * (LINE_LEN + 1)
            for a, b in ((base + _hex_pos(pos), base + _hex_pos(last) + 2),
                         (base + asc0 + pos % 16, base + asc0 + last % 16 + 1)):
                sel = QTextEdit.ExtraSelection()
                cur = self.textCursor()
                cur.setPosition(min(a, size))
                cur.setPosition(min(b, size), QTextCursor.KeepAnchor)
                sel.cursor = cur
                sel.format = fmt
                sels.append(sel)
            if first_line is None:
                first_line = base
            pos = last + 1
        self.setExtraSelections(sels)
        if first_line is not None:
            cur = self.textCursor()
            cur.setPosition(min(first_line, size))
            self.setTextCursor(cur)
            self.ensureCursorVisible()


# --------------------------------------------------------------------------
# Fenêtres annexes

def _table(headers, rows):
    t = QTableWidget(len(rows), len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSortingEnabled(False)
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            item = QTableWidgetItem()
            if isinstance(val, (int, float)):
                item.setData(Qt.DisplayRole, val)
                item.setTextAlignment(int(Qt.AlignRight | Qt.AlignVCenter))
            else:
                item.setText(str(val))
            t.setItem(i, j, item)
    t.horizontalHeader().setSortIndicator(-1, Qt.AscendingOrder)  # garder l'ordre calculé
    t.setSortingEnabled(True)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
    t.horizontalHeader().setStretchLastSection(True)
    t.verticalHeader().hide()
    return t


def _fmt_bytes(n):
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} To"


class StatsDialog(QDialog):
    def __init__(self, parent, records, label):
        super().__init__(parent)
        self.setWindowTitle(f"Statistiques — {label}")
        self.resize(820, 560)
        tabs = QTabWidget()
        n = len(records)
        total = sum(r.wirelen for r in records)
        dur = max(records[-1].ts - records[0].ts, 1e-6) if records else 0

        proto_n, proto_b = Counter(), Counter()
        for r in records:
            for p in r.protos:
                proto_n[p] += 1
                proto_b[p] += r.wirelen
        rows = [(p, c, round(100 * c / n, 1) if n else 0, _fmt_bytes(proto_b[p]))
                for p, c in proto_n.most_common()]
        tabs.addTab(_table(["Protocole", "Paquets", "% paquets", "Volume"], rows), "Protocoles")

        conv = defaultdict(lambda: [0, 0, 0, 0, None, None])
        hosts = defaultdict(lambda: [0, 0, 0])
        for r in records:
            if not r.src or not r.dst:
                continue
            a, b = sorted((r.src, r.dst))
            c = conv[(a, b)]
            if r.src == a:
                c[0] += 1
                c[1] += r.wirelen
            else:
                c[2] += 1
                c[3] += r.wirelen
            c[4] = r.ts if c[4] is None else c[4]
            c[5] = r.ts
            hosts[r.src][0] += 1
            hosts[r.src][1] += r.wirelen
            hosts[r.dst][0] += 1
            hosts[r.dst][2] += r.wirelen
        rows = [(a, b, c[0] + c[2], c[1] + c[3], _fmt_bytes(c[1]), _fmt_bytes(c[3]),
                 round(c[5] - c[4], 2))
                for (a, b), c in sorted(conv.items(), key=lambda kv: -(kv[1][1] + kv[1][3]))]
        tabs.addTab(_table(["Adresse A", "Adresse B", "Paquets", "Octets", "A → B", "B → A",
                            "Durée (s)"], rows), "Conversations")
        rows = [(h, v[0], v[1] + v[2], _fmt_bytes(v[1]), _fmt_bytes(v[2]))
                for h, v in sorted(hosts.items(), key=lambda kv: -(kv[1][1] + kv[1][2]))]
        tabs.addTab(_table(["Machine", "Paquets", "Octets", "Envoyés", "Reçus"], rows),
                    "Machines")

        lay = QVBoxLayout(self)
        rate = f"{n / dur:.1f} paquets/s, {_fmt_bytes(total / dur)}/s" if dur else "—"
        lay.addWidget(QLabel(f"<b>{n}</b> paquets, <b>{_fmt_bytes(total)}</b> "
                             f"sur {dur:.1f} s — débit moyen : {rate}"))
        lay.addWidget(tabs)
        bb = QDialogButtonBox(QDialogButtonBox.Close)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)


class StreamDialog(QDialog):
    def __init__(self, parent, title, segments, client):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(860, 620)
        text = QTextEdit()
        text.setReadOnly(True)
        text.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        cur = text.textCursor()
        fmt_c, fmt_s = QTextCharFormat(), QTextCharFormat()
        fmt_c.setForeground(QColor("#b3261e"))
        fmt_s.setForeground(QColor("#1a4fa0"))
        sent = recv = 0
        for src, data in segments:
            s = "".join(c if (c.isprintable() or c in "\t\n\r") else "."
                        for c in data.decode("utf-8", "replace"))
            cur.insertText(s.replace("\r\n", "\n"), fmt_c if src == client else fmt_s)
            if src == client:
                sent += len(data)
            else:
                recv += len(data)
        if not segments:
            cur.insertText("(aucune donnée échangée dans ce flux)")
        text.moveCursor(QTextCursor.Start)
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"<span style='color:#b3261e'>■ client {client} : "
                             f"{_fmt_bytes(sent)}</span> &nbsp; "
                             f"<span style='color:#1a4fa0'>■ serveur : {_fmt_bytes(recv)}</span>"
                             " &nbsp; (les échanges chiffrés, comme TLS, restent illisibles)"))
        lay.addWidget(text)
        bb = QDialogButtonBox(QDialogButtonBox.Close)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)


HELP_TEXT = """<h3>Filtre d'affichage</h3>
<p>Tapez une expression puis Entrée. Le champ devient vert si elle est valide.</p>
<table cellpadding=3>
<tr><td><code>tcp</code>, <code>udp</code>, <code>dns</code>, <code>arp</code>, <code>tls</code>, <code>http</code>…</td><td>paquets de ce protocole</td></tr>
<tr><td><code>ip.addr == 192.168.1.10</code></td><td>adresse source ou destination</td></tr>
<tr><td><code>ip.addr == 192.168.1.0/24</code></td><td>tout un réseau</td></tr>
<tr><td><code>ip.src == …</code> / <code>ip.dst == …</code></td><td>sens précis</td></tr>
<tr><td><code>port == 443</code>, <code>tcp.port == 22</code>, <code>udp.port == 53</code></td><td>ports</td></tr>
<tr><td><code>eth.addr == aa:bb:cc:dd:ee:ff</code></td><td>adresse MAC</td></tr>
<tr><td><code>dns.qry.name contains google</code></td><td>nom demandé au DNS</td></tr>
<tr><td><code>tls.sni contains youtube</code></td><td>site HTTPS visité</td></tr>
<tr><td><code>http.host</code>, <code>http.uri</code>, <code>http.code &gt;= 400</code></td><td>HTTP</td></tr>
<tr><td><code>tcp.flags.syn</code>, <code>tcp.flags.rst</code></td><td>drapeaux TCP</td></tr>
<tr><td><code>frame.len &gt; 1000</code></td><td>taille du paquet</td></tr>
<tr><td><code>frame contains "mot"</code></td><td>texte dans le contenu brut</td></tr>
</table>
<p>Combinaisons : <code>and</code> / <code>&amp;&amp;</code>, <code>or</code> / <code>||</code>,
<code>not</code> / <code>!</code>, parenthèses.<br>
Exemple : <code>ip.addr == 192.168.1.20 and not (tls or quic)</code></p>
<h3>Filtre de capture</h3>
<p>Syntaxe BPF (celle de tcpdump), appliquée avant la capture :
<code>port 53</code>, <code>host 192.168.1.1</code>, <code>not port 22</code>,
<code>tcp and net 192.168.1.0/24</code>.</p>
<h3>Couleurs</h3>
<p>Une couleur par protocole ; rouge clair = anomalie (réinitialisation TCP,
erreur ICMP ou DNS, réponse HTTP 4xx/5xx).</p>
"""


# --------------------------------------------------------------------------
# Fenêtre principale

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.cap = None
        self.current_file = None
        self.unsaved = False

        self.model = PacketModel()

        self._build_ui()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._drain)
        self.timer.start(150)
        self._update_title()
        self._update_status()

    # ---- construction ----------------------------------------------------
    def _build_ui(self):
        self.resize(1300, 860)

        tb = QToolBar("Capture")
        tb.setMovable(False)
        tb.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        self.addToolBar(tb)

        self.iface = QComboBox()
        self.iface.setMinimumContentsLength(14)
        self.iface.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        for label, name in capture.list_interfaces():
            self.iface.addItem(label, name)
        idx = self.iface.findData(capture.default_interface())
        if idx >= 0:
            self.iface.setCurrentIndex(idx)
        self.iface.setToolTip("Interface réseau à écouter")
        tb.addWidget(QLabel(" Interface : "))
        tb.addWidget(self.iface)

        self.bpf = QLineEdit()
        self.bpf.setPlaceholderText("Filtre de capture (ex. : port 53, host 192.168.1.1)")
        self.bpf.setMinimumWidth(260)
        tb.addWidget(QLabel("  "))
        tb.addWidget(self.bpf)
        tb.addSeparator()

        def act(text, icon, slot, shortcut=None, tip=None):
            a = QAction(QIcon.fromTheme(icon), text, self)
            a.triggered.connect(slot)
            if shortcut:
                a.setShortcut(QKeySequence(shortcut))
            a.setToolTip(tip or text)
            return a

        self.a_start = act("Démarrer", "media-record", self.start_capture, "Ctrl+E",
                           "Démarrer la capture (Ctrl+E)")
        self.a_stop = act("Arrêter", "media-playback-stop", self.stop_capture, "Ctrl+Shift+E",
                          "Arrêter la capture (Ctrl+Maj+E)")
        self.a_clear = act("Vider", "edit-clear", self.clear, None, "Effacer les paquets")
        self.a_open = act("Ouvrir…", "document-open", lambda: self.open_file(), QKeySequence.Open)
        self.a_save = act("Enregistrer…", "document-save-as", self.save_file, QKeySequence.Save,
                          "Enregistrer en pcap (tous les paquets ou seulement ceux affichés)")
        self.a_stats = act("Statistiques", "office-chart-bar", self.show_stats, "Ctrl+I")
        self.a_follow = act("Suivre le flux TCP", "go-next", self.follow_stream, "Ctrl+T")
        self.a_stop.setEnabled(False)
        for a in (self.a_start, self.a_stop, self.a_clear):
            tb.addAction(a)
        tb.addSeparator()
        for a in (self.a_open, self.a_save):
            tb.addAction(a)
        tb.addSeparator()
        tb.addAction(self.a_stats)
        tb.addAction(self.a_follow)

        # Menus
        mb = self.menuBar()
        m = mb.addMenu("&Fichier")
        m.addActions([self.a_open, self.a_save])
        m.addSeparator()
        m.addAction(act("Quitter", "application-exit", self.close, QKeySequence.Quit))
        m = mb.addMenu("&Capture")
        m.addActions([self.a_start, self.a_stop, self.a_clear])
        m = mb.addMenu("&Analyse")
        m.addActions([self.a_stats, self.a_follow])
        self.a_color = QAction("Couleurs par protocole", self, checkable=True, checked=True)
        self.a_color.toggled.connect(self._toggle_colors)
        self.a_scroll = QAction("Défilement automatique", self, checkable=True, checked=True)
        m = mb.addMenu("Affic&hage")
        m.addActions([self.a_color, self.a_scroll])
        m = mb.addMenu("Ai&de")
        m.addAction(act("Aide sur les filtres", "help-contents", self.show_help, "F1"))
        m.addAction(act("À propos", "help-about", self.show_about))

        # Barre de filtre d'affichage
        central = QWidget()
        lay = QVBoxLayout(central)
        lay.setContentsMargins(4, 4, 4, 4)
        frow = QHBoxLayout()
        frow.addWidget(QLabel("Filtre d'affichage :"))
        self.dfilter = QLineEdit()
        self.dfilter.setPlaceholderText("ex. : ip.addr == 192.168.1.10 and tcp.port == 443"
                                        "   (F1 pour l'aide)")
        self.dfilter.setClearButtonEnabled(True)
        words = sorted(FIELDS | PROTOCOLS | {"and", "or", "not", "contains"})
        comp = QCompleter(words, self)
        comp.setCaseSensitivity(Qt.CaseInsensitive)
        self.dfilter.setCompleter(comp)
        self.dfilter.returnPressed.connect(self.apply_filter)
        self.dfilter.textChanged.connect(self._check_filter)
        frow.addWidget(self.dfilter, 1)
        btn = QPushButton("Appliquer")
        btn.clicked.connect(self.apply_filter)
        frow.addWidget(btn)
        lay.addLayout(frow)

        # Liste, détails, octets
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.AscendingOrder)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(20)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        for col, w in enumerate((70, 100, 200, 200, 80, 75)):
            self.table.setColumnWidth(col, w)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.selectionModel().currentRowChanged.connect(self._on_select)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Champ", "Valeur"])
        self.tree.setColumnWidth(0, 330)
        self.tree.currentItemChanged.connect(self._on_tree_select)

        self.hexv = HexView()

        bottom = QSplitter(Qt.Horizontal)
        bottom.addWidget(self.tree)
        bottom.addWidget(self.hexv)
        bottom.setSizes([700, 560])
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.table)
        split.addWidget(bottom)
        split.setSizes([520, 300])
        lay.addWidget(split, 1)
        self.setCentralWidget(central)

        self.status = QLabel()
        self.statusBar().addWidget(self.status, 1)
        self.state = QLabel()
        self.statusBar().addPermanentWidget(self.state)

    # ---- capture ----------------------------------------------------------
    def start_capture(self):
        if self.cap:
            return
        if self.model.records and not self._confirm_discard():
            return
        self.model.reset()
        self.tree.clear()
        self.hexv.clear()
        self.current_file = None
        if self.iface.currentData() is None:
            QMessageBox.critical(self, APP_NAME, capture.NPCAP_MISSING if not
                                 capture.npcap_available() else "Aucune interface réseau trouvée.")
            return
        cap = capture.LiveCapture(self.iface.currentData(), self.bpf.text())
        try:
            cap.start()
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, f"Impossible de lancer la capture :\n{exc}")
            return
        self.cap = cap
        self.unsaved = True
        self._set_capturing(True)

    def stop_capture(self):
        cap, self.cap = self.cap, None
        if cap:
            cap.stop()
            if cap.thread:
                cap.thread.join(timeout=3)
            self._take(cap, everything=True)
        self._set_capturing(False)

    def _set_capturing(self, on):
        self.a_start.setEnabled(not on)
        self.a_stop.setEnabled(on)
        self.iface.setEnabled(not on)
        self.bpf.setEnabled(not on)
        self.a_open.setEnabled(not on)
        self.state.setText(f"● Capture en cours sur {self.iface.currentText()}" if on else "")
        self.state.setStyleSheet("color:#c62828; font-weight:bold" if on else "")
        self._update_title()

    def _drain(self):
        cap = self.cap
        if not cap:
            return
        error = self._take(cap)
        if error:
            self.stop_capture()
            QMessageBox.warning(self, APP_NAME, f"La capture s'est arrêtée :\n\n{error}")
        elif not cap.running and cap.queue.empty():
            failure = cap.failure()
            self.stop_capture()
            if failure:
                QMessageBox.warning(self, APP_NAME, f"La capture s'est arrêtée :\n\n{failure}")

    def _take(self, cap, everything=False):
        """Ajoute les paquets en attente ; renvoie le message d'erreur éventuel."""
        batch, error = [], None
        q = cap.queue
        while (everything or len(batch) < MAX_BATCH) and not q.empty():
            item = q.get_nowait()
            if isinstance(item, str):
                error = item
                continue
            batch.append(item)
        if batch:
            self.model.add(batch)
            if self.a_scroll.isChecked() and not self.table.selectionModel().hasSelection():
                self.table.scrollToBottom()
            self._update_status()
        return error

    def clear(self):
        if self.model.records and not self.cap and not self._confirm_discard():
            return
        self.model.reset()
        self.tree.clear()
        self.hexv.clear()
        self.unsaved = bool(self.cap)
        self._update_status()

    # ---- fichiers ---------------------------------------------------------
    def _confirm_discard(self):
        if not self.unsaved or not self.model.records:
            return True
        r = QMessageBox.question(self, APP_NAME,
                                 "Les paquets capturés n'ont pas été enregistrés.\n"
                                 "Les abandonner ?",
                                 QMessageBox.Discard | QMessageBox.Cancel)
        return r == QMessageBox.Discard

    def open_file(self, path=None):
        if self.cap:
            return
        if not path:
            if not self._confirm_discard():
                return
            path, _ = QFileDialog.getOpenFileName(
                self, "Ouvrir une capture", os.path.expanduser("~"),
                "Captures (*.pcap *.pcapng *.cap *.dmp);;Tous les fichiers (*)")
            if not path:
                return
        dlg = QProgressDialog("Lecture du fichier…", None, 0, 0, self)
        dlg.setWindowModality(Qt.WindowModal)
        dlg.setMinimumDuration(300)

        def progress(done, total):
            dlg.setMaximum(total)
            dlg.setValue(done)
            dlg.setLabelText(f"Décodage des paquets… {done} / {total}")
            QApplication.processEvents()

        try:
            recs = capture.read_file(path, progress)
        except Exception as exc:
            dlg.close()
            QMessageBox.critical(self, APP_NAME, f"Impossible de lire {path} :\n{exc}")
            return
        dlg.close()
        self.model.reset()
        self.tree.clear()
        self.hexv.clear()
        self.model.add(recs)
        self.current_file = path
        self.unsaved = False
        self._update_title()
        self._update_status()

    def _visible_records(self):
        return self.model.visible_records()

    def save_file(self):
        if not self.model.records:
            QMessageBox.information(self, APP_NAME, "Aucun paquet à enregistrer.")
            return
        recs = self.model.records
        if self.model.rowCount() != len(recs):
            box = QMessageBox(self)
            box.setWindowTitle(APP_NAME)
            box.setText("Quels paquets enregistrer ?")
            b_all = box.addButton(f"Tous ({len(recs)})", QMessageBox.AcceptRole)
            b_vis = box.addButton(f"Seulement les affichés ({self.model.rowCount()})",
                                  QMessageBox.AcceptRole)
            box.addButton(QMessageBox.Cancel)
            box.exec()
            if box.clickedButton() == b_vis:
                recs = self._visible_records()
            elif box.clickedButton() != b_all:
                return
        path, _ = QFileDialog.getSaveFileName(
            self, "Enregistrer la capture",
            os.path.join(os.path.expanduser("~"), "capture.pcap"),
            "Capture pcap (*.pcap)")
        if not path:
            return
        if not path.endswith((".pcap", ".cap")):
            path += ".pcap"
        try:
            capture.write_file(path, recs)
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, f"Enregistrement impossible :\n{exc}")
            return
        if recs is self.model.records:
            self.unsaved = False
            self.current_file = path
        self._update_title()
        self.statusBar().showMessage(f"{len(recs)} paquets enregistrés dans {path}", 6000)

    # ---- filtre -----------------------------------------------------------
    def _check_filter(self, text):
        if not text.strip():
            self.dfilter.setStyleSheet("")
            self.dfilter.setToolTip("")
            return
        try:
            compile_filter(text)
            self.dfilter.setStyleSheet("QLineEdit{background:#d7f5d7;color:#111}")
            self.dfilter.setToolTip("")
        except FilterError as exc:
            self.dfilter.setStyleSheet("QLineEdit{background:#f9d4d4;color:#111}")
            self.dfilter.setToolTip(str(exc))

    def apply_filter(self):
        text = self.dfilter.text().strip()
        try:
            fn = compile_filter(text) if text else None
        except FilterError as exc:
            self.statusBar().showMessage(f"Filtre invalide : {exc}", 6000)
            return
        self.model.set_filter(fn)
        self._update_status()

    def set_filter(self, text):
        self.dfilter.setText(text)
        self.apply_filter()

    # ---- sélection --------------------------------------------------------
    def _current_record(self):
        idx = self.table.currentIndex()
        if not idx.isValid():
            return None
        return self.model.record_at(idx.row())

    def _on_select(self, current, _previous):
        self.tree.clear()
        if not current.isValid():
            self.hexv.clear()
            return
        rec = self.model.record_at(current.row())
        self.hexv.show_bytes(rec.raw)
        bold = QFont()
        bold.setBold(True)
        for title, off, length, items in details(rec):
            top = QTreeWidgetItem([title])
            top.setFont(0, bold)
            top.setData(0, Qt.UserRole, (off, length))
            for name, value in items:
                child = QTreeWidgetItem([name, value])
                child.setToolTip(1, value)
                child.setData(0, Qt.UserRole, (off, length))
                top.addChild(child)
            self.tree.addTopLevelItem(top)
            top.setFirstColumnSpanned(True)
            top.setExpanded(len(items) <= 12)

    def _on_tree_select(self, item, _prev):
        if item is None:
            return
        rng = item.data(0, Qt.UserRole)
        if rng:
            self.hexv.highlight(*rng)

    # ---- analyse ----------------------------------------------------------
    def _context_menu(self, pos):
        rec = self._current_record()
        if rec is None:
            return
        m = QMenu(self)
        if "tcp" in rec.protos:
            m.addAction(self.a_follow)
        if rec.src and rec.dst and ("ip" in rec.protos or "ipv6" in rec.protos):
            m.addAction("Filtrer sur cette conversation", lambda: self.set_filter(
                f"ip.addr == {rec.src} and ip.addr == {rec.dst}"))
            m.addAction(f"Filtrer sur la machine {rec.src}",
                        lambda: self.set_filter(f"ip.addr == {rec.src}"))
            m.addAction(f"Filtrer sur la machine {rec.dst}",
                        lambda: self.set_filter(f"ip.addr == {rec.dst}"))
        proto = PROTO_KEYS.get(rec.proto, rec.proto.lower())
        if proto.isidentifier():
            m.addAction(f"Afficher seulement {rec.proto}", lambda: self.set_filter(proto))
            m.addAction(f"Masquer {rec.proto}", lambda: self.set_filter(f"not {proto}"))
        m.addSeparator()
        m.addAction("Copier la ligne", lambda: QApplication.clipboard().setText(
            "\t".join([str(rec.no), rec.src, rec.dst, rec.proto, str(rec.wirelen), rec.info])))
        m.addAction("Copier les octets en hexadécimal",
                    lambda: QApplication.clipboard().setText(rec.raw.hex()))
        if self.dfilter.text():
            m.addSeparator()
            m.addAction("Effacer le filtre", lambda: self.set_filter(""))
        m.exec(self.table.viewport().mapToGlobal(pos))

    def follow_stream(self):
        rec = self._current_record()
        if rec is None or not rec.fields.get("tcp.srcport"):
            QMessageBox.information(self, APP_NAME, "Sélectionnez d'abord un paquet TCP.")
            return

        def ends(r):
            return frozenset({(r.src, r.fields["tcp.srcport"][0]),
                              (r.dst, r.fields["tcp.dstport"][0])})

        key = ends(rec)
        members = [r for r in self.model.records
                   if r.fields.get("tcp.srcport") and ends(r) == key]
        client = None
        for r in members:  # le client est celui qui envoie le premier SYN
            if r.fields.get("tcp.flags.syn") and not r.fields.get("tcp.flags.ack"):
                client = f"{r.src}:{r.fields['tcp.srcport'][0]}"
                break
        if client is None:
            client = f"{members[0].src}:{members[0].fields['tcp.srcport'][0]}"
        segments, seen = [], set()
        for r in members:
            data = tcp_payload(r)
            if not data:
                continue
            ident = (r.src, r.fields["tcp.srcport"][0], r.fields["tcp.seq"][0], len(data))
            if ident in seen:  # retransmission
                continue
            seen.add(ident)
            segments.append((f"{r.src}:{r.fields['tcp.srcport'][0]}", data))
        (a, pa), (b, pb) = sorted(key)
        self.set_filter(f"ip.addr == {a} and ip.addr == {b} and tcp.port == {pa} "
                        f"and tcp.port == {pb}")
        title = f"Flux TCP {a}:{pa} ⇄ {b}:{pb} — {len(members)} paquets"
        StreamDialog(self, title, segments, client).exec()

    def show_stats(self):
        recs = self._visible_records()
        label = "paquets affichés" if len(recs) != len(self.model.records) else "toute la capture"
        StatsDialog(self, recs, label).exec()

    def show_help(self):
        box = QMessageBox(self)
        box.setWindowTitle("Aide — Filet")
        box.setTextFormat(Qt.RichText)
        box.setText(HELP_TEXT)
        box.exec()

    def show_about(self):
        QMessageBox.about(self, "À propos de Filet",
                          "<h3>Filet</h3><p>Analyseur de trafic réseau pour Linux.</p>"
                          "<p>Capture via dumpcap/tcpdump, décodage avec Scapy, "
                          "interface Qt.</p>")

    # ---- divers -----------------------------------------------------------
    def _toggle_colors(self, on):
        self.model.colorize = on
        self.table.viewport().update()

    def _update_title(self):
        name = os.path.basename(self.current_file) if self.current_file else None
        if self.cap:
            name = f"capture sur {self.iface.currentText()}"
        self.setWindowTitle(f"{APP_NAME} — {name}" if name else f"{APP_NAME} — analyseur réseau")

    def _update_status(self):
        total = len(self.model.records)
        shown = self.model.rowCount()
        txt = f"Paquets : {total}"
        if shown != total:
            txt += f" · affichés : {shown} ({100 * shown / total:.1f} %)"
        if total < 200000:
            txt += f" · volume : {_fmt_bytes(sum(r.wirelen for r in self.model.records))}"
        self.status.setText(txt)

    def closeEvent(self, event):
        if self.cap:
            self.stop_capture()
        if not self._confirm_discard():
            event.ignore()
            return
        event.accept()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    tr = QTranslator(app)  # boutons standard de Qt en français
    if tr.load(QLocale("fr_FR"), "qtbase", "_", QLibraryInfo.path(QLibraryInfo.TranslationsPath)):
        app.installTranslator(tr)
    app.setDesktopFileName("filet")
    if sys.platform == "win32":
        try:  # icône et regroupement corrects dans la barre des tâches de Windows
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Filet.AnalyseurReseau")
        except Exception:
            pass
    icon = resource("icones", "filet.svg")
    app.setWindowIcon(QIcon(icon) if os.path.exists(icon) else QIcon.fromTheme("filet"))
    win = MainWindow()
    win.show()
    if len(sys.argv) > 1 and os.path.isfile(sys.argv[1]):
        win.open_file(sys.argv[1])
    sys.exit(app.exec())
