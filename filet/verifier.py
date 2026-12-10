"""Autotest sans affichage : « Filet --verifier [fichier-résultat] ».

Sert surtout à contrôler automatiquement le programme Windows après sa
fabrication (fichiers inclus, modules, décodage parallèle, interface)."""

import os
import sys
import tempfile
import traceback


def run(out_path=None):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    lines, ok_all = [], True

    def check(name, ok, detail=""):
        nonlocal ok_all
        ok_all = ok_all and bool(ok)
        lines.append(f"{'OK   ' if ok else 'ÉCHEC'} {name}" + (f" — {detail}" if detail != "" else ""))

    try:
        from PySide6.QtGui import QIcon, QImageReader
        from PySide6.QtWidgets import QApplication, QDialog, QMessageBox

        app = QApplication.instance() or QApplication([sys.argv[0]])
        from . import app as A
        from . import capture

        popups = []
        QMessageBox.critical = staticmethod(lambda *a, **k: popups.append(a[2]))
        QMessageBox.warning = staticmethod(lambda *a, **k: popups.append(a[2]))
        QMessageBox.information = staticmethod(lambda *a, **k: popups.append(a[2]))
        dialogs = []
        QDialog.exec = lambda self: dialogs.append(self) or 0

        check("Système", True, sys.platform)
        fmts = [bytes(f).decode() for f in QImageReader.supportedImageFormats()]
        check("Images SVG prises en charge", "svg" in fmts)
        check("Icône présente", not QIcon(A.resource("icones", "filet.svg")).isNull())

        ifs = capture.list_interfaces()
        check("Liste des interfaces", True, f"{len(ifs)} trouvée(s)")
        if capture.IS_WINDOWS:
            check("Pilote de capture", True,
                  "Npcap présent" if capture.npcap_available() else "Npcap absent")
        if capture.IS_WINDOWS and not capture.npcap_available():
            try:
                capture.LiveCapture(ifs[0][1] if ifs else "x").start()
                check("Message clair si Npcap manque", False)
            except RuntimeError as exc:
                check("Message clair si Npcap manque", "Npcap" in str(exc))

        demo = A.resource("captures-ecran", "demo.pcap")
        w = A.MainWindow()
        w.open_file(demo)
        recs = w.model.records
        check("Ouverture de la capture d'exemple", len(recs) == 32, len(recs))
        check("Décodage sans erreur", all(r.proto != "?" for r in recs))
        protos = set().union(*[r.protos for r in recs]) if recs else set()
        for p in ("arp", "dns", "http", "tls", "icmp", "mdns", "quic"):
            check(f"Protocole {p}", p in protos)
        tests = {"tcp.port == 80": 8, "dns": 4, "tls.sni contains exemple": 1,
                 "http.code >= 400": 1, "ip.addr == 192.168.1.0/24 and not udp": 17,
                 'frame contains "Bonjour"': 1}
        for flt, expected in tests.items():
            w.set_filter(flt)
            check(f"Filtre « {flt} »", w.proxy.rowCount() == expected,
                  f"{w.proxy.rowCount()} / {expected}")
        w.set_filter("")
        from .dissect import details
        check("Détails de tous les paquets", all(len(details(r)) >= 2 for r in recs))
        w.table.selectRow(8)
        app.processEvents()
        check("Vue hexadécimale", w.hexv.toPlainText().startswith("0000"))
        w.follow_stream()
        txt = dialogs[-1].findChild(A.QTextEdit).toPlainText() if dialogs else ""
        check("Suivre le flux TCP", "GET /index.html" in txt and "démonstration" in txt)
        w.set_filter("")
        w.show_stats()
        check("Statistiques", dialogs and "Statistiques" in dialogs[-1].windowTitle())

        tmp = tempfile.mkdtemp(prefix="filet-")
        big = os.path.join(tmp, "gros.pcap")
        capture.write_file(big, recs * 150)  # 4800 paquets : décodage parallèle
        w.open_file(big)
        check("Décodage parallèle (gros fichier)", len(w.model.records) == 4800,
              len(w.model.records))
        small = os.path.join(tmp, "copie.pcap")
        capture.write_file(small, recs)
        check("Enregistrement puis relecture",
              [r.info for r in capture.read_file(small)] == [r.info for r in recs])
        w.unsaved = False
        w.close()
    except Exception:
        check("Exécution sans plantage", False, traceback.format_exc())

    n_ok = sum(1 for line in lines if line.startswith("OK"))
    lines.append(f"=== {n_ok} / {len(lines)} vérifications réussies ===")
    text = "\n".join(lines) + "\n"
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)
    return 0 if ok_all else 1
