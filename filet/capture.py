"""Capture en direct (via dumpcap ou tcpdump) et fichiers pcap."""

import os
import queue
import shutil
import struct
import subprocess
import threading

from .dissect import Record, analyze


def list_interfaces():
    names = sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else []
    return names + ["any"]


def default_interface():
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                if parts[1] == "00000000":
                    return parts[0]
    except OSError:
        pass
    return "any"


def _read_exact(fh, n):
    buf = b""
    while len(buf) < n:
        chunk = fh.read(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class LiveCapture:
    """Lance l'outil de capture et décode les paquets dans un fil séparé.
    Les enregistrements prêts arrivent dans self.queue ; une erreur éventuelle
    est déposée sous forme de chaîne dans la même file."""

    def __init__(self, iface: str, bpf: str = ""):
        self.iface = iface
        self.bpf = bpf.strip()
        self.queue: queue.Queue = queue.Queue()
        self.proc = None
        self._stop = False
        self.thread = None

    def command(self):
        if shutil.which("dumpcap"):
            cmd = ["dumpcap", "-i", self.iface, "-w", "-", "-F", "pcap", "-q"]
            if self.bpf:
                cmd += ["-f", self.bpf]
            return cmd
        if shutil.which("tcpdump"):
            cmd = ["tcpdump", "-U", "-n", "-w", "-", "-i", self.iface]
            if os.geteuid() != 0:
                cmd = ["pkexec"] + cmd
            if self.bpf:
                cmd += [self.bpf]
            return cmd
        raise RuntimeError("Ni dumpcap ni tcpdump ne sont installés.\n"
                           "Installez-en un : sudo apt install tcpdump")

    def start(self):
        self.proc = subprocess.Popen(self.command(), stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, bufsize=0)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self._stop = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    @property
    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def _run(self):
        fh = self.proc.stdout
        hdr = _read_exact(fh, 24)
        if hdr is None:
            if not self._stop:
                err = self.proc.stderr.read().decode("utf-8", "replace").strip()
                self.queue.put(err or "La capture s'est arrêtée sans explication.")
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            self.queue.put("Format de capture inattendu.")
            return
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        div = 1e9 if nano else 1e6
        linktype = struct.unpack(endian + "I", hdr[20:24])[0] & 0x0FFFFFFF
        while not self._stop:
            rh = _read_exact(fh, 16)
            if rh is None:
                break
            sec, frac, incl, orig = struct.unpack(endian + "IIII", rh)
            data = _read_exact(fh, incl)
            if data is None:
                break
            rec = Record(ts=sec + frac / div, raw=data, linktype=linktype, wirelen=orig)
            try:
                analyze(rec)
            except Exception as exc:  # un paquet mal formé ne doit pas tout arrêter
                rec.proto, rec.info = "?", f"Erreur de décodage : {exc}"
            self.queue.put(rec)
        if not self._stop and self.proc.poll() not in (None, 0):
            err = self.proc.stderr.read().decode("utf-8", "replace").strip()
            if err:
                self.queue.put(err)


def _raw_records(path):
    """Lit les paquets bruts d'un fichier pcap ou pcapng, sans les décoder."""
    from scapy.utils import RawPcapNgReader, RawPcapReader

    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic == b"\x0a\x0d\x0d\x0a":
        reader = RawPcapNgReader(path)
        try:
            for data, m in reader:
                ts = ((m.tshigh << 32) | m.tslow) / m.tsresol
                yield Record(ts=ts, raw=data, linktype=m.linktype,
                             wirelen=m.wirelen or len(data))
        finally:
            reader.close()
    else:
        reader = RawPcapReader(path)
        div = 1e9 if getattr(reader, "nano", False) else 1e6
        try:
            for data, m in reader:
                yield Record(ts=m.sec + m.usec / div, raw=data, linktype=reader.linktype,
                             wirelen=m.wirelen or len(data))
        finally:
            reader.close()


def _analyze_all(recs):
    for rec in recs:
        try:
            analyze(rec)
        except Exception as exc:  # un paquet mal formé ne doit pas tout arrêter
            rec.proto, rec.info = "?", f"Erreur de décodage : {exc}"
    return recs


PARALLEL_FROM = 3000   # au-delà, le décodage est réparti sur tous les cœurs
CHUNK = 1000


def read_file(path, progress=None):
    """Lit un fichier pcap ou pcapng et renvoie la liste des enregistrements."""
    recs = list(_raw_records(path))
    if len(recs) < PARALLEL_FROM or (os.cpu_count() or 1) < 2:
        out = []
        for i in range(0, len(recs), CHUNK):
            out += _analyze_all(recs[i:i + CHUNK])
            if progress:
                progress(len(out), len(recs))
        return out

    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor

    chunks = [recs[i:i + CHUNK] for i in range(0, len(recs), CHUNK)]
    out = []
    ctx = multiprocessing.get_context("spawn")  # sûr avec une application Qt
    with ProcessPoolExecutor(max_workers=os.cpu_count(), mp_context=ctx) as pool:
        for part in pool.map(_analyze_all, chunks):
            out += part
            if progress:
                progress(len(out), len(recs))
    return out


def write_file(path, records):
    """Enregistre au format pcap classique (lisible par tous les analyseurs)."""
    if not records:
        return
    linktypes = {r.linktype for r in records}
    if len(linktypes) > 1:
        raise ValueError("La capture mélange plusieurs types de liens ; "
                         "enregistrement en pcap impossible.")
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144,
                             records[0].linktype))
        for r in records:
            sec = int(r.ts)
            usec = int(round((r.ts - sec) * 1e6))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            fh.write(struct.pack("<IIII", sec, usec, len(r.raw), r.wirelen))
            fh.write(r.raw)
