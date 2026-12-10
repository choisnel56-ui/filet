"""Décodage des paquets : résumé (source, destination, protocole, infos),
champs pour le filtre d'affichage et arbre de détails."""

import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field

logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.config import conf  # noqa: E402
from scapy.packet import NoPayload, Padding, Raw  # noqa: E402
import scapy.layers.all  # noqa: E402,F401  (enregistre toutes les couches)
from scapy.layers.l2 import ARP, Ether, Dot1Q  # noqa: E402
from scapy.layers.inet import IP, TCP, UDP, ICMP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.dns import DNS  # noqa: E402
from scapy.layers.dhcp import DHCP  # noqa: E402
import scapy.layers.http as _http  # noqa: E402

HTTPRequest, HTTPResponse = _http.HTTPRequest, _http.HTTPResponse


@dataclass(slots=True)
class Record:
    ts: float
    raw: bytes
    linktype: int
    wirelen: int
    no: int = 0
    src: str = ""
    dst: str = ""
    proto: str = ""
    info: str = ""
    protos: frozenset = frozenset()
    fields: dict = field(default_factory=dict)
    alert: bool = False  # paquet à mettre en évidence (RST, erreur ICMP…)


# --------------------------------------------------------------------------
# Décodage brut

def decode(raw: bytes, linktype: int):
    try:
        cls = conf.l2types[linktype]
    except KeyError:
        return Raw(raw)
    try:
        return cls(raw)
    except Exception:
        return Raw(raw)


def linktype_of(pkt) -> int:
    """Numéro de type de lien pcap pour un paquet scapy (lecture de fichier)."""
    return conf.l2types.layer2num.get(type(pkt), 1)


def iter_layers(pkt):
    layer = pkt
    while not isinstance(layer, NoPayload):
        yield layer
        layer = layer.payload


# --------------------------------------------------------------------------
# Noms courts des protocoles

_KEYS = {
    "Ether": "eth", "CookedLinux": "sll", "CookedLinuxV2": "sll",
    "Dot1Q": "vlan", "ARP": "arp", "IP": "ip", "IPv6": "ipv6",
    "TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "DNS": "dns",
    "HTTPRequest": "http", "HTTPResponse": "http", "HTTP": "http",
    "BOOTP": "bootp", "DHCP": "dhcp", "NTPHeader": "ntp", "NTP": "ntp",
    "LLMNRQuery": "llmnr", "LLMNRResponse": "llmnr", "SNMP": "snmp",
    "IGMP": "igmp", "STP": "stp", "LLC": "llc", "SNAP": "snap",
    "Raw": "data", "Padding": "padding",
}


def layer_key(layer) -> str:
    name = type(layer).__name__
    if name in _KEYS:
        return _KEYS[name]
    if "ICMPv6" in name:
        return "icmpv6"
    if name.startswith("IPv6ExtHdr"):
        return "ipv6"
    return name.lower()


_DISPLAY = {
    "eth": "Ethernet", "sll": "Linux SLL", "vlan": "VLAN", "arp": "ARP",
    "ip": "IPv4", "ipv6": "IPv6", "tcp": "TCP", "udp": "UDP",
    "icmp": "ICMP", "icmpv6": "ICMPv6", "dns": "DNS", "http": "HTTP",
    "bootp": "BOOTP", "dhcp": "DHCP", "ntp": "NTP", "llmnr": "LLMNR",
    "snmp": "SNMP", "igmp": "IGMP", "stp": "STP", "tls": "TLS",
    "quic": "QUIC", "ssh": "SSH", "mdns": "mDNS", "ssdp": "SSDP",
}

_IGNORED_TOP = {"data", "padding", "llc", "snap"}

TCP_FLAGS = [("S", "SYN"), ("F", "FIN"), ("R", "RST"), ("P", "PSH"),
             ("A", "ACK"), ("U", "URG"), ("E", "ECE"), ("C", "CWR")]

ICMP_TYPES = {0: "Réponse écho (ping)", 3: "Destination injoignable",
              4: "Ralentissement source", 5: "Redirection",
              8: "Requête écho (ping)", 11: "Délai dépassé (TTL)",
              12: "Problème de paramètre", 13: "Requête d'horodatage",
              14: "Réponse d'horodatage"}

DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline",
              5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}


def _s(v) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return str(v)


def _dns_name(v) -> str:
    return _s(v).rstrip(".")


# --------------------------------------------------------------------------
# Analyse d'un enregistrement

def analyze(rec: Record) -> None:
    pkt = decode(rec.raw, rec.linktype)
    f = defaultdict(list)
    protos = set()
    top = None

    for layer in iter_layers(pkt):
        key = layer_key(layer)
        protos.add(key)
        if key not in _IGNORED_TOP:
            top = key

    f["frame.len"].append(rec.wirelen)
    f["len"].append(rec.wirelen)

    if Ether in pkt:
        e = pkt[Ether]
        f["eth.src"].append(e.src)
        f["eth.dst"].append(e.dst)
        f["eth.addr"] += [e.src, e.dst]
    if Dot1Q in pkt:
        f["vlan.id"].append(pkt[Dot1Q].vlan)

    src = dst = ""
    if IP in pkt:
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        f["ip.src"].append(ip.src)
        f["ip.dst"].append(ip.dst)
        f["ip.ttl"].append(ip.ttl)
        f["ip.proto"].append(ip.proto)
    elif IPv6 in pkt:
        ip6 = pkt[IPv6]
        src, dst = ip6.src, ip6.dst
        f["ipv6.src"].append(ip6.src)
        f["ipv6.dst"].append(ip6.dst)
        f["ipv6.addr"] += [ip6.src, ip6.dst]
        f["ip.src"].append(ip6.src)
        f["ip.dst"].append(ip6.dst)
        f["ip.ttl"].append(ip6.hlim)
    if src:
        f["ip.addr"] += [src, dst]
        f["host"] += [src, dst]

    info = ""
    alert = False

    if ARP in pkt:
        a = pkt[ARP]
        src = src or a.psrc
        dst = dst or a.pdst
        f["arp.src"].append(a.psrc)
        f["arp.dst"].append(a.pdst)
        f["arp.opcode"].append(a.op)
        f["host"] += [a.psrc, a.pdst]
        if a.op == 1:
            info = f"Qui a {a.pdst} ? Répondre à {a.psrc}"
            if a.psrc == a.pdst:
                info = f"ARP gratuit : {a.psrc}"
        elif a.op == 2:
            info = f"{a.psrc} est à {a.hwsrc}"

    payload = b""
    if TCP in pkt:
        t = pkt[TCP]
        flags = str(t.flags)
        payload = bytes(t.payload) if not isinstance(t.payload, NoPayload) else b""
        if isinstance(t.payload, Padding):
            payload = b""
        plen = len(payload)
        f["tcp.srcport"].append(t.sport)
        f["tcp.dstport"].append(t.dport)
        f["tcp.port"] += [t.sport, t.dport]
        f["port"] += [t.sport, t.dport]
        f["tcp.flags"].append(flags)
        f["tcp.len"].append(plen)
        f["tcp.seq"].append(t.seq)
        f["tcp.ack"].append(t.ack)
        f["tcp.window"].append(t.window)
        for letter, name in TCP_FLAGS:
            if letter in flags:
                f["tcp.flags." + name.lower()].append(1)
        names = ", ".join(n for l, n in TCP_FLAGS if l in flags)
        info = (f"{t.sport} → {t.dport} [{names}] Seq={t.seq} Ack={t.ack} "
                f"Win={t.window} Len={plen}")
        if "R" in flags:
            alert = True
        if payload:
            if len(payload) >= 3 and 0x14 <= payload[0] <= 0x17 and payload[1] == 3:
                protos.add("tls")
                top = "tls"
                kinds = {0x14: "Change Cipher Spec", 0x15: "Alerte",
                         0x16: "Négociation (Handshake)", 0x17: "Données applicatives"}
                info = f"{t.sport} → {t.dport} {kinds[payload[0]]}, {plen} octets"
                if payload[0] == 0x16 and len(payload) > 5:
                    hs = {1: "Client Hello", 2: "Server Hello", 11: "Certificat",
                          16: "Échange de clés client"}.get(payload[5])
                    if hs:
                        info = f"{t.sport} → {t.dport} {hs}"
                        sni = _tls_sni(payload) if payload[5] == 1 else None
                        if sni:
                            info += f" (SNI={sni})"
                            f["tls.sni"].append(sni)
            elif 22 in (t.sport, t.dport):
                protos.add("ssh")
                top = "ssh"
                if payload.startswith(b"SSH-"):
                    info = payload.split(b"\r\n")[0].decode("ascii", "replace")
                else:
                    info = f"{t.sport} → {t.dport} Paquet chiffré, {plen} octets"

    if UDP in pkt:
        u = pkt[UDP]
        f["udp.srcport"].append(u.sport)
        f["udp.dstport"].append(u.dport)
        f["udp.port"] += [u.sport, u.dport]
        f["port"] += [u.sport, u.dport]
        info = f"{u.sport} → {u.dport} Len={max(u.len - 8, 0) if u.len else 0}"
        if 443 in (u.sport, u.dport) and top in ("udp", None):
            protos.add("quic")
            top = "quic"
            info = f"{u.sport} → {u.dport} QUIC, {len(u.payload)} octets"
        elif 1900 in (u.sport, u.dport) and top in ("udp", None):
            protos.add("ssdp")
            top = "ssdp"
            first = bytes(u.payload).split(b"\r\n")[0]
            info = first.decode("ascii", "replace")
        if 5353 in (u.sport, u.dport):
            protos.add("mdns")

    if ICMP in pkt:
        ic = pkt[ICMP]
        f["icmp.type"].append(ic.type)
        f["icmp.code"].append(ic.code)
        info = ICMP_TYPES.get(ic.type, f"Type {ic.type}")
        if ic.type in (0, 8):
            info += f" id=0x{ic.id:04x}, seq={ic.seq}"
        elif ic.type in (3, 11):
            alert = True
            info += f" (code {ic.code})"

    for layer in iter_layers(pkt):
        if layer_key(layer) == "icmpv6":
            info = layer.name
            if getattr(layer, "type", None) == 1:
                alert = True
            break

    if DNS in pkt:
        d = pkt[DNS]
        try:
            info = _dns_info(d, f)
        except Exception:
            info = "DNS"
        if 5353 in f.get("udp.port", []):
            top = "mdns"
        if d.qr and d.rcode:
            alert = True

    if DHCP in pkt:
        mtype = None
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and opt[0] == "message-type":
                mtype = opt[1]
            if isinstance(opt, tuple) and opt[0] == "hostname":
                f["dhcp.hostname"].append(_s(opt[1]))
        info = "DHCP " + DHCP_TYPES.get(mtype, str(mtype))
        f["dhcp.type"].append(mtype)

    if HTTPRequest in pkt:
        h = pkt[HTTPRequest]
        method, path = _s(h.Method), _s(h.Path)
        info = f"{method} {path} {_s(h.Http_Version)}"
        f["http.method"].append(method)
        f["http.uri"].append(path)
        if h.Host:
            f["http.host"].append(_s(h.Host))
    elif HTTPResponse in pkt:
        h = pkt[HTTPResponse]
        code = _s(h.Status_Code)
        info = f"{_s(h.Http_Version)} {code} {_s(h.Reason_Phrase)}"
        f["http.code"].append(int(code) if code.isdigit() else code)
        if code[:1] in ("4", "5"):
            alert = True

    if not src and pkt.haslayer(Ether):
        src, dst = pkt[Ether].src, pkt[Ether].dst
    if not info:
        try:
            info = pkt.summary()
        except Exception:
            info = ""

    if "mdns" in protos:  # comme Wireshark : le mDNS n'est pas compté comme DNS
        protos.discard("dns")
    top = top or "data"
    rec.src, rec.dst = src, dst
    rec.proto = _DISPLAY.get(top, top.upper())
    rec.info = info
    rec.protos = frozenset(protos)
    rec.fields = dict(f)
    rec.alert = alert


def _dns_info(d, f) -> str:
    f["dns.id"].append(d.id)
    qd = d.qd if d.qd is not None else []
    names = []
    for q in qd:
        name = _dns_name(q.qname)
        qtype = q.sprintf("%qtype%")
        names.append(f"{qtype} {name}")
        f["dns.qry.name"].append(name)
        f["dns.qry.type"].append(qtype)
    if not d.qr:
        return f"Requête 0x{d.id:04x} " + ", ".join(names)
    answers = []
    for rr in (d.an if d.an is not None else []):
        try:
            data = rr.rdata
            if isinstance(data, (list, tuple)):
                data = " ".join(_s(x) for x in data)
            data = _dns_name(data)
            answers.append(f"{rr.sprintf('%type%')} {data}")
            f["dns.resp"].append(data)
        except Exception:
            pass
    rc = d.sprintf("%rcode%")
    head = f"Réponse 0x{d.id:04x} " + ", ".join(names)
    if d.rcode:
        return head + f" — erreur {rc}"
    return head + (" → " + ", ".join(answers) if answers else "")


def _tls_sni(p: bytes):
    """Extrait le nom de serveur (SNI) d'un Client Hello TLS."""
    try:
        i = 5 + 4 + 2 + 32           # en-tête, type+longueur, version, random
        i += 1 + p[i]                # session id
        i += 2 + int.from_bytes(p[i:i + 2], "big")   # suites de chiffrement
        i += 1 + p[i]                # méthodes de compression
        end = i + 2 + int.from_bytes(p[i:i + 2], "big")
        i += 2
        while i + 4 <= end:
            etype = int.from_bytes(p[i:i + 2], "big")
            elen = int.from_bytes(p[i + 2:i + 4], "big")
            if etype == 0:
                nlen = int.from_bytes(p[i + 7:i + 9], "big")
                return p[i + 9:i + 9 + nlen].decode("ascii", "replace")
            i += 4 + elen
    except Exception:
        pass
    return None


# --------------------------------------------------------------------------
# Arbre de détails

_TITLES = {
    "Ether": "Ethernet II", "IP": "Internet Protocol version 4",
    "IPv6": "Internet Protocol version 6",
    "TCP": "Transmission Control Protocol", "UDP": "User Datagram Protocol",
    "ICMP": "Internet Control Message Protocol",
    "ARP": "Address Resolution Protocol", "DNS": "Domain Name System",
    "Raw": "Données", "Padding": "Remplissage", "HTTP": "HTTP",
}


def details(rec: Record):
    """Renvoie une liste de nœuds : (titre, décalage, longueur, [(nom, valeur)])."""
    pkt = decode(rec.raw, rec.linktype)
    total = len(rec.raw)
    t = time.localtime(rec.ts)
    frac = f"{rec.ts % 1:.6f}"[1:]
    nodes = [(
        f"Trame {rec.no} : {rec.wirelen} octets sur le fil, {total} octets capturés",
        0, total,
        [("Date d'arrivée", time.strftime("%d/%m/%Y %H:%M:%S", t) + frac),
         ("Horodatage", f"{rec.ts:.6f}"),
         ("Longueur sur le fil", f"{rec.wirelen} octets"),
         ("Longueur capturée", f"{total} octets"),
         ("Protocoles", " : ".join(layer_key(l) for l in iter_layers(pkt)))],
    )]
    for layer in iter_layers(pkt):
        try:
            whole = len(bytes(layer))
            pay = 0 if isinstance(layer.payload, NoPayload) else len(bytes(layer.payload))
        except Exception:
            whole, pay = 0, 0
        offset = max(total - whole, 0)
        length = max(whole - pay, 0)
        name = type(layer).__name__
        title = _TITLES.get(name, layer.name)
        try:
            summ = layer.mysummary()
            if isinstance(summ, tuple):
                summ = summ[0]
            if summ and isinstance(summ, str):
                title += " — " + layer.sprintf(summ) if "%" in summ else " — " + summ
        except Exception:
            pass
        items = []
        if isinstance(layer, (Raw, Padding)):
            data = layer.load
            items.append(("Longueur", f"{len(data)} octets"))
            items.append(("Texte", "".join(chr(b) if 32 <= b < 127 else "." for b in data[:300])
                          + ("…" if len(data) > 300 else "")))
        else:
            for fld in layer.fields_desc:
                try:
                    val = layer.getfieldval(fld.name)
                    if val is None:  # champ absent du paquet (ex. en-tête HTTP non envoyé)
                        continue
                    rep = fld.i2repr(layer, val)
                except Exception as exc:  # champ illisible
                    rep = f"<{exc}>"
                rep = str(rep)
                if len(rep) > 300:
                    rep = rep[:300] + "…"
                items.append((fld.name, rep))
        nodes.append((title, offset, length, items))
    return nodes


def tcp_payload(rec: Record):
    pkt = decode(rec.raw, rec.linktype)
    if TCP not in pkt:
        return None
    t = pkt[TCP]
    if isinstance(t.payload, (NoPayload, Padding)):
        return b""
    return bytes(t.payload)
