"""Filtre d'affichage.

Syntaxe :
    tcp                      paquets contenant le protocole TCP
    ip.addr == 192.168.1.10  comparaison (==, !=, >, <, >=, <=, contains)
    ip.addr == 192.168.1.0/24  appartenance à un réseau
    dns.qry.name contains google
    frame contains "GET /"   recherche dans les octets bruts
    not arp and (tcp.port == 443 or udp)
Opérateurs logiques : and / && , or / || , not / !
"""

import ipaddress
import re

FIELDS = {
    "frame", "frame.len", "len", "host",
    "eth.src", "eth.dst", "eth.addr", "vlan.id",
    "ip.src", "ip.dst", "ip.addr", "ip.ttl", "ip.proto",
    "ipv6.src", "ipv6.dst", "ipv6.addr",
    "arp.src", "arp.dst", "arp.opcode",
    "port", "tcp.port", "tcp.srcport", "tcp.dstport", "tcp.flags", "tcp.len",
    "tcp.seq", "tcp.ack", "tcp.window",
    "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin", "tcp.flags.rst",
    "tcp.flags.psh", "tcp.flags.urg",
    "udp.port", "udp.srcport", "udp.dstport",
    "icmp.type", "icmp.code",
    "dns.id", "dns.qry.name", "dns.qry.type", "dns.resp",
    "dhcp.type", "dhcp.hostname",
    "http.method", "http.uri", "http.host", "http.code",
    "tls.sni",
}

PROTOCOLS = {
    "eth", "sll", "vlan", "arp", "ip", "ipv6", "tcp", "udp", "icmp", "icmpv6",
    "dns", "mdns", "llmnr", "http", "tls", "quic", "ssh", "dhcp", "bootp",
    "ntp", "snmp", "igmp", "stp", "ssdp", "data",
}

COMPARATORS = {"==", "!=", ">", "<", ">=", "<=", "eq", "ne", "gt", "lt",
               "ge", "le", "contains"}
_ALIAS = {"eq": "==", "ne": "!=", "gt": ">", "lt": "<", "ge": ">=", "le": "<="}


class FilterError(ValueError):
    pass


_TOKEN = re.compile(
    r'\s*(?:(?P<op>\(|\)|&&|\|\||==|!=|>=|<=|>|<|!)'
    r'|"(?P<str>[^"]*)"'
    r"|(?P<word>[^\s()!=<>&|\"]+))")


def _tokenize(text):
    pos, out = 0, []
    text = text.rstrip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise FilterError(f"Caractère inattendu : « {text[pos:pos + 10]} »")
        pos = m.end()
        if m.group("op") is not None:
            out.append(("op", m.group("op")))
        elif m.group("str") is not None:
            out.append(("str", m.group("str")))
        else:
            out.append(("word", m.group("word")))
    return out


class _Parser:
    def __init__(self, tokens):
        self.t = tokens
        self.i = 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def is_(self, *vals):
        kind, val = self.peek()
        return kind in ("op", "word") and val is not None and val.lower() in vals

    def parse(self):
        if not self.t:
            return lambda r: True
        node = self.p_or()
        if self.i < len(self.t):
            raise FilterError(f"Élément en trop : « {self.peek()[1]} »")
        return node

    def p_or(self):
        left = self.p_and()
        while self.is_("or", "||"):
            self.take()
            right = self.p_and()
            left = (lambda a, b: lambda r: a(r) or b(r))(left, right)
        return left

    def p_and(self):
        left = self.p_not()
        while self.is_("and", "&&"):
            self.take()
            right = self.p_not()
            left = (lambda a, b: lambda r: a(r) and b(r))(left, right)
        return left

    def p_not(self):
        if self.is_("not", "!"):
            self.take()
            inner = self.p_not()
            return lambda r: not inner(r)
        return self.p_primary()

    def p_primary(self):
        kind, val = self.take()
        if kind is None:
            raise FilterError("Expression incomplète")
        if kind == "op" and val == "(":
            node = self.p_or()
            if self.take() != ("op", ")"):
                raise FilterError("Parenthèse fermante manquante")
            return node
        if kind != "word":
            raise FilterError(f"Nom de champ ou protocole attendu à la place de « {val} »")
        name = val.lower()
        if self.is_(*COMPARATORS):
            op = self.take()[1].lower()
            op = _ALIAS.get(op, op)
            vkind, value = self.take()
            if vkind not in ("word", "str"):
                raise FilterError(f"Valeur attendue après « {name} {op} »")
            if name not in FIELDS:
                raise FilterError(f"Champ inconnu : « {name} »")
            return _compare(name, op, value)
        if name in FIELDS:
            return lambda r: bool(r.fields.get(name))
        if name in PROTOCOLS or re.fullmatch(r"[a-z][a-z0-9_]*", name):
            return lambda r: name in r.protos
        raise FilterError(f"Nom inconnu : « {name} »")


def _as_number(text):
    try:
        return int(text, 0)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return None


def _compare(name, op, value):
    if name == "frame":
        if op != "contains":
            raise FilterError("Seul « frame contains \"texte\" » est possible")
        needle = value.encode("utf-8", "replace")
        if re.fullmatch(r"([0-9a-fA-F]{2}:)+[0-9a-fA-F]{2}", value):
            needle = bytes.fromhex(value.replace(":", ""))
        return lambda r: needle in r.raw

    target_num = _as_number(value)
    target_net = None
    if "/" in value:
        try:
            target_net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            pass
    target_low = value.lower().rstrip(".")

    def eq(v):
        if target_net is not None:
            try:
                return ipaddress.ip_address(v) in target_net
            except ValueError:
                return False
        if target_num is not None and isinstance(v, (int, float)):
            return v == target_num
        return str(v).lower().rstrip(".") == target_low

    if op == "==":
        test = lambda vals: any(eq(v) for v in vals)  # noqa: E731
    elif op == "!=":
        test = lambda vals: bool(vals) and not any(eq(v) for v in vals)  # noqa: E731
    elif op == "contains":
        test = lambda vals: any(target_low in str(v).lower() for v in vals)  # noqa: E731
    else:
        if target_num is None:
            raise FilterError(f"« {op} » demande une valeur numérique")
        cmp = {">": lambda a: a > target_num, "<": lambda a: a < target_num,
               ">=": lambda a: a >= target_num, "<=": lambda a: a <= target_num}[op]
        test = lambda vals: any(isinstance(v, (int, float)) and cmp(v) for v in vals)  # noqa: E731

    return lambda r: test(r.fields.get(name, ()))


def compile_filter(text: str):
    """Compile un filtre texte en fonction record -> bool (lève FilterError)."""
    return _Parser(_tokenize(text)).parse()
