"""DNS message encoding and decoding (RFC 1035, RFC 3596, RFC 6891).

Just enough of the wire format to ask a recursive resolver about a name and
read the answer, plus a response builder for the demo server and the tests.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

# Record types
A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, OPT = 1, 2, 5, 6, 12, 15, 16, 28, 41
TYPE_NAMES = {A: "A", NS: "NS", CNAME: "CNAME", SOA: "SOA", PTR: "PTR", MX: "MX", TXT: "TXT", AAAA: "AAAA", OPT: "OPT"}
TYPE_CODES = {v: k for k, v in TYPE_NAMES.items()}
CLASS_IN = 1

# Response codes
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 2, 3, 4, 5
RCODE_NAMES = {NOERROR: "NOERROR", FORMERR: "FORMERR", SERVFAIL: "SERVFAIL", NXDOMAIN: "NXDOMAIN", NOTIMP: "NOTIMP"}
RCODE_NAMES[REFUSED] = "REFUSED"

FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_TC = 0x0200
FLAG_RD = 0x0100
FLAG_RA = 0x0080

EDNS_PAYLOAD = 1232  # the DNS Flag Day 2020 recommendation


class DNSFormatError(ValueError):
    """The bytes are not a well-formed DNS message."""


@dataclass(frozen=True)
class Question:
    name: str
    qtype: int
    qclass: int = CLASS_IN


@dataclass(frozen=True)
class Record:
    name: str
    rtype: int
    ttl: int
    data: object  # str for A/AAAA/CNAME/NS/PTR, (pref, host) for MX, tuple[str, ...] for TXT, tuple for SOA, bytes
    rclass: int = CLASS_IN

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.rtype, f"TYPE{self.rtype}")


@dataclass
class Message:
    id: int
    flags: int
    questions: list[Question] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)
    authority: list[Record] = field(default_factory=list)
    additional: list[Record] = field(default_factory=list)
    ext_rcode: int = 0  # upper 8 bits of the 12-bit rcode, from an EDNS OPT record

    @property
    def rcode(self) -> int:
        return (self.ext_rcode << 4) | (self.flags & 0x000F)

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, f"RCODE{self.rcode}")

    @property
    def is_response(self) -> bool:
        return bool(self.flags & FLAG_QR)

    @property
    def truncated(self) -> bool:
        return bool(self.flags & FLAG_TC)


# ---------------------------------------------------------------- names


def encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError(f"invalid DNS label in {name!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    if len(out) > 255:
        raise ValueError(f"DNS name too long: {name!r}")
    return bytes(out)


def _decode_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Read a possibly compressed name; return it and the offset just past it."""
    labels: list[str] = []
    end = None
    seen: set[int] = set()
    total = 0
    while True:
        if offset >= len(buf):
            raise DNSFormatError("name runs past end of message")
        length = buf[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(buf):
                raise DNSFormatError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | buf[offset + 1]
            if pointer in seen or pointer >= len(buf):
                raise DNSFormatError("bad compression pointer")
            seen.add(pointer)
            if end is None:
                end = offset + 2
            offset = pointer
            continue
        if length & 0xC0:
            raise DNSFormatError("unsupported label type")
        offset += 1
        if length == 0:
            break
        label = buf[offset : offset + length]
        if len(label) != length:
            raise DNSFormatError("label runs past end of message")
        total += length + 1
        if total > 255:
            raise DNSFormatError("name too long")
        labels.append(label.decode("ascii", errors="replace").lower())
        offset += length
    return ".".join(labels), (end if end is not None else offset)


# ---------------------------------------------------------------- queries


def build_query(name: str, qtype: int, msg_id: int, *, recursion: bool = True, edns: bool = True) -> bytes:
    flags = FLAG_RD if recursion else 0
    header = struct.pack("!HHHHHH", msg_id, flags, 1, 0, 0, 1 if edns else 0)
    body = encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)
    if edns:
        # root name, type OPT, class = UDP payload size, ttl = ext-rcode/version/flags, no options
        body += b"\x00" + struct.pack("!HHIH", OPT, EDNS_PAYLOAD, 0, 0)
    return header + body


# ---------------------------------------------------------------- parsing


def _parse_rdata(buf: bytes, rtype: int, start: int, length: int) -> object:
    rdata = buf[start : start + length]
    if len(rdata) != length:
        raise DNSFormatError("record data runs past end of message")
    if rtype == A:
        if length != 4:
            raise DNSFormatError("A record is not 4 bytes")
        return str(ipaddress.IPv4Address(rdata))
    if rtype == AAAA:
        if length != 16:
            raise DNSFormatError("AAAA record is not 16 bytes")
        return str(ipaddress.IPv6Address(rdata))
    if rtype in (CNAME, NS, PTR):
        return _decode_name(buf, start)[0]
    if rtype == MX:
        if length < 3:
            raise DNSFormatError("short MX record")
        return (struct.unpack("!H", rdata[:2])[0], _decode_name(buf, start + 2)[0])
    if rtype == TXT:
        strings, i = [], 0
        while i < length:
            n = rdata[i]
            strings.append(rdata[i + 1 : i + 1 + n].decode("utf-8", errors="replace"))
            i += 1 + n
        return tuple(strings)
    if rtype == SOA:
        mname, off = _decode_name(buf, start)
        rname, off = _decode_name(buf, off)
        if off + 20 > start + length:
            raise DNSFormatError("short SOA record")
        return (mname, rname, *struct.unpack("!IIIII", buf[off : off + 20]))
    return bytes(rdata)


def parse_message(buf: bytes) -> Message:
    if len(buf) < 12:
        raise DNSFormatError("message shorter than a DNS header")
    msg_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    msg = Message(msg_id, flags)
    offset = 12
    for _ in range(qd):
        name, offset = _decode_name(buf, offset)
        if offset + 4 > len(buf):
            raise DNSFormatError("truncated question")
        qtype, qclass = struct.unpack("!HH", buf[offset : offset + 4])
        offset += 4
        msg.questions.append(Question(name, qtype, qclass))
    for count, bucket in ((an, msg.answers), (ns, msg.authority), (ar, msg.additional)):
        for _ in range(count):
            name, offset = _decode_name(buf, offset)
            if offset + 10 > len(buf):
                raise DNSFormatError("truncated resource record")
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", buf[offset : offset + 10])
            offset += 10
            if rtype == OPT:
                # EDNS: the extended rcode lives in the top byte of the TTL field
                msg.ext_rcode = ttl >> 24
                offset += rdlength
                continue
            data = _parse_rdata(buf, rtype, offset, rdlength)
            offset += rdlength
            bucket.append(Record(name, rtype, ttl, data, rclass))
    return msg


# ---------------------------------------------------------------- responses (demo server, tests)


def _encode_rdata(rtype: int, data: object) -> bytes:
    if rtype == A:
        return ipaddress.IPv4Address(data).packed
    if rtype == AAAA:
        return ipaddress.IPv6Address(data).packed
    if rtype in (CNAME, NS, PTR):
        return encode_name(str(data))
    if rtype == MX:
        pref, host = data  # type: ignore[misc]
        return struct.pack("!H", pref) + encode_name(host)
    if rtype == TXT:
        strings = (data,) if isinstance(data, str) else data
        out = b""
        for s in strings:  # type: ignore[union-attr]
            raw = s.encode()
            for i in range(0, max(len(raw), 1), 255):
                chunk = raw[i : i + 255]
                out += bytes([len(chunk)]) + chunk
        return out
    if rtype == SOA:
        mname, rname, *nums = data  # type: ignore[misc]
        return encode_name(mname) + encode_name(rname) + struct.pack("!IIIII", *nums)
    if isinstance(data, bytes):
        return data
    raise ValueError(f"can't encode record type {rtype}")


def encode_record(record: Record) -> bytes:
    rdata = _encode_rdata(record.rtype, record.data)
    return encode_name(record.name) + struct.pack("!HHIH", record.rtype, record.rclass, record.ttl, len(rdata)) + rdata


def build_response(
    query: Message,
    rcode: int = NOERROR,
    answers: list[Record] | None = None,
    authority: list[Record] | None = None,
    *,
    truncated: bool = False,
) -> bytes:
    flags = FLAG_QR | FLAG_RA | (query.flags & FLAG_RD) | (rcode & 0x0F)
    if truncated:
        flags |= FLAG_TC
        answers, authority = [], []
    answers = answers or []
    authority = authority or []
    header = struct.pack("!HHHHHH", query.id, flags, len(query.questions), len(answers), len(authority), 0)
    body = b"".join(encode_name(q.name) + struct.pack("!HH", q.qtype, q.qclass) for q in query.questions)
    body += b"".join(encode_record(r) for r in answers + authority)
    return header + body
