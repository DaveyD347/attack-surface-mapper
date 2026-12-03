import struct

import pytest

from surfacemap import dnswire as dw


def test_encode_name():
    assert dw.encode_name("www.example.com") == b"\x03www\x07example\x03com\x00"
    assert dw.encode_name("example.com.") == b"\x07example\x03com\x00"
    assert dw.encode_name("") == b"\x00"


@pytest.mark.parametrize("bad", ["a..b", "x" * 64 + ".com", ".".join(["abcdefghij"] * 30)])
def test_encode_name_rejects_bad_names(bad):
    with pytest.raises(ValueError):
        dw.encode_name(bad)


def test_build_query_layout():
    packet = dw.build_query("example.com", dw.AAAA, 0x1234)
    msg_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    assert (msg_id, qd, an, ns, ar) == (0x1234, 1, 0, 0, 1)
    assert flags & dw.FLAG_RD
    parsed = dw.parse_message(packet)
    assert parsed.questions == [dw.Question("example.com", dw.AAAA)]
    assert not parsed.is_response


def test_build_query_without_edns_or_recursion():
    packet = dw.build_query("example.com", dw.A, 1, recursion=False, edns=False)
    _, flags, _, _, _, ar = struct.unpack("!HHHHHH", packet[:12])
    assert ar == 0 and not flags & dw.FLAG_RD


def _roundtrip(records, rcode=dw.NOERROR):
    query = dw.parse_message(dw.build_query("example.com", dw.A, 7))
    return dw.parse_message(dw.build_response(query, rcode, records))


def test_response_roundtrip_all_types():
    records = [
        dw.Record("example.com", dw.A, 300, "192.0.2.1"),
        dw.Record("example.com", dw.AAAA, 300, "2001:db8::1"),
        dw.Record("www.example.com", dw.CNAME, 60, "example.com"),
        dw.Record("example.com", dw.NS, 3600, "ns1.example.net"),
        dw.Record("example.com", dw.MX, 3600, (10, "mail.example.com")),
        dw.Record("example.com", dw.TXT, 300, ("v=spf1 -all", "second")),
        dw.Record("example.com", dw.SOA, 300, ("ns1.example.net", "hostmaster.example.com", 1, 2, 3, 4, 5)),
        dw.Record("example.com", 99, 300, b"\x01\x02"),
    ]
    reply = _roundtrip(records)
    assert reply.is_response and reply.id == 7 and reply.rcode == dw.NOERROR
    assert [r.data for r in reply.answers] == [r.data for r in records]
    assert [r.type_name for r in reply.answers] == ["A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "TYPE99"]


def test_long_txt_is_split_into_255_byte_strings():
    reply = _roundtrip([dw.Record("example.com", dw.TXT, 300, "x" * 600)])
    assert [len(s) for s in reply.answers[0].data] == [255, 255, 90]


def test_rcode_and_truncation():
    query = dw.parse_message(dw.build_query("nope.example.com", dw.A, 9))
    reply = dw.parse_message(dw.build_response(query, dw.NXDOMAIN))
    assert reply.rcode == dw.NXDOMAIN and reply.rcode_name == "NXDOMAIN"
    reply = dw.parse_message(dw.build_response(query, truncated=True, answers=[]))
    assert reply.truncated


def test_name_compression_is_followed():
    # header, question example.com A, answer whose name is a pointer to offset 12
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 9])
    cname = b"\x03www\xc0\x0c" + struct.pack("!HHIH", dw.CNAME, 1, 60, 2) + b"\xc0\x0c"
    msg = dw.parse_message(header[:6] + struct.pack("!H", 2) + header[8:] + question + answer + cname)
    assert msg.answers[0].name == "example.com" and msg.answers[0].data == "192.0.2.9"
    assert msg.answers[1].name == "www.example.com" and msg.answers[1].data == "example.com"


def test_names_are_lowercased():
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0)
    msg = dw.parse_message(header + b"\x07ExAmPlE\x03CoM\x00" + struct.pack("!HH", 1, 1))
    assert msg.questions[0].name == "example.com"


def test_edns_extended_rcode():
    header = struct.pack("!HHHHHH", 1, 0x8180, 0, 0, 0, 1)
    opt = b"\x00" + struct.pack("!HHIH", dw.OPT, 1232, 1 << 24, 0)
    assert dw.parse_message(header + opt).rcode == 16  # BADVERS


@pytest.mark.parametrize(
    "data",
    [
        b"\x00" * 5,
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x07exam",
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01",  # pointer loop
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\xff",  # pointer past the end
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x80abc",  # reserved label type
        struct.pack("!HHHHHH", 1, 0x8000, 0, 1, 0, 0) + b"\x00" + struct.pack("!HHIH", 1, 1, 0, 4) + b"\x01",
        struct.pack("!HHHHHH", 1, 0x8000, 0, 1, 0, 0) + b"\x00" + struct.pack("!HHIH", 1, 1, 0, 3) + b"\x01\x02\x03",
        struct.pack("!HHHHHH", 1, 0x8000, 0, 1, 0, 0) + b"\x00" + struct.pack("!HH", 1, 1),
    ],
)
def test_malformed_messages_raise(data):
    with pytest.raises(dw.DNSFormatError):
        dw.parse_message(data)
