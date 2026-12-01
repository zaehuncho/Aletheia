"""Hand-assemble the netcap fixtures for src/netcap/pcap.rs (T08-P6).

Every byte is written out here, independently of the Rust reader and writer.
Layouts come from the published specifications:

- pcap: draft-ietf-opsawg-pcap-04, sections 4 (File Header) and 5 (Packet
  Record).
- pcapng: draft-ietf-opsawg-pcapng-03, sections 3 (blocks, options) and 4
  (SHB, IDB, EPB, SPB, NRB, ISB, DSB, Custom Block), and Appendix A (the
  obsolete Packet Block).
- Link-layer headers: draft-ietf-opsawg-pcaplinktype-06 for the numbers and
  the tcpdump.org LINKTYPE_NULL, LINKTYPE_LINUX_SLL and LINKTYPE_LINUX_SLL2
  pages for the headers.

The fixtures:

- golden.pcap: little-endian, microsecond pcap 2.4, Ethernet, snaplen 128,
  five packets. The Rust writer must reproduce it byte for byte.
- golden.pcapng: the same five packets as Enhanced Packet Blocks in one
  little-endian section, with options, a Name Resolution Block, a Decryption
  Secrets Block and an Interface Statistics Block between them. Written back
  as pcap it must equal golden.pcap.
- multi_section.pcapng: a big-endian section (minor version 2) with raw-IP
  and Linux SLL2 interfaces, nanosecond and 2^-10 timestamp resolutions, an
  if_tsoffset, an obsolete Packet Block, a packet for an interface the
  section lacks and a Custom Block; then a little-endian section with a
  LINKTYPE_NULL interface, a Simple Packet Block and a private-use link type.
- nanos_be.pcap: big-endian, nanosecond pcap 2.4 with Linux SLL headers.

IP, TCP and UDP checksums are left at zero except the IPv4 header checksum;
nothing in the reader checks them. The script prints every block's offset and
length; the Rust tests pin those numbers.

Run from this directory:  python -I make_fixtures.py
"""

import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent

GUEST_MAC = bytes.fromhex("525400123456")
GATEWAY_MAC = bytes.fromhex("525400123502")
BROADCAST_MAC = b"\xff" * 6

SYN = 0x02
ACK = 0x10
PSH = 0x08


def ip4(text):
    return bytes(int(part) for part in text.split("."))


def ip6(groups):
    """Eight 16-bit groups, written out so no address parser is involved."""
    assert len(groups) == 8
    return struct.pack(">8H", *groups)


def ipv4_checksum(header):
    total = 0
    for index in range(0, len(header), 2):
        total += (header[index] << 8) | header[index + 1]
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(src, dst, protocol, payload, ident):
    header = bytearray(
        struct.pack(
            ">BBHHHBBH4s4s",
            0x45,  # version 4, IHL 5
            0,
            20 + len(payload),
            ident,
            0x4000,  # don't fragment, offset 0
            64,
            protocol,
            0,
            ip4(src),
            ip4(dst),
        )
    )
    struct.pack_into(">H", header, 10, ipv4_checksum(header))
    return bytes(header) + payload


def ipv6(src, dst, next_header, payload):
    return (
        struct.pack(">IHBB16s16s", 0x60000000, len(payload), next_header, 64, src, dst)
        + payload
    )


def hop_by_hop(next_header):
    # Next Header, Hdr Ext Len 0 (8 octets), then a PadN option of 4 octets.
    return struct.pack(">BB", next_header, 0) + bytes([1, 4, 0, 0, 0, 0])


def tcp(sport, dport, seq, ack, flags, payload=b""):
    return (
        struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
        + payload
    )


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def ethernet(dst, src, ethertype, payload, vlan=None):
    if vlan is None:
        return dst + src + struct.pack(">H", ethertype) + payload
    return dst + src + struct.pack(">HHH", 0x8100, vlan, ethertype) + payload


def linux_sll(protocol, payload):
    # packet type 0 (to us), ARPHRD_ETHER 1, address length 6, address padded to 8.
    return struct.pack(">HHH8sH", 0, 1, 6, GATEWAY_MAC, protocol) + payload


def linux_sll2(protocol, payload):
    # protocol, reserved, interface index 3, ARPHRD_ETHER, packet type 4 (sent
    # by us), address length 6, address padded to 8.
    return struct.pack(">HHIHBB8s", protocol, 0, 3, 1, 4, 6, GUEST_MAC) + payload


def arp_request(sender_ip, target_ip):
    return struct.pack(
        ">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, GUEST_MAC, ip4(sender_ip), b"\0" * 6, ip4(target_ip)
    )


DNS_QUERY = (
    struct.pack(">HHHHHH", 0x1A2B, 0x0100, 1, 0, 0, 0)
    + b"\x07example\x04test\x00"
    + struct.pack(">HH", 1, 1)
)

HTTP_REQUEST = (
    b"GET /index.html HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: aletheia-fixture\r\n"
    b"Accept: */*\r\n\r\n"
)

GUEST_V6 = ip6([0x2001, 0x0DB8, 0, 0, 0, 0, 0, 0x15])
SERVER_V6 = ip6([0x2001, 0x0DB8, 0, 0, 0, 0, 0, 0x80])

SNAPLEN = 128

# (seconds, microseconds, full frame). Captured bytes are the first SNAPLEN.
GOLDEN_PACKETS = [
    (
        1700000000,
        1,
        ethernet(
            GATEWAY_MAC,
            GUEST_MAC,
            0x0800,
            ipv4("10.0.2.15", "192.0.2.10", 6, tcp(49152, 443, 0x11223344, 0, SYN), 0x0101),
        ),
    ),
    (
        1700000000,
        250,
        # The reply carries Ethernet padding up to the 60-octet minimum.
        ethernet(
            GUEST_MAC,
            GATEWAY_MAC,
            0x0800,
            ipv4(
                "192.0.2.10",
                "10.0.2.15",
                6,
                tcp(443, 49152, 0x55667788, 0x11223345, SYN | ACK),
                0x0202,
            ),
        )
        + b"\0" * 6,
    ),
    (
        1700000000,
        10000,
        ethernet(
            GATEWAY_MAC,
            GUEST_MAC,
            0x0800,
            ipv4("10.0.2.15", "10.0.2.3", 17, udp(53000, 53, DNS_QUERY), 0x0303),
        ),
    ),
    (
        1700000001,
        500000,
        ethernet(
            GATEWAY_MAC,
            GUEST_MAC,
            0x86DD,
            ipv6(
                GUEST_V6,
                SERVER_V6,
                0,  # Hop-by-Hop Options first
                hop_by_hop(6) + tcp(50000, 80, 1000, 2000, PSH | ACK, HTTP_REQUEST),
            ),
            vlan=100,
        ),
    ),
    (
        1700000002,
        999999,
        ethernet(BROADCAST_MAC, GUEST_MAC, 0x0806, arp_request("10.0.2.15", "10.0.2.2")),
    ),
]


def pad4(data):
    return data + b"\0" * (-len(data) % 4)


class Order:
    def __init__(self, prefix):
        self.prefix = prefix

    def pack(self, fmt, *values):
        return struct.pack(self.prefix + fmt, *values)


LE = Order("<")
BE = Order(">")


def option(order, code, value):
    return order.pack("HH", code, len(value)) + pad4(value)


def options(order, *items):
    return b"".join(items) + order.pack("HH", 0, 0)


def block(order, block_type, body):
    assert len(body) % 4 == 0
    total = len(body) + 12
    return order.pack("II", block_type, total) + body + order.pack("I", total)


def section_header(order, minor, *items):
    body = order.pack("IHHq", 0x1A2B3C4D, 1, minor, -1)
    if items:
        body += options(order, *items)
    return block(order, 0x0A0D0D0A, body)


def interface(order, link_type, snaplen, *items):
    body = order.pack("HHI", link_type, 0, snaplen)
    if items:
        body += options(order, *items)
    return block(order, 1, body)


def enhanced_packet(order, interface_id, units, captured, original, *items):
    body = order.pack("IIIII", interface_id, units >> 32, units & 0xFFFFFFFF, len(captured), original)
    body += pad4(captured)
    if items:
        body += options(order, *items)
    return block(order, 6, body)


def golden_pcap():
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, 1)
    for seconds, micros, frame in GOLDEN_PACKETS:
        captured = frame[:SNAPLEN]
        out += struct.pack("<IIII", seconds, micros, len(captured), len(frame)) + captured
    return out


TLS_KEY_LOG = (
    b"CLIENT_RANDOM "
    + b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    + b" "
    + b"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
    + b"0f1e2d3c4b5a69788796a5b4c3d2e1f0\n"
)


def golden_pcapng():
    blocks = [
        (
            "SHB",
            section_header(
                LE,
                0,
                option(LE, 1, b"golden capture"),
                option(LE, 4, b"make_fixtures.py"),
            ),
        ),
        (
            "IDB",
            interface(LE, 1, SNAPLEN, option(LE, 2, b"eth0"), option(LE, 9, bytes([6]))),
        ),
        # Name Resolution Block holding only nrb_record_end.
        ("NRB", block(LE, 4, LE.pack("HH", 0, 0))),
    ]
    for index, (seconds, micros, frame) in enumerate(GOLDEN_PACKETS):
        captured = frame[:SNAPLEN]
        units = seconds * 1_000_000 + micros
        items = []
        if index == 2:
            items.append(option(LE, 1, b"dns query"))
            items.append(option(LE, 2, LE.pack("I", 1)))  # epb_flags: inbound
        blocks.append(("EPB", enhanced_packet(LE, 0, units, captured, len(frame), *items)))
        if index == 1:
            blocks.append(
                ("DSB", block(LE, 0x0A, LE.pack("II", 0x544C534B, len(TLS_KEY_LOG)) + pad4(TLS_KEY_LOG)))
            )
    last = (GOLDEN_PACKETS[-1][0] * 1_000_000) + GOLDEN_PACKETS[-1][1]
    blocks.append(("ISB", block(LE, 5, LE.pack("III", 0, last >> 32, last & 0xFFFFFFFF))))
    return blocks


def multi_section():
    raw_v6 = ipv6(
        ip6([0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1]),
        ip6([0x2001, 0x0DB8, 0, 0, 0, 0, 0, 2]),
        6,
        tcp(443, 51000, 7, 9, ACK),
    )
    sll2 = linux_sll2(0x0800, ipv4("10.1.1.1", "224.0.0.251", 17, udp(5353, 5353, b"mdns"), 0x0404))
    # Obsolete Packet Block: interface 0 (raw IP), drops count 0xFFFF (unknown).
    nanos = 5_000_000_123
    obsolete = BE.pack("HHIIII", 0, 0xFFFF, nanos >> 32, nanos & 0xFFFFFFFF, len(raw_v6), len(raw_v6))
    obsolete += pad4(raw_v6)
    null_v4 = struct.pack("<I", 2) + ipv4("192.0.2.1", "192.0.2.2", 17, udp(1000, 2000, b"spb!"), 0x0505)
    null_v6 = struct.pack("<I", 30) + ipv6(
        ip6([0x2001, 0x0DB8, 0, 0, 0, 0, 0, 0xA]),
        ip6([0x2001, 0x0DB8, 0, 0, 0, 0, 0, 0xB]),
        17,
        udp(53, 5300, b"v6"),
    )
    private = bytes(range(16))
    return [
        ("SHB-be", section_header(BE, 2)),
        (
            "IDB-raw",
            interface(
                BE,
                101,
                0,
                option(BE, 9, bytes([9])),
                option(BE, 14, BE.pack("q", 1000)),
                option(BE, 2, b"raw0"),
            ),
        ),
        ("IDB-sll2", interface(BE, 276, 65535, option(BE, 9, bytes([0x8A])))),
        # 3 * 1024 + 512 units of 2^-10 s: 3.5 s.
        ("EPB-sll2", enhanced_packet(BE, 1, 3 * 1024 + 512, sll2, len(sll2))),
        ("PB-raw", block(BE, 2, obsolete)),
        ("EPB-unknown-interface", enhanced_packet(BE, 7, 0, b"\xaa\xbb", 2)),
        # Custom Block: Private Enterprise Number, then data.
        ("CB", block(BE, 0x00000BAD, BE.pack("I", 32473) + b"data")),
        ("SHB-le", section_header(LE, 0, option(LE, 3, b"fixture os"))),
        ("IDB-null", interface(LE, 0, 96)),
        ("SPB", block(LE, 3, LE.pack("I", len(null_v4)) + pad4(null_v4))),
        ("IDB-user0", interface(LE, 147, 64)),
        ("EPB-user0", enhanced_packet(LE, 1, 6_000_000, private, len(private))),
        ("EPB-null-v6", enhanced_packet(LE, 0, 7_000_001, null_v6, len(null_v6))),
    ]


def nanos_be_pcap():
    out = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 113)
    frames = [
        (
            1700000100,
            999_999_999,
            linux_sll(0x0800, ipv4("172.16.0.5", "172.16.0.9", 6, tcp(3389, 61000, 1, 1, ACK), 0x0606)),
        ),
        (1700000101, 0, linux_sll(0x0806, arp_request("172.16.0.5", "172.16.0.1"))),
    ]
    for seconds, fraction, frame in frames:
        out += struct.pack(">IIII", seconds, fraction, len(frame), len(frame)) + frame
    return out


def write(name, data):
    (HERE / name).write_bytes(data)
    print(f"{name}: {len(data)} bytes")


def write_blocks(name, blocks):
    data = b""
    for label, raw in blocks:
        print(f"  {label}: offset {len(data)}, length {len(raw)}")
        data += raw
    write(name, data)


def main():
    pcap = golden_pcap()
    offset = 24
    for seconds, micros, frame in GOLDEN_PACKETS:
        captured = min(len(frame), SNAPLEN)
        print(f"  record: offset {offset}, captured {captured}, original {len(frame)}")
        offset += 16 + captured
    write("golden.pcap", pcap)
    write_blocks("golden.pcapng", golden_pcapng())
    write_blocks("multi_section.pcapng", multi_section())
    write("nanos_be.pcap", nanos_be_pcap())


if __name__ == "__main__":
    main()
