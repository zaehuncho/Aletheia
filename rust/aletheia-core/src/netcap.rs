//! Network capture for a run (T08 §4.14).
//!
//! A job that turns guest networking on keeps one capture, and an analyst may
//! bring their own. Both are hostile input. This module holds what every part
//! of network capture shares:
//!
//! - [`pcap`]: a bounded pcap and pcapng reader and a pcap writer (T08-P6).
//! - [`Limits`]: the file, packet and per-stream budgets of §4.14, plus the
//!   structural budgets the reader needs. Budgets come from the caller, never
//!   from the file.
//! - [`LinkType`] and [`stream_key`]: the link-layer types a capture names and
//!   the TCP or UDP stream a frame belongs to, found from its IPv4 or IPv6
//!   header. The reader charges each packet to its stream so a stream's bytes
//!   stay under [`Limits::stream_bytes`]; drops are counted, never silent.
//!
//! TCP reassembly, simulated services (`netcap::sim`) and stream decryption
//! (`netcap::decrypt`) come in T08-M18. Nothing here opens a socket.

pub mod pcap;

pub use pcap::{
    BlockProblem, ByteOrder, Completeness, Diagnostic, DropCount, Drops, Fcs, FileOptions, Format,
    Interface, LimitKind, OptionProblem, Packet, Pcap, PcapError, Reader, RecordError, Resolution,
    Secrets, Section, Statement, Stream, Timestamp, TsResolution, WriteError, Writer, write_pcap,
};

use serde::{Serialize, Serializer};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MIB: u64 = 1024 * 1024;

/// Reader and writer budgets. T08 §4.14 sets the file, packet and stream
/// budgets; the others are chosen here and say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// Whole capture file. 256 MiB (§4.14). A larger file is refused.
    pub file_bytes: u64,
    /// Packets kept. 1,000,000 (§4.14). Later packets are counted as dropped.
    pub packets: u64,
    /// Captured bytes kept per stream, link-layer headers included, so the
    /// payload a later reassembler sees stays below it. 64 MiB (§4.14).
    pub stream_bytes: u64,
    /// Distinct streams tracked. Not in §4.14; chosen as 65,536. Packets of
    /// further streams are counted as dropped.
    pub streams: usize,
    /// One packet's captured length. Not in §4.14; 262,144 is libpcap's
    /// largest snapshot length.
    pub packet_bytes: u32,
    /// One pcapng block, framing included. Not in §4.14; chosen as 16 MiB,
    /// room for a largest packet and for a decryption-secrets block.
    pub block_bytes: u32,
    /// pcapng sections. Not in §4.14; chosen as 1,024.
    pub sections: usize,
    /// Interfaces across all sections. Not in §4.14; chosen as 4,096.
    pub interfaces: usize,
    /// Decryption Secrets Blocks kept. Not in §4.14; chosen as 1,024.
    pub secrets: usize,
    /// Secrets bytes kept across those blocks. Not in §4.14; chosen as 16 MiB.
    pub secrets_bytes: u64,
    /// Bytes kept of one string option (interface name, comment, ...) before
    /// control characters are escaped. Not in §4.14; chosen as 256.
    pub string_bytes: usize,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        file_bytes: 256 * MIB,
        packets: 1_000_000,
        stream_bytes: 64 * MIB,
        streams: 65_536,
        packet_bytes: 262_144,
        block_bytes: 16 * 1024 * 1024,
        sections: 1024,
        interfaces: 4096,
        secrets: 1024,
        secrets_bytes: 16 * MIB,
        string_bytes: 256,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A pcap `LINKTYPE_*` value (draft-ietf-opsawg-pcaplinktype). Any 16-bit
/// value is carried; [`LinkType::is_decodable`] says whether [`stream_key`]
/// understands its frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkType(pub u16);

impl LinkType {
    /// BSD loopback: a 4-octet address family in the capturing host's order.
    pub const NULL: Self = Self(0);
    pub const ETHERNET: Self = Self(1);
    /// Raw IP; the version nibble says IPv4 or IPv6.
    pub const RAW: Self = Self(101);
    /// OpenBSD loopback: a 4-octet address family in network order.
    pub const LOOP: Self = Self(108);
    /// Linux cooked capture, 16-octet header.
    pub const LINUX_SLL: Self = Self(113);
    pub const IPV4: Self = Self(228);
    pub const IPV6: Self = Self(229);
    /// Linux cooked capture v2, 20-octet header.
    pub const LINUX_SLL2: Self = Self(276);

    /// The registry name for the types [`stream_key`] decodes.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::NULL => "NULL",
            Self::ETHERNET => "ETHERNET",
            Self::RAW => "RAW",
            Self::LOOP => "LOOP",
            Self::LINUX_SLL => "LINUX_SLL",
            Self::IPV4 => "IPV4",
            Self::IPV6 => "IPV6",
            Self::LINUX_SLL2 => "LINUX_SLL2",
            _ => return None,
        })
    }

    pub const fn is_decodable(self) -> bool {
        self.name().is_some()
    }
}

impl fmt::Display for LinkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "LINKTYPE_{name} ({})", self.0),
            None => write!(f, "link type {}", self.0),
        }
    }
}

impl Serialize for LinkType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.0)
    }
}

/// The transport protocols streams are kept for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    /// The IP protocol number.
    pub const fn protocol(self) -> u8 {
        match self {
            Self::Tcp => IP_PROTOCOL_TCP,
            Self::Udp => IP_PROTOCOL_UDP,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Endpoint {
    pub addr: IpAddr,
    pub port: u16,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.addr {
            IpAddr::V4(addr) => write!(f, "{addr}:{}", self.port),
            IpAddr::V6(addr) => write!(f, "[{addr}]:{}", self.port),
        }
    }
}

/// One bidirectional stream: both directions of a TCP connection or a UDP
/// exchange share a key, because `low` is the smaller endpoint and `high`
/// the larger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct StreamKey {
    pub transport: Transport,
    pub low: Endpoint,
    pub high: Endpoint,
}

impl StreamKey {
    pub fn new(transport: Transport, a: Endpoint, b: Endpoint) -> Self {
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        Self {
            transport,
            low,
            high,
        }
    }
}

impl fmt::Display for StreamKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        write!(f, "{name} {} <-> {}", self.low, self.high)
    }
}

const IP_PROTOCOL_TCP: u8 = 6;
const IP_PROTOCOL_UDP: u8 = 17;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
/// 802.1Q tags read before giving up on a frame.
const MAX_VLAN_TAGS: usize = 2;
/// IPv6 extension headers read before giving up on a packet.
const MAX_EXTENSION_HEADERS: usize = 8;
/// `ARPHRD_NETLINK`: a Linux cooked header whose protocol field is a netlink
/// protocol, not an EtherType.
const ARPHRD_NETLINK: u16 = 824;
const AF_INET: u32 = 2;
/// NetBSD, OpenBSD and BSD/OS; FreeBSD; Darwin. All three mean IPv6.
const AF_INET6: [u32; 3] = [24, 28, 30];

/// The TCP or UDP stream `frame` belongs to, or `None` when its link type is
/// not decodable, it is not IPv4 or IPv6, it is a later IP fragment, or its
/// headers are cut short. Reads at most a few headers, with every offset
/// checked; never panics.
pub fn stream_key(link_type: LinkType, frame: &[u8]) -> Option<StreamKey> {
    match link_type {
        LinkType::ETHERNET => ethernet(frame),
        LinkType::NULL | LinkType::LOOP => {
            let family: [u8; 4] = frame.get(..4)?.try_into().ok()?;
            let (le, be) = (u32::from_le_bytes(family), u32::from_be_bytes(family));
            let packet = frame.get(4..)?;
            if le == AF_INET || be == AF_INET {
                ipv4(packet)
            } else if AF_INET6.contains(&le) || AF_INET6.contains(&be) {
                ipv6(packet)
            } else {
                None
            }
        }
        LinkType::RAW => match frame.first()? >> 4 {
            4 => ipv4(frame),
            6 => ipv6(frame),
            _ => None,
        },
        LinkType::IPV4 => ipv4(frame),
        LinkType::IPV6 => ipv6(frame),
        LinkType::LINUX_SLL => {
            if be16(frame, 2)? == ARPHRD_NETLINK {
                return None;
            }
            network(be16(frame, 14)?, frame.get(16..)?)
        }
        LinkType::LINUX_SLL2 => {
            if be16(frame, 8)? == ARPHRD_NETLINK {
                return None;
            }
            network(be16(frame, 0)?, frame.get(20..)?)
        }
        _ => None,
    }
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let pair: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(pair))
}

fn ethernet(frame: &[u8]) -> Option<StreamKey> {
    let mut ethertype = be16(frame, 12)?;
    let mut at = 14;
    for _ in 0..MAX_VLAN_TAGS {
        if ethertype != ETHERTYPE_VLAN && ethertype != ETHERTYPE_QINQ {
            break;
        }
        ethertype = be16(frame, at + 2)?;
        at += 4;
    }
    network(ethertype, frame.get(at..)?)
}

fn network(ethertype: u16, packet: &[u8]) -> Option<StreamKey> {
    match ethertype {
        ETHERTYPE_IPV4 => ipv4(packet),
        ETHERTYPE_IPV6 => ipv6(packet),
        _ => None,
    }
}

fn ipv4(packet: &[u8]) -> Option<StreamKey> {
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(first & 0x0F) * 4;
    if header_len < 20 || packet.len() < header_len {
        return None;
    }
    if be16(packet, 6)? & 0x1FFF != 0 {
        return None; // a later fragment carries no ports
    }
    let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
    transport(
        packet[9],
        IpAddr::V4(Ipv4Addr::from(src)),
        IpAddr::V4(Ipv4Addr::from(dst)),
        packet.get(header_len..)?,
    )
}

fn ipv6(packet: &[u8]) -> Option<StreamKey> {
    if *packet.first()? >> 4 != 6 || packet.len() < 40 {
        return None;
    }
    let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
    let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    let mut next = packet[6];
    let mut at = 40usize;
    for _ in 0..MAX_EXTENSION_HEADERS {
        match next {
            // Hop-by-Hop, Routing, Destination Options: length in 8-octet
            // units, not counting the first 8.
            0 | 43 | 60 => {
                let header = packet.get(at..at.checked_add(2)?)?;
                next = header[0];
                at = at.checked_add((usize::from(header[1]) + 1) * 8)?;
            }
            // Fragment: fixed 8 octets; only the first fragment has ports.
            44 => {
                let header = packet.get(at..at.checked_add(8)?)?;
                if be16(header, 2)? & 0xFFF8 != 0 {
                    return None;
                }
                next = header[0];
                at = at.checked_add(8)?;
            }
            // Authentication Header: length in 4-octet units, minus 2.
            51 => {
                let header = packet.get(at..at.checked_add(2)?)?;
                next = header[0];
                at = at.checked_add((usize::from(header[1]) + 2) * 4)?;
            }
            _ => break,
        }
    }
    transport(
        next,
        IpAddr::V6(Ipv6Addr::from(src)),
        IpAddr::V6(Ipv6Addr::from(dst)),
        packet.get(at..)?,
    )
}

fn transport(protocol: u8, src: IpAddr, dst: IpAddr, segment: &[u8]) -> Option<StreamKey> {
    let transport = match protocol {
        IP_PROTOCOL_TCP => Transport::Tcp,
        IP_PROTOCOL_UDP => Transport::Udp,
        _ => return None,
    };
    let sport = be16(segment, 0)?;
    let dport = be16(segment, 2)?;
    Some(StreamKey::new(
        transport,
        Endpoint {
            addr: src,
            port: sport,
        },
        Endpoint {
            addr: dst,
            port: dport,
        },
    ))
}

/// A string from a capture, as a label: cut at the first zero octet (pcapng
/// strings may end in one) and at `max` bytes, invalid UTF-8 replaced, and
/// control characters escaped.
pub(crate) fn label(raw: &[u8], max: usize) -> String {
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    let raw = &raw[..end.min(max)];
    let mut text = String::with_capacity(raw.len());
    for character in String::from_utf8_lossy(raw).chars() {
        if character.is_control() {
            text.extend(character.escape_unicode());
        } else {
            text.push(character);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUEST: [u8; 4] = [10, 0, 2, 15];
    const SERVER: [u8; 4] = [192, 0, 2, 10];

    fn ipv4_packet(protocol: u8, src: [u8; 4], dst: [u8; 4], segment: &[u8]) -> Vec<u8> {
        let mut out = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0];
        out.extend_from_slice(&src);
        out.extend_from_slice(&dst);
        out.extend_from_slice(segment);
        out
    }

    fn ipv6_packet(next: u8, low: u8, high: u8, rest: &[u8]) -> Vec<u8> {
        let mut out = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        addr[15] = low;
        out.extend_from_slice(&addr);
        addr[15] = high;
        out.extend_from_slice(&addr);
        out.extend_from_slice(rest);
        out
    }

    fn ports(sport: u16, dport: u16) -> Vec<u8> {
        let mut out = sport.to_be_bytes().to_vec();
        out.extend_from_slice(&dport.to_be_bytes());
        out.extend_from_slice(&[0; 16]);
        out
    }

    fn ethernet_frame(ethertype: u16, tags: &[u16], payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 12];
        for &tag in tags {
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&[0, 100]);
        }
        out.extend_from_slice(&ethertype.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn v4(addr: [u8; 4], port: u16) -> Endpoint {
        Endpoint {
            addr: IpAddr::V4(Ipv4Addr::from(addr)),
            port,
        }
    }

    fn v6(last: u8, port: u16) -> Endpoint {
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        addr[15] = last;
        Endpoint {
            addr: IpAddr::V6(Ipv6Addr::from(addr)),
            port,
        }
    }

    #[test]
    fn both_directions_share_one_key() {
        let out = ipv4_packet(6, GUEST, SERVER, &ports(49152, 443));
        let back = ipv4_packet(6, SERVER, GUEST, &ports(443, 49152));
        let key = stream_key(LinkType::IPV4, &out).unwrap();
        assert_eq!(key, stream_key(LinkType::IPV4, &back).unwrap());
        assert_eq!(key.transport, Transport::Tcp);
        assert_eq!(key.low, v4(GUEST, 49152));
        assert_eq!(key.high, v4(SERVER, 443));
        assert_eq!(key.to_string(), "tcp 10.0.2.15:49152 <-> 192.0.2.10:443");
    }

    #[test]
    fn link_layers_lead_to_the_same_stream() {
        let packet = ipv4_packet(17, GUEST, SERVER, &ports(53000, 53));
        let expected = StreamKey::new(Transport::Udp, v4(GUEST, 53000), v4(SERVER, 53));

        let mut null_le = 2u32.to_le_bytes().to_vec();
        null_le.extend_from_slice(&packet);
        let mut loop_be = 2u32.to_be_bytes().to_vec();
        loop_be.extend_from_slice(&packet);
        let mut sll = vec![0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
        sll.extend_from_slice(&packet);
        let mut sll2 = vec![
            0x08, 0x00, 0, 0, 0, 0, 0, 3, 0, 1, 4, 6, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        sll2.extend_from_slice(&packet);

        for (link_type, frame) in [
            (LinkType::ETHERNET, ethernet_frame(0x0800, &[], &packet)),
            (
                LinkType::ETHERNET,
                ethernet_frame(0x0800, &[0x8100], &packet),
            ),
            (
                LinkType::ETHERNET,
                ethernet_frame(0x0800, &[0x88A8, 0x8100], &packet),
            ),
            (LinkType::RAW, packet.clone()),
            (LinkType::IPV4, packet.clone()),
            (LinkType::NULL, null_le.clone()),
            (LinkType::NULL, loop_be.clone()),
            (LinkType::LOOP, loop_be),
            (LinkType::LINUX_SLL, sll.clone()),
            (LinkType::LINUX_SLL2, sll2),
        ] {
            assert_eq!(stream_key(link_type, &frame), Some(expected), "{link_type}");
        }

        // Three VLAN tags is more than the reader follows.
        let deep = ethernet_frame(0x0800, &[0x8100, 0x8100, 0x8100], &packet);
        assert_eq!(stream_key(LinkType::ETHERNET, &deep), None);
        // A netlink cooked header carries no EtherType.
        sll[2..4].copy_from_slice(&ARPHRD_NETLINK.to_be_bytes());
        assert_eq!(stream_key(LinkType::LINUX_SLL, &sll), None);
        // Link types the reader does not decode give no stream.
        assert_eq!(stream_key(LinkType(147), &null_le), None);
    }

    #[test]
    fn ipv6_extension_headers_are_followed() {
        let expected = StreamKey::new(Transport::Tcp, v6(0x15, 50000), v6(0x80, 80));
        let plain = ipv6_packet(6, 0x15, 0x80, &ports(50000, 80));
        assert_eq!(stream_key(LinkType::IPV6, &plain), Some(expected));

        // Hop-by-Hop (8 octets) then Destination Options (16 octets).
        let mut chained = vec![60, 0, 1, 4, 0, 0, 0, 0, 6, 1];
        chained.extend_from_slice(&[0; 14]);
        chained.extend_from_slice(&ports(50000, 80));
        let packet = ipv6_packet(0, 0x15, 0x80, &chained);
        assert_eq!(stream_key(LinkType::RAW, &packet), Some(expected));

        // A first fragment has ports; a later one does not.
        let mut first = vec![17, 0, 0, 1, 0, 0, 0, 7];
        first.extend_from_slice(&ports(53, 5300));
        let packet = ipv6_packet(44, 0xa, 0xb, &first);
        assert_eq!(
            stream_key(LinkType::IPV6, &packet),
            Some(StreamKey::new(Transport::Udp, v6(0xa, 53), v6(0xb, 5300)))
        );
        let mut later = vec![17, 0, 0, 0x08, 0, 0, 0, 7];
        later.extend_from_slice(&ports(53, 5300));
        assert_eq!(
            stream_key(LinkType::IPV6, &ipv6_packet(44, 0xa, 0xb, &later)),
            None
        );

        // Nine Hop-by-Hop headers exceed the extension-header budget.
        let mut many = Vec::new();
        for _ in 0..9 {
            many.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        }
        many.extend_from_slice(&ports(1, 2));
        assert_eq!(
            stream_key(LinkType::IPV6, &ipv6_packet(0, 1, 2, &many)),
            None
        );
        // An extension length that runs past the packet.
        let past = ipv6_packet(0, 1, 2, &[6, 255]);
        assert_eq!(stream_key(LinkType::IPV6, &past), None);
    }

    #[test]
    fn ipv4_fragments_options_and_short_headers() {
        let mut later = ipv4_packet(6, GUEST, SERVER, &ports(1, 2));
        later[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        assert_eq!(stream_key(LinkType::IPV4, &later), None);

        // IHL 6: one option word before the ports.
        let mut options = ipv4_packet(17, GUEST, SERVER, &[]);
        options[0] = 0x46;
        options.extend_from_slice(&[1, 1, 1, 0]);
        options.extend_from_slice(&ports(7, 9));
        assert_eq!(
            stream_key(LinkType::IPV4, &options),
            Some(StreamKey::new(Transport::Udp, v4(GUEST, 7), v4(SERVER, 9)))
        );

        let whole = ipv4_packet(6, GUEST, SERVER, &ports(1, 2));
        for cut in 0..24 {
            assert_eq!(stream_key(LinkType::IPV4, &whole[..cut]), None, "cut {cut}");
        }
        let mut bad_ihl = whole.clone();
        bad_ihl[0] = 0x44;
        assert_eq!(stream_key(LinkType::IPV4, &bad_ihl), None);
        // ICMP has no ports and no stream.
        assert_eq!(
            stream_key(LinkType::IPV4, &ipv4_packet(1, GUEST, SERVER, &ports(1, 2))),
            None
        );
    }

    #[test]
    fn labels_stop_at_zero_and_escape_controls() {
        assert_eq!(label(b"eth0\0junk", 64), "eth0");
        assert_eq!(label(b"a\x1b[31mb\n", 64), "a\\u{1b}[31mb\\u{a}");
        assert_eq!(label(b"abcdef", 3), "abc");
        assert_eq!(label(b"\xff\xfe", 8), "\u{fffd}\u{fffd}");
    }

    #[test]
    fn link_type_names() {
        assert_eq!(LinkType::ETHERNET.to_string(), "LINKTYPE_ETHERNET (1)");
        assert_eq!(LinkType(147).to_string(), "link type 147");
        assert!(LinkType::LINUX_SLL2.is_decodable());
        assert!(!LinkType(105).is_decodable());
    }
}
