// The Enhanced Interior Gateway Routing Protocol: upstream/print-eigrp.c of tcpdump 4.99.7 written again in Rust.
// Offsets are counted from the first byte the unit is given: a header of 20 bytes (version 0, opcode 1,
// checksum 2, flags 4, seq 8, ack 12, VRID 16, AS 18), then TLVs of a type (2 bytes), a length (2 bytes, these
// four included) and a value.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const HEADER_SIZE: u32 = 20;
const TLV_HEADER_SIZE: u32 = 4;
const INDENT: &str = "\n\t    ";

const OPCODES: [(u32, &str); 6] = [
    (1, "Update"),
    (3, "Query"),
    (4, "Reply"),
    (5, "Hello"),
    (6, "IPX SAP"),
    (7, "Probe"),
];

const FLAGS: [(u32, &str); 4] = [
    (0x01, "Init"),
    (0x02, "Conditionally Received"),
    (0x04, "Restart"),
    (0x08, "End-of-Table"),
];

const GENERAL_PARM: u16 = 0x0001;
const SW_VERSION: u16 = 0x0004;
const IP_INT: u16 = 0x0102;
const IP_EXT: u16 = 0x0103;
const AT_INT: u16 = 0x0202;
const AT_EXT: u16 = 0x0203;
const AT_CABLE_SETUP: u16 = 0x0204;

const TLVS: [(u32, &str); 12] = [
    (0x0001, "General Parameters"),
    (0x0002, "Authentication"),
    (0x0003, "Sequence"),
    (0x0004, "Software Version"),
    (0x0005, "Next Multicast Sequence"),
    (0x0102, "IP Internal routes"),
    (0x0103, "IP External routes"),
    (0x0202, "AppleTalk Internal routes"),
    (0x0203, "AppleTalk External routes"),
    (0x0204, "AppleTalk Cable setup"),
    (0x0302, "IPX Internal routes"),
    (0x0303, "IPX External routes"),
];

const PROTO_IDS: [(u32, &str); 11] = [
    (0x01, "IGRP"),
    (0x02, "EIGRP"),
    (0x03, "Sta\x74ic"),
    (0x04, "RIP"),
    (0x05, "Hello"),
    (0x06, "OSPF"),
    (0x07, "IS-IS"),
    (0x08, "EGP"),
    (0x09, "BGP"),
    (0x0a, "IDRP"),
    (0x0b, "Connected"),
];

// The opcode's name; an unknown one as the short line shows it.
fn opcode_name(opcode: u8) -> String {
    match nd::tok(&OPCODES, u32::from(opcode)) {
        Some(text) => String::from(text),
        None => format!("unknown ({})", opcode),
    }
}

// bittok2str over the header's flags
fn flag_names(flags: u32) -> String {
    let mut out = String::new();
    for &(bit, name) in FLAGS.iter() {
        if flags & bit == bit {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(name);
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

// Whether a TLV's value holds its fixed part; when it does not, says so.
fn long_enough(nd: &mut Nd, value_len: u32, need: u32) -> bool {
    if value_len < need {
        nd_print!(nd, " (too short, < {})", TLV_HEADER_SIZE + need);
        return false;
    }
    true
}

// The last line of a route: the metric's parts, at `at`.
fn metric_print(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let delay = p.be_u32(at)? / 100;
    let bandwidth = p.be_u32(at + 4)?;
    let mtu = p.be_u24(at + 8)?;
    let hopcount = p.u8(at + 11)?;
    let reliability = p.u8(at + 12)?;
    let load = p.u8(at + 13)?;
    nd_print!(
        nd,
        "\n\t      delay {} ms, bandwidth {} Kbps, mtu {}, hop {}, reliability {}, load {}",
        delay,
        bandwidth,
        mtu,
        hopcount,
        reliability,
        load
    );
    Ok(())
}

// The prefix and the next hop of an IP route: the next hop at `value`, the prefix length at `plen_at`, then as
// many bytes of the destination as the length needs. False when the length is illegal.
fn ip_prefix_print(nd: &mut Nd, p: &Packet<'_>, value: usize, plen_at: usize) -> R<bool> {
    let bit_length = p.u8(plen_at)?;
    if bit_length > 32 {
        nd_print!(nd, "\n\t    illegal prefix length {}", bit_length);
        return Ok(false);
    }
    let byte_length = (usize::from(bit_length) + 7) / 8;
    let mut prefix = [0u8; 4];
    prefix[..byte_length].copy_from_slice(p.slice(plen_at + 1, byte_length)?);
    let prefix_text = nd.ipaddr_string(prefix);
    nd_print!(nd, "\n\t    IPv4 prefix: {:>15}/{}, nexthop: ", prefix_text, bit_length);
    if p.be_u32(value)? == 0 {
        nd.print("self");
    } else {
        let nexthop = nd.ipaddr_string(p.ipv4(value)?);
        nd.print(&nexthop);
    }
    Ok(true)
}

// The cable range and the next hop of an AppleTalk route.
fn at_route_print(nd: &mut Nd, p: &Packet<'_>, value: usize, cable_at: usize) -> R<()> {
    let start = p.be_u16(cable_at)?;
    let end = p.be_u16(cable_at + 2)?;
    nd_print!(nd, "\n\t     Cable-Range: {}-{}, nexthop: ", start, end);
    if p.be_u32(value)? == 0 {
        nd.print("self");
    } else {
        let net = p.be_u16(value)?;
        let node = p.be_u16(value + 2)?;
        nd_print!(nd, "{}.{}", net, node);
    }
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if !p.has(0, HEADER_SIZE as usize) {
        nd.print_trunc();
        return Ok(());
    }

    let version = p.u8(0)?;
    if version != 2 {
        nd_print!(nd, "EIGRP version {} packet not supported", version);
        return Ok(());
    }

    let opcode = p.u8(1)?;
    if nd.vflag() < 1 {
        nd_print!(nd, "EIGRP {}, length: {}", opcode_name(opcode), length);
        return Ok(());
    }

    if length < HEADER_SIZE {
        let name = opcode_name(opcode);
        nd_print!(nd, "EIGRP {}, length: {} (too short, < {})", name, length, HEADER_SIZE);
        return Ok(());
    }
    let mut tlen = length - HEADER_SIZE;

    let name = match nd::tok(&OPCODES, u32::from(opcode)) {
        Some(text) => String::from(text),
        None => format!("unknown, type: {}", opcode),
    };
    let checksum = p.be_u16(2)?;
    let flags = flag_names(p.be_u32(4)?);
    let seq = p.be_u32(8)?;
    let ack = p.be_u32(12)?;
    let vrid = p.be_u16(16)?;
    let asn = p.be_u16(18)?;
    nd_print!(
        nd,
        "\n\tEIGRP v{}, opcode: {} ({}), chksum: 0x{:04x}, Flags: [{}]\n\tseq: 0x{:08x}, ack: 0x{:08x}, VRID: {}, AS: {}, length: {}",
        version,
        name,
        opcode,
        checksum,
        flags,
        seq,
        ack,
        vrid,
        asn,
        tlen
    );

    let mut at = HEADER_SIZE as usize;
    while tlen > 0 {
        if !p.has(at, TLV_HEADER_SIZE as usize) {
            nd.print_trunc();
            return Ok(());
        }
        let tlv_type = p.be_u16(at)?;
        let tlv_len = u32::from(p.be_u16(at + 2)?);
        let value = at + TLV_HEADER_SIZE as usize;

        if tlv_len < TLV_HEADER_SIZE || tlv_len > tlen {
            nd.print_unknown_data(p, value, INDENT, tlen);
            return Ok(());
        }

        let tlv_name = nd::tok(&TLVS, u32::from(tlv_type)).unwrap_or("Unknown");
        nd_print!(nd, "\n\t  {} TLV (0x{:04x}), length: {}", tlv_name, tlv_type, tlv_len);

        let value_len = tlv_len - TLV_HEADER_SIZE;
        if !p.has(at, tlv_len as usize) {
            nd.print_trunc();
            return Ok(());
        }

        match tlv_type {
            GENERAL_PARM => {
                if long_enough(nd, value_len, 8) {
                    let holdtime = p.be_u16(value + 6)?;
                    let k = p.slice(value, 5)?;
                    nd_print!(
                        nd,
                        "\n\t    holdtime: {}s, k1 {}, k2 {}, k3 {}, k4 {}, k5 {}",
                        holdtime,
                        k[0],
                        k[1],
                        k[2],
                        k[3],
                        k[4]
                    );
                }
            }
            SW_VERSION => {
                if long_enough(nd, value_len, 4) {
                    let v = p.slice(value, 4)?;
                    nd_print!(nd, "\n\t    IOS version: {}.{}, EIGRP version {}.{}", v[0], v[1], v[2], v[3]);
                }
            }
            IP_INT => {
                if long_enough(nd, value_len, 22) && ip_prefix_print(nd, p, value, value + 20)? {
                    metric_print(nd, p, value + 4)?;
                }
            }
            IP_EXT => {
                if long_enough(nd, value_len, 42) && ip_prefix_print(nd, p, value, value + 40)? {
                    let router = nd.ipaddr_string(p.ipv4(value + 4)?);
                    let origin_as = p.be_u32(value + 8)?;
                    let proto = nd::tok(&PROTO_IDS, u32::from(p.u8(value + 22)?)).unwrap_or("unknown");
                    let route_flags = p.u8(value + 23)?;
                    let tag = p.be_u32(value + 12)?;
                    let metric = p.be_u32(value + 16)?;
                    nd_print!(
                        nd,
                        "\n\t      origin-router {}, origin-as {}, origin-proto {}, flags [0x{:02x}], tag 0x{:08x}, metric {}",
                        router,
                        origin_as,
                        proto,
                        route_flags,
                        tag,
                        metric
                    );
                    metric_print(nd, p, value + 24)?;
                }
            }
            AT_CABLE_SETUP => {
                if long_enough(nd, value_len, 8) {
                    let start = p.be_u16(value)?;
                    let end = p.be_u16(value + 2)?;
                    let router = p.be_u32(value + 4)?;
                    nd_print!(nd, "\n\t    Cable-range: {}-{}, Router-ID {}", start, end, router);
                }
            }
            AT_INT => {
                if long_enough(nd, value_len, 24) {
                    at_route_print(nd, p, value, value + 20)?;
                    metric_print(nd, p, value + 4)?;
                }
            }
            AT_EXT => {
                if long_enough(nd, value_len, 40) {
                    at_route_print(nd, p, value, value + 36)?;
                    let router = p.be_u32(value + 4)?;
                    let origin_as = p.be_u32(value + 8)?;
                    let proto = nd::tok(&PROTO_IDS, u32::from(p.u8(value + 16)?)).unwrap_or("unknown");
                    let route_flags = p.u8(value + 17)?;
                    let tag = p.be_u32(value + 12)?;
                    let metric = p.be_u16(value + 18)?;
                    nd_print!(
                        nd,
                        "\n\t      origin-router {}, origin-as {}, origin-proto {}, flags [0x{:02x}], tag 0x{:08x}, metric {}",
                        router,
                        origin_as,
                        proto,
                        route_flags,
                        tag,
                        metric
                    );
                    metric_print(nd, p, value + 20)?;
                }
            }
            _ => {
                if nd.vflag() <= 1 {
                    nd.print_unknown_data(p, value, INDENT, value_len);
                }
            }
        }
        if nd.vflag() > 1 {
            nd.print_unknown_data(p, value, INDENT, value_len);
        }

        at += tlv_len as usize;
        tlen -= tlv_len;
    }
    Ok(())
}
