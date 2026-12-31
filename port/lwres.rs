// The BIND9 lightweight resolver protocol printer: upstream/print-lwres.c in safe Rust.

use nd::{nd_print, tok, Nd, Packet, Trunc, R};

const OPCODE_NOOP: u32 = 0x0000_0000;
const OPCODE_GETADDRSBYNAME: u32 = 0x0001_0001;
const OPCODE_GETNAMEBYADDR: u32 = 0x0001_0002;
const OPCODE_GETRDATABYNAME: u32 = 0x0001_0003;

// The fixed header's length.
const HEADER: usize = 28;

const OPCODES: &[(u32, &str)] = &[
    (OPCODE_NOOP, "noop"),
    (OPCODE_GETADDRSBYNAME, "getaddrsbyname"),
    (OPCODE_GETNAMEBYADDR, "getnamebyaddr"),
    (OPCODE_GETRDATABYNAME, "getrdatabyname"),
];

const TYPES: &[(u32, &str)] = &[
    (1, "A"), (2, "NS"), (3, "MD"), (4, "MF"), (5, "CNAME"), (6, "SOA"), (7, "MB"), (8, "MG"),
    (9, "MR"), (10, "NULL"), (11, "WKS"), (12, "PTR"), (13, "HINFO"), (14, "MINFO"), (15, "MX"),
    (16, "TXT"), (17, "RP"), (18, "AFSDB"), (19, "X25"), (20, "ISDN"), (21, "RT"), (22, "NSAP"),
    (23, "NSAP_PTR"), (24, "SIG"), (25, "KEY"), (26, "PX"), (27, "GPOS"), (28, "AAAA"), (29, "LOC"),
    (30, "NXT"), (31, "EID"), (32, "NIMLOC"), (33, "SRV"), (34, "ATMA"), (35, "NAPTR"), (36, "KX"),
    (37, "CERT"), (38, "A6"), (39, "DNAME"), (40, "SINK"), (41, "OPT"), (42, "APL"), (43, "DS"),
    (44, "SSHFP"), (45, "IPSECKEY"), (46, "RRSIG"), (47, "NSEC"), (48, "DNSKEY"), (49, "DHCID"),
    (50, "NSEC3"), (51, "NSEC3PARAM"), (52, "TLSA"), (53, "SMIMEA"), (55, "HIP"), (56, "NINFO"),
    (57, "RKEY"), (58, "TALINK"), (59, "CDS"), (60, "CDNSKEY"), (61, "OPENPGPKEY"), (62, "CSYNC"),
    (63, "ZONEMD"), (64, "SVCB"), (65, "HTTPS"), (99, "SPF"), (100, "UINFO"), (101, "UID"),
    (102, "GID"), (103, "UNSPEC"), (104, "NID"), (105, "L32"), (106, "L64"), (107, "LP"),
    (108, "EUI48"), (109, "EUI64"), (249, "TKEY"), (250, "TSIG"), (251, "IXFR"), (252, "AXFR"),
    (253, "MAILB"), (254, "MAILA"), (255, "ANY"), (256, "URI"), (257, "CAA"), (258, "AVC"),
    (259, "DOA"), (260, "AMTRELAY"), (32768, "TA"), (32769, "DLV"),
];

const CLASSES: &[(u32, &str)] = &[(1, "IN"), (3, "CHAOS"), (4, "HS"), (255, "ANY")];

// Why the body stops before its end.
enum Stop {
    Truncated,
    Invalid,
}

impl From<Trunc> for Stop {
    fn from(_: Trunc) -> Stop {
        Stop::Truncated
    }
}

// A space, l bytes of name, then the byte that should be NUL. Returns the offset after it.
fn name(nd: &mut Nd, p: &Packet<'_>, at: usize, l: usize) -> R<usize> {
    nd.print(" ");
    nd.printn(p, at, l)?;
    if p.u8(at + l)? != 0 {
        nd.print(" (not NUL-terminated!)");
    }
    Ok(at + l + 1)
}

// A name after its 16-bit length.
fn counted_name(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<usize> {
    let l = usize::from(p.be_u16(at)?);
    name(nd, p, at + 2, l)
}

fn hex(nd: &mut Nd, p: &Packet<'_>, at: usize, l: usize) -> R<()> {
    for i in 0..l {
        let b = p.u8(at + i)?;
        nd_print!(nd, "{:02x}", b);
    }
    Ok(())
}

// Binary data after its 16-bit length.
fn counted_hex(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<usize> {
    let l = usize::from(p.be_u16(at)?);
    hex(nd, p, at + 2, l)?;
    Ok(at + 2 + l)
}

fn address(nd: &mut Nd, p: &Packet<'_>, at: usize) -> Result<usize, Stop> {
    let l = usize::from(p.be_u16(at + 4)?);
    let data = at + 6;
    p.slice(data, l)?;
    match p.be_u32(at)? {
        1 => {
            if l < 4 {
                return Err(Stop::Invalid);
            }
            let text = nd.ipaddr_string(p.ipv4(data)?);
            nd_print!(nd, " {}", text);
            Ok(data + 4)
        }
        2 => {
            if l < 16 {
                return Err(Stop::Invalid);
            }
            let text = nd.ip6addr_string(p.ipv6(data)?);
            nd_print!(nd, " {}", text);
            Ok(data + 16)
        }
        family => {
            nd_print!(nd, " {}/", family);
            hex(nd, p, data, l)?;
            Ok(data + l)
        }
    }
}

// The flags word of a body, shown from -vvv on.
fn flags(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    if nd.vflag() > 2 {
        let v = p.be_u32(HEADER)?;
        nd_print!(nd, " flags:0x{:x}", v);
    }
    Ok(())
}

// The record type and, when it is not IN, the class.
fn type_and_class(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let rdtype = u32::from(p.be_u16(HEADER + 6)?);
    match tok(TYPES, rdtype) {
        Some(text) => nd_print!(nd, " {}", text),
        None => nd_print!(nd, " Type{}", rdtype),
    }
    let rdclass = u32::from(p.be_u16(HEADER + 4)?);
    if rdclass != 1 {
        match tok(CLASSES, rdclass) {
            Some(text) => nd_print!(nd, " {}", text),
            None => nd_print!(nd, " Class{}", rdclass),
        }
    }
    Ok(())
}

// A query's body: the offset where it ends, or nothing for an opcode not known.
fn query(nd: &mut Nd, p: &Packet<'_>) -> Result<Option<usize>, Stop> {
    let end = match p.be_u32(12)? {
        OPCODE_NOOP => HEADER,
        OPCODE_GETADDRSBYNAME => {
            p.slice(HEADER + 8, 2)?;
            flags(nd, p)?;
            let v = p.be_u32(HEADER + 4)?;
            match v & 3 {
                1 => nd.print(" IPv4"),
                2 => nd.print(" IPv6"),
                3 => nd.print(" IPv4/6"),
                _ => {}
            }
            if v & !3 != 0 {
                nd_print!(nd, "[0x{:x}]", v);
            }
            let l = usize::from(p.be_u16(HEADER + 8)?);
            name(nd, p, HEADER + 10, l)?
        }
        OPCODE_GETNAMEBYADDR => {
            p.slice(HEADER, 4)?;
            flags(nd, p)?;
            address(nd, p, HEADER + 4)?
        }
        OPCODE_GETRDATABYNAME => {
            p.slice(HEADER + 8, 2)?;
            flags(nd, p)?;
            type_and_class(nd, p)?;
            let l = usize::from(p.be_u16(HEADER + 8)?);
            name(nd, p, HEADER + 10, l)?
        }
        _ => return Ok(None),
    };
    Ok(Some(end))
}

// A response's body, likewise.
fn response(nd: &mut Nd, p: &Packet<'_>) -> Result<Option<usize>, Stop> {
    let end = match p.be_u32(12)? {
        OPCODE_NOOP => HEADER,
        OPCODE_GETADDRSBYNAME => {
            p.slice(HEADER + 8, 2)?;
            flags(nd, p)?;
            let naliases = p.be_u16(HEADER + 4)?;
            let naddrs = p.be_u16(HEADER + 6)?;
            nd_print!(nd, " {}/{}", naliases, naddrs);
            let l = usize::from(p.be_u16(HEADER + 8)?);
            let mut s = name(nd, p, HEADER + 10, l)?;
            for _ in 0..naliases {
                s = counted_name(nd, p, s)?;
            }
            for _ in 0..naddrs {
                s = address(nd, p, s)?;
            }
            s
        }
        OPCODE_GETNAMEBYADDR => {
            p.slice(HEADER + 6, 2)?;
            flags(nd, p)?;
            let naliases = p.be_u16(HEADER + 4)?;
            nd_print!(nd, " {}", naliases);
            let l = usize::from(p.be_u16(HEADER + 6)?);
            let mut s = name(nd, p, HEADER + 8, l)?;
            for _ in 0..naliases {
                s = counted_name(nd, p, s)?;
            }
            s
        }
        OPCODE_GETRDATABYNAME => {
            p.slice(HEADER + 14, 2)?;
            flags(nd, p)?;
            type_and_class(nd, p)?;
            nd.print(" TTL ");
            nd.unsigned_relts_print(p.be_u32(HEADER + 8)?);
            let nrdatas = p.be_u16(HEADER + 12)?;
            let nsigs = p.be_u16(HEADER + 14)?;
            nd_print!(nd, " {}/{}", nrdatas, nsigs);
            let mut s = counted_name(nd, p, HEADER + 16)?;
            for _ in 0..nrdatas {
                s = counted_hex(nd, p, s)?;
            }
            for _ in 0..nsigs {
                s = counted_hex(nd, p, s)?;
            }
            s
        }
        _ => return Ok(None),
    };
    Ok(Some(end))
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    p.slice(26, 2)?;

    nd.print(" lwres");
    let version = p.be_u16(4)?;
    if nd.vflag() != 0 || version != 0 {
        nd_print!(nd, " v{}", version);
    }

    let end = if version != 0 {
        let pkt_len = p.be_u32(0)? as usize;
        p.slice(0, pkt_len)?;
        Some(pkt_len)
    } else {
        let pktflags = p.be_u16(6)?;
        let is_response = pktflags & 1 != 0;
        let opcode = p.be_u32(12)?;
        let mark = if is_response { "" } else { "?" };
        match tok(OPCODES, opcode) {
            Some(text) => nd_print!(nd, " {}{}", text, mark),
            None => nd_print!(nd, " \x230x{:x}{}", opcode, mark),
        }
        if pktflags & !1 != 0 {
            nd_print!(nd, "[0x{:x}]", pktflags);
        }

        if nd.vflag() > 1 {
            nd.print(" (");
            nd_print!(nd, "serial:0x{:x}", p.be_u32(8)?);
            nd_print!(nd, " result:0x{:x}", p.be_u32(16)?);
            nd_print!(nd, " recvlen:{}", p.be_u32(20)?);
            if nd.vflag() > 2 {
                nd_print!(nd, " authtype:0x{:x}", p.be_u16(24)?);
                nd_print!(nd, " authlen:{}", p.be_u16(26)?);
            }
            nd.print(")");
        }

        let body = if is_response { response(nd, p) } else { query(nd, p) };
        match body {
            Ok(end) => end,
            Err(Stop::Truncated) => return Err(Trunc),
            Err(Stop::Invalid) => {
                nd.print_invalid();
                return Ok(());
            }
        }
    };

    // length mismatch
    let claimed = p.be_u32(0)?;
    if claimed != length {
        nd_print!(nd, " [len: {} != {}]", claimed, length);
    }
    if let Some(end) = end {
        if (end as u32) < claimed {
            nd.print("[extra]");
        }
    }
    Ok(())
}
