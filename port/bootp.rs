// BOOTP and IPv4 DHCP, after upstream/print-bootp.c of tcpdump 4.99.7: the C is the specification.

use alloc::{format, string::String};
use nd::{nd_print, Nd, Packet, R};

const BOOTP_REQUEST: u8 = 1;

// Offsets in the BOOTP message.
const HTYPE: usize = 1;
const HLEN: usize = 2;
const HOPS: usize = 3;
const XID: usize = 4;
const SECS: usize = 8;
const FLAGS: usize = 10;
const CIADDR: usize = 12;
const YIADDR: usize = 16;
const SIADDR: usize = 20;
const GIADDR: usize = 24;
const CHADDR: usize = 28;
const SNAME: usize = 44;
const FILE: usize = 108;
const VEND: usize = 236;

const OP_VALUES: [(u32, &str); 2] = [(1, "Request"), (2, "Reply")];

// The first character of each text says how to print the value.
const TAGS: &[(u32, &str)] = &[
    (0, " PAD"),
    (1, "iSubnet-Mask"),
    (2, "LTime-Zone"),
    (3, "iDefault-Gateway"),
    (4, "iTime-Server"),
    (5, "iIEN-Name-Server"),
    (6, "iDomain-Name-Server"),
    (7, "iLOG"),
    (8, "iCS"),
    (9, "iLPR-Server"),
    (10, "iIM"),
    (11, "iRL"),
    (12, "aHostname"),
    (13, "sBS"),
    (255, " END"),
    (14, "aDP"),
    (15, "aDomain-Name"),
    (16, "iSS"),
    (17, "aRP"),
    (18, "aEP"),
    (19, "BIPF"),
    (20, "BSRT"),
    (21, "pPF"),
    (22, "sRSZ"),
    (23, "bTTL"),
    (24, "lMTU-Timeout"),
    (25, "sMTU-Table"),
    (26, "sMTU"),
    (27, "BLSN"),
    (28, "iBR"),
    (29, "BMD"),
    (30, "BMS"),
    (31, "BRouter-Discovery"),
    (32, "iRSA"),
    (33, "pSta\x74ic-Route"),
    (34, "BUT"),
    (35, "lAT"),
    (36, "BIE"),
    (37, "bTT"),
    (38, "lKI"),
    (39, "BKG"),
    (40, "aYD"),
    (41, "iYS"),
    (42, "iNTP"),
    (43, "bVendor-Option"),
    (44, "iNetbios-Name-Server"),
    (45, "iWDD"),
    (46, "$Netbios-Node"),
    (47, "aNetbios-Scope"),
    (48, "iXFS"),
    (49, "iXDM"),
    (64, "sN+D"),
    (65, "iN+S"),
    (68, "iMH"),
    (69, "iSMTP"),
    (70, "iPOP3"),
    (71, "iNNTP"),
    (72, "iWWW"),
    (73, "iFG"),
    (74, "iIRC"),
    (75, "iSTS"),
    (76, "iSTDA"),
    (50, "iRequested-IP"),
    (51, "lLease-Time"),
    (52, "$OO"),
    (66, "aTFTP"),
    (67, "aBF"),
    (53, " DHCP-Message"),
    (54, "iServer-ID"),
    (55, "bParameter-Request"),
    (56, "aMSG"),
    (57, "sMSZ"),
    (58, "lRN"),
    (59, "lRB"),
    (60, "aVendor-Class"),
    (61, "$Client-ID"),
    (98, "aUAP"),
    (116, "BAuto-Configure"),
    (78, "bSLP-DA"),
    (79, "bSLP-SCOPE"),
    (117, "sNSSEARCH"),
    (77, "$User-Class"),
    (118, "iSUBNET"),
    (121, "$Classless-Sta\x74ic-Route"),
    (249, "$Classless-Sta\x74ic-Route-Microsoft"),
    (143, "$SZTP-Redirect"),
    (150, "iTFTP-Server-Address"),
    (80, "aSLP-NA"),
    (81, "$FQDN"),
    (82, "$Agent-Information"),
    (83, "bARMT"),
    (88, "aTZSTR"),
    (89, "bFQDNS"),
    (90, "bAUTH"),
    (91, "lLast-Transaction-Time"),
    (92, "iAssociated-IP"),
    (93, "sARCH"),
    (94, "bNDI"),
    (97, "bGUID"),
    (95, "aLDAP"),
    (100, "aPOSIX-TZ"),
    (101, "aTZ-Name"),
    (112, "iNI"),
    (113, "aNITAG"),
    (114, "aURL"),
    (161, "aMUD-URL"),
];

const OO_VALUES: [(u32, &str); 3] = [(1, "file"), (2, "sname"), (3, "file+sname")];

const NBO_VALUES: [(u32, &str); 4] = [(1, "b-node"), (2, "p-node"), (4, "m-node"), (8, "h-node")];

const ARP_VALUES: [(u32, &str); 6] = [
    (0x1, "ether"),
    (0x6, "ieee802"),
    (0x7, "arcnet"),
    (0xf, "frelay"),
    (0x17, "strip"),
    (0x18, "ieee1394"),
];

const DHCP_MSG_VALUES: [(u32, &str); 12] = [
    (1, "Discover"),
    (2, "Offer"),
    (3, "Request"),
    (4, "Decline"),
    (5, "ACK"),
    (6, "NACK"),
    (7, "Release"),
    (8, "Inform"),
    (10, "LeaseQuery"),
    (11, "LeaseUnassigned"),
    (12, "LeaseUnknown"),
    (13, "LeaseActive"),
];

const AGENT_VALUES: [(u32, &str); 3] = [(1, "Circuit-ID"), (2, "Remote-ID"), (6, "Subscriber-ID")];

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let op = p.u8(0)?;
    match nd::tok(&OP_VALUES, u32::from(op)) {
        Some(s) => nd_print!(nd, "BOOTP/DHCP, {}", s),
        None => nd_print!(nd, "BOOTP/DHCP, unknown (0x{:02x})", op),
    }

    let htype = p.u8(HTYPE)?;
    let hlen = p.u8(HLEN)?;
    if htype == 1 && hlen == 6 && op == BOOTP_REQUEST {
        let mac = p.mac(CHADDR)?;
        let s = nd.etheraddr_string(mac);
        nd_print!(nd, " from {}", s);
    }

    nd_print!(nd, ", length {}", length);

    if nd.vflag() == 0 {
        return Ok(());
    }

    // A failed ND_TCHECK goes to the C's own trunc label and returns; only a failed GET jumps out.
    if !p.has(SECS, 2) {
        nd.print_trunc();
        return Ok(());
    }

    if htype != 1 {
        nd_print!(nd, ", htype {}", htype);
    }
    if htype != 1 || hlen != 6 {
        nd_print!(nd, ", hlen {}", hlen);
    }

    let hops = p.u8(HOPS)?;
    if hops != 0 {
        nd_print!(nd, ", hops {}", hops);
    }
    let xid = p.be_u32(XID)?;
    if xid != 0 {
        nd_print!(nd, ", xid 0x{:x}", xid);
    }
    let secs = p.be_u16(SECS)?;
    if secs != 0 {
        nd_print!(nd, ", secs {}", secs);
    }

    let flags = p.be_u16(FLAGS)?;
    let names = if flags & 0x8000 != 0 { "Broadcast" } else { "none" };
    nd_print!(nd, ", Flags [{}]", names);
    if nd.vflag() > 1 {
        nd_print!(nd, " (0x{:04x})", flags);
    }

    let addresses = [
        (CIADDR, "Client-IP"),
        (YIADDR, "Your-IP"),
        (SIADDR, "Server-IP"),
        (GIADDR, "Gateway-IP"),
    ];
    for (at, label) in addresses {
        let a = p.ipv4(at)?;
        if a != [0; 4] {
            let s = nd.ipaddr_string(a);
            nd_print!(nd, "\n\t  {} {}", label, s);
        }
    }

    if htype == 1 && hlen == 6 {
        let mac = p.mac(CHADDR)?;
        let s = nd.etheraddr_string(mac);
        nd_print!(nd, "\n\t  Client-Ethernet-Address {}", s);
    }

    for (at, size, label) in [(SNAME, 64, "sname"), (FILE, 128, "file")] {
        if p.u8(at)? != 0 {
            nd_print!(nd, "\n\t  {} \"", label);
            let ended = printztn(nd, p, at, size)?;
            nd.print("\"");
            if !ended {
                nd.print_trunc();
                return Ok(());
            }
        }
    }

    let Ok(magic) = p.slice(VEND, 4) else {
        nd.print_trunc();
        return Ok(());
    };
    if magic ==[99u8, 130, 83, 99] {
        rfc1048_print(nd, p, VEND)?;
    } else if magic == [b'C', b'M', b'U', 0] {
        cmu_print(nd, p, VEND)?;
    } else {
        let ul = p.be_u32(VEND)?;
        if ul != 0 {
            nd_print!(nd, "\n\t  Vendor-\x230x{:x}", ul);
        }
    }
    Ok(())
}

// A string ended by a zero byte in a field of n bytes; false when no end was found.
fn printztn(nd: &mut Nd, p: &Packet<'_>, at: usize, n: usize) -> R<bool> {
    for i in at..at + n {
        if !p.has(i, 1) {
            break;
        }
        let c = p.u8(i)?;
        if c == 0 {
            return Ok(true);
        }
        nd.print_char(c);
    }
    Ok(false)
}

// tok2str with no format of its own: a number sign and the value when the table has no name.
fn number_or_name(table: &[(u32, &str)], v: u8) -> String {
    match nd::tok(table, u32::from(v)) {
        Some(s) => String::from(s),
        None => format!("\x23{}", v),
    }
}

// The format character and the name of a tag.
fn tag_entry<'a>(tag: u8) -> (u8, &'a str) {
    let text = nd::tok(TAGS, u32::from(tag)).unwrap_or("?Unknown");
    (text.as_bytes()[0], &text[1..])
}

fn print_ipaddr(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let a = p.ipv4(at)?;
    let s = nd.ipaddr_string(a);
    nd.print(&s);
    Ok(())
}

fn rfc1048_print(nd: &mut Nd, p: &Packet<'_>, start: usize) -> R<()> {
    let mut at = start;

    nd.print("\n\t  Vendor-rfc1048 Extensions");
    let cookie = p.be_u32(at)?;
    nd_print!(nd, "\n\t    Magic Cookie 0x{:08x}", cookie);
    at += 4;

    while p.has(at, 1) {
        let tag = p.u8(at)?;
        at += 1;
        if (tag == 0 || tag == 255) && nd.vflag() < 3 {
            if tag == 0 {
                continue;
            }
            return Ok(());
        }
        let (mut c, name) = tag_entry(tag);

        let mut len: usize = 0;
        if tag != 0 && tag != 255 {
            len = usize::from(p.u8(at)?);
            at += 1;
        }

        let colon = if len > 0 { ": " } else { "" };
        nd_print!(nd, "\n\t    {} ({}), length {}{}", name, tag, len, colon);

        if tag == 0 && nd.vflag() > 2 {
            let mut ntag: u32 = 1;
            while p.has(at, 1) && p.u8(at)? == 0 {
                at += 1;
                ntag = ntag.wrapping_add(1);
            }
            if ntag > 1 {
                nd_print!(nd, ", occurs {}", ntag);
            }
        }

        if !p.has(at, len) {
            nd.print_trunc();
            return Ok(());
        }

        // DHCP message type
        if tag == 53 && len == 1 {
            let v = p.u8(at)?;
            match nd::tok(&DHCP_MSG_VALUES, u32::from(v)) {
                Some(s) => nd.print(s),
                None => nd_print!(nd, "Unknown ({})", v),
            }
            at += 1;
            continue;
        }

        // Parameter request list
        if tag == 55 {
            let mut idx: u32 = 0;
            while len > 0 {
                let inner = p.u8(at)?;
                at += 1;
                len -= 1;
                let (_, inner_name) = tag_entry(inner);
                if idx % 4 == 0 {
                    nd.print("\n\t      ");
                } else {
                    nd.print(", ");
                }
                nd_print!(nd, "{} ({})", inner_name, inner);
                idx += 1;
            }
            continue;
        }

        // Unknown tags: the format follows from the size.
        if c == b'?' {
            c = if len & 1 != 0 {
                b'b'
            } else if len & 2 != 0 {
                b's'
            } else {
                b'l'
            };
        }
        let mut first = true;
        match c {
            b'a' => {
                nd.print("\"");
                nd.printn(p, at, len)?;
                nd.print("\"");
                at += len;
                len = 0;
            }
            b'i' | b'l' | b'L' => {
                while len >= 4 {
                    if !first {
                        nd.print(",");
                    }
                    if c == b'i' {
                        print_ipaddr(nd, p, at)?;
                    } else if c == b'L' {
                        let v = p.be_s32(at)?;
                        nd_print!(nd, "{}", v);
                    } else {
                        let v = p.be_u32(at)?;
                        nd_print!(nd, "{}", v);
                    }
                    at += 4;
                    len -= 4;
                    first = false;
                }
            }
            b'p' => {
                if len < 8 || len % 8 != 0 {
                    let space = if len == 0 { " " } else { "" };
                    nd_print!(nd, "{}[length != N x 8 bytes]", space);
                    at += len;
                    len = 0;
                } else {
                    while len >= 8 {
                        if !first {
                            nd.print(",");
                        }
                        nd.print("(");
                        print_ipaddr(nd, p, at)?;
                        nd.print(":");
                        at += 4;
                        len -= 4;
                        print_ipaddr(nd, p, at)?;
                        nd.print(")");
                        at += 4;
                        len -= 4;
                        first = false;
                    }
                }
            }
            b's' => {
                while len >= 2 {
                    if !first {
                        nd.print(",");
                    }
                    let v = p.be_u16(at)?;
                    nd_print!(nd, "{}", v);
                    at += 2;
                    len -= 2;
                    first = false;
                }
            }
            b'B' => {
                if len != 1 {
                    nd.print("[length != 1 byte]");
                    nd.print_invalid();
                    at += len;
                    len = 0;
                } else {
                    let v = p.u8(at)?;
                    match v {
                        0 => nd.print("N"),
                        1 => nd.print("Y"),
                        _ => nd_print!(nd, "{}?", v),
                    }
                    at += 1;
                    len -= 1;
                }
            }
            b'$' => special_print(nd, p, tag, &mut at, &mut len)?,
            _ => {
                while len > 0 {
                    if !first {
                        nd.print(if c == b'x' { ":" } else { "." });
                    }
                    let v = p.u8(at)?;
                    if c == b'x' {
                        nd_print!(nd, "{:02x}", v);
                    } else {
                        nd_print!(nd, "{}", v);
                    }
                    at += 1;
                    len -= 1;
                    first = false;
                }
            }
        }
        // Data left over?
        if len != 0 {
            nd_print!(nd, "\n\t  trailing data length {}", len);
            at += len;
        }
    }
    Ok(())
}

// The tags that need code of their own. `at` and `len` are what is left of the option.
fn special_print(nd: &mut Nd, p: &Packet<'_>, tag: u8, at: &mut usize, len: &mut usize) -> R<()> {
    match tag {
        // NetBIOS node type, option overload
        46 | 52 => {
            if *len < 1 {
                nd.print("[length < 1 byte]");
                nd.print_invalid();
                return Ok(());
            }
            let v = p.u8(*at)?;
            *at += 1;
            *len -= 1;
            let table: &[(u32, &str)] = if tag == 46 { &NBO_VALUES } else { &OO_VALUES };
            let text = number_or_name(table, v);
            nd.print(&text);
        }
        // Client FQDN
        81 => {
            if *len < 3 {
                nd.print("[length < 3 bytes]");
                nd.print_invalid();
                *at += *len;
                *len = 0;
                return Ok(());
            }
            let flags = p.u8(*at)?;
            if flags & 0xf0 != 0 {
                nd_print!(nd, "[MBZ nibble 0x{:x} != 0] ", (flags & 0xf0) >> 4);
                nd.print_invalid();
            }
            if flags & 0x0f != 0 {
                nd.print("[");
                for (bit, letter) in [(0x01u8, "S"), (0x02, "O"), (0x04, "E"), (0x08, "N")] {
                    if flags & bit != 0 {
                        nd.print(letter);
                    }
                }
                nd.print("] ");
            }
            *at += 1;
            let rcode1 = p.u8(*at)?;
            let rcode2 = p.u8(*at + 1)?;
            if rcode1 != 0 || rcode2 != 0 {
                nd_print!(nd, "{}/{} ", rcode1, rcode2);
            }
            *at += 2;
            nd.print("\"");
            nd.printn(p, *at, *len - 3)?;
            nd.print("\"");
            *at += *len - 3;
            *len = 0;
        }
        // Client identifier
        61 => {
            if *len < 1 {
                nd.print("[length < 1 byte]");
                nd.print_invalid();
                return Ok(());
            }
            let kind = p.u8(*at)?;
            *at += 1;
            *len -= 1;
            if kind == 0 {
                nd.print("\"");
                nd.printn(p, *at, *len)?;
                nd.print("\"");
                *at += *len;
                *len = 0;
            } else {
                match nd::tok(&ARP_VALUES, u32::from(kind)) {
                    Some(s) => nd_print!(nd, "{} ", s),
                    None => nd_print!(nd, "hardware-type {}, ", kind),
                }
                let mut first = true;
                while *len > 0 {
                    if !first {
                        nd.print(":");
                    }
                    let v = p.u8(*at)?;
                    nd_print!(nd, "{:02x}", v);
                    *at += 1;
                    *len -= 1;
                    first = false;
                }
            }
        }
        // Relay agent information
        82 => {
            while *len >= 2 {
                let subopt = p.u8(*at)?;
                let sublen = p.u8(*at + 1)?;
                *at += 2;
                *len -= 2;
                let name = nd::tok(&AGENT_VALUES, u32::from(subopt)).unwrap_or("Unknown");
                nd_print!(nd, "\n\t      {} SubOption {}, length {}: ", name, subopt, sublen);
                let size = usize::from(sublen);
                if size > *len {
                    nd.print("length goes past end of option");
                    *at += *len;
                    *len = 0;
                    break;
                }
                match subopt {
                    1 | 2 | 6 => nd.printn(p, *at, size)?,
                    _ => {
                        nd.print_unknown_data(p, *at, "\n\t\t", u32::from(sublen));
                    }
                }
                *len -= size;
                *at += size;
            }
        }
        // Classless routes
        121 | 249 => {
            if *len < 5 {
                nd.print("[length < 5 bytes]");
                nd.print_invalid();
                *at += *len;
                *len = 0;
                return Ok(());
            }
            let mut first = true;
            while *len > 0 {
                if !first {
                    nd.print(",");
                }
                let width = p.u8(*at)?;
                *at += 1;
                *len -= 1;
                if width > 32 {
                    nd_print!(nd, "[Mask width ({}) > 32]", width);
                    nd.print_invalid();
                    *at += *len;
                    *len = 0;
                    break;
                }
                let octets = (usize::from(width) + 7) / 8;
                if *len < octets + 4 {
                    nd_print!(nd, "[Remaining length ({}) < {} bytes]", *len, octets + 4);
                    nd.print_invalid();
                    *at += *len;
                    *len = 0;
                    break;
                }
                nd.print("(");
                if width == 0 {
                    nd.print("default");
                } else {
                    for i in 0..octets {
                        if i > 0 {
                            nd.print(".");
                        }
                        let v = p.u8(*at)?;
                        nd_print!(nd, "{}", v);
                        *at += 1;
                    }
                    for _ in octets..4 {
                        nd.print(".0");
                    }
                    nd_print!(nd, "/{}", width);
                }
                nd.print(":");
                print_ipaddr(nd, p, *at)?;
                nd.print(")");
                *at += 4;
                *len -= octets + 4;
                first = false;
            }
        }
        // User class
        77 => {
            let mut number: u32 = 1;
            if *len < 2 {
                nd.print("[length < 2 bytes]");
                nd.print_invalid();
                *at += *len;
                *len = 0;
                return Ok(());
            }
            while *len > 0 {
                let sublen = p.u8(*at)?;
                let size = usize::from(sublen);
                *at += 1;
                *len -= 1;
                nd.print("\n\t      ");
                nd_print!(nd, "instance\x23{}: ", number);
                if sublen == 0 {
                    nd.print("[suboption length == 0]");
                    nd.print_invalid();
                    *at += *len;
                    *len = 0;
                    break;
                }
                if *len < size {
                    nd_print!(nd, "[length {} < suboption length {}", *len, sublen);
                    nd.print_invalid();
                    *at += *len;
                    *len = 0;
                    break;
                }
                nd.print("\"");
                nd.printn(p, *at, size)?;
                nd.print("\"");
                nd_print!(nd, ", length {}", sublen);
                number = number.wrapping_add(1);
                *len -= size;
                *at += size;
            }
        }
        // SZTP redirect
        143 => {
            while *len >= 2 {
                let sublen = p.be_u16(*at)?;
                let size = usize::from(sublen);
                *at += 2;
                *len -= 2;
                nd.print("\n\t\t    ");
                nd_print!(nd, "length {}: ", sublen);
                if *len < size {
                    nd.print("length goes past end of option");
                    *at += *len;
                    *len = 0;
                    break;
                }
                nd.print("\"");
                nd.printn(p, *at, size)?;
                nd.print("\"");
                *len -= size;
                *at += size;
            }
            if *len != 0 {
                nd.print("[length < 2 bytes]");
                nd.print_invalid();
            }
        }
        _ => {
            nd_print!(nd, "[unknown special tag {}, size {}]", tag, *len);
            *at += *len;
            *len = 0;
        }
    }
    Ok(())
}

fn cmu_print(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    nd.print(" vend-cmu");

    if !p.has(at + 4, 4) {
        nd.print_trunc();
        return Ok(());
    }
    let flags = p.u8(at + 4)?;
    if flags & !1u8 != 0 {
        nd_print!(nd, " F:0x{:x}", flags);
    }
    let subnet = if flags & 1 != 0 { "SM" } else { "SM*" };
    let fields = [
        (12, "DG"),
        (8, subnet),
        (16, "NS1"),
        (20, "NS2"),
        (24, "IEN1"),
        (28, "IEN2"),
        (32, "TS1"),
        (36, "TS2"),
    ];
    for (offset, label) in fields {
        let Ok(a) = p.ipv4(at + offset) else {
            nd.print_trunc();
            return Ok(());
        };
        if a != [0; 4] {
            let s = nd.ipaddr_string(a);
            nd_print!(nd, " {}:{}", label, s);
        }
    }
    Ok(())
}
