// The unit rpki_rtr: upstream/print-rpki-rtr.c of tcpdump 4.99.7 written again in Rust. Offsets are counted from
// the first byte the unit is given. The C checks are the long jumping kind, so a failed check here is Trunc. The
// sums of lengths are the C's 32 bit ones, which wrap.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

// the header: version, type, session id or error code, then the length of the whole PDU
const HEADER: u32 = 8;

const TYPES: [(u32, &str); 9] = [
    (0, "Serial Notify"),
    (1, "Serial Query"),
    (2, "Reset Query"),
    (3, "Cache Response"),
    (4, "IPV4 Prefix"),
    (6, "IPV6 Prefix"),
    (7, "End of Data"),
    (8, "Cache Reset"),
    (10, "Error Report"),
];

const ERRORS: [(u32, &str); 8] = [
    (0, "Corrupt Data"),
    (1, "Internal Error"),
    (2, "No Data Available"),
    (3, "Invalid Request"),
    (4, "Unsupported Protocol Version"),
    (5, "Unsupported PDU Type"),
    (6, "Withdrawal of Unknown Record"),
    (7, "Duplicate Announcement Received"),
];

// C indent_string: a new line, tabs and blanks; nothing when it would not fit twenty bytes
fn indent_string(indent: u32) -> String {
    let mut out = String::new();
    if 20 < indent / 8 + indent % 8 + 2 {
        return out;
    }
    out.push('\n');
    for _ in 0..indent / 8 {
        out.push('\t');
    }
    for _ in 0..indent % 8 {
        out.push(' ');
    }
    out
}

// C label invalid
fn invalid(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32) -> R<u32> {
    nd.print_invalid();
    p.slice(at, len as usize)?;
    Ok(len)
}

// C rpki_rtr_pdu_print: one PDU at `at`, with `len` bytes left; the number of bytes it takes
fn pdu_print(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32, recurse: bool, indent: u32) -> R<u32> {
    if len < HEADER {
        nd_print!(nd, "({} bytes is too few to decode)", len);
        return invalid(nd, p, at, len);
    }
    let version = p.u8(at)?;
    if version != 0 {
        let lead = indent_string(8);
        nd_print!(nd, "{}RPKI-RTRv{} (unknown)", lead, version);
        return Ok(len);
    }
    let kind = p.u8(at + 1)?;
    let pdu_len = p.be_u32(at + 4)?;
    let mut hexdump = false;

    let lead = indent_string(8);
    let name = match nd::tok(&TYPES, kind as u32) {
        Some(text) => text,
        None => "Unknown",
    };
    nd_print!(nd, "{}RPKI-RTRv{}, {} PDU ({}), length: {}", lead, version, name, kind, pdu_len);
    if pdu_len < HEADER || pdu_len > len {
        return invalid(nd, p, at, len);
    }

    match kind {
        // serial notify, serial query, end of data
        0 | 1 | 7 => {
            if pdu_len != HEADER + 4 {
                return invalid(nd, p, at, len);
            }
            let session = p.be_u16(at + 2)?;
            let serial = p.be_u32(at + 8)?;
            let lead = indent_string(indent + 2);
            nd_print!(nd, "{}Session ID: 0x{:04x}, Serial: {}", lead, session, serial);
        }
        // reset query, cache reset
        2 | 8 => {
            if pdu_len != HEADER {
                return invalid(nd, p, at, len);
            }
        }
        // cache response
        3 => {
            if pdu_len != HEADER {
                return invalid(nd, p, at, len);
            }
            let session = p.be_u16(at + 2)?;
            let lead = indent_string(indent + 2);
            nd_print!(nd, "{}Session ID: 0x{:04x}", lead, session);
        }
        // IPv4 prefix
        4 => {
            if pdu_len != 20 {
                return invalid(nd, p, at, len);
            }
            let prefix = p.ipv4(at + 12)?;
            let prefix_len = p.u8(at + 9)?;
            let max_len = p.u8(at + 10)?;
            let origin = p.be_u32(at + 16)?;
            let flags = p.u8(at + 8)?;
            let lead = indent_string(indent + 2);
            let text = nd.ipaddr_string(prefix);
            nd_print!(
                nd,
                "{}IPv4 Prefix {}/{}-{}, origin-as {}, flags 0x{:02x}",
                lead,
                text,
                prefix_len,
                max_len,
                origin,
                flags
            );
        }
        // IPv6 prefix
        6 => {
            if pdu_len != 32 {
                return invalid(nd, p, at, len);
            }
            let prefix = p.ipv6(at + 12)?;
            let prefix_len = p.u8(at + 9)?;
            let max_len = p.u8(at + 10)?;
            let origin = p.be_u32(at + 28)?;
            let flags = p.u8(at + 8)?;
            let lead = indent_string(indent + 2);
            let text = nd.ip6addr_string(prefix);
            nd_print!(
                nd,
                "{}IPv6 Prefix {}/{}-{}, origin-as {}, flags 0x{:02x}",
                lead,
                text,
                prefix_len,
                max_len,
                origin,
                flags
            );
        }
        // error report
        10 => {
            let mut taken = HEADER;
            if pdu_len < taken + 4 {
                return invalid(nd, p, at, len);
            }
            let inner = p.be_u32(at + 8)?;
            taken += 4;
            let code = p.be_u16(at + 2)?;
            let name = match nd::tok(&ERRORS, code as u32) {
                Some(text) => text,
                None => "Unknown",
            };
            let lead = indent_string(indent + 2);
            let line = format!("{}Error code: {} ({}), Encapsulated PDU length: {}", lead, name, code, inner);
            nd.print(&line);

            if inner != 0 {
                if pdu_len < taken.wrapping_add(inner) {
                    return invalid(nd, p, at, len);
                }
                if !recurse {
                    p.slice(at, taken.wrapping_add(inner) as usize)?;
                } else {
                    let lead = indent_string(indent + 4);
                    nd_print!(nd, "{}-----encapsulated PDU-----", lead);
                    pdu_print(nd, p, at + taken as usize, inner, false, indent + 2)?;
                }
                taken = taken.wrapping_add(inner);
            }

            if pdu_len < taken.wrapping_add(4) {
                return invalid(nd, p, at, len);
            }
            let text_len = p.be_u32(at + taken as usize)?;
            taken = taken.wrapping_add(4);
            if text_len != 0 {
                if pdu_len < taken.wrapping_add(text_len) {
                    return invalid(nd, p, at, len);
                }
                let lead = indent_string(indent + 2);
                nd_print!(nd, "{}Error text: ", lead);
                nd.printn(p, at + taken as usize, text_len as usize)?;
            }
        }
        _ => {
            p.slice(at, pdu_len as usize)?;
            hexdump = true;
        }
    }

    // a hex dump too, when asked for
    if nd.vflag() > 1 || (nd.vflag() != 0 && hexdump) {
        nd.print_unknown_data(p, at, "\n\t  ", pdu_len);
    }
    Ok(pdu_len)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if nd.vflag() == 0 {
        nd.print(", RPKI-RTR");
        return Ok(());
    }
    let mut left = length;
    let mut at = 0usize;
    while left != 0 {
        let taken = pdu_print(nd, p, at, left, true, 8)?;
        left = left.wrapping_sub(taken);
        at += taken as usize;
    }
    Ok(())
}
