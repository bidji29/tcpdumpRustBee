// The unit rip: upstream/print-rip.c of tcpdump 4.99.7 in Rust.

use nd::{nd_print, tok, Nd, Packet, R};

use alloc::{format, string::String};

const CMD_VALUES: &[(u32, &str)] = &[
    (1, "Request"),
    (2, "Response"),
    (3, "Trace on"),
    (4, "Trace off"),
    (6, "Triggered Request"),
    (7, "Triggered Response"),
    (8, "Triggered Acknowledgement"),
    (9, "Update Request"),
    (10, "Update Response"),
    (11, "Update Acknowledge"),
];

const AF_VALUES: &[(u32, &str)] = &[
    (2, "IPv4"),
    (6, "NS"),
    (7, "ISO"),
    (16, "Appletalk"),
    (23, "IPX"),
    (24, "IPv6"),
    (28, "IPv6"),
    (30, "IPv6"),
];

const ROUTELEN: u32 = 20;
const HEADERLEN: u32 = 4;

fn family_text(family: u16, unknown: bool) -> String {
    match tok(AF_VALUES, u32::from(family)) {
        Some(s) => String::from(s),
        None if unknown => format!("Unknown ({})", family),
        None => format!("{}", family),
    }
}

// The prefix length of a contiguous mask, -1 for any other value.
fn mask2plen(mask: u32) -> i32 {
    if mask.leading_ones() + mask.trailing_zeros() >= 32 {
        mask.leading_ones() as i32
    } else {
        -1
    }
}

// The size of the entry at p, 0 when it does not fit.
fn entry_v1(nd: &mut Nd, p: &Packet<'_>, remaining: u32) -> R<u32> {
    if remaining < ROUTELEN || !p.has(0, ROUTELEN as usize) {
        return Ok(0);
    }
    let family = p.be_u16(0)?;
    if family != 2 && family != 0 {
        nd_print!(nd, "\n\t AFI {}, ", family_text(family, true));
        nd.print_unknown_data(p, 4, "\n\t  ", ROUTELEN - 4);
        return Ok(ROUTELEN);
    }
    if p.be_u16(2)? != 0 || p.be_u32(8)? != 0 || p.be_u32(12)? != 0 {
        nd.print_unknown_data(p, 0, "\n\t  ", ROUTELEN);
        return Ok(ROUTELEN);
    }
    let dest = nd.ipaddr_string(p.ipv4(4)?);
    let metric = p.be_u32(16)?;
    if family == 0 {
        nd_print!(nd, "\n\t  AFI 0, {}, metric: {}", dest, metric);
    } else {
        nd_print!(nd, "\n\t  {}, metric: {}", dest, metric);
    }
    Ok(ROUTELEN)
}

fn entry_v2(nd: &mut Nd, p: &Packet<'_>, remaining: u32) -> R<u32> {
    if remaining < HEADERLEN || !p.has(0, HEADERLEN as usize) {
        return Ok(0);
    }
    let family = p.be_u16(0)?;
    if family == 0xFFFF {
        let auth_type = p.be_u16(2)?;
        let a = p.from(4);
        let remaining = remaining - HEADERLEN;
        if auth_type == 2 {
            nd.print("\n\t  Simple Text Authentication data: ");
            nd.printjnp(&a, 0, 16)?;
        } else if auth_type == 3 {
            if !a.has(0, 16) || remaining < 16 {
                return Ok(0);
            }
            nd.print("\n\t  Auth header:");
            nd_print!(nd, " Packet Len {},", a.be_u16(0)?);
            nd_print!(nd, " Key-ID {},", a.u8(2)?);
            nd_print!(nd, " Auth Data Len {},", a.u8(3)?);
            nd_print!(nd, " SeqNo {},", a.be_u32(4)?);
            nd_print!(nd, " MBZ {},", a.be_u32(8)?);
            nd_print!(nd, " MBZ {}", a.be_u32(12)?);
        } else if auth_type == 1 {
            nd.print("\n\t  Auth trailer:");
            nd.print_unknown_data(&a, 0, "\n\t  ", remaining);
            return Ok(HEADERLEN + remaining);
        } else {
            nd_print!(nd, "\n\t  Unknown ({}) Authentication data:", auth_type);
            nd.print_unknown_data(&a, 0, "\n\t  ", remaining);
            return Ok(HEADERLEN + remaining);
        }
    } else if family != 2 && family != 0 {
        nd_print!(nd, "\n\t  AFI {}", family_text(family, true));
        nd.print_unknown_data(p, 4, "\n\t  ", ROUTELEN - 4);
    } else {
        if !p.has(0, ROUTELEN as usize) || remaining < ROUTELEN {
            return Ok(0);
        }
        let name = family_text(family, false);
        let dest = nd.ipaddr_string(p.ipv4(4)?);
        let plen = mask2plen(p.be_u32(8)?);
        let tag = p.be_u16(2)?;
        let metric = p.be_u32(16)?;
        nd_print!(
            nd,
            "\n\t  AFI {}, {:>15}/{:<2}, tag 0x{:04x}, metric: {}, next-hop: ",
            name,
            dest,
            plen,
            tag,
            metric
        );
        if p.be_u32(12)? != 0 {
            let router = nd.ipaddr_string(p.ipv4(12)?);
            nd.print(&router);
        } else {
            nd.print("self");
        }
    }
    Ok(ROUTELEN)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let mut len = u32::try_from(p.available()).unwrap_or(u32::MAX).min(length);
    if len < HEADERLEN {
        nd.print_trunc();
        return Ok(());
    }
    len -= HEADERLEN;

    let vers = p.u8(1)?;
    let prefix = if nd.vflag() >= 1 { "\n\t" } else { "" };
    nd_print!(nd, "{}RIPv{}", prefix, vers);

    let cmd = p.u8(0)?;
    match tok(CMD_VALUES, u32::from(cmd)) {
        Some(s) => nd_print!(nd, ", {}, length: {}", s, length),
        None => nd_print!(nd, ", unknown command ({}), length: {}", cmd, length),
    }

    if nd.vflag() < 1 {
        return Ok(());
    }

    match cmd {
        1 | 2 => match vers {
            1 | 2 => {
                let routecount = length / ROUTELEN;
                if vers == 1 {
                    nd_print!(nd, ", routes: {}", routecount);
                } else {
                    nd_print!(nd, ", routes: {} or less", routecount);
                }
                let mut at = HEADERLEN as usize;
                while len != 0 {
                    let entry = p.from(at);
                    let size = if vers == 1 {
                        entry_v1(nd, &entry, len)?
                    } else {
                        entry_v2(nd, &entry, len)?
                    };
                    if size == 0 {
                        nd.print_trunc();
                        break;
                    }
                    if len < size {
                        nd_print!(nd, " [remaining entries length {} < {}]", len, size);
                        nd.print_invalid();
                        break;
                    }
                    at += size as usize;
                    len -= size;
                }
            }
            _ => nd.print(", unknown version"),
        },
        3 | 4 | 6..=11 => {}
        _ => {
            if nd.vflag() <= 1 && !nd.print_unknown_data(p, 0, "\n\t", length) {
                return Ok(());
            }
        }
    }
    if nd.vflag() > 1 {
        nd.print_unknown_data(p, 0, "\n\t", length);
    }
    Ok(())
}
