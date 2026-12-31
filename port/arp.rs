// The ARP printer of tcpdump 4.99.7 (upstream/print-arp.c), in safe Rust.

use alloc::{format, string::String};
use nd::{nd_print, tok, Nd, Packet, R};

const ARPHRD_FRELAY: u16 = 15;
const ARPHRD_ATM2225: u16 = 19;

const ARPOP: [(u32, &str); 7] = [
    (1, "Request"),
    (2, "Reply"),
    (3, "Reverse Request"),
    (4, "Reverse Reply"),
    (8, "Inverse Request"),
    (9, "Inverse Reply"),
    (10, "NACK Reply"),
];

const ARPHRD: [(u32, &str); 8] = [
    (1, "Ethernet"),
    (6, "TokenRing"),
    (7, "ArcNet"),
    (15, "FrameRelay"),
    (23, "Strip"),
    (24, "IEEE 1394"),
    (19, "ATM"),
    (32, "InfiniBand"),
];

const ETHERTYPES: [(u32, &str); 54] = [
    (0x0800, "IPv4"),
    (0x8847, "MPLS unicast"),
    (0x8848, "MPLS multicast"),
    (0x86dd, "IPv6"),
    (0x8100, "802.1Q"),
    (0x9100, "802.1Q-9100"),
    (0x88a8, "802.1Q-QinQ"),
    (0x9200, "802.1Q-9200"),
    (0x88e5, "802.1AE MACsec"),
    (0x9100, "VMAN"),
    (0x0200, "PUP"),
    (0x0806, "ARP"),
    (0x8035, "Reverse ARP"),
    (0x0600, "NS"),
    (0x0500, "Sprite"),
    (0x1000, "Trail"),
    (0x6001, "MOP DL"),
    (0x6002, "MOP RC"),
    (0x6003, "DN"),
    (0x6004, "LAT"),
    (0x6007, "SCA"),
    (0x6558, "TEB"),
    (0x8038, "Lanbridge"),
    (0x803c, "DEC DNS"),
    (0x803e, "DEC DTS"),
    (0x805b, "VEXP"),
    (0x805c, "VPROD"),
    (0x809b, "Appletalk"),
    (0x80f3, "Appletalk ARP"),
    (0x8137, "IPX"),
    (0x880b, "PPP"),
    (0x8808, "MPCP"),
    (0x8809, "Slow Protocols"),
    (0x8863, "PPPoE D"),
    (0x8864, "PPPoE S"),
    (0x888e, "EAPOL"),
    (0x8899, "Realtek protocols"),
    (0x886f, "MS NLB heartbeat"),
    (0x8870, "Jumbo"),
    (0x894f, "NSH"),
    (0x9000, "Loopback"),
    (0xfefe, "OSI"),
    (0x00fe, "GRE-OSI"),
    (0xabcd, "CFM (old)"),
    (0x8902, "CFM"),
    (0x893a, "IEEE1905.1"),
    (0x88cc, "LLDP"),
    (0x88ca, "TIPC"),
    (0x0707, "GeoNet (old)"),
    (0x8947, "GeoNet"),
    (0x1111, "CALM FAST"),
    (0x88a2, "AoE"),
    (0x88f7, "PTP"),
    (0xd28b, "Arista Vendor Specific Protocol"),
];

fn hrd_name(hrd: u16) -> String {
    match tok(&ARPHRD, u32::from(hrd)) {
        Some(s) => String::from(s),
        None => format!("Unknown Hardware ({})", hrd),
    }
}

fn pro_name(pro: u16) -> String {
    match tok(&ETHERTYPES, u32::from(pro)) {
        Some(s) => String::from(s),
        None => format!("Unknown Protocol (0x{:04x})", pro),
    }
}

fn op_name(op: u16) -> String {
    match tok(&ARPOP, u32::from(op)) {
        Some(s) => String::from(s),
        None => format!("Unknown ({})", op),
    }
}

fn is_ip(pro: u16) -> bool {
    pro == 0x0800 || pro == 0x1000
}

enum Link {
    Ether,
    Frelay,
    Atm,
}

// parse_q922_header and q922_string of print-fr.c; the bytes are all captured.
fn q922(a: &[u8]) -> String {
    let cut = || String::from("<Truncated>");
    let bad = || String::from("<Invalid DLCI>");
    let Some(&first) = a.first() else { return cut() };
    if first & 1 != 0 {
        return bad();
    }
    let Some(&second) = a.get(1) else { return cut() };
    let mut dlci = (u32::from(first & 0xfc) << 2) | (u32::from(second & 0xf0) >> 4);
    if second & 1 == 0 {
        let mut i = 2;
        let Some(&third) = a.get(i) else { return cut() };
        if third & 1 == 0 {
            dlci = (dlci << 7) | u32::from(third >> 1);
            i += 1;
        }
        let Some(&last) = a.get(i) else { return cut() };
        if last & 1 == 0 {
            return bad();
        }
        dlci = (dlci << 6) | u32::from(last >> 2);
    }
    format!("DLCI {}", dlci)
}

// linkaddr_string of addrtoname.c, after GET_LINKADDR_STRING's check of the bytes.
fn linkaddr(nd: &mut Nd, p: &Packet<'_>, at: usize, kind: &Link, len: usize) -> R<String> {
    let a = p.slice(at, len)?;
    if len == 0 {
        return Ok(String::from("<empty>"));
    }
    Ok(match kind {
        &Link::Ether if len == 6 =>nd.etheraddr_string(p.mac(at)?),
        &Link::Frelay => q922(a),
        _ => {
            let mut s = String::new();
            for (i, b) in a.iter().enumerate() {
                if i > 0 {
                    s.push(':');
                }
                s.push_str(&format!("{:02x}", b));
            }
            s
        }
    })
}

// An IPv4 address of the packet, or why there is none to show.
fn ip_addr(nd: &mut Nd, p: &Packet<'_>, at: usize, pro: u16, plen: u8, wrong: &str) -> R<()> {
    if !is_ip(pro) {
        nd.print("<wrong proto type>");
    } else if plen != 4 {
        nd.print(wrong);
    } else {
        let s = nd.ipaddr_string(p.ipv4(at)?);
        nd.print(&s);
    }
    Ok(())
}

// hex_and_ascii_print of print-ascii.c with the indent ND_DEFAULTPRINT gives it.
fn default_print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let available = p.available();
    let wanted = length as usize;
    let shown = wanted.min(available);
    let data = p.slice(0, shown)?;
    for (row, line) in data.chunks(16).enumerate() {
        let mut hex = String::new();
        let mut ascii = String::new();
        for pair in line.chunks(2) {
            hex.push(' ');
            for &b in pair {
                hex.push_str(&format!("{:02x}", b));
                ascii.push(if (0x21..=0x7e).contains(&b) { char::from(b) } else { '.' });
            }
        }
        nd_print!(nd, "\n\t0x{:04x}: {:<40}  {}", row * 16, hex, ascii);
    }
    if wanted > available {
        return Err(nd::Trunc);
    }
    Ok(())
}

// An ATM number and its subaddress, each as (offset, length).
fn atm_addr(nd: &mut Nd, p: &Packet<'_>, ha: (usize, usize), sub: (usize, usize)) -> R<()> {
    if ha.1 == 0 {
        nd.print("<No address>");
        return Ok(());
    }
    let s = linkaddr(nd, p, ha.0, &Link::Atm, ha.1)?;
    nd.print(&s);
    if sub.1 != 0 {
        let s = linkaddr(nd, p, sub.0, &Link::Atm, sub.1)?;
        nd_print!(nd, ",{}", s);
    }
    Ok(())
}

fn atmarp(nd: &mut Nd, p: &Packet<'_>, length: u32, caplen: u32) -> R<()> {
    p.slice(0, 12)?;
    let hrd = p.be_u16(0)?;
    let pro = p.be_u16(2)?;
    let shl = usize::from(p.u8(4)? & 0x3f);
    let ssl = usize::from(p.u8(5)? & 0x3f);
    let op = p.be_u16(6)?;
    let spln = p.u8(8)?;
    let thl = usize::from(p.u8(9)? & 0x3f);
    let tsl = usize::from(p.u8(10)? & 0x3f);
    let tpln = p.u8(11)?;

    let sha = (12, shl);
    let ssa = (sha.0 + shl, ssl);
    let spa = ssa.0 + ssl;
    let tha = (spa + usize::from(spln), thl);
    let tsa = (tha.0 + thl, tsl);
    let tpa = tsa.0 + tsl;

    p.slice(tpa, usize::from(tpln))?;

    if nd.eflag() == 0 {
        nd.print("ARP, ");
    }

    let vflag = nd.vflag();
    if !is_ip(pro) || spln != 4 || tpln != 4 || vflag != 0 {
        nd_print!(nd, "{}, {} (len {}/{})", hrd_name(hrd), pro_name(pro), spln, tpln);
        if vflag == 0 {
            nd_print!(nd, ", length {}", length);
            return Ok(());
        }
    }

    nd_print!(nd, "{}{} ", if vflag != 0 { ", " } else { "" }, op_name(op));

    match op {
        1 => {
            nd.print("who-has ");
            ip_addr(nd, p, tpa, pro, tpln, "<wrong tplen>")?;
            if thl != 0 {
                nd.print(" (");
                atm_addr(nd, p, tha, tsa)?;
                nd.print(")");
            }
            nd.print(" tell ");
            ip_addr(nd, p, spa, pro, spln, "<wrong splen>")?;
        }
        2 => {
            ip_addr(nd, p, spa, pro, spln, "<wrong splen>")?;
            nd.print(" is-at ");
            atm_addr(nd, p, sha, ssa)?;
        }
        8 => {
            nd.print("who-is ");
            atm_addr(nd, p, tha, tsa)?;
            nd.print(" tell ");
            atm_addr(nd, p, sha, ssa)?;
        }
        9 => {
            atm_addr(nd, p, sha, ssa)?;
            nd.print("at ");
            ip_addr(nd, p, spa, pro, spln, "<wrong splen>")?;
        }
        10 => {
            nd.print("for ");
            ip_addr(nd, p, spa, pro, spln, "<wrong splen>")?;
        }
        _ => return default_print(nd, p, caplen),
    }

    nd_print!(nd, ", length {}", length);
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32, ttl: u32) -> R<()> {
    let caplen = ttl;
    p.slice(0, 8)?;
    let hrd = p.be_u16(0)?;
    let pro = p.be_u16(2)?;
    let op = p.be_u16(6)?;

    let link = match hrd {
        ARPHRD_ATM2225 => return atmarp(nd, p, length, caplen),
        ARPHRD_FRELAY => Link::Frelay,
        _ => Link::Ether,
    };

    let hln = p.u8(4)?;
    let pln = p.u8(5)?;
    let h = usize::from(hln);
    let sha = 8;
    let spa = sha + h;
    let tha = spa + usize::from(pln);
    let tpa = tha + h;

    p.slice(tpa, usize::from(pln))?;

    if nd.eflag() == 0 {
        nd.print("ARP, ");
    }

    let vflag = nd.vflag();
    if !is_ip(pro) || pln != 4 || hln == 0 || vflag != 0 {
        nd_print!(nd, "{} (len {}), {} (len {})", hrd_name(hrd), hln, pro_name(pro), pln);
        if vflag == 0 {
            nd_print!(nd, ", length {}", length);
            return Ok(());
        }
    }

    nd_print!(nd, "{}{} ", if vflag != 0 { ", " } else { "" }, op_name(op));

    match op {
        1 => {
            nd.print("who-has ");
            ip_addr(nd, p, tpa, pro, pln, "<wrong len>")?;
            if p.slice(tha, h)?.iter().any(|&b| b != 0) {
                let s = linkaddr(nd, p, tha, &link, h)?;
                nd_print!(nd, " ({})", s);
            }
            nd.print(" tell ");
            ip_addr(nd, p, spa, pro, pln, "<wrong len>")?;
        }
        2 => {
            ip_addr(nd, p, spa, pro, pln, "<wrong len>")?;
            let s = linkaddr(nd, p, sha, &link, h)?;
            nd_print!(nd, " is-at {}", s);
        }
        3 | 8 => {
            let s = linkaddr(nd, p, tha, &link, h)?;
            nd_print!(nd, "who-is {}", s);
            let s = linkaddr(nd, p, sha, &link, h)?;
            nd_print!(nd, " tell {}", s);
        }
        4 => {
            let s = linkaddr(nd, p, tha, &link, h)?;
            nd_print!(nd, "{} at ", s);
            ip_addr(nd, p, tpa, pro, pln, "<wrong len>")?;
        }
        9 => {
            let s = linkaddr(nd, p, sha, &link, h)?;
            nd_print!(nd, "{} at ", s);
            ip_addr(nd, p, spa, pro, pln, "<wrong len>")?;
        }
        _ => return default_print(nd, p, caplen),
    }

    nd_print!(nd, ", length {}", length);
    Ok(())
}
