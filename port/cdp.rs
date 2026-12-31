// Cisco Discovery Protocol, after upstream/print-cdp.c of tcpdump 4.99.7: the C is the specification.

use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const HEADER_LEN: u32 = 4;
const TLV_HEADER_LEN: u32 = 4;
const T_DEV_ID: u16 = 0x01;
const T_MAX: u16 = 0x17;

const CAPABILITIES: [(u32, &str); 7] = [
    (0x01, "Router"),
    (0x02, "Transparent Bridge"),
    (0x04, "Source Route Bridge"),
    (0x08, "L2 Switch"),
    (0x10, "L3 capable"),
    (0x20, "IGMP snooping"),
    (0x40, "L1 capable"),
];

enum Printer {
    Nothing,
    Text,
    Address,
    Capability,
    Version,
    Prefixes,
    Uint16,
    Duplex,
    Ata186,
    Power,
    Mtu,
    Uint8x,
    PhysLoc,
}

// The name (none for the holes of the C table), the printer, the least and the greatest length (0 or less: any).
fn info<'a>(kind: u16) -> (Option<&'a str>, Printer, i32, i32) {
    match kind {
        0x01 => (Some("Device-ID"), Printer::Text, -1, -1),
        0x02 => (Some("Address"), Printer::Address, -1, -1),
        0x03 => (Some("Port-ID"), Printer::Text, -1, -1),
        0x04 => (Some("Capability"), Printer::Capability, 4, 4),
        0x05 => (Some("Version String"), Printer::Version, -1, -1),
        0x06 => (Some("Platform"), Printer::Text, -1, -1),
        0x07 => (Some("Prefixes"), Printer::Prefixes, -1, -1),
        0x08 => (Some("Protocol-Hello option"), Printer::Nothing, -1, -1),
        0x09 => (Some("VTP Management Domain"), Printer::Text, -1, -1),
        0x0a => (Some("Native VLAN ID"), Printer::Uint16, 2, 2),
        0x0b => (Some("Duplex"), Printer::Duplex, 1, 1),
        0x0e => (Some("ATA-186 VoIP VLAN assignment"), Printer::Ata186, 3, 3),
        0x0f => (Some("ATA-186 VoIP VLAN request"), Printer::Ata186, 2, 3),
        0x10 => (Some("power consumption"), Printer::Power, 1, 3),
        0x11 => (Some("MTU"), Printer::Mtu, 4, 4),
        0x12 => (Some("AVVID trust bitmap"), Printer::Uint8x, 1, 1),
        0x13 => (Some("AVVID untrusted ports CoS"), Printer::Uint8x, 1, 1),
        0x14 => (Some("System Name"), Printer::Text, -1, -1),
        0x15 => (Some("System Object ID (not decoded)"), Printer::Nothing, -1, -1),
        0x16 => (Some("Management Addresses"), Printer::Address, 4, -1),
        0x17 => (Some("Physical Location"), Printer::PhysLoc, 1, -1),
        _ => (None, Printer::Nothing, 0, 0),
    }
}

fn plural<'a>(n: u32) -> &'a str {
    if n != 1 {
        "s"
    } else {
        ""
    }
}

fn text(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    nd.print("'");
    nd.printn(p, 0, len as usize)?;
    nd.print("'");
    Ok(())
}

fn power(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    let val = match len {
        1 => u32::from(p.u8(0)?),
        2 => u32::from(p.be_u16(0)?),
        3 => p.be_u24(0)?,
        _ => 0,
    };
    if val % 250 == 125 {
        // An exact tie in binary: C's printf rounds it to the even digit.
        let mut hundredths = val / 10;
        hundredths += hundredths & 1;
        nd_print!(nd, "{}.{:02}W", hundredths / 100, hundredths % 100);
    } else {
        nd_print!(nd, "{:.2}W", f64::from(val) / 1000.0);
    }
    Ok(())
}

fn capability(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let val = p.be_u32(0)?;
    let mut names = String::new();
    for (bit, name) in CAPABILITIES {
        if val & bit == bit {
            if !names.is_empty() {
                names.push_str(", ");
            }
            names.push_str(name);
        }
    }
    if names.is_empty() {
        names.push_str("none");
    }
    nd_print!(nd, "(0x{:08x}): {}", val, names);
    Ok(())
}

fn version(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    nd.print("\n\t  ");
    for i in 0..len as usize {
        let c = p.u8(i)?;
        if c == b'\n' {
            nd.print("\n\t  ");
        } else {
            nd.print_char(c);
        }
    }
    Ok(())
}

fn ata186(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    if len == 2 {
        let v = p.be_u16(0)?;
        nd_print!(nd, "unknown 0x{:04x}", v);
    } else {
        let app = p.u8(0)?;
        let vlan = p.be_u16(1)?;
        nd_print!(nd, "app {}, vlan {}", app, vlan);
    }
    Ok(())
}

fn phys_loc(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    let first = p.u8(0)?;
    nd_print!(nd, "0x{:02x}", first);
    if len > 1 {
        nd.print("/");
        nd.printn(p, 1, len as usize - 1)?;
    }
    Ok(())
}

// The body of cdp_print_addr's loop and end; the offset and the length left are the caller's, for its check.
fn addresses(nd: &mut Nd, p: &Packet<'_>, at: &mut usize, l: &mut u32) -> R<bool> {
    const PROT_IPV6: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x86, 0xdd];

    if *l < 4 {
        nd.print(" (not enough space for num)");
        return Ok(false);
    }
    let mut num = p.be_u32(*at)?;
    *at += 4;
    *l -= 4;

    while num != 0 {
        if *l < 2 {
            nd.print(" (not enough space for PT+PL)");
            return Ok(false);
        }
        let pt = p.u8(*at)?;
        let mut pl = u32::from(p.u8(*at + 1)?);
        *at += 2;
        *l -= 2;

        if *l < pl + 2 {
            nd.print(" (not enough space for P+AL)");
            return Ok(false);
        }
        let mut al = u32::from(p.be_u16(*at + pl as usize)?);

        if pt == 1 && pl == 1 && p.u8(*at)? == 0xcc && al == 4 {
            *at += pl as usize + 2;
            *l -= pl + 2;
            if *l < al {
                nd.print(" (not enough space for A)");
                return Ok(false);
            }
            let a = p.ipv4(*at)?;
            let shown = nd.ipaddr_string(a);
            nd_print!(nd, "IPv4 ({}) {}", num, shown);
            *at += al as usize;
            *l -= al;
        } else if pt == 2 && pl == 8 && p.slice(*at, 8)? == &PROT_IPV6[..] && al == 16 {
            *at += pl as usize + 2;
            *l -= pl + 2;
            if *l < al {
                nd.print(" (not enough space for A)");
                return Ok(false);
            }
            let a = p.ipv6(*at)?;
            let shown = nd.ip6addr_string(a);
            nd_print!(nd, "IPv6 ({}) {}", num, shown);
            *at += al as usize;
            *l -= al;
        } else {
            nd_print!(nd, "pt=0x{:02x}, pl={}, pb=", pt, pl);
            while pl != 0 {
                let b = p.u8(*at)?;
                nd_print!(nd, " {:02x}", b);
                *at += 1;
                *l -= 1;
                pl -= 1;
            }
            nd_print!(nd, ", al={}, a=", al);
            *at += 2;
            *l -= 2;
            if *l < al {
                nd.print(" (not enough space for A)");
                return Ok(false);
            }
            while al != 0 {
                let b = p.u8(*at)?;
                nd_print!(nd, " {:02x}", b);
                *at += 1;
                *l -= 1;
                al -= 1;
            }
        }
        num -= 1;
        if num != 0 {
            nd.print(" ");
        }
    }
    if *l != 0 {
        nd_print!(nd, " ({} bytes of stray data)", *l);
    }
    Ok(true)
}

fn address(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    let mut at = 0usize;
    let mut l = len;
    if !addresses(nd, p, &mut at, &mut l)? {
        p.slice(at, l as usize)?;
    }
    Ok(())
}

fn prefixes(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    if len % 5 != 0 {
        nd_print!(nd, " [length {} is not a multiple of 5]", len);
        p.slice(0, len as usize)?;
        return Ok(());
    }
    nd_print!(nd, " IPv4 Prefixes ({}):", len / 5);
    let mut at = 0usize;
    let mut l = len;
    while l > 0 {
        let b = p.slice(at, 5)?;
        nd_print!(nd, " {}.{}.{}.{}/{}", b[0], b[1], b[2], b[3], b[4]);
        l -= 5;
        at += 5;
    }
    Ok(())
}

fn value(nd: &mut Nd, p: &Packet<'_>, printer: Printer, len: u32) -> R<()> {
    match printer {
        Printer::Nothing => {
            p.slice(0, len as usize)?;
        }
        Printer::Text => text(nd, p, len)?,
        Printer::Address => address(nd, p, len)?,
        Printer::Capability => capability(nd, p)?,
        Printer::Version => version(nd, p, len)?,
        Printer::Prefixes => prefixes(nd, p, len)?,
        Printer::Uint16 => {
            let v = p.be_u16(0)?;
            nd_print!(nd, "{}", v);
        }
        Printer::Duplex => {
            let v = p.u8(0)?;
            nd.print(if v != 0 { "full" } else { "half" });
        }
        Printer::Ata186 => ata186(nd, p, len)?,
        Printer::Power => power(nd, p, len)?,
        Printer::Mtu => {
            let v = p.be_u32(0)?;
            nd_print!(nd, "{} bytes", v);
        }
        Printer::Uint8x => {
            let v = p.u8(0)?;
            nd_print!(nd, "0x{:02x}", v);
        }
        Printer::PhysLoc => phys_loc(nd, p, len)?,
    }
    Ok(())
}

// The C function's "invalid" label: the message, then the check of what is left.
fn invalid(nd: &mut Nd, p: &Packet<'_>, at: usize, length: u32) -> R<()> {
    nd.print_invalid();
    p.slice(at, length as usize)?;
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let orig_length = length;
    let mut length = length;
    let mut at = 0usize;

    if length < HEADER_LEN {
        nd_print!(nd, " (packet length {} < {})", length, HEADER_LEN);
        return invalid(nd, p, at, length);
    }
    let vers = p.u8(0)?;
    let ttl = p.u8(1)?;
    nd_print!(nd, "CDPv{}, ttl: {}s", vers, ttl);
    let checksum = p.be_u16(2)?;
    if nd.vflag() != 0 {
        nd_print!(nd, ", checksum: 0x{:04x} (unverified), length {}", checksum, orig_length);
    }
    at += HEADER_LEN as usize;
    length -= HEADER_LEN;

    while length != 0 {
        if length < TLV_HEADER_LEN {
            nd_print!(nd, " (remaining packet length {} < {})", length, TLV_HEADER_LEN);
            return invalid(nd, p, at, length);
        }
        let kind = p.be_u16(at)?;
        let mut len = u32::from(p.be_u16(at + 2)?);
        let (known, printer, min_len, max_len) = info(kind);
        let name = known.unwrap_or("unknown field type");
        let verbose = nd.vflag() != 0;
        if len < TLV_HEADER_LEN {
            if verbose {
                nd_print!(nd, "\n\t{} (0x{:02x}), TLV length: {} byte{} (too short)", name, kind, len, plural(len));
            } else {
                nd_print!(nd, ", {} TLV length {} too short", name, len);
            }
            return invalid(nd, p, at, length);
        }
        if len > length {
            nd_print!(nd, " (TLV length {} > {})", len, length);
            return invalid(nd, p, at, length);
        }
        at += TLV_HEADER_LEN as usize;
        length -= TLV_HEADER_LEN;
        len -= TLV_HEADER_LEN;

        // Without -v only the Device-ID is shown.
        if !verbose && kind == T_DEV_ID {
            nd.print(", Device-ID ");
        } else if verbose {
            nd_print!(nd, "\n\t{} (0x{:02x}), value length: {} byte{}: ", name, kind, len, plural(len));
        }

        let mut covered = false;
        if kind <= T_MAX {
            if (min_len > 0 && len < min_len as u32) || (max_len > 0 && len > max_len as u32) {
                nd.print(" (malformed TLV)");
            } else if verbose || kind == T_DEV_ID {
                value(nd, &p.from(at), printer, len)?;
                covered = true;
            }
        }

        if verbose && !covered {
            p.slice(at, len as usize)?;
            nd.print_unknown_data(p, at, "\n\t  ", len);
        }
        at += len as usize;
        length -= len;
    }
    if nd.vflag() < 1 {
        nd_print!(nd, ", length {}", orig_length);
    }
    Ok(())
}
