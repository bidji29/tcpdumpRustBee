// The unit aoe: upstream/print-aoe.c of tcpdump 4.99.7 (ATA over Ethernet), in safe Rust.

use alloc::{format, string::String};
use nd::{nd_print, tok, Nd, Packet, R};

const CMDCODE: &[(u32, &str)] = &[
    (0, "Issue ATA Command"),
    (1, "Query Config Information"),
    (2, "MAC Mask List"),
    (3, "Reserve/Release"),
];

const FLAGS: &[(u32, &str)] = &[(0x08, "Response"), (0x04, "Error"), (0x02, "MBZ-1"), (0x01, "MBZ-0")];

const ERRCODE: &[(u32, &str)] = &[
    (1, "Unrecognized command code"),
    (2, "Bad argument parameter"),
    (3, "Device unavailable"),
    (4, "Config string present"),
    (5, "Unsupported version"),
    (6, "Target is reserved"),
];

const AFLAGS: &[(u32, &str)] = &[
    (0x80, "MBZ-7"),
    (0x40, "Ext48"),
    (0x20, "MBZ-5"),
    (0x10, "Device"),
    (0x08, "MBZ-3"),
    (0x04, "MBZ-2"),
    (0x02, "Async"),
    (0x01, "Write"),
];

const CCMD: &[(u32, &str)] = &[
    (0, "read config string"),
    (1, "test config string"),
    (2, "test config string prefix"),
    (3, "set config string"),
    (4, "force set config string"),
];

const MCMD: &[(u32, &str)] = &[(0, "Read Mac Mask List"), (1, "Edit Mac Mask List")];

const MERROR: &[(u32, &str)] = &[(1, "Unspecified Error"), (2, "Bad DCmd directive"), (3, "Mask list full")];

const DCMD: &[(u32, &str)] = &[
    (0, "No Directive"),
    (1, "Add mac address to mask list"),
    (2, "Delete mac address from mask list"),
];

const RCMD: &[(u32, &str)] = &[(0, "Read reserve list"), (1, "Set reserve list"), (2, "Force set reserve list")];

// bittok2str: the names of the bits set, or "none".
fn bits(table: &[(u32, &str)], value: u8) -> String {
    let mut out = String::new();
    for &(bit, name) in table {
        if u32::from(value) & bit == bit {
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

// tok2str with the format "Unknown (0x%02x)".
fn hex_name(table: &[(u32, &str)], value: u8) -> String {
    match tok(table, u32::from(value)) {
        Some(name) => String::from(name),
        None => format!("Unknown (0x{:02x})", value),
    }
}

// The "invalid" label of the C functions: the mark, then the check of what is left.
fn invalid(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32) -> R<()> {
    nd.print_invalid();
    p.slice(at, len as usize)?;
    Ok(())
}

fn issue(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32) -> R<()> {
    if len < 12 {
        return invalid(nd, p, at, len);
    }
    let aflags = p.u8(at)?;
    nd_print!(nd, "\n\tAFlags: [{}]", bits(AFLAGS, aflags));
    let v = p.u8(at + 1)?;
    nd_print!(nd, ", Err/Feature: {}", v);
    let v = p.u8(at + 2)?;
    nd_print!(nd, ", Sector Count: {}", v);
    let v = p.u8(at + 3)?;
    nd_print!(nd, ", Cmd/Status: {}", v);
    let v = p.u8(at + 4)?;
    nd_print!(nd, "\n\tlba0: {}", v);
    for i in 1..6usize {
        let v = p.u8(at + 4 + i)?;
        nd_print!(nd, ", lba{}: {}", i, v);
    }
    // Reserved
    p.slice(at + 10, 2)?;
    if len > 12 {
        nd_print!(nd, "\n\tData: {} bytes", len - 12);
    }
    Ok(())
}

fn query(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32) -> R<()> {
    if len < 8 {
        return invalid(nd, p, at, len);
    }
    let v = p.be_u16(at)?;
    nd_print!(nd, "\n\tBuffer Count: {}", v);
    let v = p.be_u16(at + 2)?;
    nd_print!(nd, ", Firmware Version: {}", v);
    let v = p.u8(at + 4)?;
    nd_print!(nd, ", Sector Count: {}", v);
    let v = p.u8(at + 5)?;
    // C's format for an unknown value holds no conversion: it is printed as it is.
    let name = tok(CCMD, u32::from(v & 0x0f)).unwrap_or("Unknown (0x02x)");
    nd_print!(nd, ", AoE: {}, CCmd: {}", (v & 0xf0) >> 4, name);
    let cslen = u32::from(p.be_u16(at + 6)?);
    let rest = len - 8;
    if cslen > 1024 || cslen > rest {
        return invalid(nd, p, at + 8, rest);
    }
    if cslen != 0 {
        nd_print!(nd, "\n\tConfig String (length {}): ", cslen);
        nd.printn(p, at + 8, cslen as usize)?;
    }
    Ok(())
}

fn mac_list(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32) -> R<()> {
    if len < 4 {
        return invalid(nd, p, at, len);
    }
    let v = p.u8(at + 1)?;
    nd_print!(nd, "\n\tMCmd: {}", hex_name(MCMD, v));
    let v = p.u8(at + 2)?;
    nd_print!(nd, ", MError: {}", hex_name(MERROR, v));
    let count = p.u8(at + 3)?;
    nd_print!(nd, ", Dir Count: {}", count);
    let rest = len - 4;
    if u32::from(count) * 8 > rest {
        return invalid(nd, p, at + 4, rest);
    }
    let mut at = at + 4;
    for _ in 0..count {
        let v = p.u8(at + 1)?;
        nd_print!(nd, "\n\t DCmd: {}", hex_name(DCMD, v));
        let mac = p.mac(at + 2)?;
        let text = nd.etheraddr_string(mac);
        nd_print!(nd, ", Ethernet Address: {}", text);
        at += 8;
    }
    Ok(())
}

fn reserve(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32) -> R<()> {
    if len < 2 || (len - 2) % 6 != 0 {
        return invalid(nd, p, at, len);
    }
    let v = p.u8(at)?;
    nd_print!(nd, "\n\tRCmd: {}", hex_name(RCMD, v));
    let count = p.u8(at + 1)?;
    nd_print!(nd, ", NMacs: {}", count);
    let rest = len - 2;
    if u32::from(count) * 6 != rest {
        return invalid(nd, p, at + 2, rest);
    }
    let mut at = at + 2;
    for i in 0..count {
        let mac = p.mac(at)?;
        let text = nd.etheraddr_string(mac);
        nd_print!(nd, "\n\tEthernet Address {}: {}", i, text);
        at += 6;
    }
    Ok(())
}

// p starts at the Ver/Flags octet.
fn version1(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    if len < 10 {
        return invalid(nd, p, 0, len);
    }
    let flags = p.u8(0)? & 0x0f;
    nd_print!(nd, ", Flags: [{}]", bits(FLAGS, flags));
    if nd.vflag() == 0 {
        return Ok(());
    }
    if flags & 0x04 != 0 {
        let v = p.u8(1)?;
        match tok(ERRCODE, u32::from(v)) {
            Some(name) => nd_print!(nd, "\n\tError: {}", name),
            None => nd_print!(nd, "\n\tError: Invalid ({})", v),
        }
    }
    let major = p.be_u16(2)?;
    nd_print!(nd, "\n\tMajor: 0x{:04x}", major);
    let minor = p.u8(4)?;
    nd_print!(nd, ", Minor: 0x{:02x}", minor);
    let command = p.u8(5)?;
    nd_print!(nd, ", Command: {}", hex_name(CMDCODE, command));
    let tag = p.be_u32(6)?;
    nd_print!(nd, ", Tag: 0x{:08x}", tag);
    let rest = len - 10;
    match command {
        0 => issue(nd, p, 10, rest),
        1 => query(nd, p, 10, rest),
        2 => mac_list(nd, p, 10, rest),
        3 => reserve(nd, p, 10, rest),
        _ => Ok(()),
    }
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd_print!(nd, "AoE length {}", length);
    if length < 1 {
        return invalid(nd, p, 0, length);
    }
    let ver = (p.u8(0)? & 0xf0) >> 4;
    nd_print!(nd, ", Ver {}", ver);
    if ver == 1 {
        version1(nd, p, length)?;
    }
    Ok(())
}
