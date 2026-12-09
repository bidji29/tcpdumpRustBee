// The unit kerberos: upstream/print-krb.c of tcpdump 4.99.7 written again in Rust. Offsets are counted from the
// first byte the unit is given. Where C goes to its label trunc it prints the truncation text and returns; where a
// GET macro would leave the dissector, the read here fails with Trunc (the question mark).

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

// type2str: the values are the message numbers shifted left by one
const TYPES: [(u32, &str); 9] = [
    (2, "KDC_REQUEST"),
    (4, "KDC_REPLY"),
    (6, "APPL_REQUEST"),
    (8, "APPL_REQUEST_MUTUAL"),
    (10, "ERR_REPLY"),
    (12, "PRIVATE"),
    (14, "SAFE"),
    (16, "APPL_ERR"),
    (126, "DIE"),
];

const ERRORS: [(u32, &str); 11] = [
    (0, "OK"),
    (1, "NAME_EXP"),
    (2, "SERVICE_EXP"),
    (3, "AUTH_EXP"),
    (4, "PKT_VER"),
    (5, "NAME_MAST_KEY_VER"),
    (6, "SERV_MAST_KEY_VER"),
    (7, "BYTE_ORDER"),
    (8, "PRINCIPAL_UNKNOWN"),
    (9, "PRINCIPAL_NOT_UNIQUE"),
    (10, "NULL_KEY"),
];

// tok2str with no format: the text of the value, or a hash sign and the value
fn name_of(table: &[(u32, &str)], value: u32) -> String {
    match nd::tok(table, value) {
        Some(text) => String::from(text),
        None => format!("\x23{}", value),
    }
}

// C c_print: prints the bytes up to a NUL byte; the offset after the NUL, or None when the capture ends first
fn c_print(nd: &mut Nd, p: &Packet<'_>, at: usize) -> Option<usize> {
    let data = p.bytes();
    let mut s = at;
    while s < data.len() {
        let c = data[s];
        s += 1;
        if c == 0 {
            return Some(s);
        }
        nd.print_char(c);
    }
    None
}

// C's PRINT: c_print, then the truncation text when the capture ended first
fn field(nd: &mut Nd, p: &Packet<'_>, at: usize) -> Option<usize> {
    let next = c_print(nd, p, at);
    if next.is_none() {
        nd.print_trunc();
    }
    next
}

// C krb4_print_hdr: name, ".", instance, "@", realm; the offset after them
fn krb4_print_hdr(nd: &mut Nd, p: &Packet<'_>, at: usize) -> Option<usize> {
    let cp = field(nd, p, at + 2)?;
    nd.print(".");
    let cp = field(nd, p, cp)?;
    nd.print("@");
    field(nd, p, cp)
}

// C's KTOHSP: a 16 bit value in the byte order the message gives
fn ktohs(p: &Packet<'_>, little: bool, at: usize) -> R<u16> {
    if little {
        p.le_u16(at)
    } else {
        p.be_u16(at)
    }
}

fn krb4_print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let kind = p.u8(1)?;
    let little = (kind & 1) != 0;
    let ty = (kind & 0xfe) as u32;
    let text = name_of(&TYPES, ty);
    nd_print!(nd, " {} {}: ", if little { "le" } else { "be" }, text);

    match ty {
        2 => {
            let Some(cp) = krb4_print_hdr(nd, p, 0) else {
                return Ok(());
            };
            let cp = cp + 4;
            let minutes = (p.u8(cp)? as u32) * 5;
            nd_print!(nd, " {}min ", minutes);
            let Some(cp) = field(nd, p, cp + 1) else {
                return Ok(());
            };
            nd.print(".");
            if field(nd, p, cp).is_none() {
                return Ok(());
            }
        }
        6 => {
            let version = p.u8(2)?;
            nd_print!(nd, "v{} ", version);
            let Some(cp) = field(nd, p, 3) else {
                return Ok(());
            };
            let first = p.u8(cp)?;
            nd_print!(nd, " ({})", first);
            let second = p.u8(cp + 1)?;
            nd_print!(nd, " ({})", second);
        }
        4 => {
            let Some(cp) = krb4_print_hdr(nd, p, 0) else {
                return Ok(());
            };
            let len = ktohs(p, little, cp + 10)?;
            nd_print!(nd, " ({})", len);
        }
        10 => {
            let Some(cp) = krb4_print_hdr(nd, p, 0) else {
                return Ok(());
            };
            let code = ktohs(p, little, cp + 4)? as u32;
            let text = name_of(&ERRORS, code);
            nd_print!(nd, " {} ", text);
            if field(nd, p, cp + 8).is_none() {
                return Ok(());
            }
        }
        _ => {
            nd.print("(unknown)");
        }
    }
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    nd.print_protocol();

    let version = p.u8(0)?;
    match version {
        1 | 2 | 3 => {
            nd_print!(nd, " v{}", version);
        }
        4 => {
            nd_print!(nd, " v{}", version);
            krb4_print(nd, p)?;
        }
        106 | 107 => {
            nd.print(" v5");
        }
        _ => {}
    }
    Ok(())
}
