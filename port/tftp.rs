// The unit tftp: upstream/print-tftp.c of tcpdump 4.99.7 (Trivial File Transfer Protocol) in safe Rust.

use nd::{nd_print, Nd, Packet, R};

const RRQ: u32 = 1;
const WRQ: u32 = 2;
const DATA: u32 = 3;
const ACK: u32 = 4;
const TFTP_ERROR: u32 = 5;
const OACK: u32 = 6;

const OP2STR: [(u32, &str); 6] = [
    (RRQ, "RRQ"),
    (WRQ, "WRQ"),
    (DATA, "DATA"),
    (ACK, "ACK"),
    (TFTP_ERROR, "ERROR"),
    (OACK, "OACK"),
];

const ERR2STR: [(u32, &str); 8] = [
    (0, "EUNDEF"),
    (1, "ENOTFOUND"),
    (2, "EACCESS"),
    (3, "ENOSPACE"),
    (4, "EBADOP"),
    (5, "EBADID"),
    (6, "EEXISTS"),
    (7, "ENOUSER"),
];

/// C's nd_printztn(ndo, bp + at, n, ndo->ndo_snapend): the bytes consumed, NUL included, or 0 when no NUL
/// comes within `n` bytes and the capture.
fn printztn(nd: &mut Nd, p: &Packet<'_>, at: usize, n: u32) -> u32 {
    let mut used: u32 = 0;
    for &c in p.from(at).bytes().iter().take(n as usize) {
        used += 1;
        if c == 0 {
            return used;
        }
        nd.print_char(c);
    }
    0
}

/// The option strings that end an RRQ, a WRQ or an OACK.
fn options(nd: &mut Nd, p: &Packet<'_>, mut at: usize, mut length: u32) -> R<()> {
    while length != 0 {
        if p.u8(at)? != 0 {
            nd.print(" ");
        }
        let ui = printztn(nd, p, at, length);
        if ui == 0 {
            nd.print_trunc();
            return Ok(());
        }
        at += ui as usize;
        length -= ui;
    }
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd.print_protocol_caps();
    nd_print!(nd, ", length {}", length);

    if length < 2 {
        nd.print_trunc();
        return Ok(());
    }
    let opcode = u32::from(p.be_u16(0)?);
    match nd::tok(&OP2STR, opcode) {
        Some(name) => nd_print!(nd, ", {}", name),
        None => {
            nd_print!(nd, ", tftp-\x23{}", opcode);
            return Ok(());
        }
    }
    let mut at: usize = 2;
    let mut length = length - 2;

    match opcode {
        RRQ | WRQ => {
            if length == 0 {
                nd.print_trunc();
                return Ok(());
            }
            nd.print(" \"");
            let ui = printztn(nd, p, at, length);
            nd.print("\"");
            if ui == 0 {
                nd.print_trunc();
                return Ok(());
            }
            at += ui as usize;
            length -= ui;

            // The transfer type, for RRQ and WRQ only.
            if length == 0 {
                nd.print_trunc();
                return Ok(());
            }
            nd.print(" ");
            let ui = printztn(nd, p, at, length);
            if ui == 0 {
                nd.print_trunc();
                return Ok(());
            }
            at += ui as usize;
            length -= ui;

            options(nd, p, at, length)?;
        }
        OACK => options(nd, p, at, length)?,
        ACK | DATA => {
            if length < 2 {
                nd.print_trunc();
                return Ok(());
            }
            let block = p.be_u16(at)?;
            nd_print!(nd, " block {}", block);
        }
        TFTP_ERROR => {
            if length < 2 {
                nd.print_trunc();
                return Ok(());
            }
            let code = u32::from(p.be_u16(at)?);
            match nd::tok(&ERR2STR, code) {
                Some(name) => nd_print!(nd, " {}", name),
                None => nd_print!(nd, " tftp-err-\x23{} \"", code),
            }
            at += 2;
            length -= 2;
            if length == 0 {
                nd.print_trunc();
                return Ok(());
            }
            nd.print(" \"");
            let ui = printztn(nd, p, at, length);
            nd.print("\"");
            if ui == 0 {
                nd.print_trunc();
            }
        }
        _ => nd_print!(nd, "(unknown \x23{})", opcode),
    }
    Ok(())
}
