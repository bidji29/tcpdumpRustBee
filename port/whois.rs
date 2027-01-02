//! WHOIS (RFC 3912), as upstream/print-whois.c prints it: one call of txtproto_print() (upstream/util-print.c)
//! with no table of commands and no flags, written again here with print_txt_line().

use nd::{nd_print, Nd, Packet, R};

/// print_txt_line(): prints the line that starts at `start`, after `prefix`, and returns the index after its line
/// ending; None (C's 0) when it has none, or when a byte of it is not text (the line is then left unprinted).
/// A read past the bytes captured ends the unit before anything of the line is printed.
fn print_txt_line(nd: &mut Nd, prefix: &str, p: &Packet<'_>, start: usize, len: usize) -> R<Option<usize>> {
    let mut idx = start;
    let mut next = None;
    while idx < len {
        match p.u8(idx)? {
            b'\n' => {
                next = Some(idx + 1);
                break;
            }
            b'\r' => {
                // A CR counts only with its LF, inside the length given.
                if idx + 1 >= len || p.u8(idx + 1)? != b'\n' {
                    return Ok(None);
                }
                next = Some(idx + 2);
                break;
            }
            b'\t' | 0x20..=0x7e => idx += 1,
            _ => return Ok(None),
        }
    }
    let line = p.slice(start, idx - start)?;
    nd.print(prefix);
    nd.print_bytes(line);
    Ok(next)
}

/// whois_print(): the first line alone, or under -v the length and every line up to one that is not text.
pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let len = length as usize;
    nd.print_protocol_caps();
    if nd.vflag() == 0 {
        print_txt_line(nd, ": ", p, 0, len)?;
        return Ok(());
    }
    nd_print!(nd, ", length: {}", length);
    let mut idx = 0;
    while idx < len {
        match print_txt_line(nd, "\n\t", p, idx, len)? {
            Some(next) => idx = next,
            None => break,
        }
    }
    Ok(())
}
