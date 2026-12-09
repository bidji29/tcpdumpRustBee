// The Secure Shell banner: upstream/print-ssh.c of tcpdump 4.99.7 written again in Rust. Offsets are counted from
// the first byte the unit is given. Only the first four bytes are tested against the capture (not the length the
// unit is given), as in C; after them the loop stays below that length.

use nd::{Nd, Packet, R};

// C label print: the line without its end, printed from the first byte on
fn show_line(nd: &mut Nd, p: &Packet<'_>, idx: usize) -> R<()> {
    nd.print(": ");
    nd.print_protocol_caps();
    nd.print(": ");
    let line = p.slice(0, idx)?;
    nd.print_bytes(line);
    Ok(())
}

fn print_version(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let magic = [b'S', b'S', b'H', b'-'];
    for (i, want) in magic.iter().enumerate() {
        if p.u8(i)? != *want {
            return Ok(());
        }
    }
    let mut idx = magic.len();
    let len = length as usize;

    while idx < len {
        let c = p.u8(idx)?;
        if c == b'\n' {
            // LF alone: end of line
            return show_line(nd, p, idx);
        } else if c == b'\r' {
            // CR: an LF must follow, in this packet
            if idx + 1 >= len {
                return Ok(());
            }
            if p.u8(idx + 1)? == b'\n' {
                return show_line(nd, p, idx);
            }
            // CR followed by something else: treated as binary data, not printed
            return Ok(());
        } else if !(0x20..=0x7e).contains(&c) {
            // not printable ASCII: binary data, not printed
            return Ok(());
        }
        idx += 1;
    }
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    print_version(nd, p, length)
}
