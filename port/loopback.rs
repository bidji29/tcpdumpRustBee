// The Loopback Protocol (first the Ethernet Configuration Testing Protocol): upstream/print-loopback.c of
// tcpdump 4.99.7 written again in Rust. Offsets are counted from the first byte the unit is given.

use nd::{nd_print, Nd, Packet, R};

const LOOPBACK_REPLY: u16 = 1;
const LOOPBACK_FWDDATA: u16 = 2;
const MAC_ADDR_LEN: u32 = 6;

// ND_TCHECK_LEN: the len bytes at offset at were captured.
fn tcheck(p: &Packet<'_>, at: usize, len: u32) -> R<()> {
    p.slice(at, len as usize).map(|_| ())
}

fn invalid(nd: &mut Nd, p: &Packet<'_>, at: usize, len: u32) -> R<()> {
    nd.print_invalid();
    tcheck(p, at, len)
}

fn message_print(nd: &mut Nd, p: &Packet<'_>, mut at: usize, mut len: u32) -> R<()> {
    if len < 2 {
        return invalid(nd, p, at, len);
    }
    let function = p.le_u16(at)?;
    at += 2;
    len -= 2;

    match function {
        LOOPBACK_REPLY => {
            nd.print(", Reply");
            if len < 2 {
                return invalid(nd, p, at, len);
            }
            let receipt = p.le_u16(at)?;
            nd_print!(nd, ", receipt number {}", receipt);
            at += 2;
            len -= 2;
            nd_print!(nd, ", data ({} octets)", len);
        }
        LOOPBACK_FWDDATA => {
            nd.print(", Forward Data");
            if len < MAC_ADDR_LEN {
                return invalid(nd, p, at, len);
            }
            let address = p.mac(at)?;
            let text = nd.etheraddr_string(address);
            nd_print!(nd, ", forwarding address {}", text);
            at += MAC_ADDR_LEN as usize;
            len -= MAC_ADDR_LEN;
            nd_print!(nd, ", data ({} octets)", len);
        }
        // Two spaces: the C prints ", %s" of a default text that starts with one.
        _ => nd_print!(nd, ",  invalid ({})", function),
    }
    tcheck(p, at, len)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let mut len = length;

    nd.print("Loopback");
    if len < 2 {
        return invalid(nd, p, 0, len);
    }
    let skip_count = p.le_u16(0)?;
    len -= 2;
    nd_print!(nd, ", skipCount {}", skip_count);
    if skip_count % 8 != 0 {
        nd.print(" (bogus)");
    }
    let skip = u32::from(skip_count);
    if skip > len {
        return invalid(nd, p, 2, len);
    }
    // the octets to skip
    tcheck(p, 2, skip)?;
    len -= skip;
    // the first message to decode
    message_print(nd, p, 2 + skip as usize, len)
}
