// The unit ipcomp: upstream/print-ipcomp.c of tcpdump 4.99.7 written again in Rust. The header is the next header,
// the flags and the compression parameter index, of which only the index is read and printed.

use nd::{nd_print, Nd, Packet, R};

pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let cpi = p.be_u16(2)?;
    nd_print!(nd, "IPComp(cpi=0x{:04x})", cpi);
    Ok(())
}
