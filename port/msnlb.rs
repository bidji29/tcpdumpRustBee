// The MS Network Load Balancing heartbeat: upstream/print-msnlb.c of tcpdump 4.99.7 written again in Rust.
// Offsets are counted from the first byte the unit is given: priority at 8 (little-endian), cluster address at 12,
// host address at 16. The rest of the packet is not looked at.

use nd::{nd_print, Nd, Packet, R};

pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    nd.print("MS NLB heartbeat");

    let priority = p.le_u32(8)?;
    nd_print!(nd, ", host priority: {}", priority);

    let cluster = p.ipv4(12)?;
    let text = nd.ipaddr_string(cluster);
    nd_print!(nd, ", cluster IP: {}", text);

    let host = p.ipv4(16)?;
    let text = nd.ipaddr_string(host);
    nd_print!(nd, ", host IP: {}", text);
    Ok(())
}
