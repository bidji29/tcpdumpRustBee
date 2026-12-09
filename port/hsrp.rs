// The unit hsrp: upstream/print-hsrp.c of tcpdump 4.99.7 written again in Rust. Offsets are counted from the first
// byte the unit is given: the header is eight bytes, then eight of authentication data, then the virtual address.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const OP_CODES: [&str; 3] = ["hello", "coup", "resign"];

// the states: the value, then its name
const STATES: [(u32, &str); 6] = [
    (0, "initial"),
    (1, "learn"),
    (2, "listen"),
    (4, "speak"),
    (8, "standby"),
    (16, "active"),
];

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let version = p.u8(0)?;
    nd_print!(nd, "HSRPv{}", version);
    if version != 0 {
        return Ok(());
    }
    nd.print("-");
    let op = p.u8(1)? as usize;
    let op_text = match OP_CODES.get(op) {
        Some(text) => String::from(*text),
        None => format!("unknown ({})", op),
    };
    nd_print!(nd, "{} ", op_text);
    nd_print!(nd, "{}: ", length);
    let state = p.u8(2)? as u32;
    let state_text = match nd::tok(&STATES, state) {
        Some(text) => String::from(text),
        None => format!("Unknown ({})", state),
    };
    nd_print!(nd, "state={} ", state_text);
    let group = p.u8(6)?;
    nd_print!(nd, "group={} ", group);
    let reserved = p.u8(7)?;
    if reserved != 0 {
        nd_print!(nd, "[reserved={}!] ", reserved);
    }
    let address = p.ipv4(16)?;
    let text = nd.ipaddr_string(address);
    nd_print!(nd, "addr={}", text);
    if nd.vflag() != 0 {
        nd.print(" hellotime=");
        let hello = p.u8(3)?;
        nd.unsigned_relts_print(hello as u32);
        nd.print(" holdtime=");
        let hold = p.u8(4)?;
        nd.unsigned_relts_print(hold as u32);
        let priority = p.u8(5)?;
        nd_print!(nd, " priority={}", priority);
        nd.print(" auth=\"");
        nd.printjnp(p, 8, 8)?;
        nd.print("\"");
    }
    Ok(())
}
