// The IPv6 Routing Information Protocol (RIPng): upstream/print-ripng.c of tcpdump 4.99.7 written again in Rust.
// Offsets are counted from the first byte the unit is given: command 0, version 1, two bytes, then the entries
// from 4 on, each of 20 bytes (address 0, tag 16, prefix length 18, metric 19).

use nd::{nd_print, Nd, Packet, R};

const RIP6_VERSION: u8 = 1;
const RIP6_REQUEST: u8 = 1;
const RIP6_RESPONSE: u8 = 2;
const HOPCNT_INFINITY6: u8 = 16;

// sizeof(struct rip6) - sizeof(struct netinfo6), and sizeof(struct netinfo6)
const HEADER_SIZE: u32 = 4;
const ENTRY_SIZE: u32 = 20;

fn entry_print(nd: &mut Nd, p: &Packet<'_>, at: usize, print_metric: bool) -> R<()> {
    let address = p.ipv6(at)?;
    let plen = p.u8(at + 18)?;
    let text = nd.ip6addr_string(address);
    nd_print!(nd, "{}/{}", text, plen);
    let tag = p.be_u16(at + 16)?;
    if tag != 0 {
        nd_print!(nd, " [{}]", tag);
    }
    let metric = p.u8(at + 19)?;
    if metric != 0 && print_metric {
        nd_print!(nd, " ({})", metric);
    }
    Ok(())
}

// The entries from 4 on while a whole one is left; false when bytes are left over (C: goto invalid).
fn entries_print(nd: &mut Nd, p: &Packet<'_>, mut length_left: u32, print_metric: bool) -> R<bool> {
    let mut at = HEADER_SIZE as usize;
    while length_left >= ENTRY_SIZE {
        if nd.vflag() > 1 {
            nd.print("\n\t");
        } else {
            nd.print(" ");
        }
        entry_print(nd, p, at, print_metric)?;
        length_left -= ENTRY_SIZE;
        at += ENTRY_SIZE as usize;
    }
    Ok(length_left == 0)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let vers = p.u8(1)?;
    if vers != RIP6_VERSION {
        nd.print_protocol();
        nd_print!(nd, " [version {}, must be {}]", vers, RIP6_VERSION);
        nd.print_invalid();
        return Ok(());
    }
    let cmd = p.u8(0)?;
    match cmd {
        RIP6_REQUEST => {
            let mut length_left = length;
            if length_left < HEADER_SIZE {
                nd.print_invalid();
                return Ok(());
            }
            length_left -= HEADER_SIZE;
            let j = length_left / ENTRY_SIZE;
            if j == 1 {
                let metric = p.u8(HEADER_SIZE as usize + 19)?;
                if metric == HOPCNT_INFINITY6 {
                    let dest = p.slice(HEADER_SIZE as usize, 16)?;
                    if dest.iter().all(|&b| b == 0) {
                        nd.print(" ripng-req dump");
                        return Ok(());
                    }
                }
            }
            if j * ENTRY_SIZE != length_left {
                nd_print!(nd, " ripng-req {}[{}]:", j, length);
            } else {
                nd_print!(nd, " ripng-req {}:", j);
            }
            if !entries_print(nd, p, length_left, false)? {
                nd.print_invalid();
            }
        }
        RIP6_RESPONSE => {
            let mut length_left = length;
            if length_left < HEADER_SIZE {
                nd.print_invalid();
                return Ok(());
            }
            length_left -= HEADER_SIZE;
            let j = length_left / ENTRY_SIZE;
            if j * ENTRY_SIZE != length_left {
                nd_print!(nd, " ripng-resp {}[{}]:", j, length);
            } else {
                nd_print!(nd, " ripng-resp {}:", j);
            }
            if !entries_print(nd, p, length_left, true)? {
                nd.print_invalid();
            }
        }
        _ => {
            nd_print!(nd, " ripng-{} ?? {}", cmd, length);
            nd.print_invalid();
        }
    }
    Ok(())
}
