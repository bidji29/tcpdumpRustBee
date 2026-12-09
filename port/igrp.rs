// The Cisco Interior Gateway Routing Protocol: upstream/print-igrp.c of tcpdump 4.99.7 written again in Rust.
// Offsets are counted from the first byte the unit is given: the header is 12 bytes (version and opcode 0,
// edition 1, system 2, interior 4, system networks 6, exterior 8, checksum 10), then entries of 14 bytes.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const IGRP_UPDATE: u32 = 1;
const IGRP_REQUEST: u32 = 2;

// sizeof(struct igrphdr)
const IGRP_HDR_SIZE: u32 = 12;
const IGRP_RTE_SIZE: u32 = 14;

const OP2STR: [(u32, &str); 2] = [(IGRP_UPDATE, "update"), (IGRP_REQUEST, "request")];

fn entry_print(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let delay = p.be_u24(at + 3)?;
    let bandwidth = p.be_u24(at + 6)?;
    let metric = (bandwidth + delay).min(0x00ff_ffff);
    let mtu = p.be_u16(at + 9)?;
    let rel = p.u8(at + 11)?;
    let ld = p.u8(at + 12)?;
    let hct = p.u8(at + 13)?;
    let rate = if bandwidth == 0 { 0 } else { 10_000_000 / bandwidth };
    nd_print!(
        nd,
        " d={} b={} r={} l={} M={} mtu={} in {} hops",
        10 * delay,
        rate,
        rel,
        ld,
        metric,
        mtu,
        hct
    );
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd.print("igrp:");

    // Header
    let mut nint = u32::from(p.be_u16(4)?);
    let mut nsys = u32::from(p.be_u16(6)?);
    let mut next = u32::from(p.be_u16(8)?);

    let vop = p.u8(0)?;
    let edition = p.u8(1)?;
    let system = p.be_u16(2)?;
    let op = u32::from(vop & 0x0f);
    let op_name: String = match nd::tok(&OP2STR, op) {
        Some(text) => String::from(text),
        None => format!("op-\x23{}", op),
    };
    nd_print!(
        nd,
        " {} V{} edit={} AS={} ({}/{}/{})",
        op_name,
        (vop & 0xf0) >> 4,
        edition,
        system,
        nint,
        nsys,
        next
    );
    let cksum = p.be_u16(10)?;
    if nd.vflag() != 0 {
        nd_print!(nd, " checksum=0x{:04x}", cksum);
    }

    // C's unsigned count wraps when fewer than 12 bytes are claimed
    let mut length = length.wrapping_sub(IGRP_HDR_SIZE);
    let mut at = IGRP_HDR_SIZE as usize;
    while length >= IGRP_RTE_SIZE {
        let net0 = p.u8(at)?;
        let net1 = p.u8(at + 1)?;
        let net2 = p.u8(at + 2)?;

        if nint > 0 {
            nd_print!(nd, " *.{}.{}.{}", net0, net1, net2);
            entry_print(nd, p, at)?;
            nint -= 1;
        } else if nsys > 0 {
            nd_print!(nd, " {}.{}.{}.0", net0, net1, net2);
            entry_print(nd, p, at)?;
            nsys -= 1;
        } else if next > 0 {
            nd_print!(nd, " X{}.{}.{}.0", net0, net1, net2);
            entry_print(nd, p, at)?;
            next -= 1;
        } else {
            nd_print!(nd, " [extra bytes {}]", length);
            break;
        }
        at += IGRP_RTE_SIZE as usize;
        length -= IGRP_RTE_SIZE;
    }
    if nint != 0 || nsys != 0 || next != 0 || length != 0 {
        nd.print_invalid();
    }
    Ok(())
}
