//! tcpdump's PTP printer (upstream/print-ptp.c) in safe Rust.
use nd::{nd_print, Nd, Packet, R};

const HEADER_LEN: u32 = 34;

const MSG_TYPES: [(u32, &str); 10] = [
    (0x0, "sync msg"),
    (0x1, "delay req msg"),
    (0x2, "peer delay req msg"),
    (0x3, "peer delay resp msg"),
    (0x8, "follow up msg"),
    (0x9, "delay resp msg"),
    (0xA, "pdelay resp fup msg"),
    (0xB, "announce msg"),
    (0xC, "signaling msg"),
    (0xD, "management msg"),
];

const CONTROLS: [(u32, &str); 6] = [
    (0x0, "Sync"),
    (0x1, "Delay_Req"),
    (0x2, "Follow_Up"),
    (0x3, "Delay_Resp"),
    (0x4, "Management"),
    (0x5, "Other"),
];

const FLAGS: [(u16, &str); 13] = [
    (0x1, "l1 61"),
    (0x2, "l1 59"),
    (0x4, "utc reasonable"),
    (0x8, "timescale"),
    (0x10, "time tracable"),
    (0x20, "frequency tracable"),
    (0x100, "alternate master"),
    (0x200, "two step"),
    (0x400, "unicast"),
    (0x1000, "profile specific 1"),
    (0x2000, "profile specific 2"),
    (0x4000, "security mask"),
    (0x18C0, "unknown"),
];

const PRECISE_ORIGIN: &str = "preciseOriginTimeStamp";
const ORIGIN: &str = "originTimeStamp";
const RECEIVE: &str = "receiveTimeStamp";

fn be48(p: &Packet<'_>, at: usize) -> R<u64> {
    let b = p.slice(at, 6)?;
    Ok(b.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x)))
}

fn flags_text(nd: &mut Nd, flags: u16) {
    let mut sep = "";
    for &(mask, name) in FLAGS.iter() {
        if flags & mask == mask {
            nd_print!(nd, "{}{}", sep, name);
            sep = ", ";
        }
    }
    if sep.is_empty() {
        nd.print("none");
    }
}

fn port_identity(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let identity = p.be_u64(at)?;
    nd_print!(nd, ", port identity: 0x{:x}", identity);
    let port = p.be_u16(at + 8)?;
    nd_print!(nd, ", port id: {}", port);
    Ok(())
}

fn timestamp(nd: &mut Nd, p: &Packet<'_>, at: usize, label: &str) -> R<()> {
    nd_print!(nd, ", {}:", label);
    let secs = be48(p, at)?;
    nd_print!(nd, " {} seconds,", secs);
    let nsecs = p.be_u32(at + 6)?;
    nd_print!(nd, " {} nanoseconds", nsecs);
    Ok(())
}

fn timestamp_identity(nd: &mut Nd, p: &Packet<'_>, at: usize, label: &str) -> R<()> {
    timestamp(nd, p, at, label)?;
    port_identity(nd, p, at + 10)
}

fn announce(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    nd_print!(nd, ", {}:", ORIGIN);
    let secs = be48(p, at)?;
    nd_print!(nd, " {} seconds", secs);
    let nsecs = p.be_u32(at + 6)?;
    nd_print!(nd, " {} nanoseconds", nsecs);
    let utc = p.be_u16(at + 10)?;
    nd_print!(nd, ", origin cur utc:{}", utc);
    let rsvd = p.u8(at + 12)?;
    nd_print!(nd, ", rsvd: {}", rsvd);
    let prio1 = p.u8(at + 13)?;
    nd_print!(nd, ", gm priority_1: {}", prio1);
    let class = p.u8(at + 14)?;
    nd_print!(nd, ", gm clock class: {}", class);
    let accuracy = p.u8(at + 15)?;
    nd_print!(nd, ", gm clock accuracy: {}", accuracy);
    let variance = p.be_u16(at + 16)?;
    nd_print!(nd, ", gm clock variance: {}", variance);
    let prio2 = p.u8(at + 18)?;
    nd_print!(nd, ", gm priority_2: {}", prio2);
    let clock = p.be_u64(at + 19)?;
    nd_print!(nd, ", gm clock id: 0x{:x}", clock);
    let steps = p.be_u16(at + 27)?;
    nd_print!(nd, ", steps removed: {}", steps);
    let source = p.u8(at + 29)?;
    nd_print!(nd, ", time source: 0x{:x}", source);
    Ok(())
}

fn management(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    port_identity(nd, p, at)?;
    let start = p.u8(at + 10)?;
    nd_print!(nd, ", start boundary hops: {}", start);
    let hops = p.u8(at + 11)?;
    nd_print!(nd, ", boundary hops: {}", hops);
    let flags = p.u8(at + 12)?;
    nd_print!(nd, ", flags: 0x{:x}", flags);
    let reserved = p.u8(at + 13)?;
    nd_print!(nd, ", reserved: 0x{:x}", reserved);
    Ok(())
}

fn version2(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let first = p.u8(0)?;
    nd_print!(nd, ", majorSdoId: 0x{:x}", first >> 4);
    let msg_type = first & 0x0F;
    let type_name = nd::tok(&MSG_TYPES, u32::from(msg_type)).unwrap_or("Reserved");
    nd_print!(nd, ", msg type: {}", type_name);

    let msg_len = p.be_u16(2)?;
    nd_print!(nd, ", length: {}", msg_len);
    let domain = p.be_u16(4)?;
    nd_print!(nd, ", domain: {}", domain >> 8);
    nd_print!(nd, ", reserved1: {}", domain & 0xFF);
    let flags = p.be_u16(6)?;
    nd.print(", Flags [");
    flags_text(nd, flags);
    nd.print("]");
    let correction = be48(p, 8)?;
    nd_print!(nd, ", NS correction: {}", correction);
    let sub = p.be_u16(14)?;
    nd_print!(nd, ", sub NS correction: {}", sub);
    let reserved2 = p.be_u32(16)?;
    nd_print!(nd, ", reserved2: {}", reserved2);
    let clock = p.be_u64(20)?;
    nd_print!(nd, ", clock identity: 0x{:x}", clock);
    let port = p.be_u16(28)?;
    nd_print!(nd, ", port id: {}", port);
    let sequence = p.be_u16(30)?;
    nd_print!(nd, ", seq id: {}", sequence);
    let control = p.u8(32)?;
    let control_name = nd::tok(&CONTROLS, u32::from(control)).unwrap_or("Reserved");
    nd_print!(nd, ", control: {} ({})", control, control_name);
    let interval = p.be_u16(32)? & 0xFF;
    nd_print!(nd, ", log message interval: {}", interval);

    match msg_type {
        0x0 | 0x1 => timestamp(nd, p, 34, ORIGIN),
        0x2 => timestamp_identity(nd, p, 34, PRECISE_ORIGIN),
        0x3 | 0x9 => timestamp_identity(nd, p, 34, RECEIVE),
        0x8 => timestamp(nd, p, 34, PRECISE_ORIGIN),
        0xA => timestamp_identity(nd, p, 34, PRECISE_ORIGIN),
        0xB => announce(nd, p, 34),
        0xC => port_identity(nd, p, 34),
        0xD => management(nd, p, 34),
        _ => Ok(()),
    }
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if length < HEADER_LEN {
        nd_print!(nd, " [length {} < {}]", length, HEADER_LEN);
        nd.print_invalid();
        return Ok(());
    }
    let word = p.be_u16(0)?;
    let major = word & 0x0F;
    let minor = (word & 0xF0) >> 4;
    if minor != 0 {
        nd_print!(nd, "PTPv{}.{}", major, minor);
    } else {
        nd_print!(nd, "PTPv{}", major);
    }
    match major {
        1 => {
            nd.print(" (not implemented)");
            Ok(())
        }
        2 => version2(nd, p),
        _ => Ok(()),
    }
}
