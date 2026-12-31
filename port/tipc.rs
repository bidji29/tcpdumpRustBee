//! Transparent Inter-Process Communication (TIPC): tcpdump 4.99.7's print-tipc.c.

use nd::{nd_print, tok, Nd, Packet, R};

const USERS: &[(u32, &str)] = &[
    (0, "Low Importance Data payload"),
    (1, "Medium Importance Data payload"),
    (2, "High Importance Data payload"),
    (3, "Critical Importance Data payload"),
    (5, "Broadcast Link Protocol internal"),
    (6, "Message Bundler Protocol internal"),
    (7, "Link State Protocol internal"),
    (8, "Connection Manager internal"),
    (10, "Link Changeover Protocol internal"),
    (11, "Name Table Update Protocol internal"),
    (12, "Message Fragmentation Protocol internal"),
    (13, "Neighbor Detection Protocol internal"),
];

const MTYPES: &[(u32, &str)] = &[(0, "CONN_MSG"), (1, "MCAST_MSG"), (2, "NAMED_MSG"), (3, "DIRECT_MSG")];

const LINKCONF_MTYPES: &[(u32, &str)] = &[(0, "Link request"), (1, "Link response")];

/// The fields of the first word that every header shows.
struct Head {
    version: u32,
    user: u32,
    hlen: u32,
    msize: u32,
}

impl Head {
    fn new(w0: u32) -> Head {
        Head {
            version: (w0 >> 29) & 0x07,
            user: (w0 >> 25) & 0x0f,
            hlen: ((w0 >> 21) & 0x0f) * 4,
            msize: w0 & 0x1ffff,
        }
    }

    fn user_name(&self) -> &str {
        tok(USERS, self.user).unwrap_or("unknown")
    }
}

/// A node's address as zone.cluster.node.
struct Addr(u32);

impl core::fmt::Display for Addr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}.{}", (self.0 >> 24) & 0xff, (self.0 >> 12) & 0xfff, self.0 & 0xfff)
    }
}

fn payload(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let head = Head::new(p.be_u32(0)?);
    let w1 = p.be_u32(4)?;
    let mtype = tok(MTYPES, w1 >> 29).unwrap_or("Unknown");
    let prev_node = p.be_u32(12)?;
    let orig_port = p.be_u32(16)?;
    let dest_port = p.be_u32(20)?;
    if head.hlen <= 24 {
        nd_print!(
            nd,
            "TIPC v{}.0 {}:{} > {}, headerlength {} bytes, MessageSize {} bytes, {}, messageType {}",
            head.version,
            Addr(prev_node),
            orig_port,
            dest_port,
            head.hlen,
            head.msize,
            head.user_name(),
            mtype
        );
    } else {
        let orig_node = p.be_u32(24)?;
        let dest_node = p.be_u32(28)?;
        nd_print!(
            nd,
            "TIPC v{}.0 {}:{} > {}:{}, headerlength {} bytes, MessageSize {} bytes, {}, messageType {}",
            head.version,
            Addr(orig_node),
            orig_port,
            Addr(dest_node),
            dest_port,
            head.hlen,
            head.msize,
            head.user_name(),
            mtype
        );
        if nd.vflag() != 0 {
            let w2 = p.be_u32(8)?;
            nd_print!(
                nd,
                "\n\tPrevious Node {}, Broadcast Ack {}, Link Ack {}, Link Sequence {}",
                Addr(prev_node),
                w1 & 0xffff,
                w2 >> 16,
                w2 & 0xffff
            );
        }
    }
    Ok(())
}

fn internal(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let head = Head::new(p.be_u32(0)?);
    let w1 = p.be_u32(4)?;
    let orig_node = p.be_u32(24)?;
    let dest_node = p.be_u32(28)?;
    nd_print!(
        nd,
        "TIPC v{}.0 {} > {}, headerlength {} bytes, MessageSize {} bytes, {}, messageType {} (0x{:08x})",
        head.version,
        Addr(orig_node),
        Addr(dest_node),
        head.hlen,
        head.msize,
        head.user_name(),
        tok(MTYPES, w1 >> 29).unwrap_or("Unknown"),
        w1
    );
    if nd.vflag() != 0 {
        let w2 = p.be_u32(8)?;
        let prev_node = p.be_u32(12)?;
        let w4 = p.be_u32(16)?;
        let w5 = p.be_u32(20)?;
        let trans_seq = p.be_u32(32)?;
        let w9 = p.be_u32(36)?;
        nd_print!(
            nd,
            "\n\tPrevious Node {}, Session No. {}, Broadcast Ack {}, Sequence Gap {},  Broadcast Gap After {}, Broadcast Gap To {}, Last Sent Packet No. {}, Next sent Packet No. {}, Transport Sequence {}, msg_count {}, Link Tolerance {}",
            Addr(prev_node),
            w5 >> 16,
            w1 & 0xffff,
            (w1 >> 16) & 0x1fff,
            w2 >> 16,
            w2 & 0xffff,
            w4 >> 16,
            w4 & 0xffff,
            trans_seq,
            w9 >> 16,
            w9 & 0xffff
        );
    }
    Ok(())
}

fn link_conf(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let head = Head::new(p.be_u32(0)?);
    let w1 = p.be_u32(4)?;
    let dest_domain = p.be_u32(8)?;
    let prev_node = p.be_u32(12)?;
    nd_print!(
        nd,
        "TIPC v{}.0 {} > {}, headerlength {} bytes, MessageSize {} bytes, {}, messageType {}",
        head.version,
        Addr(prev_node),
        Addr(dest_domain),
        head.hlen,
        head.msize,
        head.user_name(),
        tok(LINKCONF_MTYPES, w1 >> 29).unwrap_or("Unknown")
    );
    if nd.vflag() != 0 {
        let ntwrk_id = p.be_u32(16)?;
        let w5 = p.be_u32(20)?;
        nd_print!(nd, "\n\tNodeSignature {}, network_id {}, media_id {}", w1 & 0xffff, ntwrk_id, w5 & 0xff);
    }
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, _length: u32, _ttl: u32) -> R<()> {
    match Head::new(p.be_u32(0)?).user {
        0..=3 | 8 | 11 => payload(nd, p),
        13 => link_conf(nd, p),
        5..=7 | 10 | 12 => internal(nd, p),
        _ => Ok(()),
    }
}
