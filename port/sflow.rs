// sFlow printer: upstream/print-sflow.c (tcpdump 4.99.7), with its quirks.

use nd::{nd_print, tok, Nd, Packet, R};

const DATAGRAM_LEN: usize = 28;
const DATAGRAM_V6_LEN: usize = 40;

const SAMPLE_TYPES: [(u32, &str); 4] = [
    (1, "flow sample"),
    (2, "counter sample"),
    (3, "expanded flow sample"),
    (4, "expanded counter sample"),
];

const FLOW_TYPES: [(u32, &str); 16] = [
    (1, "Raw packet"),
    (2, "Ethernet frame"),
    (3, "IPv4 Data"),
    (4, "IPv6 Data"),
    (1001, "Extended Switch data"),
    (1002, "Extended Router data"),
    (1003, "Extended Gateway data"),
    (1004, "Extended User data"),
    (1005, "Extended URL data"),
    (1006, "Extended MPLS data"),
    (1007, "Extended NAT data"),
    (1008, "Extended MPLS tunnel"),
    (1009, "Extended MPLS VC"),
    (1010, "Extended MPLS FEC"),
    (1011, "Extended MPLS LVP FEC"),
    (1012, "Extended VLAN Tunnel"),
];

const RAW_PROTOCOLS: [(u32, &str); 3] = [(1, "Ethernet"), (11, "IPv4"), (12, "IPv6")];

const COUNTER_TYPES: [(u32, &str); 6] = [
    (1, "Generic counter"),
    (2, "Ethernet counter"),
    (3, "Token ring counter"),
    (4, "100 BaseVG counter"),
    (5, "Vlan counter"),
    (1001, "Processor counter"),
];

const DIRECTIONS: [(u32, &str); 5] = [
    (0, "unknown"),
    (1, "full-duplex"),
    (2, "half-duplex"),
    (3, "in"),
    (4, "out"),
];

fn up_down<'a>(bit: u32) -> &'a str {
    if bit != 0 {
        "up"
    } else {
        "down"
    }
}

// Each record printer returns true where the C function returns 1 (invalid).

fn counter_generic(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 88 {
        return Ok(true);
    }
    let w = |o: usize| p.be_u32(at + o);
    let q = |o: usize| p.be_u64(at + o);

    let (index, iftype, speed, dir) = (w(0)?, w(4)?, q(8)?, w(16)?);
    nd_print!(
        nd,
        "\n\t      ifindex {}, iftype {}, ifspeed {}, ifdirection {} ({})",
        index,
        iftype,
        speed,
        dir,
        tok(&DIRECTIONS, dir).unwrap_or("Unknown")
    );
    let status = w(20)?;
    nd_print!(
        nd,
        "\n\t      ifstatus {}, adminstatus: {}, operstatus: {}",
        status,
        up_down(status & 1),
        up_down((status >> 1) & 1)
    );
    let (octets, a, b, c, d) = (q(24)?, w(32)?, w(36)?, w(40)?, w(44)?);
    nd_print!(
        nd,
        "\n\t      In octets {}, unicast pkts {}, multicast pkts {}, broadcast pkts {}, discards {}",
        octets,
        a,
        b,
        c,
        d
    );
    let (errors, unknown) = (w(48)?, w(52)?);
    nd_print!(nd, "\n\t      In errors {}, unknown protos {}", errors, unknown);
    let (octets, a, b, c, d) = (q(56)?, w(64)?, w(68)?, w(72)?, w(76)?);
    nd_print!(
        nd,
        "\n\t      Out octets {}, unicast pkts {}, multicast pkts {}, broadcast pkts {}, discards {}",
        octets,
        a,
        b,
        c,
        d
    );
    let (errors, promisc) = (w(80)?, w(84)?);
    nd_print!(nd, "\n\t      Out errors {}, promisc mode {}", errors, promisc);
    Ok(false)
}

fn counter_ethernet(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 52 {
        return Ok(true);
    }
    let w = |o: usize| p.be_u32(at + o);

    let (a, b, c, d, e) = (w(0)?, w(4)?, w(8)?, w(12)?, w(16)?);
    nd_print!(
        nd,
        "\n\t      align errors {}, fcs errors {}, single collision {}, multiple collision {}, test error {}",
        a,
        b,
        c,
        d,
        e
    );
    let (a, b, c, d) = (w(20)?, w(24)?, w(28)?, w(32)?);
    nd_print!(
        nd,
        "\n\t      deferred {}, late collision {}, excessive collision {}, mac trans error {}",
        a,
        b,
        c,
        d
    );
    let (a, b, c, d) = (w(36)?, w(40)?, w(44)?, w(48)?);
    nd_print!(
        nd,
        "\n\t      carrier error {}, frames too long {}, mac receive errors {}, symbol errors {}",
        a,
        b,
        c,
        d
    );
    Ok(false)
}

fn counter_basevg(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 80 {
        return Ok(true);
    }
    let w = |o: usize| p.be_u32(at + o);
    let q = |o: usize| p.be_u64(at + o);

    let (frames, octets) = (w(0)?, q(4)?);
    nd_print!(nd, "\n\t      in high prio frames {}, in high prio octets {}", frames, octets);
    let (frames, octets) = (w(12)?, q(16)?);
    nd_print!(nd, "\n\t      in norm prio frames {}, in norm prio octets {}", frames, octets);
    let (a, b, c, d) = (w(24)?, w(28)?, w(32)?, w(36)?);
    nd_print!(
        nd,
        "\n\t      in ipm errors {}, oversized {}, in data errors {}, null addressed frames {}",
        a,
        b,
        c,
        d
    );
    let (frames, octets, trans) = (w(40)?, q(44)?, w(52)?);
    nd_print!(
        nd,
        "\n\t      out high prio frames {}, out high prio octets {}, trans into frames {}",
        frames,
        octets,
        trans
    );
    let (a, b, c) = (q(56)?, q(64)?, q(72)?);
    nd_print!(
        nd,
        "\n\t      in hc high prio octets {}, in hc norm prio octets {}, out hc high prio octets {}",
        a,
        b,
        c
    );
    Ok(false)
}

fn counter_vlan(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 28 {
        return Ok(true);
    }
    let w = |o: usize| p.be_u32(at + o);

    let (id, octets) = (w(0)?, p.be_u64(at + 4)?);
    let (a, b, c, d) = (w(12)?, w(16)?, w(20)?, w(24)?);
    nd_print!(
        nd,
        "\n\t      vlan_id {}, octets {}, unicast_pkt {}, multicast_pkt {}, broadcast_pkt {}, discards {}",
        id,
        octets,
        a,
        b,
        c,
        d
    );
    Ok(false)
}

fn counter_processor(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 28 {
        return Ok(true);
    }
    let w = |o: usize| p.be_u32(at + o);

    let (a, b, c) = (w(0)?, w(4)?, w(8)?);
    let (total, free) = (p.be_u64(at + 12)?, p.be_u64(at + 20)?);
    nd_print!(
        nd,
        "\n\t      5sec {}, 1min {}, 5min {}, total_mem {}, total_mem {}",
        a,
        b,
        c,
        total,
        free
    );
    Ok(false)
}

fn counter_records(
    nd: &mut Nd,
    p: &Packet<'_>,
    mut at: usize,
    mut len: usize,
    mut records: u32,
) -> R<bool> {
    while records > 0 {
        if len < 8 {
            return Ok(true);
        }
        let format = p.be_u32(at)?;
        let kind = format & 0x0fff;
        let enterprise = format >> 20;
        let size = p.be_u32(at + 4)?;
        let name = if enterprise == 0 {
            tok(&COUNTER_TYPES, kind).unwrap_or("Unknown")
        } else {
            "Unknown"
        };
        nd_print!(nd, "\n\t    enterprise {}, {} ({}) length {}", enterprise, name, kind, size);
        at += 8;
        len -= 8;
        if len < size as usize {
            return Ok(true);
        }
        if enterprise == 0 {
            let invalid = match kind {
                1 => counter_generic(nd, p, at, len)?,
                2 => counter_ethernet(nd, p, at, len)?,
                3 => false,
                4 => counter_basevg(nd, p, at, len)?,
                5 => counter_vlan(nd, p, at, len)?,
                1001 => counter_processor(nd, p, at, len)?,
                _ => {
                    if nd.vflag() <= 1 {
                        nd.print_unknown_data(p, at, "\n\t\t", size);
                    }
                    false
                }
            };
            if invalid {
                return Ok(true);
            }
        }
        at += size as usize;
        len -= size as usize;
        records -= 1;
    }
    Ok(false)
}

fn raw_packet(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 16 {
        return Ok(true);
    }
    let protocol = p.be_u32(at)?;
    let (length, stripped, header) = (p.be_u32(at + 4)?, p.be_u32(at + 8)?, p.be_u32(at + 12)?);
    nd_print!(
        nd,
        "\n\t      protocol {} ({}), length {}, stripped bytes {}, header_size {}",
        tok(&RAW_PROTOCOLS, protocol).unwrap_or("Unknown"),
        protocol,
        length,
        stripped,
        header
    );
    Ok(false)
}

fn ethernet_frame(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 24 {
        return Ok(true);
    }
    let (length, kind) = (p.be_u32(at)?, p.be_u32(at + 20)?);
    nd_print!(nd, "\n\t      frame len {}, type {}", length, kind);
    Ok(false)
}

fn switch_data(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 16 {
        return Ok(true);
    }
    let (a, b) = (p.be_u32(at)?, p.be_u32(at + 4)?);
    let (c, d) = (p.be_u32(at + 8)?, p.be_u32(at + 12)?);
    nd_print!(nd, "\n\t      src vlan {}, src pri {}, dst vlan {}, dst pri {}", a, b, c, d);
    Ok(false)
}

fn flow_records(
    nd: &mut Nd,
    p: &Packet<'_>,
    mut at: usize,
    mut len: usize,
    mut records: u32,
) -> R<bool> {
    while records > 0 {
        if len < 8 {
            return Ok(true);
        }
        let format = p.be_u32(at)?;
        let kind = format & 0x0fff;
        let enterprise = format >> 12;
        let size = p.be_u32(at + 4)?;
        let name = if enterprise == 0 {
            tok(&FLOW_TYPES, kind).unwrap_or("Unknown")
        } else {
            "Unknown"
        };
        nd_print!(nd, "\n\t    enterprise {} {} ({}) length {}", enterprise, name, kind, size);
        at += 8;
        len -= 8;
        if len < size as usize {
            return Ok(true);
        }
        if enterprise == 0 {
            let invalid = match kind {
                1 => raw_packet(nd, p, at, len)?,
                1001 => switch_data(nd, p, at, len)?,
                2 => ethernet_frame(nd, p, at, len)?,
                3 | 4 | 1002..=1012 => false,
                _ => {
                    if nd.vflag() <= 1 {
                        nd.print_unknown_data(p, at, "\n\t\t", size);
                    }
                    false
                }
            };
            if invalid {
                return Ok(true);
            }
        }
        at += size as usize;
        len -= size as usize;
        records -= 1;
    }
    Ok(false)
}

fn counter_sample(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 12 {
        return Ok(true);
    }
    let records = p.be_u32(at + 8)?;
    let (seqnum, kind, index) = (p.be_u32(at)?, p.u8(at + 4)?, p.be_u24(at + 5)?);
    nd_print!(nd, " seqnum {}, type {}, idx {}, records {}", seqnum, kind, index, records);
    counter_records(nd, p, at + 12, len - 12, records)
}

fn expanded_counter_sample(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 16 {
        return Ok(true);
    }
    let records = p.be_u32(at + 12)?;
    let (seqnum, kind, index) = (p.be_u32(at)?, p.be_u32(at + 4)?, p.be_u32(at + 8)?);
    nd_print!(nd, " seqnum {}, type {}, idx {}, records {}", seqnum, kind, index, records);
    counter_records(nd, p, at + 16, len - 16, records)
}

fn flow_sample(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 32 {
        return Ok(true);
    }
    let w = |o: usize| p.be_u32(at + o);
    let records = w(28)?;
    let (seqnum, kind, index) = (w(0)?, p.u8(at + 4)?, p.be_u24(at + 5)?);
    let (rate, pool, drops, input, output) = (w(8)?, w(12)?, w(16)?, w(20)?, w(24)?);
    nd_print!(
        nd,
        " seqnum {}, type {}, idx {}, rate {}, pool {}, drops {}, input {} output {} records {}",
        seqnum,
        kind,
        index,
        rate,
        pool,
        drops,
        input,
        output,
        records
    );
    flow_records(nd, p, at + 32, len - 32, records)
}

fn expanded_flow_sample(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<bool> {
    if len < 44 {
        return Ok(true);
    }
    let w = |o: usize| p.be_u32(at + o);
    let records = w(40)?;
    let (seqnum, kind, index) = (w(0)?, w(4)?, w(8)?);
    let (rate, pool, drops) = (w(12)?, w(16)?, w(20)?);
    nd_print!(
        nd,
        " seqnum {}, type {}, idx {}, rate {}, pool {}, drops {}, records {}",
        seqnum,
        kind,
        index,
        rate,
        pool,
        drops,
        records
    );
    flow_records(nd, p, at + 44, len - 44, records)
}

// The C label `invalid`: the mark, then the check that what is left was captured.
fn invalid(nd: &mut Nd, p: &Packet<'_>, at: usize, len: usize) -> R<()> {
    nd.print_invalid();
    p.slice(at, len)?;
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let len = length as usize;
    let ip_version = p.be_u32(4)?;

    if (len < DATAGRAM_LEN && ip_version == 1) || (len < DATAGRAM_V6_LEN && ip_version == 2) {
        let version = p.be_u32(0)?;
        nd_print!(nd, "sFlowv{}", version);
        nd_print!(nd, " [length {} < {}]", length, DATAGRAM_LEN);
        nd.print_invalid();
        return Ok(());
    }
    p.slice(0, DATAGRAM_LEN)?;

    let version = p.be_u32(0)?;
    if version != 5 {
        nd_print!(nd, "sFlow version {} packet not supported", version);
        return Ok(());
    }

    let v4 = ip_version == 1;
    let family = if v4 { "IPv4" } else { "IPv6" };
    let base = if v4 { DATAGRAM_LEN } else { DATAGRAM_V6_LEN };

    if nd.vflag() < 1 {
        let agent = if v4 {
            nd.ipaddr_string(p.ipv4(8)?)
        } else {
            nd.ip6addr_string(p.ipv6(8)?)
        };
        let id = p.be_u32(base - 16)?;
        nd_print!(
            nd,
            "sFlowv{}, {} agent {}, agent-id {}, length {}",
            version,
            family,
            agent,
            id,
            length
        );
        return Ok(());
    }

    let mut samples = p.be_u32(base - 4)?;
    let agent = if v4 {
        nd.ipaddr_string(p.ipv4(8)?)
    } else {
        nd.ip6addr_string(p.ipv6(8)?)
    };
    let id = p.be_u32(base - 16)?;
    let seqnum = p.be_u32(base - 12)?;
    let uptime = p.be_u32(base - 8)?;
    nd_print!(
        nd,
        "sFlowv{}, {} agent {}, agent-id {}, seqnum {}, uptime {}, samples {}, length {}",
        version,
        family,
        agent,
        id,
        seqnum,
        uptime,
        samples,
        length
    );
    if len < base {
        nd_print!(nd, " [tlen {} < {}]", length, base);
        return invalid(nd, p, 0, len);
    }

    let mut at = base;
    let mut left = len - base;
    while samples > 0 && left > 0 {
        let kind = p.be_u32(at)? & 0x0fff;
        let size = p.be_u32(at + 4)?;
        if left < 8 {
            return invalid(nd, p, at, left);
        }
        at += 8;
        left -= 8;

        let name = tok(&SAMPLE_TYPES, kind).unwrap_or("Unknown");
        nd_print!(nd, "\n\t{} ({}), length {},", name, kind, size);
        if kind == 0 || size == 0 {
            return Ok(());
        }
        if left < size as usize {
            return invalid(nd, p, at, left);
        }
        p.slice(at, size as usize)?;

        let bad = match kind {
            1 => flow_sample(nd, p, at, left)?,
            2 => counter_sample(nd, p, at, left)?,
            3 => expanded_flow_sample(nd, p, at, left)?,
            4 => expanded_counter_sample(nd, p, at, left)?,
            _ => {
                if nd.vflag() <= 1 {
                    nd.print_unknown_data(p, at, "\n\t    ", size);
                }
                false
            }
        };
        if bad {
            return invalid(nd, p, at, left);
        }
        at += size as usize;
        left -= size as usize;
        samples -= 1;
    }
    Ok(())
}
