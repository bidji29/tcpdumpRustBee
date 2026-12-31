// The IEEE 802.3 slow protocols (LACP, MARKER, OAM), as upstream/print-slow.c prints them.

use alloc::string::String;
use nd::{nd_print, tok, Nd, Packet, R};

const PROTOS: &[(u32, &str)] = &[(1, "LACP"), (2, "MARKER"), (3, "OAM")];

const OAM_FLAGS: &[(u32, &str)] = &[
    (0x01, "Link Fault"),
    (0x02, "Dying Gasp"),
    (0x04, "Critical Event"),
    (0x08, "Local Evaluating"),
    (0x10, "Local Stable"),
    (0x20, "Remote Evaluating"),
    (0x40, "Remote Stable"),
];

const OAM_CODES: &[(u32, &str)] = &[
    (0x00, "Information"),
    (0x01, "Event Notification"),
    (0x02, "Variable Request"),
    (0x03, "Variable Response"),
    (0x04, "Loopback Control"),
    (0xfe, "Vendor Private"),
];

const INFO_TYPES: &[(u32, &str)] = &[
    (0x00, "End of TLV marker"),
    (0x01, "Local"),
    (0x02, "Remote"),
    (0xfe, "Organization specific"),
];

const PARSER: &[(u32, &str)] = &[(0, "forwarding"), (1, "looping back"), (2, "discarding"), (3, "reserved")];

const MUX: &[(u32, &str)] = &[(0, "forwarding"), (4, "discarding")];

const OAM_CONFIG: &[(u32, &str)] = &[
    (0x01, "Active"),
    (0x02, "Unidirectional"),
    (0x04, "Remote-Loopback"),
    (0x08, "Link-Events"),
    (0x10, "Variable-Retrieval"),
];

const LINK_EVENTS: &[(u32, &str)] = &[
    (0x00, "End of TLV marker"),
    (0x01, "Errored Symbol Period Event"),
    (0x02, "Errored Frame Event"),
    (0x03, "Errored Frame Period Event"),
    (0x04, "Errored Frame Seconds Summary Event"),
    (0xfe, "Organization specific"),
];

const LOOPBACK: &[(u32, &str)] = &[(0x01, "Enable OAM Remote Loopback"), (0x02, "Disable OAM Remote Loopback")];

const TLVS: &[(u32, &str)] = &[
    (0x100, "Terminator"),
    (0x101, "Actor Information"),
    (0x102, "Partner Information"),
    (0x103, "Collector Information"),
    (0x200, "Terminator"),
    (0x201, "Marker Information"),
];

const LACP_STATE: &[(u32, &str)] = &[
    (0x01, "Activity"),
    (0x02, "Timeout"),
    (0x04, "Aggregation"),
    (0x08, "Synchronization"),
    (0x10, "Collecting"),
    (0x20, "Distributing"),
    (0x40, "Default"),
    (0x80, "Expired"),
];

const OUIS: &[(u32, &str)] = &[
    (0x000000, "Ethernet"),
    (0x00000c, "Cisco"),
    (0x00005e, "IANA"),
    (0x000081, "Nortel Networks SONMP"),
    (0x0000f8, "Cisco bridged"),
    (0x0080c2, "Ethernet bridged"),
    (0x00a03e, "ATM Forum"),
    (0x00e02f, "DOCSIS Spanning Tree"),
    (0x080007, "Appletalk"),
    (0x009069, "Juniper"),
    (0x080009, "Hewlett-Packard"),
    (0x0080c2, "IEEE 802.1 Private"),
    (0x00120f, "IEEE 802.3 Private"),
    (0x0012bb, "ANSI/TIA"),
    (0x001b21, "DCBX"),
    (0x002320, "Nicira Networks"),
    (0x5c16c7, "Big Switch Networks"),
    (0xb0d2f5, "Vello Systems"),
    (0x002481, "HP"),
    (0x0004ea, "HP-Labs"),
    (0x748771, "Infoblox Inc"),
    (0xa42305, "Open Networking Lab"),
    (0x00049f, "Freescale"),
    (0x0015ad, "Netronome"),
    (0x001018, "Broadcom"),
    (0x00e004, "PMC-Sierra"),
    (0xd0f0db, "Ericsson"),
];

// The names of the bits set, or "none".
fn bits(table: &[(u32, &str)], value: u32) -> String {
    let mut out = String::new();
    for &(bit, name) in table {
        if value & bit == bit {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(name);
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

fn proto_header(nd: &mut Nd, subtype: u8) {
    match tok(PROTOS, u32::from(subtype)) {
        Some(name) => nd.print(name),
        None => nd_print!(nd, "unknown ({})", subtype),
    }
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if length < 1 {
        too_short(nd);
        return Ok(());
    }
    let subtype = p.u8(0)?;

    match subtype {
        1 | 2 => {
            if length < 2 {
                too_short(nd);
                return Ok(());
            }
            let version = p.u8(1)?;
            if version != 1 {
                let name = if subtype == 1 { "LACP" } else { "MARKER" };
                nd_print!(nd, "{} version {} packet not supported", name, version);
                return Ok(());
            }
            proto_header(nd, subtype);
            nd_print!(nd, "v{}, length {}", version, length);
        }
        _ => {
            proto_header(nd, subtype);
            nd_print!(nd, ", length {}", length);
        }
    }

    if !(1..=3).contains(&subtype) {
        nd.print_unknown_data(p, 0, "\n\t", length);
        return Ok(());
    }

    if nd.vflag() == 0 {
        return Ok(());
    }

    if subtype == 3 {
        oam(nd, &p.from(1), length - 1)
    } else {
        marker_lacp(nd, &p.from(2), length - 2, u32::from(subtype))
    }
}

fn too_short(nd: &mut Nd) {
    if nd.vflag() == 0 {
        nd.print(" (packet is too short)");
    } else {
        nd.print("\n\t\t packet is too short");
    }
}

fn short_tlv(nd: &mut Nd) -> R<()> {
    nd.print("\n\t\t packet is too short");
    Ok(())
}

fn marker_lacp(nd: &mut Nd, p: &Packet<'_>, length: u32, subtype: u32) -> R<()> {
    let mut at = 0usize;
    let mut left = length;
    while left > 0 {
        if left < 2 {
            return short_tlv(nd);
        }
        let kind = p.u8(at)?;
        let size = p.u8(at + 1)?;
        let key = (subtype << 8) + u32::from(kind);
        let name = tok(TLVS, key).unwrap_or("Unknown");
        nd_print!(nd, "\n\t{} TLV (0x{:02x}), length {}", name, kind, size);

        if kind == 0 {
            return Ok(());
        }
        if size < 2 {
            nd.print("\n\t    ERROR: illegal length - should be >= 2");
            return Ok(());
        }
        let size32 = u32::from(size);
        if left < size32 {
            return short_tlv(nd);
        }
        p.slice(at, usize::from(size))?;

        let body = at + 2;
        let body_len = size32 - 2;
        match key {
            0x101 | 0x102 => {
                if body_len != 18 {
                    nd.print("\n\t    ERROR: illegal length - should be 20");
                } else {
                    let system = nd.etheraddr_string(p.mac(body + 2)?);
                    let priority = p.be_u16(body)?;
                    let actor_key = p.be_u16(body + 8)?;
                    let port = p.be_u16(body + 12)?;
                    let port_priority = p.be_u16(body + 10)?;
                    let state = bits(LACP_STATE, u32::from(p.u8(body + 14)?));
                    nd_print!(
                        nd,
                        "\n\t  System {}, System Priority {}, Key {}, Port {}, Port Priority {}\n\t  State Flags [{}]",
                        system,
                        priority,
                        actor_key,
                        port,
                        port_priority,
                        state
                    );
                }
            }
            0x103 => {
                if body_len != 14 {
                    nd.print("\n\t    ERROR: illegal length - should be 16");
                } else {
                    let delay = p.be_u16(body)?;
                    nd_print!(nd, "\n\t  Max Delay {}", delay);
                }
            }
            0x201 => {
                if body_len != 14 {
                    nd.print("\n\t    ERROR: illegal length - should be 16");
                } else {
                    let system = nd.etheraddr_string(p.mac(body + 2)?);
                    let port = p.be_u16(body)?;
                    let transaction = p.be_u32(body + 8)?;
                    nd_print!(
                        nd,
                        "\n\t  Request System {}, Request Port {}, Request Transaction ID 0x{:08x}",
                        system,
                        port,
                        transaction
                    );
                }
            }
            _ => {
                if nd.vflag() <= 1 {
                    nd.print_unknown_data(p, body, "\n\t  ", body_len);
                }
            }
        }

        if nd.vflag() > 1 {
            nd.print_unknown_data(p, body, "\n\t  ", body_len);
        }

        at += usize::from(size);
        left -= size32;
    }
    Ok(())
}

fn oam(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if length < 3 {
        return short_tlv(nd);
    }
    p.slice(0, 3)?;
    let mut at = 3usize;
    let mut left = length - 3;

    let code = p.u8(2)?;
    let flags = bits(OAM_FLAGS, u32::from(p.be_u16(0)?));
    nd.print("\n\tCode ");
    match tok(OAM_CODES, u32::from(code)) {
        Some(name) => nd.print(name),
        None => nd_print!(nd, "Unknown ({})", code),
    }
    nd_print!(nd, " OAM PDU, Flags [{}]", flags);

    match code {
        0x00 => {
            while left > 0 {
                if left < 2 {
                    return short_tlv(nd);
                }
                p.slice(at, 2)?;
                let kind = p.u8(at)?;
                let size = p.u8(at + 1)?;
                let name = tok(INFO_TYPES, u32::from(kind)).unwrap_or("Reserved");
                nd_print!(nd, "\n\t  {} Information Type ({}), length {}", name, kind, size);

                if kind == 0 {
                    return Ok(());
                }
                if size < 2 {
                    nd.print("\n\t    ERROR: illegal length - should be >= 2");
                    return Ok(());
                }
                if left < u32::from(size) {
                    return short_tlv(nd);
                }
                p.slice(at, usize::from(size))?;

                let mut dump = false;
                if kind == 1 || kind == 2 {
                    if p.u8(at + 1)? != 16 {
                        nd.print("\n\t    ERROR: illegal length - should be 16");
                        dump = true;
                    } else {
                        info(nd, &p.from(at))?;
                    }
                } else {
                    dump = true;
                }
                if nd.vflag() > 1 || dump {
                    nd.print_unknown_data(p, at, "\n\t  ", u32::from(size));
                }

                left -= u32::from(size);
                at += usize::from(size);
            }
        }
        0x01 => {
            if left < 2 {
                return short_tlv(nd);
            }
            let sequence = p.be_u16(at)?;
            nd_print!(nd, "\n\t  Sequence Number {}", sequence);
            left -= 2;
            at += 2;

            while left > 0 {
                if left < 2 {
                    return short_tlv(nd);
                }
                let kind = p.u8(at)?;
                let size = p.u8(at + 1)?;
                let name = tok(LINK_EVENTS, u32::from(kind)).unwrap_or("Reserved");
                nd_print!(nd, "\n\t  {} Link Event Type ({}), length {}", name, kind, size);

                if kind == 0 {
                    return Ok(());
                }
                if size < 2 {
                    nd.print("\n\t    ERROR: illegal length - should be >= 2");
                    return Ok(());
                }
                if left < u32::from(size) {
                    return short_tlv(nd);
                }
                p.slice(at, usize::from(size))?;

                let mut dump = false;
                if (1..=4).contains(&kind) {
                    if p.u8(at + 1)? != 40 {
                        nd.print("\n\t    ERROR: illegal length - should be 40");
                        dump = true;
                    } else {
                        link_event(nd, &p.from(at))?;
                    }
                } else {
                    dump = true;
                }
                if nd.vflag() > 1 || dump {
                    nd.print_unknown_data(p, at, "\n\t  ", u32::from(size));
                }

                left -= u32::from(size);
                at += usize::from(size);
            }
        }
        0x04 => {
            if left < 1 {
                return short_tlv(nd);
            }
            let command = p.u8(at)?;
            let name = tok(LOOPBACK, u32::from(command)).unwrap_or("Unknown");
            nd_print!(nd, "\n\t  Command {} ({})", name, command);
        }
        _ => {
            if nd.vflag() <= 1 {
                nd.print_unknown_data(p, at, "\n\t  ", left);
            }
        }
    }
    Ok(())
}

// A local or remote information TLV; `p` starts at its type byte.
fn info(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let version = p.u8(2)?;
    let revision = p.be_u16(3)?;
    nd_print!(nd, "\n\t    OAM-Version {}, Revision {}", version, revision);

    let state = u32::from(p.u8(5)?);
    let parser = tok(PARSER, state & 0x3).unwrap_or("Reserved");
    let mux = tok(MUX, state & 0x4).unwrap_or("Reserved");
    nd_print!(nd, "\n\t    State-Parser-Action {}, State-MUX-Action {}", parser, mux);

    let config = bits(OAM_CONFIG, u32::from(p.u8(6)?));
    let pdu_size = p.be_u16(7)? & 0x7ff;
    nd_print!(nd, "\n\t    OAM-Config Flags [{}], OAM-PDU-Config max-PDU size {}", config, pdu_size);

    let oui = p.be_u24(9)?;
    let vendor = p.be_u32(12)?;
    let name = tok(OUIS, oui).unwrap_or("Unknown");
    nd_print!(nd, "\n\t    OUI {} (0x{:06x}), Vendor-Private 0x{:08x}", name, oui, vendor);
    Ok(())
}

// A link event TLV of one of the four known kinds; `p` starts at its type byte.
fn link_event(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let stamp = u32::from(p.be_u16(2)?) * 100;
    let window = p.be_u64(4)?;
    let threshold = p.be_u64(12)?;
    let errors = p.be_u64(20)?;
    let errors_total = p.be_u64(28)?;
    let events_total = p.be_u32(36)?;
    nd_print!(
        nd,
        "\n\t    Timestamp {} ms, Errored Window {}\n\t    Errored Threshold {}\n\t    Errors {}\n\t    Error Running Total {}\n\t    Event Running Total {}",
        stamp,
        window,
        threshold,
        errors,
        errors_total,
        events_total
    );
    Ok(())
}
