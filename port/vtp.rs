// Cisco VLAN Trunking Protocol: upstream/print-vtp.c of tcpdump 4.99.7 written again in Rust. Offsets are
// counted from the first byte the unit is given.

use nd::{nd_print, Nd, Packet, R};

const HEADER_LEN: usize = 36;
const DOMAIN_NAME_LEN: u8 = 32;
const VLAN_FIXED_LEN: usize = 12;

const SUMMARY_ADV: u8 = 0x01;
const SUBSET_ADV: u8 = 0x02;
const ADV_REQUEST: u8 = 0x03;

const MESSAGE_TYPES: [(u32, &str); 4] = [
    (0x01, "Summary advertisement"),
    (0x02, "Subset advertisement"),
    (0x03, "Advertisement request"),
    (0x04, "Join message"),
];

const HEADER_FIELDS: [(u32, &str); 4] = [(0x01, "Followers"), (0x02, "Seq number"), (0x03, "Rsvd"), (0x04, "Rsvd")];

const VLAN_TYPES: [(u32, &str); 5] = [
    (0x01, "Ethernet"),
    (0x02, "FDDI"),
    (0x03, "TrCRF"),
    (0x04, "FDDI-net"),
    (0x05, "TrBRF"),
];

const VLAN_STATUS: [(u32, &str); 2] = [(0x00, "Operational"), (0x01, "Suspended")];

const TLV_STP_TYPE: u8 = 0x03;
const TLV_PRUNING: u8 = 0x06;
const TLV_BRIDGE_TYPE: u8 = 0x07;
const TLV_STE_HOP_COUNT: u8 = 0x09;
const TLV_BACKUP_CRF_MODE: u8 = 0x0a;

const TLV_VALUES: [(u32, &str); 10] = [
    (0x01, "Source-Routing Ring Number TLV"),
    (0x02, "Source-Routing Bridge Number TLV"),
    (0x03, "STP type TLV"),
    (0x04, "Parent VLAN TLV"),
    (0x05, "Translationally bridged VLANs TLV"),
    (0x06, "Pruning TLV"),
    (0x07, "Bridge Type TLV"),
    (0x08, "Max ARP Hop Count TLV"),
    (0x09, "Max STE Hop Count TLV"),
    (0x0a, "Backup CRF Mode TLV"),
];

const STP_TYPES: [(u32, &str); 3] = [(1, "SRT"), (2, "SRB"), (3, "Auto")];

fn name_of<'a>(table: &[(u32, &'a str)], value: u32, other: &'a str) -> &'a str {
    nd::tok(table, value).unwrap_or(other)
}

// The C label "tcheck_full_packet": the whole length given must have been captured.
fn check_all(p: &Packet<'_>, length: u32) -> R<()> {
    p.slice(0, length as usize).map(|_| ())
}

// The C label "invalid": the mark, then the same check.
fn invalid(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd.print_invalid();
    check_all(p, length)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if (length as usize) < HEADER_LEN {
        return invalid(nd, p, length);
    }
    p.slice(0, HEADER_LEN)?;

    let kind = p.u8(1)?;
    let version = p.u8(0)?;
    nd_print!(
        nd,
        "VTPv{}, Message {} (0x{:02x}), length {}",
        version,
        name_of(&MESSAGE_TYPES, u32::from(kind), "Unknown message type"),
        kind,
        length
    );

    // Without -v, the version and the message type are all.
    if nd.vflag() < 1 {
        return check_all(p, length);
    }

    nd.print("\n\tDomain name: ");
    let domain_len = p.u8(3)?;
    if !(1..=DOMAIN_NAME_LEN).contains(&domain_len) {
        nd_print!(nd, " [MgmtD Len {}]", domain_len);
        return invalid(nd, p, length);
    }
    nd.printjnp(p, 4, usize::from(domain_len))?;
    let third = p.u8(2)?;
    nd_print!(nd, ", {}: {}", name_of(&HEADER_FIELDS, u32::from(kind), "Unknown"), third);

    let at = HEADER_LEN;
    match kind {
        SUMMARY_ADV => {
            let revision = p.be_u32(at)?;
            let address = p.ipv4(at + 4)?;
            let updater = nd.ipaddr_string(address);
            nd_print!(nd, "\n\t  Config Rev {:x}, Updater {}", revision, updater);

            let first = p.be_u32(at + 8)?;
            let second = p.be_u32(at + 12)?;
            let last = p.be_u32(at + 16)?;
            nd_print!(nd, ", Timestamp 0x{:08x} 0x{:08x} 0x{:08x}", first, second, last);

            let a = p.be_u32(at + 20)?;
            let b = p.be_u32(at + 24)?;
            let c = p.be_u32(at + 28)?;
            let d = p.be_u32(at + 32)?;
            nd_print!(nd, ", MD5 digest: {:08x}{:08x}{:08x}{:08x}", a, b, c, d);
        }
        SUBSET_ADV => {
            let revision = p.be_u32(at)?;
            nd_print!(nd, ", Config Rev {:x}", revision);
            return vlans(nd, p, at + 4, length);
        }
        ADV_REQUEST => {
            let start = p.be_u32(at)?;
            nd_print!(nd, "\n\tStart value: {}", start);
        }
        // A Join message's format is not known.
        _ => {}
    }
    Ok(())
}

// The VLAN information fields of a Subset advertisement.
fn vlans(nd: &mut Nd, p: &Packet<'_>, mut at: usize, length: u32) -> R<()> {
    while at < length as usize {
        let mut len = usize::from(p.u8(at)?);
        if len == 0 {
            break;
        }
        p.slice(at, len)?;

        let info = at;
        if len < VLAN_FIXED_LEN {
            return invalid(nd, p, length);
        }
        let status = p.u8(info + 1)?;
        let kind = p.u8(info + 2)?;
        let vlan_id = p.be_u16(info + 4)?;
        let mtu = p.be_u16(info + 6)?;
        let said = p.be_u32(info + 8)?;
        nd_print!(
            nd,
            "\n\tVLAN info status {}, type {}, VLAN-id {}, MTU {}, SAID 0x{:08x}, Name ",
            name_of(&VLAN_STATUS, u32::from(status), "Unknown"),
            name_of(&VLAN_TYPES, u32::from(kind), "Unknown"),
            vlan_id,
            mtu,
            said
        );
        len -= VLAN_FIXED_LEN;
        at += VLAN_FIXED_LEN;

        let name_len = usize::from(p.u8(info + 3)?);
        // Names are aligned to 32-bit boundaries.
        let padded = 4 * ((name_len + 3) / 4);
        if len < padded {
            return invalid(nd, p, length);
        }
        nd.printjnp(p, at, name_len)?;
        len -= padded;
        at += padded;

        // The TLVs: one byte of type, one of length, the length in 16-bit words.
        while len > 0 {
            if len < 2 {
                return invalid(nd, p, length);
            }
            let tlv = p.u8(at)?;
            let tlv_len = p.u8(at + 1)?;
            nd_print!(
                nd,
                "\n\t\t{} (0x{:04x}) TLV",
                name_of(&TLV_VALUES, u32::from(tlv), "Unknown"),
                tlv
            );

            let size = usize::from(tlv_len) * 2 + 2;
            if len < size {
                nd.print(" (TLV goes past the end of the packet)");
                return invalid(nd, p, length);
            }
            p.slice(at, size)?;

            if tlv_len != 1 {
                nd_print!(nd, " [TLV length {} != 1]", tlv_len);
                return invalid(nd, p, length);
            }
            let value = p.be_u16(at + 2)?;
            match tlv {
                TLV_STE_HOP_COUNT => nd_print!(nd, ", {}", value),
                TLV_PRUNING => {
                    let text = if value == 1 { "Enabled" } else { "Disabled" };
                    nd_print!(nd, ", {} ({})", text, value);
                }
                TLV_STP_TYPE => {
                    let text = name_of(&STP_TYPES, u32::from(value), "Unknown");
                    nd_print!(nd, ", {} ({})", text, value);
                }
                TLV_BRIDGE_TYPE => {
                    let text = if value == 1 { "SRB" } else { "SRT" };
                    nd_print!(nd, ", {} ({})", text, value);
                }
                TLV_BACKUP_CRF_MODE => {
                    let text = if value == 1 { "Backup" } else { "Not backup" };
                    nd_print!(nd, ", {} ({})", text, value);
                }
                _ => {
                    nd.print_unknown_data(p, at, "\n\t\t  ", size as u32);
                }
            }
            len -= size;
            at += size;
        }
    }
    Ok(())
}
