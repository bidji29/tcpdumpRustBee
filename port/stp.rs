// The unit stp: upstream/print-stp.c of tcpdump 4.99.7 (IEEE 802.1d, 802.1w, 802.1s and 802.1aq BPDUs).

use alloc::{format, string::String};
use nd::{nd_print, Nd, Packet, R};

// Every byte of the fixed BPDU header, up to and including the version 1 length.
const BPDU_LEN: u32 = 36;
const MSTP_MIN_LEN: u32 = 102;
const SPB_MIN_LEN: u32 = 87;
const VER3_LEN_AT: usize = 36;

const PROTOCOLS: [(u32, &str); 4] = [(0, "802.1d"), (2, "802.1w"), (3, "802.1s"), (4, "802.1aq")];
const TYPES: [(u32, &str); 3] = [(0x00, "Config"), (0x02, "Rapid STP"), (0x80, "Topology Change")];
const FLAGS: [(u8, &str); 6] = [
    (0x01, "Topology change"),
    (0x02, "Proposal"),
    (0x10, "Learn"),
    (0x20, "Forward"),
    (0x40, "Agreement"),
    (0x80, "Topology change ACK"),
];

fn flag_names(value: u8) -> String {
    let mut out = String::new();
    for (bit, name) in FLAGS {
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

const ROLES: [&str; 4] = ["Unknown", "Alternate", "Root", "Designated"];

// Bits 2 and 3 of the flags: the port's role.
fn port_role(flags: u8) -> String {
    String::from(ROLES[usize::from((flags & 0x0c) >> 2)])
}

fn bridge_id(p: &Packet<'_>, at: usize) -> R<String> {
    let b = p.slice(at, 8)?;
    Ok(format!(
        "{:02x}{:02x}.{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    ))
}

// A timer in units of 1/256 s with two decimals; a tie goes to the even digit, as C's printf does.
fn seconds(ticks: u16) -> String {
    let scaled = u32::from(ticks) * 100;
    let mut hundredths = scaled / 256;
    let rest = scaled % 256;
    if rest > 128 || (rest == 128 && hundredths & 1 == 1) {
        hundredths += 1;
    }
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

fn timers(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let message_age = p.be_u16(27)?;
    let max_age = p.be_u16(29)?;
    let hello = p.be_u16(31)?;
    let delay = p.be_u16(33)?;
    nd_print!(
        nd,
        "\n\tmessage-age {}s, max-age {}s, hello-time {}s, forwarding-delay {}s",
        seconds(message_age),
        seconds(max_age),
        seconds(hello),
        seconds(delay)
    );
    Ok(())
}

// Four or five 32-bit words from `at`, as one run of hex digits.
fn digest(p: &Packet<'_>, at: usize, words: usize) -> R<String> {
    let mut out = String::new();
    for i in 0..words {
        out.push_str(&format!("{:08x}", p.be_u32(at + 4 * i)?));
    }
    Ok(out)
}

fn config(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let flags = p.u8(4)?;
    nd_print!(nd, ", Flags [{}]", flag_names(flags));

    let id = bridge_id(p, 17)?;
    let port = p.be_u16(25)?;
    nd_print!(nd, ", bridge-id {}.{:04x}, length {}", id, port, length);

    if nd.vflag() == 0 {
        return Ok(());
    }

    timers(nd, p)?;

    let root = bridge_id(p, 5)?;
    let cost = p.be_u32(13)?;
    nd_print!(nd, "\n\troot-id {}, root-pathcost {}", root, cost);

    if p.u8(2)? == 2 {
        nd_print!(nd, ", port-role {}", port_role(flags));
    }
    Ok(())
}

fn mstp(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let flags = p.u8(4)?;
    nd_print!(nd, ", CIST Flags [{}], length {}", flag_names(flags), length);

    if nd.vflag() == 0 {
        return Ok(());
    }

    nd_print!(nd, "\n\tport-role {}, ", port_role(flags));

    let root = bridge_id(p, 5)?;
    let cost = p.be_u32(13)?;
    nd_print!(nd, "CIST root-id {}, CIST ext-pathcost {}", root, cost);

    let regional = bridge_id(p, 17)?;
    nd_print!(nd, "\n\tCIST regional-root-id {}, ", regional);

    let port = p.be_u16(25)?;
    nd_print!(nd, "CIST port-id {:04x},", port);

    timers(nd, p)?;

    let v3len = p.be_u16(VER3_LEN_AT)?;
    nd_print!(nd, "\n\tv3len {}, ", v3len);
    nd.print("MCID Name ");
    nd.printjnp(p, 39, 32)?;
    let revision = p.be_u16(71)?;
    let config_digest = digest(p, 73, 4)?;
    nd_print!(nd, ", rev {},\n\t\tdigest {}, ", revision, config_digest);

    let internal_cost = p.be_u32(89)?;
    nd_print!(nd, "CIST int-root-pathcost {},", internal_cost);

    let bridge = bridge_id(p, 93)?;
    nd_print!(nd, "\n\tCIST bridge-id {}, ", bridge);

    let hops = p.u8(101)?;
    nd_print!(nd, "CIST remaining-hops {}", hops);

    if v3len > 64 {
        let mut left = v3len - 64;
        let mut at = 102usize;
        while left >= 16 {
            let instance = p.be_u16(at + 1)? & 0x0fff;
            let msti_flags = p.u8(at)?;
            nd_print!(
                nd,
                "\n\tMSTI {}, Flags [{}], port-role {}",
                instance,
                flag_names(msti_flags),
                port_role(msti_flags)
            );
            let regional = bridge_id(p, at + 1)?;
            let cost = p.be_u32(at + 9)?;
            nd_print!(nd, "\n\t\tMSTI regional-root-id {}, pathcost {}", regional, cost);
            let bridge_prio = p.u8(at + 13)? >> 4;
            let port_prio = p.u8(at + 14)? >> 4;
            let hops = p.u8(at + 15)?;
            nd_print!(nd, "\n\t\tMSTI bridge-prio {}, port-prio {}, hops {}", bridge_prio, port_prio, hops);

            left -= 16;
            at += 16;
        }
    }
    Ok(())
}

fn spb(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    if nd.vflag() == 0 {
        return Ok(());
    }

    let v4len = p.be_u16(at)?;
    nd_print!(nd, "\n\tv4len {}, ", v4len);
    nd.print("AUXMCID Name ");
    nd.printjnp(p, at + 3, 32)?;
    let revision = p.be_u16(at + 35)?;
    let aux_digest = digest(p, at + 37, 4)?;
    nd_print!(nd, ", Rev {},\n\t\tdigest {}", revision, aux_digest);

    let agreement = p.u8(at + 53)?;
    let format_byte = p.u8(at + 55)?;
    let convention = p.u8(at + 56)?;
    let edges = p.be_u16(at + 57)?;
    let topology = digest(p, at + 67, 5)?;
    nd_print!(
        nd,
        "\n\tAgreement num {}, Discarded Agreement num {}, Agreement valid-flag {},\n\tRestricted role-flag: {}, Format id {} cap {}, Convention id {} cap {},\n\tEdge count {}, Agreement digest {}",
        agreement >> 6,
        (agreement >> 4) & 0x3,
        (agreement >> 3) & 0x1,
        (agreement >> 2) & 0x1,
        format_byte >> 4,
        format_byte,
        convention >> 4,
        convention,
        edges,
        topology
    );
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if length < 4 {
        nd.print_invalid();
        return Ok(());
    }

    if p.be_u16(0)? != 0 {
        nd_print!(nd, "unknown STP version, length {}", length);
        return Ok(());
    }

    let version = p.u8(2)?;
    match nd::tok(&PROTOCOLS, u32::from(version)) {
        Some(name) => nd_print!(nd, "STP {}", name),
        None => {
            nd_print!(nd, "STP Unknown STP protocol (0x{:02x})", version);
            return Ok(());
        }
    }

    let kind = p.u8(3)?;
    match nd::tok(&TYPES, u32::from(kind)) {
        Some(name) => nd_print!(nd, ", {}", name),
        None => nd_print!(nd, ", Unknown BPDU Type (0x{:02x})", kind),
    }

    match kind {
        0x00 => {
            if length < BPDU_LEN - 1 {
                nd.print_invalid();
                return Ok(());
            }
            config(nd, p, length)?;
        }
        0x02 => {
            if version == 2 {
                if length < BPDU_LEN {
                    nd.print_invalid();
                    return Ok(());
                }
                config(nd, p, length)?;
            } else if version == 3 || version == 4 {
                // The version 1 length must be zero.
                if length < MSTP_MIN_LEN || p.u8(35)? != 0 {
                    nd.print_invalid();
                    return Ok(());
                }
                // The two bytes of the length itself are counted.
                let mstp_len = u32::from(p.be_u16(VER3_LEN_AT)?) + 2;
                if length < BPDU_LEN + mstp_len {
                    nd.print_invalid();
                    return Ok(());
                }
                mstp(nd, p, length)?;

                if version == 4 {
                    let spb_at = VER3_LEN_AT + mstp_len as usize;
                    let spb_len = u32::from(p.be_u16(spb_at)?) + 2;
                    if length < BPDU_LEN + mstp_len + spb_len || spb_len < SPB_MIN_LEN {
                        nd.print_invalid();
                        return Ok(());
                    }
                    spb(nd, p, spb_at)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}
