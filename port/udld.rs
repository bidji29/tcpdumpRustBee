// The Cisco UniDirectional Link Detection protocol: upstream/print-udld.c of tcpdump 4.99.7 written again in Rust.
// Offsets are counted from the first byte the unit is given; "at" is C's pointer and "length" what C still counts
// from it.

use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const UDLD_HEADER_LEN: u32 = 4;
const UDLD_TLV_HEADER_LEN: u16 = 4;
const UDLD_DEVICE_ID_TLV: u16 = 0x0001;
const UDLD_PORT_ID_TLV: u16 = 0x0002;
const UDLD_ECHO_TLV: u16 = 0x0003;
const UDLD_MESSAGE_INTERVAL_TLV: u16 = 0x0004;
const UDLD_TIMEOUT_INTERVAL_TLV: u16 = 0x0005;
const UDLD_DEVICE_NAME_TLV: u16 = 0x0006;
const UDLD_SEQ_NUMBER_TLV: u16 = 0x0007;

const UDLD_TLV_VALUES: [(u32, &str); 7] = [
    (UDLD_DEVICE_ID_TLV as u32, "Device-ID TLV"),
    (UDLD_PORT_ID_TLV as u32, "Port-ID TLV"),
    (UDLD_ECHO_TLV as u32, "Echo TLV"),
    (UDLD_MESSAGE_INTERVAL_TLV as u32, "Message Interval TLV"),
    (UDLD_TIMEOUT_INTERVAL_TLV as u32, "Timeout Interval TLV"),
    (UDLD_DEVICE_NAME_TLV as u32, "Device Name TLV"),
    (UDLD_SEQ_NUMBER_TLV as u32, "Sequence Number TLV"),
];

const UDLD_CODE_VALUES: [(u32, &str); 4] = [
    (0x00, "Reserved"),
    (0x01, "Probe message"),
    (0x02, "Echo message"),
    (0x03, "Flush message"),
];

const UDLD_FLAGS_BITMAP_STR: [(u32, &str); 8] = [
    (1 << 0, "RT"),
    (1 << 1, "RSY"),
    (1 << 2, "MBZ-2"),
    (1 << 3, "MBZ-3"),
    (1 << 4, "MBZ-4"),
    (1 << 5, "MBZ-5"),
    (1 << 6, "MBZ-6"),
    (1 << 7, "MBZ-7"),
];

// bittok2str(table, "none", v): the names of the bits set, in the table's order, separated by ", "
fn flags_text(v: u32) -> String {
    let mut out = String::new();
    for (bit, name) in UDLD_FLAGS_BITMAP_STR {
        if bit != 0 && (v & bit) == bit {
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

// The C labels invalid and tcheck_remainder: ND_TCHECK_LEN of what is left.
fn tcheck_remainder(p: &Packet<'_>, at: usize, length: u32) -> R<()> {
    p.slice(at, length as usize).map(|_| ())
}

fn invalid(nd: &mut Nd, p: &Packet<'_>, at: usize, length: u32) -> R<()> {
    nd.print_invalid();
    tcheck_remainder(p, at, length)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let mut length = length;
    if length < UDLD_HEADER_LEN {
        return invalid(nd, p, 0, length);
    }

    let first = p.u8(0)?;
    let ver = (first & 0xe0) >> 5;
    let code = first & 0x1f;
    let mut at = 1usize;
    length -= 1;

    let flags = p.u8(at)?;
    at += 1;
    length -= 1;

    let code_name = nd::tok(&UDLD_CODE_VALUES, u32::from(code)).unwrap_or("Reserved");
    let flags_name = flags_text(u32::from(flags));
    nd_print!(
        nd,
        "UDLDv{}, Code {} ({:x}), Flags [{}] (0x{:02x}), length {}",
        ver,
        code_name,
        code,
        flags_name,
        flags,
        length + 2
    );

    // Without -v, just the version and the opcode type.
    if nd.vflag() < 1 {
        return tcheck_remainder(p, at, length);
    }

    let checksum = p.be_u16(at)?;
    nd_print!(nd, "\n\tChecksum 0x{:04x} (unverified)", checksum);
    at += 2;
    length -= 2;

    while length != 0 {
        if length < u32::from(UDLD_TLV_HEADER_LEN) {
            return invalid(nd, p, at, length);
        }

        let kind = p.be_u16(at)?;
        at += 2;
        length -= 2;

        let mut len = p.be_u16(at)?;
        at += 2;
        length -= 2;

        let name = nd::tok(&UDLD_TLV_VALUES, u32::from(kind)).unwrap_or("Unknown");
        nd_print!(nd, "\n\t{} (0x{:04x}) TLV, length {}", name, kind, len);

        // infinite loop check
        if len <= UDLD_TLV_HEADER_LEN {
            return invalid(nd, p, at, length);
        }

        len -= UDLD_TLV_HEADER_LEN;
        if length < u32::from(len) {
            return invalid(nd, p, at, length);
        }
        let size = usize::from(len);

        match kind {
            UDLD_DEVICE_ID_TLV | UDLD_PORT_ID_TLV | UDLD_DEVICE_NAME_TLV => {
                nd.print(", ");
                nd.printjnp(p, at, size)?;
            }
            UDLD_ECHO_TLV => {
                nd.print(", ");
                nd.printn(p, at, size)?;
            }
            UDLD_MESSAGE_INTERVAL_TLV | UDLD_TIMEOUT_INTERVAL_TLV => {
                if len != 1 {
                    return invalid(nd, p, at, length);
                }
                let seconds = p.u8(at)?;
                nd_print!(nd, ", {}s", seconds);
            }
            UDLD_SEQ_NUMBER_TLV => {
                if len != 4 {
                    return invalid(nd, p, at, length);
                }
                let number = p.be_u32(at)?;
                nd_print!(nd, ", {}", number);
            }
            _ => {
                p.slice(at, size)?;
            }
        }
        at += size;
        length -= u32::from(len);
    }

    Ok(())
}
