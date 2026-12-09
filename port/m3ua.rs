// The unit m3ua: upstream/print-m3ua.c of tcpdump 4.99.7 written again in Rust. Offsets are counted from the first
// byte the unit is given. The C checks are the long jumping kind, so a failed check here is Trunc.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

// the common header: version, reserved, class, type, then the length of the whole message
const HEADER: usize = 8;
// a parameter's header: tag and length
const PARAM: usize = 4;

const CLASSES: [(u32, &str); 6] = [
    (0, "Management"),
    (1, "Transfer"),
    (2, "SS7"),
    (3, "ASP"),
    (4, "ASP"),
    (9, "Routing Key Management"),
];

const MGMT: [(u32, &str); 2] = [(0, "Error"), (1, "Notify")];

const TRANSFER: [(u32, &str); 1] = [(1, "Data")];

const SS7: [(u32, &str); 6] = [
    (1, "Destination Unavailable"),
    (2, "Destination Available"),
    (3, "Destination State Audit"),
    (4, "Signalling Congestion"),
    (5, "Destination User Part Unavailable"),
    (6, "Destination Restricted"),
];

const ASP_STATE: [(u32, &str); 6] = [
    (1, "Up"),
    (2, "Down"),
    (3, "Heartbeat"),
    (4, "Up Acknowledgement"),
    (5, "Down Acknowledgement"),
    (6, "Heartbeat Acknowledgement"),
];

const ASP_TRAFFIC: [(u32, &str); 4] = [
    (1, "Active"),
    (2, "Inactive"),
    (3, "Active Acknowledgement"),
    (4, "Inactive Acknowledgement"),
];

const KEYS: [(u32, &str); 4] = [
    (1, "Registration Request"),
    (2, "Registration Response"),
    (3, "Deregistration Request"),
    (4, "Deregistration Response"),
];

const PARAMS: [(u32, &str); 24] = [
    (0x0004, "INFO String"),
    (0x0006, "Routing Context"),
    (0x0007, "Diagnostic Info"),
    (0x0009, "Heartbeat Data"),
    (0x000b, "Traffic Mode Type"),
    (0x000c, "Error Code"),
    (0x000d, "Status"),
    (0x0011, "ASP Identifier"),
    (0x0012, "Affected Point Code"),
    (0x0013, "Correlation ID"),
    (0x0200, "Network Appearance"),
    (0x0204, "User/Cause"),
    (0x0205, "Congestion Indications"),
    (0x0206, "Concerned Destination"),
    (0x0207, "Routing Key"),
    (0x0208, "Registration Result"),
    (0x0209, "Deregistration Result"),
    (0x020a, "Local Routing Key Identifier"),
    (0x020b, "Destination Point Code"),
    (0x020c, "Service Indicators"),
    (0x020e, "Originating Point Code List"),
    (0x0210, "Protocol Data"),
    (0x0212, "Registration Status"),
    (0x0213, "Deregistration Status"),
];

// C tag_value_print: `at` is the parameter's own header, not its value, as the C caller passes it
fn tag_value_print(nd: &mut Nd, p: &Packet<'_>, at: usize, tag: u16, size: u16) -> R<()> {
    match tag {
        // network appearance, routing context, correlation id
        0x0200 | 0x0006 | 0x0013 => {
            if size < 4 {
                nd.print_invalid();
            } else {
                let value = p.be_u32(at)?;
                nd_print!(nd, "0x{:08x}", value);
            }
        }
        _ => {
            nd_print!(nd, "(length {})", size as usize + PARAM);
        }
    }
    p.slice(at, size as usize)?;
    Ok(())
}

// C m3ua_tags_print: the parameters in the `size` bytes after the common header
fn tags_print(nd: &mut Nd, p: &Packet<'_>, size: u32) -> R<()> {
    let start = HEADER;
    let end = start + size as usize;
    let mut at = start;
    while at < end {
        if at + PARAM > end {
            break;
        }
        let tag = p.be_u16(at)?;
        let name = match nd::tok(&PARAMS, tag as u32) {
            Some(text) => String::from(text),
            None => format!("Unknown Parameter (0x{:04x})", tag),
        };
        nd_print!(nd, "\n\t\t\t{}: ", name);
        let len = p.be_u16(at + 2)?;
        if (len as usize) < PARAM {
            break;
        }
        let rest = (at + len as usize - start) % 4;
        let align = if rest != 0 { 4 - rest } else { 0 };
        p.slice(at, len as usize + align)?;
        tag_value_print(nd, p, at, tag, len - PARAM as u16)?;
        at += len as usize + align;
    }
    // the loop ends past the parameters, or on a broken one
    if at < end {
        nd.print_invalid();
        p.slice(start, size as usize)?;
    }
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if (length as usize) < HEADER {
        nd.print_invalid();
        p.slice(0, length as usize)?;
        return Ok(());
    }
    p.slice(0, HEADER)?;
    if p.u8(0)? != 1 {
        return Ok(());
    }

    let class = p.u8(2)?;
    let table: Option<&[(u32, &str)]> = match class {
        0 => Some(&MGMT),
        1 => Some(&TRANSFER),
        2 => Some(&SS7),
        3 => Some(&ASP_STATE),
        4 => Some(&ASP_TRAFFIC),
        9 => Some(&KEYS),
        _ => None,
    };

    let class_text = match nd::tok(&CLASSES, class as u32) {
        Some(text) => String::from(text),
        None => format!("Unknown message class {}", class),
    };
    nd_print!(nd, "\n\t\t{}", class_text);
    if let Some(table) = table {
        let kind = p.u8(3)?;
        let text = match nd::tok(table, kind as u32) {
            Some(text) => String::from(text),
            None => format!("Unknown (0x{:02x})", kind),
        };
        nd_print!(nd, " {} Message", text);
    }

    let stated = p.be_u32(4)?;
    if length != stated {
        nd_print!(nd, "\n\t\t\t@@@@@@ Corrupted length {} of message @@@@@@", stated);
    } else {
        tags_print(nd, p, stated.wrapping_sub(HEADER as u32))?;
    }
    Ok(())
}
