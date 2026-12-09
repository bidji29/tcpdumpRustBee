// The Dynamic Trunking Protocol: upstream/print-dtp.c of tcpdump 4.99.7 written again in Rust. Offsets are
// counted from the first byte the unit is given: "at" may pass the end of the capture (a Domain name that stops
// at a NUL byte), and the next check on it then reports the truncation, as the C pointer's does.

use nd::{nd_print, Nd, Packet, R};

const DTP_HEADER_LEN: u32 = 1;
const DTP_DOMAIN_TLV: u16 = 0x0001;
const DTP_STATUS_TLV: u16 = 0x0002;
const DTP_DTP_TYPE_TLV: u16 = 0x0003;
const DTP_NEIGHBOR_TLV: u16 = 0x0004;

const DTP_TLV_VALUES: [(u32, &str); 4] = [
    (DTP_DOMAIN_TLV as u32, "Domain"),
    (DTP_STATUS_TLV as u32, "Status"),
    (DTP_DTP_TYPE_TLV as u32, "DTP type"),
    (DTP_NEIGHBOR_TLV as u32, "Neighbor"),
];

// The C label "invalid": the mark, then ND_TCHECK_LEN of what is left.
fn invalid(nd: &mut Nd, p: &Packet<'_>, at: usize, length: u32) -> R<()> {
    nd.print_invalid();
    p.slice(at, length as usize).map(|_| ())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, mut length: u32) -> R<()> {
    if length < DTP_HEADER_LEN {
        nd.print("[zero packet length]");
        return invalid(nd, p, 0, length);
    }

    let version = p.u8(0)?;
    nd_print!(nd, "DTPv{}, length {}", version, length);

    // Without -v, the version is all.
    if nd.vflag() < 1 {
        return Ok(());
    }

    let mut at = DTP_HEADER_LEN as usize;
    length -= DTP_HEADER_LEN;

    while length != 0 {
        if length < 4 {
            nd_print!(nd, "[{} bytes remaining]", length);
            return invalid(nd, p, at, length);
        }
        let kind = p.be_u16(at)?;
        let len = p.be_u16(at + 2)?;
        // Should not happen, but the upstream captures hold it.
        if kind == 0 {
            return Ok(());
        }
        let name = nd::tok(&DTP_TLV_VALUES, u32::from(kind)).unwrap_or("Unknown");
        nd_print!(nd, "\n\t{} (0x{:04x}) TLV, length {}", name, kind, len);

        let size = u32::from(len);
        if size < 4 || size > length {
            nd_print!(nd, "[TLV length {}]", len);
            return invalid(nd, p, at, length);
        }

        match kind {
            DTP_DOMAIN_TLV => {
                nd.print(", ");
                nd.printjnp(p, at + 4, (size - 4) as usize)?;
            }
            DTP_STATUS_TLV | DTP_DTP_TYPE_TLV => {
                if size != 5 {
                    return invalid(nd, p, at, length);
                }
                let value = p.u8(at + 4)?;
                nd_print!(nd, ", 0x{:x}", value);
            }
            DTP_NEIGHBOR_TLV => {
                if size != 10 {
                    return invalid(nd, p, at, length);
                }
                let address = p.mac(at + 4)?;
                let text = nd.etheraddr_string(address);
                nd_print!(nd, ", {}", text);
            }
            _ => {
                p.slice(at, size as usize)?;
            }
        }
        at += size as usize;
        length -= size;
    }
    Ok(())
}
