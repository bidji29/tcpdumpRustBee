// The Cisco VLAN Query Protocol: upstream/print-vqp.c of tcpdump 4.99.7 written again in Rust. Offsets are
// counted from the first byte the unit is given; "tlen" is C's count of the bytes the packet claims to hold
// from the pointer on.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const VQP_VERSION: u8 = 1;
// sizeof(struct vqp_common_header_t) and sizeof(struct vqp_obj_tlv_t)
const HEADER_SIZE: usize = 8;
const OBJ_TLV_SIZE: usize = 6;
const MAC_ADDR_LEN: u32 = 6;

const VQP_OBJ_IP_ADDRESS: u32 = 0x0c01;
const VQP_OBJ_PORT_NAME: u32 = 0x0c02;
const VQP_OBJ_VLAN_NAME: u32 = 0x0c03;
const VQP_OBJ_VTP_DOMAIN: u32 = 0x0c04;
const VQP_OBJ_ETHERNET_PKT: u32 = 0x0c05;
const VQP_OBJ_MAC_NULL: u32 = 0x0c06;
const VQP_OBJ_MAC_ADDRESS: u32 = 0x0c08;

const MSG_TYPE_VALUES: [(u32, &str); 4] = [
    (0x01, "Request, Join Port"),
    (0x02, "Response, VLAN"),
    (0x03, "Request, Reconfirm"),
    (0x04, "Response, Reconfirm"),
];

const ERROR_CODE_VALUES: [(u32, &str); 4] = [
    (0x00, "No error"),
    (0x03, "Access denied"),
    (0x04, "Shutdown port"),
    (0x05, "Wrong VTP domain"),
];

const OBJ_VALUES: [(u32, &str); 7] = [
    (VQP_OBJ_IP_ADDRESS, "Client IP Address"),
    (VQP_OBJ_PORT_NAME, "Port Name"),
    (VQP_OBJ_VLAN_NAME, "VLAN Name"),
    (VQP_OBJ_VTP_DOMAIN, "VTP Domain"),
    (VQP_OBJ_ETHERNET_PKT, "Ethernet Packet"),
    (VQP_OBJ_MAC_NULL, "MAC Null"),
    (VQP_OBJ_MAC_ADDRESS, "MAC Address"),
];

// tok2str(msg types, "unknown (%u)", v)
fn msg_type_name(v: u8) -> String {
    match nd::tok(&MSG_TYPE_VALUES, u32::from(v)) {
        Some(text) => String::from(text),
        None => format!("unknown ({})", v),
    }
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<()> {
    // ND_TCHECK_SIZE of the common header, then the length it claims
    p.slice(0, HEADER_SIZE)?;
    if (HEADER_SIZE as u32) > len {
        nd.print_invalid();
        return Ok(());
    }
    let version = p.u8(0)?;

    if version != VQP_VERSION {
        nd_print!(nd, "VQP version {} packet not supported", version);
        return Ok(());
    }

    let msg_type = p.u8(1)?;
    let error_code = p.u8(2)?;
    let error_name = nd::tok(&ERROR_CODE_VALUES, u32::from(error_code)).unwrap_or("unknown");

    // Without -v, the basic message type only.
    if nd.vflag() < 1 {
        nd_print!(
            nd,
            "VQPv{} {} Message, error-code {} ({}), length {}",
            version,
            msg_type_name(msg_type),
            error_name,
            error_code,
            len
        );
        return Ok(());
    }

    let mut nitems = p.u8(3)?;
    let sequence = p.be_u32(4)?;
    nd_print!(
        nd,
        "\n\tVQPv{}, {} Message, error-code {} ({}), seq 0x{:08x}, items {}, length {}",
        version,
        msg_type_name(msg_type),
        error_name,
        error_code,
        sequence,
        nitems,
        len
    );

    let mut at = HEADER_SIZE;
    let mut tlen = len - HEADER_SIZE as u32;

    while nitems != 0 && tlen != 0 {
        p.slice(at, OBJ_TLV_SIZE)?;
        if (OBJ_TLV_SIZE as u32) > tlen {
            nd.print_invalid();
            return Ok(());
        }
        let obj_type = p.be_u32(at)?;
        let obj_len = u32::from(p.be_u16(at + 4)?);
        at += OBJ_TLV_SIZE;
        tlen -= OBJ_TLV_SIZE as u32;

        let name = nd::tok(&OBJ_VALUES, obj_type).unwrap_or("Unknown");
        nd_print!(nd, "\n\t  {} Object (0x{:08x}), length {}, value: ", name, obj_type, obj_len);

        // basic sanity check
        if obj_type == 0 || obj_len == 0 {
            return Ok(());
        }

        // did we capture enough for fully decoding the object?
        p.slice(at, obj_len as usize)?;
        if obj_len > tlen {
            nd.print_invalid();
            return Ok(());
        }

        match obj_type {
            VQP_OBJ_IP_ADDRESS => {
                if obj_len != 4 {
                    nd.print_invalid();
                    return Ok(());
                }
                let address = p.ipv4(at)?;
                let word = p.be_u32(at)?;
                let text = nd.ipaddr_string(address);
                nd_print!(nd, "{} (0x{:08x})", text, word);
            }
            VQP_OBJ_PORT_NAME | VQP_OBJ_VLAN_NAME | VQP_OBJ_VTP_DOMAIN | VQP_OBJ_ETHERNET_PKT => {
                nd.printjnp(p, at, obj_len as usize)?;
            }
            VQP_OBJ_MAC_ADDRESS | VQP_OBJ_MAC_NULL => {
                if obj_len != MAC_ADDR_LEN {
                    nd.print_invalid();
                    return Ok(());
                }
                let address = p.mac(at)?;
                let text = nd.etheraddr_string(address);
                nd_print!(nd, "{}", text);
            }
            _ => {
                if nd.vflag() <= 1 {
                    nd.print_unknown_data(p, at, "\n\t    ", obj_len);
                }
            }
        }
        at += obj_len as usize;
        tlen -= obj_len;
        nitems -= 1;
    }
    Ok(())
}
