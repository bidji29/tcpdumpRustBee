// Autosar SOME/IP: upstream/print-someip.c of tcpdump 4.99.7 written again in Rust. Offsets are counted from the
// first byte the unit is given. Each field is read before its own piece of the line is printed, so a capture cut
// short keeps the pieces already printed.

use nd::{nd_print, Nd, Packet, R};

const MESSAGE_TYPE_VALUES: [(u32, &str); 10] = [
    (0x00, "REQUEST"),
    (0x01, "REQUEST_NO_RETURN"),
    (0x02, "NOTIFICATION"),
    (0x80, "RESPONSE"),
    (0x81, "ERROR"),
    (0x20, "TP_REQUEST"),
    (0x21, "TP_REQUEST_NO_RETURN"),
    (0x22, "TP_NOTIFICATION"),
    (0xa0, "TP_RESPONSE"),
    (0xa1, "TP_ERROR"),
];

const RETURN_CODE_VALUES: [(u32, &str); 16] = [
    (0x00, "E_OK"),
    (0x01, "E_NOT_OK"),
    (0x02, "E_UNKNOWN_SERVICE"),
    (0x03, "E_UNKNOWN_METHOD"),
    (0x04, "E_NOT_READY"),
    (0x05, "E_NOT_REACHABLE"),
    (0x06, "E_TIMEOUT"),
    (0x07, "E_WRONG_PROTOCOL_VERSION"),
    (0x08, "E_WRONG_INTERFACE_VERSION"),
    (0x09, "E_MALFORMED_MESSAGE"),
    (0x0a, "E_WRONG_MESSAGE_TYPE"),
    (0x0b, "E_E2E_REPEATED"),
    (0x0c, "E_E2E_WRONG_SEQUENCE"),
    (0x0d, "E_E2E"),
    (0x0e, "E_E2E_NOT_AVAILABLE"),
    (0x0f, "E_E2E_NO_NEW_DATA"),
];

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd.print_protocol_caps();

    if length < 16 {
        nd.print_invalid();
        return Ok(());
    }

    let message_id = p.be_u32(0)?;
    let service_id = message_id >> 16;
    let event_flag = message_id & 0x0000_8000 != 0;
    let method_or_event_id = message_id & 0x0000_7fff;
    let what = if event_flag { "event" } else { "method" };
    nd_print!(nd, ", service {}, {} {}", service_id, what, method_or_event_id);

    let message_len = p.be_u32(4)?;
    nd_print!(nd, ", len {}", message_len);

    let request_id = p.be_u32(8)?;
    nd_print!(nd, ", client {}, session {}", request_id >> 16, request_id & 0x0000_ffff);

    let protocol_version = p.u8(12)?;
    nd_print!(nd, ", pver {}", protocol_version);

    let interface_version = p.u8(13)?;
    nd_print!(nd, ", iver {}", interface_version);

    let message_type = p.u8(14)?;
    let name = nd::tok(&MESSAGE_TYPE_VALUES, u32::from(message_type)).unwrap_or("Unknown");
    nd_print!(nd, ", msgtype {}", name);

    let return_code = p.u8(15)?;
    let name = nd::tok(&RETURN_CODE_VALUES, u32::from(return_code)).unwrap_or("Unknown");
    nd_print!(nd, ", retcode {}\n", name);

    Ok(())
}
