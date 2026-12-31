// PPTP (RFC 2637): upstream/print-pptp.c of tcpdump 4.99.7, printed byte for byte.
// Reads and prints are kept in the C order, so that a truncated packet stops at the same byte.
use nd::{nd_print, tok, Nd, Packet, R};

const SCCRP: u16 = 2;
const STOPCCRP: u16 = 4;
const ECHORP: u16 = 6;
const OCRP: u16 = 8;
const ICRP: u16 = 10;
const CDN: u16 = 13;

const MESSAGE_TYPES: [&str; 16] = [
    "NOT_DEFINED", "SCCRQ", "SCCRP", "StopCCRQ", "StopCCRP", "ECHORQ", "ECHORP", "OCRQ",
    "OCRP", "ICRQ", "ICRP", "ICCN", "CCRQ", "CDN", "WEN", "SLI",
];

const BEARER_TYPES: &[(u32, &str)] = &[(1, "A"), (2, "D"), (3, "Any")];

const FRAMING_TYPES: &[(u32, &str)] = &[(1, "A"), (2, "S"), (3, "E")];

const ERR_CODES: &[(u32, &str)] = &[
    (0, "None"),
    (1, "Not-Connected"),
    (2, "Bad-Format"),
    (3, "Bad-Value"),
    (4, "No-Resource"),
    (5, "Bad-Call-ID"),
    (6, "PAC-Error"),
];

const SCCRP_RESULTS: &[(u32, &str)] = &[
    (1, "Successful channel establishment"),
    (2, "General error"),
    (3, "Command channel already exists"),
    (4, "Requester is not authorized to establish a command channel"),
    (5, "The protocol version of the requester is not supported"),
];

const ECHORP_RESULTS: &[(u32, &str)] = &[(1, "OK"), (2, "General Error")];

const OCRP_RESULTS: &[(u32, &str)] = &[
    (1, "Connected"),
    (2, "General Error"),
    (3, "No Carrier"),
    (4, "Busy"),
    (5, "No Dial Tone"),
    (6, "Time-out"),
    (7, "Do Not Accept"),
];

const ICRP_RESULTS: &[(u32, &str)] = &[(1, "Connect"), (2, "General Error"), (3, "Do Not Accept")];

const CDN_RESULTS: &[(u32, &str)] = &[
    (1, "Lost Carrier"),
    (2, "General Error"),
    (3, "Admin Shutdown"),
    (4, "Request"),
];

fn reserved1(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let v = p.u8(at)?;
    if v != 0 {
        nd_print!(nd, " [ERROR: reserved={} must be zero]", v);
    }
    Ok(())
}

fn reserved2(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let v = p.be_u16(at)?;
    if v != 0 {
        nd_print!(nd, " [ERROR: reserved={} must be zero]", v);
    }
    Ok(())
}

fn field2(nd: &mut Nd, p: &Packet<'_>, at: usize, name: &str) -> R<()> {
    let v = p.be_u16(at)?;
    nd_print!(nd, " {}({})", name, v);
    Ok(())
}

fn field4(nd: &mut Nd, p: &Packet<'_>, at: usize, name: &str) -> R<()> {
    let v = p.be_u32(at)?;
    nd_print!(nd, " {}({})", name, v);
    Ok(())
}

fn text(nd: &mut Nd, p: &Packet<'_>, at: usize, n: usize, name: &str) -> R<()> {
    nd_print!(nd, " {}(", name);
    nd.printjnp(p, at, n)?;
    nd.print(")");
    Ok(())
}

fn bearer_cap(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let v = p.be_u32(at)?;
    let digital = if v & 2 != 0 { "D" } else { "" };
    let analog = if v & 1 != 0 { "A" } else { "" };
    nd_print!(nd, " BEARER_CAP({}{})", digital, analog);
    Ok(())
}

fn framing_cap(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    nd.print(" FRAME_CAP(");
    let v = p.be_u32(at)?;
    if v & 1 != 0 {
        nd.print("A");
    }
    if v & 2 != 0 {
        nd.print("S");
    }
    nd.print(")");
    Ok(())
}

fn named4(nd: &mut Nd, p: &Packet<'_>, at: usize, name: &str, table: &[(u32, &str)]) -> R<()> {
    let v = p.be_u32(at)?;
    nd_print!(nd, " {}({})", name, tok(table, v).unwrap_or("?"));
    Ok(())
}

fn err_code(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let v = p.u8(at)?;
    nd_print!(nd, " ERR_CODE({}", v);
    if nd.vflag() != 0 {
        nd_print!(nd, ":{}", tok(ERR_CODES, u32::from(v)).unwrap_or("?"));
    }
    nd.print(")");
    Ok(())
}

fn result_code(nd: &mut Nd, p: &Packet<'_>, at: usize, message: u16) -> R<()> {
    let v = p.u8(at)?;
    nd_print!(nd, " RESULT_CODE({}", v);
    if nd.vflag() != 0 {
        let table = match message {
            SCCRP => Some(SCCRP_RESULTS),
            STOPCCRP | ECHORP => Some(ECHORP_RESULTS),
            OCRP => Some(OCRP_RESULTS),
            ICRP => Some(ICRP_RESULTS),
            CDN => Some(CDN_RESULTS),
            _ => None,
        };
        if let Some(table) = table {
            nd_print!(nd, ":{}", tok(table, u32::from(v)).unwrap_or("?"));
        }
    }
    nd.print(")");
    Ok(())
}

fn proto_ver(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<()> {
    let v = p.be_u16(at)?;
    nd_print!(nd, " PROTO_VER({}.{})", v >> 8, v & 0xff);
    Ok(())
}

// SCCRQ and SCCRP share everything from the framing capabilities on.
fn channel_tail(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    framing_cap(nd, p, 4)?;
    bearer_cap(nd, p, 8)?;
    field2(nd, p, 12, "MAX_CHAN")?;
    field2(nd, p, 14, "FIRM_REV")?;
    text(nd, p, 16, 64, "HOSTNAME")?;
    text(nd, p, 80, 64, "VENDOR")
}

fn sccrq(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    proto_ver(nd, p, 0)?;
    reserved2(nd, p, 2)?;
    channel_tail(nd, p)
}

fn sccrp(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    proto_ver(nd, p, 0)?;
    result_code(nd, p, 2, SCCRP)?;
    err_code(nd, p, 3)?;
    channel_tail(nd, p)
}

fn stopccrq(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let reason = p.u8(0)?;
    nd_print!(nd, " REASON({}", reason);
    if nd.vflag() != 0 {
        nd.print(match reason {
            1 => ":None",
            2 => ":Stop-Protocol",
            3 => ":Stop-Local-Shutdown",
            _ => ":?",
        });
    }
    nd.print(")");
    reserved1(nd, p, 1)?;
    reserved2(nd, p, 2)
}

fn stopccrp(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    result_code(nd, p, 0, STOPCCRP)?;
    err_code(nd, p, 1)?;
    reserved2(nd, p, 2)
}

fn echorq(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field4(nd, p, 0, "ID")
}

fn echorp(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field4(nd, p, 0, "ID")?;
    result_code(nd, p, 4, ECHORP)?;
    err_code(nd, p, 5)?;
    reserved2(nd, p, 6)
}

fn ocrq(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "CALL_ID")?;
    field2(nd, p, 2, "CALL_SER_NUM")?;
    field4(nd, p, 4, "MIN_BPS")?;
    field4(nd, p, 8, "MAX_BPS")?;
    named4(nd, p, 12, "BEARER_TYPE", BEARER_TYPES)?;
    named4(nd, p, 16, "FRAME_TYPE", FRAMING_TYPES)?;
    field2(nd, p, 20, "RECV_WIN")?;
    field2(nd, p, 22, "PROC_DELAY")?;
    field2(nd, p, 24, "PHONE_NO_LEN")?;
    reserved2(nd, p, 26)?;
    nd.print(" PHONE_NO(");
    let length = usize::from(p.be_u16(24)?).min(64);
    nd.printjnp(p, 28, length)?;
    nd.print(")");
    text(nd, p, 92, 64, "SUB_ADDR")
}

fn ocrp(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "CALL_ID")?;
    field2(nd, p, 2, "PEER_CALL_ID")?;
    result_code(nd, p, 4, OCRP)?;
    err_code(nd, p, 5)?;
    field2(nd, p, 6, "CAUSE_CODE")?;
    field4(nd, p, 8, "CONN_SPEED")?;
    field2(nd, p, 12, "RECV_WIN")?;
    field2(nd, p, 14, "PROC_DELAY")?;
    field4(nd, p, 16, "PHY_CHAN_ID")
}

fn icrq(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "CALL_ID")?;
    field2(nd, p, 2, "CALL_SER_NUM")?;
    named4(nd, p, 4, "BEARER_TYPE", BEARER_TYPES)?;
    field4(nd, p, 8, "PHY_CHAN_ID")?;
    field2(nd, p, 12, "DIALED_NO_LEN")?;
    field2(nd, p, 14, "DIALING_NO_LEN")?;
    nd.print(" DIALED_NO(");
    let dialed = usize::from(p.be_u16(12)?).min(64);
    nd.printjnp(p, 16, dialed)?;
    nd.print(")");
    nd.print(" DIALING_NO(");
    let dialing = usize::from(p.be_u16(14)?).min(64);
    nd.printjnp(p, 80, dialing)?;
    nd.print(")");
    text(nd, p, 144, 64, "SUB_ADDR")
}

fn icrp(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "CALL_ID")?;
    field2(nd, p, 2, "PEER_CALL_ID")?;
    result_code(nd, p, 4, ICRP)?;
    err_code(nd, p, 5)?;
    field2(nd, p, 6, "RECV_WIN")?;
    field2(nd, p, 8, "PROC_DELAY")?;
    reserved2(nd, p, 10)
}

fn iccn(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "PEER_CALL_ID")?;
    reserved2(nd, p, 2)?;
    field4(nd, p, 4, "CONN_SPEED")?;
    field2(nd, p, 8, "RECV_WIN")?;
    field2(nd, p, 10, "PROC_DELAY")?;
    named4(nd, p, 12, "FRAME_TYPE", FRAMING_TYPES)
}

fn ccrq(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "CALL_ID")?;
    reserved2(nd, p, 2)
}

fn cdn(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "CALL_ID")?;
    result_code(nd, p, 2, CDN)?;
    err_code(nd, p, 3)?;
    field2(nd, p, 4, "CAUSE_CODE")?;
    reserved2(nd, p, 6)?;
    text(nd, p, 8, 128, "CALL_STATS")
}

fn wen(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "PEER_CALL_ID")?;
    reserved2(nd, p, 2)?;
    field4(nd, p, 4, "CRC_ERR")?;
    field4(nd, p, 8, "FRAMING_ERR")?;
    field4(nd, p, 12, "HARDWARE_OVERRUN")?;
    field4(nd, p, 16, "BUFFER_OVERRUN")?;
    field4(nd, p, 20, "TIMEOUT_ERR")?;
    field4(nd, p, 24, "ALIGN_ERR")
}

fn sli(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    field2(nd, p, 0, "PEER_CALL_ID")?;
    reserved2(nd, p, 2)?;
    let send = p.be_u32(4)?;
    nd_print!(nd, " SEND_ACCM(0x{:08x})", send);
    let recv = p.be_u32(8)?;
    nd_print!(nd, " RECV_ACCM(0x{:08x})", recv);
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    nd.print(": ");
    nd.print_protocol();

    if nd.vflag() != 0 {
        let length = p.be_u16(0)?;
        nd_print!(nd, " Length={}", length);
        let kind = p.be_u16(2)?;
        nd.print(match kind {
            1 => " CTRL-MSG",
            2 => " MGMT-MSG",
            _ => " UNKNOWN-MSG-TYPE",
        });
    }

    let cookie = p.be_u32(4)?;
    if cookie != 0x1a2b3c4d {
        nd_print!(nd, " UNEXPECTED Magic-Cookie!!({:08x})", cookie);
    }
    if nd.vflag() != 0 || cookie != 0x1a2b3c4d {
        nd_print!(nd, " Magic-Cookie={:08x}", cookie);
    }
    let message = p.be_u16(8)?;
    match MESSAGE_TYPES.get(usize::from(message)) {
        Some(name) => nd_print!(nd, " CTRL_MSGTYPE={}", name),
        None => nd_print!(nd, " UNKNOWN_CTRL_MSGTYPE({})", message),
    }
    reserved2(nd, p, 10)?;

    let body = p.from(12);
    match message {
        1 => sccrq(nd, &body),
        SCCRP => sccrp(nd, &body),
        3 => stopccrq(nd, &body),
        STOPCCRP => stopccrp(nd, &body),
        5 => echorq(nd, &body),
        ECHORP => echorp(nd, &body),
        7 => ocrq(nd, &body),
        OCRP => ocrp(nd, &body),
        9 => icrq(nd, &body),
        ICRP => icrp(nd, &body),
        11 => iccn(nd, &body),
        12 => ccrq(nd, &body),
        CDN => cdn(nd, &body),
        14 => wen(nd, &body),
        15 => sli(nd, &body),
        _ => Ok(()),
    }
}
