// The unit syslog: upstream/print-syslog.c of tcpdump 4.99.7 written again in Rust. Offsets are counted from the first
// byte the unit is given: "<", up to three digits of priority, ">", then the text.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

// the severities: the value, then its name
const SEVERITIES: [(u32, &str); 8] = [
    (0, "emergency"),
    (1, "alert"),
    (2, "critical"),
    (3, "error"),
    (4, "warning"),
    (5, "notice"),
    (6, "info"),
    (7, "debug"),
];

// the facilities: the value, then its name
const FACILITIES: [(u32, &str); 24] = [
    (0, "kernel"),
    (1, "user"),
    (2, "mail"),
    (3, "daemon"),
    (4, "auth"),
    (5, "syslog"),
    (6, "lpr"),
    (7, "news"),
    (8, "uucp"),
    (9, "cron"),
    (10, "authpriv"),
    (11, "ftp"),
    (12, "ntp"),
    (13, "security"),
    (14, "console"),
    (15, "cron"),
    (16, "local0"),
    (17, "local1"),
    (18, "local2"),
    (19, "local3"),
    (20, "local4"),
    (21, "local5"),
    (22, "local6"),
    (23, "local7"),
];

fn name_of(table: &[(u32, &str)], value: u32) -> String {
    match nd::tok(table, value) {
        Some(text) => String::from(text),
        None => format!("unknown ({})", value),
    }
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let mut msg_off: usize = 0;
    let mut pri: u32 = 0;

    if p.u8(0)? != b'<' {
        nd.print_invalid();
        return Ok(());
    }
    msg_off += 1;

    while msg_off <= 3 {
        let c = p.u8(msg_off)?;
        if !c.is_ascii_digit() {
            break;
        }
        pri = pri * 10 + (c - b'0') as u32;
        msg_off += 1;
    }

    if p.u8(msg_off)? != b'>' {
        nd.print_invalid();
        return Ok(());
    }
    msg_off += 1;

    let facility = (pri & 0x03f8) >> 3;
    let severity = pri & 0x0007;

    if nd.vflag() < 1 {
        let facility_text = name_of(&FACILITIES, facility);
        let severity_text = name_of(&SEVERITIES, severity);
        nd_print!(nd, "SYSLOG {}.{}, length: {}", facility_text, severity_text, length);
        return Ok(());
    }

    let facility_text = name_of(&FACILITIES, facility);
    let severity_text = name_of(&SEVERITIES, severity);
    nd_print!(
        nd,
        "SYSLOG, length: {}\n\tFacility {} ({}), Severity {} ({})\n\tMsg: ",
        length,
        facility_text,
        facility,
        severity_text,
        severity
    );

    if length as usize > msg_off {
        nd.printn(p, msg_off, length as usize - msg_off)?;
    }

    if nd.vflag() > 1 {
        nd.print_unknown_data(p, 0, "\n\t", length);
    }
    Ok(())
}
