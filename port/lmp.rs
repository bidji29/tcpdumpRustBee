//! Link Management Protocol (LMP) printer, as upstream/print-lmp.c (tcpdump 4.99.7) prints it.

use alloc::{format, string::String};
use nd::{nd_print, tok, Nd, Packet, R};

const HEADER_FLAGS: &[(u32, &str)] = &[(0x01, "Control Channel Down"), (0x02, "LMP restart")];

const TE_LINK_FLAGS: &[(u32, &str)] =
    &[(0x01, "Fault Management Supported"), (0x02, "Link Verification Supported")];

const DATA_LINK_FLAGS: &[(u32, &str)] =
    &[(0x01, "Data Link Port"), (0x02, "Allocated for user traffic"), (0x04, "Failed link")];

const CHANNEL_STATUS: &[(u32, &str)] =
    &[(1, "Signal Okay"), (2, "Signal Degraded"), (3, "Signal Fail")];

const BEGIN_VERIFY_FLAGS: &[(u32, &str)] =
    &[(0x0001, "Verify all links"), (0x0002, "Data link type")];

const BEGIN_VERIFY_ERRORS: &[(u32, &str)] = &[
    (0x01, "Link Verification Procedure Not supported"),
    (0x02, "Unwilling to verify"),
    (0x04, "Unsupported verification transport mechanism"),
    (0x08, "Link-Id configuration error"),
    (0x10, "Unknown object c-type"),
];

const LINK_SUMMARY_ERRORS: &[(u32, &str)] = &[
    (0x01, "Unacceptable non-negotiable LINK-SUMMARY parameters"),
    (0x02, "Renegotiate LINK-SUMMARY parameters"),
    (0x04, "Invalid TE-LINK Object"),
    (0x08, "Invalid DATA-LINK Object"),
    (0x10, "Unknown TE-LINK Object c-type"),
    (0x20, "Unknown DATA-LINK Object c-type"),
];

const SP_FLAGS: &[(u32, &str)] = &[(0x01, "RSVP Supported"), (0x02, "LDP Supported")];

const CPSA_TP_FLAGS: &[(u32, &str)] = &[
    (0x01, "Path/VC Overhead Transparency Supported"),
    (0x02, "Line/MS Overhead Transparency Supported"),
    (0x04, "Section/RS Overhead Transparency Supported"),
];

const CPSA_CCT_FLAGS: &[(u32, &str)] = &[(0x01, "Contiguous Concatenation Types Supported")];

const NSA_TRANSPARENCY_FLAGS: &[(u32, &str)] = &[
    (0x01, "Standard SOH/RSOH Transparency Supported"),
    (0x02, "Standard LOH/MSOH Transparency Supported"),
];

const NSA_TCM_FLAGS: &[(u32, &str)] =
    &[(0x01, "Transparent Tandem Connection Monitoring Supported")];

const DIVERSITY_FLAGS: &[(u32, &str)] = &[
    (0x01, "Node Diversity Supported"),
    (0x02, "Link Diversity Supported"),
    (0x04, "SRLG Diversity Supported"),
];

const MSG_TYPES: &[(u32, &str)] = &[
    (1, "Config"),
    (2, "Config ACK"),
    (3, "Config NACK"),
    (4, "Hello"),
    (5, "Begin Verify"),
    (6, "Begin Verify ACK"),
    (7, "Begin Verify NACK"),
    (8, "End Verify"),
    (9, "End Verify ACK"),
    (10, "Test"),
    (11, "Test Status Success"),
    (12, "Test Status Failure"),
    (13, "Test Status ACK"),
    (14, "Link Summary"),
    (15, "Link Summary ACK"),
    (16, "Link Summary NACK"),
    (17, "Channel Status"),
    (18, "Channel Status ACK"),
    (19, "Channel Status Request"),
    (20, "Channel Status Response"),
    (50, "Service Config"),
    (51, "Service Config ACK"),
    (52, "Service Config NACK"),
];

const OBJECTS: &[(u32, &str)] = &[
    (1, "Control Channel ID"),
    (2, "Node ID"),
    (3, "Link ID"),
    (4, "Interface ID"),
    (5, "Message ID"),
    (6, "Configuration"),
    (7, "Hello"),
    (8, "Verify Begin"),
    (9, "Verify Begin ACK"),
    (10, "Verify ID"),
    (11, "TE Link"),
    (12, "Data Link"),
    (13, "Channel Status"),
    (14, "Channel Status Request"),
    (20, "Error Code"),
    (51, "Service Config"),
];

const SUBOBJECTS: &[(u32, &str)] = &[(1, "Interface Switching Type"), (2, "Wavelength")];

const SWITCH_CAP: &[(u32, &str)] = &[
    (1, "Packet-Switch Capable-1"),
    (2, "Packet-Switch Capable-2"),
    (3, "Packet-Switch Capable-3"),
    (4, "Packet-Switch Capable-4"),
    (51, "Layer-2 Switch Capable"),
    (100, "Time-Division-Multiplex"),
    (150, "Lambda-Switch Capable"),
    (200, "Fiber-Switch Capable"),
];

const ENCODING: &[(u32, &str)] = &[
    (1, "Packet"),
    (2, "Ethernet V2/DIX"),
    (3, "ANSI/ETSI PDH"),
    (4, "Reserved"),
    (5, "SDH ITU-T G.707/SONET ANSI T1.105"),
    (6, "Reserved"),
    (7, "Digital Wrapper"),
    (8, "Lambda (photonic)"),
    (9, "Fiber"),
    (10, "Reserved"),
    (11, "FiberChannel"),
];

const CPSA_LINK_TYPES: &[(u32, &str)] = &[(5, "SDH ITU-T G.707"), (6, "SONET ANSI T1.105")];

const SDH_SIGNALS: &[(u32, &str)] = &[
    (5, "VC-3"),
    (6, "VC-4"),
    (7, "STM-0"),
    (8, "STM-1"),
    (9, "STM-4"),
    (10, "STM-16"),
    (11, "STM-64"),
    (12, "STM-256"),
];

const SONET_SIGNALS: &[(u32, &str)] = &[
    (5, "STS-1 SPE"),
    (6, "STS-3c SPE"),
    (7, "STS-1"),
    (8, "STM-3"),
    (9, "STM-12"),
    (10, "STM-48"),
    (11, "STM-192"),
    (12, "STM-768"),
];

// tok2str with the "Unknown" fallback.
fn name<'a>(table: &[(u32, &'a str)], value: u8) -> &'a str {
    tok(table, u32::from(value)).unwrap_or("Unknown")
}

// bittok2str with the "none" fallback.
fn bits(table: &[(u32, &str)], value: u32) -> String {
    let mut out = String::new();
    for &(mask, text) in table {
        if value & mask == mask {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(text);
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

fn ctype_name<'a>(class: u8, ctype: u8) -> &'a str {
    match (class, ctype) {
        (1 | 2, 1) => "Local",
        (1 | 2, 2) => "Remote",
        (3 | 4, 1) => "IPv4 Local",
        (3 | 4, 2) => "IPv4 Remote",
        (3 | 4, 3) => "IPv6 Local",
        (3 | 4, 4) => "IPv6 Remote",
        (3 | 4, 5) => "Unnumbered Local",
        (3 | 4, 6) => "Unnumbered Remote",
        (5, 1) | (6..=10, 1) | (20, 1) | (51, 1) => "1",
        (5, 2) | (20, 2) | (51, 2) => "2",
        (51, 3) => "3",
        (51, 4) => "4",
        (11..=14, 1) => "IPv4",
        (11..=14, 2) => "IPv6",
        (11..=14, 3) => "Unnumbered",
        _ => "Unknown",
    }
}

// C's "%.3f" of (bw.f * 8 / 1000000), the arithmetic done in single precision.
fn mbps(raw: u32) -> String {
    let input = f32::from_bits(raw);
    if input.is_nan() {
        return String::from(if raw >> 31 != 0 { "-nan" } else { "nan" });
    }
    let value = f64::from(input * 8.0f32 / 1000000.0f32);
    let sign = if value.is_sign_negative() { "-" } else { "" };
    let magnitude = if value.is_sign_negative() { -value } else { value };
    if magnitude.is_infinite() {
        return format!("{}inf", sign);
    }
    // An exact tie at the third decimal goes to the even digit, as glibc does.
    let sixteenths = magnitude * 16.0;
    if sixteenths < 1.0e12 && sixteenths % 2.0 == 1.0 {
        let twice = sixteenths as u64 * 125;
        let mut thousandths = twice / 2;
        thousandths += thousandths & 1;
        return format!("{}{}.{:03}", sign, thousandths / 1000, thousandths % 1000);
    }
    format!("{}{:.3}", sign, magnitude)
}

fn ip4(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<String> {
    let a = p.ipv4(at)?;
    Ok(nd.ipaddr_string(a))
}

fn ip6(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<String> {
    let a = p.ipv6(at)?;
    Ok(nd.ip6addr_string(a))
}

// Prints the sub-objects of a Data Link object; true when a hex dump is wanted.
fn data_link_subobjs(
    nd: &mut Nd,
    p: &Packet<'_>,
    obj: usize,
    total: u32,
    start: usize,
) -> R<bool> {
    let mut total = total;
    let mut at = obj + start;
    while total > 0 {
        let kind = p.u8(at)?;
        let len = p.u8(at + 1)?;
        nd_print!(
            nd,
            "\n\t    Subobject, Type: {} ({}), Length: {}",
            name(SUBOBJECTS, kind),
            kind,
            len
        );
        if len < 4 {
            nd.print(" (too short)");
            break;
        }
        if len % 4 != 0 {
            nd.print(" (not a multiple of 4)");
            break;
        }
        if total < u32::from(len) {
            nd.print(" (goes past the end of the object)");
            break;
        }
        match kind {
            1 => {
                let cap = p.u8(at + 2)?;
                nd_print!(nd, "\n\t      Switching Type: {} ({})", name(SWITCH_CAP, cap), cap);
                let encoding = p.u8(at + 3)?;
                nd_print!(
                    nd,
                    "\n\t      Encoding Type: {} ({})",
                    name(ENCODING, encoding),
                    encoding
                );
                let min = p.be_u32(at + 4)?;
                nd_print!(nd, "\n\t      Min Reservable Bandwidth: {} Mbps", mbps(min));
                let max = p.be_u32(at + 8)?;
                nd_print!(nd, "\n\t      Max Reservable Bandwidth: {} Mbps", mbps(max));
            }
            2 => {
                let wavelength = p.be_u32(at + 4)?;
                nd_print!(nd, "\n\t      Wavelength: {}", wavelength);
            }
            _ => return Ok(true),
        }
        total -= u32::from(len);
        at += usize::from(len);
    }
    Ok(false)
}

// One Channel Status entry, past its Interface ID.
fn channel_status(nd: &mut Nd, status: u32) {
    let active = status >> 31;
    nd_print!(
        nd,
        "\n\t\t    Active: {} ({})",
        if active != 0 { "Allocated" } else { "Non-allocated" },
        active
    );
    let direction = (status >> 30) & 1;
    nd_print!(
        nd,
        "\n\t\t    Direction: {} ({})",
        if direction != 0 { "Transmit" } else { "Receive" },
        direction
    );
    let code = status & 0x3FF_FFFF;
    nd_print!(
        nd,
        "\n\t\t    Channel Status: {} ({})",
        tok(CHANNEL_STATUS, code).unwrap_or("Unknown"),
        code
    );
}

// Prints the body of one object; true when a hex dump is wanted.
fn object(
    nd: &mut Nd,
    p: &Packet<'_>,
    class: u8,
    ctype: u8,
    obj: usize,
    obj_tlen: u32,
) -> R<bool> {
    const WRONG: &str = " (not correct for object)";
    let end = obj_tlen as usize;
    match class {
        // Control Channel ID
        1 => match ctype {
            1 | 2 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let v = p.be_u32(obj)?;
                    nd_print!(nd, "\n\t    Control Channel ID: {} (0x{:08x})", v, v);
                }
            }
            _ => return Ok(true),
        },
        // Link ID, Interface ID
        3 | 4 => match ctype {
            1 | 2 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let text = ip4(nd, p, obj)?;
                    let v = p.be_u32(obj)?;
                    nd_print!(nd, "\n\t    IPv4 Link ID: {} (0x{:08x})", text, v);
                }
            }
            3 | 4 => {
                if obj_tlen != 16 {
                    nd.print(WRONG);
                } else {
                    let text = ip6(nd, p, obj)?;
                    let v = p.be_u32(obj)?;
                    nd_print!(nd, "\n\t    IPv6 Link ID: {} (0x{:08x})", text, v);
                }
            }
            5 | 6 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let v = p.be_u32(obj)?;
                    nd_print!(nd, "\n\t    Link ID: {} (0x{:08x})", v, v);
                }
            }
            _ => return Ok(true),
        },
        // Message ID
        5 => match ctype {
            1 | 2 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let v = p.be_u32(obj)?;
                    let ack = if ctype == 2 { " Ack" } else { "" };
                    nd_print!(nd, "\n\t    Message ID{}: {} (0x{:08x})", ack, v, v);
                }
            }
            _ => return Ok(true),
        },
        // Node ID
        2 => match ctype {
            1 | 2 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let text = ip4(nd, p, obj)?;
                    let v = p.be_u32(obj)?;
                    nd_print!(nd, "\n\t    Node ID: {} (0x{:08x})", text, v);
                }
            }
            _ => return Ok(true),
        },
        // Configuration
        6 => match ctype {
            1 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let hello = p.be_u16(obj)?;
                    let dead = p.be_u16(obj + 2)?;
                    nd_print!(
                        nd,
                        "\n\t    Hello Interval: {}\n\t    Hello Dead Interval: {}",
                        hello,
                        dead
                    );
                }
            }
            _ => return Ok(true),
        },
        // Hello
        7 => match ctype {
            1 => {
                if obj_tlen != 8 {
                    nd.print(WRONG);
                } else {
                    let tx = p.be_u32(obj)?;
                    let rx = p.be_u32(obj + 4)?;
                    nd_print!(nd, "\n\t    Tx Seq: {}, Rx Seq: {}", tx, rx);
                }
            }
            _ => return Ok(true),
        },
        // TE Link
        11 => match ctype {
            1 | 3 => {
                if obj_tlen != 12 {
                    nd.print(WRONG);
                } else {
                    let flags = p.u8(obj)?;
                    nd_print!(nd, "\n\t    Flags: [{}]", bits(TE_LINK_FLAGS, flags.into()));
                    let local = p.be_u32(obj + 4)?;
                    let remote = p.be_u32(obj + 8)?;
                    let (a, b) = if ctype == 1 {
                        (ip4(nd, p, obj + 4)?, ip4(nd, p, obj + 8)?)
                    } else {
                        (format!("{}", local), format!("{}", remote))
                    };
                    nd_print!(
                        nd,
                        "\n\t    Local Link-ID: {} (0x{:08x})\n\t    Remote Link-ID: {} (0x{:08x})",
                        a,
                        local,
                        b,
                        remote
                    );
                }
            }
            2 => {
                if obj_tlen != 36 {
                    nd.print(WRONG);
                } else {
                    let flags = p.u8(obj)?;
                    nd_print!(nd, "\n\t    Flags: [{}]", bits(TE_LINK_FLAGS, flags.into()));
                    let a = ip6(nd, p, obj + 4)?;
                    let local = p.be_u32(obj + 4)?;
                    let b = ip6(nd, p, obj + 20)?;
                    let remote = p.be_u32(obj + 20)?;
                    nd_print!(
                        nd,
                        "\n\t    Local Link-ID: {} (0x{:08x})\n\t    Remote Link-ID: {} (0x{:08x})",
                        a,
                        local,
                        b,
                        remote
                    );
                }
            }
            _ => return Ok(true),
        },
        // Data Link
        12 => {
            let fixed: u32 = match ctype {
                1 | 3 => 12,
                2 => 36,
                _ => return Ok(true),
            };
            if obj_tlen < fixed {
                nd.print(WRONG);
                return Ok(false);
            }
            let flags = p.u8(obj)?;
            nd_print!(nd, "\n\t    Flags: [{}]", bits(DATA_LINK_FLAGS, flags.into()));
            let second = if ctype == 2 { 20 } else { 8 };
            let local = p.be_u32(obj + 4)?;
            let remote = p.be_u32(obj + second)?;
            let (a, b) = match ctype {
                1 => (ip4(nd, p, obj + 4)?, ip4(nd, p, obj + second)?),
                2 => (ip6(nd, p, obj + 4)?, ip6(nd, p, obj + second)?),
                _ => (format!("{}", local), format!("{}", remote)),
            };
            nd_print!(
                nd,
                "\n\t    Local Interface ID: {} (0x{:08x})\n\t    Remote Interface ID: {} (0x{:08x})",
                a,
                local,
                b,
                remote
            );
            return data_link_subobjs(nd, p, obj, obj_tlen - fixed, fixed as usize);
        }
        // Verify Begin
        8 => match ctype {
            1 => {
                if obj_tlen != 20 {
                    nd.print(WRONG);
                } else {
                    let flags = p.be_u16(obj)?;
                    nd_print!(nd, "\n\t    Flags: {}", bits(BEGIN_VERIFY_FLAGS, flags.into()));
                    let interval = p.be_u16(obj + 2)?;
                    nd_print!(nd, "\n\t    Verify Interval: {}", interval);
                    let links = p.be_u32(obj + 4)?;
                    nd_print!(nd, "\n\t    Data links: {}", links);
                    let encoding = p.u8(obj + 8)?;
                    nd_print!(nd, "\n\t    Encoding type: {}", name(ENCODING, encoding));
                    let transport = p.be_u16(obj + 10)?;
                    nd_print!(
                        nd,
                        "\n\t    Verify Transport Mechanism: {} (0x{:x}){}",
                        transport,
                        transport,
                        if transport & 8000 != 0 {
                            " (Payload test messages capable)"
                        } else {
                            ""
                        }
                    );
                    let rate = p.be_u32(obj + 12)?;
                    nd_print!(nd, "\n\t    Transmission Rate: {} Mbps", mbps(rate));
                    let wavelength = p.be_u32(obj + 16)?;
                    nd_print!(nd, "\n\t    Wavelength: {}", wavelength);
                }
            }
            _ => return Ok(true),
        },
        // Verify Begin ACK
        9 => match ctype {
            1 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let dead = p.be_u16(obj)?;
                    let response = p.be_u16(obj + 2)?;
                    nd_print!(
                        nd,
                        "\n\t    Verify Dead Interval: {}\n\t    Verify Transport Response: {}",
                        dead,
                        response
                    );
                }
            }
            _ => return Ok(true),
        },
        // Verify ID
        10 => match ctype {
            1 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let v = p.be_u32(obj)?;
                    nd_print!(nd, "\n\t    Verify ID: {}", v);
                }
            }
            _ => return Ok(true),
        },
        // Channel Status
        13 => {
            let size: usize = match ctype {
                1 | 3 => 8,
                2 => 20,
                _ => return Ok(true),
            };
            let mut off = 0;
            while off + size <= end {
                let at = obj + off;
                let text = match ctype {
                    1 => ip4(nd, p, at)?,
                    2 => ip6(nd, p, at)?,
                    _ => format!("{}", p.be_u32(at)?),
                };
                let id = p.be_u32(at)?;
                nd_print!(nd, "\n\t    Interface ID: {} (0x{:08x})", text, id);
                channel_status(nd, p.be_u32(at + size - 4)?);
                off += size;
            }
        }
        // Channel Status Request
        14 => {
            let size: usize = match ctype {
                1 | 3 => 4,
                2 => 16,
                _ => return Ok(true),
            };
            let mut off = 0;
            while off + size <= end {
                let at = obj + off;
                let text = match ctype {
                    1 => ip4(nd, p, at)?,
                    2 => ip6(nd, p, at)?,
                    _ => format!("{}", p.be_u32(at)?),
                };
                let id = p.be_u32(at)?;
                nd_print!(nd, "\n\t    Interface ID: {} (0x{:08x})", text, id);
                off += size;
            }
        }
        // Error Code
        20 => match ctype {
            1 | 2 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let table = if ctype == 1 { BEGIN_VERIFY_ERRORS } else { LINK_SUMMARY_ERRORS };
                    let v = p.be_u32(obj)?;
                    nd_print!(nd, "\n\t    Error Code: {}", bits(table, v));
                }
            }
            _ => return Ok(true),
        },
        // Service Config
        51 => match ctype {
            1 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let flags = p.u8(obj)?;
                    nd_print!(nd, "\n\t Flags: {}", bits(SP_FLAGS, flags.into()));
                    let version = p.u8(obj + 1)?;
                    nd_print!(nd, "\n\t  UNI Version: {}", version);
                }
            }
            2 => {
                if obj_tlen != 16 {
                    nd.print(WRONG);
                } else {
                    service_config_cpsa(nd, p, obj)?;
                }
            }
            3 => {
                if obj_tlen != 8 {
                    nd.print(WRONG);
                } else {
                    let v = p.be_u32(obj)?;
                    nd_print!(
                        nd,
                        "\n\t Transparency Flags: {}",
                        bits(NSA_TRANSPARENCY_FLAGS, v)
                    );
                    let tcm = p.u8(obj + 7)?;
                    nd_print!(
                        nd,
                        "\n\t TCM Monitoring Flags: {}",
                        bits(NSA_TCM_FLAGS, tcm.into())
                    );
                }
            }
            4 => {
                if obj_tlen != 4 {
                    nd.print(WRONG);
                } else {
                    let flags = p.u8(obj + 3)?;
                    nd_print!(
                        nd,
                        "\n\t Diversity: Flags: {}",
                        bits(DIVERSITY_FLAGS, flags.into())
                    );
                }
            }
            _ => return Ok(true),
        },
        _ => {
            if nd.vflag() <= 1 {
                nd.print_unknown_data(p, obj, "\n\t    ", obj_tlen);
            }
        }
    }
    Ok(false)
}

// The Client Port Service Attributes of a Service Config object.
fn service_config_cpsa(nd: &mut Nd, p: &Packet<'_>, obj: usize) -> R<()> {
    let link = p.u8(obj)?;
    nd_print!(nd, "\n\t Link Type: {} ({})", name(CPSA_LINK_TYPES, link), link);
    if link == 5 || link == 6 {
        let table = if link == 5 { SDH_SIGNALS } else { SONET_SIGNALS };
        let signal = p.u8(obj + 1)?;
        nd_print!(nd, "\n\t Signal Type: {} ({})", name(table, signal), signal);
    }
    let transparency = p.u8(obj + 2)?;
    nd_print!(nd, "\n\t Transparency: {}", bits(CPSA_TP_FLAGS, transparency.into()));
    let cct = p.u8(obj + 3)?;
    nd_print!(
        nd,
        "\n\t Contiguous Concatenation Types: {}",
        bits(CPSA_CCT_FLAGS, cct.into())
    );
    let v = p.be_u16(obj + 4)?;
    nd_print!(nd, "\n\t Minimum NCC: {}", v);
    let v = p.be_u16(obj + 6)?;
    nd_print!(nd, "\n\t Maximum NCC: {}", v);
    let v = p.be_u16(obj + 8)?;
    nd_print!(nd, "\n\t Minimum NVC:{}", v);
    let v = p.be_u16(obj + 10)?;
    nd_print!(nd, "\n\t Maximum NVC:{}", v);
    let text = ip4(nd, p, obj + 12)?;
    let v = p.be_u32(obj + 12)?;
    nd_print!(nd, "\n\t    Local Interface ID: {} (0x{:08x})", text, v);
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    p.slice(0, 8)?;
    let version = p.be_u16(0)? >> 12;
    if version != 1 {
        nd_print!(nd, "LMP version {} packet not supported", version);
        return Ok(());
    }

    let msg = p.u8(3)?;
    if nd.vflag() < 1 {
        let text = match tok(MSG_TYPES, msg.into()) {
            Some(t) => String::from(t),
            None => format!("unknown ({})", msg),
        };
        nd_print!(nd, "LMPv{} {} Message, length: {}", version, text, length);
        return Ok(());
    }

    let mut tlen = u32::from(p.be_u16(4)?);
    let text = match tok(MSG_TYPES, msg.into()) {
        Some(t) => String::from(t),
        None => format!("unknown, type: {}", msg),
    };
    let flags = p.u8(2)?;
    nd_print!(
        nd,
        "\n\tLMPv{}, msg-type: {}, Flags: [{}], length: {}",
        version,
        text,
        bits(HEADER_FLAGS, flags.into()),
        tlen
    );
    if tlen < 8 {
        nd.print(" (too short)");
        return Ok(());
    }
    if tlen > length {
        nd.print(" (too long)");
        tlen = length;
    }

    let mut at: usize = 8;
    // Wraps as C's unsigned does when the length given is shorter than the header.
    tlen = tlen.wrapping_sub(8);

    while tlen > 0 {
        let obj_len = u32::from(p.be_u16(at + 2)?);
        let first = p.u8(at)?;
        let class = p.u8(at + 1)?;
        let ctype = first & 0x7f;

        nd_print!(
            nd,
            "\n\t  {} Object ({}), Class-Type: {} ({}) Flags: [{}negotiable], length: {}",
            name(OBJECTS, class),
            class,
            ctype_name(class, ctype),
            ctype,
            if first & 0x80 != 0 { "" } else { "non-" },
            obj_len
        );

        if obj_len < 4 {
            nd.print(" (too short)");
            return Ok(());
        }
        if obj_len % 4 != 0 {
            nd.print(" (not a multiple of 4)");
            return Ok(());
        }

        let obj = at + 4;
        let obj_tlen = obj_len - 4;
        p.slice(at, obj_len as usize)?;

        let hexdump = object(nd, p, class, ctype, obj, obj_tlen)?;
        if nd.vflag() > 1 || hexdump {
            nd.print_unknown_data(p, obj, "\n\t    ", obj_tlen);
        }

        if tlen < obj_len {
            nd_print!(nd, " [remaining objects length {} < {}]", tlen, obj_len);
            nd.print_invalid();
            break;
        }
        at += obj_len as usize;
        tlen -= obj_len;
    }
    Ok(())
}
