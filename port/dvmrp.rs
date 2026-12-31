// The unit dvmrp: upstream/print-dvmrp.c of tcpdump 4.99.7 (DVMRP, carried in IGMP), printing as the C does.

use alloc::{format, string::String};
use nd::{nd_print, Nd, Packet, R};

const MESSAGE_TYPES: [(u32, &str); 9] = [
    (1, "Probe"),
    (2, "Report"),
    (3, "Ask-neighbors(old)"),
    (4, "Neighbors(old)"),
    (5, "Ask-neighbors2"),
    (6, "Neighbors2"),
    (7, "Prune"),
    (8, "Graft"),
    (9, "Graft-ACK"),
];

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if length < 8 {
        nd_print!(nd, " [length {} < 8]", length);
        nd.print_invalid();
        return Ok(());
    }
    let kind = p.u8(1)?;
    // past the IGMP header
    let body = p.from(8);
    let len = length - 8;

    match nd::tok(&MESSAGE_TYPES, u32::from(kind)) {
        Some(name) => nd_print!(nd, " {}", name),
        None => nd_print!(nd, " [type {}]", kind),
    }
    match kind {
        1 => {
            if nd.vflag() != 0 {
                probe(nd, &body, len)?;
            }
        }
        2 => {
            if nd.vflag() > 1 {
                report(nd, &body, len)?;
            }
        }
        4 => neighbors(nd, &body, len)?,
        6 => {
            // the version stands in the IGMP group address field
            let major = p.u8(7)?;
            let minor = p.u8(6)?;
            neighbors2(nd, &body, len, major, minor)?;
        }
        7 => {
            source_group(nd, &body)?;
            nd.print(" timer ");
            let seconds = body.be_u32(8)?;
            nd.unsigned_relts_print(seconds);
        }
        8 | 9 => source_group(nd, &body)?,
        _ => {}
    }
    Ok(())
}

fn address(nd: &mut Nd, p: &Packet<'_>, at: usize) -> R<String> {
    let a = p.ipv4(at)?;
    Ok(nd.ipaddr_string(a))
}

fn dotted(value: u32) -> String {
    let b = value.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn source_group(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let source = address(nd, p, 0)?;
    let group = address(nd, p, 4)?;
    nd_print!(nd, " src {} grp {}", source, group);
    Ok(())
}

fn report(nd: &mut Nd, p: &Packet<'_>, mut len: u32) -> R<()> {
    let mut at = 0usize;
    while len > 0 {
        if len < 3 {
            nd_print!(nd, " [length {} < 3]", len);
            nd.print_invalid();
            return Ok(());
        }
        let (first, second, third) = (p.u8(at)?, p.u8(at + 1)?, p.u8(at + 2)?);
        let width: u32 = if third != 0 {
            4
        } else if second != 0 {
            3
        } else if first != 0 {
            2
        } else {
            1
        };

        nd_print!(nd, "\n\tMask 255.{}.{}.{}", first, second, third);
        at += 3;
        len -= 3;
        loop {
            if len < width + 1 {
                nd.print("\n\t  [Truncated Report]");
                nd.print_invalid();
                return Ok(());
            }
            let mut origin = 0u32;
            for _ in 0..width {
                origin = origin << 8 | u32::from(p.u8(at)?);
                at += 1;
            }
            for _ in width..4 {
                origin <<= 8;
            }

            let metric = p.u8(at)?;
            at += 1;
            nd_print!(nd, "\n\t  {} metric {}", dotted(origin), metric & 0x7f);
            len -= width + 1;
            if metric & 0x80 != 0 {
                break;
            }
        }
    }
    Ok(())
}

fn probe(nd: &mut Nd, p: &Packet<'_>, mut len: u32) -> R<()> {
    if len < 4 {
        nd_print!(nd, " [full length {} < 4]", len);
        nd.print_invalid();
        return Ok(());
    }
    nd.print(if nd.vflag() > 1 { "\n\t" } else { " " });
    let genid = p.be_u32(0)?;
    nd_print!(nd, "genid {}", genid);
    if nd.vflag() < 2 {
        return Ok(());
    }

    let mut at = 4usize;
    len -= 4;
    while len > 0 {
        if len < 4 {
            nd_print!(nd, "[remaining length {} < 4]", len);
            nd.print_invalid();
            return Ok(());
        }
        let neighbor = address(nd, p, at)?;
        nd_print!(nd, "\n\tneighbor {}", neighbor);
        at += 4;
        len -= 4;
    }
    Ok(())
}

fn neighbors(nd: &mut Nd, p: &Packet<'_>, mut len: u32) -> R<()> {
    let mut at = 0usize;
    while len > 0 {
        if len < 7 {
            nd_print!(nd, " [length {} < 7]", len);
            nd.print_invalid();
            return Ok(());
        }
        let local = at;
        let metric = p.u8(at + 4)?;
        let threshold = p.u8(at + 5)?;
        let count = p.u8(at + 6)?;
        at += 7;
        len -= 7;
        for _ in 0..count {
            if len < 4 {
                nd_print!(nd, " [length {} < 4]", len);
                nd.print_invalid();
                return Ok(());
            }
            let near = address(nd, p, local)?;
            nd_print!(nd, " [{} ->", near);
            let far = address(nd, p, at)?;
            nd_print!(nd, " {}, ({}/{})]", far, metric, threshold);
            at += 4;
            len -= 4;
        }
    }
    Ok(())
}

fn neighbors2(nd: &mut Nd, p: &Packet<'_>, mut len: u32, major: u8, minor: u8) -> R<()> {
    nd_print!(nd, " (v {}.{}):", major, minor);

    let mut at = 0usize;
    while len > 0 {
        if len < 8 {
            nd_print!(nd, " [length {} < 8]", len);
            nd.print_invalid();
            return Ok(());
        }
        let local = at;
        let metric = p.u8(at + 4)?;
        let threshold = p.u8(at + 5)?;
        let flags = p.u8(at + 6)?;
        let mut count = i32::from(p.u8(at + 7)?);
        at += 8;
        len -= 8;
        loop {
            count -= 1;
            if count < 0 || len == 0 {
                break;
            }
            if len < 4 {
                nd_print!(nd, " [length {} < 4]", len);
                nd.print_invalid();
                return Ok(());
            }
            let near = address(nd, p, local)?;
            nd_print!(nd, " [{} -> ", near);
            let far = address(nd, p, at)?;
            nd_print!(nd, "{} ({}/{}", far, metric, threshold);
            if flags & 0x01 != 0 {
                nd.print("/tunnel");
            }
            if flags & 0x02 != 0 {
                nd.print("/srcrt");
            }
            if flags & 0x40 != 0 {
                nd.print("/querier");
            }
            if flags & 0x20 != 0 {
                nd.print("/disabled");
            }
            if flags & 0x10 != 0 {
                nd.print("/down");
            }
            nd.print(")]");
            at += 4;
            len -= 4;
        }
        if count != -1 {
            nd_print!(nd, " [ncount {}]", count);
            nd.print_invalid();
            return Ok(());
        }
    }
    Ok(())
}
