//! Babel routing protocol printer: upstream/print-babel.c (tcpdump 4.99.7) in safe Rust.
//!
//! The C file does not take the long jump on its own length tests: a failed one prints the truncation mark and
//! returns normally (here `print_trunc` and `Ok`), while a failed read leaves the dissector (here `Err(Trunc)`).

use alloc::{format, string::String};
use nd::{nd_print, Nd, Packet, R};

const V4PREFIX: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0];

/// How the walk over a run of TLVs ended.
enum End {
    Done,
    Cut,
    Invalid,
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd.print("babel");
    if !p.has(0, 4) {
        nd.print_trunc();
        return Ok(());
    }
    if p.u8(0)? != 42 {
        nd.print(" invalid header");
        return Ok(());
    }
    let version = p.u8(1)?;
    nd_print!(nd, " {}", version);
    if version == 2 {
        version_two(nd, p, length)?;
    } else {
        nd.print(" unknown version");
    }
    Ok(())
}

fn version_two(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if !p.has(0, 4) {
        nd.print_trunc();
        return Ok(());
    }
    if length < 4 {
        nd.print_invalid();
        return Ok(());
    }
    let bodylen = u32::from(p.be_u16(2)?);
    nd_print!(nd, " ({})", bodylen);
    let length = length - 4;
    let body = p.from(4);
    if length < bodylen {
        nd.print_invalid();
        return Ok(());
    }
    match tlvs(nd, &body, bodylen, length)? {
        End::Done => {}
        End::Cut => {
            nd.print_trunc();
            return Ok(());
        }
        End::Invalid => {
            nd.print_invalid();
            return Ok(());
        }
    }
    let rest = length - bodylen;
    if rest != 0 {
        if nd.vflag() != 0 {
            nd.print("\n\t----");
        } else {
            nd.print(" |");
        }
        let trailer = body.from(bodylen as usize);
        match tlvs(nd, &trailer, rest, rest)? {
            End::Done => {}
            End::Cut => nd.print_trunc(),
            End::Invalid => nd.print_invalid(),
        }
    }
    Ok(())
}

fn format_id(m: &Packet<'_>, at: usize) -> R<String> {
    Ok(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m.u8(at)?,
        m.u8(at + 1)?,
        m.u8(at + 2)?,
        m.u8(at + 3)?,
        m.u8(at + 4)?,
        m.u8(at + 5)?,
        m.u8(at + 6)?,
        m.u8(at + 7)?
    ))
}

fn is_mapped(a: &[u8; 16]) -> bool {
    a[..12] == V4PREFIX[..12]
}

fn format_address(nd: &mut Nd, a: &[u8; 16]) -> String {
    if is_mapped(a) {
        nd.ipaddr_string([a[12], a[13], a[14], a[15]])
    } else {
        nd.ip6addr_string(*a)
    }
}

fn format_prefix(nd: &mut Nd, a: &[u8; 16], plen: u8) -> String {
    if plen >= 96 && is_mapped(a) {
        let text = nd.ipaddr_string([a[12], a[13], a[14], a[15]]);
        format!("{}/{}", text, plen - 96)
    } else {
        let text = nd.ip6addr_string(*a);
        format!("{}/{}", text, plen)
    }
}

fn format_interval(i: u16) -> String {
    if i == 0 {
        String::from("0.0s (bogus)")
    } else {
        format!("{}.{:02}s", i / 100, i % 100)
    }
}

fn format_interval_update(i: u16) -> String {
    if i == 0xffff {
        String::from("infinity")
    } else {
        format_interval(i)
    }
}

fn format_timestamp(i: u32) -> String {
    format!("{}.{:06}s", i / 1_000_000, i % 1_000_000)
}

/// The octets consumed at `m + at` and the address they give, or nothing for an encoding error.
/// `plen` is absent for a whole address.
fn network_prefix(
    ae: u8,
    plen: Option<u8>,
    omitted: u8,
    m: &Packet<'_>,
    at: usize,
    dp: Option<&[u8; 16]>,
    len: usize,
) -> R<Option<(usize, [u8; 16])>> {
    let pb: usize = match plen {
        Some(n) => (usize::from(n) + 7) / 8,
        None if ae == 1 => 4,
        None => 16,
    };
    if pb > 16 {
        return Ok(None);
    }
    let omitted = usize::from(omitted);
    let mut prefix = [0u8; 16];
    let mut consumed = 0;
    match ae {
        0 => {}
        1 => {
            if omitted > 4 || pb > 4 || (pb > omitted && len < pb - omitted) {
                return Ok(None);
            }
            prefix[..12].copy_from_slice(&V4PREFIX[..12]);
            if omitted != 0 {
                match dp {
                    Some(d) => prefix[..12 + omitted].copy_from_slice(&d[..12 + omitted]),
                    None => return Ok(None),
                }
            }
            if pb > omitted {
                consumed = pb - omitted;
                prefix[12 + omitted..12 + pb].copy_from_slice(m.slice(at, consumed)?);
            }
        }
        2 => {
            if omitted > 16 || (pb > omitted && len < pb - omitted) {
                return Ok(None);
            }
            if omitted != 0 {
                match dp {
                    Some(d) => prefix[..omitted].copy_from_slice(&d[..omitted]),
                    None => return Ok(None),
                }
            }
            if pb > omitted {
                consumed = pb - omitted;
                prefix[omitted..pb].copy_from_slice(m.slice(at, consumed)?);
            }
        }
        3 => {
            if pb > 8 && len < pb - 8 {
                return Ok(None);
            }
            prefix[0] = 0xfe;
            prefix[1] = 0x80;
            if pb > 8 {
                consumed = pb - 8;
                prefix[8..pb].copy_from_slice(m.slice(at, consumed)?);
            }
        }
        _ => return Ok(None),
    }
    Ok(Some((consumed, prefix)))
}

/// The sub-TLVs from `m + cp` to `m + ep`, of a TLV of type `tlv_type`.
fn subtlvs(nd: &mut Nd, m: &Packet<'_>, mut cp: usize, ep: usize, tlv_type: u8) -> R<()> {
    while cp < ep {
        let subtype = m.u8(cp)?;
        cp += 1;
        if subtype == 0 {
            nd.print(" sub-pad1");
            continue;
        }
        if subtype & 0x80 != 0 {
            nd.print(" (M)");
        }
        if cp == ep {
            nd.print_invalid();
            return Ok(());
        }
        let sublen = usize::from(m.u8(cp)?);
        cp += 1;
        if cp + sublen > ep {
            nd.print_invalid();
            return Ok(());
        }
        match subtype {
            1 => nd.print(" sub-padn"),
            2 => {
                nd.print(" sub-diversity");
                if sublen == 0 {
                    nd.print(" empty");
                } else {
                    let mut sep = " ";
                    for j in 0..sublen {
                        let channel = m.u8(cp + j)?;
                        nd.print(sep);
                        match channel {
                            0 => nd.print("reserved"),
                            255 => nd.print("all"),
                            _ => nd_print!(nd, "{}", channel),
                        }
                        sep = "-";
                    }
                    // Only an Update, plain or source-specific, may carry it.
                    if tlv_type != 8 && tlv_type != 13 {
                        nd.print(" (bogus)");
                    }
                }
            }
            3 => {
                nd.print(" sub-timestamp");
                if tlv_type == 4 {
                    if sublen < 4 {
                        nd.print_invalid();
                        return Ok(());
                    }
                    let t1 = m.be_u32(cp)?;
                    nd_print!(nd, " {}", format_timestamp(t1));
                } else if tlv_type == 5 {
                    if sublen < 8 {
                        nd.print_invalid();
                        return Ok(());
                    }
                    let t1 = m.be_u32(cp)?;
                    nd_print!(nd, " {}", format_timestamp(t1));
                    let t2 = m.be_u32(cp + 4)?;
                    nd_print!(nd, "|{}", format_timestamp(t2));
                } else {
                    nd.print(" (bogus)");
                }
            }
            _ => nd_print!(nd, " sub-unknown-0x{:02x}", subtype),
        }
        cp += sublen;
    }
    Ok(())
}

/// The word an Update's flags byte adds for each of its bits.
fn flag_words(flags: u8) -> String {
    let mut words = String::new();
    if flags & 0x80 != 0 {
        words.push_str("/prefix");
    }
    if flags & 0x40 != 0 {
        words.push_str("/id");
    }
    if flags & 0x3f != 0 {
        words.push_str("/unknown");
    }
    words
}

fn tlvs(nd: &mut Nd, c: &Packet<'_>, tlvs_length: u32, remaining: u32) -> R<End> {
    let tlvs_length = tlvs_length as usize;
    let limit = tlvs_length.min(remaining as usize);
    let mut v4_prefix = V4PREFIX;
    let mut v6_prefix = [0u8; 16];
    let mut i = 0usize;

    while i < tlvs_length {
        let m = c.from(i);
        let verbose = nd.vflag() != 0;

        if i + 1 > limit {
            return Ok(End::Invalid);
        }
        let kind = m.u8(0)?;
        if kind == 0 {
            nd.print(if verbose { "\n\tPad 1" } else { " pad1" });
            i += 1;
            continue;
        }

        if i + 2 > limit {
            return Ok(End::Invalid);
        }
        if !m.has(0, 2) {
            return Ok(End::Cut);
        }
        let len = usize::from(m.u8(1)?);

        if i + 2 + len > limit {
            return Ok(End::Invalid);
        }
        if !m.has(0, 2 + len) {
            return Ok(End::Cut);
        }
        let end = 2 + len;

        match kind {
            1 => {
                if !verbose {
                    nd.print(" padN");
                } else {
                    nd_print!(nd, "\n\tPad {}", len + 2);
                }
            }
            2 => {
                if !verbose {
                    nd.print(" ack-req");
                } else {
                    nd.print("\n\tAcknowledgment Request ");
                    if len < 6 {
                        return Ok(End::Invalid);
                    }
                    let nonce = m.be_u16(4)?;
                    let interval = m.be_u16(6)?;
                    nd_print!(nd, "{:04x} {}", nonce, format_interval(interval));
                }
            }
            3 => {
                if !verbose {
                    nd.print(" ack");
                } else {
                    nd.print("\n\tAcknowledgment ");
                    if len < 2 {
                        return Ok(End::Invalid);
                    }
                    let nonce = m.be_u16(2)?;
                    nd_print!(nd, "{:04x}", nonce);
                }
            }
            4 => {
                if !verbose {
                    nd.print(" hello");
                } else {
                    nd.print("\n\tHello ");
                    if len < 6 {
                        return Ok(End::Invalid);
                    }
                    let unicast = m.be_u16(2)? & 0x8000;
                    let seqno = m.be_u16(4)?;
                    let interval = m.be_u16(6)?;
                    if unicast != 0 {
                        nd.print("(Unicast) ");
                    }
                    nd_print!(nd, "seqno {} ", seqno);
                    if interval != 0 {
                        nd_print!(nd, "interval {}", format_interval(interval));
                    } else {
                        nd.print("unscheduled");
                    }
                    if len > 6 {
                        subtlvs(nd, &m, 8, end, kind)?;
                    }
                }
            }
            5 => {
                if !verbose {
                    nd.print(" ihu");
                } else {
                    nd.print("\n\tIHU ");
                    if len < 6 {
                        return Ok(End::Invalid);
                    }
                    let rxcost = m.be_u16(4)?;
                    let interval = m.be_u16(6)?;
                    let ae = m.u8(2)?;
                    match network_prefix(ae, None, 0, &m, 8, None, len - 6)? {
                        None => nd.print_trunc(),
                        Some((rc, address)) => {
                            let text = if ae == 0 { String::from("any") } else { format_address(nd, &address) };
                            nd_print!(nd, "{} rxcost {} interval {}", text, rxcost, format_interval(interval));
                            if rc < len - 6 {
                                subtlvs(nd, &m, 8 + rc, end, kind)?;
                            }
                        }
                    }
                }
            }
            6 => {
                if !verbose {
                    nd.print(" router-id");
                } else {
                    nd.print("\n\tRouter Id");
                    if len < 10 {
                        return Ok(End::Invalid);
                    }
                    let id = format_id(&m, 4)?;
                    nd_print!(nd, " {}", id);
                }
            }
            7 => {
                if !verbose {
                    nd.print(" nh");
                } else {
                    nd.print("\n\tNext Hop");
                    if len < 2 {
                        return Ok(End::Invalid);
                    }
                    let ae = m.u8(2)?;
                    let nh = match network_prefix(ae, None, 0, &m, 4, None, len - 2)? {
                        None => return Ok(End::Invalid),
                        Some((_, a)) => a,
                    };
                    let text = if ae == 0 { String::from("invalid AE 0") } else { format_address(nd, &nh) };
                    nd_print!(nd, " {}", text);
                }
            }
            8 => {
                if !verbose {
                    nd.print(" update");
                    if len < 10 {
                        return Ok(End::Invalid);
                    }
                    let words = flag_words(m.u8(3)?);
                    nd.print(&words);
                } else {
                    nd.print("\n\tUpdate");
                    if len < 10 {
                        return Ok(End::Invalid);
                    }
                    let ae = m.u8(2)?;
                    let plen = m.u8(4)?.wrapping_add(if ae == 1 { 96 } else { 0 });
                    let dp = if ae == 1 { &v4_prefix } else { &v6_prefix };
                    let found = network_prefix(ae, Some(m.u8(4)?), m.u8(5)?, &m, 12, Some(dp), len - 10)?;
                    let (rc, prefix) = match found {
                        None => return Ok(End::Invalid),
                        Some(x) => x,
                    };
                    let interval = m.be_u16(6)?;
                    let seqno = m.be_u16(8)?;
                    let metric = m.be_u16(10)?;
                    let flags = m.u8(3)?;
                    let words = flag_words(flags);
                    let text = if ae == 0 { String::from("any") } else { format_prefix(nd, &prefix, plen) };
                    nd_print!(
                        nd,
                        "{} {} metric {} seqno {} interval {}",
                        words,
                        text,
                        metric,
                        seqno,
                        format_interval_update(interval)
                    );
                    if flags & 0x80 != 0 {
                        if ae == 1 {
                            v4_prefix = prefix;
                        } else {
                            v6_prefix = prefix;
                        }
                    }
                    if rc < len - 10 {
                        subtlvs(nd, &m, 12 + rc, end, kind)?;
                    }
                }
            }
            9 => {
                if !verbose {
                    nd.print(" route-request");
                } else {
                    nd.print("\n\tRoute Request ");
                    if len < 2 {
                        return Ok(End::Invalid);
                    }
                    let ae = m.u8(2)?;
                    let plen = m.u8(3)?.wrapping_add(if ae == 1 { 96 } else { 0 });
                    let prefix = match network_prefix(ae, Some(m.u8(3)?), 0, &m, 4, None, len - 2)? {
                        None => return Ok(End::Invalid),
                        Some((_, a)) => a,
                    };
                    let text = if ae == 0 { String::from("any") } else { format_prefix(nd, &prefix, plen) };
                    nd_print!(nd, "for {}", text);
                }
            }
            10 => {
                if !verbose {
                    nd.print(" seqno-request");
                } else {
                    nd.print("\n\tSeqno Request ");
                    if len < 14 {
                        return Ok(End::Invalid);
                    }
                    let ae = m.u8(2)?;
                    let seqno = m.be_u16(4)?;
                    let prefix = match network_prefix(ae, Some(m.u8(3)?), 0, &m, 16, None, len - 14)? {
                        None => return Ok(End::Invalid),
                        Some((_, a)) => a,
                    };
                    let plen = m.u8(3)?.wrapping_add(if ae == 1 { 96 } else { 0 });
                    let hops = m.u8(6)?;
                    let text = if ae == 0 { String::from("invalid AE 0") } else { format_prefix(nd, &prefix, plen) };
                    let id = format_id(&m, 8)?;
                    nd_print!(nd, "({} hops) for {} seqno {} id {}", hops, text, seqno, id);
                }
            }
            11 => {
                if !verbose {
                    nd.print(" tspc");
                } else {
                    nd.print("\n\tTS/PC ");
                    if len < 6 {
                        return Ok(End::Invalid);
                    }
                    let timestamp = m.be_u32(4)?;
                    let counter = m.be_u16(2)?;
                    nd_print!(nd, "timestamp {} packetcounter {}", timestamp, counter);
                }
            }
            12 => {
                if !verbose {
                    nd.print(" hmac");
                } else {
                    nd.print("\n\tHMAC ");
                    if len < 18 {
                        return Ok(End::Invalid);
                    }
                    let key = m.be_u16(2)?;
                    nd_print!(nd, "key-id {} digest-{} ", key, len - 2);
                    for j in 0..len - 2 {
                        let byte = m.u8(j + 4)?;
                        nd_print!(nd, "{:02X}", byte);
                    }
                }
            }
            13 => {
                if !verbose {
                    nd.print(" ss-update");
                } else {
                    let mut parsed = 10usize;
                    nd.print("\n\tSS-Update");
                    if len < 10 {
                        return Ok(End::Invalid);
                    }
                    let ae = m.u8(2)?;
                    let src_plen = m.u8(3)?;
                    let plen = m.u8(4)?;
                    let omitted = m.u8(5)?;
                    let interval = m.be_u16(6)?;
                    let seqno = m.be_u16(8)?;
                    let metric = m.be_u16(10)?;
                    let dp = if ae == 1 { &v4_prefix } else { &v6_prefix };
                    let found =
                        network_prefix(ae, Some(plen), omitted, &m, 2 + parsed, Some(dp), len - parsed)?;
                    let (rc, prefix) = match found {
                        None => return Ok(End::Invalid),
                        Some(x) => x,
                    };
                    let extra = if ae == 1 { 96 } else { 0 };
                    let plen = plen.wrapping_add(extra);
                    parsed += rc;
                    let found = network_prefix(ae, Some(src_plen), 0, &m, 2 + parsed, None, len - parsed)?;
                    let (rc, src_prefix) = match found {
                        None => return Ok(End::Invalid),
                        Some(x) => x,
                    };
                    let src_plen = src_plen.wrapping_add(extra);
                    parsed += rc;

                    let text = format_prefix(nd, &prefix, plen);
                    nd_print!(nd, " {} from", text);
                    let text = format_prefix(nd, &src_prefix, src_plen);
                    nd_print!(
                        nd,
                        " {} metric {} seqno {} interval {}",
                        text,
                        metric,
                        seqno,
                        format_interval_update(interval)
                    );
                    if parsed < len {
                        subtlvs(nd, &m, 2 + parsed, end, kind)?;
                    }
                }
            }
            14 => {
                if !verbose {
                    nd.print(" ss-request");
                } else {
                    let mut parsed = 3usize;
                    nd.print("\n\tSS-Request ");
                    if len < 3 {
                        return Ok(End::Invalid);
                    }
                    let ae = m.u8(2)?;
                    let plen = m.u8(3)?;
                    let src_plen = m.u8(4)?;
                    let found = network_prefix(ae, Some(plen), 0, &m, 2 + parsed, None, len - parsed)?;
                    let (rc, prefix) = match found {
                        None => return Ok(End::Invalid),
                        Some(x) => x,
                    };
                    let extra = if ae == 1 { 96 } else { 0 };
                    let plen = plen.wrapping_add(extra);
                    parsed += rc;
                    let found = network_prefix(ae, Some(src_plen), 0, &m, 2 + parsed, None, len - parsed)?;
                    let src_prefix = match found {
                        None => return Ok(End::Invalid),
                        Some((_, a)) => a,
                    };
                    let src_plen = src_plen.wrapping_add(extra);
                    if ae == 0 {
                        nd.print("for any");
                    } else {
                        let text = format_prefix(nd, &prefix, plen);
                        nd_print!(nd, "for ({}, ", text);
                        let text = format_prefix(nd, &src_prefix, src_plen);
                        nd_print!(nd, "{})", text);
                    }
                }
            }
            15 => {
                if !verbose {
                    nd.print(" ss-mh-request");
                } else {
                    let mut parsed = 14usize;
                    nd.print("\n\tSS-MH-Request ");
                    if len < 14 {
                        return Ok(End::Invalid);
                    }
                    let ae = m.u8(2)?;
                    let plen = m.u8(3)?;
                    let seqno = m.be_u16(4)?;
                    let hops = m.u8(6)?;
                    let src_plen = m.u8(7)?;
                    let found = network_prefix(ae, Some(plen), 0, &m, 2 + parsed, None, len - parsed)?;
                    let (rc, prefix) = match found {
                        None => return Ok(End::Invalid),
                        Some(x) => x,
                    };
                    let extra = if ae == 1 { 96 } else { 0 };
                    let plen = plen.wrapping_add(extra);
                    parsed += rc;
                    let found = network_prefix(ae, Some(src_plen), 0, &m, 2 + parsed, None, len - parsed)?;
                    let src_prefix = match found {
                        None => return Ok(End::Invalid),
                        Some((_, a)) => a,
                    };
                    let src_plen = src_plen.wrapping_add(extra);
                    let text = format_prefix(nd, &prefix, plen);
                    nd_print!(nd, "({} hops) for ({}, ", hops, text);
                    let text = format_prefix(nd, &src_prefix, src_plen);
                    let id = format_id(&m, 8)?;
                    nd_print!(nd, "{}) seqno {} id {}", text, seqno, id);
                }
            }
            16 => {
                if !verbose {
                    nd.print(" mac");
                } else {
                    nd.print("\n\tMAC ");
                    nd_print!(nd, "len {}", len);
                }
            }
            17 => {
                if !verbose {
                    nd.print(" pc");
                } else {
                    nd.print("\n\tPC");
                    if len < 4 {
                        return Ok(End::Invalid);
                    }
                    let value = m.be_u32(2)?;
                    nd_print!(nd, " value {}", value);
                    nd_print!(nd, " index len {}", len - 4);
                }
            }
            18 => {
                if !verbose {
                    nd.print(" challenge_request");
                } else {
                    nd.print("\n\tChallenge Request");
                    if len > 192 {
                        return Ok(End::Invalid);
                    }
                    nd_print!(nd, " len {}", len);
                }
            }
            19 => {
                if !verbose {
                    nd.print(" challenge_reply");
                } else {
                    nd.print("\n\tChallenge Reply");
                    if len > 192 {
                        return Ok(End::Invalid);
                    }
                    nd_print!(nd, " len {}", len);
                }
            }
            _ => {
                if !verbose {
                    nd.print(" unknown");
                } else {
                    nd_print!(nd, "\n\tUnknown message type {}", kind);
                }
            }
        }
        i += len + 2;
    }

    Ok(End::Done)
}
