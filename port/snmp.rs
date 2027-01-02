// The unit snmp: upstream/print-snmp.c of tcpdump 4.99.7 written again in Rust, as built without libsmi and run with -n
// (object identifiers print as numbers). Offsets are counted from the first byte the unit is given.
//
// Two kinds of truncation, as in C: a single byte read past the capture ends the whole packet (Err(Trunc)); a block
// that is not captured whole prints the truncation mark and ends the current element only (None), so the callers'
// closing braces still print.

use alloc::{format, string::String};
use core::fmt::Write;
use nd::{nd_print, Nd, Packet, R};

// the names of the tags, per class
const UNIVERSAL_IDS: [&str; 18] = [
    "U-0", "Boolean", "Integer", "Bitstring", "String", "Null", "ObjID", "ObjectDes", "U-8", "U-9", "U-10", "U-11",
    "U-12", "U-13", "U-14", "U-15", "Sequence", "Set",
];
const APPLICATION_IDS: [&str; 7] = ["IpAddress", "Counter", "Gauge", "TimeTicks", "Opaque", "C-5", "Counter64"];
const CONTEXT_IDS: [&str; 9] = [
    "GetRequest", "GetNextRequest", "GetResponse", "SetRequest", "Trap", "GetBulk", "Inform", "V2Trap", "Report",
];
const PRIVATE_IDS: [&str; 1] = ["P-0"];
const EXCEPTIONS: [&str; 3] = ["noSuchObject", "noSuchInstance", "endOfMibView"];

const ERROR_STATUS: [&str; 19] = [
    "noError", "tooBig", "noSuchName", "badValue", "readOnly", "genErr", "noAccess", "wrongType", "wrongLength",
    "wrongEncoding", "wrongValue", "noCreation", "inconsistentValue", "resourceUnavailable", "commitFailed",
    "undoFailed", "authorizationError", "notWritable", "inconsistentName",
];

const GENERIC_TRAP: [&str; 7] = [
    "coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss", "enterpriseSpecific",
];
const GT_ENTERPRISE: i32 = 6;

// the classes
const UNIVERSAL: u8 = 0;
const APPLICATION: u8 = 1;
const CONTEXT: u8 = 2;

// the PDUs
const GETREQ: u8 = 0;
const GETNEXTREQ: u8 = 1;
const SETREQ: u8 = 3;
const TRAP: u8 = 4;
const GETBULKREQ: u8 = 5;
const INFORMREQ: u8 = 6;
const V2TRAP: u8 = 7;
const REPORT: u8 = 8;

// the versions, as the packet gives them
const VERSION_1: i32 = 0;
const VERSION_2C: i32 = 1;
const VERSION_3: i32 = 3;

// What an element holds (C's BE_ types). Blocks are found by the element's `at` and `asnlen`.
enum Value {
    Any,
    Null,
    Octet,
    Oid,
    Int(i32),
    Uns(u32),
    Uns64(u64),
    Str,
    Seq,
    InetAddr,
    Pdu,
    Exception,
}

// A decoded element: its content is `asnlen` bytes at `at`, captured whole.
struct Be {
    asnlen: u32,
    at: usize,
    id: u8,
    value: Value,
    // header and content, in bytes
    count: u32,
}

// Where the next element starts, and how many bytes the enclosing one still holds.
struct Cursor {
    at: usize,
    length: u32,
}

impl Cursor {
    fn inside(elem: &Be) -> Cursor {
        Cursor { at: elem.at, length: elem.asnlen }
    }
}

// asn1_parse(): the element at the cursor, which is left where it was; None where C returns -1.
fn parse(nd: &mut Nd, p: &Packet<'_>, cur: &Cursor) -> R<Option<Be>> {
    let mut at = cur.at;
    let mut len = cur.length;
    if len < 1 {
        nd.print("[nothing to parse]");
        return Ok(None);
    }
    let tag = p.u8(at)?;
    let mut id = tag & 0x1f;
    let constructed = tag & 0x20 != 0;
    let class = tag >> 6;
    at += 1;
    len -= 1;
    if id == 0x1f {
        // the extended tag, kept in eight bits as C keeps it
        id = 0;
        loop {
            let b = p.u8(at)?;
            if len < 1 {
                nd.print("[Xtagfield?]");
                return Ok(None);
            }
            id = (id << 7) | (b & 0x7f);
            len -= 1;
            at += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    if len < 1 {
        nd.print("[no asnlen]");
        return Ok(None);
    }
    let first = p.u8(at)?;
    let mut asnlen = u32::from(first);
    at += 1;
    len -= 1;
    if first & 0x80 != 0 {
        let noct = u32::from(first & 0x7f);
        if len < noct {
            nd_print!(nd, "[asnlen? {}<{}]", len as i32, noct);
            return Ok(None);
        }
        if !p.has(at, noct as usize) {
            nd.print_trunc();
            return Ok(None);
        }
        asnlen = 0;
        for &b in p.slice(at, noct as usize)? {
            asnlen = (asnlen << 8) | u32::from(b);
        }
        at += noct as usize;
        len -= noct;
    }
    if len < asnlen {
        nd_print!(nd, "[len{}<asnlen{}]", len as i32, asnlen);
        return Ok(None);
    }
    let ids: &[&str] = match class {
        UNIVERSAL => &UNIVERSAL_IDS,
        APPLICATION => &APPLICATION_IDS,
        CONTEXT => &CONTEXT_IDS,
        _ => &PRIVATE_IDS,
    };
    // (the name of every class is "x": C's macro does not replace its parameter inside a string)
    let name = match ids.get(usize::from(id)) {
        Some(name) => *name,
        None => {
            nd_print!(nd, "[id?{}/x/{}]", if constructed { 'C' } else { 'P' }, id);
            return Ok(None);
        }
    };
    if !p.has(at, asnlen as usize) {
        nd.print_trunc();
        return Ok(None);
    }
    let content = p.slice(at, asnlen as usize)?;

    let value = match (constructed, class, id) {
        (false, UNIVERSAL, 2) => {
            let sign = match content.first() {
                None => {
                    nd.print("[asnlen=0]");
                    return Ok(None);
                }
                Some(b) if b & 0x80 != 0 => u32::MAX,
                Some(_) => 0,
            };
            Value::Int(content.iter().fold(sign, |v, &b| (v << 8) | u32::from(b)) as i32)
        }
        (false, UNIVERSAL, 4) => Value::Str,
        (false, UNIVERSAL, 5) => Value::Null,
        (false, UNIVERSAL, 6) => Value::Oid,
        (false, UNIVERSAL, _) => {
            nd_print!(nd, "[P/U/{}]", name);
            Value::Octet
        }
        (false, APPLICATION, 0) => Value::InetAddr,
        (false, APPLICATION, 1..=3) => Value::Uns(content.iter().fold(0, |v, &b| (v << 8) | u32::from(b))),
        (false, APPLICATION, 6) => Value::Uns64(content.iter().fold(0, |v, &b| (v << 8) | u64::from(b))),
        (false, APPLICATION, _) => {
            nd_print!(nd, "[P/A/{}]", name);
            Value::Octet
        }
        (false, CONTEXT, 0..=2) => Value::Exception,
        (false, CONTEXT, _) => Value::Any,
        (false, _, _) => {
            nd_print!(nd, "[P/x/{}]", name);
            Value::Octet
        }
        (true, UNIVERSAL, 16) => Value::Seq,
        (true, UNIVERSAL, _) => {
            nd_print!(nd, "C/U/{}", name);
            Value::Octet
        }
        (true, CONTEXT, _) => Value::Pdu,
        (true, _, _) => {
            nd_print!(nd, "C/x/{}", name);
            Value::Octet
        }
    };
    let count = (at - cur.at) as u32 + asnlen;
    Ok(Some(Be { asnlen, at, id, value, count }))
}

// The same, the cursor moved past the element.
fn next(nd: &mut Nd, p: &Packet<'_>, cur: &mut Cursor) -> R<Option<Be>> {
    let elem = parse(nd, p, cur)?;
    if let Some(e) = &elem {
        cur.at += e.count as usize;
        cur.length -= e.count;
    }
    Ok(elem)
}

// An element of another type than the one expected: C says so, prints it, and gives up.
fn wrong(nd: &mut Nd, p: &Packet<'_>, elem: &Be, what: &str) -> R<()> {
    nd.print(what);
    print_elem(nd, p, elem)
}

fn next_int(nd: &mut Nd, p: &Packet<'_>, cur: &mut Cursor, what: &str) -> R<Option<i32>> {
    let Some(elem) = next(nd, p, cur)? else { return Ok(None) };
    if let Value::Int(v) = elem.value {
        return Ok(Some(v));
    }
    wrong(nd, p, &elem, what)?;
    Ok(None)
}

fn next_str(nd: &mut Nd, p: &Packet<'_>, cur: &mut Cursor, what: &str) -> R<Option<Be>> {
    let Some(elem) = next(nd, p, cur)? else { return Ok(None) };
    if let Value::Str = elem.value {
        return Ok(Some(elem));
    }
    wrong(nd, p, &elem, what)?;
    Ok(None)
}

fn next_seq(nd: &mut Nd, p: &Packet<'_>, cur: &mut Cursor, what: &str) -> R<Option<Be>> {
    let Some(elem) = next(nd, p, cur)? else { return Ok(None) };
    if let Value::Seq = elem.value {
        return Ok(Some(elem));
    }
    wrong(nd, p, &elem, what)?;
    Ok(None)
}

// asn1_print_octets()
fn print_octets(nd: &mut Nd, p: &Packet<'_>, elem: &Be) -> R<()> {
    let mut text = String::new();
    for b in p.slice(elem.at, elem.asnlen as usize)? {
        let _ = write!(text, "_{:02x}", b);
    }
    nd.print(&text);
    Ok(())
}

// asn1_print_string(): quoted when every byte is printable, in hexadecimal otherwise
fn print_string(nd: &mut Nd, p: &Packet<'_>, elem: &Be) -> R<()> {
    let bytes = p.slice(elem.at, elem.asnlen as usize)?;
    if bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        nd.print("\"");
        nd.print_bytes(bytes);
        nd.print("\"");
    } else {
        let mut text = String::new();
        for (i, b) in bytes.iter().enumerate() {
            let _ = write!(text, "{}{:02x}", if i == 0 { "" } else { "_" }, b);
        }
        nd.print(&text);
    }
    Ok(())
}

// asn1_print(): its content is captured whole (parse), so it never fails here
fn print_elem(nd: &mut Nd, p: &Packet<'_>, elem: &Be) -> R<()> {
    match elem.value {
        Value::Any => nd.print("[BE_ANY!?]"),
        Value::Null => {}
        Value::Octet => print_octets(nd, p, elem)?,
        Value::Oid => {
            let mut text = String::new();
            let mut first = true;
            let mut o: u32 = 0;
            for &b in p.slice(elem.at, elem.asnlen as usize)? {
                o = (o << 7) | u32::from(b & 0x7f);
                if b & 0x80 != 0 {
                    continue;
                }
                if first {
                    // the first number holds two: 40 times the first, plus the second
                    first = false;
                    let s = (o / 40).min(2);
                    let _ = write!(text, ".{}", s);
                    o -= s * 40;
                }
                let _ = write!(text, ".{}", o);
                o = 0;
            }
            nd.print(&text);
        }
        Value::Int(v) => nd_print!(nd, "{}", v),
        Value::Uns(v) => nd_print!(nd, "{}", v),
        Value::Uns64(v) => nd_print!(nd, "{}", v),
        Value::Str => print_string(nd, p, elem)?,
        Value::Seq => nd_print!(nd, "Seq({})", elem.asnlen),
        Value::InetAddr => {
            if elem.asnlen != 4 {
                nd.print("[inetaddr len!=4]");
            }
            let mut text = String::new();
            for (i, b) in p.slice(elem.at, elem.asnlen as usize)?.iter().enumerate() {
                let _ = write!(text, "{}{}", if i == 0 { "" } else { "." }, b);
            }
            nd.print(&text);
        }
        Value::Exception => nd_print!(nd, "[{}]", EXCEPTIONS[usize::from(elem.id)]),
        Value::Pdu => nd_print!(nd, "{}({})", CONTEXT_IDS[usize::from(elem.id)], elem.asnlen),
    }
    Ok(())
}

// A value's name in a table, if it has one.
fn named<'t>(table: &[&'t str], value: i32) -> Option<&'t str> {
    usize::try_from(value).ok().and_then(|i| table.get(i).copied())
}

fn error_status_name(value: i32) -> String {
    match named(&ERROR_STATUS, value) {
        Some(name) => String::from(name),
        None => format!("err={}", value as u32),
    }
}

// varbind_print()
fn varbinds(nd: &mut Nd, p: &Packet<'_>, pduid: u8, mut cur: Cursor) -> R<()> {
    let Some(list) = next_seq(nd, p, &mut cur, "[!SEQ of varbind]")? else { return Ok(()) };
    if cur.length > 0 {
        nd_print!(nd, "[{} extra after SEQ of varbind]", cur.length as i32);
    }
    let asks = pduid == GETREQ || pduid == GETNEXTREQ || pduid == GETBULKREQ;
    let mut list = Cursor::inside(&list);
    while list.length > 0 {
        nd.print(" ");
        let Some(bind) = next_seq(nd, p, &mut list, "[!varbind]")? else { return Ok(()) };
        let mut bind = Cursor::inside(&bind);

        let Some(name) = next(nd, p, &mut bind)? else { return Ok(()) };
        let Value::Oid = name.value else { return wrong(nd, p, &name, "[objName!=OID]") };
        print_elem(nd, p, &name)?;
        if !asks {
            nd.print("=");
        }

        let Some(value) = next(nd, p, &mut bind)? else { return Ok(()) };
        if let Value::Null = value.value {
            continue;
        }
        if asks {
            nd.print("[objVal!=NULL]");
        }
        print_elem(nd, p, &value)?;
    }
    Ok(())
}

// snmppdu_print(): every PDU but the Trap of SNMPv1
fn snmp_pdu(nd: &mut Nd, p: &Packet<'_>, pduid: u8, mut cur: Cursor) -> R<()> {
    let Some(request) = next_int(nd, p, &mut cur, "[reqId!=INT]")? else { return Ok(()) };
    if nd.vflag() != 0 {
        nd_print!(nd, "R={} ", request);
    }

    // the PDUs whose errorStatus and errorIndex are to be 0
    let no_error = matches!(pduid, GETREQ | GETNEXTREQ | SETREQ | INFORMREQ | V2TRAP | REPORT);

    let Some(status) = next_int(nd, p, &mut cur, "[errorStatus!=INT]")? else { return Ok(()) };
    let mut in_error = false;
    if no_error && status != 0 {
        nd_print!(nd, "[errorStatus({})!=0]", error_status_name(status));
    } else if pduid == GETBULKREQ {
        nd_print!(nd, " N={}", status);
    } else if status != 0 {
        nd_print!(nd, " {}", error_status_name(status));
        in_error = true;
    }

    let Some(index) = next_int(nd, p, &mut cur, "[errorIndex!=INT]")? else { return Ok(()) };
    if no_error && index != 0 {
        nd_print!(nd, "[errorIndex({})!=0]", index);
    } else if pduid == GETBULKREQ {
        nd_print!(nd, " M={}", index);
    } else if index != 0 {
        if in_error {
            nd_print!(nd, "@{}", index);
        } else {
            nd_print!(nd, "[errorIndex({}) w/o errorStatus]", index);
        }
    } else if in_error {
        nd.print("[errorIndex==0]");
    }

    varbinds(nd, p, pduid, cur)
}

// trappdu_print()
fn trap_pdu(nd: &mut Nd, p: &Packet<'_>, mut cur: Cursor) -> R<()> {
    nd.print(" ");
    let Some(enterprise) = next(nd, p, &mut cur)? else { return Ok(()) };
    let Value::Oid = enterprise.value else { return wrong(nd, p, &enterprise, "[enterprise!=OID]") };
    print_elem(nd, p, &enterprise)?;

    nd.print(" ");
    let Some(agent) = next(nd, p, &mut cur)? else { return Ok(()) };
    let Value::InetAddr = agent.value else { return wrong(nd, p, &agent, "[agent-addr!=INETADDR]") };
    print_elem(nd, p, &agent)?;

    let Some(generic) = next_int(nd, p, &mut cur, "[generic-trap!=INT]")? else { return Ok(()) };
    match named(&GENERIC_TRAP, generic) {
        Some(name) => nd_print!(nd, " {}", name),
        None => nd_print!(nd, " gt={}", generic),
    }

    let Some(specific) = next_int(nd, p, &mut cur, "[specific-trap!=INT]")? else { return Ok(()) };
    if generic == GT_ENTERPRISE {
        nd_print!(nd, " s={}", specific);
    } else if specific != 0 {
        nd_print!(nd, "[specific-trap({})!=0]", specific);
    }

    nd.print(" ");
    let Some(stamp) = next(nd, p, &mut cur)? else { return Ok(()) };
    let Value::Uns(_) = stamp.value else { return wrong(nd, p, &stamp, "[time-stamp!=TIMETICKS]") };
    print_elem(nd, p, &stamp)?;

    varbinds(nd, p, TRAP, cur)
}

// pdu_print()
fn pdu(nd: &mut Nd, p: &Packet<'_>, mut cur: Cursor, version: i32) -> R<()> {
    let Some(pdu) = next(nd, p, &mut cur)? else { return Ok(()) };
    let Value::Pdu = pdu.value else {
        nd.print("[no PDU]");
        return Ok(());
    };
    if cur.length > 0 {
        nd_print!(nd, "[{} extra after PDU]", cur.length as i32);
    }
    if nd.vflag() != 0 {
        nd.print("{ ");
    }
    print_elem(nd, p, &pdu)?;
    nd.print(" ");

    if version == VERSION_1 && matches!(pdu.id, GETBULKREQ | INFORMREQ | V2TRAP | REPORT) {
        nd.print("[v2 PDU in v1 message]");
        return Ok(());
    }
    if version == VERSION_2C && pdu.id == TRAP {
        nd.print("[v1 PDU in v2 message]");
        return Ok(());
    }

    if pdu.id == TRAP {
        trap_pdu(nd, p, Cursor::inside(&pdu))?;
    } else {
        snmp_pdu(nd, p, pdu.id, Cursor::inside(&pdu))?;
    }
    if nd.vflag() != 0 {
        nd.print(" } ");
    }
    Ok(())
}

// scopedpdu_print()
fn scoped_pdu(nd: &mut Nd, p: &Packet<'_>, mut cur: Cursor) -> R<()> {
    let Some(scoped) = next_seq(nd, p, &mut cur, "[!scoped PDU]")? else { return Ok(()) };
    let mut cur = Cursor::inside(&scoped);

    let Some(engine) = next_str(nd, p, &mut cur, "[contextEngineID!=STR]")? else { return Ok(()) };
    nd.print("E=");
    print_octets(nd, p, &engine)?;
    nd.print(" ");

    let Some(name) = next_str(nd, p, &mut cur, "[contextName!=STR]")? else { return Ok(()) };
    nd.print("C=");
    print_string(nd, p, &name)?;
    nd.print(" ");

    pdu(nd, p, cur, VERSION_3)
}

// community_print(): SNMPv1 and SNMPv2c
fn community(nd: &mut Nd, p: &Packet<'_>, mut cur: Cursor, version: i32) -> R<()> {
    let Some(name) = next_str(nd, p, &mut cur, "[comm!=STR]")? else { return Ok(()) };
    if p.slice(name.at, name.asnlen as usize)? != b"public" {
        nd.print("C=");
        print_string(nd, p, &name)?;
        nd.print(" ");
    }
    pdu(nd, p, cur, version)
}

// usm_print(): the security parameters of SNMPv3
fn usm(nd: &mut Nd, p: &Packet<'_>, mut cur: Cursor) -> R<()> {
    let Some(seq) = next_seq(nd, p, &mut cur, "[!usm]")? else { return Ok(()) };
    let mut cur = Cursor::inside(&seq);

    let Some(_) = next_str(nd, p, &mut cur, "[msgAuthoritativeEngineID!=STR]")? else { return Ok(()) };

    let Some(boots) = next_int(nd, p, &mut cur, "[msgAuthoritativeEngineBoots!=INT]")? else { return Ok(()) };
    if nd.vflag() != 0 {
        nd_print!(nd, "B={} ", boots);
    }
    let Some(time) = next_int(nd, p, &mut cur, "[msgAuthoritativeEngineTime!=INT]")? else { return Ok(()) };
    if nd.vflag() != 0 {
        nd_print!(nd, "T={} ", time);
    }

    let Some(user) = next_str(nd, p, &mut cur, "[msgUserName!=STR]")? else { return Ok(()) };
    nd.print("U=");
    print_string(nd, p, &user)?;
    nd.print(" ");

    let Some(_) = next_str(nd, p, &mut cur, "[msgAuthenticationParameters!=STR]")? else { return Ok(()) };
    let Some(privacy) = next_str(nd, p, &mut cur, "[msgPrivacyParameters!=STR]")? else { return Ok(()) };
    // (C takes the last element's size away from what follows it, a second time)
    if privacy.count < cur.length {
        nd_print!(nd, "[{} extra after usm SEQ]", (cur.length - privacy.count) as i32);
    }
    Ok(())
}

// v3msg_print()
fn v3_message(nd: &mut Nd, p: &Packet<'_>, outer: Cursor) -> R<()> {
    let Some(seq) = parse(nd, p, &outer)? else { return Ok(()) };
    let Value::Seq = seq.value else { return wrong(nd, p, &seq, "[!message]") };
    let mut cur = Cursor::inside(&seq);
    if nd.vflag() != 0 {
        nd.print("{ ");
    }

    let Some(_) = next_int(nd, p, &mut cur, "[msgID!=INT]")? else { return Ok(()) };
    let Some(_) = next_int(nd, p, &mut cur, "[msgMaxSize!=INT]")? else { return Ok(()) };

    let Some(field) = next_str(nd, p, &mut cur, "[msgFlags!=STR]")? else { return Ok(()) };
    if field.asnlen != 1 {
        nd_print!(nd, "[msgFlags size {}]", field.asnlen as i32);
        return Ok(());
    }
    let flags = p.u8(field.at)?;
    if !matches!(flags, 0 | 1 | 3 | 4 | 5 | 7) {
        nd_print!(nd, "[msgFlags=0x{:02X}]", flags);
        return Ok(());
    }
    nd_print!(
        nd,
        "F={}{}{} ",
        if flags & 1 != 0 { "a" } else { "" },
        if flags & 2 != 0 { "p" } else { "" },
        if flags & 4 != 0 { "\x72" } else { "" }
    );

    let before = cur.at;
    let Some(security) = next_int(nd, p, &mut cur, "[msgSecurityModel!=INT]")? else { return Ok(()) };
    // (as in usm: the last element's size is taken away a second time)
    let count = (cur.at - before) as u32;
    if count < cur.length {
        nd_print!(nd, "[{} extra after message SEQ]", (cur.length - count) as i32);
    }
    if nd.vflag() != 0 {
        nd.print("} ");
    }
    if security != 3 {
        nd_print!(nd, "[security model {}]", security);
        return Ok(());
    }
    if nd.vflag() != 0 {
        nd.print("{ USM ");
    }

    // C goes on right after the security number, whatever the message's sequence still holds, up to the outer length
    let used = (cur.at - outer.at) as u32;
    let mut cur = Cursor { at: cur.at, length: outer.length - used };
    let Some(parameters) = next_str(nd, p, &mut cur, "[msgSecurityParameters!=STR]")? else { return Ok(()) };
    usm(nd, p, Cursor::inside(&parameters))?;
    if nd.vflag() != 0 {
        nd.print("} ");
        nd.print("{ ScopedPDU ");
    }
    scoped_pdu(nd, p, cur)?;
    if nd.vflag() != 0 {
        nd.print("} ");
    }
    Ok(())
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd.print(" ");
    let mut cur = Cursor { at: 0, length };
    let Some(seq) = next_seq(nd, p, &mut cur, "[!init SEQ]")? else { return Ok(()) };
    if cur.length > 0 {
        nd_print!(nd, "[{} extra after iSEQ]", cur.length as i32);
    }
    let mut cur = Cursor::inside(&seq);

    let Some(version) = next_int(nd, p, &mut cur, "[version!=INT]")? else { return Ok(()) };
    let name = match version {
        VERSION_1 => "SNMPv1",
        VERSION_2C => "SNMPv2c",
        VERSION_3 => "SNMPv3",
        _ => {
            nd_print!(nd, "SNMP [version = {}]", version);
            return Ok(());
        }
    };
    if nd.vflag() != 0 {
        nd_print!(nd, "{{ {} ", name);
    }
    if version == VERSION_3 {
        v3_message(nd, p, cur)?;
    } else {
        community(nd, p, cur, version)?;
    }
    if nd.vflag() != 0 {
        nd.print("} ");
    }
    Ok(())
}
