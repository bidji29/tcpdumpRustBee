// The unit wb: upstream/print-wb.c of tcpdump 4.99.7 (the White Board printer), in Rust.

use nd::{nd_print, tok, Nd, Packet, R};

// Sizes of the C structures.
const HDR: usize = 12; // pkt_hdr
const ID: usize = 28; // pkt_id
const ID_OFF: usize = 8; // id_off
const RREQ: usize = 20; // pkt_rreq
const RREP: usize = 20; // pkt_rrep
const DOP: usize = 16; // pkt_dop
const PREQ: usize = 16; // pkt_preq
const PREP: usize = 4; // pkt_prep
const PGSTATE: usize = 16; // pgstate
const DOPHDR: usize = 8; // dophdr

const DT_SKIP: u8 = 14;
const DT_HOLE: u8 = 15;

const DOP_STR: [(u32, &str); 14] = [
    (2, "RECT"),
    (3, "LINE"),
    (4, "ML"),
    (5, "DEL"),
    (6, "XFORM"),
    (7, "ELL"),
    (8, "CHAR"),
    (9, "STR"),
    (10, "NOP"),
    (11, "PSCODE"),
    (12, "PSCOMP"),
    (13, "REF"),
    (14, "SKIP"),
    (15, "HOLE"),
];

// Each function below answers false where the C one returns -1.

fn wb_id(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<bool> {
    nd.print(" wb-id:");
    let len = len as usize;
    if len < ID {
        return Ok(false);
    }
    let mut len = len - ID;

    let slot = p.be_u32(12)?;
    let page_sid = p.ipv4(16)?;
    let page_uid = p.be_u32(20)?;
    let mslot = p.be_u32(0)?;
    let mpage_sid = p.ipv4(4)?;
    let mpage_uid = p.be_u32(8)?;
    let page_sid = nd.ipaddr_string(page_sid);
    let mpage_sid = nd.ipaddr_string(mpage_sid);
    nd_print!(nd, " {}/{}:{} (max {}/{}:{}) ", slot, page_sid, page_uid, mslot, mpage_sid, mpage_uid);
    p.slice(0, ID)?;

    let nid = usize::from(p.be_u16(24)?);
    if len < ID_OFF * nid {
        return Ok(false);
    }
    len -= ID_OFF * nid;

    let mut c = '<';
    let mut io = ID;
    for _ in 0..nid {
        let id = p.ipv4(io)?;
        let off = p.be_u32(io + 4)?;
        let id = nd.ipaddr_string(id);
        nd_print!(nd, "{}{}:{}", c, id, off);
        c = ',';
        io += ID_OFF;
    }
    nd.print("> \"");
    nd.printjnp(p, io, len)?;
    nd.print("\"");
    Ok(true)
}

fn wb_rreq(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<bool> {
    nd.print(" wb-rreq:");
    if (len as usize) < RREQ {
        return Ok(false);
    }

    let id = p.ipv4(0)?;
    let sid = p.ipv4(4)?;
    let uid = p.be_u32(8)?;
    let sseq = p.be_u32(12)?;
    let eseq = p.be_u32(16)?;
    let id = nd.ipaddr_string(id);
    let sid = nd.ipaddr_string(sid);
    nd_print!(nd, " please repair {} {}:{}<{}:{}>", id, sid, uid, sseq, eseq);
    Ok(true)
}

fn wb_preq(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<bool> {
    nd.print(" wb-preq:");
    if (len as usize) < PREQ {
        return Ok(false);
    }

    let low = p.be_u32(8)?;
    let sid = p.ipv4(0)?;
    let uid = p.be_u32(4)?;
    let sid = nd.ipaddr_string(sid);
    nd_print!(nd, " need {}/{}:{}", low, sid, uid);
    p.slice(0, PREQ)?;
    Ok(true)
}

fn wb_prep(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<bool> {
    nd.print(" wb-prep:");
    if (len as usize) < PREP {
        return Ok(false);
    }
    let mut n = p.be_u32(0)?;
    let mut ps = PREP;
    while n != 0 {
        let mut c = '<';

        let slot = p.be_u32(ps)?;
        let sid = p.ipv4(ps + 4)?;
        let uid = p.be_u32(ps + 8)?;
        let sid = nd.ipaddr_string(sid);
        nd_print!(nd, " {}/{}:{}", slot, sid, uid);
        p.slice(ps, PGSTATE)?;
        let mut io = ps + PGSTATE;
        // The C code reads one byte of the two of nid: the first.
        for _ in 0..p.u8(ps + 12)? {
            let id = p.ipv4(io)?;
            let off = p.be_u32(io + 4)?;
            let id = nd.ipaddr_string(id);
            nd_print!(nd, "{}{}:{}", c, id, off);
            c = ',';
            io += ID_OFF;
        }
        nd.print(">");
        ps = io;
        n -= 1;
    }
    Ok(true)
}

fn wb_dops(nd: &mut Nd, p: &Packet<'_>, dop: usize, mut ss: u32, es: u32) -> R<()> {
    let mut dh = dop + DOP;

    nd.print(" <");
    while ss <= es {
        let t = p.u8(dh + 7)?;

        match tok(&DOP_STR, u32::from(t)) {
            Some(name) => nd_print!(nd, " {}", name),
            None => nd_print!(nd, " dop-{}!", t),
        }
        if t == DT_SKIP || t == DT_HOLE {
            let ts = p.be_u32(dh)?;
            nd_print!(nd, "{}", ts.wrapping_sub(ss).wrapping_add(1));
            if ss > ts || ts > es {
                nd.print("[|]");
                if ts < ss {
                    return Ok(());
                }
            }
            ss = ts;
        }
        dh += (usize::from(p.be_u16(dh + 4)?) + DOPHDR + 3) & !3;
        ss = ss.wrapping_add(1);
    }
    nd.print(" >");
    Ok(())
}

fn wb_rrep(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<bool> {
    let dop = 4;

    nd.print(" wb-rrep:");
    if (len as usize) < RREP {
        return Ok(false);
    }

    let id = p.ipv4(0)?;
    let sid = p.ipv4(dop)?;
    let uid = p.be_u32(dop + 4)?;
    let sseq = p.be_u32(dop + 8)?;
    let eseq = p.be_u32(dop + 12)?;
    let id = nd.ipaddr_string(id);
    let sid = nd.ipaddr_string(sid);
    nd_print!(nd, " for {} {}:{}<{}:{}>", id, sid, uid, sseq, eseq);

    if nd.vflag() != 0 {
        wb_dops(nd, p, dop, sseq, eseq)?;
    }
    Ok(true)
}

fn wb_drawop(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<bool> {
    nd.print(" wb-dop:");
    if (len as usize) < DOP {
        return Ok(false);
    }

    let sid = p.ipv4(0)?;
    let uid = p.be_u32(4)?;
    let sseq = p.be_u32(8)?;
    let eseq = p.be_u32(12)?;
    let sid = nd.ipaddr_string(sid);
    nd_print!(nd, " {}:{}<{}:{}>", sid, uid, sseq, eseq);

    if nd.vflag() != 0 {
        wb_dops(nd, p, 0, sseq, eseq)?;
    }
    Ok(true)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    if (length as usize) < HDR {
        nd.print_invalid();
        return Ok(());
    }
    p.slice(0, HDR)?;
    let len = length - HDR as u32;

    if p.u8(11)? != 0 {
        nd.print("*");
    }
    let kind = p.u8(10)?;
    let body = p.from(HDR);
    let valid = match kind {
        // PT_KILL
        4 => {
            nd.print(" wb-kill");
            true
        }
        // PT_ID
        1 => wb_id(nd, &body, len)?,
        // PT_RREQ
        2 => wb_rreq(nd, &body, len)?,
        // PT_RREP
        3 => wb_rrep(nd, &body, len)?,
        // PT_DRAWOP
        0 => wb_drawop(nd, &body, len)?,
        // PT_PREQ
        5 => wb_preq(nd, &body, len)?,
        // PT_PREP
        7 => wb_prep(nd, &body, len)?,
        _ => {
            nd_print!(nd, " wb-{}!", kind);
            false
        }
    };
    if !valid {
        nd.print_invalid();
    }
    Ok(())
}
