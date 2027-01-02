//! HTTP, as upstream/print-http.c prints it: one call of txtproto_print() (upstream/util-print.c) with the table of
//! request names below and RESP_CODE_SECOND_TOKEN, written again here with fetch_token() and print_txt_line().

use nd::{nd_print, Nd, Packet, R};

/// The request names (httpcmds), WebDAV's among them.
const COMMANDS: [&str; 38] = [
    "GET",
    "PUT",
    "COPY",
    "HEAD",
    "LOCK",
    "MOVE",
    "POLL",
    "POST",
    "BCOPY",
    "BMOVE",
    "MKCOL",
    "TRACE",
    "LABEL",
    "MERGE",
    "DELETE",
    "SEARCH",
    "UNLOCK",
    "REPORT",
    "UPDATE",
    "NOTIFY",
    "BDELETE",
    "CONNECT",
    "OPTIONS",
    "CHECKIN",
    "PROPFIND",
    "CHECKOUT",
    "CCM_POST",
    "SUBSCRIBE",
    "PROPPATCH",
    "BPROPFIND",
    "BPROPPATCH",
    "UNCHECKOUT",
    "MKACTIVITY",
    "MKWORKSPACE",
    "UNSUBSCRIBE",
    "RPC_CONNECT",
    "VERSION-CONTROL",
    "BASELINE-CONTROL",
];

/// The longest token fetch_token() takes.
const MAX_TOKEN: usize = 128;

/// fetch_token(): the token that starts at `start`, and the index after it and the spaces that follow it. None (C's 0)
/// when there is none, when it is too long, when a byte of it is not printable ASCII, or when the capture ends inside
/// it: this never truncates. A tab ends a token but is not skipped after it, as in C, where it is not printable.
fn fetch_token<'a>(p: &Packet<'a>, start: usize, len: usize) -> Option<(&'a [u8], usize)> {
    let mut idx = start;
    while idx < len {
        match p.u8(idx).ok()? {
            b' ' | b'\t' | b'\r' | b'\n' => break,
            0x21..=0x7e if idx - start < MAX_TOKEN => idx += 1,
            _ => return None,
        }
    }
    if idx == start {
        return None;
    }
    let token = p.slice(start, idx - start).ok()?;
    while idx < len && p.u8(idx) == Ok(b' ') {
        idx += 1;
    }
    Some((token, idx))
}

/// Whether the packet starts with a request name (in any case), or has a code of three digits as its second token.
fn is_request_or_response(p: &Packet<'_>, len: usize) -> bool {
    let Some((first, next)) = fetch_token(p, 0, len) else {
        return false;
    };
    if COMMANDS.iter().any(|name| first.eq_ignore_ascii_case(name.as_bytes())) {
        return true;
    }
    match fetch_token(p, next, len) {
        Some((code, _)) => code.len() == 3 && code.iter().all(u8::is_ascii_digit),
        None => false,
    }
}

/// print_txt_line(): prints the line that starts at `start`, after `prefix`, and returns the index after its line
/// ending; None (C's 0) when it has none, or when a byte of it is not text (the line is then left unprinted).
/// A read past the bytes captured ends the unit before anything of the line is printed.
fn print_txt_line(nd: &mut Nd, prefix: &str, p: &Packet<'_>, start: usize, len: usize) -> R<Option<usize>> {
    let mut idx = start;
    let mut next = None;
    while idx < len {
        match p.u8(idx)? {
            b'\n' => {
                next = Some(idx + 1);
                break;
            }
            b'\r' => {
                // A CR counts only with its LF, inside the length given.
                if idx + 1 >= len || p.u8(idx + 1)? != b'\n' {
                    return Ok(None);
                }
                next = Some(idx + 2);
                break;
            }
            b'\t' | 0x20..=0x7e => idx += 1,
            _ => return Ok(None),
        }
    }
    let line = p.slice(start, idx - start)?;
    nd.print(prefix);
    nd.print_bytes(line);
    Ok(next)
}

/// http_print(): the protocol's name; then, for a request or a response only, its first line, or under -v the length
/// and every line up to one that is not text.
pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let len = length as usize;
    let shown = is_request_or_response(p, len);
    nd.print_protocol_caps();
    if !shown {
        return Ok(());
    }
    if nd.vflag() == 0 {
        print_txt_line(nd, ": ", p, 0, len)?;
        return Ok(());
    }
    nd_print!(nd, ", length: {}", length);
    let mut idx = 0;
    while idx < len {
        match print_txt_line(nd, "\n\t", p, idx, len)? {
            Some(next) => idx = next,
            None => break,
        }
    }
    Ok(())
}
