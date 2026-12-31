// RESP, the REdis Serialization Protocol, printed as upstream's print-resp.c (tcpdump 4.99.7) prints it.
//
// Offsets are from the start of what the dissector is given; `rem` is what is left of the length it is given.

use nd::{Nd, Packet, Trunc, R};

/// Why the parsing gave up. Both end with the truncation mark, in two ways.
enum Stop {
    /// C's own `goto trunc`: the dissector prints the mark itself and returns to its caller.
    Cut,
    /// A read past the bytes captured: nothing more of the packet is printed.
    Jump,
}

impl From<Trunc> for Stop {
    fn from(_: Trunc) -> Stop {
        Stop::Jump
    }
}

// What `get_length` answers when there is no length.
const NULL: i32 = -1;
const CUT: i32 = -2;
const TOO_LARGE: i32 = -3;
const NEGATIVE: i32 = -4;
const INVALID: i32 = -5;

fn is_cr_or_lf(c: u8) -> bool {
    c == b'\r' || c == b'\n'
}

/// ` "<bytes>"`
fn segment(nd: &mut Nd, p: &Packet<'_>, at: usize, n: usize) -> R<()> {
    nd.print(" \"");
    nd.printn(p, at, n)?;
    nd.print_char(b'"');
    Ok(())
}

/// The offset of the next CR LF pair.
fn find_crlf(p: &Packet<'_>, mut at: usize, mut rem: i32) -> Result<usize, Stop> {
    loop {
        if rem < 2 {
            return Err(Stop::Cut);
        }
        // ND_TCHECK_2: in this file of C's, a `goto trunc`.
        let pair = p.slice(at, 2).map_err(|_| Stop::Cut)?;
        if pair[0] == b'\r' && pair[1] == b'\n' {
            return Ok(at);
        }
        at += 1;
        rem -= 1;
    }
}

/// Passes over every CR and LF at `at`; at the end of the data, one at least must have been seen.
fn consume_cr_or_lf(p: &Packet<'_>, mut at: usize, mut rem: i32) -> Result<(usize, i32), Stop> {
    let mut found = false;
    loop {
        if rem == 0 || !p.has(at, 1) {
            if found {
                break;
            }
            return Err(Stop::Cut);
        }
        if !is_cr_or_lf(p.u8(at)?) {
            break;
        }
        found = true;
        at += 1;
        rem -= 1;
    }
    Ok((at, rem))
}

/// The length of a bulk string or of an array, and the offset after what was read of it.
fn get_length(p: &Packet<'_>, mut at: usize, mut rem: i32) -> R<(i32, usize)> {
    if rem == 0 {
        return Ok((CUT, at));
    }
    let mut negative = false;
    if p.u8(at)? == b'-' {
        negative = true;
        at += 1;
        rem -= 1;
    }
    let mut result: i32 = 0;
    let mut saw_digit = false;
    let mut too_large = false;
    let after = loop {
        if rem == 0 {
            return Ok((CUT, at));
        }
        let c = p.u8(at)?;
        if !c.is_ascii_digit() {
            if !saw_digit {
                return Ok((INVALID, at + 1));
            }
            break c;
        }
        let digit = i32::from(c - b'0');
        if result > i32::MAX / 10 {
            too_large = true;
        } else {
            result *= 10;
            if result == (i32::MAX / 10) * 10 && digit > i32::MAX % 10 {
                too_large = true;
            } else {
                result += digit;
            }
        }
        at += 1;
        rem -= 1;
        saw_digit = true;
    };
    if after != b'\r' {
        return Ok((INVALID, at + 1));
    }
    at += 1;
    rem -= 1;
    if rem == 0 {
        return Ok((CUT, at));
    }
    if p.u8(at)? != b'\n' {
        return Ok((INVALID, at + 1));
    }
    at += 1;
    if negative {
        if too_large || result != 1 {
            return Ok((NEGATIVE, at));
        }
        result = NULL;
    }
    Ok((if too_large { TOO_LARGE } else { result }, at))
}

fn print_no_length(nd: &mut Nd, what: i32) -> Result<(), Stop> {
    match what {
        NULL => nd.print(" null"),
        CUT => return Err(Stop::Cut),
        TOO_LARGE => nd.print(" length too large"),
        NEGATIVE => nd.print(" length negative and not -1"),
        _ => nd.print(" invalid"),
    }
    Ok(())
}

/// Prints one message, with all that its arrays hold, and answers how many bytes it took.
fn parse(nd: &mut Nd, p: &Packet<'_>, start: usize, length: i32) -> Result<i32, Stop> {
    let mut at = start;
    let mut rem = length;
    // The messages still to read: an array adds its elements, which come next. Counting them, instead of calling
    // this function again for each, keeps deeply nested arrays off the stack.
    let mut pending: u64 = 1;
    while pending > 0 {
        pending -= 1;
        if rem < 1 {
            return Err(Stop::Cut);
        }
        match p.u8(at)? {
            b'+' | b':' | b'-' => {
                at += 1;
                rem -= 1;
                let cr = find_crlf(p, at, rem)?;
                segment(nd, p, at, cr - at)?;
                rem -= (cr - at) as i32 + 2;
                at = cr + 2;
            }
            b'$' => {
                at += 1;
                rem -= 1;
                let (string_len, end) = get_length(p, at, rem)?;
                rem -= (end - at) as i32;
                at = end;
                if string_len < 0 {
                    print_no_length(nd, string_len)?;
                    continue;
                }
                if string_len == 0 {
                    nd.print(" empty");
                } else {
                    if rem < string_len {
                        return Err(Stop::Cut);
                    }
                    let n = string_len as usize;
                    // ND_TCHECK_LEN, likewise.
                    if !p.has(at, n) {
                        return Err(Stop::Cut);
                    }
                    segment(nd, p, at, n)?;
                    at += n;
                    rem -= string_len;
                }
                let cr = find_crlf(p, at, rem)?;
                rem -= (cr - at) as i32 + 2;
                at = cr + 2;
            }
            b'*' => {
                at += 1;
                rem -= 1;
                let (array_len, end) = get_length(p, at, rem)?;
                rem -= (end - at) as i32;
                at = end;
                if array_len > 0 {
                    pending += array_len as u64;
                } else if array_len == 0 {
                    nd.print(" empty");
                } else {
                    print_no_length(nd, array_len)?;
                }
            }
            _ => {
                // An inline command: a line of text, ended by CR, LF or both.
                let (text, mut left) = consume_cr_or_lf(p, at, rem)?;
                let mut eol = text;
                loop {
                    if left < 1 {
                        return Err(Stop::Cut);
                    }
                    if is_cr_or_lf(p.u8(eol)?) {
                        break;
                    }
                    eol += 1;
                    left -= 1;
                }
                segment(nd, p, text, eol - text)?;
                let (next, after) = consume_cr_or_lf(p, eol, left)?;
                at = next;
                rem = after;
            }
        }
    }
    Ok(length - rem)
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    nd.print(": RESP");
    let mut at = 0usize;
    let mut length = length;
    // Commands may be pipelined: one message after the other, to the end of the length.
    while length > 0 {
        match parse(nd, p, at, length as i32) {
            Ok(taken) => {
                at += taken as usize;
                length = length.wrapping_sub(taken as u32);
            }
            Err(Stop::Cut) => {
                nd.print_trunc();
                break;
            }
            Err(Stop::Jump) => return Err(Trunc),
        }
    }
    Ok(())
}
