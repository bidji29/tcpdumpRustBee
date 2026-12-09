// The Berkeley UNIX Time Synchronization Protocol: upstream/print-timed.c of tcpdump 4.99.7 written again in Rust.
// Offsets are counted from the first byte the unit is given: type 0, version 1, sequence 2, then at 4 either the
// hop count or the two 32-bit time fields (seconds, microseconds), and the name from 12 on, 256 bytes.

use alloc::format;
use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const TSP_ADJTIME: u8 = 1;
const TSP_SETTIME: u8 = 5;
const TSP_SETDATE: u8 = 22;
const TSP_SETDATEREQ: u8 = 23;
const TSP_LOOP: u8 = 24;

const TSP_NAME_OFFSET: usize = 12;
const TSP_NAME_SIZE: usize = 256;

const TSPTYPE_STR: [(u32, &str); 25] = [
    (0, "TSP_ANY"),
    (1, "TSP_ADJTIME"),
    (2, "TSP_ACK"),
    (3, "TSP_MASTERREQ"),
    (4, "TSP_MASTERACK"),
    (5, "TSP_SETTIME"),
    (6, "TSP_MASTERUP"),
    (7, "TSP_SLAVEUP"),
    (8, "TSP_ELECTION"),
    (9, "TSP_ACCEPT"),
    (10, "TSP_REFUSE"),
    (11, "TSP_CONFLICT"),
    (12, "TSP_RESOLVE"),
    (13, "TSP_QUIT"),
    (14, "TSP_DATE"),
    (15, "TSP_DATEREQ"),
    (16, "TSP_DATEACK"),
    (17, "TSP_TRACEON"),
    (18, "TSP_TRACEOFF"),
    (19, "TSP_MSITE"),
    (20, "TSP_MSITEREQ"),
    (21, "TSP_TEST"),
    (22, "TSP_SETDATE"),
    (23, "TSP_SETDATEREQ"),
    (24, "TSP_LOOP"),
];

pub fn print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    let tsp_type = p.u8(0)?;
    // tok2str with a default text that shows the value in hexadecimal, 0x first
    let name: String = match nd::tok(&TSPTYPE_STR, u32::from(tsp_type)) {
        Some(text) => String::from(text),
        None => format!("(tsp_type 0x{:x})", tsp_type),
    };
    nd.print(&name);

    let vers = p.u8(1)?;
    nd_print!(nd, " vers {}", vers);

    let seq = p.be_u16(2)?;
    nd_print!(nd, " seq {}", seq);

    match tsp_type {
        TSP_LOOP => {
            let hopcnt = p.u8(4)?;
            nd_print!(nd, " hopcnt {}", hopcnt);
        }
        TSP_SETTIME | TSP_ADJTIME | TSP_SETDATE | TSP_SETDATEREQ => {
            let mut sec = p.be_s32(4)?;
            let mut usec = p.be_s32(8)?;
            if usec < 0 {
                // invalid, skip the rest of the packet
                return Ok(());
            }
            nd.print(" time ");
            if sec < 0 && usec != 0 {
                sec += 1;
                if sec == 0 {
                    nd.print("-");
                }
                usec = 1000000 - usec;
            }
            nd_print!(nd, "{}.{:06}", sec, usec);
        }
        _ => {}
    }
    nd.print(" name ");
    nd.printjnp(p, TSP_NAME_OFFSET, TSP_NAME_SIZE)
}
