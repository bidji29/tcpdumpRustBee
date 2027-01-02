// Bidirectional Forwarding Detection: upstream/print-bfd.c of tcpdump 4.99.7 written again in Rust.
// Version 0 is draft-ietf-bfd-base-01, version 1 is RFC 5880. Offsets are counted from the first byte the unit is
// given.

use alloc::string::String;
use nd::{nd_print, Nd, Packet, R};

const BFD_CONTROL_PORT: u32 = 3784;
const BFD_ECHO_PORT: u32 = 3785;
const BFD_MULTIHOP_PORT: u32 = 4784;
const BFD_LAG_PORT: u32 = 6784;

// The control packet's fields (struct bfd_header_t).
const FLAGS: usize = 1;
const DETECT_TIME_MULTIPLIER: usize = 2;
const LENGTH: usize = 3;
const MY_DISCRIMINATOR: usize = 4;
const YOUR_DISCRIMINATOR: usize = 8;
const DESIRED_MIN_TX_INTERVAL: usize = 12;
const REQUIRED_MIN_RX_INTERVAL: usize = 16;
const REQUIRED_MIN_ECHO_INTERVAL: usize = 20;
const BFD_HEADER_LEN: usize = 24;

// The authentication section, after the control packet's header (struct bfd_auth_header_t).
const AUTH_TYPE: usize = BFD_HEADER_LEN;
const AUTH_LEN: usize = BFD_HEADER_LEN + 1;
const AUTH_KEY_ID: usize = BFD_HEADER_LEN + 2;
const AUTH_PASSWORD_DATA: usize = BFD_HEADER_LEN + 3;
const AUTH_SEQUENCE: usize = BFD_HEADER_LEN + 4;
const AUTH_DIGEST: usize = BFD_HEADER_LEN + 8;
const AUTH_HEADER_LEN: usize = 4;

const AUTH_PASSWORD: u8 = 1;
const AUTH_MD5: u8 = 2;
const AUTH_MET_MD5: u8 = 3;
const AUTH_SHA1: u8 = 4;
const AUTH_MET_SHA1: u8 = 5;

const AUTH_PASSWORD_FIELD_MIN_LEN: u8 = 4;
const AUTH_PASSWORD_FIELD_MAX_LEN: u8 = 19;
const AUTH_MD5_FIELD_LEN: u8 = 24;
const AUTH_MD5_HASH_LEN: usize = 16;
const AUTH_SHA1_FIELD_LEN: u8 = 28;
const AUTH_SHA1_HASH_LEN: usize = 20;

const BFD_FLAG_AUTH: u8 = 0x04;

const AUTHENTICATION_VALUES: [(u32, &str); 5] = [
    (AUTH_PASSWORD as u32, "Simple Password"),
    (AUTH_MD5 as u32, "Keyed MD5"),
    (AUTH_MET_MD5 as u32, "Meticulous Keyed MD5"),
    (AUTH_SHA1 as u32, "Keyed SHA1"),
    (AUTH_MET_SHA1 as u32, "Meticulous Keyed SHA1"),
];

const DIAG_VALUES: [(u32, &str); 9] = [
    (0, "No Diagnostic"),
    (1, "Control Detection Time Expired"),
    (2, "Echo Function Failed"),
    (3, "Neighbor Signaled Session Down"),
    (4, "Forwarding Plane Reset"),
    (5, "Path Down"),
    (6, "Concatenated Path Down"),
    (7, "Administratively Down"),
    (8, "Reverse Concatenated Path Down"),
];

const V0_FLAG_VALUES: [(u8, &str); 8] = [
    (0x80, "I Hear You"),
    (0x40, "Demand"),
    (0x20, "Poll"),
    (0x10, "Final"),
    (0x08, "Control Plane Independent"),
    (BFD_FLAG_AUTH, "Authentication Present"),
    (0x02, "Reserved"),
    (0x01, "Reserved"),
];

const V1_FLAG_VALUES: [(u8, &str); 6] = [
    (0x20, "Poll"),
    (0x10, "Final"),
    (0x08, "Control Plane Independent"),
    (BFD_FLAG_AUTH, "Authentication Present"),
    (0x02, "Demand"),
    (0x01, "Multipoint"),
];

// bittok2str(table, "none", v): the names of the bits set, in the table's order, separated by ", "
fn flags_text(table: &[(u8, &str)], v: u8) -> String {
    let mut out = String::new();
    for &(bit, name) in table {
        if v & bit == bit {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(name);
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

// What both versions print under -v after their first two lines.
fn details_print(nd: &mut Nd, p: &Packet<'_>, flags: u8) -> R<()> {
    let multiplier = p.u8(DETECT_TIME_MULTIPLIER)?;
    let tx = p.be_u32(DESIRED_MIN_TX_INTERVAL)?;
    let bfd_length = p.u8(LENGTH)?;
    nd_print!(
        nd,
        "\n\tDetection Timer Multiplier: {} ({} ms Detection time), BFD Length: {}",
        multiplier,
        u32::from(multiplier).wrapping_mul(tx) / 1000,
        bfd_length
    );

    let mine = p.be_u32(MY_DISCRIMINATOR)?;
    nd_print!(nd, "\n\tMy Discriminator: 0x{:08x}", mine);
    let yours = p.be_u32(YOUR_DISCRIMINATOR)?;
    nd_print!(nd, ", Your Discriminator: 0x{:08x}", yours);
    nd_print!(nd, "\n\t  Desired min Tx Interval:    {:4} ms", tx / 1000);
    let rx = p.be_u32(REQUIRED_MIN_RX_INTERVAL)?;
    nd_print!(nd, "\n\t  Required min Rx Interval:   {:4} ms", rx / 1000);
    let echo = p.be_u32(REQUIRED_MIN_ECHO_INTERVAL)?;
    nd_print!(nd, "\n\t  Required min Echo Interval: {:4} ms", echo / 1000);

    if flags & BFD_FLAG_AUTH != 0 {
        auth_print(nd, p)?;
    }
    Ok(())
}

fn auth_print(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    p.slice(AUTH_TYPE, AUTH_HEADER_LEN)?;
    let auth_type = p.u8(AUTH_TYPE)?;
    let auth_len = p.u8(AUTH_LEN)?;
    nd_print!(
        nd,
        "\n\tAuthentication: {} ({}), length: {}",
        nd::tok(&AUTHENTICATION_VALUES, u32::from(auth_type)).unwrap_or("Unknown"),
        auth_type,
        auth_len
    );
    let key_id = p.u8(AUTH_KEY_ID)?;
    nd_print!(nd, "\n\t  Auth Key ID: {}", key_id);

    match auth_type {
        AUTH_PASSWORD => {
            if !(AUTH_PASSWORD_FIELD_MIN_LEN..=AUTH_PASSWORD_FIELD_MAX_LEN).contains(&auth_len) {
                nd_print!(nd, "[invalid length {}]", auth_len);
                return Ok(());
            }
            nd.print(", Password: ");
            // the length is equal to the password length plus three
            nd.printn(p, AUTH_PASSWORD_DATA, usize::from(auth_len - 3))
        }
        AUTH_MD5 | AUTH_MET_MD5 => {
            digest_print(nd, p, auth_len, AUTH_MD5_FIELD_LEN, "Digest", AUTH_MD5_HASH_LEN)
        }
        AUTH_SHA1 | AUTH_MET_SHA1 => {
            digest_print(nd, p, auth_len, AUTH_SHA1_FIELD_LEN, "Hash", AUTH_SHA1_HASH_LEN)
        }
        _ => Ok(()),
    }
}

// The keyed MD5 and SHA1 sections, which differ in their length and in the name of the digest.
fn digest_print(nd: &mut Nd, p: &Packet<'_>, auth_len: u8, field_len: u8, name: &str, hash_len: usize) -> R<()> {
    if auth_len != field_len {
        nd_print!(nd, "[invalid length {}]", auth_len);
        return Ok(());
    }
    let sequence = p.be_u32(AUTH_SEQUENCE)?;
    nd_print!(nd, ", Sequence Number: 0x{:08x}", sequence);
    let digest = p.slice(AUTH_DIGEST, hash_len)?;
    nd_print!(nd, "\n\t  {}: ", name);
    for byte in digest {
        nd_print!(nd, "{:02x}", byte);
    }
    Ok(())
}

// Here `ttl` is what the C function calls port, the UDP destination port.
pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32, ttl: u32) -> R<()> {
    let port = ttl;
    let port_name = match port {
        BFD_CONTROL_PORT => "Control",
        BFD_MULTIHOP_PORT => "Multihop",
        BFD_LAG_PORT => "Lag",
        BFD_ECHO_PORT => {
            nd_print!(nd, "BFD, Echo, length: {}", length);
            unknown_data_print(nd, p, length);
            return Ok(());
        }
        _ => {
            nd_print!(nd, "BFD, unknown ({}), length: {}", port, length);
            unknown_data_print(nd, p, length);
            return Ok(());
        }
    };

    // Control packet.
    p.slice(0, BFD_HEADER_LEN)?;
    let version_diag = p.u8(0)?;
    let version = version_diag >> 5;
    let diag = version_diag & 0x1f;
    let diag_name = nd::tok(&DIAG_VALUES, u32::from(diag)).unwrap_or("unknown");
    let flags = p.u8(FLAGS)?;

    match version {
        0 => {
            let names = flags_text(&V0_FLAG_VALUES, flags);
            if nd.vflag() < 1 {
                nd_print!(nd, "BFDv0, Control, Flags: [{}], length: {}", names, length);
                return Ok(());
            }
            nd_print!(
                nd,
                "BFDv0, length: {}\n\tControl, Flags: [{}], Diagnostic: {} (0x{:02x})",
                length,
                names,
                diag_name,
                diag
            );
            details_print(nd, p, flags)
        }
        1 => {
            let state = match flags >> 6 {
                0 => "AdminDown",
                1 => "Down",
                2 => "Init",
                _ => "Up",
            };
            let names = flags_text(&V1_FLAG_VALUES, flags & 0x3f);
            if nd.vflag() < 1 {
                nd_print!(nd, "BFDv1, {}, State {}, Flags: [{}], length: {}", port_name, state, names, length);
                return Ok(());
            }
            nd_print!(
                nd,
                "BFDv1, length: {}\n\t{}, State {}, Flags: [{}], Diagnostic: {} (0x{:02x})",
                length,
                port_name,
                state,
                names,
                diag_name,
                diag
            );
            details_print(nd, p, flags)
        }
        _ => {
            nd_print!(nd, "BFDv{}, Control, length: {}", version, length);
            unknown_data_print(nd, p, length);
            Ok(())
        }
    }
}

// Under -v, the bytes the C file leaves undecoded.
fn unknown_data_print(nd: &mut Nd, p: &Packet<'_>, length: u32) {
    if nd.vflag() >= 1 {
        nd.print_unknown_data(p, 0, "\n\t", length);
    }
}
