// Link Layer Discovery Protocol, after upstream/print-lldp.c of tcpdump 4.99.7: the C is the specification.

use alloc::{format, string::String};
use nd::{nd_print, Nd, Packet, R};

const TLV_VALUES: [(u32, &str); 10] = [
    (0, "End"),
    (1, "Chassis ID"),
    (2, "Port ID"),
    (3, "Time to Live"),
    (4, "Port Description"),
    (5, "System Name"),
    (6, "System Description"),
    (7, "System Capabilities"),
    (8, "Management Address"),
    (127, "Organization specific"),
];

const CHASSIS_SUBTYPES: [(u32, &str); 7] = [
    (1, "Chassis component"),
    (2, "Interface alias"),
    (3, "Port component"),
    (4, "MAC address"),
    (5, "Network address"),
    (6, "Interface name"),
    (7, "Local"),
];

const PORT_SUBTYPES: [(u32, &str); 7] = [
    (1, "Interface alias"),
    (2, "Port component"),
    (3, "MAC address"),
    (4, "Network Address"),
    (5, "Interface Name"),
    (6, "Agent circuit ID"),
    (7, "Local"),
];

const CAPABILITIES: [(u32, &str); 8] = [
    (1 << 0, "Other"),
    (1 << 1, "Repeater"),
    (1 << 2, "Bridge"),
    (1 << 3, "WLAN AP"),
    (1 << 4, "Router"),
    (1 << 5, "Telephone"),
    (1 << 6, "Docsis"),
    (1 << 7, "Station Only"),
];

const SUBTYPES_8021: [(u32, &str); 12] = [
    (1, "Port VLAN Id"),
    (2, "Port and Protocol VLAN ID"),
    (3, "VLAN name"),
    (4, "Protocol Identity"),
    (7, "Link aggregation"),
    (8, "Congestion Notification"),
    (9, "ETS Configuration"),
    (10, "ETS Recommendation"),
    (11, "Priority Flow Control Configuration"),
    (12, "Application Priority"),
    (13, "EVB"),
    (14, "CDCP"),
];

const PORT_PROTOCOL_VLAN: [(u32, &str); 2] = [(1 << 1, "supported"), (1 << 2, "enabled")];

const SUBTYPES_8023: [(u32, &str); 4] = [
    (1, "MAC/PHY configuration/status"),
    (2, "Power via MDI"),
    (3, "Link aggregation"),
    (4, "Max frame size"),
];

const TIA_SUBTYPES: [(u32, &str); 11] = [
    (1, "LLDP-MED Capabilities"),
    (2, "Network policy"),
    (3, "Location identification"),
    (4, "Extended power-via-MDI"),
    (5, "Inventory - hardware revision"),
    (6, "Inventory - firmware revision"),
    (7, "Inventory - software revision"),
    (8, "Inventory - serial number"),
    (9, "Inventory - manufacturer name"),
    (10, "Inventory - model name"),
    (11, "Inventory - asset ID"),
];

const ALTITUDE_TYPES: [(u32, &str); 2] = [(1, "meters"), (2, "floors")];

const CA_TYPES: [(u32, &str); 6] = [
    (1, "national subdivisions (state,canton,region,province,prefecture)"),
    (2, "county, parish, gun, district"),
    (3, "city, township, shi"),
    (4, "city division, borough, city district, ward chou"),
    (5, "neighborhood, block"),
    (6, "street"),
];

const LCI_WHAT: [(u32, &str); 3] = [
    (0, "location of DHCP server"),
    (1, "location of the network element believed to be closest to the client"),
    (2, "location of the client"),
];

// The MAU types, each at its own value from 0.
const MAU_TYPES: [&str; 41] = [
    "Unknown",
    "AUI",
    "10BASE_5",
    "FOIRL",
    "10BASE2",
    "10BASET duplex mode unknown",
    "10BASEFP",
    "10BASEFB",
    "10BASEFL duplex mode unknown",
    "10BROAD36",
    "10BASET hdx",
    "10BASET fdx",
    "10BASEFL hdx",
    "10BASEFL fdx",
    "100BASET4",
    "100BASETX hdx",
    "100BASETX fdx",
    "100BASEFX hdx",
    "100BASEFX fdx",
    "100BASET2 hdx",
    "100BASET2 fdx",
    "1000BASEX hdx",
    "1000BASEX fdx",
    "1000BASELX hdx",
    "1000BASELX fdx",
    "1000BASESX hdx",
    "1000BASESX fdx",
    "1000BASECX hdx",
    "1000BASECX fdx",
    "1000BASET hdx",
    "1000BASET fdx",
    "10GBASEX",
    "10GBASELX4",
    "10GBASER",
    "10GBASEER",
    "10GBASELR",
    "10GBASESR",
    "10GBASEW",
    "10GBASEEW",
    "10GBASELW",
    "10GBASESW",
];

const AUTONEGOTIATION: [(u32, &str); 2] = [(1 << 0, "supported"), (1 << 1, "enabled")];

const TIA_CAPABILITIES: [(u32, &str); 6] = [
    (1 << 0, "LLDP-MED capabilities"),
    (1 << 1, "network policy"),
    (1 << 2, "location identification"),
    (1 << 3, "extended power via MDI-PSE"),
    (1 << 4, "extended power via MDI-PD"),
    (1 << 5, "Inventory"),
];

const DEVICE_TYPES: [(u32, &str); 4] = [
    (1, "endpoint class 1"),
    (2, "endpoint class 2"),
    (3, "endpoint class 3"),
    (4, "network connectivity"),
];

const APPLICATION_TYPES: [(u32, &str); 8] = [
    (1, "voice"),
    (2, "voice signaling"),
    (3, "guest voice"),
    (4, "guest voice signaling"),
    (5, "softphone voice"),
    (6, "video conferencing"),
    (7, "streaming video"),
    (8, "video signaling"),
];

const POLICY_BITS: [(u32, &str); 3] = [(1 << 7, "Unknown"), (1 << 6, "Tagged"), (1 << 5, "reserved")];

const LOCATION_FORMATS: [(u32, &str); 3] = [(1, "coordinate-based LCI"), (2, "civic address LCI"), (3, "ECS ELIN")];

const DATUM_TYPES: [(u32, &str); 3] = [
    (1, "World Geodesic System 1984"),
    (2, "North American Datum 1983 (NAVD88)"),
    (3, "North American Datum 1983 (MLLW)"),
];

const POWER_SOURCES: [(u32, &str); 3] = [
    (1, "PSE - primary power source"),
    (2, "local - backup power source"),
    (3, "PSE+local - reserved"),
];

const POWER_PRIORITIES: [(u32, &str); 3] = [(1, "critical"), (2, "high"), (3, "low")];

const INVENTORY: [(u32, &str); 7] = [
    (5, "Hardware revision"),
    (6, "Firmware revision"),
    (7, "Software revision"),
    (8, "Serial number"),
    (9, "Manufacturer name"),
    (10, "Model name"),
    (11, "Asset ID"),
];

const PMD_CAPABILITIES: [(u32, &str); 15] = [
    (1 << 14, "10BASE-T hdx"),
    (1 << 13, "10BASE-T fdx"),
    (1 << 12, "100BASE-T4"),
    (1 << 11, "100BASE-TX hdx"),
    (1 << 10, "100BASE-TX fdx"),
    (1 << 9, "100BASE-T2 hdx"),
    (1 << 8, "100BASE-T2 fdx"),
    (1 << 7, "Pause for fdx links"),
    (1 << 6, "Asym PAUSE for fdx"),
    (1 << 5, "Sym PAUSE for fdx"),
    (1 << 4, "Asym and Sym PAUSE for fdx"),
    (1 << 3, "1000BASE-{X LX SX CX} hdx"),
    (1 << 2, "1000BASE-{X LX SX CX} fdx"),
    (1 << 1, "1000BASE-T hdx"),
    (1 << 0, "1000BASE-T fdx"),
];

const MDI_VALUES: [(u32, &str); 4] = [
    (1 << 0, "PSE"),
    (1 << 1, "supported"),
    (1 << 2, "enabled"),
    (1 << 3, "can be controlled"),
];

const POWER_PAIRS: [(u32, &str); 2] = [(1, "signal"), (2, "spare")];

const POWER_CLASSES: [(u32, &str); 5] = [(1, "class0"), (2, "class1"), (3, "class2"), (4, "class3"), (5, "class4")];

const AGGREGATION: [(u32, &str); 2] = [(1 << 0, "supported"), (1 << 1, "enabled")];

const DCBX_SUBTYPES: [(u32, &str); 2] = [
    (1, "DCB Capability Exchange Protocol Rev 1"),
    (2, "DCB Capability Exchange Protocol Rev 1.01"),
];

const INTERFACE_NUMBERING: [(u32, &str); 2] = [(2, "Interface Index"), (3, "System Port Number")];

const EVB_MODES: [(u32, &str); 4] = [
    (0, "Not Supported"),
    (1, "EVB Bridge"),
    (2, "EVB Station"),
    (3, "Reserved for future Standardization"),
];

const IANA_SUBTYPES: [(u32, &str); 1] = [(1, "MUD-URL")];

// In the order of upstream/oui.c: the first of two equal values wins.
const OUI_VALUES: [(u32, &str); 27] = [
    (0x000000, "Ethernet"),
    (0x00000c, "Cisco"),
    (0x00005e, "IANA"),
    (0x000081, "Nortel Networks SONMP"),
    (0x0000f8, "Cisco bridged"),
    (0x0080c2, "Ethernet bridged"),
    (0x00a03e, "ATM Forum"),
    (0x00e02f, "DOCSIS Spanning Tree"),
    (0x080007, "Appletalk"),
    (0x009069, "Juniper"),
    (0x080009, "Hewlett-Packard"),
    (0x0080c2, "IEEE 802.1 Private"),
    (0x00120f, "IEEE 802.3 Private"),
    (0x0012bb, "ANSI/TIA"),
    (0x001b21, "DCBX"),
    (0x002320, "Nicira Networks"),
    (0x5c16c7, "Big Switch Networks"),
    (0xb0d2f5, "Vello Systems"),
    (0x002481, "HP"),
    (0x0004ea, "HP-Labs"),
    (0x748771, "Infoblox Inc"),
    (0xa42305, "Open Networking Lab"),
    (0x00049f, "Freescale"),
    (0x0015ad, "Netronome"),
    (0x001018, "Broadcom"),
    (0x00e004, "PMC-Sierra"),
    (0xd0f0db, "Ericsson"),
];

const AF_VALUES: [(u32, &str); 18] = [
    (0, "Reserved"),
    (1, "IPv4"),
    (2, "IPv6"),
    (3, "NSAP"),
    (4, "HDLC"),
    (5, "BBN 1822"),
    (6, "802"),
    (7, "E.163"),
    (8, "E.164"),
    (9, "F.69"),
    (10, "X.121"),
    (11, "Novell IPX"),
    (12, "Appletalk"),
    (13, "Decnet IV"),
    (14, "Banyan Vines"),
    (15, "E.164 with NSAP subaddress"),
    (196, "Layer-2 VPN"),
    (25, "VPLS"),
];

// tok2str
fn tok<'a>(table: &[(u32, &'a str)], value: u8, other: &'a str) -> &'a str {
    nd::tok(table, u32::from(value)).unwrap_or(other)
}

// bittok2str
fn bits(table: &[(u32, &str)], value: u16, other: &str) -> String {
    let value = u32::from(value);
    let mut out = String::new();
    for &(bit, name) in table {
        if value & bit == bit {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(name);
        }
    }
    if out.is_empty() {
        out.push_str(other);
    }
    out
}

fn subtype_line(nd: &mut Nd, table: &[(u32, &str)], subtype: u8) {
    nd_print!(nd, "\n\t  {} Subtype ({})", tok(table, subtype, "unknown"), subtype);
}

// Eight numbers, each as printf's "%-3d", one space between two.
fn row(nd: &mut Nd, label: &str, v: [u8; 8]) {
    nd_print!(
        nd,
        "{}{:<3} {:<3} {:<3} {:<3} {:<3} {:<3} {:<3} {:<3}",
        label,
        v[0],
        v[1],
        v[2],
        v[3],
        v[4],
        v[5],
        v[6],
        v[7]
    );
}

// The three tables of ETS, from the byte that begins the priority assignment.
fn ets_tables(nd: &mut Nd, p: &Packet<'_>) -> R<()> {
    nd.print("\n\t    Priority Assignment Table");
    nd.print("\n\t     Priority : 0   1   2   3   4   5   6   7");
    let mut v = [0u8; 8];
    for i in 0..4 {
        let b = p.u8(i)?;
        v[2 * i] = b >> 4;
        v[2 * i + 1] = b & 0x0f;
    }
    row(nd, "\n\t     Value    : ", v);

    nd.print("\n\t    TC Bandwidth Table");
    nd.print("\n\t     TC%   : 0   1   2   3   4   5   6   7");
    for i in 0..8 {
        v[i] = p.u8(4 + i)?;
    }
    row(nd, "\n\t     Value : ", v);

    nd.print("\n\t    TSA Assignment Table");
    nd.print("\n\t     Traffic Class: 0   1   2   3   4   5   6   7");
    for i in 0..8 {
        v[i] = p.u8(12 + i)?;
    }
    row(nd, "\n\t     Value        : ", v);
    Ok(())
}

// The eight bits of a byte, lowest first, each as printf's "%-2d ".
fn priority_bits(nd: &mut Nd, value: u8) {
    nd.print("\n\t     Priority : 0  1  2  3  4  5  6  7");
    nd.print("\n\t     Value    : ");
    for i in 0..8 {
        nd_print!(nd, "{:<2} ", (value >> i) & 1);
    }
}

// Each of the private printers returns whether a hex dump is wanted.
fn private_8021(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<bool> {
    if len < 4 {
        return Ok(false);
    }
    let subtype = t.u8(3)?;
    subtype_line(nd, &SUBTYPES_8021, subtype);
    match subtype {
        1 => {
            if len < 6 {
                return Ok(false);
            }
            let id = t.be_u16(4)?;
            nd_print!(nd, "\n\t    port vlan id (PVID): {}", id);
        }
        2 => {
            if len < 7 {
                return Ok(false);
            }
            let id = t.be_u16(5)?;
            let flags = t.u8(4)?;
            nd_print!(
                nd,
                "\n\t    port and protocol vlan id (PPVID): {}, flags [{}] (0x{:02x})",
                id,
                bits(&PORT_PROTOCOL_VLAN, u16::from(flags), "none"),
                flags
            );
        }
        3 => {
            if len < 6 {
                return Ok(false);
            }
            let id = t.be_u16(4)?;
            nd_print!(nd, "\n\t    vlan id (VID): {}", id);
            if len < 7 {
                return Ok(false);
            }
            let n = t.u8(6)?;
            if len < 7 + u32::from(n) {
                return Ok(false);
            }
            nd.print("\n\t    vlan name: ");
            nd.printjnp(t, 7, usize::from(n))?;
        }
        4 => {
            if len < 5 {
                return Ok(false);
            }
            let n = t.u8(4)?;
            if len < 5 + u32::from(n) {
                return Ok(false);
            }
            nd.print("\n\t    protocol identity: ");
            nd.printjnp(t, 5, usize::from(n))?;
        }
        7 => {
            if len < 9 {
                return Ok(false);
            }
            aggregation(nd, t)?;
        }
        8 => {
            if len < 6 {
                return Ok(false);
            }
            let v = t.u8(4)?;
            nd.print("\n\t    Pre-Priority CNPV Indicator");
            priority_bits(nd, v);
            let v = t.u8(5)?;
            nd.print("\n\t    Pre-Priority Ready Indicator");
            priority_bits(nd, v);
        }
        9 => {
            if len < 25 {
                return Ok(false);
            }
            let v = t.u8(4)?;
            nd_print!(
                nd,
                "\n\t    Willing:{}, CBS:{}, RES:{}, Max TCs:{}",
                v >> 7,
                (v >> 6) & 0x02,
                (v >> 3) & 0x07,
                v & 0x07
            );
            ets_tables(nd, &t.from(5))?;
        }
        10 => {
            if len < 25 {
                return Ok(false);
            }
            let v = t.u8(4)?;
            nd_print!(nd, "\n\t    RES: {}", v);
            ets_tables(nd, &t.from(5))?;
        }
        11 => {
            if len < 6 {
                return Ok(false);
            }
            let v = t.u8(4)?;
            nd_print!(
                nd,
                "\n\t    Willing: {}, MBC: {}, RES: {}, PFC cap:{} ",
                v >> 7,
                (v >> 6) & 0x01,
                (v >> 4) & 0x03,
                v & 0x0f
            );
            nd.print("\n\t    PFC Enable");
            let v = t.u8(5)?;
            priority_bits(nd, v);
        }
        12 => {
            if len < 5 {
                return Ok(false);
            }
            let v = t.u8(4)?;
            nd_print!(nd, "\n\t    RES: {}", v);
            if len <= 5 {
                return Ok(false);
            }
            let n = len - 5;
            if n % 3 != 0 {
                return Ok(false);
            }
            nd.print("\n\t    Application Priority Table");
            for i in (0..n as usize).step_by(3) {
                let v = t.u8(i + 5)?;
                let id = t.be_u16(i + 6)?;
                nd_print!(
                    nd,
                    "\n\t      Priority: {}, RES: {}, Sel: {}, Protocol ID: {}",
                    v >> 5,
                    (v >> 3) & 0x03,
                    v & 0x07,
                    id
                );
            }
        }
        13 => {
            if len < 9 {
                return Ok(false);
            }
            nd.print("\n\t    EVB Bridge Status");
            let v = t.u8(4)?;
            nd_print!(
                nd,
                "\n\t      RES: {}, BGID: {}, RRCAP: {}, RRCTR: {}",
                v >> 3,
                (v >> 2) & 1,
                (v >> 1) & 1,
                v & 1
            );
            nd.print("\n\t    EVB Station Status");
            let v = t.u8(5)?;
            nd_print!(
                nd,
                "\n\t      RES: {}, SGID: {}, RRREQ: {},RRSTAT: {}",
                v >> 4,
                (v >> 3) & 1,
                (v >> 2) & 1,
                v & 3
            );
            let v = t.u8(6)?;
            nd_print!(nd, "\n\t    R: {}, RTE: {}, ", v >> 5, v & 0x1f);
            let v = t.u8(7)?;
            nd_print!(nd, "EVB Mode: {} [{}]", tok(&EVB_MODES, v >> 6, "unknown"), v >> 6);
            nd_print!(nd, "\n\t    ROL: {}, RWD: {}, ", (v >> 5) & 1, v & 0x1f);
            let v = t.u8(8)?;
            nd_print!(nd, "RES: {}, ROL: {}, RKA: {}", v >> 6, (v >> 5) & 1, v & 0x1f);
        }
        14 => {
            if len < 8 {
                return Ok(false);
            }
            let v = t.u8(4)?;
            nd_print!(nd, "\n\t    Role: {}, RES: {}, Scomp: {} ", v >> 7, (v >> 4) & 0x07, (v >> 3) & 1);
            let cap = t.be_u16(6)?;
            nd_print!(nd, "ChnCap: {}", cap & 0x0fff);
            let n = len - 8;
            if n % 3 != 0 {
                return Ok(false);
            }
            for i in (0..n as usize).step_by(3) {
                let v = t.be_u24(i + 8)?;
                nd_print!(nd, "\n\t    SCID: {}, SVID: {}", v >> 12, v & 0x000fff);
            }
        }
        _ => return Ok(true),
    }
    Ok(false)
}

// The link aggregation status, the same in the 802.1 and 802.3 extensions.
fn aggregation(nd: &mut Nd, t: &Packet<'_>) -> R<()> {
    let status = t.u8(4)?;
    let port = t.be_u32(5)?;
    nd_print!(
        nd,
        "\n\t    aggregation status [{}], aggregation port ID {}",
        bits(&AGGREGATION, u16::from(status), "none"),
        port
    );
    Ok(())
}

fn private_8023(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<bool> {
    if len < 4 {
        return Ok(false);
    }
    let subtype = t.u8(3)?;
    subtype_line(nd, &SUBTYPES_8023, subtype);
    match subtype {
        1 => {
            if len < 9 {
                return Ok(false);
            }
            let auto = t.u8(4)?;
            nd_print!(
                nd,
                "\n\t    autonegotiation [{}] (0x{:02x})",
                bits(&AUTONEGOTIATION, u16::from(auto), "none"),
                auto
            );
            let pmd = t.be_u16(5)?;
            nd_print!(
                nd,
                "\n\t    PMD autoneg capability [{}] (0x{:04x})",
                bits(&PMD_CAPABILITIES, pmd, "unknown"),
                pmd
            );
            let mau = t.be_u16(7)?;
            let name = MAU_TYPES.get(usize::from(mau)).copied().unwrap_or("unknown");
            nd_print!(nd, "\n\t    MAU type {} (0x{:04x})", name, mau);
        }
        2 => {
            if len < 7 {
                return Ok(false);
            }
            let support = t.u8(4)?;
            let pair = t.u8(5)?;
            let class = t.u8(6)?;
            nd_print!(
                nd,
                "\n\t    MDI power support [{}], power pair {}, power class {}",
                bits(&MDI_VALUES, u16::from(support), "none"),
                tok(&POWER_PAIRS, pair, "unknown"),
                tok(&POWER_CLASSES, class, "unknown")
            );
        }
        3 => {
            if len < 9 {
                return Ok(false);
            }
            aggregation(nd, t)?;
        }
        4 => {
            if len < 6 {
                return Ok(false);
            }
            let mtu = t.be_u16(4)?;
            nd_print!(nd, "\n\t    MTU size {}", mtu);
        }
        _ => return Ok(true),
    }
    Ok(false)
}

fn private_iana(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<bool> {
    if len < 8 {
        return Ok(false);
    }
    let subtype = t.u8(3)?;
    subtype_line(nd, &IANA_SUBTYPES, subtype);
    if subtype != 1 {
        return Ok(true);
    }
    nd.print("\n\t  MUD-URL=");
    nd.printn(t, 4, len as usize - 4)?;
    Ok(false)
}

// A latitude or a longitude: 34 bits, after the 6 bits of its resolution.
fn coordinate(nd: &mut Nd, t: &Packet<'_>, at: usize, title: &str, name: &str) -> R<()> {
    let first = t.u8(at)?;
    let low = t.be_u32(at + 1)?;
    let value = (u64::from(first & 0x3) << 32) | u64::from(low);
    nd_print!(nd, "\n\t    {} resolution {}, {} value {}", title, first >> 2, name, value);
    Ok(())
}

fn civic_address(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<()> {
    if len < 6 {
        return Ok(());
    }
    let mut left = u32::from(t.u8(5)?);
    if left < 3 || len < 7 + left {
        return Ok(());
    }
    let what = t.u8(6)?;
    nd_print!(
        nd,
        "\n\t    LCI length {}, LCI what {} (0x{:02x}), Country-code ",
        left,
        tok(&LCI_WHAT, what, "unknown"),
        what
    );
    nd.printjnp(t, 7, 2)?;
    left -= 3;
    let mut at = 9;
    while left > 0 {
        if left < 2 {
            return Ok(());
        }
        let kind = t.u8(at)?;
        let n = t.u8(at + 1)?;
        at += 2;
        left -= 2;
        nd_print!(nd, "\n\t      CA type '{}' ({}), length {}: ", tok(&CA_TYPES, kind, "unknown"), kind, n);
        if kind == 0 || n == 0 || left < u32::from(n) {
            return Ok(());
        }
        nd.printjnp(t, at, usize::from(n))?;
        at += usize::from(n);
        left -= u32::from(n);
    }
    Ok(())
}

fn location(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<()> {
    if len < 5 {
        return Ok(());
    }
    let format = t.u8(4)?;
    nd_print!(
        nd,
        "\n\t    Location data format {} (0x{:02x})",
        tok(&LOCATION_FORMATS, format, "unknown"),
        format
    );
    match format {
        1 => {
            if len < 21 {
                return Ok(());
            }
            coordinate(nd, t, 5, "Latitude", "latitude")?;
            coordinate(nd, t, 10, "Longitude", "longitude")?;
            let kind = t.u8(15)? >> 4;
            nd_print!(nd, "\n\t    Altitude type {} ({})", tok(&ALTITUDE_TYPES, kind, "unknown"), kind);
            let resolution = (t.be_u16(15)? >> 6) & 0x3f;
            let value = t.be_u32(16)? & 0x3fff_ffff;
            nd_print!(nd, "\n\t    Altitude resolution {}, altitude value 0x{:x}", resolution, value);
            let datum = t.u8(20)?;
            nd_print!(nd, "\n\t    Datum {} (0x{:02x})", tok(&DATUM_TYPES, datum, "unknown"), datum);
        }
        2 => civic_address(nd, t, len)?,
        3 => {
            nd.print("\n\t    ECS ELIN id ");
            nd.printjnp(t, 5, len as usize - 5)?;
        }
        _ => {
            nd.print("\n\t    Location ID ");
            nd.print_unknown_data(t, 5, "\n\t      ", len - 5);
        }
    }
    Ok(())
}

fn private_tia(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<bool> {
    if len < 4 {
        return Ok(false);
    }
    let subtype = t.u8(3)?;
    subtype_line(nd, &TIA_SUBTYPES, subtype);
    match subtype {
        1 => {
            if len < 7 {
                return Ok(false);
            }
            let caps = t.be_u16(4)?;
            nd_print!(
                nd,
                "\n\t    Media capabilities [{}] (0x{:04x})",
                bits(&TIA_CAPABILITIES, caps, "none"),
                caps
            );
            let device = t.u8(6)?;
            nd_print!(nd, "\n\t    Device type [{}] (0x{:02x})", tok(&DEVICE_TYPES, device, "unknown"), device);
        }
        2 => {
            if len < 8 {
                return Ok(false);
            }
            let application = t.u8(4)?;
            nd_print!(
                nd,
                "\n\t    Application type [{}] (0x{:02x})",
                tok(&APPLICATION_TYPES, application, "none"),
                application
            );
            let flags = t.u8(5)?;
            nd_print!(nd, ", Flags [{}]", bits(&POLICY_BITS, u16::from(flags), "none"));
            let vlan = t.be_u16(5)?;
            nd_print!(nd, "\n\t    Vlan id {}", (vlan & 0x1ffe) >> 1);
            let v = t.be_u16(6)?;
            nd_print!(nd, ", L2 priority {}", (v & 0x01ff) >> 6);
            nd_print!(nd, ", DSCP value {}", v & 0x003f);
        }
        3 => location(nd, t, len)?,
        4 => {
            if len < 7 {
                return Ok(false);
            }
            let v = t.u8(4)?;
            // C reads "v & 0xC0 >> 6" as v & (0xC0 >> 6).
            nd_print!(nd, "\n\t    Power type [{}]", if v & 0x03 != 0 { "PD device" } else { "PSE device" });
            nd_print!(nd, ", Power source [{}]", tok(&POWER_SOURCES, (v & 0x30) >> 4, "none"));
            nd_print!(
                nd,
                "\n\t    Power priority [{}] (0x{:02x})",
                tok(&POWER_PRIORITIES, v & 0x0f, "none"),
                v & 0x0f
            );
            let power = t.be_u16(5)?;
            if power < 1024 {
                nd_print!(nd, ", Power {}.{} Watts", power / 10, power % 10);
            } else {
                nd_print!(nd, ", Power {} (Reserved)", power);
            }
        }
        5..=11 => {
            nd.print(&format!("\n\t  {} ", tok(&INVENTORY, subtype, "unknown")));
            nd.printjnp(t, 4, len as usize - 4)?;
        }
        _ => return Ok(true),
    }
    Ok(false)
}

// The version, the info block and the subtype that open a DCBX feature.
fn feature(nd: &mut Nd, t: &Packet<'_>) -> R<()> {
    let oper = t.u8(0)?;
    nd_print!(nd, "\n\t      Oper_Version: {}", oper);
    let max = t.u8(1)?;
    nd_print!(nd, "\n\t      Max_Version: {}", max);
    let info = t.u8(2)?;
    nd_print!(nd, "\n\t      Info block(0x{:02X}): ", info);
    nd_print!(
        nd,
        "Enable bit: {}, Willing bit: {}, Error Bit: {}",
        (info >> 7) & 1,
        (info >> 6) & 1,
        (info >> 5) & 1
    );
    let subtype = t.u8(3)?;
    nd_print!(nd, "\n\t      SubType: {}", subtype);
    Ok(())
}

fn private_dcbx(nd: &mut Nd, p: &Packet<'_>, len: u32) -> R<bool> {
    let mut hexdump = false;
    if len < 4 {
        return Ok(hexdump);
    }
    let subtype = p.u8(3)?;
    subtype_line(nd, &DCBX_SUBTYPES, subtype);
    if subtype == 1 {
        return Ok(true);
    }

    let mut at: usize = 4;
    let mut left = len - 4;
    while left >= 2 {
        // Every "goto trunc" of the C function returns what the flag holds then, and prints nothing.
        if !p.has(at, 2) {
            return Ok(hexdump);
        }
        let header = p.be_u16(at)?;
        let kind = header >> 9;
        let size = usize::from(header & 0x01ff);
        hexdump = false;
        left -= 2;
        at += 2;
        if kind == 0 || size == 0 {
            break;
        }
        if !p.has(at, size) || (left as usize) < size {
            return Ok(hexdump);
        }
        let t = p.from(at);
        match kind {
            1 => {
                if size < 10 {
                    return Ok(hexdump);
                }
                nd_print!(nd, "\n\t    Control - Protocol Control (type 0x1, length {})", size);
                let oper = t.u8(0)?;
                nd_print!(nd, "\n\t      Oper_Version: {}", oper);
                let max = t.u8(1)?;
                nd_print!(nd, "\n\t      Max_Version: {}", max);
                let sequence = t.be_u32(2)?;
                nd_print!(nd, "\n\t      Sequence Number: {}", sequence);
                let ack = t.be_u32(6)?;
                nd_print!(nd, "\n\t      Acknowledgement Number: {}", ack);
            }
            2 => {
                if size < 17 {
                    return Ok(hexdump);
                }
                nd_print!(nd, "\n\t    Feature - Priority Group (type 0x2, length {})", size);
                feature(nd, &t)?;
                nd.print("\n\t      Priority Allocation");
                let groups = t.be_u32(4)?;
                for i in 0..8u32 {
                    nd_print!(nd, "\n\t          PgId_{}: {}", i, (groups >> (28 - 4 * i)) & 0xf);
                }
                nd.print("\n\t      Priority Group Allocation");
                for i in 0..8usize {
                    let share = t.u8(8 + i)?;
                    nd_print!(nd, "\n\t          Pg percentage[{}]: {}", i, share);
                }
                let classes = t.u8(16)?;
                nd_print!(nd, "\n\t      NumTCsSupported: {}", classes);
            }
            3 => {
                if size < 6 {
                    return Ok(hexdump);
                }
                nd.print("\n\t    Feature - Priority Flow Control");
                nd_print!(nd, " (type 0x3, length {})", size);
                feature(nd, &t)?;
                let config = t.u8(4)?;
                nd_print!(nd, "\n\t      PFC Config (0x{:02X})", config);
                for i in 0..8u32 {
                    let state = if config & (1 << i) != 0 { "Enabled" } else { "Disabled" };
                    nd_print!(nd, "\n\t          Priority Bit {}: {}", i, state);
                }
                let classes = t.u8(5)?;
                nd_print!(nd, "\n\t      NumTCPFCSupported: {}", classes);
            }
            4 => {
                if size < 4 {
                    return Ok(hexdump);
                }
                nd_print!(nd, "\n\t    Feature - Application (type 0x4, length {})", size);
                feature(nd, &t)?;
                let mut rest = size - 4;
                let mut m = 4;
                while rest >= 6 {
                    nd.print("\n\t      Application Value");
                    let id = t.be_u16(m)?;
                    nd_print!(nd, "\n\t          Application Protocol ID: 0x{:04x}", id);
                    let v = t.be_u24(m + 2)?;
                    let field = if v >> 22 != 0 { "Socket Number" } else { "L2 EtherType" };
                    nd_print!(nd, "\n\t          SF (0x{:x}) Application Protocol ID is {}", v >> 22, field);
                    nd_print!(nd, "\n\t          OUI: 0x{:06x}", v & 0x3fffff);
                    let map = t.u8(m + 5)?;
                    nd_print!(nd, "\n\t          User Priority Map: 0x{:02x}", map);
                    rest -= 6;
                    m += 6;
                }
            }
            _ => hexdump = true,
        }

        if nd.vflag() > 1 || (nd.vflag() != 0 && hexdump) {
            nd.print_unknown_data(p, at, "\n\t    ", size as u32);
        }

        left -= size as u32;
        at += size;
    }
    Ok(hexdump)
}

// The text of a network address, or None where the C function returns NULL.
fn network_address(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<Option<String>> {
    if len < 1 {
        return Ok(None);
    }
    let len = len - 1;
    let family = t.u8(0)?;
    let address = match family {
        1 => {
            if len < 4 {
                return Ok(None);
            }
            let a = t.ipv4(1)?;
            Some(nd.ipaddr_string(a))
        }
        2 => {
            if len < 16 {
                return Ok(None);
            }
            let a = t.ipv6(1)?;
            Some(nd.ip6addr_string(a))
        }
        6 => {
            if len < 6 {
                return Ok(None);
            }
            let a = t.mac(1)?;
            Some(nd.etheraddr_string(a))
        }
        _ => None,
    };
    let name = tok(&AF_VALUES, family, "Unknown");
    Ok(Some(match address {
        Some(a) => format!("AFI {} ({}): {}", name, family, a),
        None => format!("AFI {} ({}), no AF printer !", name, family),
    }))
}

// False where the C function returns 0.
fn management_address(nd: &mut Nd, t: &Packet<'_>, len: u32) -> R<bool> {
    if len < 1 {
        return Ok(false);
    }
    let size = t.u8(0)?;
    let mut left = len - 1;
    if left < u32::from(size) {
        return Ok(false);
    }
    let text = match network_address(nd, &t.from(1), u32::from(size))? {
        Some(text) => text,
        None => return Ok(false),
    };
    nd_print!(nd, "\n\t  Management Address length {}, {}", size, text);
    let mut at = 1 + usize::from(size);
    left -= u32::from(size);
    if left < 5 {
        return Ok(false);
    }
    let numbering = t.u8(at)?;
    let number = t.be_u32(at + 1)?;
    nd_print!(
        nd,
        "\n\t  {} Interface Numbering ({}): {}",
        tok(&INTERFACE_NUMBERING, numbering, "Unknown"),
        numbering,
        number
    );
    at += 5;
    left -= 5;
    if left != 0 {
        let oid = t.u8(at)?;
        if left < 1 + u32::from(oid) {
            return Ok(false);
        }
        if oid != 0 {
            nd_print!(nd, "\n\t  OID length {}", oid);
            nd.printjnp(t, at + 1, usize::from(oid))?;
        }
    }
    Ok(true)
}

// A chassis or a port identifier: the two TLVs differ by the numbers of their subtypes alone.
// Returns None where the C code goes to "trunc", else whether a hex dump is wanted.
fn identifier(nd: &mut Nd, t: &Packet<'_>, len: u32, port: bool) -> R<Option<bool>> {
    if len < 2 {
        return Ok(None);
    }
    let subtype = t.u8(0)?;
    let table = if port { &PORT_SUBTYPES } else { &CHASSIS_SUBTYPES };
    nd_print!(nd, "\n\t  Subtype {} ({}): ", tok(table, subtype, "Unknown"), subtype);
    let (mac, network) = if port { (3, 4) } else { (4, 5) };
    if subtype == mac {
        if len < 1 + 6 {
            return Ok(None);
        }
        let a = t.mac(1)?;
        let text = nd.etheraddr_string(a);
        nd.print(&text);
    } else if subtype == network {
        match network_address(nd, &t.from(1), len - 1)? {
            Some(text) => nd.print(&text),
            None => return Ok(None),
        }
    } else if (1..=7).contains(&subtype) {
        nd.printjnp(t, 1, len as usize - 1)?;
    } else {
        return Ok(Some(true));
    }
    Ok(Some(false))
}

pub fn print(nd: &mut Nd, p: &Packet<'_>, length: u32) -> R<()> {
    let mut left = length;
    let mut at: usize = 0;

    nd_print!(nd, "LLDP, length {}", length);

    while left >= 2 {
        if !p.has(at, 2) {
            nd.print_trunc();
            return Ok(());
        }
        let header = p.be_u16(at)?;
        let kind = (header >> 9) as u8;
        let size = u32::from(header & 0x01ff);
        let mut hexdump = false;

        left -= 2;
        at += 2;

        let verbose = nd.vflag() != 0;
        if verbose {
            nd_print!(nd, "\n\t{} TLV ({}), length {}", tok(&TLV_VALUES, kind, "Unknown"), kind, size);
        }

        if kind == 0 || size == 0 {
            break;
        }

        if !p.has(at, size as usize) || left < size {
            nd.print_trunc();
            return Ok(());
        }
        let t = p.from(at);

        match kind {
            1 | 2 => {
                if verbose {
                    match identifier(nd, &t, size, kind == 2)? {
                        Some(dump) => hexdump = dump,
                        None => {
                            nd.print_trunc();
                            return Ok(());
                        }
                    }
                }
            }
            3 => {
                if verbose {
                    if size < 2 {
                        nd.print_trunc();
                        return Ok(());
                    }
                    let ttl = t.be_u16(0)?;
                    nd_print!(nd, ": TTL {}s", ttl);
                }
            }
            4 => {
                if verbose {
                    nd.print(": ");
                    nd.printjnp(&t, 0, size as usize)?;
                }
            }
            5 => {
                // The system name is printed without -v too.
                nd.print(": ");
                nd.printjnp(&t, 0, size as usize)?;
            }
            6 => {
                if verbose {
                    nd.print("\n\t  ");
                    nd.printjnp(&t, 0, size as usize)?;
                }
            }
            7 => {
                if verbose {
                    if size < 4 {
                        nd.print_trunc();
                        return Ok(());
                    }
                    let cap = t.be_u16(0)?;
                    let enabled = t.be_u16(2)?;
                    nd_print!(
                        nd,
                        "\n\t  System  Capabilities [{}] (0x{:04x})",
                        bits(&CAPABILITIES, cap, "none"),
                        cap
                    );
                    nd_print!(
                        nd,
                        "\n\t  Enabled Capabilities [{}] (0x{:04x})",
                        bits(&CAPABILITIES, enabled, "none"),
                        enabled
                    );
                }
            }
            8 => {
                if verbose && !management_address(nd, &t, size)? {
                    nd.print_trunc();
                    return Ok(());
                }
            }
            127 => {
                if verbose {
                    if size < 3 {
                        nd.print_trunc();
                        return Ok(());
                    }
                    let oui = t.be_u24(0)?;
                    let name = nd::tok(&OUI_VALUES, oui).unwrap_or("Unknown");
                    nd_print!(nd, ": OUI {} (0x{:06x})", name, oui);
                    hexdump = match oui {
                        0x0080c2 => private_8021(nd, &t, size)?,
                        0x00120f => private_8023(nd, &t, size)?,
                        0x00005e => private_iana(nd, &t, size)?,
                        0x0012bb => private_tia(nd, &t, size)?,
                        0x001b21 => private_dcbx(nd, &t, size)?,
                        _ => true,
                    };
                }
            }
            _ => hexdump = true,
        }

        if nd.vflag() > 1 || (nd.vflag() != 0 && hexdump) {
            nd.print_unknown_data(p, at, "\n\t  ", size);
        }

        left -= size;
        at += size as usize;
    }
    Ok(())
}
