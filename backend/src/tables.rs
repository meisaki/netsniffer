use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
};

pub const SYN: u8 = 0b0000_0010;
pub const ACK: u8 = 0b0001_0000;
pub const SYN_ACK: u8 = SYN | ACK;

#[derive(Default)]
pub struct DetectionTables {
    pub port_scan: HashMap<HostPair, VecDeque<PortHit>>,
    pub connections: HashMap<ConKey, ConState>,
    pub syn_flood: HashMap<IpAddr, SynStats>,
}

/* port scan */
#[derive(PartialEq, Eq, Hash)]
pub struct HostPair {
    pub src_ip: IpAddr,
    pub dest_ip: IpAddr,
}
pub struct PortHit {
    pub timestamp: u64,
    pub dest_port: u16,
}

/* Connections */
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct ConKey {
    pub src_ip: IpAddr,
    pub dest_ip: IpAddr,
    pub src_port: u16,
    pub dest_port: u16,
}
pub struct ConState {
    pub status: Status,
    pub first: u64,
    pub last: u64,
}
#[derive(PartialEq, Eq)]
pub enum Status {
    SynSent,
    SynAckReceived,
    Connected,
}

/* Syn Flood */
#[derive(Debug, Default, Clone, Copy)]
pub struct SynStats {
    pub total_syns: u16,
    pub complete_cons: u16,
}

/** table3: DNS anomalies
 * key: source_ip, base_domain
 * value: [subdomains], [nxdomains], [beacons]
 */

pub enum Protocol {
    TCP,
    UDP,
    ICMP,
}
pub struct ParsedPacket {
    pub src_ip: IpAddr,
    pub dest_ip: IpAddr,
    pub src_port: u16,
    pub dest_port: u16,
    pub protocol: Protocol,
    pub flags: u8,
    pub timestamp: u64,
}
