use crate::tables::{
    ACK, ConKey, ConState, DetectionTables, HostPair, ParsedPacket, PortHit, SYN, SYN_ACK, Status,
    SynStats,
};
use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    net::IpAddr,
};

// configurables
const PORT_WINDOW: usize = 5;
const PORT_THRESHOLD: usize = 10;
const FLOOD_THRESHOLD: usize = 90;
const MIN_SYNS: u16 = 10;

pub fn detect(packet: &ParsedPacket, tables: &mut DetectionTables) {
    detect_portscan(packet, &mut tables.port_scan);
    detect_synflood(packet, &mut tables.connections, &mut tables.syn_flood);
}

fn detect_portscan(packet: &ParsedPacket, table: &mut HashMap<HostPair, VecDeque<PortHit>>) {
    let key = HostPair {
        src_ip: packet.src_ip,
        dest_ip: packet.dest_ip,
    };
    let val = PortHit {
        timestamp: packet.timestamp,
        dest_port: packet.dest_port,
    };

    let queue = table.entry(key).or_default();
    queue.push_back(val);

    // remove entries X seconds older than the timed window
    while packet.timestamp - queue.front().unwrap().timestamp > PORT_WINDOW as u64 {
        queue.pop_front();
    }

    // get the number of unique ports in the queue
    let port_count = queue
        .iter()
        .map(|e| e.dest_port)
        .collect::<HashSet<_>>()
        .len();

    if port_count > PORT_THRESHOLD {
        // send alert
        println!("port scan detected");
    }
}

fn detect_synflood(
    packet: &ParsedPacket,
    connections: &mut HashMap<ConKey, ConState>,
    syn_stats: &mut HashMap<IpAddr, SynStats>,
) {
    let flags = packet.flags & SYN_ACK;

    match flags {
        SYN => {
            let key = ConKey {
                src_ip: packet.src_ip,
                dest_ip: packet.dest_ip,
                src_port: packet.src_port,
                dest_port: packet.dest_port,
            };
            let Entry::Vacant(e) = connections.entry(key) else {
                // if entry already exists, then this is a re-transmit attempt so ignore it
                return;
            };
            e.insert(ConState {
                status: Status::SynSent,
                first: packet.timestamp,
                last: packet.timestamp,
            });
            let v = syn_stats.entry(key.dest_ip).or_default();
            v.total_syns += 1;

            if v.total_syns >= MIN_SYNS
                && (v.complete_cons as f64 / v.total_syns as f64) < FLOOD_THRESHOLD as f64
            {
                // send alert
                println!("syn flood detected: {}", key.dest_ip);
            }
        }
        ACK => {
            let key = ConKey {
                src_ip: packet.src_ip,
                dest_ip: packet.dest_ip,
                src_port: packet.src_port,
                dest_port: packet.dest_port,
            };
            let Some(state) = connections.get_mut(&key) else {
                // if entry does not exist, this is a lone ack, so ignore it.
                return;
            };
            if state.status == Status::SynAckReceived {
                state.status = Status::Connected;
                if let Some(v) = syn_stats.get_mut(&key.dest_ip) {
                    v.complete_cons += 1;
                }
            }
            state.last = packet.timestamp;
        }
        SYN_ACK => {
            let key = ConKey {
                src_ip: packet.dest_ip,
                dest_ip: packet.src_ip,
                src_port: packet.dest_port,
                dest_port: packet.src_port,
            };
            let Some(state) = connections.get_mut(&key) else {
                // if entry does not exist, this is a lone ack, so ignore it.
                return;
            };
            if state.status == Status::SynSent {
                state.status = Status::SynAckReceived;
            }
            state.last = packet.timestamp;
        }
        _ => {}
    }
}
