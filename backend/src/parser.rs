use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::tables::{ParsedPacket, Protocol};

// pub fn get_mac(raw_mac: &[u8]) -> String {
//     let mac: String = format!(
//         "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
//         raw_mac[0], raw_mac[1], raw_mac[2], raw_mac[3], raw_mac[4], raw_mac[5]
//     );

//     return mac;
// }

pub fn parse_v4(raw_ip: &[u8], timestamp: u64) -> Option<ParsedPacket> {
    let header_len = ((raw_ip[0] & 0x0F) as usize) * 4;

    if header_len < 20 || raw_ip.len() < header_len {
        // println!("issue with IPv4 header");
        return None;
    }

    let protocol = raw_ip[9];
    let src_ip: Ipv4Addr = Ipv4Addr::from_octets(raw_ip[12..16].try_into().unwrap());
    let dest_ip: Ipv4Addr = Ipv4Addr::from_octets(raw_ip[16..20].try_into().unwrap());

    // println!("source IP address: {}", src_ip);
    // println!("destination IP address: {}", dest_ip);

    // print!("Protocol: ");
    match protocol {
        // 1 => {
        //     println!("ICMP");
        //     parse_icmpv4(&raw_ip[20..]);
        // }
        // 2 => {
        //     println!("IGMP");
        //     parse_icmpv4(&raw_ip[20..]);
        // }
        6 => {
            // println!("TCP");

            let result: Option<(u16, u16, u8)> = parse_tcp(&raw_ip[header_len..]);
            if result.is_none() {
                return None;
            }
            let (src_port, dest_port, flags) = result.unwrap();

            let x = ParsedPacket {
                src_ip: IpAddr::from(src_ip),
                dest_ip: IpAddr::from(dest_ip),
                src_port: src_port,
                dest_port: dest_port,
                protocol: Protocol::TCP,
                flags: flags,
                timestamp: timestamp,
            };

            return Some(x);
        }
        17 => {
            // println!("UDP");

            let result: Option<(u16, u16)> = parse_udp(&raw_ip[header_len..]);
            if result.is_none() {
                return None;
            }
            let (src_port, dest_port) = result.unwrap();

            let x = ParsedPacket {
                src_ip: IpAddr::from(src_ip),
                dest_ip: IpAddr::from(dest_ip),
                src_port: src_port,
                dest_port: dest_port,
                protocol: Protocol::UDP,
                flags: 0,
                timestamp: 0,
            };

            return Some(x);
        }
        other => {
            println!("protocol not implemented: {}", other);
            return None;
        }
    }
}

pub fn parse_v6(raw_ip: &[u8], timestamp: u64) -> Option<ParsedPacket> {
    if raw_ip.len() < 40 {
        // println!("issue with IPv6 header");
        return None;
    }

    let next_header = raw_ip[6];
    let src_ip = Ipv6Addr::from_octets(raw_ip[8..24].try_into().unwrap());
    let dest_ip = Ipv6Addr::from_octets(raw_ip[24..40].try_into().unwrap());

    // println!("source IP address: {}", src_ip);
    // println!("destination IP address: {}", dest_ip);

    match next_header {
        // 1 => {
        //     println!("Protocol: ICMPv4");
        //     parse_icmpv4(&raw_ip[40..]);
        // }
        6 => {
            // println!("Protocol: TCP");

            let result: Option<(u16, u16, u8)> = parse_tcp(&raw_ip[40..]);
            if result.is_none() {
                return None;
            }
            let (src_port, dest_port, flags) = result.unwrap();

            let x = ParsedPacket {
                src_ip: IpAddr::from(src_ip),
                dest_ip: IpAddr::from(dest_ip),
                src_port: src_port,
                dest_port: dest_port,
                protocol: Protocol::TCP,
                flags: flags,
                timestamp: timestamp,
            };

            return Some(x);
        }
        17 => {
            // println!("Protocol: UDP");
            let result: Option<(u16, u16)> = parse_udp(&raw_ip[40..]);
            if result.is_none() {
                return None;
            }
            let (src_port, dest_port) = result.unwrap();

            let x = ParsedPacket {
                src_ip: IpAddr::from(src_ip),
                dest_ip: IpAddr::from(dest_ip),
                src_port: src_port,
                dest_port: dest_port,
                protocol: Protocol::UDP,
                flags: 0,
                timestamp: 0,
            };
            return Some(x);
        }
        // 58 => {
        //     println!("Protocol: ICMPv6");
        //     parse_icmpv6(&raw_ip[40..]);
        // }
        other => {
            println!("protocol not implemented: {}", other);
            return None;
        }
    }
}

fn parse_tcp(raw_tcp: &[u8]) -> Option<(u16, u16, u8)> {
    if raw_tcp.len() < 20 {
        // println!("issue with TCP header");
        return None;
    }

    let src_port = ((raw_tcp[0] as u16) << 8) | raw_tcp[1] as u16;
    let dest_port = ((raw_tcp[2] as u16) << 8) | raw_tcp[3] as u16;
    let flags = raw_tcp[13];

    // println!("source port: {}", src_port);
    // println!("destination port: {}", dest_port);

    // if flags & 0b00010000 > 0 {
    //     println!("ACK flag raised")
    // }

    // if flags & 0b00000010 > 0 {
    //     println!("SYN flag raised")
    // }

    return Some((src_port, dest_port, flags));
}

fn parse_udp(raw_udp: &[u8]) -> Option<(u16, u16)> {
    if raw_udp.len() < 8 {
        // println!("issue with UDP header");
        return None;
    }

    let src_port = ((raw_udp[0] as u16) << 8) | raw_udp[1] as u16;
    let dest_port = ((raw_udp[2] as u16) << 8) | raw_udp[3] as u16;

    // println!("source port: {}", src_port);
    // println!("destination port: {}", dest_port);
    return Some((src_port, dest_port));
}

// fn parse_icmpv4(raw_icmp: &[u8]) {
//     if raw_icmp.len() < 8 {
//         // println!("issue with ICMP header");
//         return;
//     }

//     let icmp_type = raw_icmp[0];
//     let icmp_code = raw_icmp[1];

//     // match icmp_type {
//     // 0 => println!("ECHO reply"),
//     //     3 => {
//     //         print!("Destination Unreachable: ");
//     //         match icmp_code {
//     //             1 => println!("Destination host unreachable"),
//     //             2 => println!("Destination protocol unreachable"),
//     //             3 => println!("Destination port unreachable"),
//     //             4 => println!("Fragmentation required, and DF flag set"),
//     //             5 => println!("Source route failed"),
//     //             6 => println!("Destination network unknown"),
//     //             7 => println!("Destination host unknown"),
//     //             8 => println!("Source host isolated"),
//     //             9 => println!("Network administratively prohibited"),
//     //             10 => println!("Host administratively prohibited"),
//     //             11 => println!("Network unreachable for ToS"),
//     //             12 => println!("Host unreachable for ToS"),
//     //             13 => println!("Communication administratively prohibited"),
//     //             14 => println!("Host Precedence Violation"),
//     //             15 => println!("Precedence cutoff in effect"),
//     //             _ => {}
//     //         }
//     //     }
//     //     5 => println!("Redirect Message"),
//     //     8 => println!("Echo Request"),
//     //     other => println!("Unimplemented ICMP type: {}", other),
//     // }
// }

// fn parse_icmpv6(raw_icmp: &[u8]) {
//     if raw_icmp.len() < 4 {
//         println!("issue with ICMP header");
//         return;
//     }

//     let icmp_type = raw_icmp[0];
//     let icmp_code = raw_icmp[1];

//     // match icmp_type {
//     //     1 => {
//     //         print!("Destination Unreachable: ");
//     //         match icmp_code {
//     //             0 => println!("no route to destination"),
//     //             1 => println!("communication with destination administratively prohibited"),
//     //             2 => println!("beyond scope of source address"),
//     //             3 => println!("address unreachable"),
//     //             4 => println!("port unreachable"),
//     //             5 => println!("source address failed ingress/egress policy"),
//     //             6 => println!("reject route to destination"),
//     //             7 => println!("Error in Source Routing Header"),
//     //             _ => {}
//     //         }
//     //     }
//     //     2 => println!("Packet too big"),
//     //     3 => {
//     //         print!("Time exceeded");
//     //         match icmp_code {
//     //             0 => println!("hop limit exceeded in transit"),
//     //             1 => println!("fragment reassembly time exceeded"),
//     //             _ => {}
//     //         }
//     //     }
//     //     4 => {
//     //         print!("Parameter problem: ");
//     //         match icmp_code {
//     //             0 => println!("erroneous header field encountered"),
//     //             1 => println!("unrecognized Next Header type encountered"),
//     //             2 => println!("unrecognized IPv6 option encountered"),
//     //             _ => {}
//     //         }
//     //     }
//     //     128 => println!("Echo Request"),
//     //     129 => println!("Echo Reply"),
//     //     133 => println!("Router Solicitation"),
//     //     134 => println!("Router Advertisement"),
//     //     135 => println!("Neighbor Solicitation"),
//     //     136 => println!("Neighbor Advertisement"),
//     //     137 => println!("Redirect Message"),
//     //     161 => {
//     //         print!("Extended Echo Reply: ");
//     //         match icmp_code {
//     //             0 => println!("No Error"),
//     //             1 => println!("Malformed Query"),
//     //             2 => println!("No Such Interface"),
//     //             3 => println!("No Such Table Entry"),
//     //             4 => println!("Multiple Interfaces Satisfy Query"),
//     //             _ => {}
//     //         }
//     //     }
//     //     other => println!("Unimplemented ICMv6 type: {}", other),
//     // }
// }
