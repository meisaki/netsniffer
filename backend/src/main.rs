use pcap::{Capture, Device};
use std::sync::mpsc::TrySendError;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::tables::DetectionTables;

mod detector;
mod parser;
mod tables;

fn main() {
    let device = Device::lookup().unwrap().unwrap();

    let mut tables = DetectionTables::default();

    // promisc = grab all the packets passing through
    // immediate_mode = do not batch packets, and deliver them straight away
    // timeout = time to wait for packets, and throw timeout error if no packets after that time
    let mut cap = Capture::from_device(device)
        .unwrap()
        .promisc(true)
        .immediate_mode(true)
        .timeout(1000)
        .open()
        .unwrap();

    // set bound at 1000 to avoid infinite growth
    let (tx, rx) = std::sync::mpsc::sync_channel(1000);

    /* Capture Thread

    Captures packets and sends it to the queue
     */
    thread::spawn(move || {
        loop {
            match cap.next_packet() {
                Ok(packet) => {
                    let owned_packet = packet.to_vec();
                    match tx.try_send(owned_packet) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            println!("Queue full, dropping packet");
                        }
                        Err(_) => {}
                    }
                }
                Err(pcap::Error::TimeoutExpired) => continue,
                other => println!("Capture Error: {:?}", other),
            }
        }
    });

    /* Detection Thread

    Parses packets in queue, and sends it through detection engine
     */
    let thread1 = thread::spawn(move || {
        loop {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let raw_packet = rx.recv().unwrap();

            // let dest_mac = &raw_packet[0..6];
            // let src_mac = &raw_packet[6..11];
            let ethernet_type = u16::from_be_bytes([raw_packet[12], raw_packet[13]]);
            let ip_packets = &raw_packet[14..];

            match ethernet_type {
                0x800 => {
                    //IPv4;
                    let Some(packet) = parser::parse_v4(ip_packets, timestamp) else {
                        continue;
                    };

                    detector::detect(&packet, &mut tables);
                }
                0x86DD => {
                    //IPv6
                    let Some(packet) = parser::parse_v6(ip_packets, timestamp) else {
                        continue;
                    };
                    detector::detect(&packet, &mut tables);
                }
                0x806 => {
                    //ARP
                }
                other => {
                    println!("None implemented code detected. code: 0x{:X}", other)
                }
            }
        }
    });

    thread1.join().unwrap();
}
