use pcap::{Capture, Device};
use std::sync::mpsc::TrySendError;
use std::thread;

fn main() {
    let device = Device::lookup().unwrap().unwrap();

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

    /*
     * Capture Thread
     *
     * captures packets and sends it to the queue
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

    /*
    Detection Thread

    Parses packets in queue, and sends it through detection engine
     */
    println!();
    let thread1 = thread::spawn(move || {
        loop {
            let raw_packet = rx.recv().unwrap();

            // let dest_mac = &raw_packet[0..6];
            // let src_mac = &raw_packet[6..11];
            let ethernet_type = u16::from_be_bytes([raw_packet[12], raw_packet[13]]);

            println!("destination MAC address: {}", get_mac(&raw_packet[0..6]));
            println!("source MAC address: {}", get_mac(&raw_packet[6..12]));

            match ethernet_type {
                0x800 => println!("IPv4"),
                0x86DD => println!("IPv6"),
                _ => println!("Rest of nonsense detected"),
            }

            // println!("ethernet type: {:04X}", ethernet_type);

            println!();
        }

        // for i in 0..5 {
        //     println!("{:?}", rx.recv().unwrap()[0..7])
        // }
    });

    thread1.join().unwrap();
}

fn get_mac(raw_mac: &[u8]) -> String {
    let mac: String = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        raw_mac[0], raw_mac[1], raw_mac[2], raw_mac[3], raw_mac[4], raw_mac[5]
    );

    return mac;
}
