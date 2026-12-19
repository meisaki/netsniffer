use pcap::{Capture, Device};

fn capture(device: Device) {
    let mut cap = Capture::from_device(device)
        .unwrap()
        .promisc(true)
        .immediate_mode(true)
        .open()
        .unwrap();
    loop {
        match cap.next_packet() {
            Ok(packet) => println!("received packet! {:?}", packet),
            Err(e) => println!("Error: {:?}", e),
        }
    }
}

fn main() {
    let device = Device::lookup().unwrap().unwrap();
    capture(device);
}
