//! Chapter 9: Manav tries to move Ira's endpoint to his own address. From
//! a capture of the station Wi-Fi (Ekta's log) he takes Ira's last sealed
//! letter (type 4) to Raghav's box and posts, from his own machine:
//!   --junk    a letter with her receiver index and a counter far ahead,
//!             and 32 random bytes where the seal should be;
//!   --replay  her letter itself, byte for byte, a copy.
//! He posts it --times N (default 1), one every 100 ms (a junk letter's
//! counter goes up by one each time), and listens until 2 s after the
//! last: anything Raghav's box sends to his address is counted.
//!   ch09_hijack CAPTURE.pcap --to IP:PORT --send-from IP:PORT
//!               --junk|--replay [--times N]
//! Learning code, for the book's lab.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use pouch::keys::Random;

/// From, to and the UDP payload of each frame in a classic pcap file.
type Letter = (SocketAddr, SocketAddr, Vec<u8>);

fn letters(pcap: &[u8]) -> Result<Vec<Letter>, String> {
    if pcap.len() < 24 || pcap[..4] != [0xd4, 0xc3, 0xb2, 0xa1] {
        return Err("not a little-endian pcap file".into());
    }
    let le = |b: &[u8]| u32::from_le_bytes(b[..4].try_into().expect("4"));
    let (mut out, mut at) = (vec![], 24);
    while at + 16 <= pcap.len() {
        let len = le(&pcap[at + 8..]) as usize;
        let f = pcap.get(at + 16..at + 16 + len).ok_or("cut short")?;
        at += 16 + len;
        if f.len() < 42 || f[12..14] != [0x08, 0x00] || f[23] != 17 {
            continue; // Ethernet, then IPv4 carrying UDP only
        }
        let ip = |o: usize| [f[o], f[o + 1], f[o + 2], f[o + 3]];
        let udp = &f[14 + usize::from(f[14] & 15) * 4..];
        let port = |o: usize| u16::from_be_bytes([udp[o], udp[o + 1]]);
        let from = SocketAddr::from((ip(26), port(0)));
        let to = SocketAddr::from((ip(30), port(2)));
        out.push((from, to, udp[8..].to_vec()));
    }
    Ok(out)
}

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let get = |name: &str| {
        let i = a.iter().position(|x| x == name)?;
        a.get(i + 1).map(String::as_str)
    };
    let addr = |name: &str| -> Result<SocketAddr, String> {
        let v = get(name).ok_or(format!("{name} IP:PORT"))?;
        v.parse().map_err(|_| format!("{name}: '{v}'"))
    };
    let pcap = a.first().ok_or("usage: ch09_hijack CAPTURE.pcap ...")?;
    let (to, me) = (addr("--to")?, addr("--send-from")?);
    let all = letters(&std::fs::read(pcap).map_err(|e| e.to_string())?)?;
    let (ifrom, _, theirs) = all
        .iter()
        .rev()
        .find(|(_, t, m)| *t == to && m.len() >= 32 && m[0] == 4)
        .ok_or("no sealed letter to Raghav's box in Ekta's log")?;
    let index = u32::from_le_bytes(theirs[4..8].try_into().expect("4"));
    let counter = u64::from_le_bytes(theirs[8..16].try_into().expect("8"));
    println!(
        "Manav: in Ekta's log, a sealed letter from {ifrom} to {to}, {} \
         bytes, receiver index {index:#010x}, counter {counter}",
        theirs.len()
    );
    let msg = if a.iter().any(|x| x == "--junk") {
        let mut m = theirs[..16].to_vec();
        m[8..16].copy_from_slice(&(counter + 1000).to_le_bytes());
        let mut junk = [0u8; 32];
        Random::from_env(3)?.fill(&mut junk);
        m.extend_from_slice(&junk);
        println!(
            "Manav: sent from {me}: {} bytes, type 4, index {index:#010x}, \
             counter {}, then 32 random bytes (no seal he could make)",
            m.len(),
            counter + 1000
        );
        m
    } else {
        println!(
            "Manav: sent from {me}: her letter again, {} bytes, byte for \
             byte (counter {counter})",
            theirs.len()
        );
        theirs.clone()
    };
    let times: u64 = get("--times")
        .map_or(Ok(1), str::parse)
        .map_err(|_| "--times N")?;
    let sock = UdpSocket::bind(me).map_err(|e| format!("bind {me}: {e}"))?;
    let mut got = 0;
    let mut buf = [0u8; 2048];
    let start = Instant::now();
    let mut sent = 0;
    let mut msg = msg;
    let until = start + Duration::from_millis(100 * times + 2000);
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        if sent < times && start.elapsed() >= Duration::from_millis(100 * sent)
        {
            sock.send_to(&msg, to).map_err(|e| e.to_string())?;
            sent += 1;
            if msg.len() == 48 && msg[16..] != theirs[16..] {
                let c = u64::from_le_bytes(msg[8..16].try_into().expect("8"));
                msg[8..16].copy_from_slice(&(c + 1).to_le_bytes());
            }
        }
        let left = left.min(Duration::from_millis(20));
        sock.set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .map_err(|e| e.to_string())?;
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                got += 1;
                if got <= 3 {
                    println!(
                        "Manav got: {n} bytes from {from}, type {}",
                        buf[0]
                    );
                }
            }
            Err(_) => continue,
        }
    }
    println!("Manav: posted {sent}; letters back to {me}: {got}");
    Ok(())
}
