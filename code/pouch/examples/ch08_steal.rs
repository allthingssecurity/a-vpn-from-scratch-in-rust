//! Chapter 8: Manav takes a cookie from Ekta's log. He finds the first
//! cookie reply (type 3, 64 bytes) in a capture of Ira's cable and the
//! letter 1 it answered, and opens the cookie: its key is
//! Hash("cookie--" ‖ Raghav's public key), which anyone who knows that
//! public key can make. With --send-from he then posts a letter 1 of his
//! own (a fitting mac1, junk inside) whose mac2 is made with the stolen
//! cookie, and waits a second for what comes back.
//!   ch08_steal CAPTURE.pcap --peer-key B64 [--send-from IP:PORT --to IP:PORT]
//! Learning code, for the book's lab.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use pouch::keys::{Random, unbase64};
use pouch::{blake2s, cookie, messages, xchacha};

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

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let get = |name: &str| {
        let i = a.iter().position(|x| x == name)?;
        a.get(i + 1).map(String::as_str)
    };
    let pcap = a.first().ok_or("usage: ch08_steal CAPTURE.pcap ...")?;
    let raghav = unbase64(get("--peer-key").ok_or("--peer-key B64")?)?;
    let all = letters(&std::fs::read(pcap).map_err(|e| e.to_string())?)?;
    let at = all
        .iter()
        .position(|(_, _, m)| m.len() == 64 && m[0] == 3)
        .ok_or("no cookie reply in Ekta's log")?;
    let (rfrom, rto, reply) = &all[at];
    let (_, _, hello) = all[..at]
        .iter()
        .rev()
        .find(|(f, _, m)| f == rto && m.len() == 148 && m[0] == 1)
        .ok_or("no letter 1 before it")?;
    let mac1 = &hello[116..132];
    let nonce: [u8; 24] = reply[8..32].try_into().expect("24 bytes");
    let key = cookie::cookie_key(&raghav);
    let c = xchacha::open(&key, &nonce, mac1, &reply[32..])?;
    let c: [u8; 16] = c.try_into().expect("16 bytes");
    println!(
        "Manav: in Ekta's log, a cookie reply from {rfrom} to {rto}, 64 \
         bytes; with Hash(\"cookie--\" ‖ Raghav's public key) and the mac1 \
         of the letter 1 before it, it opens: cookie {}",
        hexs(&c)
    );
    let (Some(from), Some(to)) = (get("--send-from"), get("--to")) else {
        return Ok(());
    };
    let sock =
        UdpSocket::bind(from).map_err(|e| format!("bind {from}: {e}"))?;
    let mut rng = Random::Seeded(88);
    let mut m = [0u8; messages::INITIATION_LEN];
    m[0] = messages::INITIATION;
    m[4..8].copy_from_slice(&rng.index().to_le_bytes());
    for i in (8..116).step_by(4) {
        m[i..i + 4].copy_from_slice(&rng.index().to_le_bytes());
    }
    let mac1 = blake2s::mac(&messages::mac1_key(&raghav), &m[..116]);
    m[116..132].copy_from_slice(&mac1);
    let mac2 = cookie::mac2(&c, &m);
    m[132..].copy_from_slice(&mac2);
    sock.send_to(&m, to).map_err(|e| e.to_string())?;
    println!(
        "Manav: sent a letter 1 of his own from {from} to {to}, 148 bytes, \
         mac2 made with the stolen cookie"
    );
    sock.set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 256];
    match sock.recv_from(&mut buf) {
        Ok((n, f)) if n == 64 && buf[0] == 3 => println!(
            "Manav: back from {f}: a cookie reply, 64 bytes: the stolen mac2 \
             did not fit {from}"
        ),
        Ok((n, f)) => {
            println!("Manav: back from {f}: {n} bytes, type {}", buf[0])
        }
        Err(_) => println!("Manav: nothing came back within a second"),
    }
    Ok(())
}
