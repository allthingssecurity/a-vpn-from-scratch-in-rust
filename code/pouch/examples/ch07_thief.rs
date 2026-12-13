//! Chapter 7: the stolen laptop. Ekta's log (a tcpdump capture of Ira's
//! cable) and the keys pouch still held when it stopped (`pouch up
//! --dump-keys`): which of the logged letters do those keys open?
//!     cargo run -q --release --example ch07_thief KEYS-FILE CAPTURE.pcap
//! The keys file has one line per pair: index, send key, receive key (hex)
//! and the millisecond pouch made them. Only test keys, made for the book.

use pouch::transport;

/// The UDP payloads of a classic pcap file of Ethernet frames, with their
/// times in seconds.
fn letters(pcap: &[u8]) -> Result<Vec<(f64, Vec<u8>)>, String> {
    if pcap.len() < 24 || pcap[..4] != [0xd4, 0xc3, 0xb2, 0xa1] {
        return Err("not a little-endian pcap file".into());
    }
    let le = |b: &[u8]| u32::from_le_bytes(b[..4].try_into().expect("4"));
    let mut out = vec![];
    let mut at = 24;
    while at + 16 <= pcap.len() {
        let t =
            f64::from(le(&pcap[at..])) + f64::from(le(&pcap[at + 4..])) / 1e6;
        let len = le(&pcap[at + 8..]) as usize;
        let frame = pcap.get(at + 16..at + 16 + len).ok_or("cut short")?;
        at += 16 + len;
        // Ethernet 14, then IPv4 (its header length in the low 4 bits)
        if frame.len() < 14 + 20 + 8 || frame[12..14] != [0x08, 0x00] {
            continue;
        }
        let ihl = usize::from(frame[14] & 0x0f) * 4;
        let udp = &frame[14 + ihl..];
        if udp.len() > 8 {
            out.push((t, udp[8..].to_vec()));
        }
    }
    Ok(out)
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    let v: Result<Vec<u8>, _> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("x"), 16))
        .collect();
    v.map_err(|_| format!("'{s}' is not 64 hex digits"))?
        .try_into()
        .map_err(|_| "32 bytes".to_string())
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [keys, pcap] = &args[..] else {
        return Err("usage: ch07_thief KEYS-FILE CAPTURE.pcap".into());
    };
    let text = std::fs::read_to_string(keys).map_err(|e| e.to_string())?;
    let all = letters(&std::fs::read(pcap).map_err(|e| e.to_string())?)?;
    let sealed: Vec<_> =
        all.iter().filter(|(_, m)| m.first() == Some(&4)).collect();
    let t0 = all.first().map_or(0.0, |(t, _)| *t);
    let (first, last) = (
        sealed.first().map_or(0.0, |(t, _)| t - t0),
        sealed.last().map_or(0.0, |(t, _)| t - t0),
    );
    println!(
        "Ekta's log: {} letters of type 4, from {first:.1} s to {last:.1} s",
        sealed.len()
    );
    let pairs: Vec<Vec<&str>> = text
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|w| w.len() == 4)
        .collect();
    println!("the laptop still held {} pairs of keys", pairs.len());
    let mut opened = vec![false; sealed.len()];
    for w in &pairs {
        let (send, receive) = (hex32(w[1])?, hex32(w[2])?);
        let born: f64 = w[3].parse::<f64>().unwrap_or(0.0) / 1000.0;
        let (mut n, mut lo, mut hi) = (0, f64::MAX, 0.0f64);
        for (i, (t, m)) in sealed.iter().enumerate() {
            let fits = transport::open(&send, m).is_ok()
                || transport::open(&receive, m).is_ok();
            if fits {
                opened[i] = true;
                n += 1;
                lo = lo.min(t - t0);
                hi = hi.max(t - t0);
            }
        }
        if n == 0 {
            println!("  index {} (made at {born:.1} s): opens none", w[0]);
        } else {
            println!(
                "  index {} (made at {born:.1} s): opens {n}, from {lo:.1} s \
                 to {hi:.1} s",
                w[0]
            );
        }
    }
    let shut: Vec<f64> = sealed
        .iter()
        .zip(&opened)
        .filter(|(_, o)| !**o)
        .map(|((t, _), _)| t - t0)
        .collect();
    match (shut.first(), shut.last()) {
        (Some(a), Some(b)) => println!(
            "still shut: {} of {} letters, from {a:.1} s to {b:.1} s",
            shut.len(),
            sealed.len()
        ),
        _ => println!("still shut: none of {} letters", sealed.len()),
    }
    Ok(())
}
