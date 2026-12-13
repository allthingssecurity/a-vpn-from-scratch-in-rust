//! Chapter 8: Manav's flood, for the lab VM only. Letters 1 to Raghav's
//! box, each with a fitting mac1 (anyone who knows his public key can make
//! one) and random bytes inside, each from a made-up address in
//! 203.0.113.0/24 and a made-up port. Manav writes whole IPv4 packets
//! (chapter 1's `packet::build`) into a TUN device (chapter 2), so the
//! made-up "from" goes out on the wire as it is. Whatever comes back to
//! those addresses (the lab routes them to the same TUN) is counted.
//!   ch08_flood --tun NAME --to IP:PORT --peer-key B64 --rate N --for S
//!              [--from-ip IP]   every letter from this one address
//!                               (random ports), instead of 203.0.113.x
//! Needs root for the TUN device. Learning code, for the book's lab.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use pouch::keys::{Random, unbase64};
use pouch::tun::{self, Tun};
use pouch::{blake2s, messages, packet};

static REPLIES: AtomicU64 = AtomicU64::new(0);
static OTHER: AtomicU64 = AtomicU64::new(0);

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let get = |name: &str| -> Result<&str, String> {
        let i = a.iter().position(|x| x == name).ok_or(format!("{name}?"))?;
        a.get(i + 1)
            .map(String::as_str)
            .ok_or(format!("{name} VALUE"))
    };
    let dev = Tun::open(get("--tun")?, false)?;
    let to: SocketAddrV4 = get("--to")?.parse().map_err(|_| "--to IP:PORT")?;
    let mac1_key = messages::mac1_key(&unbase64(get("--peer-key")?)?);
    let rate: u64 = get("--rate")?.parse().map_err(|_| "--rate N")?;
    let secs: u64 = get("--for")?.parse().map_err(|_| "--for S")?;
    let mut rng = Random::Seeded(8);
    let one: Option<Ipv4Addr> = match get("--from-ip") {
        Ok(ip) => Some(ip.parse().map_err(|_| "--from-ip IP")?),
        Err(_) => None,
    };
    // a second for the lab script to give the new card its routes
    std::thread::sleep(Duration::from_secs(1));
    std::thread::scope(|s| {
        s.spawn(|| count_replies(&dev));
        let start = Instant::now();
        let (mut sent, mut failed) = (0u64, 0u64);
        let (mut seen, mut ips) = (HashSet::new(), HashSet::new());
        let mut card = [0u8; 4 + 176];
        while start.elapsed() < Duration::from_secs(secs) {
            let due = rate * start.elapsed().as_micros() as u64 / 1_000_000;
            while sent < due {
                let r = rng.key();
                let from = SocketAddrV4::new(
                    // r[3]: a key's first and last bytes are clamped
                    one.unwrap_or(Ipv4Addr::new(203, 0, 113, 1 + r[3] % 254)),
                    1024 + u16::from_le_bytes([r[1], r[2]]) % 64512,
                );
                seen.insert(from);
                ips.insert(*from.ip());
                let mut m = [0u8; messages::INITIATION_LEN];
                m[0] = messages::INITIATION;
                m[4..8].copy_from_slice(&r[4..8]);
                m[8..40].copy_from_slice(&rng.key()); // "a fresh public key"
                m[40..72].copy_from_slice(&rng.key()); // junk where the
                m[72..104].copy_from_slice(&rng.key()); // sealed parts go
                m[104..116].copy_from_slice(&r[8..20]);
                let mac1 = blake2s::mac(&mac1_key, &m[..116]);
                m[116..132].copy_from_slice(&mac1); // mac2 stays zero
                let p = packet::build(from, to, &m);
                let n = tun::HEADER_LEN + p.len();
                // macOS's utun wants its 4-byte family header (2: IPv4)
                card[..tun::HEADER_LEN]
                    .copy_from_slice(&[0, 0, 0, 2][..tun::HEADER_LEN]);
                card[tun::HEADER_LEN..n].copy_from_slice(&p);
                if dev.write(&card[..n]).is_err() {
                    failed += 1;
                }
                sent += 1;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        let t = start.elapsed().as_secs_f64();
        std::thread::sleep(Duration::from_millis(300));
        println!(
            "Manav: {sent} letters 1 in {t:.1} s ({:.0} a second), from {} \
             made-up addresses ({} address-and-port pairs) {}; 148 bytes \
             each, 176 on the wire; {failed} not written",
            sent as f64 / t,
            ips.len(),
            seen.len(),
            match one {
                Some(ip) => format!("(every one {ip}, someone else's)"),
                None => "in 203.0.113.0/24".into(),
            }
        );
        println!(
            "Manav: back to those made-up addresses came {} cookie replies \
             (64 bytes each) and {} other letters",
            REPLIES.load(Relaxed),
            OTHER.load(Relaxed)
        );
        std::process::exit(0)
    })
}

/// Everything routed back to 203.0.113.0/24 arrives on the same TUN.
fn count_replies(dev: &Tun) {
    let mut buf = [0u8; 2048];
    while let Ok(n) = dev.read(&mut buf) {
        let p = buf[..n].get(tun::HEADER_LEN..).unwrap_or(&[]);
        if p.len() < 28 || p[0] >> 4 != 4 || p[9] != 17 {
            continue;
        }
        let udp = &p[usize::from(p[0] & 15) * 4..];
        let payload = &udp[8.min(udp.len())..];
        if payload.len() == 64 && payload[0] == 3 {
            REPLIES.fetch_add(1, Relaxed);
        } else {
            OTHER.fetch_add(1, Relaxed);
        }
    }
}
