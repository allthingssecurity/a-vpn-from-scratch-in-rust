//! Chapter 16: Manav's fuzzer. Every door where bytes from outside come
//! in (letters 1, 2 and 3, transport letters, the pq round's letters,
//! STUN, the inner packet, the relay's frames, the meeting point's lines,
//! the coordination server's invitation, view and sealed talk, the rules
//! file and the config file) gets a valid example, changed at random: bits
//! flipped, bytes changed, cut, stretched or spliced, or plain random
//! bytes. Each input goes in under catch_unwind; a panic is counted and
//! its input printed in hex. Standard library only; the randomness is a
//! seeded splitmix64, so the same seed gives the same inputs.
//!   ch16_fuzz [INPUTS_PER_DOOR] [SEED]
//! Learning code, for the book's lab: a quick random fuzzer, not a
//! coverage-guided one.

use std::io::Cursor;
use std::net::{SocketAddr, SocketAddrV4};
use std::panic::{self, AssertUnwindSafe};
use std::time::Instant;

use pouch::keys::Random;
use pouch::noise::KeyPair;
use pouch::{config, cookie, coord, messages, packet, pqpsk, punch};
use pouch::{relay, routing, stun, transport, x25519};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// One changed copy of `seed`: 1 to 4 changes, or random bytes.
fn mutate(r: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut m = seed.to_vec();
    if r.below(16) == 0 {
        let n = r.below(seed.len() * 2 + 8);
        return (0..n).map(|_| r.next() as u8).collect();
    }
    for _ in 0..1 + r.below(4) {
        let at = r.below(m.len());
        match r.below(7) {
            0 if !m.is_empty() => m[at] ^= 1 << r.below(8),
            1 if !m.is_empty() => m[at] = r.next() as u8,
            2 if !m.is_empty() => {
                m[at] = [0, 0xff, 0x7f, 0x80, 1][r.below(5)];
            }
            3 => m.truncate(at), // cut short
            4 => m.insert(at.min(m.len()), r.next() as u8),
            5 => m.extend((0..r.below(64)).map(|_| r.next() as u8)),
            _ if m.len() > 1 => {
                m.remove(at);
            }
            _ => {}
        }
    }
    m
}

/// 132..=147 for the positions that are true.
fn ranges(at: &[bool]) -> String {
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < at.len() {
        if at[i] {
            let j = (i..at.len()).find(|&j| !at[j]).unwrap_or(at.len());
            out.push(if j - 1 > i {
                format!("{}-{}", i, j - 1)
            } else {
                format!("{i}")
            });
            i = j;
        } else {
            i += 1;
        }
    }
    out.join(", ")
}

/// One door's check: true if the input was accepted.
type Run<'a> = Box<dyn FnMut(&[u8]) -> bool + 'a>;

struct Door<'a> {
    name: &'static str,
    /// a letter of fixed fields (where accepted changes are reported)
    binary: bool,
    seed: Vec<u8>,
    run: Run<'a>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let per: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1_000);
    let seed: u64 =
        args.get(2).and_then(|s| s.parse().ok()).unwrap_or(20261213);
    let mut rng = Rng(seed);
    let mut os = Random::Seeded(seed);
    let raghav = KeyPair::from_private(x25519::clamp([2; 32]));
    let ira = KeyPair::from_private(x25519::clamp([1; 32]));
    let ts = messages::timestamp(1_797_120_000, 0);
    let e = KeyPair::from_private(x25519::clamp([3; 32]));
    let (letter1, mut ira_hs) =
        messages::initiation(&ira, &raghav.public, e.clone(), 7, ts)
            .expect("letter 1");
    let mut hello =
        messages::read_initiation(&raghav, &letter1).expect("opens");
    let e2 = KeyPair::from_private(x25519::clamp([4; 32]));
    let (letter2, _) =
        messages::response(&mut hello, &e2, 9).expect("letter 2");
    let ira_at: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let mut checker = cookie::Checker::new(&raghav.public);
    let letter3 = checker.reply(&letter1, ira_at, 0, &mut os);
    let mut jar = cookie::Jar::new(&raghav.public);
    let key = [5u8; 32];
    let inner = packet::build(
        "10.9.0.1:49524".parse::<SocketAddrV4>().unwrap(),
        "10.9.0.2:8081".parse::<SocketAddrV4>().unwrap(),
        b"Revati's card, proof v7: gold on ivory, 300 copies",
    );
    let letter4 = transport::seal(&key, 9, 3, &inner, 1420).unwrap();
    let id = [6u8; 12];
    let mut pq = vec![1, 0, 0, 0, 1, 0, 0, 0];
    pq.extend([7u8; 1184]);
    let invite = coord::Invitation {
        coord: "192.0.2.50:7705".parse().unwrap(),
        coord_key: [8; 32],
        admin_key: [9; 32],
        token: [10; 16],
    };
    let mut sealer = coord::Sealer::new([11; 32]);
    let sealed = coord::Sealer::new([11; 32]).seal(b"register 7");
    let view = "register 7\nme ira-laptop ira 10.9.0.1 pouch \
                AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
                stun 192.0.2.50:3478\n";
    let rules = "group family = press-pc ira-laptop\n\
                 ira -> family kusum-pc\nsudha -> press-pc tcp/8081\n";
    let conf = include_str!("../../ch09-roaming/ira-full.conf");

    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut doors: Vec<Door> = vec![
        Door {
            name: "letter 1 (148 bytes)",
            binary: true,
            seed: letter1.to_vec(),
            run: Box::new(|m| messages::read_initiation(&raghav, m).is_ok()),
        },
        Door {
            name: "letter 1, mac1 refitted",
            binary: true,
            seed: letter1.to_vec(),
            run: Box::new(|m| {
                // Manav knows Raghav's public key, so his mac1 fits
                // (chapter 8) and the letter reaches the X25519 work.
                let mut m = m.to_vec();
                if m.len() == 148 {
                    let k = messages::mac1_key(&raghav.public);
                    let mac = pouch::blake2s::mac(&k, &m[..116]);
                    m[116..132].copy_from_slice(&mac);
                }
                messages::read_initiation(&raghav, &m).is_ok()
            }),
        },
        Door {
            name: "letter 2 (92 bytes)",
            binary: true,
            seed: letter2.to_vec(),
            run: Box::new(|m| {
                messages::read_response(&mut ira_hs, &ira, 7, m).is_ok()
            }),
        },
        Door {
            name: "letter 3, cookie reply (64)",
            binary: true,
            seed: letter3.to_vec(),
            run: Box::new(|m| {
                let mut l1 = letter1;
                jar.sending(&mut l1, 0);
                jar.received(m, 0).is_ok()
            }),
        },
        Door {
            name: "letter 4, transport",
            binary: true,
            seed: letter4.clone(),
            run: Box::new(|m| {
                let _ = transport::outside(m);
                match transport::open(&key, m) {
                    Ok(p) => transport::unpad(&p).is_ok(),
                    Err(_) => false,
                }
            }),
        },
        Door {
            name: "mac1 and mac2, called direct",
            binary: false,
            seed: letter1.to_vec(),
            run: Box::new(|m| {
                let a = messages::mac1_fits(m, &raghav.public);
                let b = checker.mac2_fits(m, ira_at, 0, &mut os);
                a || b
            }),
        },
        Door {
            name: "pq round letter",
            binary: true,
            seed: pq,
            run: Box::new(|m| pqpsk::read(m).is_ok()),
        },
        Door {
            name: "STUN message",
            binary: true,
            seed: stun::response(&id, ira_at),
            run: Box::new(|m| {
                let _ = stun::classic_request(m);
                match stun::parse(m) {
                    Ok(s) => stun::mapped(&s).is_ok(),
                    Err(_) => false,
                }
            }),
        },
        Door {
            name: "inner packet (IPv4, UDP)",
            binary: false,
            seed: inner.clone(),
            run: Box::new(|m| {
                let _ = packet::describe(m);
                let _ = (routing::source(m), routing::destination(m));
                let _ = coord::ports_of(m);
                let a = coord::Ports::Any;
                let _ = coord::filter_allows(a, coord::Ports::Tcp(8081), m);
                packet::parse(m).is_ok()
            }),
        },
        Door {
            name: "relay frame",
            binary: false,
            seed: relay::frame(2, &[&[12; 32], &letter4]),
            run: Box::new(|m| match relay::read_frame(&mut Cursor::new(m)) {
                Ok((_, p)) => relay::split_key(&p).is_ok(),
                Err(_) => false,
            }),
        },
        Door {
            name: "meeting point's line",
            binary: false,
            seed: b"meet ira 192.0.2.1:51820 raghav".to_vec(),
            run: Box::new(|m| {
                let t = text(m);
                let a = punch::parse_answer(&t).is_ok();
                punch::parse_request(&t).is_ok() || a
            }),
        },
        Door {
            name: "invitation",
            binary: false,
            seed: invite.encode().into_bytes(),
            run: Box::new(|m| coord::Invitation::decode(&text(m)).is_ok()),
        },
        Door {
            name: "sealed talk with the server",
            binary: false,
            seed: sealed,
            run: Box::new(|m| sealer.open(m).is_ok()),
        },
        Door {
            name: "register view",
            binary: false,
            seed: view.as_bytes().to_vec(),
            run: Box::new(|m| coord::View::parse(&text(m)).is_ok()),
        },
        Door {
            name: "rules file",
            binary: false,
            seed: rules.as_bytes().to_vec(),
            run: Box::new(|m| coord::Rules::parse(&text(m)).is_ok()),
        },
        Door {
            name: "config file",
            binary: false,
            seed: conf.as_bytes().to_vec(),
            run: Box::new(|m| {
                let t = text(m);
                let _ = routing::Prefix::parse(t.trim());
                config::Config::parse(&t).is_ok()
            }),
        },
    ];

    // A panic prints nothing by itself here; the loop reports it.
    panic::set_hook(Box::new(|_| {}));
    println!(
        "Manav's fuzzer: {} doors, {per} changed inputs each, seed {seed}",
        doors.len()
    );
    let (mut all, mut crashes, t0) = (0u64, 0u64, Instant::now());
    for d in doors.iter_mut() {
        let (mut ok, mut bad, mut first) = (0u64, 0u64, None);
        // where the accepted inputs of the seed's own length differ
        let mut moved = vec![false; d.seed.len()];
        let t = Instant::now();
        for _ in 0..per {
            let m = mutate(&mut rng, &d.seed);
            match panic::catch_unwind(AssertUnwindSafe(|| (d.run)(&m))) {
                Ok(true) => {
                    ok += 1;
                    if m.len() == d.seed.len() {
                        for (i, (a, b)) in m.iter().zip(&d.seed).enumerate() {
                            moved[i] |= a != b;
                        }
                    }
                }
                Ok(false) => {}
                Err(_) => {
                    bad += 1;
                    first.get_or_insert(m);
                }
            }
        }
        all += per;
        crashes += bad;
        println!(
            "  {:<30} {per} inputs, {ok} accepted, {bad} panics, {:.1} s",
            d.name,
            t.elapsed().as_secs_f64()
        );
        if d.binary && moved.contains(&true) {
            println!(
                "    accepted with changes only in bytes {}",
                ranges(&moved)
            );
        }
        if let Some(m) = first {
            let hex: String =
                m.iter().take(48).map(|b| format!("{b:02x}")).collect();
            println!("    first panic: {} bytes: {hex}", m.len());
        }
    }
    println!(
        "Manav's fuzzer: {all} inputs, {crashes} panics, {:.0} s",
        t0.elapsed().as_secs_f64()
    );
}
