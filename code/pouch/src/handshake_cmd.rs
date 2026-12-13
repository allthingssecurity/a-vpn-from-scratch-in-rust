//! Chapter 5's subcommands: key pairs in the format the `wg` tool uses,
//! and the handshake itself, as the initiator (Ira) or the responder
//! (Raghav), over UDP.
//!
//!   pouch genkey [NAME]        a private key (base64), from /dev/urandom;
//!                              with POUCH_SEED, a TEST key for the book
//!   pouch pubkey               private key on stdin, public key out
//!   pouch handshake --on IP:PORT --peer IP:PORT --key FILE --peer-key B64
//!   pouch handshake --listen --on IP:PORT --key FILE --peer-key B64
//!
//! Real runs use the OS's randomness and clock. POUCH_SEED and POUCH_NOW
//! replace them with a seeded source and a fixed clock, so the book's
//! bytes repeat on any machine: test runs only.

use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pouch::keys::{self, Random, base64, unbase64};
use pouch::messages::{self, INITIATION_LEN, RESPONSE_LEN, Session};
use pouch::noise::KeyPair;
use pouch::x25519;

/// Now, as seconds and nanoseconds since 1970: POUCH_NOW (seconds) for
/// the book's runs, plus `step` seconds; otherwise the real clock.
pub fn now(step: u64) -> Result<(u64, u32), String> {
    match std::env::var("POUCH_NOW") {
        Ok(s) => s
            .parse::<u64>()
            .map(|n| (n + step, 0))
            .map_err(|_| format!("POUCH_NOW: '{s}' is not a number")),
        Err(_) => {
            let t = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?;
            Ok((t.as_secs(), t.subsec_nanos()))
        }
    }
}

/// `pouch genkey [NAME]`: a fresh private key, as `wg genkey` makes one.
/// With POUCH_SEED it is a TEST key: Hash("pouch test key NAME SEED"),
/// clamped, the same on every machine, so never for anything real.
pub fn genkey(args: &[String]) -> Result<(), String> {
    let key = match std::env::var("POUCH_SEED") {
        Ok(seed) => {
            let name = args.first().map_or("", String::as_str);
            keys::test_key(name, &seed)
        }
        Err(_) => Random::Os.key(),
    };
    println!("{}", base64(&key));
    Ok(())
}

/// `pouch pubkey`: a private key on standard input, its public key out.
pub fn pubkey() -> Result<(), String> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    println!("{}", base64(&x25519::public_key(&unbase64(&text)?)));
    Ok(())
}

pub fn read_key(path: &str) -> Result<KeyPair, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(KeyPair::from_private(unbase64(&text)?))
}

pub fn short(b: &[u8]) -> String {
    let h: String = b.iter().take(4).map(|x| format!("{x:02x}")).collect();
    format!("{h}...")
}

pub fn keys_line(name: &str, s: &Session) -> String {
    format!(
        "{name}: two keys: send {}, receive {}; my index {:#010x}, theirs \
         {:#010x}",
        short(&s.send),
        short(&s.receive),
        s.my_index,
        s.their_index
    )
}

/// What Ekta reads on the cable: addresses, the size with the 28 bytes of
/// IP and UDP header, the type byte, and the fields in the open.
pub fn ekta(from: SocketAddr, to: SocketAddr, msg: &[u8]) -> String {
    // the IP header: 20 bytes for IPv4, 40 for IPv6 (chapter 12)
    let wire = if to.is_ipv6() { 40 } else { 20 } + 8 + msg.len();
    let idx =
        |at: usize| u32::from_le_bytes(msg[at..at + 4].try_into().unwrap());
    let open = match msg[0] {
        1 => format!(
            "sender index {:#010x}, 32 bytes of a fresh public key, then 76 \
             sealed bytes and 32 of checks",
            idx(4)
        ),
        2 => format!(
            "sender index {:#010x}, receiver index {:#010x}, 32 bytes of a \
             fresh public key, then 16 sealed bytes and 32 of checks",
            idx(4),
            idx(8)
        ),
        4 if msg.len() >= 32 => format!(
            "receiver index {:#010x}, counter {}, then {} sealed bytes",
            idx(4),
            u64::from_le_bytes(msg[8..16].try_into().unwrap()),
            msg.len() - 16
        ),
        _ => "bytes she cannot read".into(),
    };
    format!(
        "Ekta saw: {from} to {to}, {wire} bytes on the wire, first byte \
         {:#04x}: {open}",
        msg[0]
    )
}

struct Opts {
    on: SocketAddr,
    peer: Option<SocketAddr>,
    key: KeyPair,
    peer_key: [u8; 32],
    save: Option<String>,
    count: u32,
    no_mac1: bool,
}

/// `pouch handshake ...`: Ira's side by default, Raghav's with --listen.
pub fn handshake(args: &[String]) -> Result<(), String> {
    let mut it = args.iter();
    let (mut on, mut peer, mut key, mut peer_key) = (None, None, None, None);
    let (mut save, mut count, mut listen, mut no_mac1) =
        (None, 1, false, false);
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--on" => on = Some(addr(val()?)?),
            "--peer" => peer = Some(addr(val()?)?),
            "--key" => key = Some(read_key(val()?)?),
            "--peer-key" => peer_key = Some(unbase64(val()?)?),
            "--save" => save = Some(val()?.clone()),
            "--count" => count = val()?.parse().map_err(|_| "--count N")?,
            "--listen" => listen = true,
            "--quick-fix-no-mac1" => no_mac1 = true,
            other => return Err(format!("handshake: unknown '{other}'")),
        }
    }
    let o = Opts {
        on: on.ok_or("--on IP:PORT is needed")?,
        peer,
        key: key.ok_or("--key FILE is needed")?,
        peer_key: peer_key.ok_or("--peer-key BASE64 is needed")?,
        save,
        count,
        no_mac1,
    };
    if listen { respond(&o) } else { initiate(&o) }
}

fn addr(s: &str) -> Result<SocketAddr, String> {
    s.parse().map_err(|_| format!("'{s}' is not IP:PORT"))
}

/// Ira: write letter 1, wait for letter 2, check it, make the two keys.
fn initiate(o: &Opts) -> Result<(), String> {
    let peer = o.peer.ok_or("--peer IP:PORT is needed")?;
    let sock =
        UdpSocket::bind(o.on).map_err(|e| format!("bind {}: {e}", o.on))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let mut rng = Random::from_env(0)?;
    println!(
        "Ira: my static public key {}; Raghav's {}",
        base64(&o.key.public),
        base64(&o.peer_key)
    );
    let mut times = vec![];
    for i in 0..o.count {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(100));
        }
        let quiet = i > 0;
        match one_initiation(o, &sock, peer, &mut rng, i as u64, quiet)? {
            Some(t) => times.push(t),
            None if o.count == 1 => {
                return Err("no answer: the other side said nothing".into());
            }
            None => {}
        }
    }
    if o.count > 1 {
        times.sort_by(f64::total_cmp);
        println!(
            "Ira: {} handshakes, {} answered: median {:.0} µs, fastest \
             {:.0} µs, slowest {:.0} µs",
            o.count,
            times.len(),
            times[times.len() / 2],
            times[0],
            times[times.len() - 1]
        );
    }
    Ok(())
}

/// One letter 1 and its answer; the time from sending to two keys, in
/// microseconds, or None if nothing came back in 2 seconds.
fn one_initiation(
    o: &Opts,
    sock: &UdpSocket,
    peer: SocketAddr,
    rng: &mut Random,
    step: u64,
    quiet: bool,
) -> Result<Option<f64>, String> {
    let me = sock.local_addr().map_err(|e| e.to_string())?;
    let sender = rng.index();
    let e = KeyPair::from_private(rng.key());
    let (secs, nanos) = now(step)?;
    let clock = messages::timestamp(secs, nanos);
    let start = Instant::now();
    let (mut msg, mut ira) =
        messages::initiation(&o.key, &o.peer_key, e, sender, clock)?;
    if o.no_mac1 {
        msg[116..132].fill(0); // Raghav's quick fix: skip the check
    }
    sock.send_to(&msg, peer).map_err(|e| format!("send: {e}"))?;
    let sent = start.elapsed();
    if let Some(path) = &o.save {
        std::fs::write(path, msg).map_err(|e| format!("{path}: {e}"))?;
    }
    if !quiet {
        let fields: Vec<String> = messages::fields(1)
            .iter()
            .map(|(n, l)| format!("{n} {l}"))
            .collect();
        println!(
            "Ira: sent {INITIATION_LEN} bytes to {peer}: {}",
            fields.join(", ")
        );
        println!("  sender index {sender:#010x}, clock {}", hexs(&clock));
        if o.no_mac1 {
            println!("  mac1 left as 16 zero bytes (the quick fix)");
        }
        println!("{}", ekta(me, peer, &msg));
    }
    let mut buf = [0u8; 2048];
    loop {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(_) => {
                println!(
                    "Ira: no answer from {peer} in 2 s (sending took {:.0} µs)",
                    sent.as_secs_f64() * 1e6
                );
                return Ok(None);
            }
        };
        let got = &buf[..n];
        match messages::read_response(&mut ira, &o.key, sender, got) {
            Ok(s) => {
                let t = start.elapsed().as_secs_f64() * 1e6;
                if !quiet {
                    println!(
                        "Ira got: {n} bytes from {from}, type {}: receiver \
                         index is ours, mac1 fits, Raghav's sealed empty \
                         payload opens",
                        got[0]
                    );
                    println!("{}", ekta(from, me, got));
                    println!("{}", keys_line("Ira", &s));
                    println!(
                        "Ira: handshake done in {t:.0} µs (letter 1 built \
                         and sent in {:.0} µs)",
                        sent.as_secs_f64() * 1e6
                    );
                }
                return Ok(Some(t));
            }
            Err(e) => println!("Ira refused {n} bytes from {from}: {e}"),
        }
    }
}

/// Raghav: wait for letters 1, answer each one that opens, is from the
/// peer we know, and carries a clock reading newer than any before.
fn respond(o: &Opts) -> Result<(), String> {
    let sock =
        UdpSocket::bind(o.on).map_err(|e| format!("bind {}: {e}", o.on))?;
    let me = o.on;
    let mut rng = Random::from_env(1)?;
    let mut newest = [0u8; 12];
    let mut done = 0;
    println!(
        "Raghav: listening on {me}; my static public key {}; Ira's {}",
        base64(&o.key.public),
        base64(&o.peer_key)
    );
    let mut buf = [0u8; 2048];
    while done < o.count {
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let got = &buf[..n];
        let start = Instant::now();
        if got.first() != Some(&messages::INITIATION) {
            let kind = got.first().copied().unwrap_or(0);
            println!(
                "Raghav's box got: {n} bytes from {from}, type {kind}: not \
                 a first letter; pouch {} does not open these",
                pouch::VERSION
            );
            continue;
        }
        let mut hello = match messages::read_initiation(&o.key, got) {
            Ok(h) => h,
            Err(e) => {
                println!("Raghav refused {n} bytes from {from}: {e}");
                continue;
            }
        };
        if hello.initiator != o.peer_key {
            println!("Raghav refused {n} bytes from {from}: an unknown key");
            continue;
        }
        if hello.timestamp <= newest {
            println!(
                "Raghav refused {n} bytes from {from}: clock {} is not newer \
                 than {}",
                hexs(&hello.timestamp),
                hexs(&newest)
            );
            continue;
        }
        newest = hello.timestamp;
        println!(
            "Raghav's box got: {n} bytes from {from}, type 1, sender index \
             {:#010x}: mac1 fits, Ira's static key opens and is the one we \
             know, clock {} is newer",
            hello.sender,
            hexs(&hello.timestamp)
        );
        let sender = rng.index();
        let e = KeyPair::from_private(rng.key());
        let (msg, s) = messages::response(&mut hello, &e, sender)?;
        sock.send_to(&msg, from).map_err(|e| format!("send: {e}"))?;
        let t = start.elapsed().as_secs_f64() * 1e6;
        println!("Raghav: sent {RESPONSE_LEN} bytes to {from}");
        println!("{}", ekta(me, from, &msg));
        println!("{}", keys_line("Raghav", &s));
        println!("Raghav: handshake done in {t:.0} µs");
        done += 1;
    }
    // One more letter, if one comes: what the other side sends next.
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    if let Ok((n, from)) = sock.recv_from(&mut buf) {
        println!(
            "Raghav's box got: {n} bytes from {from}, type {}: a sealed \
             letter under the new keys; pouch {} stops here",
            buf[0],
            pouch::VERSION
        );
    }
    Ok(())
}

pub fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
