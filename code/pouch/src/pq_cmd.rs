//! Chapter 15's subcommands.
//!
//!   pouch pq-psk --offer|--answer --on IP:PORT --peer IP:PORT
//!                --key FILE --peer-key B64 [--wg IFACE] [--who NAME]
//!                [--every SECONDS] [--for SECONDS] [--rounds N]
//!       the post-quantum exchange as a small companion process, for a
//!       peer that is not pouch (the kernel's WireGuard): the same
//!       letters as `pouch up --pq` (pqpsk.rs), and each new key goes
//!       into the kernel's slot with `wg set IFACE peer B64 preshared-key
//!       /dev/stdin`. With --wg the offering side starts a round after
//!       the first handshake and when the handshake is 100 s old (it
//!       reads `wg show IFACE latest-handshakes`); without --wg it only
//!       prints each key's fingerprint, a round every --every seconds.
//!
//!   pouch pretend-quantum --record FILE --oracle FILE... [--psk FILE]
//!       Manav with a pretend quantum computer: Ekta's recording (a
//!       tcpdump capture) and a list of private keys that stands in for
//!       a machine that works out the private key behind any X25519
//!       public key it sees. He rebuilds each letter 2 with every key he
//!       knows for the extra lock slot (empty, a leaked one, any he reads
//!       in a letter he opened); where it matches Ekta's copy byte for
//!       byte, he has that handshake's keys and opens its letters.
//!
//! Learning code: not audited, never for real secrets.

use std::collections::HashMap;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pouch::keys::{Random, base64, unbase64};
use pouch::messages::{self, INITIATION, RESPONSE};
use pouch::noise::KeyPair;
use pouch::pqpsk::{self, Exchange, Letter, Role};
use pouch::transport::{self, TRANSPORT};

use crate::handshake_cmd::read_key;

struct Log {
    start: Instant,
}

impl Log {
    fn say(&self, line: impl AsRef<str>) {
        let t = self.start.elapsed().as_secs_f64();
        println!("{t:8.3} s  {}", line.as_ref());
    }
}

/// The kernel's last handshake with `peer`, as seconds since 1970 (0:
/// none yet), from `wg show IFACE latest-handshakes`.
fn latest_handshake(iface: &str, peer: &str) -> Result<u64, String> {
    let out = Command::new("wg")
        .args(["show", iface, "latest-handshakes"])
        .output()
        .map_err(|e| format!("wg show: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .find(|(k, _)| *k == peer)
        .and_then(|(_, t)| t.trim().parse().ok())
        .unwrap_or(0))
}

/// Into the kernel's slot: `wg set IFACE peer B64 preshared-key
/// /dev/stdin`, the key on standard input (Ubuntu's AppArmor profile for
/// `wg` reads keys from stdin, not from a file in /tmp).
fn wg_set_psk(iface: &str, peer: &str, psk: &[u8; 32]) -> Result<(), String> {
    let mut child = Command::new("wg")
        .args(["set", iface, "peer", peer, "preshared-key", "/dev/stdin"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("wg set: {e}"))?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(format!("{}\n", base64(psk)).as_bytes())
        .map_err(|e| e.to_string())?;
    match child.wait() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("wg set: {s}")),
        Err(e) => Err(e.to_string()),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn companion(args: &[String]) -> Result<(), String> {
    let (mut role, mut on, mut peer, mut key, mut peer_key) =
        (None, None, None, None, None);
    let (mut wg, mut who, mut every, mut run_for, mut rounds) =
        (None, None, 120u64, None, None);
    let mut it = args.iter();
    let addr = |s: &str| -> Result<SocketAddr, String> {
        s.parse().map_err(|_| format!("'{s}' is not IP:PORT"))
    };
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--offer" => role = Some(Role::Offer),
            "--answer" => role = Some(Role::Answer),
            "--on" => on = Some(addr(val()?)?),
            "--peer" => peer = Some(addr(val()?)?),
            "--key" => key = Some(read_key(val()?)?),
            "--peer-key" => peer_key = Some(val()?.clone()),
            "--wg" => wg = Some(val()?.clone()),
            "--who" => who = Some(val()?.clone()),
            "--every" => every = val()?.parse().map_err(|_| "--every S")?,
            "--for" => run_for = Some(val()?.parse().map_err(|_| "--for S")?),
            "--rounds" => {
                rounds = Some(val()?.parse().map_err(|_| "--rounds N")?)
            }
            other => return Err(format!("pq-psk: unknown '{other}'")),
        }
    }
    let role = role.ok_or("--offer or --answer is needed")?;
    let (on, peer) = (on.ok_or("--on IP:PORT")?, peer.ok_or("--peer IP:PORT")?);
    let key: KeyPair = key.ok_or("--key FILE is needed")?;
    let peer_b64 = peer_key.ok_or("--peer-key B64 is needed")?;
    let theirs = unbase64(&peer_b64)?;
    let me = who.unwrap_or_else(|| match role {
        Role::Offer => "Raghav's companion".into(),
        Role::Answer => "Ira's companion".into(),
    });
    let log = Log {
        start: Instant::now(),
    };
    let sock = UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| e.to_string())?;
    let mut ex = Exchange::new(role, key.public, theirs);
    let mut rng = Random::from_env(match role {
        Role::Offer => 151,
        Role::Answer => 152,
    })?;
    log.say(format!(
        "{me}: on {on}, the post-quantum exchange with {peer} ({}), as the \
         {} side; keys go {}",
        &peer_b64[..8],
        match role {
            Role::Offer => "offering",
            Role::Answer => "answering",
        },
        match &wg {
            Some(i) => format!("into {i}'s slot for that peer"),
            None => "nowhere (printed only)".into(),
        }
    ));
    let (mut done, mut installed, mut last_round) =
        (None, 0u32, Instant::now());
    let mut buf = [0u8; 2048];
    // The offer, sent again every second (up to 10 times) until its
    // answer comes.
    let mut waiting: Option<(Vec<u8>, Instant, u32)> = None;
    loop {
        if run_for.is_some_and(|s| log.start.elapsed().as_secs() >= s)
            || rounds.is_some_and(|n| installed >= n)
        {
            log.say(format!("{me}: done, {installed} keys agreed"));
            return Ok(());
        }
        if role == Role::Offer {
            let due = match &wg {
                Some(iface) => {
                    let t = latest_handshake(iface, &peer_b64)?;
                    let age = unix_now().saturating_sub(t);
                    (t > 0 && done != Some(t) && (ex.round == 0 || age >= 100))
                        .then(|| {
                            done = Some(t);
                            format!("the handshake of {t} is {age} s old")
                        })
                }
                None => (ex.round == 0
                    || last_round.elapsed().as_secs() >= every)
                    .then(|| format!("every {every} s")),
            };
            if let Some(why) = due {
                last_round = Instant::now();
                let step = ex.start(&mut rng);
                if let Some(msg) = step.reply {
                    sock.send_to(&msg, peer).map_err(|e| e.to_string())?;
                    waiting = Some((msg.clone(), Instant::now(), 0));
                    log.say(format!(
                        "{me}: round {} ({why}): a fresh ML-KEM-768 lockbox; \
                         sent its open half (ek, {} bytes) in a {}-byte \
                         letter to {peer}",
                        ex.round,
                        pqpsk::EK_LEN,
                        msg.len()
                    ));
                }
            }
        }
        if let Some((msg, at, tries)) = &mut waiting
            && at.elapsed().as_millis() >= 1000
            && *tries < 10
        {
            sock.send_to(msg, peer).map_err(|e| e.to_string())?;
            (*at, *tries) = (Instant::now(), *tries + 1);
            log.say(format!(
                "{me}: round {}: no answer within 1 s; sent the lockbox again",
                ex.round
            ));
        }
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(_) => continue,
        };
        if from != peer {
            log.say(format!("{me}: {n} bytes from {from}: not our peer"));
            continue;
        }
        let step = match ex.take(&buf[..n], &mut rng) {
            Ok(s) => s,
            Err(e) => {
                log.say(format!("{me}: {n} bytes from {from}: {e}"));
                continue;
            }
        };
        let Some((round, psk)) = step.psk else {
            // the same offer again: our answer, again
            if let Some(msg) = &step.reply {
                sock.send_to(msg, peer).map_err(|e| e.to_string())?;
            }
            continue;
        };
        waiting = None;
        log.say(match &step.reply {
            Some(r) => format!(
                "{me}: round {round}: got a lockbox (ek, {} bytes) in a {n}-byte \
                 letter; locked a fresh 32-byte secret in it (ct, {} bytes, a \
                 {}-byte letter back)",
                pqpsk::EK_LEN,
                pqpsk::CT_LEN,
                r.len()
            ),
            None => format!(
                "{me}: round {round}: got the locked secret (ct, {} bytes) in a \
                 {n}-byte letter; opened it with the lockbox's key",
                pqpsk::CT_LEN
            ),
        });
        // Our slot first, then the answer (pqpsk.rs).
        match &wg {
            Some(iface) => {
                wg_set_psk(iface, &peer_b64, &psk)?;
                log.say(format!(
                    "{me}: wg set {iface} peer {}... preshared-key /dev/stdin: \
                     round {round}'s key, fingerprint {}",
                    &peer_b64[..8],
                    pqpsk::fingerprint(&psk)
                ));
            }
            None => log.say(format!(
                "{me}: round {round}'s key, fingerprint {}",
                pqpsk::fingerprint(&psk)
            )),
        }
        installed += 1;
        if let Some(msg) = &step.reply {
            sock.send_to(msg, peer).map_err(|e| e.to_string())?;
        }
    }
}

/// One UDP letter from Ekta's recording.
struct Seen {
    t: f64,
    from: SocketAddr,
    to: SocketAddr,
    data: Vec<u8>,
}

fn u16be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// The UDP letters in a tcpdump capture (pcap; Ethernet, Linux cooked
/// or raw IP), IPv4 only.
fn read_pcap(bytes: &[u8]) -> Result<Vec<Seen>, String> {
    if bytes.len() < 24 {
        return Err("too short for a capture".into());
    }
    let magic = u32::from_le_bytes(bytes[..4].try_into().expect("4"));
    let nano = match magic {
        0xa1b2_c3d4 => false,
        0xa1b2_3c4d => true,
        _ => return Err("not a pcap file (little-endian)".into()),
    };
    let le32 = |b: &[u8]| u32::from_le_bytes(b[..4].try_into().expect("4"));
    let link = le32(&bytes[20..]);
    let mut out = vec![];
    let (mut at, mut t0) = (24, None);
    while at + 16 <= bytes.len() {
        let (sec, frac) = (le32(&bytes[at..]), le32(&bytes[at + 4..]));
        let len = le32(&bytes[at + 8..]) as usize;
        let rec = bytes.get(at + 16..at + 16 + len).ok_or("cut short")?;
        at += 16 + len;
        let t = f64::from(sec) + f64::from(frac) / if nano { 1e9 } else { 1e6 };
        let t0 = *t0.get_or_insert(t);
        let ip = match link {
            1 if rec.len() > 14 && u16be(&rec[12..]) == 0x0800 => &rec[14..],
            113 if rec.len() > 16 && u16be(&rec[14..]) == 0x0800 => &rec[16..],
            276 if rec.len() > 20 && u16be(rec) == 0x0800 => &rec[20..],
            101 => rec,
            _ => continue,
        };
        if ip.len() < 28 || ip[0] >> 4 != 4 || ip[9] != 17 {
            continue;
        }
        let ihl = usize::from(ip[0] & 15) * 4;
        let Some(udp) = ip.get(ihl..) else { continue };
        if udp.len() < 8 {
            continue;
        }
        let a = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
        let from = SocketAddrV4::new(a(&ip[12..]), u16be(udp));
        let to = SocketAddrV4::new(a(&ip[16..]), u16be(&udp[2..]));
        out.push(Seen {
            t: t - t0,
            from: from.into(),
            to: to.into(),
            data: udp[8..].to_vec(),
        });
    }
    Ok(out)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().expect("4 bytes"))
}

/// What Manav reads inside one opened letter.
fn inside(inner: &[u8], known: &mut Vec<(String, [u8; 32])>) -> String {
    if inner.is_empty() {
        return "empty (a keepalive)".into();
    }
    if inner.len() < 20 || inner[0] >> 4 != 4 {
        return format!("{} bytes, not IPv4", inner.len());
    }
    let total = usize::from(u16be(&inner[2..])).min(inner.len());
    let ihl = usize::from(inner[0] & 15) * 4;
    let src = Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]);
    let dst = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
    let body = &inner[ihl.min(total)..total];
    match inner[9] {
        1 if body.first() == Some(&3) => {
            format!("{src} to {dst}, ICMP \"port unreachable\" ({total} bytes)")
        }
        1 => format!("{src} to {dst}, a ping ({total} bytes)"),
        17 if body.len() >= 8 => {
            let (sp, dp) = (u16be(body), u16be(&body[2..]));
            let data = &body[8..];
            let head = format!("{src}:{sp} to {dst}:{dp}, UDP");
            if sp == pqpsk::PORT || dp == pqpsk::PORT {
                return match pqpsk::read(data) {
                    Ok(Letter::Offer { round, .. }) => format!(
                        "{head}: a post-quantum lockbox, round {round} (ek, \
                         {} bytes); his machine works out X25519 keys, not \
                         this",
                        pqpsk::EK_LEN
                    ),
                    Ok(Letter::Answer { round, .. }) => format!(
                        "{head}: the locked secret, round {round} (ct, {} \
                         bytes); only the lockbox's key opens it, and that \
                         never left Raghav's box",
                        pqpsk::CT_LEN
                    ),
                    Ok(Letter::QuickStart { round, psk }) => {
                        known.push(("the starting key he read".into(), psk));
                        let mut k = psk;
                        for n in 1..=20 {
                            k = pqpsk::hash_forward(&k);
                            known.push((
                                match n {
                                    1 => "the starting key hashed once".into(),
                                    _ => format!(
                                        "the starting key hashed {n} times"
                                    ),
                                },
                                k,
                            ));
                        }
                        format!(
                            "{head}: the quick fix's starting key, round \
                             {round}, 32 bytes in the open; he adds it, and \
                             its prints, to the keys he tries"
                        )
                    }
                    Err(e) => format!("{head}: {e}"),
                };
            }
            let text: String = data
                .iter()
                .map(|&c| {
                    if (32..127).contains(&c) {
                        c as char
                    } else {
                        '.'
                    }
                })
                .collect();
            format!("{head}, {} bytes: \"{text}\"", data.len())
        }
        p => format!("{src} to {dst}, protocol {p}, {total} bytes"),
    }
}

pub fn pretend_quantum(args: &[String]) -> Result<(), String> {
    let (mut record, mut oracle) = (None, vec![]);
    let mut known: Vec<(String, [u8; 32])> =
        vec![("32 zero bytes".into(), [0; 32])];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--record" => record = Some(val()?.clone()),
            "--oracle" => {
                let path = val()?;
                let text = std::fs::read_to_string(path)
                    .map_err(|e| format!("{path}: {e}"))?;
                for line in text.lines() {
                    if let Some(b) = line.split_whitespace().last() {
                        oracle.push(KeyPair::from_private(unbase64(b)?));
                    }
                }
            }
            "--psk" => {
                let path = val()?;
                let text = std::fs::read_to_string(path)
                    .map_err(|e| format!("{path}: {e}"))?;
                known.push(("the leaked key".into(), unbase64(&text)?));
            }
            other => return Err(format!("pretend-quantum: unknown '{other}'")),
        }
    }
    let path = record.ok_or("--record FILE is needed")?;
    let bytes = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let seen = read_pcap(&bytes)?;
    let private_of = |public: &[u8]| oracle.iter().find(|k| k.public == public);
    println!(
        "Manav: Ekta's recording, {} letters; his pretend quantum computer \
         knows the private key behind {} public keys",
        seen.len(),
        oracle.len()
    );
    let mut hellos: HashMap<u32, &Seen> = HashMap::new();
    let mut keys: HashMap<u32, ([u8; 32], usize)> = HashMap::new();
    let (mut handshakes, mut opened, mut sealed) = (0, 0, 0);
    // Pings and empty letters are counted, not printed, one line each.
    let (mut pings, mut empties) = (0, 0);
    let tally = |p: &mut u32, e: &mut u32| {
        if *p + *e > 0 {
            println!(
                "Manav:   ... and {p} pings and {e} empty letters, opened"
            );
        }
        (*p, *e) = (0, 0);
    };
    for s in &seen {
        let d = &s.data;
        match d.first() {
            Some(&INITIATION) if d.len() == 148 => {
                hellos.insert(le32(&d[4..]), s);
            }
            Some(&RESPONSE) if d.len() == 92 => {
                tally(&mut pings, &mut empties);
                handshakes += 1;
                let n = handshakes;
                let Some(one) = hellos.get(&le32(&d[8..])) else {
                    continue;
                };
                let head = format!(
                    "handshake {n}, at {:.3} s ({} wrote letter 1)",
                    one.t, one.from
                );
                // The responder's static key: the one whose mac1 fits.
                let Some(rs) = oracle
                    .iter()
                    .find(|k| messages::mac1_fits(&one.data, &k.public))
                else {
                    println!("Manav: {head}: no key he holds fits its mac1");
                    continue;
                };
                let Some(re) = private_of(&d[12..44]) else {
                    println!("Manav: {head}: letter 2's fresh key is unknown");
                    continue;
                };
                let mut hit = None;
                for (label, psk) in &known {
                    let mut h = messages::read_initiation(rs, &one.data)?;
                    let (again, sess) = messages::response_with(
                        &mut h,
                        re,
                        le32(&d[4..]),
                        psk,
                    )?;
                    if again[..] == d[..] {
                        hit = Some((label.clone(), sess));
                        break;
                    }
                }
                match hit {
                    Some((label, sess)) => {
                        println!(
                            "Manav: {head}: with {label} in the slot, his \
                             letter 2 matches Ekta's copy byte for byte: he \
                             has this handshake's keys"
                        );
                        keys.insert(sess.my_index, (sess.receive, n));
                        keys.insert(sess.their_index, (sess.send, n));
                    }
                    None => println!(
                        "Manav: {head}: with {} in the slot, his letter 2 \
                         differs from Ekta's copy: the slot held something \
                         else, and this handshake's keys stay out of reach",
                        match known.len() {
                            1 => "the only key he knows (32 zero bytes)".into(),
                            k => format!("each of the {k} keys he knows"),
                        }
                    ),
                }
            }
            Some(&TRANSPORT) if d.len() >= transport::OVERHEAD => {
                sealed += 1;
                let index = le32(&d[4..]);
                let Some((k, n)) = keys.get(&index) else {
                    continue;
                };
                let Ok(plain) = transport::open(k, d) else {
                    continue;
                };
                opened += 1;
                let inner = transport::unpad(&plain).unwrap_or(&plain);
                let counter =
                    u64::from_le_bytes(d[8..16].try_into().expect("8"));
                let what = inside(inner, &mut known);
                if what.starts_with("empty") {
                    empties += 1;
                } else if what.contains("a ping") {
                    pings += 1;
                } else {
                    println!(
                        "Manav:   {} bytes at {:.3} s, {} to {}, handshake \
                         {n}, counter {counter}: {what}",
                        d.len(),
                        s.t,
                        s.from,
                        s.to
                    );
                }
            }
            _ => {}
        }
    }
    tally(&mut pings, &mut empties);
    println!(
        "Manav: opened {opened} of {sealed} sealed letters; {} stay sealed",
        sealed - opened
    );
    Ok(())
}
