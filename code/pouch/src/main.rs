//! The `pouch` command. Each chapter adds subcommands. Chapter 1: send a
//! card, listen for cards, carry a card inside a card, and time a round
//! trip. Plain UDP from the standard library; nothing is hidden.
//! Chapter 2: open a network card made of software (a TUN device), print
//! what the system posts into it, carry its packets to a peer over UDP,
//! and Manav's tamperer on the path.
//! Chapter 3: seal the tunnel with ChaCha20-Poly1305, one typed key per
//! direction (`--seal-key`, `--open-key`), a counter for the nonce.
//! Chapter 4: or one typed secret (`--secret`, `--side`), and a fresh salt
//! at every start, from which Kdf2 makes both directions' keys.
//! Chapter 5: key pairs (`genkey`, `pubkey`) and the handshake, as the
//! initiator or the responder (`handshake`, in handshake_cmd.rs).
//! Chapter 6: the whole tunnel (`up`, in up_cmd.rs): TUN, handshake and
//! sealed, numbered letters; and Manav's tamperer learns to copy, hold
//! back and drop letters on the way, in both directions.
//! Chapter 7: `up` keeps time (timers.rs, up_cmd.rs); Manav can drop the
//! first N letters 1 (`--drop-hellos N`), so the retries show.
//! Chapter 9: `up --config FILE` (several peers, AllowedIPs, roaming) and
//! `conf FILE`, what pouch reads in a config file.
//! Chapter 11: `stun-server` and `stun`, asking a server outside which
//! address and port a letter arrived from (stun_cmd.rs, stun.rs).
//! Chapter 12: `meet-server` and `punch`, and `up --meet`: a meeting
//! point that tells two sides each other's outside address, and the
//! knocks that open both gates at once (punch_cmd.rs, punch.rs).
//! Chapter 13: `relay-server`, Tanvi's relay over TCP, `relay-claim`,
//! Manav claiming a key he does not hold, and `up --relay` (relay.rs,
//! relay_cmd.rs).
//! Chapter 14: `coord-server`, the family register on Tanvi's machine;
//! `join`, `invite`, `members`, `approve`, `conf --wg`, and `up --coord`
//! (coord.rs, coord_cmd.rs).
//! Chapter 15: `up --pq`, the extra lock slot filled every two minutes
//! with an ML-KEM secret; `pq-psk`, the same exchange as a companion
//! process for the kernel's WireGuard; `pretend-quantum`, Manav with a
//! machine that undoes X25519 (pqpsk.rs, pq_cmd.rs).

mod coord_cmd;
mod handshake_cmd;
mod pq_cmd;
mod punch_cmd;
mod relay_cmd;
mod stun_cmd;
mod up_cmd;

use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use pouch::tun::{self, Tun};
use pouch::{aead, kdf, packet};

const USAGE: &str = "usage:
  pouch --version
  pouch send      --to IP:PORT [--from-port P] TEXT | --file FILE
                  [--as NAME]
  pouch carry     --to IP:PORT [--from-port P] [--inner FROM>TO] TEXT
  pouch listen    --on IP:PORT [--count N] [--answer] [--quiet]
  pouch roundtrip --to IP:PORT [--from-port P] [--count N]
  pouch tun       [--name NAME] [--count N] [--packet-info]
  pouch tunnel    --peer IP:PORT [--on IP:PORT] [--name NAME] [--quiet]
                  [--packet-info] [--seal-key HEX --open-key HEX]
                  [--secret HEX --side ira|raghav]
  pouch tamper    --on IP:PORT --to IP:PORT [--set BYTE=HEX]
                  [--copy N] [--hold N] [--drop N] [--drop-hellos N]
  pouch genkey    [NAME]
  pouch pubkey    < PRIVATE-KEY-FILE
  pouch handshake --on IP:PORT --peer IP:PORT --key FILE --peer-key B64
                  [--count N] [--save FILE] [--quick-fix-no-mac1]
  pouch handshake --listen --on IP:PORT --key FILE --peer-key B64
                  [--count N]
  pouch up        --on IP:PORT [--peer IP:PORT] --key FILE --peer-key B64
                  [--name NAME] [--mtu N] [--for SECONDS] [--log]
                  [--timers-divided-by N] [--dump-keys FILE]
                  [--quick-fix-keep-keys]
  pouch up        --config FILE [--on IP:PORT] [--who NAME]
                  [--peer-names A,B] [--quick-fix-roam-any] ...
  pouch conf      FILE [--strip]
  pouch stun-server --on IP:PORT [--on IP:PORT] [--count N] [--as NAME]
  pouch stun      --server IP:PORT [--server IP:PORT] --on IP:PORT
                  [--as NAME] [--hex]
  pouch meet-server --on IP:PORT [--as NAME]
  pouch punch     --on IP:PORT [--stun IP:PORT]... [--meet IP:PORT]
                  [--peer IP:PORT] --as NAME --with NAME [--knocks N]
                  [--knock-every MS] [--linger MS] [--wait-first MS]
  pouch up        ... [--stun IP:PORT]... --meet IP:PORT [--knocks N]
                  [--relay IP:PORT --relay-key B64] [--relay-always]
                  [--retry-direct SECONDS]
  pouch relay-server --on IP:PORT --key FILE [--as NAME]
                  [--quick-fix-no-check]
  pouch relay-claim --relay IP:PORT --relay-key B64 --claim B64
                  [--as NAME] [--for SECONDS]
  pouch coord-server --on IP:PORT --key FILE --rules FILE
                  --admin-invite NAME,OWNER[,ADDR] [--stun IP:PORT]...
                  [--relay IP:PORT --relay-key B64] [--save FILE]
                  [--bad-add NAME,OWNER,ADDR,B64]
  pouch join      CODE --key FILE --save FILE [--kind kernel]
  pouch invite    NAME OWNER --coord FILE --key FILE
  pouch members   --coord FILE --key FILE
  pouch approve   NAME --coord FILE --key FILE [--expect KEY-START]
  pouch conf      --wg --coord FILE --key FILE --port N [--endpoint A]...
  pouch up        --on [::]:PORT --coord FILE --key FILE
                  [--quick-fix-no-approval] [--for SECONDS]
  pouch up        ... [--psk FILE] [--pq offer|answer --pq-on IP:PORT
                  --pq-peer IP:PORT] [--quick-fix-hash-forward]
                  [--pretend-quantum FILE]
  pouch pq-psk    --offer|--answer --on IP:PORT --peer IP:PORT --key FILE
                  --peer-key B64 [--wg IFACE] [--who NAME] [--every S]
                  [--for SECONDS] [--rounds N]
  pouch pretend-quantum --record FILE --oracle FILE... [--psk FILE]";

/// Ira's flat number on the Mac (code/lab/env.sh, PORT_I).
const IRA_PORT: u16 = 7700;

/// Who sends from which flat number (code/lab/env.sh), for the output.
fn who(port: u16) -> &'static str {
    match port {
        7700 => "Ira",
        7701 => "Raghav",
        7702 => "Manav",
        _ => "sender",
    }
}
/// The inner card's two ends: Ira's laptop and the press's PC, on the
/// addresses the tunnel will use (code/lab/env.sh, TUNNEL_NET).
const INNER: &str = "10.9.0.1:40000>10.9.0.2:9000";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("--version" | "-V") if args.len() == 1 => {
            println!("pouch {}", pouch::VERSION);
            Ok(())
        }
        Some("send") => send(&args[1..], false),
        Some("carry") => send(&args[1..], true),
        Some("listen") => listen(&args[1..]),
        Some("roundtrip") => roundtrip(&args[1..]),
        Some("tun") => show(&args[1..]),
        Some("tunnel") => tunnel(&args[1..]),
        Some("tamper") => tamper(&args[1..]),
        Some("genkey") => handshake_cmd::genkey(&args[1..]),
        Some("pubkey") => handshake_cmd::pubkey(),
        Some("handshake") => handshake_cmd::handshake(&args[1..]),
        Some("up") => up_cmd::up(&args[1..]),
        Some("conf") if args.iter().any(|a| a == "--wg") => {
            coord_cmd::conf_wg(&args[1..])
        }
        Some("conf") => up_cmd::conf(&args[1..]),
        Some("coord-server") => coord_cmd::server(&args[1..]),
        Some("join") => coord_cmd::join(&args[1..]),
        Some("invite") => coord_cmd::invite(&args[1..]),
        Some("members") => coord_cmd::members(&args[1..]),
        Some("approve") => coord_cmd::approve(&args[1..]),
        Some("stun-server") => stun_cmd::server(&args[1..]),
        Some("stun") => stun_cmd::client(&args[1..]),
        Some("meet-server") => punch_cmd::meet_server(&args[1..]),
        Some("punch") => punch_cmd::punch(&args[1..]),
        Some("relay-server") => relay_cmd::server(&args[1..]),
        Some("relay-claim") => relay_cmd::claim(&args[1..]),
        Some("pq-psk") => pq_cmd::companion(&args[1..]),
        Some("pretend-quantum") => pq_cmd::pretend_quantum(&args[1..]),
        Some(other) => Err(format!("unknown command '{other}'\n{USAGE}")),
        None => Err(format!("no command given\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pouch: error: {e}");
            ExitCode::from(2)
        }
    }
}

/// `--name value` options, and the words left over.
struct Opts {
    pairs: Vec<(String, String)>,
    flags: Vec<String>,
    words: Vec<String>,
}

fn opts(args: &[String], with_value: &[&str]) -> Result<Opts, String> {
    let mut o = Opts {
        pairs: vec![],
        flags: vec![],
        words: vec![],
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if with_value.contains(&a.as_str()) {
            let v = it.next().ok_or(format!("{a} needs a value"))?;
            o.pairs.push((a.clone(), v.clone()));
        } else if a.starts_with("--") {
            o.flags.push(a.clone());
        } else {
            o.words.push(a.clone());
        }
    }
    Ok(o)
}

impl Opts {
    fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|p| p.0 == name)
            .map(|p| p.1.as_str())
    }
    fn addr(&self, name: &str) -> Result<SocketAddr, String> {
        let v = self.get(name).ok_or(format!("{name} IP:PORT is needed"))?;
        v.to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .ok_or(format!("{name}: '{v}' is not IP:PORT"))
    }
    fn number<T: std::str::FromStr>(
        &self,
        name: &str,
        or: T,
    ) -> Result<T, String> {
        match self.get(name) {
            None => Ok(or),
            Some(v) => v
                .parse()
                .map_err(|_| format!("{name}: '{v}' is not a number")),
        }
    }
}

/// The socket Ira sends from: her flat number on whichever of the Mac's
/// addresses faces `to`. Asking the system for the route sends nothing;
/// the socket listens only on that one address, never on all of them.
fn sender(to: SocketAddr, port: u16) -> Result<UdpSocket, String> {
    let ip = if to.ip().is_loopback() {
        Ipv4Addr::LOCALHOST.into()
    } else {
        let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .and_then(|s| s.connect(to).map(|()| s))
            .and_then(|s| s.local_addr())
            .map_err(|e| format!("no route to {to}: {e}"))?;
        probe.ip()
    };
    UdpSocket::bind((ip, port)).map_err(|e| format!("bind {ip}:{port}: {e}"))
}

fn send(args: &[String], carry: bool) -> Result<(), String> {
    let o = opts(args, &["--to", "--from-port", "--inner", "--file", "--as"])?;
    let to = o.addr("--to")?;
    let mut text = o.words.join(" ");
    // Chapter 5: or the bytes of a file, sent exactly as they are (Manav
    // posting a copy of a letter he saw on the wire).
    let file = match o.get("--file") {
        Some(path) => {
            Some(std::fs::read(path).map_err(|e| format!("{path}: {e}"))?)
        }
        None => None,
    };
    if file.is_some() {
        text = "-".into();
    }
    if text.is_empty() {
        return Err("nothing to send: give the TEXT".into());
    }
    let port = o.number("--from-port", IRA_PORT)?;
    let name = o.get("--as").unwrap_or(who(port)); // chapter 5: --as Manav
    let card = if let Some(bytes) = file {
        bytes
    } else if carry {
        let inner = o.get("--inner").unwrap_or(INNER);
        let (a, b) = inner
            .split_once('>')
            .ok_or(format!("--inner '{inner}' is not FROM>TO"))?;
        let parse = |s: &str| -> Result<SocketAddrV4, String> {
            s.parse()
                .map_err(|_| format!("--inner: '{s}' is not IP:PORT"))
        };
        let card = packet::build(parse(a)?, parse(b)?, text.as_bytes());
        println!("{name}: inner card {a} to {b}, {} bytes:", card.len());
        for line in packet::hex_lines(&card) {
            println!("  {line}");
        }
        card
    } else {
        text.into_bytes()
    };
    let sock = sender(to, port)?;
    let from = sock.local_addr().map_err(|e| e.to_string())?;
    sock.send_to(&card, to)
        .map_err(|e| format!("send to {to}: {e}"))?;
    let what = if carry { "it inside a card" } else { "a card" };
    println!(
        "{name}: sent {what} of {} bytes to {to} from {from}",
        card.len()
    );
    // What anyone on the path reads: the outer card's two addresses, its
    // size on the wire (20 + 8 + the card) and every byte inside it.
    let wire = packet::IPV4_HEADER + packet::UDP_HEADER + card.len();
    println!(
        "Ekta saw: {from} to {to}, {wire} bytes on the wire, first byte \
         {:#04x}, and every byte after it",
        card[0]
    );
    Ok(())
}

fn listen(args: &[String]) -> Result<(), String> {
    let o = opts(args, &["--on", "--count"])?;
    let on = o.addr("--on")?;
    let count: u64 = o.number("--count", 0)?;
    let answer = o.flags.iter().any(|f| f == "--answer");
    let quiet = o.flags.iter().any(|f| f == "--quiet");
    let sock = UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    println!("Raghav's box: listening on {on}");
    let mut buf = [0u8; 65536];
    let mut seen = 0u64;
    while count == 0 || seen < count {
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        seen += 1;
        let card = &buf[..n];
        if answer {
            sock.send_to(card, from).map_err(|e| e.to_string())?;
        }
        if quiet {
            continue;
        }
        println!("Raghav's box got: {n} bytes from {from}");
        match packet::parse(card) {
            Ok(inner) => {
                println!(
                    "  inner card: {} to {}, {} bytes, hops left {}, \
                     checksum {:04x} ok",
                    inner.from, inner.to, n, inner.ttl, inner.checksum
                );
                let text = String::from_utf8_lossy(&inner.payload);
                println!("  inner text: {text}");
            }
            Err(why) => {
                let text = String::from_utf8_lossy(card);
                println!("  text: {text}");
                if card.first() == Some(&0x45) {
                    println!("  (not an inner card: {why})");
                }
            }
        }
    }
    Ok(())
}

/// Send small cards one at a time to a `listen --answer` and time each
/// answer with the Mac's own clock. Only the round trip can be timed: the
/// two machines' clocks are not the same clock.
fn roundtrip(args: &[String]) -> Result<(), String> {
    let o = opts(args, &["--to", "--from-port", "--count"])?;
    let to = o.addr("--to")?;
    let count: usize = o.number("--count", 100)?;
    let sock = sender(to, o.number("--from-port", IRA_PORT)?)?;
    sock.set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    let mut times = Vec::with_capacity(count);
    let mut lost = 0;
    let mut buf = [0u8; 64];
    for i in 0..count {
        let card = format!("card {i:04}");
        let start = Instant::now();
        sock.send_to(card.as_bytes(), to)
            .map_err(|e| e.to_string())?;
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if &buf[..n] == card.as_bytes() => {
                times.push(start.elapsed().as_secs_f64() * 1e6);
            }
            _ => lost += 1,
        }
    }
    if times.is_empty() {
        return Err(format!("no answers from {to} ({lost} cards lost)"));
    }
    times.sort_by(f64::total_cmp);
    let median = times[times.len() / 2];
    println!(
        "Ira: {count} cards of 9 bytes to {to}: {} answered, {lost} lost",
        times.len()
    );
    println!(
        "Ira: round trip median {median:.0} µs, fastest {:.0} µs, \
         slowest {:.0} µs",
        times[0],
        times[times.len() - 1]
    );
    Ok(())
}

/// Open a TUN device and print every packet the system posts into it:
/// a line read from its header, then its bytes. `--packet-info` is
/// Raghav's quick fix on Linux (no IFF_NO_PI); it changes only the flags.
fn show(args: &[String]) -> Result<(), String> {
    let o = opts(args, &["--name", "--count"])?;
    let pi = o.flags.iter().any(|f| f == "--packet-info");
    let count: u64 = o.number("--count", 0)?;
    let dev = Tun::open(o.get("--name").unwrap_or(""), pi)?;
    println!("opened TUN device {}", dev.name());
    let mut buf = [0u8; 65536];
    let mut seen = 0;
    while count == 0 || seen < count {
        let n = dev.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        seen += 1;
        let raw = &buf[..n];
        let packet = bare(raw);
        println!("read {n} bytes: {}", packet::describe(packet));
        if let Some(af) = pouch::tun_macos::family_of(raw)
            && cfg!(target_os = "macos")
        {
            println!("  bytes 0-3: utun's family header, {af} (2 is IPv4)");
        }
        for line in packet::hex_lines(raw) {
            println!("  {line}");
        }
    }
    Ok(())
}

/// The packet inside what a TUN device gave us: after the 4-byte family
/// header on a Mac, all of it on Linux.
fn bare(raw: &[u8]) -> &[u8] {
    raw.get(tun::HEADER_LEN..).unwrap_or(&[])
}

/// The naked tunnel: every packet the system posts into the TUN goes to
/// `--peer` as the payload of one UDP card, and every card that arrives
/// goes into the TUN, whoever sent it. Nothing is sealed or checked.
fn tunnel(args: &[String]) -> Result<(), String> {
    let o = opts(
        args,
        &[
            "--name",
            "--peer",
            "--on",
            "--seal-key",
            "--open-key",
            "--secret",
            "--side",
        ],
    )?;
    let peer = o.addr("--peer")?;
    let typed = (o.get("--seal-key"), o.get("--open-key"));
    let keys = match (typed, o.get("--secret"), o.get("--side")) {
        ((None, None), None, None) => None,
        ((Some(s), Some(op)), None, None) => Some(Lock::Typed(Keys {
            seal: key_from_hex("--seal-key", s)?,
            open: key_from_hex("--open-key", op)?,
        })),
        ((None, None), Some(secret), Some(side)) => {
            let secret = key_from_hex("--secret", secret)?;
            Some(Lock::Salted(Salted::start(secret, side)?))
        }
        _ => {
            return Err("give --seal-key and --open-key (chapter 3), or \
                        --secret and --side (chapter 4), or none"
                .into());
        }
    };
    let pi = o.flags.iter().any(|f| f == "--packet-info");
    let quiet = o.flags.iter().any(|f| f == "--quiet");
    let sock = match o.get("--on") {
        Some(_) => {
            let on = o.addr("--on")?;
            UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?
        }
        None => sender(peer, IRA_PORT)?,
    };
    let me = sock.local_addr().map_err(|e| e.to_string())?;
    let name = who(me.port());
    let dev = Tun::open(o.get("--name").unwrap_or(""), pi)?;
    println!(
        "{name}: opened TUN device {}; its packets go to {peer} from {me}",
        dev.name()
    );
    match &keys {
        Some(Lock::Typed(_)) => {
            println!("{name}: sealing with ChaCha20-Poly1305 (typed keys)");
        }
        Some(Lock::Salted(k)) => println!(
            "{name}: one typed secret; this start's salt {} ({SALT_LEN} \
             bytes from /dev/urandom); Kdf2(salt, secret): the {} key \
             seals {name}'s cards",
            hex(&k.salt),
            if k.ira { "first" } else { "second" }
        ),
        None => {}
    }
    let keys = keys.as_ref();
    std::thread::scope(|s| {
        s.spawn(|| {
            if let Err(e) = outward(&dev, &sock, peer, name, quiet, keys) {
                eprintln!("pouch: error: {e}");
                std::process::exit(1);
            }
        });
        inward(&dev, &sock, name, quiet, keys)
    })
}

/// Chapter 3's two typed keys: one seals what we send, the other opens
/// what the peer sends. Two, so that the two directions never seal with
/// the same key and the same counter.
struct Keys {
    seal: [u8; 32],
    open: [u8; 32],
}

/// How a tunnel seals: chapter 3's two typed keys, or chapter 4's one
/// typed secret and a salt per start.
enum Lock {
    Typed(Keys),
    Salted(Salted),
}

/// Chapter 4: one typed secret for both directions. Every start of pouch
/// picks a fresh salt, and Kdf2(salt, secret) gives two keys: the first
/// seals Ira's cards, the second Raghav's. The salt travels in the open in
/// front of every card, so the far end can make the same two keys.
struct Salted {
    secret: [u8; 32],
    ira: bool,
    salt: [u8; SALT_LEN],
    seal: [u8; 32],
}

const SALT_LEN: usize = 16;

impl Salted {
    fn start(secret: [u8; 32], side: &str) -> Result<Salted, String> {
        let ira = match side {
            "ira" => true,
            "raghav" => false,
            _ => return Err(format!("--side: '{side}' is not ira or raghav")),
        };
        let salt = os_random()?; // new at every start: never reused
        let (first, second) = kdf::kdf2(&salt, &secret);
        let seal = if ira { first } else { second };
        Ok(Salted {
            secret,
            ira,
            salt,
            seal,
        })
    }

    /// The key that opens the peer's cards: the other one of the two
    /// that the peer's salt gives.
    fn open_key(&self, peer_salt: &[u8]) -> [u8; 32] {
        let (first, second) = kdf::kdf2(peer_salt, &self.secret);
        if self.ira { second } else { first }
    }
}

/// 16 bytes from the operating system's randomness: /dev/urandom, on
/// macOS and on Linux.
fn os_random() -> Result<[u8; SALT_LEN], String> {
    let mut b = [0u8; SALT_LEN];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(b)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 64 hex digits, as typed, into a 32-byte key.
fn key_from_hex(name: &str, hex: &str) -> Result<[u8; 32], String> {
    let bad = || format!("{name}: give 64 hex digits (32 bytes)");
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(bad());
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| bad())?;
    }
    Ok(key)
}

/// The sealed card: the counter in the open (8 bytes, little-endian),
/// then the packet sealed under the nonce made from that counter.
const COUNTER_LEN: usize = 8;

fn seal_card(key: &[u8; 32], counter: u64, packet: &[u8]) -> Vec<u8> {
    let nonce = aead::counter_nonce(counter);
    let mut card = counter.to_le_bytes().to_vec();
    card.extend(aead::seal(key, &nonce, &[], packet));
    card
}

/// Open a sealed card: the counter it carries, and the packet if the seal
/// fits.
fn open_card(
    key: &[u8; 32],
    card: &[u8],
) -> (Option<u64>, Result<Vec<u8>, String>) {
    if card.len() < COUNTER_LEN + aead::TAG_LEN {
        let e = format!("{} bytes is too short for a sealed card", card.len());
        return (None, Err(e));
    }
    let (head, pouch) = card.split_at(COUNTER_LEN);
    let counter = u64::from_le_bytes(head.try_into().expect("8 bytes"));
    let nonce = aead::counter_nonce(counter);
    (Some(counter), aead::open(key, &nonce, &[], pouch))
}

/// TUN to UDP: what the system routed into our card leaves as a payload.
fn outward(
    dev: &Tun,
    sock: &UdpSocket,
    peer: SocketAddr,
    name: &str,
    quiet: bool,
    keys: Option<&Lock>,
) -> Result<(), String> {
    let me = sock.local_addr().map_err(|e| e.to_string())?;
    let mut buf = [0u8; 65536];
    let mut counter: u64 = 0;
    loop {
        let n = dev.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        let packet = bare(&buf[..n]);
        if packet.is_empty() {
            continue;
        }
        if let Some(lock) = keys {
            // One counter, one nonce, one card: never the same twice
            // under this key while this pouch runs.
            let (salt, key): (&[u8], _) = match lock {
                Lock::Typed(k) => (&[], &k.seal),
                Lock::Salted(k) => (&k.salt, &k.seal),
            };
            let mut card = salt.to_vec();
            card.extend(seal_card(key, counter, packet));
            if let Err(e) = sock.send_to(&card, peer) {
                println!("{name}: could not send {} bytes: {e}", card.len());
            } else if !quiet {
                print_sealed(name, me, peer, counter, packet, &card, salt);
            }
            counter += 1;
            continue;
        }
        // A card the network will not take (too big, say) is reported
        // and dropped, the way any router drops what it cannot send.
        if let Err(e) = sock.send_to(packet, peer) {
            println!("{name}: could not send {} bytes: {e}", packet.len());
            continue;
        }
        if quiet {
            continue;
        }
        let wire = packet::IPV4_HEADER + packet::UDP_HEADER + packet.len();
        println!(
            "{name}: the TUN gave {} bytes: {}",
            packet.len(),
            packet::describe(packet)
        );
        println!(
            "Ekta saw: {me} to {peer}, {wire} bytes on the wire, first \
             byte {:#04x}, and every byte after it",
            packet[0]
        );
    }
}

/// What Ira's (or Raghav's) pouch did with one packet, and what Ekta,
/// on the cable, can read of it: the outside, the salt (chapter 4), the
/// counter, and a size.
fn print_sealed(
    name: &str,
    me: SocketAddr,
    peer: SocketAddr,
    counter: u64,
    packet: &[u8],
    card: &[u8],
    salt: &[u8],
) {
    let wire = packet::IPV4_HEADER + packet::UDP_HEADER + card.len();
    println!(
        "{name}: the TUN gave {} bytes: {}",
        packet.len(),
        packet::describe(packet)
    );
    let (salt_sum, salt_seen) = if salt.is_empty() {
        (String::new(), String::new())
    } else {
        let s = hex(salt);
        (format!("{} + ", salt.len()), format!("the salt {s}, "))
    };
    println!(
        "  sealed with counter {counter}: {salt_sum}{COUNTER_LEN} + {} + {} \
         = {} bytes",
        packet.len(),
        aead::TAG_LEN,
        card.len()
    );
    println!(
        "Ekta saw: {me} to {peer}, {wire} bytes on the wire, first byte \
         {:#04x}: {salt_seen}the counter {counter}, then {} bytes she \
         cannot read",
        card[0],
        card.len() - salt.len() - COUNTER_LEN
    );
}

/// UDP to TUN: whatever arrives goes into the system, from anyone. With
/// keys, only what opens under the open key goes in; the rest is refused,
/// counted and dropped, with no answer to the sender.
fn inward(
    dev: &Tun,
    sock: &UdpSocket,
    name: &str,
    quiet: bool,
    keys: Option<&Lock>,
) -> Result<(), String> {
    let got = match name {
        "Raghav" => "Raghav's box got".to_string(),
        _ => format!("{name} got"),
    };
    let mut buf = [0u8; 65536];
    let mut refused = 0u64;
    // Chapter 4: the last salt seen from the peer, and the key it gave.
    let mut peer: Option<([u8; SALT_LEN], [u8; 32])> = None;
    loop {
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let opened;
        let (key, card, salt) = match keys {
            None => (None, &buf[..n], String::new()),
            Some(Lock::Typed(k)) => (Some(k.open), &buf[..n], String::new()),
            Some(Lock::Salted(k)) if n >= SALT_LEN => {
                let (s, rest) = buf[..n].split_at(SALT_LEN);
                let s: [u8; SALT_LEN] = s.try_into().expect("16 bytes");
                let open = match peer {
                    Some((old, key)) if old == s => key,
                    _ => {
                        let key = k.open_key(&s);
                        if !quiet {
                            println!(
                                "{name}: a new salt from {from}: {}; \
                                 Kdf2(salt, secret) made its keys",
                                hex(&s)
                            );
                        }
                        peer = Some((s, key));
                        key
                    }
                };
                (Some(open), rest, format!(", salt {}...", hex(&s[..4])))
            }
            Some(Lock::Salted(_)) => (Some([0; 32]), &buf[..n], String::new()),
        };
        let packet = match key {
            None => card,
            Some(k) => match open_card(&k, card) {
                (counter, Ok(p)) => {
                    if !quiet {
                        let c = counter.unwrap_or_default();
                        println!(
                            "{got}: {n} bytes from {from}{salt}, counter \
                             {c}: the seal fits"
                        );
                    }
                    opened = p;
                    &opened[..]
                }
                (counter, Err(e)) => {
                    refused += 1;
                    let c = counter.map_or("none".into(), |c| c.to_string());
                    println!(
                        "{name} refused {n} bytes from {from}, counter {c}: \
                         {e} ({refused} refused so far); dropped"
                    );
                    continue;
                }
            },
        };
        let wrote = dev.write(packet);
        if quiet && wrote.is_ok() {
            continue;
        }
        if keys.is_some() {
            let m = packet.len();
            println!("  opened {m} bytes: {}", packet::describe(packet));
        } else {
            println!(
                "{got}: {n} bytes from {from}: {}",
                packet::describe(packet)
            );
        }
        match wrote {
            Ok(_) => println!("  wrote them into {}", dev.name()),
            Err(e) => println!("  {} refused them: {e}", dev.name()),
        }
    }
}

/// Manav's tamperer: a relay on the path. Every card it gets goes on to
/// `--to`, and every card from `--to` goes back to whoever wrote last
/// (chapter 6: both directions). With `--set BYTE=HEX` it first changes
/// that byte of the packet inside and redoes the packet's sums, as anyone
/// on the path could. Chapter 6: with `--copy N` every Nth sealed letter
/// (type 4) in each direction is sent twice, with `--hold N` every Nth is
/// held back and sent after the next one, with `--drop N` every Nth is
/// not sent at all. He reads the counter in the open, and logs it.
/// Chapter 7: with `--drop-hellos N` the first N letters 1 are dropped.
fn tamper(args: &[String]) -> Result<(), String> {
    let o = opts(
        args,
        &[
            "--on",
            "--to",
            "--set",
            "--copy",
            "--hold",
            "--drop",
            "--drop-hellos",
        ],
    )?;
    let on = o.addr("--on")?;
    let to = o.addr("--to")?;
    let set = match o.get("--set") {
        None => None,
        Some(v) => {
            let bad = || format!("--set: '{v}' is not BYTE=HEX (44=4d)");
            let (at, value) = v.split_once('=').ok_or_else(bad)?;
            let at: usize = at.parse().map_err(|_| bad())?;
            let value = u8::from_str_radix(value, 16).map_err(|_| bad())?;
            Some((at, value))
        }
    };
    let every = |name: &str| -> Result<u64, String> {
        match o.get(name) {
            None => Ok(0),
            Some(v) => v.parse().map_err(|_| format!("{name}: '{v}' is not N")),
        }
    };
    let (copy, hold, drop) =
        (every("--copy")?, every("--hold")?, every("--drop")?);
    let mut drop_hellos = every("--drop-hellos")?;
    let sock = UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    println!("Manav: on the path at {on}, passing every card on to {to}");
    if copy + hold + drop > 0 {
        println!(
            "Manav: of the sealed letters each way: every {copy}th sent \
             twice, every {hold}th held back until the next, every \
             {drop}th dropped (0: never)"
        );
    }
    let mut buf = [0u8; 65536];
    let mut back: Option<SocketAddr> = None;
    // Per direction (0: towards --to, 1: back): letters seen, and one
    // letter held back.
    let mut seen = [0u64; 2];
    let mut held: [Option<Vec<u8>>; 2] = [None, None];
    loop {
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let (dir, dest) = if from == to {
            match back {
                Some(b) => (1, b),
                None => continue,
            }
        } else {
            back = Some(from);
            (0, to)
        };
        let card = &mut buf[..n];
        if let Some((at, value)) = set
            && at < n
        {
            let old = card[at];
            card[at] = value;
            // A packet's sums can be redone; a seal cannot.
            let sums = if card[0] >> 4 == 4 {
                packet::redo_sums(card);
                "sums redone"
            } else {
                "not a packet he can read, so no sums to redo"
            };
            println!(
                "Manav: {n} bytes from {from}: byte {at} was {old:#04x}, \
                     now {value:#04x}; {sums}; passed on to {dest}"
            );
        }
        let card = card.to_vec();
        if card.first() == Some(&1) && drop_hellos > 0 {
            drop_hellos -= 1;
            println!(
                "Manav: letter 1 from {from}, {n} bytes: dropped ({} more \
                 to drop)",
                drop_hellos
            );
            continue;
        }
        let letter = card.len() >= 32 && card[0] == 4;
        if !letter || copy + hold + drop == 0 {
            if set.is_none() {
                println!("Manav: {n} bytes from {from}, passed on to {dest}");
            }
            sock.send_to(&card, dest).map_err(|e| e.to_string())?;
            continue;
        }
        seen[dir] += 1;
        let k = seen[dir];
        let counter = u64::from_le_bytes(card[8..16].try_into().expect("8"));
        let hit = |n: u64| n > 0 && k % n == 0;
        let what = if hit(drop) {
            "dropped"
        } else if hit(hold) {
            held[dir] = Some(card.clone());
            "held back"
        } else if hit(copy) {
            sock.send_to(&card, dest).map_err(|e| e.to_string())?;
            sock.send_to(&card, dest).map_err(|e| e.to_string())?;
            "sent twice"
        } else {
            sock.send_to(&card, dest).map_err(|e| e.to_string())?;
            ""
        };
        if !what.is_empty() {
            println!(
                "Manav: letter {k} from {from}, counter {counter}, {n} bytes: \
                 {what}"
            );
        }
        if what != "held back"
            && let Some(old) = held[dir].take()
        {
            sock.send_to(&old, dest).map_err(|e| e.to_string())?;
            let c = u64::from_le_bytes(old[8..16].try_into().expect("8"));
            println!("Manav: counter {c}, held back, sent now, after it");
        }
    }
}
