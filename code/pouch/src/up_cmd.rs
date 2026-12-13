//! `pouch up`, the whole tunnel (chapter 6), keeping time (chapter 7),
//! asking for a cookie under a flood (chapter 8), and, from chapter 9,
//! several peers, each owning its AllowedIPs, each followed to wherever
//! its sealed letters now come from (roaming).
//! A TUN device, the handshake and transport letters as before, plus a
//! third thread that looks at the timers every 10 ms: a fresh handshake
//! when the keys are 120 s old, no key used past 180 s, an empty letter
//! after 10 s of saying nothing back, letter 1 sent again after 5 s plus
//! jitter, giving up after 18 tries; and the three key slots, so letters
//! already on their way under the old keys still open. Under load (more
//! than 50 letters 1 with a fitting mac1 in one second), a letter 1 needs
//! a fitting mac2, or it gets a 64-byte cookie reply instead of any work;
//! Ira's side keeps a cookie it receives and fills mac2 on its next try.
//!
//!   pouch up --config FILE [--on IP:PORT] ...
//!            chapter 9: keys, peers, AllowedIPs, endpoints and FwMark
//!            from an INI file (config.rs); a peer with an Endpoint gets
//!            a letter 1 at the start
//!   pouch up --on IP:PORT --peer IP:PORT --key FILE --peer-key B64 ...
//!            Ira's side: writes letter 1 at the start
//!   pouch up --on IP:PORT --key FILE --peer-key B64 ...
//!            Raghav's side: answers letter 1, from wherever it comes
//!            (one peer, owning every address: chapters 6 to 8)
//!   [--who NAME] [--peer-names A,B]   names for the log
//!   [--quick-fix-roam-any]    Raghav's: follow any letter's source, before
//!                             its seal is checked
//!   [--name NAME] [--mtu N] [--for SECONDS] [--log]
//!   [--timers-divided-by N]   every timer N times shorter (demos only)
//!   [--dump-keys FILE]        at the end, the keys still held (the
//!                             "stolen laptop" of the chapter)
//!   [--quick-fix-keep-keys]   Raghav's: never forget a key
//!   [--load-limit N]          under load above N letters 1 a second (50)
//!   [--no-cookies]            never ask for a cookie (chapter 7's way)
//!   [--quick-fix-rate-limit]  Raghav's: 20 letters 1 a second per
//!                             address, no cookies
//!   [--quick-fix-cookie-ip-only]  Raghav's: the cookie covers the IP only
//!   [--batch N]               chapter 10: up to N letters per system call
//!                             (32; 1 is chapter 9's one at a time)
//!   [--workers N]             chapter 10: N threads seal and open each
//!                             batch (1)
//!   [--stun IP:PORT]... [--meet IP:PORT] [--knocks N] [--knock-every MS]
//!                             chapter 12: before the tunnel, learn our
//!                             outside address, hear the peer's from the
//!                             meeting point, and knock (punch_cmd.rs)
//!   [--relay IP:PORT --relay-key B64] [--relay-always]
//!   [--retry-direct SECONDS]  chapter 13: if no knock gets through (or
//!                             STUN gets no answer), the first peer goes
//!                             through Tanvi's relay over TCP; while it
//!                             does, try the direct way again every
//!                             SECONDS (20); --relay-always is Raghav's
//!                             quick fix: never try direct (relay_cmd.rs)
//! Chapter 12: a peer's PersistentKeepalive (config file): an empty
//! letter after that many seconds with no sealed letter either way.
//!   [--coord FILE --key FILE] [--quick-fix-no-approval]
//!                             chapter 14: no peers typed at all: the
//!                             family register (coord_cmd.rs) gives the
//!                             peers, their AllowedIPs and the rules;
//!                             each peer is knocked at, IPv6 first, and
//!                             relayed when no knock is answered; the
//!                             register is pulled again whenever it
//!                             changes (Raghav's quick fix: accept a
//!                             member without the admin's approval)
//!
//!   [--psk FILE]              chapter 15: 32 bytes (base64) in the
//!                             extra lock slot, the config file's
//!                             PresharedKey (one peer)
//!   [--pq offer|answer --pq-on IP:PORT --pq-peer IP:PORT]
//!                             chapter 15: fill the first peer's slot
//!                             with a fresh ML-KEM secret (pqpsk.rs),
//!                             letters to and from port 51821 at the
//!                             tunnel addresses, so inside the tunnel;
//!                             the offering side starts a round after
//!                             the first handshake and when the keys
//!                             are 100 s old, 20 s before the rekey
//!   [--quick-fix-hash-forward]  Raghav's: one starting key, then each
//!                             round's key is the print of the last
//!   [--pretend-quantum FILE]  the chapter's demonstration only: write
//!                             every private key pouch uses (its static
//!                             key and each fresh one) to FILE, what a
//!                             large quantum computer could work out
//!                             from the public keys on the wire
//!
//! Every line of the log starts with the seconds since pouch started.
//! Learning code: not audited, never for real secrets.

use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pouch::config::Config;
use pouch::cookie::{self, Checker, Jar, Limiter, Load};
use pouch::coord::{self, Candidates, Ports, View};
use pouch::keys::{Random, unbase64};
use pouch::messages;
use pouch::noise::{Initiator, KeyPair};
use pouch::packet;
use pouch::pqpsk::{self, Exchange, Role};
use pouch::relay::{Retry, Where};
use pouch::replay::Verdict;
use pouch::routing::{self, Prefix, Table};
use pouch::stun;
use pouch::timers::{Action, Clocks, Keys, Slot, Slots, Timers};
use pouch::transport::{self, TRANSPORT};
use pouch::tun::{self, Tun};

use crate::coord_cmd::{self, State, Talk};
use crate::handshake_cmd::{ekta, hexs, read_key, short};
use crate::punch_cmd::{self, Plan};
use crate::relay_cmd::{Link, RelayPlan, short_key};

/// The biggest packet the TUN takes (chapter 9): 1,500 on the cable,
/// minus 40 of IPv6 header (the bigger of the two), 8 of UDP and the
/// letter's 32: 1,420, the kernel's and wireguard-go's default.
const MTU: usize = 1500 - 40 - 8 - transport::OVERHEAD;

/// Chapter 10: letters per system call. wireguard-go's IdealBatchSize is
/// 128 (conn/conn.go); 32 is enough for the lab VM.
const BATCH: usize = 32;

/// pouch's own rule, not the protocol's (CVE-2021-46873): a letter 1
/// whose clock reads more than this many seconds ahead of ours is
/// refused and not remembered, so a clock pushed into the future can
/// lock Ira out for at most 10 minutes. The kernel and wireguard-go have
/// no such rule.
const FUTURE_LIMIT: u64 = 600;

/// What happened, for the tally line.
#[derive(Default)]
struct Tally {
    sent: u64,
    opened: u64,
    empty: u64,
    late: u64,
    copies: u64,
    too_old: u64,
    old_keys: u64,
    unopened: u64,
    held_back: u64,
    hellos: u64,
    handshakes: u64,
    keepalives: u64,
    // chapter 8: letters 1 that came in, and what each one cost
    hellos_in: u64,
    bad_mac1: u64,
    cookie_replies: u64,
    unsent: u64,
    mac2_fits: u64,
    limited: u64,
    x25519: u64,
    refused_inside: u64,
    // chapter 9: cryptokey routing and roaming
    no_route: u64,
    wrong_source: u64,
    moves: u64,
    // chapter 14: packets the rules did not allow
    filtered: u64,
}

/// Our letter 1, waiting for its letter 2.
struct Pending {
    ira: Initiator,
    sender: u32,
}

/// Chapter 9: one peer, with its own keys, timers and endpoint.
struct Peer {
    name: &'static str,
    key: [u8; 32],
    /// Where its letters last came from, after they opened: replies go
    /// there.
    endpoint: Option<SocketAddr>,
    slots: Slots,
    timers: Timers,
    pending: Option<Pending>,
    newest_clock: [u8; 12],
    jar: Jar,
    /// Chapter 14: what this peer may start toward us, and we toward
    /// it (None: no rules, every packet passes, as before).
    filter: Option<(Ports, Ports)>,
    /// Chapter 15: the extra lock slot, stirred in at letter 2 (zeros:
    /// empty, as before).
    psk: [u8; 32],
}

/// Everything the three threads share, behind one lock.
struct Live {
    peers: Vec<Peer>,
    table: Table,
    rng: Random,
    tally: Tally,
    checker: Checker,
    load: Load,
    limiter: Limiter,
    under: bool,
    /// The tally at the last once-a-second line under load.
    shown: (u64, u64, u64, u64, u64),
    /// Chapter 13: trying the direct way again, while relayed.
    retry: Option<Retry>,
    /// Chapter 14: the register's side of things.
    mesh: Option<Mesh>,
}

/// A peer as the command line or the config file gives it.
struct PeerOpts {
    key: [u8; 32],
    allowed: Vec<Prefix>,
    endpoint: Option<SocketAddr>,
    /// Chapter 12: PersistentKeepalive, in seconds (0: off).
    persistent: u16,
    /// Chapter 15: the PresharedKey (zeros: none).
    psk: [u8; 32],
}

/// Chapter 15: the post-quantum exchange for the first peer.
struct PqPlan {
    role: Role,
    on: SocketAddr,
    peer: SocketAddr,
    quick: bool,
}

struct Opts {
    on: SocketAddr,
    peers: Vec<PeerOpts>,
    key: KeyPair,
    fwmark: Option<u32>,
    who: Option<String>,
    peer_names: Vec<String>,
    quick_roam_any: bool,
    name: String,
    mtu: usize,
    run_for: Option<u64>,
    log: bool,
    divided: u64,
    clocks: Clocks,
    keep_keys: bool,
    dump_keys: Option<String>,
    load_limit: u32,
    cookies: bool,
    quick_rate: bool,
    quick_ip_only: bool,
    /// Chapter 10: letters per system call (1: one at a time).
    batch: usize,
    /// Chapter 10: threads that seal (and open) each batch.
    workers: usize,
    /// Chapter 12: STUN, the meeting point and the knocks.
    plan: Plan,
    /// Chapter 13: Tanvi's relay, for when no knock gets through.
    relay: Option<RelayPlan>,
    /// Chapter 14: the family register's file (`pouch join --save`).
    coord: Option<String>,
    quick_no_approval: bool,
    pq: Option<PqPlan>,
    /// The chapter's "pretend quantum" file of private keys.
    oracle: Option<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut it = args.iter();
    let (mut on, mut peer, mut key, mut peer_key) = (None, None, None, None);
    let (mut name, mut mtu, mut run_for) = (String::new(), MTU, None);
    let (mut log, mut divided, mut keep_keys) = (false, 1, false);
    let mut dump_keys = None;
    let (mut load_limit, mut cookies) = (50, true);
    let (mut quick_rate, mut quick_ip_only) = (false, false);
    let (mut config, mut who, mut peer_names) = (None, None, Vec::new());
    let mut quick_roam_any = false;
    let (mut batch, mut workers) = (BATCH, 1);
    let mut plan = Plan::new();
    let (mut relay_at, mut relay_key, mut always) = (None, None, false);
    let mut retry = 20u64;
    let (mut coord, mut quick_no_approval) = (None, false);
    let (mut psk, mut pq_role, mut pq_on, mut pq_peer) =
        (None, None, None, None);
    let (mut quick_hash, mut oracle) = (false, None);
    let addr = |s: &str| -> Result<SocketAddr, String> {
        s.parse().map_err(|_| format!("'{s}' is not IP:PORT"))
    };
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--on" => on = Some(addr(val()?)?),
            "--peer" => peer = Some(addr(val()?)?),
            "--key" => key = Some(read_key(val()?)?),
            "--peer-key" => peer_key = Some(unbase64(val()?)?),
            "--name" => name = val()?.clone(),
            "--mtu" => mtu = val()?.parse().map_err(|_| "--mtu N")?,
            "--for" => run_for = Some(val()?.parse().map_err(|_| "--for S")?),
            "--log" => log = true,
            "--timers-divided-by" => {
                divided = val()?.parse().map_err(|_| "--timers-divided-by N")?
            }
            "--dump-keys" => dump_keys = Some(val()?.clone()),
            "--quick-fix-keep-keys" => keep_keys = true,
            "--load-limit" => {
                load_limit = val()?.parse().map_err(|_| "--load-limit N")?
            }
            "--no-cookies" => cookies = false,
            "--quick-fix-rate-limit" => quick_rate = true,
            "--quick-fix-cookie-ip-only" => quick_ip_only = true,
            "--config" => config = Some(val()?.clone()),
            "--who" => who = Some(val()?.clone()),
            "--peer-names" => {
                peer_names = val()?.split(',').map(String::from).collect()
            }
            "--quick-fix-roam-any" => quick_roam_any = true,
            "--batch" => {
                batch = val()?.parse().map_err(|_| "--batch N")?;
                batch = batch.clamp(1, 128);
            }
            "--workers" => {
                workers = val()?.parse().map_err(|_| "--workers N")?;
                workers = workers.clamp(1, 16);
            }
            "--stun" | "--meet" | "--knocks" | "--knock-every" | "--linger"
            | "--meet-wait" => {
                plan.take(a, val()?)?;
            }
            "--relay" => relay_at = Some(addr(val()?)?),
            "--relay-key" => relay_key = Some(unbase64(val()?)?),
            "--relay-always" => always = true,
            "--retry-direct" => {
                retry = val()?.parse().map_err(|_| "--retry-direct S")?
            }
            "--coord" => coord = Some(val()?.clone()),
            "--quick-fix-no-approval" => quick_no_approval = true,
            "--psk" => psk = Some(read_psk(val()?)?),
            "--pq" => {
                pq_role = Some(match val()?.as_str() {
                    "offer" => Role::Offer,
                    "answer" => Role::Answer,
                    v => return Err(format!("--pq offer|answer, not '{v}'")),
                })
            }
            "--pq-on" => pq_on = Some(addr(val()?)?),
            "--pq-peer" => pq_peer = Some(addr(val()?)?),
            "--quick-fix-hash-forward" => quick_hash = true,
            "--pretend-quantum" => oracle = Some(val()?.clone()),
            other => return Err(format!("up: unknown '{other}'")),
        }
    }
    let (key, peers, fwmark) = match config {
        Some(path) => {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("{path}: {e}"))?;
            let c = Config::parse(&text).map_err(|e| format!("{path}: {e}"))?;
            if on.is_none() {
                let port = c.listen_port.ok_or("no --on and no ListenPort")?;
                on = Some(SocketAddr::from(([0, 0, 0, 0], port)));
            }
            if mtu == MTU {
                mtu = c.mtu.unwrap_or(MTU);
            }
            let peers = c.peers.into_iter().map(|p| PeerOpts {
                key: p.public_key,
                allowed: p.allowed_ips,
                endpoint: p.endpoint,
                persistent: p.persistent_keepalive.unwrap_or(0),
                psk: p.preshared_key,
            });
            (
                KeyPair::from_private(c.private_key),
                peers.collect(),
                c.fwmark,
            )
        }
        None if coord.is_some() => {
            // chapter 14: the register gives the peers, once we are up
            (key.ok_or("--key FILE is needed")?, vec![], None)
        }
        None => {
            // chapters 6 to 8: one peer, and it owns every address
            let all = vec![Prefix::parse("0.0.0.0/0")?, Prefix::parse("::/0")?];
            let one = PeerOpts {
                key: peer_key.ok_or("--peer-key BASE64 is needed")?,
                allowed: all,
                endpoint: peer,
                persistent: 0,
                psk: psk.unwrap_or([0; 32]),
            };
            (key.ok_or("--key FILE is needed")?, vec![one], None)
        }
    };
    let relay = match (relay_at, relay_key) {
        (Some(at), Some(key)) => Some(RelayPlan {
            at,
            key,
            always,
            retry: retry * 1000,
        }),
        (None, None) if !always => None,
        _ => {
            return Err(
                "--relay IP:PORT and --relay-key B64 go together".into()
            );
        }
    };
    let pq = match (pq_role, pq_on, pq_peer) {
        (Some(role), Some(on), Some(peer)) => Some(PqPlan {
            role,
            on,
            peer,
            quick: quick_hash,
        }),
        (None, None, None) => None,
        _ => return Err("--pq, --pq-on and --pq-peer go together".into()),
    };
    Ok(Opts {
        on: on.ok_or("--on IP:PORT is needed")?,
        peers,
        key,
        fwmark,
        who,
        peer_names,
        quick_roam_any,
        name,
        mtu,
        run_for,
        log,
        divided,
        clocks: Clocks::divided_by(divided),
        keep_keys,
        dump_keys,
        load_limit,
        cookies,
        quick_rate,
        quick_ip_only,
        batch,
        workers,
        plan,
        relay,
        coord,
        quick_no_approval,
        pq,
        oracle,
    })
}

/// Chapter 15: a 32-byte key in base64, as `wg genpsk` writes one.
fn read_psk(path: &str) -> Result<[u8; 32], String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    unbase64(&text).map_err(|e| format!("{path}: {e}"))
}

/// What every thread needs to know, besides the shared state.
struct Ctx<'a> {
    o: &'a Opts,
    sock: &'a UdpSocket,
    start: Instant,
    /// POUCH_NOW (the book's runs): the clock starts there and runs on.
    base: Option<u64>,
    me: &'static str,
    got: &'static str,
    /// Chapter 13: the relay client, and each peer's stand-in.
    link: Option<&'a Link>,
    /// Chapter 14: on [::], the addresses our letters really leave
    /// from (IPv6, inside IPv4), for the watchers' lines.
    mine: Mutex<(Option<SocketAddr>, Option<SocketAddr>)>,
}

impl Ctx<'_> {
    /// Milliseconds since pouch started: the timers' clock.
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// The wall clock for letter 1, as seconds and nanoseconds.
    fn wall(&self) -> (u64, u32) {
        match self.base {
            Some(b) => {
                let e = self.start.elapsed();
                (b + e.as_secs(), e.subsec_nanos())
            }
            None => {
                let t = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                (t.as_secs(), t.subsec_nanos())
            }
        }
    }

    /// One line of the log. Chapter 13: a stand-in's address is shown
    /// as the key it stands for, "relay:KEY...", and the relay client
    /// prints what the watchers see of those letters, so the tunnel's
    /// own "Ekta saw" line for them is left out.
    fn say(&self, line: impl AsRef<str>) {
        let mut line = line.as_ref().to_string();
        let ins = self
            .link
            .map_or(vec![], |l| l.stand_ins.lock().unwrap().clone());
        for (_, a) in &ins {
            let s = a.to_string();
            if line.contains(&s) {
                if line.starts_with("Ekta saw") {
                    return;
                }
                let label = self.link.and_then(|l| l.label(*a));
                line = line.replace(&s, &label.unwrap_or(s.clone()));
            }
        }
        let t = self.start.elapsed().as_secs_f64();
        println!("{t:8.3} s  {line}");
    }

    fn got(&self) -> &'static str {
        self.got
    }

    /// Where a letter to `to` leaves from, as Ekta sees it.
    fn from(&self, to: SocketAddr) -> SocketAddr {
        let (v6, v4) = *self.mine.lock().unwrap();
        match (to.is_ipv6(), v6, v4) {
            (true, Some(a), _) | (false, _, Some(a)) => a,
            _ => self.o.on,
        }
    }
}

/// Chapter 9: mark our own letters, so a routing rule can keep them out
/// of the tunnel (Linux only).
#[cfg(target_os = "linux")]
fn set_mark(sock: &UdpSocket, mark: u32) -> Result<(), String> {
    tun::set_mark(sock, mark).map_err(|e| format!("FwMark {mark}: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn set_mark(_: &UdpSocket, mark: u32) -> Result<(), String> {
    Err(format!(
        "FwMark {mark}: marks are Linux's; leave it out on macOS"
    ))
}

/// Names for the log: who we are, and who each peer is.
fn names(o: &Opts) -> (&'static str, Vec<&'static str>) {
    let leak = |s: &str| -> &'static str { Box::leak(s.into()) };
    let starts = o.peers.iter().any(|p| p.endpoint.is_some());
    let me = match &o.who {
        Some(w) => leak(w),
        None if starts => "Ira",
        None => "Raghav",
    };
    let usual: &[&str] = match me {
        "Raghav" => &["Ira", "Ira's phone"],
        "Manav" => &["Ira"],
        _ => &["Raghav", "Manav"],
    };
    let peers = (0..o.peers.len())
        .map(|i| match (o.peer_names.get(i), usual.get(i)) {
            (Some(n), _) => leak(n),
            (None, Some(n)) => n,
            (None, None) => leak(&format!("peer {}", i + 1)),
        })
        .collect();
    (me, peers)
}

/// `pouch up ...`: Ira's side with --peer, Raghav's without.
pub fn up(args: &[String]) -> Result<(), String> {
    let mut o = parse(args)?;
    let sock =
        UdpSocket::bind(o.on).map_err(|e| format!("bind {}: {e}", o.on))?;
    let start = Instant::now();
    // Chapter 14: the register first: who we are, the family's servers,
    // our own candidates reported, and the peers we may see.
    let begun = match o.coord.clone() {
        Some(path) => Some(mesh_begin(&mut o, &sock, &path, start)?),
        None => None,
    };
    let (me, peer_names) = names(&o);
    if let Some(mark) = o.fwmark {
        set_mark(&sock, mark)?;
    }
    let dev = Tun::open(&o.name, false)?;
    let base = match std::env::var("POUCH_NOW") {
        Ok(s) => Some(s.parse().map_err(|_| format!("POUCH_NOW: '{s}'"))?),
        Err(_) => None,
    };
    // Chapter 13: connect to Tanvi's relay first, so letters can come
    // through it from the start.
    let link = match &o.relay {
        Some(plan) => {
            let on = sock.local_addr().map_err(|e| e.to_string())?;
            let keys: Vec<[u8; 32]> = o.peers.iter().map(|p| p.key).collect();
            Some(Link::start(plan, &o.key, me, on, &keys, start)?)
        }
        None => None,
    };
    let cx = Ctx {
        o: &o,
        sock: &sock,
        start,
        base,
        me,
        link: link.as_ref(),
        mine: Mutex::new(match &begun {
            Some((_, _, c, _)) => (c.v6, c.inside),
            None => (None, None),
        }),
        got: if me == "Raghav" {
            "Raghav's box got"
        } else {
            Box::leak(format!("{me} got").into())
        },
    };
    if let Some(path) = &o.oracle {
        oracle_add(path, me, "static", &o.key.private);
    }
    cx.say(format!(
        "{me}: opened TUN device {}; letters go from {} (pouch {})",
        dev.name(),
        o.on,
        pouch::VERSION
    ));
    if o.divided > 1 {
        cx.say(format!(
            "{me}: every timer divided by {} for this demonstration: rekey \
             after {} ms, reject after {} ms, retry after {} ms, keepalive \
             after {} ms",
            o.divided,
            o.clocks.rekey_after,
            o.clocks.reject_after,
            o.clocks.rekey_timeout,
            o.clocks.keepalive
        ));
    }
    if o.keep_keys {
        cx.say(format!("{me}: quick fix: never forget a key"));
    }
    if o.quick_rate {
        cx.say(format!(
            "{me}: quick fix: at most 20 letters 1 a second from each \
             address, and no cookies"
        ));
    } else if !o.cookies {
        cx.say(format!("{me}: no cookies: every letter 1 gets an X25519"));
    } else if o.quick_ip_only {
        cx.say(format!("{me}: quick fix: the cookie covers the IP only"));
    }
    if o.quick_roam_any {
        cx.say(format!(
            "{me}: quick fix: a peer's endpoint follows any letter that \
             names its keys, before the seal is checked"
        ));
    }
    if let Some(mark) = o.fwmark {
        cx.say(format!("{me}: our own letters carry the mark {mark}"));
    }
    // Chapter 12: find the first peer through the meeting point, and
    // knock, before any tunnel letter (the same socket, the same port).
    let mut found = None;
    let mut early = vec![];
    let always = o.relay.as_ref().is_some_and(|r| r.always);
    let (mut direct, mut why) = (true, "no knock got through");
    if o.plan.meet.is_some() && !always {
        let say = |line: String| cx.say(line);
        let tried =
            punch_cmd::find_peer(&sock, &o.plan, me, peer_names[0], &say)
                .and_then(|at| {
                    punch_cmd::knock(
                        &sock,
                        at,
                        &o.plan,
                        me,
                        peer_names[0],
                        &say,
                    )
                    .map(|k| (at, k))
                });
        match tried {
            Ok((at, k)) => {
                direct = k.answered > 0;
                found = Some(at);
                early = k.early;
            }
            Err(e) if link.is_some() => {
                cx.say(format!("{me}: no direct way: {e}"));
                (direct, why) = (false, "no direct way");
            }
            Err(e) => return Err(e),
        }
    }
    // A STUN question or a meeting point that got no answer leaves the
    // socket with a short read timeout; the tunnel reads without one.
    sock.set_read_timeout(None).map_err(|e| e.to_string())?;
    // Chapter 13: try direct first; if no knock was answered, the first
    // peer goes through the relay, and the direct way is tried again.
    let mut retry = None;
    if let (Some(l), Some(r)) = (&link, &o.relay)
        && (!direct || always)
    {
        found = l.stand_in(&o.peers[0].key);
        cx.say(format!(
            "{me}: {}: {} goes through Tanvi's relay {}, endpoint {}",
            if always {
                "quick fix: always the relay"
            } else {
                why
            },
            peer_names[0],
            l.at,
            l.label(found.expect("a stand-in for every peer"))
                .unwrap_or_default()
        ));
        if !always && o.plan.meet.is_some() && !o.plan.stun.is_empty() {
            retry = Some(Retry::new(r.retry, cx.now()));
            cx.say(format!(
                "{me}: will try the direct way again every {} s",
                r.retry / 1000
            ));
        }
    }
    let mut checker = Checker::new(&o.key.public);
    checker.ip_only = o.quick_ip_only;
    let mut table = Table::default();
    let mut peers = Vec::new();
    for (i, p) in o.peers.iter().enumerate() {
        for a in &p.allowed {
            table.insert(*a, i);
        }
        let list: Vec<String> =
            p.allowed.iter().map(|a| a.to_string()).collect();
        let endpoint = if i == 0 {
            found.or(p.endpoint)
        } else {
            p.endpoint
        };
        cx.say(format!(
            "{me}: peer {} ({}...), AllowedIPs {}, endpoint {}",
            peer_names[i],
            &pouch::keys::base64(&p.key)[..8],
            list.join(", "),
            endpoint.map_or("not known yet".into(), |e| e.to_string())
        ));
        let mut timers = Timers::default();
        if p.persistent > 0 {
            timers.persistent = u64::from(p.persistent) * 1000 / o.divided;
            cx.say(format!(
                "{me}: peer {}: PersistentKeepalive {} s: an empty letter \
                 after {} s with no letter either way",
                peer_names[i], p.persistent, p.persistent
            ));
        }
        peers.push(Peer {
            name: peer_names[i],
            key: p.key,
            endpoint,
            slots: Slots {
                keep_all: o.keep_keys,
                ..Slots::default()
            },
            timers,
            pending: None,
            newest_clock: [0; 12],
            jar: Jar::new(&p.key),
            filter: None,
            psk: p.psk,
        });
    }
    let live = Mutex::new(Live {
        mesh: None,
        retry,
        peers,
        table,
        rng: Random::from_env(match me {
            "Ira" => 0,
            "Raghav" => 1,
            _ => 2,
        })?,
        tally: Tally::default(),
        checker,
        load: Load::new(o.load_limit),
        limiter: Limiter::default(),
        under: false,
        shown: (0, 0, 0, 0, 0),
    });
    // Chapter 12: a tunnel letter that came through the hole while we
    // knocked (a letter 1 from the kernel's side, say) is read now.
    for (msg, from) in &early {
        match msg.first() {
            Some(&messages::INITIATION) => answer(&cx, &live, msg, *from)?,
            Some(&messages::RESPONSE) => finish_hello(&cx, &live, msg, *from)?,
            _ => {}
        }
    }
    // Chapter 15: listen for the round's letters before the first letter
    // 1, so the first offer never comes before this side listens.
    let pq_sock = match &o.pq {
        Some(plan) => Some(pq_bind(plan)?),
        None => None,
    };
    for (i, p) in o.peers.iter().enumerate() {
        // An Endpoint from the file, or a PersistentKeepalive (as the
        // kernel does when it is set): letter 1 now. A peer found by
        // knocking waits for the first packet to send.
        let punched = i == 0 && found.is_some();
        let answered = {
            let l = live.lock().unwrap();
            l.peers[i].pending.is_some() || l.peers[i].slots.next.is_some()
        };
        if (!punched || p.persistent > 0) && !answered {
            send_hello(&cx, &mut live.lock().unwrap(), i, "pouch starts")?;
        }
    }
    fn fail(e: String) {
        eprintln!("pouch: error: {e}");
        std::process::exit(1);
    }
    // Chapter 14: the peers come from the register, through the same
    // path as every later change.
    let talk = match begun {
        Some((talk, view, mine, st)) => {
            live.lock().unwrap().mesh = Some(Mesh {
                me: mine,
                admin: st.admin_key,
                ..Mesh::default()
            });
            apply(&cx, &live, view)?;
            Some((talk, st))
        }
        None => None,
    };
    std::thread::scope(|s| {
        s.spawn(|| outward(&cx, &dev, &live).unwrap_or_else(fail));
        s.spawn(|| inward(&cx, &dev, &live).unwrap_or_else(fail));
        s.spawn(|| clock(&cx, &live).unwrap_or_else(fail));
        if let Some((t, st)) = talk {
            s.spawn(|| coord_loop(&cx, &live, t, st));
        }
        if let (Some(plan), Some(sock)) = (&o.pq, pq_sock) {
            s.spawn(|| pq_loop(&cx, &live, plan, sock).unwrap_or_else(fail));
        }
        if let Some(secs) = o.run_for {
            std::thread::sleep(Duration::from_secs(secs));
            finish(&cx, &live.lock().unwrap());
            std::process::exit(0);
        }
    });
    Ok(())
}

fn finish(cx: &Ctx, l: &Live) {
    let t = &l.tally;
    let who = if cx.me == "Raghav" {
        "Raghav's box"
    } else {
        cx.me
    };
    cx.say(format!(
        "{who}: tally: {} letters opened ({} empty), {} accepted late, {} \
         copies refused, {} too old, {} under keys past 180 s, {} that did \
         not open; {} sent, {} keepalives, {} packets held back; {} letters \
         1 sent, {} handshakes done",
        t.opened,
        t.empty,
        t.late,
        t.copies,
        t.too_old,
        t.old_keys,
        t.unopened,
        t.sent,
        t.keepalives,
        t.held_back,
        t.hellos,
        t.handshakes
    ));
    if t.hellos_in > 0 || t.bad_mac1 > 0 {
        cx.say(format!(
            "{who}: letters 1 in: {} with a fitting mac1 ({} without); {} \
             cookie replies sent ({} could not be sent); {} with a fitting \
             mac2; {} over the per-address limit; {} opened with an X25519, \
             {} of them refused inside",
            t.hellos_in,
            t.bad_mac1,
            t.cookie_replies,
            t.unsent,
            t.mac2_fits,
            t.limited,
            t.x25519,
            t.refused_inside
        ));
    }
    if l.peers.len() > 1 || t.no_route + t.wrong_source + t.moves > 0 {
        cx.say(format!(
            "{who}: {} packets from the TUN with no peer for their \
             address; {} letters that opened but whose inside source is not \
             that peer's; {} endpoint moves",
            t.no_route, t.wrong_source, t.moves
        ));
    }
    if let Some(m) = &l.mesh {
        for (i, mp) in m.peers.iter().enumerate() {
            cx.say(format!("{who}: {}: {}", l.peers[i].name, mp.how));
        }
        cx.say(format!(
            "{who}: {} packets dropped by the rules",
            t.filtered
        ));
    }
    for p in &l.peers {
        cx.say(format!(
            "{who}: peer {}: endpoint {}",
            p.name,
            p.endpoint.map_or("not known".into(), |e| e.to_string())
        ));
    }
    let now = cx.now();
    let held: Vec<_> = l.peers.iter().flat_map(|p| p.slots.held()).collect();
    let mut list = String::new();
    let mut dump = String::new();
    for k in &held {
        let s = &k.session;
        let _ = write!(
            list,
            "; index {:#010x}, made at {:.1} s",
            s.my_index,
            k.born as f64 / 1000.0
        );
        let _ = writeln!(
            dump,
            "{:#010x} {} {} {}",
            s.my_index,
            hexs(&s.send),
            hexs(&s.receive),
            k.born
        );
    }
    cx.say(format!(
        "{who}: keys still held at {:.1} s: {}{list}",
        now as f64 / 1000.0,
        held.len()
    ));
    if let Some(path) = &cx.o.dump_keys
        && let Err(e) = std::fs::write(path, dump)
    {
        eprintln!("pouch: error: {path}: {e}");
    }
}

fn jitter(l: &mut Live, c: &Clocks) -> u64 {
    u64::from(l.rng.index()) % (c.jitter_max + 1)
}

/// Write letter 1 to peer `i` and start its retry timer.
fn send_hello(
    cx: &Ctx,
    l: &mut Live,
    i: usize,
    why: &str,
) -> Result<(), String> {
    let Some(peer) = l.peers[i].endpoint else {
        return Ok(());
    };
    let (now, c) = (cx.now(), &cx.o.clocks);
    let sender = l.rng.index();
    let e = fresh(cx, l);
    let (secs, nanos) = cx.wall();
    let clock = messages::timestamp(secs, nanos);
    let j = jitter(l, c);
    let p = &mut l.peers[i];
    let (mut msg, ira) =
        messages::initiation(&cx.o.key, &p.key, e, sender, clock)?;
    // chapter 8: mac2, if we hold a cookie from this peer
    let with = match p.jar.sending(&mut msg, now) {
        Some(age) => format!(", with mac2 (a cookie {age} ms old)"),
        None => String::new(),
    };
    if let Err(e) = cx.sock.send_to(&msg, peer) {
        // chapter 9: Ira's address may be gone (she is moving); the
        // retry timer tries again
        cx.say(format!("{}: could not send letter 1: {e}", cx.me));
    }
    p.timers.hello_sent(now, j, c);
    p.timers.any_sent();
    p.timers.traversal(now);
    p.pending = Some(Pending { ira, sender });
    let tries = p.timers.tries;
    l.tally.hellos += 1;
    cx.say(format!(
        "{}: sent letter 1 (try {tries}), 148 bytes, to {peer}: {why}; \
         clock {}{with}",
        cx.me,
        hexs(&clock)
    ));
    cx.say(format!(
        "  if no letter 2 comes, again at {:.3} s ({} ms + {j} ms of jitter)",
        (now + c.rekey_timeout + j) as f64 / 1000.0,
        c.rekey_timeout
    ));
    if cx.o.log || l.tally.hellos == 1 {
        cx.say(ekta(cx.from(peer), peer, &msg));
    }
    Ok(())
}

/// The round's socket on the tunnel address, which exists once the card
/// has it: wait up to 10 s.
fn pq_bind(plan: &PqPlan) -> Result<UdpSocket, String> {
    let mut tries = 0;
    loop {
        match UdpSocket::bind(plan.on) {
            Ok(s) => return Ok(s),
            Err(e) if tries == 100 => {
                return Err(format!("pq: bind {}: {e}", plan.on));
            }
            Err(_) => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Chapter 15: the post-quantum exchange for the first peer. Its letters
/// go to and from port 51821 at the two tunnel addresses, so they leave
/// through our own TUN and travel sealed like any other packet. The new
/// key waits in the slot for the next handshake.
fn pq_loop(
    cx: &Ctx,
    live: &Mutex<Live>,
    plan: &PqPlan,
    sock: UdpSocket,
) -> Result<(), String> {
    let me = cx.me;
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|e| e.to_string())?;
    let (theirs, name) = {
        let l = live.lock().unwrap();
        (l.peers[0].key, l.peers[0].name)
    };
    let mut ex = Exchange::new(plan.role, cx.o.key.public, theirs);
    ex.quick = plan.quick;
    let mut rng = Random::from_env(match plan.role {
        Role::Offer => 151,
        Role::Answer => 152,
    })?;
    if plan.quick {
        cx.say(format!(
            "{me}: quick fix: one starting key, then each round's key is \
             the print of the last (no KEM)"
        ));
    }
    let mut done = None; // the keys (by index) this side's round ran for
    // The offer, sent again every second (up to 10 times) until its
    // answer comes: the first may arrive before the other side listens.
    let mut waiting: Option<(Vec<u8>, u64, u32)> = None;
    let mut installed = 0;
    let mut buf = [0u8; 2048];
    loop {
        let now = cx.now();
        // Only keys that can carry letters: a responder's new keys wait in
        // the next slot until the first letter opens under them, and an
        // offer sent before then would be held back.
        let keys = {
            let l = live.lock().unwrap();
            let k = l.peers[0].slots.current.as_ref();
            k.map(|k| (k.session.my_index, k.age(now)))
        };
        // A round after the first handshake, then whenever the keys are
        // 100 s old (5/6 of Rekey-After-Time), once for each set of keys.
        let old = cx.o.clocks.rekey_after * 5 / 6;
        if let Some((index, age)) = keys
            && done != Some(index)
        {
            let step = match plan.role {
                Role::Offer if ex.round == 0 || age >= old => {
                    done = Some(index);
                    let step = ex.start(&mut rng);
                    if step.reply.is_some() && !plan.quick {
                        cx.say(format!(
                            "{me}: post-quantum round {}: a fresh ML-KEM-768 \
                             lockbox; sent its open half (ek, {} bytes) in a \
                             {}-byte letter to {}, inside the tunnel",
                            ex.round,
                            pqpsk::EK_LEN,
                            pqpsk::OFFER_LEN,
                            plan.peer
                        ));
                    }
                    Some(step)
                }
                Role::Answer if plan.quick && installed > 0 && age >= old => {
                    done = Some(index);
                    ex.quick_next().map(|psk| pqpsk::Step {
                        reply: None,
                        psk: Some(psk),
                    })
                }
                _ => None,
            };
            if let Some(step) = step {
                if let Some(msg) = &step.reply {
                    let _ = sock.send_to(msg, plan.peer);
                    // The quick fix's starting key gets no answer: it is
                    // sent three more times, a second apart, in case the
                    // first arrives before the other side listens.
                    let sent = if plan.quick { 7 } else { 0 };
                    waiting = Some((msg.clone(), now, sent));
                }
                if let Some((round, psk)) = step.psk {
                    install(cx, live, name, round, &psk, &mut installed);
                }
            }
        }
        if let Some((msg, at, tries)) = &mut waiting
            && now >= *at + 1000
            && *tries < 10
        {
            let _ = sock.send_to(msg, plan.peer);
            (*at, *tries) = (now, *tries + 1);
            cx.say(if plan.quick {
                format!("{me}: quick fix: sent the starting key again")
            } else {
                format!(
                    "{me}: post-quantum round {}: no answer within 1 s; sent \
                     the lockbox again",
                    ex.round
                )
            });
        }
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(_) => continue,
        };
        if from != plan.peer {
            continue;
        }
        let step = match ex.take(&buf[..n], &mut rng) {
            Ok(s) => s,
            Err(e) => {
                cx.say(format!("{me}: pq: {n} bytes from {from}: {e}"));
                continue;
            }
        };
        match pqpsk::read(&buf[..n]) {
            _ if step.psk.is_none() => {}
            Ok(pqpsk::Letter::Offer { round, .. }) => cx.say(format!(
                "{me}: post-quantum round {round}: got a lockbox (ek, {} \
                 bytes); locked a fresh 32-byte secret in it and sent it \
                 back (ct, {} bytes) in a {}-byte letter",
                pqpsk::EK_LEN,
                pqpsk::CT_LEN,
                pqpsk::ANSWER_LEN
            )),
            Ok(pqpsk::Letter::Answer { round, .. }) => cx.say(format!(
                "{me}: post-quantum round {round}: got the locked secret \
                 (ct, {} bytes); opened it with the lockbox's key",
                pqpsk::CT_LEN
            )),
            _ => {}
        }
        if step.psk.is_some() && plan.role == Role::Offer {
            waiting = None;
        }
        // Into our own slot first, then the answer: the other side opens
        // it and fills its slot after ours is ready.
        let first = installed == 0;
        if let Some((round, psk)) = step.psk {
            install(cx, live, name, round, &psk, &mut installed);
            if plan.quick {
                // the quick fix's start: no hashing forward on these keys,
                // the same as the offering side (read now: the letter may
                // have come in the same wait as the keys)
                let l = live.lock().unwrap();
                let k = l.peers[0].slots.current.as_ref();
                done = k.map(|k| k.session.my_index);
            }
        }
        if let Some(msg) = &step.reply {
            let _ = sock.send_to(msg, plan.peer);
        }
        // The side that fills its slot last starts a fresh handshake at
        // once after the first round, so the tunnel stops resting on
        // X25519 alone in milliseconds, not at the next rekey.
        if first && installed > 0 && plan.role == Role::Offer {
            let mut l = live.lock().unwrap();
            l.peers[0].timers.tries = 0;
            send_hello(
                cx,
                &mut l,
                0,
                "the first post-quantum key is in both slots",
            )?;
        }
    }
}

fn install(
    cx: &Ctx,
    live: &Mutex<Live>,
    name: &str,
    round: u32,
    psk: &[u8; 32],
    installed: &mut u32,
) {
    live.lock().unwrap().peers[0].psk = *psk;
    *installed += 1;
    cx.say(format!(
        "{}: round {round}: the extra lock slot for {name} now holds the key \
         with fingerprint {}; the next handshake stirs it in",
        cx.me,
        pqpsk::fingerprint(psk)
    ));
}

/// A fresh key pair for one handshake. Chapter 15's demonstration
/// (--pretend-quantum) writes its private half to a file, as a large
/// quantum computer could work it out from the public half on the wire.
fn fresh(cx: &Ctx, l: &mut Live) -> KeyPair {
    let e = KeyPair::from_private(l.rng.key());
    if let Some(path) = &cx.o.oracle {
        oracle_add(path, cx.me, "fresh", &e.private);
    }
    e
}

fn oracle_add(path: &str, me: &str, what: &str, key: &[u8; 32]) {
    use std::io::Write as _;
    let line = format!("{me} {what} {}\n", pouch::keys::base64(key));
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

/// The empty letter to peer `i` under its current keys, if they may
/// still seal.
fn send_empty(
    cx: &Ctx,
    l: &mut Live,
    i: usize,
    why: &str,
) -> Result<(), String> {
    let (now, c) = (cx.now(), &cx.o.clocks);
    let p = &mut l.peers[i];
    let Some(peer) = p.endpoint else {
        return Ok(());
    };
    let Some(k) = p.slots.current.as_mut().filter(|k| k.usable(now, c)) else {
        return Ok(());
    };
    let counter = k.sent;
    k.sent += 1;
    let msg = transport::seal(
        &k.session.send,
        k.session.their_index,
        counter,
        &[],
        cx.o.mtu,
    )?;
    if let Err(e) = cx.sock.send_to(&msg, peer) {
        cx.say(format!("{}: could not send the empty letter: {e}", cx.me));
        return Ok(());
    }
    p.timers.any_sent();
    p.timers.traversal(now);
    l.tally.sent += 1;
    l.tally.keepalives += 1;
    cx.say(format!(
        "{}: sent the {}-byte empty letter, counter {counter}: {why}",
        cx.me,
        msg.len()
    ));
    cx.say(ekta(cx.from(peer), peer, &msg));
    Ok(())
}

/// The third thread: every 10 ms, for each peer, forget keys past 180 s
/// and act on any timer that has run out.
fn clock(cx: &Ctx, live: &Mutex<Live>) -> Result<(), String> {
    loop {
        std::thread::sleep(Duration::from_millis(10));
        let mut l = live.lock().unwrap();
        let now = cx.now();
        if l.under || l.shown.0 != l.tally.hellos_in {
            per_second(cx, &mut l, now);
        }
        for i in 0..l.peers.len() {
            tick(cx, &mut l, i, now)?;
        }
        retry_tick(cx, &mut l, now);
        mesh_tick(cx, &mut l, now);
    }
}

/// Chapter 13: where the retry asks and knocks, from the plan.
fn retry_where(cx: &Ctx, l: &Live) -> Option<Where<'static>> {
    Some(Where {
        stun: *cx.o.plan.stun.first()?,
        meet: cx.o.plan.meet?,
        me: cx.me,
        want: l.peers.first()?.name,
    })
}

/// Chapter 13: while the first peer is relayed, the next small letter
/// of the direct try, if one is due.
fn retry_tick(cx: &Ctx, l: &mut Live, now: u64) {
    let mut id = [0u8; 12];
    l.rng.fill(&mut id);
    let Some(w) = retry_where(cx, l) else { return };
    let Some(r) = l.retry.as_mut() else { return };
    let me = w.me;
    if let Some((msg, to, why)) = r.due(now, id, &w) {
        let _ = cx.sock.send_to(&msg, to);
        cx.say(format!(
            "{me}: the direct way again, {why}: {} bytes to {to}",
            msg.len()
        ));
    }
}

/// Chapter 13: a STUN answer or a meeting point's line, while the
/// retry runs, is its next step. True: it was one of those.
fn direct_again(
    cx: &Ctx,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
) -> bool {
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let Some(w) = retry_where(cx, l) else {
        return false;
    };
    let Some(r) = l.retry.as_mut() else {
        return false;
    };
    let me = w.me;
    let ours = from == w.meet
        || stun::parse(msg).is_ok_and(|m| m.kind == stun::BINDING_RESPONSE);
    if !ours {
        return false;
    }
    let (out, through) = r.heard(msg, from, cx.now(), &w);
    if let Some((m, to, why)) = out {
        let _ = cx.sock.send_to(&m, to);
        cx.say(format!(
            "{me}: the direct way again, {why}: {} bytes to {to}",
            m.len()
        ));
    }
    if let Some(at) = through {
        cx.say(format!(
            "{me}: a knock to {at} was answered: the hole is open"
        ));
        roam(cx, l, 0, at, "a knock got through");
        l.retry = None;
    }
    true
}

/// One peer's timers, at `now`.
fn tick(cx: &Ctx, l: &mut Live, i: usize, now: u64) -> Result<(), String> {
    let c = &cx.o.clocks;
    {
        let p = &mut l.peers[i];
        for (slot, index) in p.slots.wipe(now, c) {
            cx.say(format!(
                "{}: wiped the keys with index {index:#010x} ({slot:?} \
                 slot): {} ms old, past Reject-After-Time",
                cx.me, c.reject_after
            ));
        }
    }
    let due = l.peers[i].timers.due(now);
    {
        let l = &mut *l;
        match due {
            None => {}
            Some(Action::Retry) => {
                send_hello(cx, l, i, "no letter 2 in time")?;
            }
            Some(Action::GiveUp) => {
                l.peers[i].pending = None;
                cx.say(format!(
                    "{}: gave up after {} letters 1 with no answer; the \
                     next packet to send starts again",
                    cx.me,
                    pouch::timers::MAX_TRIES
                ));
            }
            Some(Action::Keepalive { again }) => {
                send_empty(
                    cx,
                    l,
                    i,
                    "a keepalive: letters came in and we sent nothing back \
                     for 10 s",
                )?;
                if again {
                    l.peers[i].timers.data_received(now, c);
                }
            }
            Some(Action::NewHandshake)
                if !l.peers[i].timers.trying()
                    && l.peers[i].timers.may_send_hello(now, c) =>
            {
                l.peers[i].timers.tries = 0;
                send_hello(
                    cx,
                    l,
                    i,
                    "we sent letters and heard nothing for 15 s",
                )?;
            }
            Some(Action::NewHandshake) => {}
            Some(Action::Persistent) => persistent(cx, l, i, now)?,
        }
    }
    Ok(())
}

/// Chapter 12: PersistentKeepalive ran out: nothing sealed either way
/// for that long. The empty letter if the keys may still seal (and a
/// fresh handshake too once they are 120 s old, as for any letter we
/// send); letter 1 if there are no usable keys (the kernel's
/// wg_packet_send_keepalive, which stages the letter and so starts a
/// handshake).
fn persistent(
    cx: &Ctx,
    l: &mut Live,
    i: usize,
    now: u64,
) -> Result<(), String> {
    let c = &cx.o.clocks;
    let secs = l.peers[i].timers.persistent / 1000;
    let usable = l.peers[i].slots.current.as_ref();
    match usable.filter(|k| k.usable(now, c)) {
        Some(k) => {
            let rekey = k.rekey_after_send(now, c);
            let why = format!(
                "a persistent keepalive: no letter either way for {secs} s"
            );
            send_empty(cx, l, i, &why)?;
            let t = &mut l.peers[i].timers;
            if rekey && !t.trying() && t.may_send_hello(now, c) {
                t.tries = 0;
                send_hello(cx, l, i, "a persistent keepalive, keys 120 s old")?;
            }
        }
        None => {
            let t = &mut l.peers[i].timers;
            if !t.trying() && t.may_send_hello(now, c) {
                t.tries = 0;
                send_hello(cx, l, i, "a persistent keepalive, no usable keys")?;
            } else {
                t.traversal(now);
            }
        }
    }
    Ok(())
}

/// Chapter 10: one letter to seal, numbered under the lock, sealed
/// outside it.
struct SealJob {
    key: [u8; 32],
    to: u32,
    counter: u64,
    peer: SocketAddr,
}

/// Chapter 10: up to `bufs.len()` packets from the TUN; with a batch of
/// 1, one `read`, as in chapter 9.
fn read_batch(
    dev: &Tun,
    bufs: &mut [Vec<u8>],
    lens: &mut [usize],
) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    if bufs.len() > 1 {
        return dev.read_many(bufs, lens);
    }
    lens[0] = dev.read(&mut bufs[0])?;
    Ok(1)
}

/// Chapter 10: send the letters in order; on Linux, with a batch, one
/// `sendmmsg` for all of them.
fn send_batch(
    sock: &UdpSocket,
    letters: &[(&[u8], SocketAddr)],
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if letters.len() > 1 {
        return tun::send_many(sock, letters).map(|_| ());
    }
    for (msg, to) in letters {
        sock.send_to(msg, to)?;
    }
    Ok(())
}

/// Chapter 10: at least one letter from the socket, and on Linux, with a
/// batch, every letter already waiting (one `recvmmsg`).
fn recv_batch(
    sock: &UdpSocket,
    bufs: &mut [Vec<u8>],
    got: &mut [(usize, SocketAddr)],
) -> std::io::Result<usize> {
    // Chapter 14: a socket on [::] gets IPv4 letters too, from
    // "IPv4-mapped" addresses (::ffff:192.0.2.50); they are written back
    // as the plain IPv4 addresses the rest of pouch compares with.
    let canon =
        |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
    #[cfg(target_os = "linux")]
    if bufs.len() > 1 {
        let n = tun::recv_many(sock, bufs, got)?;
        for g in &mut got[..n] {
            g.1 = canon(g.1);
        }
        return Ok(n);
    }
    let (n, from) = sock.recv_from(&mut bufs[0])?;
    got[0] = (n, canon(from));
    Ok(1)
}

/// Chapter 10: run `work` on each (item, job) pair, on `workers` threads
/// when there are enough items, keeping every result in its own place,
/// so the order of the letters does not change.
fn in_parallel<A: Send, B: Sync>(
    workers: usize,
    items: &mut [A],
    jobs: &[B],
    work: impl Fn(&mut A, &B) + Sync,
) {
    if workers < 2 || items.len() < 2 * workers {
        for (a, b) in items.iter_mut().zip(jobs) {
            work(a, b);
        }
        return;
    }
    let per = items.len().div_ceil(workers);
    std::thread::scope(|s| {
        for (a, b) in items.chunks_mut(per).zip(jobs.chunks(per)) {
            let work = &work;
            s.spawn(move || {
                for (a, b) in a.iter_mut().zip(b) {
                    work(a, b);
                }
            });
        }
    });
}

/// TUN to UDP: the packet's destination picks the peer (the longest
/// prefix in the table: chapter 9), then it is sealed under that peer's
/// current keys, next counter; a fresh handshake once those keys are 120 s
/// old. Chapter 10: a batch of packets at a time; the lock is held only
/// to pick the peers and number the letters, the sealing happens outside
/// it, into buffers kept from one batch to the next, and the batch goes
/// out in the order it was numbered.
fn outward(cx: &Ctx, dev: &Tun, live: &Mutex<Live>) -> Result<(), String> {
    let (o, me) = (cx.o, cx.me);
    let mut bufs = vec![vec![0u8; 65536]; o.batch];
    let mut lens = vec![0usize; o.batch];
    let mut outs: Vec<Vec<u8>> = vec![Vec::with_capacity(1600); o.batch];
    let mut jobs: Vec<(usize, SealJob)> = Vec::with_capacity(o.batch);
    loop {
        let n = read_batch(dev, &mut bufs, &mut lens)
            .map_err(|e| format!("read: {e}"))?;
        jobs.clear();
        {
            let mut g = live.lock().unwrap();
            let l = &mut *g;
            let now = cx.now();
            for b in 0..n {
                let packet =
                    bufs[b].get(tun::HEADER_LEN..lens[b]).unwrap_or(&[]);
                if packet.is_empty() {
                    continue;
                }
                if let Some(job) = number(cx, l, packet, now)? {
                    jobs.push((b, job));
                }
            }
        }
        // Seal, outside the lock: the other thread may open meanwhile.
        let mut work: Vec<(&mut Vec<u8>, &[u8])> = Vec::new();
        let mut outs_iter = outs.iter_mut();
        for (b, _) in &jobs {
            let packet = &bufs[*b][tun::HEADER_LEN..lens[*b]];
            work.push((outs_iter.next().expect("one per packet"), packet));
        }
        let only: Vec<&SealJob> = jobs.iter().map(|(_, j)| j).collect();
        let mut failed = None;
        let errors = Mutex::new(&mut failed);
        in_parallel(o.workers, &mut work, &only, |(out, packet), j| {
            if let Err(e) = transport::seal_into(
                &j.key, j.to, j.counter, packet, o.mtu, out,
            ) {
                **errors.lock().unwrap() = Some(e);
            }
        });
        if let Some(e) = failed {
            return Err(e);
        }
        let letters: Vec<(&[u8], SocketAddr)> = work
            .iter()
            .zip(&only)
            .map(|((out, _), j)| (out.as_slice(), j.peer))
            .collect();
        if let Err(e) = send_batch(cx.sock, &letters) {
            cx.say(format!(
                "{me}: could not send {} letters: {e}",
                letters.len()
            ));
        }
    }
}

/// Chapter 10, under the lock: which peer, which keys, which counter for
/// this packet; the timers and the log as in chapter 9. None: held back
/// or dropped.
fn number(
    cx: &Ctx,
    l: &mut Live,
    packet: &[u8],
    now: u64,
) -> Result<Option<SealJob>, String> {
    let (o, c, me) = (cx.o, &cx.o.clocks, cx.me);
    let to_ip = routing::destination(packet);
    let Some(i) = to_ip.and_then(|ip| l.table.lookup(ip)) else {
        l.tally.no_route += 1;
        if l.tally.no_route <= SHOW {
            cx.say(format!(
                "{me}: the TUN gave {} bytes for {}: no peer's AllowedIPs \
                 hold it; dropped",
                packet.len(),
                to_ip.map_or("?".into(), |a| a.to_string())
            ));
        }
        return Ok(None);
    };
    let p = &mut l.peers[i];
    let peer = p.endpoint;
    let (k, peer) = match (p.slots.current.as_mut(), peer) {
        (Some(k), Some(p)) if k.usable(now, c) => (k, p),
        _ => {
            l.tally.held_back += 1;
            let t = &mut l.peers[i].timers;
            if !t.trying() && t.may_send_hello(now, c) {
                t.tries = 0;
                send_hello(cx, l, i, "a packet to send, no usable keys")?;
            }
            return Ok(None);
        }
    };
    let counter = k.sent;
    if counter >= transport::COUNTER_LIMIT {
        return Err("this key has sealed all the letters it may".into());
    }
    k.sent += 1;
    let (key, to) = (k.session.send, k.session.their_index);
    let rekey = k.rekey_after_send(now, c);
    let age = k.age(now);
    l.tally.sent += 1;
    let j = jitter(l, c);
    let name = l.peers[i].name;
    let t = &mut l.peers[i].timers;
    t.any_sent();
    t.traversal(now);
    t.data_sent(now, j, c);
    if o.log || counter < 2 {
        let size =
            transport::OVERHEAD + transport::padded_len(packet.len(), o.mtu);
        cx.say(format!(
            "{me}: the TUN gave {} bytes: {}; for {name}, sealed under \
             index {to:#010x} with counter {counter}, {size} bytes, to {peer}",
            packet.len(),
            packet::describe(packet),
        ));
    }
    if rekey && !t.trying() && t.may_send_hello(now, c) {
        t.tries = 0;
        let why = format!("the keys are {:.3} s old", age as f64 / 1e3);
        send_hello(cx, l, i, &why)?;
    }
    Ok(Some(SealJob {
        key,
        to,
        counter,
        peer,
    }))
}

/// Chapter 10: one type-4 letter of a batch: the keys its index names,
/// found under the lock, opened outside it.
struct OpenJob {
    peer: usize,
    key: [u8; 32],
    out: transport::Outside,
    from: SocketAddr,
}

/// UDP to TUN: letter 1 is answered, letter 2 finishes our handshake, and
/// a type-4 letter is opened under whichever slot its index names.
/// Chapter 10: a batch of letters at a time; type-4 letters are opened
/// outside the lock (on several threads with --workers), then judged by
/// the replay window, one by one, in the order they arrived.
fn inward(cx: &Ctx, dev: &Tun, live: &Mutex<Live>) -> Result<(), String> {
    let batch = cx.o.batch;
    let mut bufs = vec![vec![0u8; 65536]; batch];
    let mut got = vec![(0usize, cx.o.on); batch];
    let mut jobs: Vec<Option<OpenJob>> = Vec::with_capacity(batch);
    loop {
        let n = recv_batch(cx.sock, &mut bufs, &mut got)
            .map_err(|e| e.to_string())?;
        jobs.clear();
        for b in 0..n {
            let (len, from) = got[b];
            let msg = &bufs[b][..len];
            let job = match msg.first() {
                Some(&TRANSPORT) => find_keys(cx, live, msg, from),
                _ if direct_again(cx, live, msg, from) => None,
                _ if mesh_heard(cx, live, msg, from) => None,
                _ if punch_cmd::late_knock(
                    cx.sock,
                    msg,
                    from,
                    cx.me,
                    // chapter 14: dozens of knocks a minute; answered
                    // quietly
                    &|s| {
                        if cx.o.coord.is_none() {
                            cx.say(s)
                        }
                    },
                ) =>
                {
                    None
                }
                _ => {
                    // a handshake letter: letters before it are opened
                    // first, so the order holds
                    open_all(cx, dev, live, &mut bufs[..b], &got, &mut jobs)?;
                    jobs.clear();
                    jobs.extend((0..b).map(|_| None));
                    let msg = &bufs[b][..len];
                    match msg.first() {
                        Some(&messages::INITIATION) => {
                            answer(cx, live, msg, from)?
                        }
                        Some(&messages::RESPONSE) => {
                            finish_hello(cx, live, msg, from)?
                        }
                        Some(&cookie::COOKIE_REPLY) => {
                            cookie_reply(cx, live, msg, from)
                        }
                        other => cx.say(format!(
                            "{}: {len} bytes from {from}, type {other:?}: \
                             ignored",
                            cx.me
                        )),
                    }
                    None
                }
            };
            jobs.push(job);
        }
        open_all(cx, dev, live, &mut bufs[..n], &got, &mut jobs)?;
    }
}

/// Chapter 10, under the lock: whose keys this letter names, and whether
/// they may still be used. None: refused (and said why).
fn find_keys(
    cx: &Ctx,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
) -> Option<OpenJob> {
    let (c, me, n) = (&cx.o.clocks, cx.me, msg.len());
    let out = match transport::outside(msg) {
        Ok(x) => x,
        Err(e) => {
            cx.say(format!("{me} refused {n} bytes from {from}: {e}"));
            return None;
        }
    };
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let now = cx.now();
    let Some(i) = (0..l.peers.len())
        .find(|&i| l.peers[i].slots.find(out.receiver).is_some())
    else {
        l.tally.unopened += 1;
        cx.say(format!(
            "{me} refused {n} bytes from {from}: no keys with index {:#010x} \
             (never made, or wiped)",
            out.receiver
        ));
        return None;
    };
    if cx.o.quick_roam_any {
        // Raghav's quick fix: believe the address before the seal
        roam(cx, l, i, from, "a letter naming its keys, not yet opened");
    }
    let (_, k) = l.peers[i].slots.find(out.receiver).expect("found");
    if !cx.o.keep_keys && !k.usable(now, c) {
        l.tally.old_keys += 1;
        cx.say(format!(
            "{me} refused {n} bytes from {from}: keys {:#010x} are past \
             Reject-After-Time",
            out.receiver
        ));
        return None;
    }
    Some(OpenJob {
        peer: i,
        key: k.session.receive,
        out,
        from,
    })
}

/// Chapter 10: open every letter of the batch that has a job, outside
/// the lock, then judge them in order under it, then write the packets
/// that passed to the TUN, in the same order.
fn open_all(
    cx: &Ctx,
    dev: &Tun,
    live: &Mutex<Live>,
    bufs: &mut [Vec<u8>],
    got: &[(usize, SocketAddr)],
    jobs: &mut [Option<OpenJob>],
) -> Result<(), String> {
    if jobs.iter().all(Option::is_none) {
        return Ok(());
    }
    let mut work: Vec<(&mut [u8], Option<usize>)> = bufs
        .iter_mut()
        .zip(got)
        .map(|(b, &(len, _))| (&mut b[..len], None))
        .collect();
    let jobs_ro: &[Option<OpenJob>] = jobs;
    in_parallel(cx.o.workers, &mut work, jobs_ro, |(msg, opened), j| {
        if let Some(j) = j {
            *opened =
                transport::open_in_place(&j.key, msg).ok().map(|p| p.len());
        }
    });
    let mut write: Vec<(usize, usize)> = Vec::new(); // (buffer, length)
    {
        let mut g = live.lock().unwrap();
        let l = &mut *g;
        for (b, j) in jobs_ro.iter().enumerate() {
            let (msg, opened) = &work[b];
            let padded = opened.map(|len| {
                &msg[transport::HEADER_LEN..transport::HEADER_LEN + len]
            });
            if let Some(j) = j
                && let Some(len) = judge(cx, l, j, got[b].0, padded)?
            {
                write.push((b, len));
            }
        }
    }
    for (b, len) in write {
        let packet =
            &work[b].0[transport::HEADER_LEN..transport::HEADER_LEN + len];
        if let Err(e) = dev.write(packet) {
            cx.say(format!("  {} refused them: {e}", dev.name()));
        }
    }
    Ok(())
}

/// After the seal (`padded`: the padded packet, if the seal fitted):
/// the replay window, roaming, the inside check and the timers, as in
/// chapter 9, under the lock. Some(len): the packet to write is the
/// first `len` bytes after the header.
fn judge(
    cx: &Ctx,
    l: &mut Live,
    j: &OpenJob,
    n: usize,
    padded: Option<&[u8]>,
) -> Result<Option<usize>, String> {
    let (c, me, got) = (&cx.o.clocks, cx.me, cx.got());
    let (i, from, out) = (j.peer, j.from, j.out);
    let now = cx.now();
    let name = l.peers[i].name;
    let Some(padded) = padded else {
        l.tally.unopened += 1;
        cx.say(format!("{me} refused {n} bytes from {from}: no seal fits"));
        return Ok(None);
    };
    // The keys may have been wiped while the letter was being opened.
    let Some((slot, k)) = l.peers[i].slots.find(out.receiver) else {
        l.tally.unopened += 1;
        return Ok(None);
    };
    // The seal first: only a counter the sender sealed may move the
    // window.
    let verdict = k.window.check(out.counter);
    let age = k.age(now);
    let t = &mut l.tally;
    match verdict {
        Verdict::New => t.opened += 1,
        Verdict::Late => {
            t.opened += 1;
            t.late += 1;
        }
        Verdict::Copy => t.copies += 1,
        Verdict::TooOld | Verdict::OverLimit => t.too_old += 1,
    }
    let c_ = out.counter;
    if !verdict.accepted() {
        if t.copies + t.too_old <= SHOW || cx.o.log {
            cx.say(format!(
                "{got}: {n} bytes from {from}, counter {c_}: {verdict:?}, \
                 refused"
            ));
        }
        return Ok(None);
    }
    // Chapter 9, roaming: this letter opened under the peer's keys and
    // its counter is new, so its outside address is the peer's address
    // now (the whitepaper, section 2.1).
    if !cx.o.quick_roam_any {
        roam(
            cx,
            l,
            i,
            from,
            &format!("a letter that opened, counter {c_}"),
        );
    }
    let p = &mut l.peers[i];
    if slot == Slot::Next {
        p.slots.confirm();
        p.timers.handshake_done();
        cx.say(format!(
            "{got}: the first letter under the new keys {:#010x}: next \
             becomes current, current becomes previous; now we may send \
             under them",
            out.receiver
        ));
    } else if slot == Slot::Previous && (cx.o.log || l.tally.opened < 5_000) {
        cx.say(format!(
            "{got}: {n} bytes under the previous keys {:#010x} ({:.3} s \
             old), counter {c_}: still open, a letter already on its way",
            out.receiver,
            age as f64 / 1e3
        ));
    }
    p.timers.any_received();
    p.timers.traversal(now);
    let packet = match transport::unpad(padded) {
        Ok(p) => p,
        Err(e) => {
            cx.say(format!("{me} refused counter {c_}: {e}"));
            return Ok(None);
        }
    };
    let show = cx.o.log || c_ < 2;
    // Chapter 9, the inside check: the packet's own source address must
    // be one this peer owns, by the same longest-prefix lookup.
    let src = routing::source(packet);
    if !packet.is_empty() && src.and_then(|a| l.table.lookup(a)) != Some(i) {
        l.tally.wrong_source += 1;
        let owner = src
            .and_then(|a| l.table.lookup(a))
            .map_or("nobody", |j| l.peers[j].name);
        if l.tally.wrong_source <= SHOW || cx.o.log {
            cx.say(format!(
                "{me} refused counter {c_} from {name} ({from}): it opened, \
                 but its inside source {} belongs to {owner}, not {name}",
                src.map_or("?".into(), |a| a.to_string())
            ));
        }
        return Ok(None);
    }
    // Chapter 14, the rules: may this peer start this packet, or is it an
    // answer to what we may start toward it?
    if let Some((i_, o_)) = l.peers[i].filter
        && !packet.is_empty()
        && !coord::filter_allows(i_, o_, packet)
    {
        l.tally.filtered += 1;
        if l.tally.filtered <= SHOW || cx.o.log {
            cx.say(format!(
                "{me} dropped counter {c_} from {name}: {}: the rules let \
                 {name} start only {}",
                packet::describe(packet),
                i_.text()
            ));
        }
        return Ok(None);
    }
    let p = &mut l.peers[i];
    if packet.is_empty() {
        l.tally.empty += 1;
        if show || c_ > 1 {
            cx.say(format!(
                "{got}: {n} bytes from {from}, counter {c_}: the empty letter"
            ));
        }
    } else {
        p.timers.data_received(now, c);
        if show {
            cx.say(format!(
                "{got}: {n} bytes from {from} under index {:#010x}, counter \
                 {c_}: {}",
                out.receiver,
                packet::describe(packet)
            ));
        }
    }
    // 6.2: keys this side made that are 165 s old, and letters still
    // coming in: one handshake now, before they stop working.
    let late = p
        .slots
        .current
        .as_ref()
        .is_some_and(|k| k.rekey_after_receive(now, c) && k.usable(now, c));
    if late && !p.timers.lastminute && !p.timers.trying() {
        p.timers.lastminute = true;
        p.timers.tries = 0;
        send_hello(cx, l, i, "the keys are 165 s old")?;
    }
    Ok((!packet.is_empty()).then_some(packet.len()))
}

/// Chapter 9: peer `i`'s letters now come from `from`; replies go there.
/// Chapter 13: a direct endpoint is kept when a letter comes through the
/// relay (both ways may carry letters for a moment while the other side
/// moves), and a direct letter ends the retrying.
fn roam(cx: &Ctx, l: &mut Live, i: usize, from: SocketAddr, why: &str) {
    let p = &mut l.peers[i];
    if p.endpoint == Some(from) {
        return;
    }
    if let (Some(link), Some(now_at)) = (cx.link, p.endpoint) {
        let relayed = |a| link.label(a).is_some();
        if relayed(from) && !relayed(now_at) {
            return;
        }
        if !relayed(from) && i == 0 {
            l.retry = None;
        }
    }
    let p = &mut l.peers[i];
    let old = p.endpoint.map_or("nowhere yet".into(), |e| e.to_string());
    p.endpoint = Some(from);
    l.tally.moves += 1;
    cx.say(format!(
        "{}: {}'s endpoint moves from {old} to {from} ({why}); replies go \
         there now",
        cx.me, p.name
    ));
}

/// Letter 2 for our letter 1: new keys, used at once.
fn finish_hello(
    cx: &Ctx,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
) -> Result<(), String> {
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    // letter 2's bytes 8-11: the receiver index, our letter 1's sender
    let to = msg
        .get(8..12)
        .map(|b| u32::from_le_bytes(b.try_into().expect("4")));
    let Some(i) = (0..l.peers.len()).find(|&i| {
        to.is_some() && l.peers[i].pending.as_ref().map(|p| p.sender) == to
    }) else {
        cx.say(format!("{}: a letter 2 from {from}, none awaited", cx.me));
        return Ok(());
    };
    let mut p = l.peers[i].pending.take().expect("found");
    let psk = l.peers[i].psk;
    match messages::read_response_with(
        &mut p.ira, &cx.o.key, p.sender, msg, &psk,
    ) {
        Ok(s) => {
            let now = cx.now();
            roam(cx, l, i, from, "letter 2 opened");
            let peer = &mut l.peers[i];
            peer.slots.add(Keys::new(s, now, true));
            peer.timers.handshake_done();
            peer.timers.any_received();
            peer.timers.traversal(now);
            l.tally.handshakes += 1;
            cx.say(format!(
                "{} got: letter 2, {} bytes, from {from}: new keys, send {}, \
                 receive {}, index {:#010x}; they become current{}",
                cx.me,
                msg.len(),
                short(&s.send),
                short(&s.receive),
                s.my_index,
                match &l.peers[i].slots.previous {
                    Some(k) => format!(
                        ", and {:#010x} becomes previous",
                        k.session.my_index
                    ),
                    None => String::new(),
                }
            ));
            // The kernel's habit: confirm new keys at once.
            send_empty(cx, l, i, "so the other side knows the keys work")
        }
        Err(e) => {
            cx.say(format!("{} refused letter 2 from {from}: {e}", cx.me));
            l.peers[i].pending = Some(p);
            Ok(())
        }
    }
}

/// A date for a clock reading, for the log: seconds since 1970, UTC.
pub fn date(unix: u64) -> String {
    let (days, s) = (unix / 86_400, unix % 86_400);
    // Howard Hinnant's civil_from_days
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// Letter 1 from the peer: check its clock, answer with letter 2, and
/// park the new keys in `next` until the peer's first letter opens.
fn answer(
    cx: &Ctx,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
) -> Result<(), String> {
    let (me, got, n) = (cx.me, cx.got(), msg.len());
    if !admit(cx, live, msg, from) {
        return Ok(());
    }
    let mut hello = match messages::read_initiation(&cx.o.key, msg) {
        Ok(h) => h,
        Err(e) => {
            let mut l = live.lock().unwrap();
            l.tally.refused_inside += 1;
            if l.tally.refused_inside <= SHOW {
                cx.say(format!("{me} refused {n} bytes from {from}: {e}"));
            }
            return Ok(());
        }
    };
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let Some(i) = l.peers.iter().position(|p| p.key == hello.initiator) else {
        l.tally.refused_inside += 1;
        cx.say(format!("{me} refused {n} bytes from {from}: unknown key"));
        return Ok(());
    };
    drop(g);
    let (theirs, _) = messages::clock_reading(&hello.timestamp);
    // Our own real clock, even in the book's runs (POUCH_NOW only sets
    // the clock pouch writes into its own letters 1).
    let mine = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if theirs > mine + FUTURE_LIMIT {
        cx.say(format!(
            "{me} refused letter 1 from {from}: its clock reads {}, {} s \
             ahead of mine ({}); more than {FUTURE_LIMIT} s ahead, so it is \
             not remembered",
            date(theirs),
            theirs - mine,
            date(mine)
        ));
        return Ok(());
    }
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    if hello.timestamp <= l.peers[i].newest_clock {
        let (newest, _) = messages::clock_reading(&l.peers[i].newest_clock);
        cx.say(format!(
            "{me} refused letter 1 from {from}: its clock {} ({}) is not \
             newer than {} ({})",
            hexs(&hello.timestamp),
            date(theirs),
            hexs(&l.peers[i].newest_clock),
            date(newest)
        ));
        return Ok(());
    }
    l.peers[i].newest_clock = hello.timestamp;
    let sender = l.rng.index();
    let e = fresh(cx, l);
    let psk = l.peers[i].psk;
    let (reply, s) = messages::response_with(&mut hello, &e, sender, &psk)?;
    cx.sock
        .send_to(&reply, from)
        .map_err(|e| format!("send: {e}"))?;
    let now = cx.now();
    roam(cx, l, i, from, "letter 1 opened, its clock newer");
    let p = &mut l.peers[i];
    p.slots.add(Keys::new(s, now, false));
    p.timers.any_sent();
    p.timers.traversal(now);
    l.tally.handshakes += 1;
    cx.say(format!(
        "{got}: letter 1 from {from}, clock {} ({}), newer; sent letter 2; \
         new keys {:#010x} wait in the next slot until a letter opens under \
         them",
        hexs(&hello.timestamp),
        date(theirs),
        s.my_index
    ));
    Ok(())
}

/// How many lines of each kind a flood may print; the rest are counted.
const SHOW: u64 = 5;

/// Chapter 8: everything that happens to a letter 1 before any X25519.
/// mac1 first (a cheap BLAKE2s), then, under load, mac2 (another), and
/// the per-address limit. False: no more work for this letter.
fn admit(cx: &Ctx, live: &Mutex<Live>, msg: &[u8], from: SocketAddr) -> bool {
    let (o, me) = (cx.o, cx.me);
    let fits = msg.len() == messages::INITIATION_LEN
        && messages::mac1_fits(msg, &o.key.public);
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let now = cx.now();
    if !fits {
        l.tally.bad_mac1 += 1;
        if l.tally.bad_mac1 <= SHOW {
            cx.say(format!(
                "{me} refused {} bytes from {from}: not a letter 1 with a \
                 fitting mac1",
                msg.len()
            ));
        }
        return false;
    }
    l.tally.hellos_in += 1;
    if o.quick_rate {
        // Raghav's quick fix: a limit per source address, no cookies.
        if l.limiter.allow(from.ip(), now) {
            l.tally.x25519 += 1;
            return true;
        }
        l.tally.limited += 1;
        return false;
    }
    let under = o.cookies && l.load.letter(now);
    if under != l.under {
        l.under = under;
        cx.say(if under {
            format!(
                "{me}: under load: more than {} letters 1 in one second; a \
                 letter 1 now needs a fitting mac2",
                o.load_limit
            )
        } else {
            format!("{me}: no longer under load: a whole second was quiet")
        });
    }
    if !under {
        l.tally.x25519 += 1;
        return true;
    }
    let Live { checker, rng, .. } = l;
    if !checker.mac2_fits(msg, from, now, rng) {
        let reply = checker.reply(msg, from, now, rng);
        let sent = cx.sock.send_to(&reply, from).is_ok();
        let t = &mut l.tally;
        if sent {
            t.cookie_replies += 1;
        } else {
            t.unsent += 1;
        }
        if sent && t.cookie_replies <= SHOW {
            cx.say(format!(
                "{me}: letter 1 from {from}: mac2 does not fit; sent a \
                 cookie reply, 64 bytes, nonce {}..., and did no other work",
                hexs(&reply[8..12])
            ));
        }
        return false;
    }
    l.tally.mac2_fits += 1;
    if !l.limiter.allow(from.ip(), now) {
        l.tally.limited += 1;
        if l.tally.limited <= SHOW {
            cx.say(format!(
                "{me}: letter 1 from {from}: mac2 fits, but more than 20 a \
                 second from {}: dropped",
                from.ip()
            ));
        }
        return false;
    }
    l.tally.x25519 += 1;
    if l.tally.mac2_fits <= SHOW {
        cx.say(format!(
            "{me}: letter 1 from {from}: mac2 fits, so it can receive at \
             that {}; now the X25519",
            if o.quick_ip_only {
                "address (any port)"
            } else {
                "address and port"
            }
        ));
    }
    true
}

/// Under load, once a second: what the last second's letters 1 cost.
fn per_second(cx: &Ctx, l: &mut Live, now: u64) {
    let t = &l.tally;
    let all = (t.hellos_in, t.cookie_replies, t.mac2_fits, t.x25519, now);
    if now < l.shown.4 + 1000 {
        return;
    }
    let s = l.shown;
    if all.0 > s.0 {
        cx.say(format!(
            "{}: the last second: {} letters 1, {} cookie replies, {} with \
             mac2, {} X25519 runs",
            cx.me,
            all.0 - s.0,
            all.1 - s.1,
            all.2 - s.2,
            all.3 - s.3
        ));
    }
    l.shown = all;
}

/// Chapter 8, Ira's side: a cookie reply to our letter 1. Keep the
/// cookie; the next try (the retry timer) carries mac2. Nothing is sent
/// now (the whitepaper, 6.6).
fn cookie_reply(cx: &Ctx, live: &Mutex<Live>, msg: &[u8], from: SocketAddr) {
    let mut l = live.lock().unwrap();
    let to = msg
        .get(4..8)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let Some(i) = l.peers.iter().position(|p| {
        to.is_some() && p.pending.as_ref().map(|p| p.sender) == to
    }) else {
        cx.say(format!(
            "{} refused a cookie reply from {from}: not for a letter 1 we \
             are waiting on",
            cx.me
        ));
        return;
    };
    let now = cx.now();
    match l.peers[i].jar.received(msg, now) {
        Ok(c) => cx.say(format!(
            "{} got: a cookie reply, {} bytes, from {from}: it opens; cookie \
             {}; kept for the next try (no letter 1 now)",
            cx.me,
            msg.len(),
            hexs(&c)
        )),
        Err(e) => {
            cx.say(format!("{} refused a cookie reply from {from}: {e}", cx.me))
        }
    }
}

/// `pouch conf FILE [--strip]`: what pouch reads in a config file, and
/// what the system must do for the card; or, with --strip, only the
/// lines `wg setconf` reads (as `wg-quick strip` prints them).
pub fn conf(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("conf FILE [--strip]")?;
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let c = Config::parse(&text).map_err(|e| format!("{path}: {e}"))?;
    if args.get(1).map(String::as_str) == Some("--strip") {
        print!("{}", c.strip());
        return Ok(());
    }
    let public = KeyPair::from_private(c.private_key).public;
    println!("{path}: my public key {}", pouch::keys::base64(&public));
    let port = c.listen_port.map_or("any".into(), |p| p.to_string());
    let mark = c.fwmark.map_or("none".into(), |m| m.to_string());
    println!("  pouch uses: ListenPort {port}, FwMark {mark}");
    let mtu = c.mtu.unwrap_or(MTU);
    let list = |v: &[String]| v.join(", ");
    let addrs = &c.address;
    let dns: Vec<String> = c.dns.iter().map(|a| a.to_string()).collect();
    println!(
        "  the card needs: address {}, MTU {mtu}, DNS {}",
        list(addrs),
        if dns.is_empty() {
            "unchanged".into()
        } else {
            list(&dns)
        }
    );
    for p in &c.peers {
        let ips: Vec<String> =
            p.allowed_ips.iter().map(|a| a.to_string()).collect();
        println!(
            "  peer {}...: AllowedIPs {}; endpoint {}",
            &pouch::keys::base64(&p.public_key)[..8],
            list(&ips),
            p.endpoint
                .map_or("learned from its letters".into(), |e| e.to_string())
        );
    }
    Ok(())
}

// ------------------------------------------------------------ chapter 14

/// Knocks per run, and the gap between them: chapter 12's habit.
const KNOCKS: u32 = 15;
const KNOCK_EVERY: u64 = 200;
/// How long to keep listening after the last knock.
const LINGER: u64 = 1000;
/// How often a device looks at its own addresses (has it moved?).
const LOOK_EVERY: u64 = 2000;
/// A persistent keepalive for every mesh peer, so each gate keeps the
/// line a knock opened (chapter 12's 25 seconds).
const MESH_KEEPALIVE: u64 = 25;

/// One run of knocks at one peer's candidates, best first.
struct KnockRun {
    started: u64,
    sent: u32,
    cands: Vec<(&'static str, SocketAddr)>,
    /// Each knock's transaction ID and the candidate it went to.
    ids: Vec<([u8; 12], usize)>,
    best: Option<usize>,
}

/// What the register says about one peer, and how we reach it.
struct MeshPeer {
    view: coord::Peer,
    knock: Option<KnockRun>,
    how: String,
}

/// Chapter 14's shared state: my candidates, my peers' entries, and the
/// little habits that keep them fresh.
#[derive(Default)]
struct Mesh {
    me: Candidates,
    admin: [u8; 32],
    version: u64,
    /// Parallel to `Live::peers`.
    peers: Vec<MeshPeer>,
    /// Members the register listed without a fitting approval, said once.
    refused: Vec<[u8; 32]>,
    /// STUN asks after a move: their IDs, and the answers so far.
    asks: Vec<([u8; 12], SocketAddr)>,
    seen: Vec<SocketAddr>,
    asked_at: u64,
    moved: Option<Candidates>,
    next_look: u64,
    stun: Vec<SocketAddr>,
    /// Candidates to report, and "open the talk again" after a move.
    report: Option<Candidates>,
    reconnect: bool,
    /// After a move the relay's TCP connection is gone too.
    relink: bool,
    /// After a move, knock at everyone once the register has our new
    /// line: then the others knock back at the same moment (chapter 12).
    knock_after_report: bool,
}

fn line(start: Instant, s: &str) {
    println!("{:8.3} s  {s}", start.elapsed().as_secs_f64());
}

/// My candidates: my own IPv6 address, my inside IPv4 address, and what
/// two STUN servers saw (both the same port: an ordinary gate).
fn my_candidates(
    sock: &UdpSocket,
    stun: &[SocketAddr],
    me: &str,
    start: Instant,
) -> Candidates {
    let port = sock.local_addr().map_or(51820, |a| a.port());
    let mut c = Candidates::default();
    let mut rng = match Random::from_env(port as u64 ^ 0x14) {
        Ok(r) => r,
        Err(_) => Random::Os,
    };
    let say = |s: String| line(start, &s);
    let mut seen = vec![];
    for s in stun.iter().filter(|s| s.is_ipv4()) {
        if c.inside.is_none() {
            c.inside =
                coord_cmd::local_toward(*s).map(|ip| SocketAddr::new(ip, port));
        }
        if let Ok(a) = punch_cmd::ask(sock, *s, &mut rng, me, &say) {
            seen.push(a);
        }
    }
    c.outside = seen.first().copied();
    c.strict = seen.len() == 2 && seen[0] != seen[1];
    if let Some(s6) = stun.iter().find(|s| s.is_ipv6()) {
        c.v6 = coord_cmd::local_toward(*s6).map(|ip| SocketAddr::new(ip, port));
    }
    c
}

/// Before the tunnel: open the talk, learn the servers, ask STUN, report
/// where we are, and pull the view our peers come from.
fn mesh_begin(
    o: &mut Opts,
    sock: &UdpSocket,
    path: &str,
    start: Instant,
) -> Result<(Talk, View, Candidates, State), String> {
    let st = State::load(path)?;
    let me: &'static str = Box::leak(st.name.clone().into());
    let mut rng = coord_cmd::rng_for(me)?;
    let mut t = Talk::open(st.coord, &st.coord_key, &o.key, &mut rng)?;
    let first = View::parse(&t.ask("pull 0 0")?)?;
    line(
        start,
        &format!(
            "{me}: the coordination server {} answered under its key {}: \
             it is Tanvi's; I am {} ({}), {}",
            st.coord,
            short_key(&st.coord_key),
            st.name,
            st.owner,
            st.addr
        ),
    );
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| e.to_string())?;
    let mine = my_candidates(sock, &first.stun, me, start);
    line(start, &format!("{me}: my candidates: {}", mine.text()));
    t.ask(&format!("report {}", mine.text()))?;
    let view = View::parse(&t.ask("pull 0 0")?)?;
    o.who = Some(me.into());
    if let Some((at, key)) = view.relay {
        o.relay = Some(RelayPlan {
            at,
            key,
            always: false,
            retry: u64::MAX / 4,
        });
    }
    Ok((t, view, mine, st))
}

/// A new view of the register: check each member's approval, add the
/// new ones, and knock at any whose candidates changed.
fn apply(cx: &Ctx, live: &Mutex<Live>, view: View) -> Result<(), String> {
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let Some(m) = l.mesh.as_mut() else {
        return Ok(());
    };
    m.version = view.version;
    m.stun = view.stun.clone();
    let me = cx.me;
    let now = cx.now();
    for p in view.peers {
        let known = l.peers.iter().position(|x| x.key == p.m.key);
        let m = l.mesh.as_mut().expect("mesh");
        if let Some(i) = known {
            let mp = &mut m.peers[i];
            let moved = mp.view.cands != p.cands;
            mp.view = p;
            if moved && mp.view.online {
                cx.say(format!(
                    "{me}: the register (version {}) says {} is now at {}",
                    view.version,
                    mp.view.m.name,
                    mp.view.cands.text()
                ));
                start_knock(cx, l, i, now);
            }
            continue;
        }
        let fits = p.tag.is_some_and(|t| {
            coord::approved(&cx.o.key.private, &m.admin, &p.m, &t)
        });
        if !fits && !cx.o.quick_no_approval {
            if !m.refused.contains(&p.m.key) {
                m.refused.push(p.m.key);
                cx.say(format!(
                    "{me}: the register lists {} ({}), {}, key {}, but no \
                     approval from the admin fits it: not added",
                    p.m.name,
                    p.m.owner,
                    p.m.addr,
                    short_key(&p.m.key)
                ));
            }
            continue;
        }
        cx.say(format!(
            "{me}: new in the register (version {}): {} ({}), {}, key {}; \
             {}; it may start {}, we may start {}",
            view.version,
            p.m.name,
            p.m.owner,
            p.m.addr,
            short_key(&p.m.key),
            if fits {
                "the admin's approval fits"
            } else {
                "quick fix: added with no approval check"
            },
            p.start_in.text(),
            p.start_out.text()
        ));
        let name: &'static str = Box::leak(p.m.name.clone().into());
        let i = l.peers.len();
        l.table
            .insert(routing::Prefix::parse(&coord::host(p.m.addr))?, i);
        let mut timers = Timers::default();
        timers.persistent = MESH_KEEPALIVE * 1000 / cx.o.divided;
        l.peers.push(Peer {
            name,
            key: p.m.key,
            endpoint: None,
            slots: Slots::default(),
            timers,
            pending: None,
            newest_clock: [0; 12],
            jar: Jar::new(&p.m.key),
            filter: Some((p.start_in, p.start_out)),
            psk: [0; 32],
        });
        if let Some(link) = cx.link {
            link.add(&p.m.key)?;
        }
        let online = p.online;
        l.mesh.as_mut().expect("mesh").peers.push(MeshPeer {
            view: p,
            knock: None,
            how: "not reached yet".into(),
        });
        if online {
            start_knock(cx, l, i, now);
        }
    }
    Ok(())
}

/// Why no knock got through, in words, from what the register says.
fn why_not(me: &Candidates, them: &Candidates, name: &str) -> String {
    let mut w = vec![];
    if me.strict {
        w.push("my gate writes a new port for every destination".to_string());
    }
    if them.strict {
        w.push(format!(
            "{name}'s gate writes a new port for every destination"
        ));
    }
    match (me.v6.is_some(), them.v6.is_some()) {
        (false, false) => w.push("neither side has IPv6".into()),
        (false, true) => w.push("I have no IPv6".into()),
        (true, false) => w.push(format!("{name} has no IPv6")),
        (true, true) => w.push("the IPv6 knocks got no answer".into()),
    }
    w.join("; ")
}

/// Begin knocking at peer `i`, or, for a member that cannot knock (the
/// kernel's WireGuard), pick its best candidate at once.
fn start_knock(cx: &Ctx, l: &mut Live, i: usize, now: u64) {
    let me = cx.me;
    let m = l.mesh.as_mut().expect("mesh");
    let mp = &mut m.peers[i];
    let cands = m.me.order(&mp.view.cands);
    let name = l.peers[i].name;
    if mp.view.m.kind == "kernel" {
        match cands.first() {
            Some((word, a)) => {
                mp.how = format!("direct, {word} {a} (it does not knock)");
                l.peers[i].endpoint = Some(*a);
            }
            None => {
                mp.how = "no way: the kernel's WireGuard does not knock or \
                          use the relay, and we share no IPv6 or gate"
                    .into()
            }
        }
        cx.say(format!("{me}: {name}: {}", mp.how));
        return;
    }
    if cands.is_empty() {
        return;
    }
    cx.say(format!(
        "{me}: knocking at {name}: {}",
        cands
            .iter()
            .map(|(w, a)| format!("{w} {a}"))
            .collect::<Vec<_>>()
            .join(", then ")
    ));
    mp.knock = Some(KnockRun {
        started: now,
        sent: 0,
        cands,
        ids: vec![],
        best: None,
    });
}

/// The clock thread's share: the next knocks, the end of a run (direct,
/// or the relay), and a look at our own addresses.
fn mesh_tick(cx: &Ctx, l: &mut Live, now: u64) {
    let me = cx.me;
    let Some(m) = l.mesh.as_mut() else { return };
    let mut sends = vec![];
    let mut done = vec![];
    for (i, mp) in m.peers.iter_mut().enumerate() {
        let Some(k) = mp.knock.as_mut() else { continue };
        if k.sent < KNOCKS && now >= k.started + k.sent as u64 * KNOCK_EVERY {
            k.sent += 1;
            for (c, (_, a)) in k.cands.iter().enumerate() {
                let mut id = [0u8; 12];
                l.rng.fill(&mut id);
                k.ids.push((id, c));
                sends.push((stun::request(&id), *a));
            }
        }
        if now >= k.started + KNOCKS as u64 * KNOCK_EVERY + LINGER {
            done.push(i);
        }
    }
    for (msg, to) in sends {
        let _ = cx.sock.send_to(&msg, to);
    }
    for i in done {
        let m = l.mesh.as_mut().expect("mesh");
        let mp = &mut m.peers[i];
        let k = mp.knock.take().expect("a run");
        let name = l.peers[i].name;
        if k.best.is_some() {
            cx.say(format!("{me}: {name}: {}", mp.how));
            continue;
        }
        let why = why_not(&m.me, &mp.view.cands, name);
        match cx.link.and_then(|link| link.stand_in(&l.peers[i].key)) {
            Some(a) => {
                mp.how = format!("relayed through Tanvi's relay ({why})");
                l.peers[i].endpoint = Some(a);
            }
            None => mp.how = format!("no way ({why}), and no relay"),
        }
        cx.say(format!(
            "{me}: {name}: {} knocks, none answered: {}",
            k.sent, mp.how
        ));
    }
    look(cx, l, now);
}

/// Every 2 s: has this machine moved? Then ask STUN again, and when the
/// answers are in, report the new candidates and knock again at everyone.
fn look(cx: &Ctx, l: &mut Live, now: u64) {
    let me = cx.me;
    let Some(m) = l.mesh.as_mut() else { return };
    if let Some(new) = m.moved.as_mut() {
        let enough = m.seen.len() >= m.asks.len().min(2);
        if !enough && now < m.asked_at + 1500 {
            return;
        }
        new.outside = m.seen.first().copied();
        new.strict = m.seen.len() == 2 && m.seen[0] != m.seen[1];
        let new = m.moved.take().expect("moved");
        m.asks.clear();
        cx.say(format!(
            "{me}: I moved: my candidates are now {}; telling the register \
             and knocking at everyone again",
            new.text()
        ));
        *cx.mine.lock().unwrap() = (new.v6, new.inside);
        m.me = new.clone();
        m.report = Some(new);
        m.reconnect = true;
        m.relink = true;
        m.knock_after_report = true;
        return;
    }
    if now < m.next_look {
        return;
    }
    m.next_look = now + LOOK_EVERY;
    let port = cx.o.on.port();
    let at = |s: &SocketAddr| {
        coord_cmd::local_toward(*s).map(|ip| SocketAddr::new(ip, port))
    };
    let v4 = m.stun.iter().find(|s| s.is_ipv4()).and_then(at);
    let v6 = m.stun.iter().find(|s| s.is_ipv6()).and_then(at);
    if v4 == m.me.inside && v6 == m.me.v6 {
        return;
    }
    m.moved = Some(Candidates {
        v6,
        inside: v4,
        ..Candidates::default()
    });
    m.asked_at = now;
    m.seen.clear();
    m.asks.clear();
    if v4.is_some() {
        for s in m.stun.iter().filter(|s| s.is_ipv4()) {
            let mut id = [0u8; 12];
            l.rng.fill(&mut id);
            m.asks.push((id, *s));
            let _ = cx.sock.send_to(&stun::request(&id), s);
        }
    }
}

/// The reading thread's share: a STUN answer to one of our knocks (the
/// hole is open: that candidate becomes the endpoint, if it is the best
/// so far) or to an ask after a move. True: it was ours.
fn mesh_heard(
    cx: &Ctx,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
) -> bool {
    let Ok(s) = stun::parse(msg) else {
        return false;
    };
    if s.kind != stun::BINDING_RESPONSE {
        return false;
    }
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let Some(m) = l.mesh.as_mut() else {
        return false;
    };
    if m.asks.iter().any(|a| a.0 == s.id) {
        if let Ok(a) = stun::mapped(&s) {
            m.seen.push(a);
        }
        return true;
    }
    for i in 0..m.peers.len() {
        let mp = &mut m.peers[i];
        let Some(k) = mp.knock.as_mut() else { continue };
        let Some(&(_, c)) = k.ids.iter().find(|x| x.0 == s.id) else {
            continue;
        };
        if k.best.is_some_and(|b| b <= c) {
            return true;
        }
        k.best = Some(c);
        let (word, a) = k.cands[c];
        mp.how = format!("direct, {word} {a}");
        let p = &mut l.peers[i];
        p.endpoint = Some(a);
        cx.say(format!(
            "{} got: the answer to a knock at {} ({word}), from {from}: {} \
             is reached directly there",
            cx.me, a, p.name
        ));
        return true;
    }
    false
}

/// The register has our new line, and every peer has just heard it:
/// knock at everyone now, while they knock at us.
fn knock_everyone(cx: &Ctx, live: &Mutex<Live>) {
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let Some(m) = l.mesh.as_mut() else { return };
    if !std::mem::take(&mut m.knock_after_report) {
        return;
    }
    let now = cx.now();
    for i in 0..l.peers.len() {
        let mp = &l.mesh.as_ref().expect("mesh").peers[i];
        if mp.view.online {
            start_knock(cx, l, i, now);
        }
    }
}

/// The fourth thread: report when we moved, and pull the register
/// whenever it changes (the server holds each pull up to 2 s).
fn coord_loop(cx: &Ctx, live: &Mutex<Live>, mut t: Talk, st: State) {
    let me = cx.me;
    cx.say(format!(
        "Ekta saw: a TCP connection to {}, frames whose contents are \
         sealed",
        st.coord
    ));
    loop {
        let (report, again, relink, have) = {
            let mut l = live.lock().unwrap();
            let m = l.mesh.as_mut().expect("mesh");
            (
                m.report.take(),
                std::mem::take(&mut m.reconnect),
                std::mem::take(&mut m.relink),
                m.version,
            )
        };
        if let (true, Some(link)) = (relink, cx.link)
            && let Err(e) = link.reconnect()
        {
            cx.say(format!("{me}: the relay: {e}"));
        }
        let step = (|| -> Result<(), String> {
            if again {
                let mut rng = coord_cmd::rng_for(me)?;
                t = Talk::open(st.coord, &st.coord_key, &cx.o.key, &mut rng)?;
                cx.say(format!(
                    "{me}: opened the talk with the coordination server again"
                ));
            }
            if let Some(c) = &report {
                t.ask(&format!("report {}", c.text()))?;
                knock_everyone(cx, live);
            }
            let v = View::parse(&t.ask(&format!("pull {have} 2000"))?)?;
            if v.version > have {
                apply(cx, live, v)?;
            }
            Ok(())
        })();
        if let Err(e) = step {
            cx.say(format!(
                "{me}: the coordination server: {e}; the tunnel goes on with \
                 what it knows, and tries again in 2 s"
            ));
            let mut l = live.lock().unwrap();
            let m = l.mesh.as_mut().expect("mesh");
            m.reconnect = true;
            if m.report.is_none() {
                m.report = report;
            }
            drop(l);
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}
