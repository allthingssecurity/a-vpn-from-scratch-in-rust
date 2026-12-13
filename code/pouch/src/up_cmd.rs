//! Chapter 6's subcommand: `pouch up`, the whole tunnel. A TUN device
//! (chapter 2), the handshake (chapter 5) and transport letters (this
//! chapter): every packet the system posts into the TUN leaves as a
//! sealed, numbered, padded letter of type 4, and every letter that opens
//! and passes the replay window goes into the TUN.
//!
//!   pouch up --on IP:PORT --peer IP:PORT --key FILE --peer-key B64 ...
//!            Ira's side: writes letter 1 at the start
//!   pouch up --on IP:PORT --key FILE --peer-key B64 ...
//!            Raghav's side: answers letter 1, from wherever it comes
//!   [--name NAME] [--mtu N] [--for SECONDS] [--log]
//!   [--quick-fix-greater-only]
//!
//! One handshake per start, one pair of keys until pouch stops.
//! Learning code: not audited, never for real secrets.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::time::Duration;

use pouch::keys::{Random, unbase64};
use pouch::messages::{self, Session};
use pouch::noise::KeyPair;
use pouch::packet;
use pouch::replay::{Replay, Verdict};
use pouch::transport::{self, TRANSPORT};
use pouch::tun::{self, Tun};

use crate::handshake_cmd::{ekta, hexs, keys_line, now, read_key};

/// The biggest packet the TUN takes: 1,500 on the cable, minus 20 of IPv4
/// header, 8 of UDP and the letter's 32 (netns.sh sets the same).
const MTU: usize = 1500 - 20 - 8 - transport::OVERHEAD;

/// How letters are judged by their counter: the window, or Raghav's
/// quick fix that accepts only a counter higher than any before.
enum Rule {
    Window(Box<Replay>),
    GreaterOnly(Option<u64>),
}

impl Rule {
    fn check(&mut self, counter: u64) -> Verdict {
        match self {
            Rule::Window(w) => w.check(counter),
            Rule::GreaterOnly(top) => match *top {
                Some(t) if counter <= t => Verdict::Copy,
                _ => {
                    *top = Some(counter);
                    Verdict::New
                }
            },
        }
    }
}

/// What happened to the letters, for the tally line.
#[derive(Default)]
struct Tally {
    sent: u64,
    opened: u64,
    empty: u64,
    late: u64,
    copies: u64,
    too_old: u64,
    unopened: u64,
    held_back: u64,
}

/// Everything both directions share, behind one lock.
struct Live {
    session: Option<Session>,
    send_counter: u64,
    rule: Rule,
    greater_only: bool,
    /// Raghav's side may seal nothing until a letter from Ira opens
    /// under the new keys: the proof she has them too (whitepaper 5.4.6).
    confirmed: bool,
    peer: Option<SocketAddr>,
    newest_clock: [u8; 12],
    tally: Tally,
}

impl Live {
    fn new_session(&mut self, s: Session, peer: SocketAddr, confirmed: bool) {
        self.session = Some(s);
        self.send_counter = 0;
        self.rule = if self.greater_only {
            Rule::GreaterOnly(None)
        } else {
            Rule::Window(Box::new(Replay::new()))
        };
        self.confirmed = confirmed;
        self.peer = Some(peer);
    }
}

struct Opts {
    on: SocketAddr,
    peer: Option<SocketAddr>,
    key: KeyPair,
    peer_key: [u8; 32],
    name: String,
    mtu: usize,
    run_for: Option<u64>,
    log: bool,
    greater_only: bool,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut it = args.iter();
    let (mut on, mut peer, mut key, mut peer_key) = (None, None, None, None);
    let (mut name, mut mtu, mut run_for) = (String::new(), MTU, None);
    let (mut log, mut greater_only) = (false, false);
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
            "--quick-fix-greater-only" => greater_only = true,
            other => return Err(format!("up: unknown '{other}'")),
        }
    }
    Ok(Opts {
        on: on.ok_or("--on IP:PORT is needed")?,
        peer,
        key: key.ok_or("--key FILE is needed")?,
        peer_key: peer_key.ok_or("--peer-key BASE64 is needed")?,
        name,
        mtu,
        run_for,
        log,
        greater_only,
    })
}

/// `pouch up ...`: Ira's side with --peer, Raghav's without.
pub fn up(args: &[String]) -> Result<(), String> {
    let o = parse(args)?;
    let ira = o.peer.is_some();
    let me = if ira { "Ira" } else { "Raghav" };
    let sock =
        UdpSocket::bind(o.on).map_err(|e| format!("bind {}: {e}", o.on))?;
    let dev = Tun::open(&o.name, false)?;
    println!(
        "{me}: opened TUN device {}; letters go from {} (pouch {})",
        dev.name(),
        o.on,
        pouch::VERSION
    );
    let live = Mutex::new(Live {
        session: None,
        send_counter: 0,
        rule: Rule::Window(Box::new(Replay::new())),
        greater_only: o.greater_only,
        confirmed: false,
        peer: None,
        newest_clock: [0; 12],
        tally: Tally::default(),
    });
    if o.greater_only {
        println!("{me}: quick fix: only a counter higher than any before");
    }
    if let Some(peer) = o.peer {
        let s = initiate(&o, &sock, peer)?;
        let mut l = live.lock().unwrap();
        l.new_session(s, peer, true);
        // The kernel's habit (receive.c): with nothing queued, confirm the
        // new keys at once with an empty letter.
        let msg = transport::seal(&s.send, s.their_index, 0, &[], o.mtu)?;
        l.send_counter = 1;
        l.tally.sent += 1;
        sock.send_to(&msg, peer).map_err(|e| format!("send: {e}"))?;
        println!(
            "Ira: sent the {}-byte empty letter, counter 0, so the other \
             side knows the keys work",
            msg.len()
        );
        println!("{}", ekta(o.on, peer, &msg));
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            if let Err(e) = outward(&o, &dev, &sock, &live, me) {
                eprintln!("pouch: error: {e}");
                std::process::exit(1);
            }
        });
        s.spawn(|| {
            if let Err(e) = inward(&o, &dev, &sock, &live, me) {
                eprintln!("pouch: error: {e}");
                std::process::exit(1);
            }
        });
        if let Some(secs) = o.run_for {
            std::thread::sleep(Duration::from_secs(secs));
            println!("{}", tally(me, &live.lock().unwrap().tally));
            std::process::exit(0);
        }
    });
    Ok(())
}

fn tally(me: &str, t: &Tally) -> String {
    let who = if me == "Raghav" { "Raghav's box" } else { me };
    format!(
        "{who}: tally: {} letters opened ({} empty), {} accepted late, {} \
         copies refused, {} too old, {} that did not open; {} sent, {} \
         packets held back",
        t.opened,
        t.empty,
        t.late,
        t.copies,
        t.too_old,
        t.unopened,
        t.sent,
        t.held_back
    )
}

/// Ira: letter 1, then letter 2 within 2 seconds, then two keys.
fn initiate(
    o: &Opts,
    sock: &UdpSocket,
    peer: SocketAddr,
) -> Result<Session, String> {
    let mut rng = Random::from_env(0)?;
    let sender = rng.index();
    let e = KeyPair::from_private(rng.key());
    let (secs, nanos) = now(0)?;
    let clock = messages::timestamp(secs, nanos);
    let (msg, mut hs) =
        messages::initiation(&o.key, &o.peer_key, e, sender, clock)?;
    sock.send_to(&msg, peer).map_err(|e| format!("send: {e}"))?;
    println!("Ira: sent letter 1, 148 bytes, to {peer}");
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2048];
    loop {
        let (n, from) = sock
            .recv_from(&mut buf)
            .map_err(|_| format!("no answer from {peer} in 2 s"))?;
        match messages::read_response(&mut hs, &o.key, sender, &buf[..n]) {
            Ok(s) => {
                sock.set_read_timeout(None).map_err(|e| e.to_string())?;
                println!("Ira got: letter 2, {n} bytes, from {from}: it opens");
                println!("{}", keys_line("Ira", &s));
                return Ok(s);
            }
            Err(e) => println!("Ira refused {n} bytes from {from}: {e}"),
        }
    }
}

/// TUN to UDP: each packet sealed as a type-4 letter, next counter.
fn outward(
    o: &Opts,
    dev: &Tun,
    sock: &UdpSocket,
    live: &Mutex<Live>,
    me: &str,
) -> Result<(), String> {
    let mut buf = [0u8; 65536];
    loop {
        let n = dev.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        let packet = buf.get(tun::HEADER_LEN..n).unwrap_or(&[]);
        if packet.is_empty() {
            continue;
        }
        let (key, to, counter, peer) = {
            let mut l = live.lock().unwrap();
            match (l.session, l.peer, l.confirmed) {
                (Some(s), Some(p), true) => {
                    let c = l.send_counter;
                    l.send_counter += 1;
                    l.tally.sent += 1;
                    (s.send, s.their_index, c, p)
                }
                _ => {
                    l.tally.held_back += 1;
                    println!(
                        "{me}: the TUN gave {} bytes before the keys were \
                         confirmed; dropped",
                        packet.len()
                    );
                    continue;
                }
            }
        };
        let msg = transport::seal(&key, to, counter, packet, o.mtu)?;
        if let Err(e) = sock.send_to(&msg, peer) {
            println!("{me}: could not send {} bytes: {e}", msg.len());
            continue;
        }
        if o.log || counter < 2 {
            let padded = transport::padded_len(packet.len(), o.mtu);
            println!(
                "{me}: the TUN gave {} bytes: {}",
                packet.len(),
                packet::describe(packet)
            );
            println!(
                "  padded to {padded}, sealed with counter {counter}: 16 + \
                 {padded} + 16 = {} bytes",
                msg.len()
            );
            println!("{}", ekta(o.on, peer, &msg));
        }
    }
}

/// UDP to TUN: letter 1 is answered; a type-4 letter is opened, judged
/// by the window, unpadded and written into the TUN.
fn inward(
    o: &Opts,
    dev: &Tun,
    sock: &UdpSocket,
    live: &Mutex<Live>,
    me: &str,
) -> Result<(), String> {
    let got = if me == "Raghav" {
        "Raghav's box got"
    } else {
        "Ira got"
    };
    let mut rng = Random::from_env(1)?;
    let mut buf = [0u8; 65536];
    loop {
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let msg = &buf[..n];
        match msg.first() {
            Some(&messages::INITIATION) => {
                answer(o, sock, live, msg, from, &mut rng, me)?;
                continue;
            }
            Some(&TRANSPORT) => {}
            other => {
                println!(
                    "{me}: {n} bytes from {from}, type {other:?}: ignored"
                );
                continue;
            }
        }
        let out = match transport::outside(msg) {
            Ok(x) => x,
            Err(e) => {
                println!("{me} refused {n} bytes from {from}: {e}");
                continue;
            }
        };
        let session = live.lock().unwrap().session;
        let key = match session {
            Some(s) if s.my_index == out.receiver => s.receive,
            _ => {
                println!(
                    "{me} refused {n} bytes from {from}: receiver index \
                     {:#010x} is not ours",
                    out.receiver
                );
                live.lock().unwrap().tally.unopened += 1;
                continue;
            }
        };
        // The seal first: only a counter the sender sealed may move the
        // window.
        let padded = match transport::open(&key, msg) {
            Ok(p) => p,
            Err(e) => {
                let mut l = live.lock().unwrap();
                l.tally.unopened += 1;
                println!(
                    "{me} refused {n} bytes from {from}, counter {}: {e}",
                    out.counter
                );
                continue;
            }
        };
        let verdict = {
            let mut l = live.lock().unwrap();
            let v = l.rule.check(out.counter);
            let t = &mut l.tally;
            match v {
                Verdict::New => t.opened += 1,
                Verdict::Late => {
                    t.opened += 1;
                    t.late += 1;
                }
                Verdict::Copy => t.copies += 1,
                Verdict::TooOld | Verdict::OverLimit => t.too_old += 1,
            }
            if v.accepted() {
                l.confirmed = true;
            }
            v
        };
        let c = out.counter;
        let why = match verdict {
            Verdict::New => None,
            Verdict::Late => {
                Some(format!("counter {c} is late, inside the window: taken"))
            }
            Verdict::Copy if o.greater_only => Some(format!(
                "counter {c} is not higher than the last: refused"
            )),
            Verdict::Copy => {
                Some(format!("counter {c} was seen before: a copy, refused"))
            }
            Verdict::TooOld => {
                Some(format!("counter {c} is older than the window: refused"))
            }
            Verdict::OverLimit => {
                Some(format!("counter {c} is past the limit: refused"))
            }
        };
        if let Some(w) = &why {
            println!("{got}: {n} bytes from {from}, {w}");
        }
        if !verdict.accepted() {
            continue;
        }
        let packet = match transport::unpad(&padded) {
            Ok(p) => p,
            Err(e) => {
                println!("{me} refused counter {c}: {e}");
                continue;
            }
        };
        let show = o.log || c < 2;
        if packet.is_empty() {
            live.lock().unwrap().tally.empty += 1;
            if show {
                println!(
                    "{got}: {n} bytes from {from}, counter {c}: the empty \
                     letter; the keys work"
                );
            }
            continue;
        }
        let wrote = dev.write(packet);
        if show {
            println!(
                "{got}: {n} bytes from {from}, counter {c}: the seal fits; \
                 {} bytes inside, {} of them padding",
                padded.len(),
                padded.len() - packet.len()
            );
            println!("  {}", packet::describe(packet));
        }
        if let Err(e) = wrote {
            println!("  {} refused them: {e}", dev.name());
        }
    }
}

/// Raghav's side (or Ira's, if the other side writes first): check letter
/// 1, answer with letter 2, and start a new pair of keys.
fn answer(
    o: &Opts,
    sock: &UdpSocket,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
    rng: &mut Random,
    me: &str,
) -> Result<(), String> {
    let got = if me == "Raghav" {
        "Raghav's box got"
    } else {
        "Ira got"
    };
    let n = msg.len();
    let mut hello = match messages::read_initiation(&o.key, msg) {
        Ok(h) => h,
        Err(e) => {
            println!("refused {n} bytes from {from}: {e}");
            return Ok(());
        }
    };
    if hello.initiator != o.peer_key {
        println!("refused {n} bytes from {from}: an unknown key");
        return Ok(());
    }
    let mut l = live.lock().unwrap();
    if hello.timestamp <= l.newest_clock {
        println!(
            "refused letter 1 from {from}: clock {} is not newer",
            hexs(&hello.timestamp)
        );
        return Ok(());
    }
    l.newest_clock = hello.timestamp;
    let sender = rng.index();
    let e = KeyPair::from_private(rng.key());
    let (reply, s) = messages::response(&mut hello, &e, sender)?;
    sock.send_to(&reply, from)
        .map_err(|e| format!("send: {e}"))?;
    println!(
        "{got}: letter 1 from {from}, a known peer, clock newer; sent \
         letter 2, {} bytes",
        reply.len()
    );
    println!("{}", keys_line(me, &s));
    l.new_session(s, from, false);
    Ok(())
}
