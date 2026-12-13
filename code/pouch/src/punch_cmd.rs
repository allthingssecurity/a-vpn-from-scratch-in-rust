//! Chapter 12: the meeting point (`pouch meet-server`), and the three
//! steps before a punched tunnel, on the socket pouch will use for its
//! letters (so every step leaves the gate from the same port):
//!   1. ask STUN which outside address the gates give us (stun.rs);
//!   2. tell the meeting point, and hear the other side's address;
//!   3. knock: a 28-byte STUN Binding request to that address every
//!      200 ms, fifteen times; answer the other side's knocks.
//!
//! `pouch punch` runs the three steps alone and reports what got
//! through; `pouch up --meet ...` runs them, then the tunnel.
//!
//!   pouch meet-server --on IP:PORT [--as NAME]
//!   pouch punch --on IP:PORT [--stun IP:PORT]... [--meet IP:PORT]
//!               [--peer IP:PORT] --as NAME --with NAME [--knocks N]
//!               [--knock-every MS] [--wait-first MS]

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use pouch::keys::Random;
use pouch::punch::{self, Arrival, Knocks, MeetingPoint};
use pouch::stun;

/// How to find the other side and how to knock.
#[derive(Clone, Default)]
pub struct Plan {
    pub stun: Vec<SocketAddr>,
    pub meet: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    pub knocks: u32,
    pub every: u64,
    /// How long to keep listening after the last knock, in ms.
    pub linger: u64,
    /// Chapter 13: how long to wait for the meeting point, in ms.
    pub meet_wait: u64,
}

impl Plan {
    pub fn new() -> Plan {
        Plan {
            knocks: 15,
            every: 200,
            linger: 1000,
            meet_wait: 30_000,
            ..Plan::default()
        }
    }

    /// One of the plan's options and its value, from any command's
    /// argument loop. False: not one of ours.
    pub fn take(&mut self, opt: &str, v: &str) -> Result<bool, String> {
        let addr = |s: &str| -> Result<SocketAddr, String> {
            s.parse().map_err(|_| format!("'{s}' is not IP:PORT"))
        };
        match opt {
            "--stun" => self.stun.push(addr(v)?),
            "--meet" => self.meet = Some(addr(v)?),
            "--knocks" => {
                self.knocks = v.parse().map_err(|_| "--knocks N")?;
            }
            "--knock-every" => {
                self.every = v.parse().map_err(|_| "--knock-every MS")?;
            }
            "--linger" => {
                self.linger = v.parse().map_err(|_| "--linger MS")?;
            }
            "--meet-wait" => {
                self.meet_wait = v.parse().map_err(|_| "--meet-wait MS")?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// What the knocking found, and any tunnel letter that came meanwhile
/// (the kernel's letter 1 may arrive through the hole while we knock).
pub struct Knocked {
    pub answered: u32,
    pub heard: u32,
    pub early: Vec<(Vec<u8>, SocketAddr)>,
}

/// The envelope check's label for whoever received a letter.
fn label(me: &str) -> &str {
    if me == "Raghav" { "Raghav's box" } else { me }
}

/// A seeded random source for the transaction IDs, different for each
/// address (the book's runs), the OS's otherwise.
fn ids_for(on: SocketAddr) -> Result<Random, String> {
    let offset = match on.ip() {
        std::net::IpAddr::V4(a) => u32::from(a) as u64,
        std::net::IpAddr::V6(a) => u128::from(a) as u64,
    };
    Random::from_env(offset ^ 0x12)
}

/// Steps 1 and 2: where the other side can be reached. `me` and `want`
/// are the names the meeting point pairs.
pub fn find_peer(
    sock: &UdpSocket,
    plan: &Plan,
    me: &str,
    want: &str,
    say: &dyn Fn(String),
) -> Result<SocketAddr, String> {
    let on = sock.local_addr().map_err(|e| e.to_string())?;
    let mut rng = ids_for(on)?;
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| e.to_string())?;
    let mut seen = vec![];
    for server in &plan.stun {
        seen.push(ask(sock, *server, &mut rng, me, say)?);
    }
    if let [a, b] = seen[..] {
        say(if a == b {
            format!(
                "{me}: both servers saw {a}: one register line for every \
                 destination, so the other side can knock at it"
            )
        } else {
            format!(
                "{me}: two servers saw two ports, {} and {}: my gate writes \
                 a new line for every destination, so a knock at the \
                 address I give will not find a line",
                a.port(),
                b.port()
            )
        });
    }
    let Some(point) = plan.meet else {
        return plan.peer.ok_or("--peer or --meet is needed".into());
    };
    // With no STUN server: my own address is my outside address (IPv6).
    let outside = seen.first().copied().unwrap_or(on);
    let ask = punch::meet_request(me, outside, want);
    let start = Instant::now();
    let mut buf = [0u8; 1500];
    let mut tries = 0;
    loop {
        if start.elapsed() > Duration::from_millis(plan.meet_wait) {
            return Err(format!("no answer from the meeting point {point}"));
        }
        sock.send_to(ask.as_bytes(), point)
            .map_err(|e| format!("send: {e}"))?;
        tries += 1;
        if tries == 1 {
            say(format!(
                "{me}: told the meeting point {point}: '{ask}' ({} bytes)",
                ask.len()
            ));
        }
        let until = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < until {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let text = String::from_utf8_lossy(&buf[..n]);
            match punch::parse_answer(&text) {
                Ok((who, at)) if from == point && who == want => {
                    say(format!(
                        "{me} got: '{text}' from the meeting point, {n} \
                         bytes, after {} tries: knock now",
                        tries
                    ));
                    return Ok(at);
                }
                _ => say(format!("{me}: ignored {n} bytes from {from}")),
            }
        }
    }
}

/// One STUN question on our own socket: our outside address.
pub fn ask(
    sock: &UdpSocket,
    server: SocketAddr,
    rng: &mut Random,
    me: &str,
    say: &dyn Fn(String),
) -> Result<SocketAddr, String> {
    let mut id = [0u8; 12];
    rng.fill(&mut id);
    let start = Instant::now();
    let mut buf = [0u8; 1500];
    for _ in 0..4 {
        sock.send_to(&stun::request(&id), server)
            .map_err(|e| format!("send: {e}"))?;
        while start.elapsed() < Duration::from_secs(2) {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                break;
            };
            // chapter 14: a socket on [::] hears IPv4 as ::ffff:a.b.c.d
            let from = SocketAddr::new(from.ip().to_canonical(), from.port());
            if let Ok(m) = stun::parse(&buf[..n])
                && from == server
                && m.id == id
            {
                let outside = stun::mapped(&m)?;
                say(format!(
                    "{me}: my outside address, as {server} saw it: {outside}"
                ));
                return Ok(outside);
            }
        }
    }
    Err(format!("no answer from {server}"))
}

/// What Ekta (or whoever runs the first gate) reads on a knock: all of
/// it, because a STUN letter is not sealed.
fn ekta_knock(from: SocketAddr, to: SocketAddr, m: &[u8]) -> String {
    let ip = if to.is_ipv6() { 40 } else { 20 };
    format!(
        "Ekta saw: {from} to {to}, {} bytes on the wire, first bytes {:02x} \
         {:02x}, magic cookie 21 12 a4 42: a STUN Binding {}, readable \
         whole",
        m.len() + 8 + ip,
        m[0],
        m[1],
        if m[0] == 0 { "request" } else { "answer" }
    )
}

/// Step 3: knock at `peer` and answer its knocks, on the plan's habit.
pub fn knock(
    sock: &UdpSocket,
    peer: SocketAddr,
    plan: &Plan,
    me: &str,
    them: &str,
    say: &dyn Fn(String),
) -> Result<Knocked, String> {
    let on = sock.local_addr().map_err(|e| e.to_string())?;
    let mut rng = ids_for(on)?;
    sock.set_read_timeout(Some(Duration::from_millis(5)))
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut k = Knocks::new(plan.knocks, plan.every, plan.linger, 0);
    let got_ = label(me);
    let mut ids: Vec<[u8; 12]> = vec![];
    let mut got = Knocked {
        answered: 0,
        heard: 0,
        early: vec![],
    };
    let mut buf = [0u8; 1500];
    while !k.done(now()) {
        if k.due(now()) {
            let mut id = [0u8; 12];
            rng.fill(&mut id);
            ids.push(id);
            let q = stun::request(&id);
            if let Err(e) = sock.send_to(&q, peer) {
                say(format!("{me}: could not knock: {e}"));
            }
            say(format!(
                "{me}: knock {} of {}, {} bytes, to {peer}",
                k.sent,
                k.total,
                q.len()
            ));
            if k.sent == 1 {
                say(ekta_knock(on, peer, &q));
            }
        }
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let msg = &buf[..n];
        match stun::parse(msg) {
            Ok(m) if m.kind == stun::BINDING_REQUEST && from == peer => {
                got.heard += 1;
                sock.send_to(&stun::response(&m.id, from), from)
                    .map_err(|e| format!("send: {e}"))?;
                say(format!(
                    "{got_} got: a knock from {them} at {from}, {n} bytes \
                     ({} so far); answered it",
                    got.heard
                ));
            }
            Ok(m) if m.kind == stun::BINDING_RESPONSE => {
                let Some(i) = ids.iter().position(|id| *id == m.id) else {
                    continue;
                };
                got.answered += 1;
                let seen = stun::mapped(&m)?;
                say(format!(
                    "{got_} got: the answer to knock {}, {n} bytes, from \
                     {from}: it saw me as {seen}",
                    i + 1
                ));
            }
            Ok(_) => say(format!("{me}: a STUN letter from {from}: ignored")),
            Err(_) if !(1..=4).contains(&msg[0]) => {
                say(format!("{me}: ignored {n} bytes from {from}"));
            }
            Err(_) => {
                say(format!(
                    "{got_} got: {n} bytes from {from}, type {}: a tunnel \
                     letter, kept until the knocking is done",
                    msg[0]
                ));
                got.early.push((msg.to_vec(), from));
            }
        }
    }
    sock.set_read_timeout(None).map_err(|e| e.to_string())?;
    let way = match (got.answered > 0, got.heard > 0) {
        (true, true) => "the hole is open both ways",
        (true, false) => "my knocks got in, but none of theirs",
        (false, true) => "their knocks got in, but none of mine",
        (false, false) => "no knock got through either way",
    };
    say(format!(
        "{me}: knocked {} times, {} answered; heard {} knocks from {them}: \
         {way}",
        k.sent, got.answered, got.heard
    ));
    Ok(got)
}

/// A knock that arrives after the knocking is over (the other side
/// started a little later): answer it, so its count is right.
pub fn late_knock(
    sock: &UdpSocket,
    msg: &[u8],
    from: SocketAddr,
    me: &str,
    say: &dyn Fn(String),
) -> bool {
    match stun::parse(msg) {
        Ok(m) if m.kind == stun::BINDING_REQUEST => {
            let _ = sock.send_to(&stun::response(&m.id, from), from);
            say(format!("{me} got: a late knock from {from}; answered it"));
            true
        }
        Ok(_) => true,
        Err(_) => false,
    }
}

/// `pouch punch`: the three steps, no tunnel.
pub fn punch(args: &[String]) -> Result<(), String> {
    let mut plan = Plan::new();
    let (mut on, mut me, mut them, mut wait) = (None, None, None, 0u64);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().ok_or(format!("{a} needs a value"))?;
        if plan.take(a, v)? {
            continue;
        }
        match a.as_str() {
            "--on" => {
                on = Some(
                    v.parse::<SocketAddr>()
                        .map_err(|_| format!("'{v}' is not IP:PORT"))?,
                )
            }
            "--peer" => {
                plan.peer = Some(
                    v.parse().map_err(|_| format!("'{v}' is not IP:PORT"))?,
                )
            }
            "--as" => me = Some(v.clone()),
            "--with" => them = Some(v.clone()),
            "--wait-first" => {
                wait = v.parse().map_err(|_| "--wait-first MS")?
            }
            other => return Err(format!("punch: unknown '{other}'")),
        }
    }
    let on = on.ok_or("--on IP:PORT is needed")?;
    let me = me.ok_or("--as NAME is needed")?;
    let them = them.ok_or("--with NAME is needed")?;
    let sock = UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    let start = Instant::now();
    let say = |line: String| {
        let t = start.elapsed().as_secs_f64();
        println!("{t:8.3} s  {line}");
    };
    say(format!(
        "{me}: letters go from {on} (pouch {})",
        pouch::VERSION
    ));
    let peer = find_peer(&sock, &plan, &me, &them, &say)?;
    if wait > 0 {
        say(format!("{me}: waiting {} s before knocking", wait / 1000));
        std::thread::sleep(Duration::from_millis(wait));
    }
    if plan.knocks > 0 {
        knock(&sock, peer, &plan, &me, &them, &say)?;
    }
    say(format!("{me}: {them} is at {peer}"));
    Ok(())
}

/// `pouch meet-server`: pairs two names and tells each the other's
/// outside address, at the same moment. It sees outside addresses and
/// names; no key ever passes through it.
pub fn meet_server(args: &[String]) -> Result<(), String> {
    let mut it = args.iter();
    let (mut on, mut name) = (None, "meeting point".to_string());
    while let Some(a) = it.next() {
        let v = it.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--on" => {
                on = Some(
                    v.parse::<SocketAddr>()
                        .map_err(|_| format!("'{v}' is not IP:PORT"))?,
                )
            }
            "--as" => name = v.clone(),
            other => return Err(format!("meet-server: unknown '{other}'")),
        }
    }
    let on = on.ok_or("--on IP:PORT is needed")?;
    let sock = UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    println!("{name}: answering on {on}");
    let mut point = MeetingPoint::default();
    let mut buf = [0u8; 1500];
    loop {
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        let (me, said, want) = match punch::parse_request(&text) {
            Ok(r) => r,
            Err(e) => {
                println!("{name} {on}: refused {n} bytes from {from}: {e}");
                continue;
            }
        };
        let fresh = !point.waiting.contains_key(&me);
        if fresh {
            println!(
                "{name} {on}: {me} says the outside address is {said} (the \
                 letter came from {from}), {n} bytes, waiting for {want}"
            );
        }
        let a = Arrival { said, from, want };
        let answers = point.arrive(&me, a);
        // a repeat (its answer was lost): tell only the one who asked
        for (to, line) in answers.iter().filter(|a| fresh || a.0 == from) {
            sock.send_to(line.as_bytes(), to)
                .map_err(|e| format!("send: {e}"))?;
        }
        if answers.len() == 2 && fresh {
            println!(
                "{name} {on}: {me} and {} are both here: sent '{}' to {} \
                 and '{}' to {}, at the same moment",
                point.waiting[&me].want,
                answers[0].1,
                answers[0].0,
                answers[1].1,
                answers[1].0
            );
        }
    }
}
