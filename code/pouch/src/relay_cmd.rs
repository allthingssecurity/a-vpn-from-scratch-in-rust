//! Chapter 13: Tanvi's relay (`pouch relay-server`), the relay client
//! inside `pouch up --relay`, and Manav's claim (`pouch relay-claim`).
//! Plain std::net TCP and one thread per connection; the frames, the
//! proof and the retry habit are in relay.rs.
//!
//!   pouch relay-server --on IP:PORT --key FILE [--as NAME]
//!                      [--quick-fix-no-check]
//!   pouch relay-claim  --relay IP:PORT --relay-key B64 --claim B64
//!                      [--as NAME] [--for SECONDS]
//!
//! The relay client gives each peer a stand-in: a UDP socket on our own
//! machine. `pouch up` sends a peer's letters to its stand-in exactly as
//! it would send them to an address across the internet; the client
//! wraps each one in a SEND frame for that peer's key. A FROM frame is
//! unwrapped and posted to `pouch up`'s own socket from the sender's
//! stand-in, so the tunnel code reads it like any other letter, and
//! chapter 9's roaming follows a peer onto the relay and off it again.
//! Learning code: not audited, never for real secrets.

use std::collections::HashMap;
use std::io::Write;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pouch::keys::{Random, base64, unbase64};
use pouch::noise::KeyPair;
use pouch::relay::{
    self, CHALLENGE, FROM, I_AM, PROOF, REFUSED, SEND, WELCOME, frame,
    read_frame, split_key,
};

use crate::handshake_cmd::read_key;

/// A key as the logs show it: its first 8 base64 letters.
pub fn short_key(k: &[u8; 32]) -> String {
    format!("{}...", &base64(k)[..8])
}

/// What a letter's first byte says, for a watcher's line.
fn kind(letter: &[u8]) -> String {
    match letter.first() {
        Some(b) => format!("first byte {b:#04x}"),
        None => "empty".into(),
    }
}

fn stamp(start: Instant, line: &str) {
    let t = start.elapsed().as_secs_f64();
    println!("{t:8.3} s  {line}");
}

/// One registered client: where to write its FROM frames.
type Conn = Arc<Mutex<TcpStream>>;

/// Letters and bytes forwarded, per (from, to) pair of keys.
type Seen = HashMap<([u8; 32], [u8; 32]), (u64, u64)>;

struct Relay {
    name: String,
    key: KeyPair,
    check: bool,
    start: Instant,
    rng: Mutex<Random>,
    /// The key each connection proved, and the connection.
    conns: Mutex<HashMap<[u8; 32], (u64, Conn)>>,
    /// Letters forwarded per (from, to) pair: count and bytes.
    seen: Mutex<Seen>,
    dropped: Mutex<u64>,
}

impl Relay {
    fn say(&self, line: String) {
        stamp(self.start, &format!("{}: {line}", self.name));
    }
}

/// `pouch relay-server --on IP:PORT --key FILE`: accept connections,
/// check each key, forward letters by key.
pub fn server(args: &[String]) -> Result<(), String> {
    let (mut on, mut key, mut name, mut check) =
        (None, None, "Tanvi's relay".to_string(), true);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--quick-fix-no-check" {
            check = false;
            continue;
        }
        let v = it.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--on" => {
                on = Some(
                    v.parse::<SocketAddr>()
                        .map_err(|_| format!("'{v}' is not IP:PORT"))?,
                )
            }
            "--key" => key = Some(read_key(v)?),
            "--as" => name = v.clone(),
            other => return Err(format!("relay-server: unknown '{other}'")),
        }
    }
    let on = on.ok_or("--on IP:PORT is needed")?;
    let key = key.ok_or("--key FILE is needed")?;
    let listener =
        TcpListener::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    let r = Arc::new(Relay {
        name,
        key,
        check,
        start: Instant::now(),
        rng: Mutex::new(Random::from_env(0x7e1a)?),
        conns: Mutex::new(HashMap::new()),
        seen: Mutex::new(HashMap::new()),
        dropped: Mutex::new(0),
    });
    r.say(format!(
        "listening on TCP {on}, key {} (pouch {})",
        short_key(&r.key.public),
        pouch::VERSION
    ));
    if !check {
        r.say("quick fix: no challenge; every I_AM is believed".into());
    }
    let tally = Arc::clone(&r);
    std::thread::spawn(move || totals(&tally));
    for (n, conn) in (1u64..).zip(listener.incoming()) {
        let Ok(conn) = conn else { continue };
        let r = Arc::clone(&r);
        std::thread::spawn(move || {
            let from = conn
                .peer_addr()
                .map_or("?".into(), |a: SocketAddr| a.to_string());
            if let Err(e) = serve(&r, n, conn) {
                r.say(format!("{from}: closed: {e}"));
            }
        });
    }
    Ok(())
}

/// Every 10 s, if anything moved: the totals per pair of keys.
fn totals(r: &Relay) {
    let mut last = 0;
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let seen = r.seen.lock().unwrap();
        let all: u64 = seen.values().map(|v| v.0).sum();
        if all == last {
            continue;
        }
        last = all;
        for ((a, b), (n, bytes)) in seen.iter() {
            r.say(format!(
                "so far {n} letters, {bytes} bytes, from {} to {}",
                short_key(a),
                short_key(b)
            ));
        }
        let d = *r.dropped.lock().unwrap();
        if d > 0 {
            r.say(format!("so far {d} letters for keys not connected"));
        }
    }
}

/// One client's connection, from I_AM to the end.
fn serve(r: &Relay, n: u64, mut conn: TcpStream) -> Result<(), String> {
    let from = conn.peer_addr().map_err(|e| e.to_string())?;
    conn.set_nodelay(true).map_err(|e| e.to_string())?;
    let (k, said) = read_frame(&mut conn).map_err(|e| e.to_string())?;
    let (claim, _) = split_key(&said)?;
    if k != I_AM {
        return Err(format!("first frame of type {k}, not I_AM"));
    }
    r.say(format!(
        "{from} says it is {}{}",
        short_key(&claim),
        if r.check { "; sent a challenge" } else { "" }
    ));
    if r.check {
        let mut challenge = [0u8; 32];
        r.rng.lock().unwrap().fill(&mut challenge);
        write(&conn, &frame(CHALLENGE, &[&challenge]))?;
        let (k, got) = read_frame(&mut conn).map_err(|e| e.to_string())?;
        let fits = k == PROOF
            && relay::check(
                &r.key.private,
                &r.key.public,
                &claim,
                &challenge,
                &got,
            );
        if !fits {
            let why = "the proof does not fit that key";
            r.say(format!(
                "{from}: refused {}: {why}; closed",
                short_key(&claim)
            ));
            let _ = write(&conn, &frame(REFUSED, &[why.as_bytes()]));
            return Ok(());
        }
    }
    let me: Conn =
        Arc::new(Mutex::new(conn.try_clone().map_err(|e| e.to_string())?));
    let old = r.conns.lock().unwrap().insert(claim, (n, Arc::clone(&me)));
    write(&conn, &frame(WELCOME, &[]))?;
    r.say(format!(
        "{from}: {} {}; letters for it now go to this connection{}",
        short_key(&claim),
        if r.check {
            "proved it holds the private key"
        } else {
            "believed"
        },
        if old.is_some() {
            " (it replaces an older one)"
        } else {
            ""
        }
    ));
    let result = forward(r, &claim, &from, &mut conn);
    let mut conns = r.conns.lock().unwrap();
    if conns.get(&claim).map(|c| c.0) == Some(n) {
        conns.remove(&claim);
    }
    result
}

/// SEND frames in, FROM frames out, by key.
fn forward(
    r: &Relay,
    claim: &[u8; 32],
    from: &SocketAddr,
    conn: &mut TcpStream,
) -> Result<(), String> {
    loop {
        let (k, payload) = match read_frame(conn) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                r.say(format!("{from}: {} left", short_key(claim)));
                return Ok(());
            }
            Err(e) => return Err(e.to_string()),
        };
        if k != SEND {
            return Err(format!("a frame of type {k} where SEND belongs"));
        }
        let (to, letter) = split_key(&payload)?;
        let dest = r.conns.lock().unwrap().get(&to).map(|c| c.1.clone());
        let Some(dest) = dest else {
            *r.dropped.lock().unwrap() += 1;
            r.say(format!(
                "a letter of {} bytes for {}: not connected; dropped",
                letter.len(),
                short_key(&to)
            ));
            continue;
        };
        let count = {
            let mut seen = r.seen.lock().unwrap();
            let e = seen.entry((*claim, to)).or_insert((0, 0));
            e.0 += 1;
            e.1 += letter.len() as u64;
            e.0
        };
        if count <= 3 {
            stamp(
                r.start,
                &format!(
                    "Tanvi saw: {} bytes from {} ({from}) for {}, a letter of \
                 {} bytes, {}: forwarded",
                    payload.len() + 3,
                    short_key(claim),
                    short_key(&to),
                    letter.len(),
                    kind(letter)
                ),
            );
        }
        let out = frame(FROM, &[claim, letter]);
        let mut d = dest.lock().unwrap();
        if let Err(e) = d.write_all(&out) {
            r.say(format!("could not forward to {}: {e}", short_key(&to)));
        }
    }
}

fn write(conn: &TcpStream, bytes: &[u8]) -> Result<(), String> {
    let mut c = conn;
    c.write_all(bytes).map_err(|e| e.to_string())
}

/// Connect, say who we are and prove it. Returns the connection.
fn connect(
    at: SocketAddr,
    me: &KeyPair,
    relay_key: &[u8; 32],
) -> Result<TcpStream, String> {
    let mut c = TcpStream::connect_timeout(&at, Duration::from_secs(5))
        .map_err(|e| format!("relay {at}: {e}"))?;
    // each frame at once, not held back to fill a bigger segment
    c.set_nodelay(true).map_err(|e| e.to_string())?;
    write(&c, &frame(I_AM, &[&me.public]))?;
    loop {
        let (k, p) = read_frame(&mut c).map_err(|e| format!("relay: {e}"))?;
        match k {
            CHALLENGE => {
                let ch: [u8; 32] =
                    p.try_into().map_err(|_| "a challenge is 32 bytes")?;
                let pr = relay::proof(
                    &me.private,
                    relay_key,
                    &ch,
                    &me.public,
                    relay_key,
                )?;
                write(&c, &frame(PROOF, &[&pr]))?;
            }
            WELCOME => return Ok(c),
            REFUSED => {
                let why = String::from_utf8_lossy(&p).to_string();
                return Err(format!("the relay refused us: {why}"));
            }
            other => return Err(format!("relay: a frame of type {other}")),
        }
    }
}

/// How to reach the relay, from `pouch up`'s flags.
#[derive(Clone)]
pub struct RelayPlan {
    pub at: SocketAddr,
    pub key: [u8; 32],
    /// Raghav's quick fix: no punching, always the relay.
    pub always: bool,
    /// While relayed, try the direct way again every this many ms.
    pub retry: u64,
}

/// The relay client inside `pouch up`.
pub struct Link {
    /// Each peer's key and its stand-in address on this machine.
    /// Chapter 14: behind a lock, so a member who joins later gets one.
    pub stand_ins: Mutex<Vec<([u8; 32], SocketAddr)>>,
    pub at: SocketAddr,
    by_key: Arc<Mutex<HashMap<[u8; 32], UdpSocket>>>,
    writer: Arc<Mutex<TcpStream>>,
    ip: IpAddr,
    home: SocketAddr,
    local: SocketAddr,
    who: &'static str,
    start: Instant,
    /// Chapter 14: to connect again after a move.
    plan: RelayPlan,
    me: KeyPair,
}

impl Link {
    /// "relay:KEY..." for a stand-in address, for the log.
    pub fn label(&self, a: SocketAddr) -> Option<String> {
        let s = self.stand_ins.lock().unwrap();
        let k = s.iter().find(|s| s.1 == a)?;
        Some(format!("relay:{}", short_key(&k.0)))
    }

    pub fn stand_in(&self, key: &[u8; 32]) -> Option<SocketAddr> {
        let s = self.stand_ins.lock().unwrap();
        s.iter().find(|s| s.0 == *key).map(|s| s.1)
    }

    /// Connect and prove our key; a stand-in for every peer; one thread
    /// per stand-in (letters out) and one for the stream (letters in).
    pub fn start(
        plan: &RelayPlan,
        me: &KeyPair,
        who: &'static str,
        tunnel: SocketAddr,
        peers: &[[u8; 32]],
        start: Instant,
    ) -> Result<Link, String> {
        let c = connect(plan.at, me, &plan.key)?;
        let local = c.local_addr().map_err(|e| e.to_string())?;
        // the tunnel's socket, as letters on this machine reach it
        let ip = match tunnel.ip() {
            IpAddr::V4(a) if a.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(a) if a.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            ip => ip,
        };
        let home = SocketAddr::new(ip, tunnel.port());
        stamp(
            start,
            &format!(
                "{who}: connected to Tanvi's relay {} over TCP from {local}; \
                 it checked our key {}",
                plan.at,
                short_key(&me.public)
            ),
        );
        let writer =
            Arc::new(Mutex::new(c.try_clone().map_err(|e| e.to_string())?));
        let link = Link {
            stand_ins: Mutex::new(vec![]),
            at: plan.at,
            by_key: Arc::new(Mutex::new(HashMap::new())),
            writer,
            ip,
            home,
            local,
            who,
            start,
            plan: plan.clone(),
            me: me.clone(),
        };
        for key in peers {
            link.add(key)?;
        }
        link.read(c);
        Ok(link)
    }

    /// Chapter 14: after a move the old connection leads nowhere: open
    /// a new one, prove our key again, and send and read on it.
    pub fn reconnect(&self) -> Result<(), String> {
        let c = connect(self.plan.at, &self.me, &self.plan.key)?;
        let local = c.local_addr().map_err(|e| e.to_string())?;
        *self.writer.lock().unwrap() =
            c.try_clone().map_err(|e| e.to_string())?;
        stamp(
            self.start,
            &format!(
                "{}: connected to Tanvi's relay {} again, from {local}",
                self.who, self.at
            ),
        );
        self.read(c);
        Ok(())
    }

    /// The thread that reads FROM frames and posts each letter to the
    /// tunnel from its sender's stand-in.
    fn read(&self, c: TcpStream) {
        let (by_key, home) = (Arc::clone(&self.by_key), self.home);
        let (who, start) = (self.who, self.start);
        let mut reader = c;
        std::thread::spawn(move || {
            loop {
                let (k, p) = match read_frame(&mut reader) {
                    Ok(f) => f,
                    Err(e) => {
                        stamp(start, &format!("{who}: relay stream: {e}"));
                        return;
                    }
                };
                let Ok((src, letter)) = split_key(&p) else {
                    continue;
                };
                match by_key.lock().unwrap().get(&src) {
                    Some(s) if k == FROM => {
                        let _ = s.send_to(letter, home);
                    }
                    _ => stamp(
                        start,
                        &format!(
                            "{who}: a frame from the relay for an unknown \
                             key {}: dropped",
                            short_key(&src)
                        ),
                    ),
                }
            }
        });
    }

    /// A stand-in for one more peer, and its thread (letters out).
    pub fn add(&self, key: &[u8; 32]) -> Result<SocketAddr, String> {
        if let Some(a) = self.stand_in(key) {
            return Ok(a);
        }
        let s = UdpSocket::bind(SocketAddr::new(self.ip, 0))
            .map_err(|e| format!("stand-in: {e}"))?;
        let addr = s.local_addr().map_err(|e| e.to_string())?;
        self.stand_ins.lock().unwrap().push((*key, addr));
        let back = s.try_clone().map_err(|e| e.to_string())?;
        self.by_key.lock().unwrap().insert(*key, back);
        let w = Arc::clone(&self.writer);
        let (at, home, local, who, start, key) =
            (self.at, self.home, self.local, self.who, self.start, *key);
        let watcher = if who == "Raghav" {
            "Ganpat kaka saw"
        } else {
            "Ekta saw"
        };
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut sent = 0u64;
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                if from != home {
                    continue; // only our own tunnel posts here
                }
                let f = frame(SEND, &[&key, &buf[..n]]);
                if w.lock().unwrap().write_all(&f).is_err() {
                    stamp(start, &format!("{who}: the relay is gone"));
                    return;
                }
                sent += 1;
                if sent <= 2 {
                    stamp(
                        start,
                        &format!(
                            "{watcher}: {local} to {at}, TCP; in the stream a \
                             frame of {} bytes: length {:02x} {:02x}, type 6, \
                             the key {}, then {n} bytes of letter, {}",
                            f.len(),
                            f[0],
                            f[1],
                            short_key(&key),
                            kind(&buf[..n])
                        ),
                    );
                }
            }
        });
        Ok(addr)
    }
}

/// `pouch relay-claim`: Manav says he is someone he is not. With the
/// key check the relay refuses him; without it, letters for that key
/// come to him, and he prints their outsides (he cannot open them).
pub fn claim(args: &[String]) -> Result<(), String> {
    let (mut at, mut relay_key, mut claim, mut who, mut secs) =
        (None, None, None, "Manav".to_string(), 10u64);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--relay" => {
                at = Some(
                    v.parse::<SocketAddr>()
                        .map_err(|_| format!("'{v}' is not IP:PORT"))?,
                )
            }
            "--relay-key" => relay_key = Some(unbase64(v)?),
            "--claim" => claim = Some(unbase64(v)?),
            "--as" => who = v.clone(),
            "--for" => secs = v.parse().map_err(|_| "--for SECONDS")?,
            other => return Err(format!("relay-claim: unknown '{other}'")),
        }
    }
    let at = at.ok_or("--relay IP:PORT is needed")?;
    let relay_key = relay_key.ok_or("--relay-key B64 is needed")?;
    let claim = claim.ok_or("--claim B64 is needed")?;
    let start = Instant::now();
    // Manav's own key pair: he does not have the claimed one's private key
    let mine = KeyPair::from_private(Random::from_env(0x3a)?.key());
    let mut c = TcpStream::connect_timeout(&at, Duration::from_secs(5))
        .map_err(|e| format!("relay {at}: {e}"))?;
    write(&c, &frame(I_AM, &[&claim]))?;
    stamp(
        start,
        &format!("{who}: told the relay {at}: I am {}", short_key(&claim)),
    );
    let deadline = Instant::now() + Duration::from_secs(secs);
    c.set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| e.to_string())?;
    let mut got = 0;
    while Instant::now() < deadline {
        let (k, p) = match read_frame(&mut c) {
            Ok(f) => f,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => {
                stamp(start, &format!("{who}: the relay closed: {e}"));
                break;
            }
        };
        match k {
            CHALLENGE => {
                let ch: [u8; 32] =
                    p.try_into().map_err(|_| "a challenge is 32 bytes")?;
                // the best he can do: a proof made with his own key
                let pr = relay::proof(
                    &mine.private,
                    &relay_key,
                    &ch,
                    &claim,
                    &relay_key,
                )?;
                write(&c, &frame(PROOF, &[&pr]))?;
                stamp(
                    start,
                    &format!(
                        "{who}: got a challenge of 32 bytes; answered with a \
                         proof made from his own private key"
                    ),
                );
            }
            REFUSED => {
                stamp(
                    start,
                    &format!(
                        "{who}: refused by the relay: '{}'",
                        String::from_utf8_lossy(&p)
                    ),
                );
                break;
            }
            WELCOME => stamp(
                start,
                &format!(
                    "{who}: welcomed: letters for {} now come to him",
                    short_key(&claim)
                ),
            ),
            FROM => {
                got += 1;
                let (src, letter) = split_key(&p)?;
                if got <= 4 {
                    stamp(
                        start,
                        &format!(
                            "{who} got: a letter of {} bytes from {}, {}; \
                             sealed, and he has no key to open it",
                            letter.len(),
                            short_key(&src),
                            kind(letter)
                        ),
                    );
                }
            }
            other => stamp(start, &format!("{who}: a frame of type {other}")),
        }
    }
    stamp(
        start,
        &format!(
            "{who}: {got} letters meant for {} came to him",
            short_key(&claim)
        ),
    );
    Ok(())
}
