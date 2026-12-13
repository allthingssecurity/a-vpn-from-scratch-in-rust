//! `pouch up`, the whole tunnel (chapter 6), now keeping time (chapter 7).
//! A TUN device, the handshake and transport letters as before, plus a
//! third thread that looks at the timers every 10 ms: a fresh handshake
//! when the keys are 120 s old, no key used past 180 s, an empty letter
//! after 10 s of saying nothing back, letter 1 sent again after 5 s plus
//! jitter, giving up after 18 tries; and the three key slots, so letters
//! already on their way under the old keys still open.
//!
//!   pouch up --on IP:PORT --peer IP:PORT --key FILE --peer-key B64 ...
//!            Ira's side: writes letter 1 at the start
//!   pouch up --on IP:PORT --key FILE --peer-key B64 ...
//!            Raghav's side: answers letter 1, from wherever it comes
//!   [--name NAME] [--mtu N] [--for SECONDS] [--log]
//!   [--timers-divided-by N]   every timer N times shorter (demos only)
//!   [--dump-keys FILE]        at the end, the keys still held (the
//!                             "stolen laptop" of the chapter)
//!   [--quick-fix-keep-keys]   Raghav's: never forget a key
//!
//! Every line of the log starts with the seconds since pouch started.
//! Learning code: not audited, never for real secrets.

use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pouch::keys::{Random, unbase64};
use pouch::messages;
use pouch::noise::{Initiator, KeyPair};
use pouch::packet;
use pouch::replay::Verdict;
use pouch::timers::{Action, Clocks, Keys, Slot, Slots, Timers};
use pouch::transport::{self, TRANSPORT};
use pouch::tun::{self, Tun};

use crate::handshake_cmd::{ekta, hexs, read_key, short};

/// The biggest packet the TUN takes: 1,500 on the cable, minus 20 of IPv4
/// header, 8 of UDP and the letter's 32 (netns.sh sets the same).
const MTU: usize = 1500 - 20 - 8 - transport::OVERHEAD;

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
}

/// Our letter 1, waiting for its letter 2.
struct Pending {
    ira: Initiator,
    sender: u32,
}

/// Everything the three threads share, behind one lock.
struct Live {
    slots: Slots,
    timers: Timers,
    pending: Option<Pending>,
    peer: Option<SocketAddr>,
    newest_clock: [u8; 12],
    rng: Random,
    tally: Tally,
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
    divided: u64,
    clocks: Clocks,
    keep_keys: bool,
    dump_keys: Option<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut it = args.iter();
    let (mut on, mut peer, mut key, mut peer_key) = (None, None, None, None);
    let (mut name, mut mtu, mut run_for) = (String::new(), MTU, None);
    let (mut log, mut divided, mut keep_keys) = (false, 1, false);
    let mut dump_keys = None;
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
        divided,
        clocks: Clocks::divided_by(divided),
        keep_keys,
        dump_keys,
    })
}

/// What every thread needs to know, besides the shared state.
struct Ctx<'a> {
    o: &'a Opts,
    sock: &'a UdpSocket,
    start: Instant,
    /// POUCH_NOW (the book's runs): the clock starts there and runs on.
    base: Option<u64>,
    me: &'static str,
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

    fn say(&self, line: impl AsRef<str>) {
        let t = self.start.elapsed().as_secs_f64();
        println!("{t:8.3} s  {}", line.as_ref());
    }

    fn got(&self) -> &'static str {
        if self.me == "Raghav" {
            "Raghav's box got"
        } else {
            "Ira got"
        }
    }
}

/// `pouch up ...`: Ira's side with --peer, Raghav's without.
pub fn up(args: &[String]) -> Result<(), String> {
    let o = parse(args)?;
    let me = if o.peer.is_some() { "Ira" } else { "Raghav" };
    let sock =
        UdpSocket::bind(o.on).map_err(|e| format!("bind {}: {e}", o.on))?;
    let dev = Tun::open(&o.name, false)?;
    let base = match std::env::var("POUCH_NOW") {
        Ok(s) => Some(s.parse().map_err(|_| format!("POUCH_NOW: '{s}'"))?),
        Err(_) => None,
    };
    let cx = Ctx {
        o: &o,
        sock: &sock,
        start: Instant::now(),
        base,
        me,
    };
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
    let live = Mutex::new(Live {
        slots: Slots {
            keep_all: o.keep_keys,
            ..Slots::default()
        },
        timers: Timers::default(),
        pending: None,
        peer: o.peer,
        newest_clock: [0; 12],
        rng: Random::from_env(if me == "Ira" { 0 } else { 1 })?,
        tally: Tally::default(),
    });
    if o.peer.is_some() {
        send_hello(&cx, &mut live.lock().unwrap(), "pouch starts")?;
    }
    fn fail(e: String) {
        eprintln!("pouch: error: {e}");
        std::process::exit(1);
    }
    std::thread::scope(|s| {
        s.spawn(|| outward(&cx, &dev, &live).unwrap_or_else(fail));
        s.spawn(|| inward(&cx, &dev, &live).unwrap_or_else(fail));
        s.spawn(|| clock(&cx, &live).unwrap_or_else(fail));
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
    let now = cx.now();
    let held = l.slots.held();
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

/// Write letter 1 to the peer and start the retry timer.
fn send_hello(cx: &Ctx, l: &mut Live, why: &str) -> Result<(), String> {
    let Some(peer) = l.peer else {
        return Ok(());
    };
    let (now, c) = (cx.now(), &cx.o.clocks);
    let sender = l.rng.index();
    let e = KeyPair::from_private(l.rng.key());
    let (secs, nanos) = cx.wall();
    let clock = messages::timestamp(secs, nanos);
    let (msg, ira) =
        messages::initiation(&cx.o.key, &cx.o.peer_key, e, sender, clock)?;
    let j = jitter(l, c);
    cx.sock
        .send_to(&msg, peer)
        .map_err(|e| format!("send: {e}"))?;
    l.timers.hello_sent(now, j, c);
    l.timers.any_sent();
    l.pending = Some(Pending { ira, sender });
    l.tally.hellos += 1;
    cx.say(format!(
        "{}: sent letter 1 (try {}), 148 bytes, to {peer}: {why}; clock {}",
        cx.me,
        l.timers.tries,
        hexs(&clock)
    ));
    cx.say(format!(
        "  if no letter 2 comes, again at {:.3} s ({} ms + {j} ms of jitter)",
        (now + c.rekey_timeout + j) as f64 / 1000.0,
        c.rekey_timeout
    ));
    if cx.o.log || l.tally.hellos == 1 {
        cx.say(ekta(cx.o.on, peer, &msg));
    }
    Ok(())
}

/// The empty letter under the current keys, if they may still seal.
fn send_empty(cx: &Ctx, l: &mut Live, why: &str) -> Result<(), String> {
    let (now, c) = (cx.now(), &cx.o.clocks);
    let Some(peer) = l.peer else {
        return Ok(());
    };
    let Some(k) = l.slots.current.as_mut().filter(|k| k.usable(now, c)) else {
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
    cx.sock
        .send_to(&msg, peer)
        .map_err(|e| format!("send: {e}"))?;
    l.timers.any_sent();
    l.tally.sent += 1;
    l.tally.keepalives += 1;
    cx.say(format!(
        "{}: sent the {}-byte empty letter, counter {counter}: {why}",
        cx.me,
        msg.len()
    ));
    cx.say(ekta(cx.o.on, peer, &msg));
    Ok(())
}

/// The third thread: every 10 ms, forget keys past 180 s and act on any
/// timer that has run out.
fn clock(cx: &Ctx, live: &Mutex<Live>) -> Result<(), String> {
    let c = &cx.o.clocks;
    loop {
        std::thread::sleep(Duration::from_millis(10));
        let mut l = live.lock().unwrap();
        let now = cx.now();
        for (slot, index) in l.slots.wipe(now, c) {
            cx.say(format!(
                "{}: wiped the keys with index {index:#010x} ({slot:?} \
                 slot): {} ms old, past Reject-After-Time",
                cx.me, c.reject_after
            ));
        }
        match l.timers.due(now) {
            None => {}
            Some(Action::Retry) => {
                send_hello(cx, &mut l, "no letter 2 in time")?;
            }
            Some(Action::GiveUp) => {
                l.pending = None;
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
                    &mut l,
                    "a keepalive: letters came in and we sent nothing back \
                     for 10 s",
                )?;
                if again {
                    l.timers.data_received(now, c);
                }
            }
            Some(Action::NewHandshake)
                if !l.timers.trying() && l.timers.may_send_hello(now, c) =>
            {
                l.timers.tries = 0;
                send_hello(
                    cx,
                    &mut l,
                    "we sent letters and heard nothing for 15 s",
                )?;
            }
            Some(Action::NewHandshake) => {}
        }
    }
}

/// TUN to UDP: each packet sealed under the current keys, next counter;
/// a fresh handshake once those keys are 120 s old.
fn outward(cx: &Ctx, dev: &Tun, live: &Mutex<Live>) -> Result<(), String> {
    let (o, c, me) = (cx.o, &cx.o.clocks, cx.me);
    let mut buf = [0u8; 65536];
    loop {
        let n = dev.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        let packet = buf.get(tun::HEADER_LEN..n).unwrap_or(&[]);
        if packet.is_empty() {
            continue;
        }
        let mut g = live.lock().unwrap();
        let l = &mut *g;
        let now = cx.now();
        let peer = l.peer;
        let k = match (l.slots.current.as_mut(), peer) {
            (Some(k), Some(p)) if k.usable(now, c) => (k, p),
            _ => {
                l.tally.held_back += 1;
                if !l.timers.trying() && l.timers.may_send_hello(now, c) {
                    l.timers.tries = 0;
                    send_hello(cx, l, "a packet to send, no usable keys")?;
                }
                continue;
            }
        };
        let (k, peer) = k;
        let counter = k.sent;
        k.sent += 1;
        let (key, to) = (k.session.send, k.session.their_index);
        let rekey = k.rekey_after_send(now, c);
        let age = k.age(now);
        let msg = transport::seal(&key, to, counter, packet, o.mtu)?;
        if let Err(e) = cx.sock.send_to(&msg, peer) {
            cx.say(format!("{me}: could not send {} bytes: {e}", msg.len()));
            continue;
        }
        l.tally.sent += 1;
        l.timers.any_sent();
        let j = jitter(l, c);
        l.timers.data_sent(now, j, c);
        if o.log || counter < 2 {
            cx.say(format!(
                "{me}: the TUN gave {} bytes: {}; sealed under index \
                 {to:#010x} with counter {counter}, {} bytes",
                packet.len(),
                packet::describe(packet),
                msg.len()
            ));
        }
        if rekey && !l.timers.trying() && l.timers.may_send_hello(now, c) {
            l.timers.tries = 0;
            let why = format!("the keys are {:.3} s old", age as f64 / 1e3);
            send_hello(cx, l, &why)?;
        }
    }
}

/// UDP to TUN: letter 1 is answered, letter 2 finishes our handshake, and
/// a type-4 letter is opened under whichever slot its index names.
fn inward(cx: &Ctx, dev: &Tun, live: &Mutex<Live>) -> Result<(), String> {
    let mut buf = [0u8; 65536];
    loop {
        let (n, from) =
            cx.sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let msg = &buf[..n];
        match msg.first() {
            Some(&messages::INITIATION) => answer(cx, live, msg, from)?,
            Some(&messages::RESPONSE) => finish_hello(cx, live, msg, from)?,
            Some(&TRANSPORT) => letter(cx, dev, live, msg, from)?,
            other => cx.say(format!(
                "{}: {n} bytes from {from}, type {other:?}: ignored",
                cx.me
            )),
        }
    }
}

fn letter(
    cx: &Ctx,
    dev: &Tun,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
) -> Result<(), String> {
    let (c, me, got, n) = (&cx.o.clocks, cx.me, cx.got(), msg.len());
    let out = match transport::outside(msg) {
        Ok(x) => x,
        Err(e) => {
            cx.say(format!("{me} refused {n} bytes from {from}: {e}"));
            return Ok(());
        }
    };
    let mut g = live.lock().unwrap();
    let l = &mut *g;
    let now = cx.now();
    let keep = l.slots.keep_all;
    let Some((slot, k)) = l.slots.find(out.receiver) else {
        l.tally.unopened += 1;
        cx.say(format!(
            "{me} refused {n} bytes from {from}: no keys with index {:#010x} \
             (never made, or wiped)",
            out.receiver
        ));
        return Ok(());
    };
    if !keep && !k.usable(now, c) {
        l.tally.old_keys += 1;
        cx.say(format!(
            "{me} refused {n} bytes from {from}: keys {:#010x} are past \
             Reject-After-Time",
            out.receiver
        ));
        return Ok(());
    }
    // The seal first: only a counter the sender sealed may move the
    // window.
    let Ok(padded) = transport::open(&k.session.receive, msg) else {
        l.tally.unopened += 1;
        cx.say(format!("{me} refused {n} bytes from {from}: no seal fits"));
        return Ok(());
    };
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
        cx.say(format!(
            "{got}: {n} bytes from {from}, counter {c_}: {verdict:?}, refused"
        ));
        return Ok(());
    }
    if slot == Slot::Next {
        l.slots.confirm();
        l.timers.handshake_done();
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
    l.timers.any_received();
    let packet = match transport::unpad(&padded) {
        Ok(p) => p,
        Err(e) => {
            cx.say(format!("{me} refused counter {c_}: {e}"));
            return Ok(());
        }
    };
    let show = cx.o.log || c_ < 2;
    if packet.is_empty() {
        l.tally.empty += 1;
        if show || c_ > 1 {
            cx.say(format!(
                "{got}: {n} bytes from {from}, counter {c_}: the empty letter"
            ));
        }
    } else {
        l.timers.data_received(now, c);
        let wrote = dev.write(packet);
        if show {
            cx.say(format!(
                "{got}: {n} bytes from {from} under index {:#010x}, counter \
                 {c_}: {}",
                out.receiver,
                packet::describe(packet)
            ));
        }
        if let Err(e) = wrote {
            cx.say(format!("  {} refused them: {e}", dev.name()));
        }
    }
    // 6.2: keys this side made that are 165 s old, and letters still
    // coming in: one handshake now, before they stop working.
    let late = l
        .slots
        .current
        .as_ref()
        .is_some_and(|k| k.rekey_after_receive(now, c) && k.usable(now, c));
    if late && !l.timers.lastminute && !l.timers.trying() {
        l.timers.lastminute = true;
        l.timers.tries = 0;
        send_hello(cx, l, "the keys are 165 s old")?;
    }
    Ok(())
}

/// Letter 2 for our letter 1: new keys, used at once.
fn finish_hello(
    cx: &Ctx,
    live: &Mutex<Live>,
    msg: &[u8],
    from: SocketAddr,
) -> Result<(), String> {
    let mut l = live.lock().unwrap();
    let Some(mut p) = l.pending.take() else {
        cx.say(format!("{}: a letter 2 from {from}, none awaited", cx.me));
        return Ok(());
    };
    match messages::read_response(&mut p.ira, &cx.o.key, p.sender, msg) {
        Ok(s) => {
            let now = cx.now();
            l.slots.add(Keys::new(s, now, true));
            l.timers.handshake_done();
            l.timers.any_received();
            l.tally.handshakes += 1;
            cx.say(format!(
                "{} got: letter 2, {} bytes, from {from}: new keys, send {}, \
                 receive {}, index {:#010x}; they become current{}",
                cx.me,
                msg.len(),
                short(&s.send),
                short(&s.receive),
                s.my_index,
                match &l.slots.previous {
                    Some(k) => format!(
                        ", and {:#010x} becomes previous",
                        k.session.my_index
                    ),
                    None => String::new(),
                }
            ));
            // The kernel's habit: confirm new keys at once.
            send_empty(cx, &mut l, "so the other side knows the keys work")
        }
        Err(e) => {
            cx.say(format!("{} refused letter 2 from {from}: {e}", cx.me));
            l.pending = Some(p);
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
    let mut hello = match messages::read_initiation(&cx.o.key, msg) {
        Ok(h) => h,
        Err(e) => {
            cx.say(format!("{me} refused {n} bytes from {from}: {e}"));
            return Ok(());
        }
    };
    if hello.initiator != cx.o.peer_key {
        cx.say(format!("{me} refused {n} bytes from {from}: unknown key"));
        return Ok(());
    }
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
    let mut l = live.lock().unwrap();
    if hello.timestamp <= l.newest_clock {
        let (newest, _) = messages::clock_reading(&l.newest_clock);
        cx.say(format!(
            "{me} refused letter 1 from {from}: its clock {} ({}) is not \
             newer than {} ({})",
            hexs(&hello.timestamp),
            date(theirs),
            hexs(&l.newest_clock),
            date(newest)
        ));
        return Ok(());
    }
    l.newest_clock = hello.timestamp;
    let sender = l.rng.index();
    let e = KeyPair::from_private(l.rng.key());
    let (reply, s) = messages::response(&mut hello, &e, sender)?;
    cx.sock
        .send_to(&reply, from)
        .map_err(|e| format!("send: {e}"))?;
    let now = cx.now();
    l.slots.add(Keys::new(s, now, false));
    l.peer = Some(from);
    l.timers.any_sent();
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
