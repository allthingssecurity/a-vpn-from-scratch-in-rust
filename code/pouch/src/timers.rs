//! Chapter 7: keys that change every two minutes. The whitepaper's timers
//! (section 6) as habits with numbers: a fresh handshake after 120 s, no
//! key used after 180 s, an empty letter after 10 s of saying nothing
//! back, a lost letter 1 sent again after 5 s plus a little jitter, and
//! giving up after 90 s. And the three key slots (previous, current,
//! next) that let old letters in flight still open while new keys take
//! over (6.3).
//!
//! Everything here is plain bookkeeping on a clock in milliseconds that
//! the caller passes in, so the tests can run three minutes in a moment.
//!
//! Learning code: not audited, never for real secrets.

use crate::messages::Session;
use crate::replay::Replay;
use crate::transport::COUNTER_LIMIT;

// The whitepaper's table (6.1); the same in wireguard-go's
// device/constants.go and the kernel's messages.h.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// 2^64 - 2^13 - 1 (the paper and wireguard-go; the kernel's is a little
/// different, chapter 6).
pub const REJECT_AFTER_MESSAGES: u64 = COUNTER_LIMIT;
pub const REKEY_AFTER_TIME: u64 = 120; // seconds
pub const REJECT_AFTER_TIME: u64 = 180;
pub const REKEY_ATTEMPT_TIME: u64 = 90;
pub const REKEY_TIMEOUT: u64 = 5;
pub const KEEPALIVE_TIMEOUT: u64 = 10;
/// The paper asks for jitter without a number: wireguard-go's
/// RekeyTimeoutJitterMaxMs (the kernel's HZ / 3).
pub const JITTER_MAX_MS: u64 = 334;
/// Letters 1 sent before giving up: 90 / 5 = 18.
pub const MAX_TRIES: u32 = (REKEY_ATTEMPT_TIME / REKEY_TIMEOUT) as u32;

/// The timers in milliseconds: the real ones, or all divided by N to
/// shorten a demonstration (`--timers-divided-by N`, never the default).
#[derive(Clone, Copy, Debug)]
pub struct Clocks {
    pub rekey_after: u64,
    pub reject_after: u64,
    pub rekey_timeout: u64,
    pub keepalive: u64,
    pub jitter_max: u64,
}

impl Clocks {
    pub fn divided_by(n: u64) -> Clocks {
        let ms = |s: u64| s * 1000 / n.max(1);
        Clocks {
            rekey_after: ms(REKEY_AFTER_TIME),
            reject_after: ms(REJECT_AFTER_TIME),
            rekey_timeout: ms(REKEY_TIMEOUT),
            keepalive: ms(KEEPALIVE_TIMEOUT),
            jitter_max: JITTER_MAX_MS / n.max(1),
        }
    }

    pub fn real() -> Clocks {
        Clocks::divided_by(1)
    }
}

/// One pair of transport keys, with its birth time and its own counters.
pub struct Keys {
    pub session: Session,
    pub born: u64,
    /// Did this side write letter 1 for these keys?
    pub initiator: bool,
    /// The next counter to send.
    pub sent: u64,
    pub window: Box<Replay>,
}

impl Keys {
    pub fn new(session: Session, born: u64, initiator: bool) -> Keys {
        Keys {
            session,
            born,
            initiator,
            sent: 0,
            window: Box::new(Replay::new()),
        }
    }

    pub fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.born)
    }

    /// Reject-After-Time and Reject-After-Messages: past either, these
    /// keys seal and open nothing.
    pub fn usable(&self, now: u64, c: &Clocks) -> bool {
        self.age(now) < c.reject_after && self.sent < REJECT_AFTER_MESSAGES
    }

    /// After sending: the side that wrote letter 1 starts a new handshake
    /// once the keys are 120 s old (or have sealed 2^60 letters).
    pub fn rekey_after_send(&self, now: u64, c: &Clocks) -> bool {
        self.initiator
            && (self.age(now) >= c.rekey_after
                || self.sent >= REKEY_AFTER_MESSAGES)
    }

    /// After receiving: the same side, if the keys are 180 - 10 - 5 =
    /// 165 s old, so new keys exist before these stop working.
    pub fn rekey_after_receive(&self, now: u64, c: &Clocks) -> bool {
        self.initiator
            && self.age(now) >= c.reject_after - c.keepalive - c.rekey_timeout
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Slot {
    Previous,
    Current,
    Next,
    /// Raghav's quick fix only: a key that should have been forgotten.
    Kept,
}

/// The three slots (whitepaper 6.3), moved the way the kernel's
/// noise.c moves them.
#[derive(Default)]
pub struct Slots {
    pub previous: Option<Keys>,
    pub current: Option<Keys>,
    pub next: Option<Keys>,
    /// Raghav's quick fix: never forget a key (--quick-fix-keep-keys).
    pub keep_all: bool,
    pub kept: Vec<Keys>,
}

impl Slots {
    fn retire(&mut self, k: Option<Keys>) {
        if let Some(k) = k
            && self.keep_all
        {
            self.kept.push(k);
        }
    }

    /// New keys from a finished handshake. Letter 2's reader uses them at
    /// once; letter 2's writer parks them in `next` until a letter from
    /// the other side opens under them (5.4.6: the responder may not send
    /// first).
    pub fn add(&mut self, k: Keys) {
        if k.initiator {
            let old = match self.next.take() {
                Some(n) => {
                    let c = self.current.take();
                    self.retire(c);
                    Some(n)
                }
                None => self.current.take(),
            };
            let p = std::mem::replace(&mut self.previous, old);
            self.retire(p);
            self.current = Some(k);
        } else {
            let n = self.next.replace(k);
            self.retire(n);
            let p = self.previous.take();
            self.retire(p);
        }
    }

    /// A letter opened under `next`: the other side has the keys, so
    /// they become current, and current becomes previous.
    pub fn confirm(&mut self) {
        if let Some(n) = self.next.take() {
            let p = std::mem::replace(&mut self.previous, self.current.take());
            self.retire(p);
            self.current = Some(n);
        }
    }

    /// The keys a letter's receiver index points at, and their slot.
    pub fn find(&mut self, index: u32) -> Option<(Slot, &mut Keys)> {
        let mine = |k: &Option<Keys>| {
            k.as_ref().is_some_and(|k| k.session.my_index == index)
        };
        if mine(&self.current) {
            return self.current.as_mut().map(|k| (Slot::Current, k));
        }
        if mine(&self.previous) {
            return self.previous.as_mut().map(|k| (Slot::Previous, k));
        }
        if mine(&self.next) {
            return self.next.as_mut().map(|k| (Slot::Next, k));
        }
        let k = self.kept.iter_mut().find(|k| k.session.my_index == index)?;
        Some((Slot::Kept, k))
    }

    /// Forget every pair older than Reject-After-Time: it may no longer
    /// seal or open anything. The slot and index of each, for the log.
    pub fn wipe(&mut self, now: u64, c: &Clocks) -> Vec<(Slot, u32)> {
        let mut gone = vec![];
        if self.keep_all {
            return gone;
        }
        for (slot, k) in [
            (Slot::Previous, &mut self.previous),
            (Slot::Current, &mut self.current),
            (Slot::Next, &mut self.next),
        ] {
            if k.as_ref().is_some_and(|k| k.age(now) >= c.reject_after) {
                gone.push((slot, k.take().expect("some").session.my_index));
            }
        }
        gone
    }

    /// Every pair of keys still in memory.
    pub fn held(&self) -> Vec<&Keys> {
        let slots = [&self.previous, &self.current, &self.next];
        let mut v: Vec<&Keys> = slots.into_iter().flatten().collect();
        v.extend(self.kept.iter());
        v
    }
}

/// What a timer asks for when it runs out.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Action {
    /// No letter 2 within 5 s (+ jitter): send letter 1 again.
    Retry,
    /// 18 letters 1 and no answer: stop until there is a packet to send.
    GiveUp,
    /// Letters came in and we sent nothing back for 10 s: an empty
    /// letter. `again` if more came in meanwhile.
    Keepalive { again: bool },
    /// We sent letters and heard nothing at all for 10 + 5 s (+ jitter):
    /// the keys may be lost on the other side, so a new handshake.
    NewHandshake,
    /// Chapter 12: no sealed letter either way for PersistentKeepalive
    /// seconds: an empty letter, so the gates keep their register lines.
    Persistent,
}

/// The per-peer habits, each a deadline in milliseconds or nothing.
#[derive(Default, Debug)]
pub struct Timers {
    retry_at: Option<u64>,
    /// Letters 1 sent in this attempt.
    pub tries: u32,
    keepalive_at: Option<u64>,
    another_keepalive: bool,
    new_handshake_at: Option<u64>,
    last_hello: Option<u64>,
    /// Sent the 165 s handshake for the current keys already.
    pub lastminute: bool,
    /// Chapter 12: PersistentKeepalive in ms (0: off), and when it is due.
    pub persistent: u64,
    persistent_at: Option<u64>,
}

impl Timers {
    /// A handshake is under way: a letter 1 waits for its letter 2.
    pub fn trying(&self) -> bool {
        self.retry_at.is_some()
    }

    /// 6.1: "Under no circumstances" a letter 1 more often than every
    /// Rekey-Timeout, except as the timer's own retry.
    pub fn may_send_hello(&self, now: u64, c: &Clocks) -> bool {
        self.last_hello.is_none_or(|t| now >= t + c.rekey_timeout)
    }

    pub fn hello_sent(&mut self, now: u64, jitter: u64, c: &Clocks) {
        self.tries += 1;
        self.last_hello = Some(now);
        self.retry_at = Some(now + c.rekey_timeout + jitter);
    }

    /// The deadline of the retry timer, for the log.
    pub fn retry_at(&self) -> Option<u64> {
        self.retry_at
    }

    pub fn handshake_done(&mut self) {
        self.retry_at = None;
        self.tries = 0;
        self.lastminute = false;
    }

    pub fn data_sent(&mut self, now: u64, jitter: u64, c: &Clocks) {
        if self.new_handshake_at.is_none() {
            self.new_handshake_at =
                Some(now + c.keepalive + c.rekey_timeout + jitter);
        }
    }

    pub fn data_received(&mut self, now: u64, c: &Clocks) {
        if self.keepalive_at.is_none() {
            self.keepalive_at = Some(now + c.keepalive);
        } else {
            self.another_keepalive = true;
        }
    }

    /// Any sealed letter sent (data, empty or a handshake): no need for
    /// an empty one.
    pub fn any_sent(&mut self) {
        self.keepalive_at = None;
    }

    /// Any sealed letter received: the other side is there.
    pub fn any_received(&mut self) {
        self.new_handshake_at = None;
    }

    /// Chapter 12: any sealed letter, sent or received (a handshake
    /// letter, data or an empty one) starts the persistent keepalive's
    /// count again (the kernel's timers.c,
    /// wg_timers_any_authenticated_packet_traversal).
    pub fn traversal(&mut self, now: u64) {
        if self.persistent > 0 {
            self.persistent_at = Some(now + self.persistent);
        }
    }

    /// The first timer that has run out at `now`, if any.
    pub fn due(&mut self, now: u64) -> Option<Action> {
        let out = |t: Option<u64>| t.is_some_and(|t| now >= t);
        if out(self.retry_at) {
            self.retry_at = None;
            if self.tries >= MAX_TRIES {
                self.tries = 0;
                return Some(Action::GiveUp);
            }
            return Some(Action::Retry);
        }
        if out(self.persistent_at) {
            self.persistent_at = None;
            return Some(Action::Persistent);
        }
        if out(self.keepalive_at) {
            self.keepalive_at = None;
            let again = std::mem::take(&mut self.another_keepalive);
            return Some(Action::Keepalive { again });
        }
        if out(self.new_handshake_at) {
            self.new_handshake_at = None;
            return Some(Action::NewHandshake);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(index: u32, born: u64, initiator: bool) -> Keys {
        let s = Session {
            send: [index as u8; 32],
            receive: [index as u8; 32],
            my_index: index,
            their_index: index + 100,
        };
        Keys::new(s, born, initiator)
    }

    fn idx(k: &Option<Keys>) -> Option<u32> {
        k.as_ref().map(|k| k.session.my_index)
    }

    #[test]
    fn the_numbers() {
        // whitepaper 6.1, and the sums the chapter works by hand
        assert_eq!(REJECT_AFTER_MESSAGES, u64::MAX - 8192);
        assert_eq!(REKEY_AFTER_MESSAGES, 1_152_921_504_606_846_976);
        assert_eq!(MAX_TRIES, 18);
        let c = Clocks::real();
        assert_eq!(c.reject_after - c.keepalive - c.rekey_timeout, 165_000);
        let fast = Clocks::divided_by(10);
        assert_eq!((fast.rekey_after, fast.jitter_max), (12_000, 33));
    }

    #[test]
    fn initiator_slots() {
        let mut s = Slots::default();
        s.add(keys(1, 0, true));
        s.add(keys(2, 120_000, true));
        assert_eq!((idx(&s.previous), idx(&s.current)), (Some(1), Some(2)));
        s.add(keys(3, 240_000, true));
        // key 1 is gone: two handshakes later, nothing holds it
        assert_eq!((idx(&s.previous), idx(&s.current)), (Some(2), Some(3)));
        assert!(s.find(1).is_none());
    }

    #[test]
    fn responder_waits_in_next() {
        let mut s = Slots::default();
        s.add(keys(1, 0, false));
        assert_eq!((idx(&s.current), idx(&s.next)), (None, Some(1)));
        s.confirm();
        assert_eq!((idx(&s.current), idx(&s.next)), (Some(1), None));
        s.add(keys(2, 120_000, false));
        // current still seals; letters under 2 may already arrive
        assert_eq!((idx(&s.current), idx(&s.next)), (Some(1), Some(2)));
        assert_eq!(s.find(2).map(|(slot, _)| slot), Some(Slot::Next));
        s.confirm();
        assert_eq!((idx(&s.previous), idx(&s.current)), (Some(1), Some(2)));
    }

    #[test]
    fn old_keys_are_wiped_at_180_s() {
        let c = Clocks::real();
        let mut s = Slots::default();
        s.add(keys(1, 0, true));
        s.add(keys(2, 120_000, true));
        assert!(s.wipe(179_999, &c).is_empty());
        assert_eq!(s.wipe(180_000, &c), vec![(Slot::Previous, 1)]);
        assert_eq!(s.held().len(), 1);
        // the quick fix keeps everything
        let mut q = Slots {
            keep_all: true,
            ..Slots::default()
        };
        for (i, born) in [(1, 0), (2, 120_000), (3, 240_000)] {
            q.add(keys(i, born, true));
        }
        assert!(q.wipe(600_000, &c).is_empty());
        assert_eq!(q.held().len(), 3);
        assert_eq!(q.find(1).map(|(slot, _)| slot), Some(Slot::Kept));
    }

    #[test]
    fn rekey_rules() {
        let c = Clocks::real();
        let k = keys(1, 0, true);
        assert!(!k.rekey_after_send(119_999, &c));
        assert!(k.rekey_after_send(120_000, &c));
        assert!(!k.rekey_after_receive(164_999, &c));
        assert!(k.rekey_after_receive(165_000, &c));
        assert!(k.usable(179_999, &c) && !k.usable(180_000, &c));
        // the responder's keys never start a rekey by age
        assert!(!keys(2, 0, false).rekey_after_send(170_000, &c));
    }

    #[test]
    fn retries_then_give_up() {
        let c = Clocks::real();
        let mut t = Timers::default();
        let mut now = 0;
        t.hello_sent(now, 100, &c);
        let mut letters = 1;
        loop {
            now = t.retry_at().unwrap();
            match t.due(now) {
                Some(Action::Retry) => {
                    t.hello_sent(now, 100, &c);
                    letters += 1;
                }
                Some(Action::GiveUp) => break,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(letters, 18);
        assert_eq!(now, 18 * 5_100); // 91.8 s with 100 ms of jitter each
        assert!(!t.trying());
    }

    #[test]
    fn persistent_keepalive_after_25_s_either_way() {
        let mut t = Timers {
            persistent: 25_000,
            ..Timers::default()
        };
        t.traversal(1_000); // a letter out at 1 s
        t.traversal(9_000); // one in at 9 s: count again
        assert_eq!(t.due(33_999), None);
        assert_eq!(t.due(34_000), Some(Action::Persistent));
        let mut off = Timers::default();
        off.traversal(0);
        assert_eq!(off.due(100_000), None);
    }

    #[test]
    fn keepalive_after_10_s_of_silence() {
        let c = Clocks::real();
        let mut t = Timers::default();
        t.data_received(1_000, &c);
        assert_eq!(t.due(10_999), None);
        assert_eq!(t.due(11_000), Some(Action::Keepalive { again: false }));
        // a reply sent in time cancels it
        t.data_received(20_000, &c);
        t.any_sent();
        assert_eq!(t.due(40_000), None);
        // sent data and heard nothing for 15 s: a new handshake
        t.data_sent(50_000, 0, &c);
        assert_eq!(t.due(64_999), None);
        assert_eq!(t.due(65_000), Some(Action::NewHandshake));
    }
}
