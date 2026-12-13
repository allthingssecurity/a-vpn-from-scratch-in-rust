//! Chapter 12: hole punching. Two sides behind gates each learn their
//! outside address (STUN, stun.rs), tell it to a meeting point, hear the
//! other's back at the same moment, and then knock: each sends small
//! letters to the other's outside address for a few seconds. Each
//! knock going out writes a line in its own gate's register, and that
//! line is what lets the other side's knocks in.
//!
//! The meeting point is deliberately tiny: one line of text each way,
//! over UDP, and no keys. A knock is chapter 11's 28-byte STUN Binding
//! request, sent to the peer instead of to a STUN server; the peer
//! answers it the way Tanvi's server would, so each side also learns
//! that its knocks get through.
//! Learning code: not audited, never for real secrets.

use std::collections::HashMap;
use std::net::SocketAddr;

/// What a side tells the meeting point: "meet NAME OUTSIDE WANT".
pub fn meet_request(me: &str, outside: SocketAddr, want: &str) -> String {
    format!("meet {me} {outside} {want}")
}

/// The meeting point's answer: "peer NAME OUTSIDE".
pub fn meet_answer(name: &str, outside: SocketAddr) -> String {
    format!("peer {name} {outside}")
}

/// One name: letters, digits, `-` and `_`, at most 32 of them.
fn name(w: &str) -> Result<String, String> {
    let ok = !w.is_empty()
        && w.len() <= 32
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
    if ok {
        Ok(w.to_string())
    } else {
        Err(format!("'{w}' is not a name"))
    }
}

/// Read "meet NAME OUTSIDE WANT", or say what is wrong with it.
pub fn parse_request(
    text: &str,
) -> Result<(String, SocketAddr, String), String> {
    let w: Vec<&str> = text.split_whitespace().collect();
    match w[..] {
        ["meet", me, outside, want] => Ok((
            name(me)?,
            outside
                .parse()
                .map_err(|_| format!("'{outside}' is not IP:PORT"))?,
            name(want)?,
        )),
        _ => Err("not 'meet NAME IP:PORT NAME'".into()),
    }
}

/// Read "peer NAME OUTSIDE".
pub fn parse_answer(text: &str) -> Result<(String, SocketAddr), String> {
    let w: Vec<&str> = text.split_whitespace().collect();
    match w[..] {
        ["peer", who, outside] => Ok((
            name(who)?,
            outside
                .parse()
                .map_err(|_| format!("'{outside}' is not IP:PORT"))?,
        )),
        _ => Err("not 'peer NAME IP:PORT'".into()),
    }
}

/// One side, as the meeting point knows it.
#[derive(Clone, Debug)]
pub struct Arrival {
    /// The outside address the side says it has (its STUN answer).
    pub said: SocketAddr,
    /// Where its letter to the meeting point came from: answers go here.
    pub from: SocketAddr,
    pub want: String,
}

/// The meeting point's whole memory: who is waiting, for whom.
#[derive(Default)]
pub struct MeetingPoint {
    pub waiting: HashMap<String, Arrival>,
}

impl MeetingPoint {
    /// Someone arrives (or asks again). When the one they want is here
    /// and wants them too, both are told at once: the answers to send,
    /// as (to, text) pairs. Otherwise nothing yet.
    pub fn arrive(
        &mut self,
        me: &str,
        a: Arrival,
    ) -> Vec<(SocketAddr, String)> {
        let want = a.want.clone();
        self.waiting.insert(me.to_string(), a.clone());
        match self.waiting.get(&want) {
            Some(b) if b.want == me => vec![
                (a.from, meet_answer(&want, b.said)),
                (b.from, meet_answer(me, a.said)),
            ],
            _ => vec![],
        }
    }
}

/// The knocking habit: `total` knocks, one every `every` ms, then
/// `linger` ms more to hear the last answers.
#[derive(Debug, Clone, Copy)]
pub struct Knocks {
    pub total: u32,
    pub every: u64,
    pub linger: u64,
    pub sent: u32,
    next_at: u64,
}

impl Knocks {
    pub fn new(total: u32, every: u64, linger: u64, start: u64) -> Knocks {
        Knocks {
            total,
            every,
            linger,
            sent: 0,
            next_at: start,
        }
    }

    /// Is a knock due at `now`? If so, count it and plan the next one.
    pub fn due(&mut self, now: u64) -> bool {
        if self.sent >= self.total || now < self.next_at {
            return false;
        }
        self.sent += 1;
        self.next_at += self.every;
        true
    }

    /// Knocking and listening are over at `now`.
    pub fn done(&self, now: u64) -> bool {
        self.sent >= self.total
            && now >= self.next_at - self.every + self.linger
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn meeting_point_waits_then_tells_both_at_once() {
        let mut m = MeetingPoint::default();
        let ira = Arrival {
            said: sa("203.0.113.20:51820"),
            from: sa("203.0.113.20:51820"),
            want: "Raghav".into(),
        };
        assert!(m.arrive("Ira", ira).is_empty());
        let raghav = Arrival {
            said: sa("198.51.100.7:51820"),
            from: sa("198.51.100.7:51820"),
            want: "Ira".into(),
        };
        let out = m.arrive("Raghav", raghav);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].1, "peer Ira 203.0.113.20:51820");
        assert_eq!(out[1].1, "peer Raghav 198.51.100.7:51820");
        assert_eq!(out[1].0, sa("203.0.113.20:51820"));
    }

    #[test]
    fn requests_and_answers_read_back() {
        let r = meet_request("Ira", sa("203.0.113.20:51820"), "Raghav");
        assert_eq!(r, "meet Ira 203.0.113.20:51820 Raghav");
        let (me, at, want) = parse_request(&r).unwrap();
        assert_eq!((me.as_str(), want.as_str()), ("Ira", "Raghav"));
        assert_eq!(at, sa("203.0.113.20:51820"));
        let v6 = meet_answer("Ira", sa("[2001:db8:5::10]:51820"));
        assert_eq!(parse_answer(&v6).unwrap().1.port(), 51820);
        assert!(parse_request("meet Ira nowhere Raghav").is_err());
        assert!(parse_request("meet I ra 1.2.3.4:5 R").is_err());
        assert!(parse_answer("peer").is_err());
    }

    #[test]
    fn fifteen_knocks_200_ms_apart() {
        let mut k = Knocks::new(15, 200, 500, 0);
        let mut at = vec![];
        for now in (0..4000).step_by(10) {
            if k.due(now) {
                at.push(now);
            }
        }
        assert_eq!(at.len(), 15);
        assert_eq!((at[0], at[14]), (0, 2800));
        assert!(!k.done(3290) && k.done(3300));
    }
}
