//! Chapter 6: the replay window. Every counter that opens is written in a
//! ring of bits, one bit per counter, so a copy of a letter already
//! accepted is refused, and a letter that arrives a little late is still
//! taken. The ring is RFC 6479's (X. Zhang, T. Tsou, 2012): blocks of bits
//! that are cleared whole as the top counter moves on, instead of shifting
//! every bit. One block is always being reused, so a ring of 128 blocks of
//! 64 bits keeps 127 x 64 = 8,128 counters, not 8,192 (wireguard-go's
//! replay/replay.go; the kernel's COUNTER_WINDOW_SIZE on 64-bit).
//!
//! The whitepaper (5.4.6): the window is checked "only after having
//! verified the authentication tag", so a forged counter never moves it.
//!
//! Learning code: not audited, never for real secrets.

use crate::transport::COUNTER_LIMIT;

/// What the window says about one counter.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Verdict {
    /// Higher than any before: accepted, and the top moves up.
    New,
    /// Below the top, inside the window, not seen before: accepted.
    Late,
    /// Seen before: refused.
    Copy,
    /// So far below the top that the window no longer covers it: refused.
    TooOld,
    /// At or past the limit on letters under one key: refused.
    OverLimit,
}

impl Verdict {
    pub fn accepted(self) -> bool {
        matches!(self, Verdict::New | Verdict::Late)
    }
}

/// A ring of BLOCKS blocks of BITS bits (BITS at most 64).
pub struct Window<const BLOCKS: usize, const BITS: u64> {
    ring: [u64; BLOCKS],
    top: u64,
}

/// The protocol's window: 128 blocks of 64 bits, 8,128 counters.
pub type Replay = Window<128, 64>;

impl<const BLOCKS: usize, const BITS: u64> Default for Window<BLOCKS, BITS> {
    fn default() -> Self {
        Window {
            ring: [0; BLOCKS],
            top: 0,
        }
    }
}

impl<const BLOCKS: usize, const BITS: u64> Window<BLOCKS, BITS> {
    /// RFC 6479: one block is redundant, the rest is the window.
    pub const SIZE: u64 = (BLOCKS as u64 - 1) * BITS;

    pub fn new() -> Self {
        Self::default()
    }

    /// The highest counter accepted so far.
    pub fn top(&self) -> u64 {
        self.top
    }

    /// The ring's bits, block by block, lowest counter first in each.
    pub fn blocks(&self) -> &[u64; BLOCKS] {
        &self.ring
    }

    /// Judge one counter whose letter has already opened, and note it.
    pub fn check(&mut self, counter: u64) -> Verdict {
        if counter >= COUNTER_LIMIT {
            return Verdict::OverLimit;
        }
        let block = counter / BITS;
        let new = counter > self.top;
        if new {
            // Clear every block the top moves into (at most the whole
            // ring): they still hold bits from counters a ring ago.
            let current = self.top / BITS;
            let steps = (block - current).min(BLOCKS as u64);
            for b in current + 1..=current + steps {
                self.ring[(b % BLOCKS as u64) as usize] = 0;
            }
            self.top = counter;
        } else if self.top - counter > Self::SIZE {
            return Verdict::TooOld;
        }
        let i = (block % BLOCKS as u64) as usize;
        let bit = 1u64 << (counter % BITS);
        if self.ring[i] & bit != 0 {
            return Verdict::Copy;
        }
        self.ring[i] |= bit;
        // counter == top only for the very first counter, 0
        if new || counter == self.top {
            Verdict::New
        } else {
            Verdict::Late
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Verdict::*;

    #[test]
    fn sizes() {
        assert_eq!(Replay::SIZE, 8128);
        assert_eq!(Window::<3, 4>::SIZE, 8);
        assert_eq!(std::mem::size_of::<Replay>(), 128 * 8 + 8);
    }

    /// The chapter's tiny ring: 3 blocks of 4 bits, a window of 8.
    #[test]
    fn tiny_ring() {
        let mut w = Window::<3, 4>::new();
        let got: Vec<Verdict> = [0, 1, 2, 4, 3, 3, 9, 5, 1, 12, 6, 1]
            .iter()
            .map(|&c| w.check(c))
            .collect();
        assert_eq!(
            got,
            [
                New, New, New, New, Late, Copy, New, Late, Copy, New, Late,
                TooOld
            ]
        );
    }

    /// The kernel's own self-test of its window, case for case
    /// (drivers/net/wireguard/selftest/counter.c at v7.3), with pouch's
    /// limit (the whitepaper's) in place of the kernel's.
    #[test]
    fn kernel_selftest_cases() {
        let lim = Replay::SIZE + 1; // the kernel's T_LIM
        let rej = COUNTER_LIMIT;
        let mut w = Replay::new();
        let mut t = |c: u64, ok: bool| assert_eq!(w.check(c).accepted(), ok);
        let cases = [
            (0, true),
            (1, true),
            (1, false),
            (9, true),
            (8, true),
            (7, true),
            (7, false),
            (lim, true),
            (lim - 1, true),
            (lim - 1, false),
            (lim - 2, true),
            (2, true),
            (2, false),
            (lim + 16, true),
            (3, false),
            (lim + 16, false),
            (lim * 4, true),
            (lim * 4 - (lim - 1), true),
            (10, false),
            (lim * 4 - lim, false),
            (lim * 4 - (lim + 1), false),
            (lim * 4 - (lim - 2), true),
            (lim * 4 + 1 - lim, false),
            (0, false),
            (rej, false),
            (rej - 1, true),
            (rej, false),
            (rej - 1, false),
            (rej - 2, true),
            (rej + 1, false),
            (rej + 2, false),
            (rej - 2, false),
            (rej - 3, true),
            (0, false),
        ];
        for (c, ok) in cases {
            t(c, ok);
        }
    }

    /// The same file's loops: a full window forwards, then backwards.
    #[test]
    fn kernel_selftest_loops() {
        let size = Replay::SIZE;
        let mut w = Replay::new();
        for c in 1..=size {
            assert!(w.check(c).accepted());
        }
        assert!(w.check(0).accepted());
        assert!(!w.check(0).accepted());
        let mut w = Replay::new();
        for c in 2..=size + 1 {
            assert!(w.check(c).accepted());
        }
        assert!(w.check(1).accepted());
        assert!(!w.check(0).accepted());
        let mut w = Replay::new();
        for c in (0..=size).rev() {
            assert!(w.check(c).accepted());
        }
        let mut w = Replay::new();
        for c in (1..=size + 1).rev() {
            assert!(w.check(c).accepted());
        }
        assert!(!w.check(0).accepted());
    }

    /// Every counter from 1 to 2,000 in one direction, then backwards.
    #[test]
    fn forwards_and_backwards() {
        let mut w = Replay::new();
        for c in 1..=2000 {
            assert_eq!(w.check(c), New);
        }
        assert_eq!(w.check(0), Late);
        let mut w = Replay::new();
        for c in (1..=8128 + 1).rev() {
            assert!(w.check(c).accepted(), "{c}");
        }
        assert_eq!(w.check(0), TooOld);
    }
}
