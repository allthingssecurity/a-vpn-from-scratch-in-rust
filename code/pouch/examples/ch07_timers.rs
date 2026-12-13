//! Chapter 7: the three key slots over five minutes, the timers' numbers,
//! and the clock in letter 1, worked by pouch's own code, in the chapter's
//! order (byhand.py works the same in Python).
//!     cargo run -q --release --example ch07_timers

use pouch::messages::{self, Session};
use pouch::timers::{self, Keys, Slots};

fn name(k: &Option<Keys>) -> String {
    k.as_ref().map_or("-".into(), |k| {
        char::from(b'A' + k.session.my_index as u8 - 1).to_string()
    })
}

fn keys(n: u32, born: u64, initiator: bool) -> Keys {
    let s = Session {
        send: [n as u8; 32],
        receive: [n as u8; 32],
        my_index: n,
        their_index: n,
    };
    Keys::new(s, born, initiator)
}

fn show(t: u64, who: &str, what: &str, s: &Slots) {
    println!(
        "§7.3 {:>7.3} s {who:<6} {what:<38} previous {}, current {}, next {}",
        t as f64 / 1000.0,
        name(&s.previous),
        name(&s.current),
        name(&s.next)
    );
}

fn main() {
    use timers::*;
    // Three handshakes, 120 s apart; letter 2 takes 1 ms to arrive.
    let c = Clocks::real();
    let (mut ira, mut raghav) = (Slots::default(), Slots::default());
    for (n, t) in [(1u32, 0u64), (2, 120_000), (3, 240_000)] {
        if n == 3 {
            // Reject-After-Time: A is 180 s old; both sides forget it.
            raghav.wipe(180_000, &c);
            show(180_000, "Raghav", "wipes A, 180 s old", &raghav);
            ira.wipe(180_001, &c);
            show(180_001, "Ira", "wipes A, 180 s old", &ira);
        }
        raghav.add(keys(n, t, false));
        show(t, "Raghav", "writes letter 2", &raghav);
        ira.add(keys(n, t + 1, true));
        show(t + 1, "Ira", "reads letter 2", &ira);
        raghav.confirm();
        show(
            t + 2,
            "Raghav",
            "opens Ira's first letter under them",
            &raghav,
        );
    }

    println!("§7.4 Rekey-After-Messages 2^60 = {REKEY_AFTER_MESSAGES}");
    println!(
        "§7.4 Reject-After-Messages 2^64 - 2^13 - 1 = {REJECT_AFTER_MESSAGES}"
    );

    println!(
        "§7.8 the late rekey: {REJECT_AFTER_TIME} - {KEEPALIVE_TIMEOUT} - \
         {REKEY_TIMEOUT} = {} s",
        REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
    );
    println!(
        "§7.9 Rekey-After-Time {REKEY_AFTER_TIME} s, Reject-After-Time \
         {REJECT_AFTER_TIME} s, Rekey-Attempt-Time {REKEY_ATTEMPT_TIME} s, \
         Rekey-Timeout {REKEY_TIMEOUT} s, Keepalive-Timeout \
         {KEEPALIVE_TIMEOUT} s"
    );

    // The clock in letter 1 at pouch's fixed start, and the far one.
    for (secs, nanos) in [(1_797_120_000u64, 0u32), (4_102_444_800, 0)] {
        let t = messages::timestamp(secs, nanos);
        let h: String = t.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "§7.10 {secs} s since 1970 + 2^62 + 10 = {:#018x}; letter 1 \
             carries {h}",
            secs + (1 << 62) + 10
        );
    }
    // Try 2 in the drop run went out 5.034 s after the start.
    let t = messages::timestamp(1_797_120_005, 34_000_000);
    let (_, n) = messages::clock_reading(&t);
    println!(
        "§7.10 0.034 s = 34000000 ns with the low 24 bits cleared: {n} \
         ({n:#010x}), {} steps of 16.8 ms",
        n >> 24
    );
}
