//! Chapter 11: `pouch stun-server` and `pouch stun`, the two ends of
//! STUN's one question (stun.rs), over plain UDP.
//!
//!   pouch stun-server --on IP:PORT [--on IP:PORT] [--count N] [--as NAME]
//!            answer Binding requests on one or more addresses, each
//!            with the address and port the request arrived from
//!   pouch stun --server IP:PORT [--server IP:PORT] --on IP:PORT
//!              [--as NAME] [--hex]
//!            ask each server from the same socket, print what each one
//!            saw, and, with two servers, compare the two answers

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use pouch::keys::Random;
use pouch::stun;

/// The words after the command: `--on` may come more than once.
fn values<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].as_str())
        .collect()
}

fn one<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    values(args, name).first().copied()
}

fn addr(s: &str) -> Result<SocketAddr, String> {
    s.parse().map_err(|_| format!("'{s}' is not IP:PORT"))
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A message as RFC 5769 prints its samples: four bytes to a line.
pub fn rows(m: &[u8]) -> String {
    m.chunks(4)
        .map(|c| {
            let b: Vec<String> = c.iter().map(|x| format!("{x:02x}")).collect();
            format!("    {}", b.join(" "))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `pouch stun-server`: one thread per address; runs until stopped, or
/// until it has answered N requests on each address.
pub fn server(args: &[String]) -> Result<(), String> {
    let ons = values(args, "--on");
    if ons.is_empty() {
        return Err("--on IP:PORT is needed".into());
    }
    let count: u64 = match one(args, "--count") {
        Some(v) => v.parse().map_err(|_| format!("--count: '{v}'"))?,
        None => 0,
    };
    let name = one(args, "--as").unwrap_or("STUN server").to_string();
    let mut threads = vec![];
    for on in ons {
        let on = addr(on)?;
        let sock =
            UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
        println!("{name}: answering on {on}");
        let name = name.clone();
        threads.push(std::thread::spawn(move || answer(sock, &name, count)));
    }
    for t in threads {
        t.join().map_err(|_| "a server thread stopped")??;
    }
    Ok(())
}

fn answer(sock: UdpSocket, name: &str, count: u64) -> Result<(), String> {
    let me = sock.local_addr().map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1500];
    let mut done = 0;
    while count == 0 || done < count {
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let msg = match stun::parse(&buf[..n]) {
            Ok(m) if m.kind == stun::BINDING_REQUEST => m,
            Ok(m) => {
                println!(
                    "{name} {me}: ignored type {:#06x} from {from}",
                    m.kind
                );
                continue;
            }
            Err(e) => {
                if let Some(id) = stun::classic_request(&buf[..n]) {
                    let reply = stun::classic_response(&id, from);
                    sock.send_to(&reply, from).map_err(|e| e.to_string())?;
                    println!(
                        "{name} {me}: an older client's request ({n} \
                         bytes, no magic cookie) from {from}; answered {} \
                         bytes with MAPPED-ADDRESS: you are {from}",
                        reply.len()
                    );
                    done += 1;
                    continue;
                }
                println!("{name} {me}: refused {n} bytes from {from}: {e}");
                continue;
            }
        };
        if msg.fingerprint == Some(false) {
            println!("{name} {me}: {n} bytes from {from}: bad FINGERPRINT");
            continue;
        }
        // the whole answer: where this request's envelope came from
        let reply = stun::response(&msg.id, from);
        sock.send_to(&reply, from).map_err(|e| e.to_string())?;
        println!(
            "{name} {me}: a Binding request ({n} bytes) from {from}; \
             answered {} bytes: you are {from}",
            reply.len()
        );
        done += 1;
    }
    Ok(())
}

/// `pouch stun`: ask each server in turn from one socket.
pub fn client(args: &[String]) -> Result<(), String> {
    let servers: Vec<SocketAddr> = values(args, "--server")
        .into_iter()
        .map(addr)
        .collect::<Result<_, _>>()?;
    if servers.is_empty() {
        return Err("--server IP:PORT is needed".into());
    }
    let on = addr(one(args, "--on").ok_or("--on IP:PORT is needed")?)?;
    let name = one(args, "--as").unwrap_or("pouch");
    let hex = args.iter().any(|a| a == "--hex");
    let sock = UdpSocket::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    // book runs: a seeded ID, different for each asking address
    let offset = match on.ip() {
        std::net::IpAddr::V4(a) => u32::from(a) as u64,
        std::net::IpAddr::V6(a) => u128::from(a) as u64,
    };
    let mut rng = Random::from_env(offset)?;
    let mut seen = vec![];
    for server in &servers {
        let mut id = [0u8; 12];
        rng.fill(&mut id);
        let q = stun::request(&id);
        sock.send_to(&q, server).map_err(|e| format!("send: {e}"))?;
        println!(
            "{name}: sent {} bytes from {on} to {server}: a Binding \
             request, transaction ID {}",
            q.len(),
            hexs(&id)
        );
        if hex {
            println!("{}", rows(&q));
        }
        let mut buf = [0u8; 1500];
        let (n, from) = loop {
            let (n, from) = sock
                .recv_from(&mut buf)
                .map_err(|_| format!("no answer from {server} in 2 s"))?;
            match stun::parse(&buf[..n]) {
                Ok(m) if from == *server && m.id == id => break (n, from),
                _ => println!("{name}: ignored {n} bytes from {from}"),
            }
        };
        let msg = stun::parse(&buf[..n])?;
        let outside = stun::mapped(&msg)?;
        println!(
            "{name} got: {n} bytes from {from}: a Binding answer, the same \
             transaction ID, FINGERPRINT fits"
        );
        if hex {
            println!("{}", rows(&buf[..n]));
        }
        println!("{name}: my outside address, as {from} saw it: {outside}");
        seen.push(outside);
    }
    if let [a, b] = seen[..] {
        let verdict = if a == b {
            "the same outside address and port for both: one register \
             line for every destination (endpoint-independent mapping)"
        } else {
            "a different outside port for each server: a new register \
             line for every destination (endpoint-dependent mapping)"
        };
        println!("{name}: inside {on}; {verdict}");
    }
    Ok(())
}
