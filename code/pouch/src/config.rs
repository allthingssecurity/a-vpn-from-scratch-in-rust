//! Chapter 9: the config file, in the same INI format as the official
//! WireGuard tools (wg(8) and wg-quick(8)): one [Interface] section for
//! this machine, then one [Peer] section per peer.
//!
//!   [Interface]
//!   PrivateKey = <base64>      this machine's private key
//!   ListenPort = 51820         the UDP port letters come in on
//!   FwMark = 51820             a mark on our own letters (Linux), so a
//!                              routing rule can keep them out of the tunnel
//!   Address = 10.9.0.1/24      the TUN card's address (for the system)
//!   DNS = 10.9.0.2             where name lookups should go (for the system)
//!   MTU = 1420                 the TUN card's biggest packet
//!
//!   [Peer]
//!   PublicKey = <base64>
//!   AllowedIPs = 10.9.0.0/24, 0.0.0.0/0
//!   Endpoint = 198.51.100.2:51820
//!   PersistentKeepalive = 25   chapter 12: an empty letter after 25 s
//!                              with no letter either way (off, or 1 to
//!                              65535 seconds, as wg(8) says)
//!
//! `wg` itself reads only PrivateKey, ListenPort, FwMark and the [Peer]
//! lines; Address, DNS and MTU are for whoever sets up the card (wg-quick,
//! or the chapter's netns.sh). `strip` prints the part `wg` reads. Keys
//! are matched without regard to case, as `wg` does. Endpoint must be an
//! IP address and port (no names). Other keys are refused with their line
//! number, so a mistake is never silently ignored.

use std::net::{IpAddr, SocketAddr};

use crate::keys::{base64, unbase64};
use crate::routing::Prefix;

#[derive(Debug, Default)]
pub struct Config {
    pub private_key: [u8; 32],
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub address: Vec<String>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<usize>,
    pub peers: Vec<PeerConfig>,
}

#[derive(Debug, Default)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub allowed_ips: Vec<Prefix>,
    pub endpoint: Option<SocketAddr>,
    /// Chapter 12: seconds; None or 0 is off.
    pub persistent_keepalive: Option<u16>,
    /// Chapter 15: the extra lock slot's 32 bytes (zeros: none).
    pub preshared_key: [u8; 32],
}

/// A comma-separated list, each item parsed by `f`.
fn list<T>(
    v: &str,
    f: impl Fn(&str) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    v.split(',')
        .filter(|s| !s.trim().is_empty())
        .map(f)
        .collect()
}

fn num<T: std::str::FromStr>(what: &str, v: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("{what} '{v}'"))
}

/// FwMark as `wg` writes it: decimal, or hex after 0x.
fn mark(v: &str) -> Result<u32, String> {
    match v.strip_prefix("0x") {
        Some(h) => {
            u32::from_str_radix(h, 16).map_err(|_| format!("FwMark '{v}'"))
        }
        None => num("FwMark", v),
    }
}

/// PersistentKeepalive as wg(8) reads it: "off", 0, or 1 to 65535.
fn keepalive(v: &str) -> Result<u16, String> {
    if v.eq_ignore_ascii_case("off") {
        return Ok(0);
    }
    num("PersistentKeepalive", v)
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let mut c = Config::default();
        let (mut section, mut key_seen) = ("", false);
        for (i, raw) in text.lines().enumerate() {
            let at = |e: String| format!("line {}: {e}", i + 1);
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                section = match line.to_ascii_lowercase().as_str() {
                    "[interface]" => "interface",
                    "[peer]" => {
                        c.peers.push(PeerConfig::default());
                        "peer"
                    }
                    _ => return Err(at(format!("unknown section {line}"))),
                };
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(at(format!("'{line}' is not 'Key = value'")));
            };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match (section, k.as_str()) {
                ("interface", "privatekey") => {
                    c.private_key = unbase64(v).map_err(at)?;
                    key_seen = true;
                }
                ("interface", "listenport") => {
                    c.listen_port = Some(num("ListenPort", v).map_err(at)?)
                }
                ("interface", "fwmark") => {
                    c.fwmark = Some(mark(v).map_err(at)?)
                }
                ("interface", "address") => {
                    // checked as a prefix, kept as written: 10.9.0.1/24
                    // is the card's own address on the street 10.9.0.0/24
                    c.address.extend(
                        list(v, |a| Prefix::parse(a).map(|_| a.trim().into()))
                            .map_err(at)?,
                    )
                }
                ("interface", "dns") => c.dns.extend(
                    list(v, |s| {
                        s.trim()
                            .parse::<IpAddr>()
                            .map_err(|_| format!("DNS '{s}'"))
                    })
                    .map_err(at)?,
                ),
                ("interface", "mtu") => {
                    c.mtu = Some(num("MTU", v).map_err(at)?)
                }
                ("peer", k) => {
                    let p = c.peers.last_mut().expect("in a [Peer]");
                    match k {
                        "publickey" => {
                            p.public_key = unbase64(v).map_err(at)?
                        }
                        "allowedips" => p
                            .allowed_ips
                            .extend(list(v, Prefix::parse).map_err(at)?),
                        "endpoint" => {
                            p.endpoint = Some(v.parse().map_err(|_| {
                                at(format!("Endpoint '{v}': not IP:PORT"))
                            })?)
                        }
                        "presharedkey" => {
                            p.preshared_key = unbase64(v).map_err(at)?
                        }
                        "persistentkeepalive" => {
                            p.persistent_keepalive =
                                Some(keepalive(v).map_err(at)?)
                        }
                        _ => return Err(at(format!("unknown key '{k}'"))),
                    }
                }
                ("", _) => {
                    return Err(at("a key before any [section]".into()));
                }
                (_, k) => return Err(at(format!("unknown key '{k}'"))),
            }
        }
        if !key_seen {
            return Err("no PrivateKey in [Interface]".into());
        }
        for (n, p) in c.peers.iter().enumerate() {
            if p.public_key == [0; 32] {
                return Err(format!("[Peer] number {}: no PublicKey", n + 1));
            }
        }
        Ok(c)
    }

    /// The part `wg setconf` reads, the way `wg-quick strip` prints it.
    pub fn strip(&self) -> String {
        let mut s = String::from("[Interface]\n");
        s += &format!("PrivateKey = {}\n", base64(&self.private_key));
        if let Some(p) = self.listen_port {
            s += &format!("ListenPort = {p}\n");
        }
        if let Some(m) = self.fwmark {
            s += &format!("FwMark = {m}\n");
        }
        for p in &self.peers {
            s += &format!("\n[Peer]\nPublicKey = {}\n", base64(&p.public_key));
            let ips: Vec<String> =
                p.allowed_ips.iter().map(|a| a.to_string()).collect();
            s += &format!("AllowedIPs = {}\n", ips.join(", "));
            if p.preshared_key != [0; 32] {
                s += &format!("PresharedKey = {}\n", base64(&p.preshared_key));
            }
            if let Some(e) = p.endpoint {
                s += &format!("Endpoint = {e}\n");
            }
            if let Some(k) = p.persistent_keepalive.filter(|&k| k > 0) {
                s += &format!("PersistentKeepalive = {k}\n");
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IRA: &str = "\
# Ira's laptop (TEST KEYS, never for real use)
[Interface]
PrivateKey = eJL2xpN85AKNvFtiNQNXtQ3V4BwWmFvca0+6actgqHw=
ListenPort = 51820
Address = 10.9.0.1/24
DNS = 10.9.0.2
MTU = 1420

[Peer]
publickey = 2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
AllowedIPs = 10.9.0.0/24, 0.0.0.0/0
Endpoint = 198.51.100.2:51820
";

    #[test]
    fn reads_the_official_format() {
        let c = Config::parse(IRA).unwrap();
        assert_eq!(c.listen_port, Some(51820));
        assert_eq!(c.mtu, Some(1420));
        assert_eq!(c.dns, vec!["10.9.0.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(c.address, vec!["10.9.0.1/24".to_string()]);
        assert_eq!(c.peers.len(), 1);
        let p = &c.peers[0];
        assert_eq!(p.allowed_ips.len(), 2);
        assert_eq!(p.endpoint, Some("198.51.100.2:51820".parse().unwrap()));
    }

    #[test]
    fn strip_keeps_what_wg_reads() {
        let s = Config::parse(IRA).unwrap().strip();
        assert!(s.contains("ListenPort = 51820"));
        assert!(s.contains("AllowedIPs = 10.9.0.0/24, 0.0.0.0/0"));
        assert!(!s.contains("DNS") && !s.contains("MTU"));
    }

    #[test]
    fn mistakes_name_their_line() {
        let bad = IRA.replace("MTU = 1420", "MTU = big");
        assert_eq!(Config::parse(&bad).unwrap_err(), "line 7: MTU 'big'");
        let bad = IRA.replace("DNS", "Dns2");
        assert_eq!(
            Config::parse(&bad).unwrap_err(),
            "line 6: unknown key 'dns2'"
        );
        let bad = IRA.replace("198.51.100.2:51820", "press.example:51820");
        assert!(Config::parse(&bad).unwrap_err().starts_with("line 12:"));
        assert!(Config::parse("[Peer]\nPublicKey = x").is_err());
    }

    #[test]
    fn persistent_keepalive_is_read() {
        let with = IRA.replace(
            "Endpoint = 198.51.100.2:51820",
            "PersistentKeepalive = 25",
        );
        let c = Config::parse(&with).unwrap();
        assert_eq!(c.peers[0].persistent_keepalive, Some(25));
        assert!(c.strip().contains("PersistentKeepalive = 25"));
        let off = with.replace("= 25", "= off");
        let c = Config::parse(&off).unwrap();
        assert_eq!(c.peers[0].persistent_keepalive, Some(0));
        let bad = with.replace("= 25", "= 70000");
        assert_eq!(
            Config::parse(&bad).unwrap_err(),
            "line 12: PersistentKeepalive '70000'"
        );
    }
}
