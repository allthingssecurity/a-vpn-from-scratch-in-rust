//! Chapter 14: Tanvi's coordination server (`pouch coord-server`), and
//! the commands a device uses with it: `join` (an invitation),
//! `invite`, `members` and `approve` (the admin's), `conf --wg` (a
//! config for the kernel's WireGuard, built from the register), and the
//! talk that `pouch up --coord` keeps open. Plain std::net TCP, one
//! thread per connection, chapter 13's frames; the register, the rules,
//! the approval tags and the sealed talk are in coord.rs.
//!
//!   pouch coord-server --on IP:PORT --key FILE --rules FILE
//!         --admin-invite NAME,OWNER,ADDR [--stun IP:PORT]...
//!         [--relay IP:PORT --relay-key B64] [--save FILE] [--as NAME]
//!         [--bad-add NAME,OWNER,ADDR,B64]   Manav's test: a coordinator
//!                                           that adds a member itself
//!   pouch join CODE --key FILE --save FILE [--kind kernel]
//!   pouch invite NAME OWNER --coord FILE --key FILE
//!   pouch members --coord FILE --key FILE
//!   pouch approve NAME --coord FILE --key FILE [--expect KEY-START]
//!   pouch conf --wg --coord FILE --key FILE --port N [--endpoint A]...
//!
//! The talk, device (D) and server (T), on chapter 13's frames:
//!   D: HELLO    my public key (32), 32 fresh random bytes
//!   T: FRESH    32 fresh random bytes
//!   then both:  SEALED, a request or an answer in text, sealed under
//!               coord::talk_keys (one key per direction)
//! Learning code: not audited, never for real secrets.

use std::collections::HashMap;
use std::io::Write;
use std::net::{
    IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream,
    UdpSocket,
};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use pouch::coord::{
    self, Candidates, Invitation, Member, Ports, Rules, Sealer, View,
};
use pouch::keys::{Random, base64, unbase64};
use pouch::noise::KeyPair;
use pouch::relay::{frame, read_frame};

use crate::handshake_cmd::read_key;
use crate::relay_cmd::short_key;

pub const HELLO: u8 = 1;
pub const FRESH: u8 = 2;
pub const SEALED: u8 = 3;

fn stamp(start: Instant, line: &str) {
    let t = start.elapsed().as_secs_f64();
    println!("{t:8.3} s  {line}");
}

/// The talk with the coordination server, from a device's side.
pub struct Talk {
    conn: TcpStream,
    send: Sealer,
    recv: Sealer,
}

impl Talk {
    /// Connect, swap fresh bytes, and make the two keys. The first
    /// answer that opens proves the server holds `coord_key`'s private
    /// half: nobody else can seal under these keys.
    pub fn open(
        at: SocketAddr,
        coord_key: &[u8; 32],
        me: &KeyPair,
        rng: &mut Random,
    ) -> Result<Talk, String> {
        let mut c = TcpStream::connect_timeout(&at, Duration::from_secs(5))
            .map_err(|e| format!("coordination server {at}: {e}"))?;
        c.set_nodelay(true).map_err(|e| e.to_string())?;
        // a pull waits at most 2 s at the server; after a move the old
        // connection may never answer, so give up after 4
        c.set_read_timeout(Some(Duration::from_secs(4)))
            .map_err(|e| e.to_string())?;
        let mut mine = [0u8; 32];
        rng.fill(&mut mine);
        write(&c, &frame(HELLO, &[&me.public, &mine]))?;
        let (k, theirs) = read_frame(&mut c).map_err(|e| e.to_string())?;
        let theirs: [u8; 32] = match (k, theirs.try_into()) {
            (FRESH, Ok(t)) => t,
            _ => return Err("the server's first frame is not FRESH".into()),
        };
        let (up, down) =
            coord::talk_keys(&me.private, coord_key, &mine, &theirs)?;
        Ok(Talk {
            conn: c,
            send: Sealer::new(up),
            recv: Sealer::new(down),
        })
    }

    /// One request, one answer.
    pub fn ask(&mut self, req: &str) -> Result<String, String> {
        let sealed = self.send.seal(req.as_bytes());
        write(&self.conn, &frame(SEALED, &[&sealed]))?;
        let (k, body) = read_frame(&mut self.conn)
            .map_err(|e| format!("waiting for the server's answer: {e}"))?;
        if k != SEALED {
            return Err(format!("a frame of type {k} where SEALED belongs"));
        }
        let text = self.recv.open(&body).map_err(|_| {
            "the server's answer does not open: it does not hold the key \
             the invitation names"
                .to_string()
        })?;
        let text = String::from_utf8(text).map_err(|e| e.to_string())?;
        match text.strip_prefix("refused: ") {
            Some(why) => Err(format!("the server refused: {why}")),
            None => Ok(text),
        }
    }
}

fn write(conn: &TcpStream, bytes: &[u8]) -> Result<(), String> {
    let mut c = conn;
    c.write_all(bytes).map_err(|e| e.to_string())
}

/// What a device keeps after joining: where the register is, the two
/// keys it trusts, and who it is in the family.
pub struct State {
    pub coord: SocketAddr,
    pub coord_key: [u8; 32],
    pub admin_key: [u8; 32],
    pub name: String,
    pub owner: String,
    pub addr: Ipv4Addr,
}

impl State {
    pub fn load(path: &str) -> Result<State, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("{path}: {e}"))?;
        let get = |k: &str| -> Result<String, String> {
            text.lines()
                .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
                .ok_or(format!("{path}: no '{}' line", k.trim()))
        };
        Ok(State {
            coord: get("coord ")?.parse().map_err(|_| "coord: IP:PORT")?,
            coord_key: unbase64(&get("coord-key ")?)?,
            admin_key: unbase64(&get("admin-key ")?)?,
            name: get("name ")?,
            owner: get("owner ")?,
            addr: get("address ")?.parse().map_err(|_| "address: an IP")?,
        })
    }

    fn save(&self, path: &str) -> Result<(), String> {
        let text = format!(
            "# pouch's family register: where it is, the keys we trust\n\
             coord {}\ncoord-key {}\nadmin-key {}\nname {}\nowner {}\n\
             address {}\n",
            self.coord,
            base64(&self.coord_key),
            base64(&self.admin_key),
            self.name,
            self.owner,
            self.addr
        );
        std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).map(String::as_str)
}

fn flags<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].as_str())
        .collect()
}

fn need<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    flag(args, name).ok_or(format!("{name} is needed"))
}

/// A seeded random source per device name (the book's runs), or the OS.
pub fn rng_for(name: &str) -> Result<Random, String> {
    let offset = name.bytes().fold(0x14u64, |a, b| a * 31 + b as u64);
    Random::from_env(offset)
}

/// `pouch join CODE --key FILE --save FILE [--kind kernel]`
pub fn join(args: &[String]) -> Result<(), String> {
    let code = args.first().ok_or("join CODE --key FILE --save FILE")?;
    let inv = Invitation::decode(code)?;
    let key = read_key(need(args, "--key")?)?;
    let save = need(args, "--save")?;
    let kind = flag(args, "--kind").unwrap_or("pouch");
    let mut rng = rng_for(&base64(&key.public))?;
    let at = SocketAddr::V4(inv.coord);
    let mut t = Talk::open(at, &inv.coord_key, &key, &mut rng)?;
    let token = coord::b64(&inv.token);
    let ans = t.ask(&format!("join {token} {kind}"))?;
    let w: Vec<&str> = ans.split_whitespace().collect();
    let [_, name, owner, addr, status] = w[..] else {
        return Err(format!("an odd answer: {ans}"));
    };
    let admin = if inv.admin_key == [0; 32] {
        key.public
    } else {
        inv.admin_key
    };
    let st = State {
        coord: at,
        coord_key: inv.coord_key,
        admin_key: admin,
        name: name.into(),
        owner: owner.into(),
        addr: addr.parse().map_err(|_| "address")?,
    };
    st.save(save)?;
    println!(
        "{name}: joined the coordination server {at} (its key {} checked: \
         its answer opened)",
        short_key(&inv.coord_key)
    );
    println!(
        "{name}: my mesh address {addr}; my public key {}; {}",
        base64(&key.public),
        if status == "approved" {
            "I am the admin".to_string()
        } else {
            format!(
                "waiting for the admin ({}) to approve it",
                short_key(&admin)
            )
        }
    );
    Ok(())
}

fn admin_talk(args: &[String]) -> Result<(State, KeyPair, Talk), String> {
    let st = State::load(need(args, "--coord")?)?;
    let key = read_key(need(args, "--key")?)?;
    let mut rng = rng_for(&st.name)?;
    let t = Talk::open(st.coord, &st.coord_key, &key, &mut rng)?;
    Ok((st, key, t))
}

/// `pouch invite NAME OWNER --coord FILE --key FILE`: the admin asks for
/// a one-time token and prints the whole invitation.
pub fn invite(args: &[String]) -> Result<(), String> {
    let (name, owner) = match args {
        [n, o, ..] if !n.starts_with("--") => (n, o),
        _ => return Err("invite NAME OWNER --coord FILE --key FILE".into()),
    };
    let (st, key, mut t) = admin_talk(args)?;
    let ans = t.ask(&format!("invite {name} {owner}"))?;
    let token = ans
        .strip_prefix("invitation ")
        .ok_or(format!("an odd answer: {ans}"))?;
    let token: [u8; 16] = coord::unb64(token)?
        .try_into()
        .map_err(|_| "a token is 16 bytes")?;
    let SocketAddr::V4(v4) = st.coord else {
        return Err("the coordination server needs an IPv4 address".into());
    };
    let inv = Invitation {
        coord: v4,
        coord_key: st.coord_key,
        admin_key: key.public,
        token,
    };
    println!("{}", inv.encode());
    Ok(())
}

/// `pouch members --coord FILE --key FILE`: the whole register, for the
/// admin.
pub fn members(args: &[String]) -> Result<(), String> {
    let (_, _, mut t) = admin_talk(args)?;
    print!("{}", t.ask("members")?);
    Ok(())
}

/// `pouch approve NAME --coord FILE --key FILE [--expect KEY-START]`:
/// check the key the server lists against the one on the new device's
/// screen, then tag every pair that includes the new member.
pub fn approve(args: &[String]) -> Result<(), String> {
    let name = args.first().ok_or("approve NAME --coord FILE --key FILE")?;
    let (st, key, mut t) = admin_talk(args)?;
    let list = t.ask("members")?;
    let mut all = vec![];
    for line in list.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.first() == Some(&"member") && w.len() >= 7 {
            let m = Member {
                name: w[1].into(),
                owner: w[2].into(),
                addr: w[3].parse().map_err(|_| "address")?,
                key: unbase64(w[4])?,
                kind: w[5].into(),
            };
            all.push((m, w[6] == "approved"));
        }
    }
    // Only members this admin approved before (its own view's tags fit)
    // and the newcomer are tagged: a member the server listed by itself
    // gets nothing.
    let mine = View::parse(&t.ask("pull 0 0")?)?;
    let trusted = |m: &Member| {
        m.key == key.public
            || m.name == *name
            || mine.peers.iter().any(|p| {
                p.m.key == m.key
                    && p.tag.is_some_and(|tag| {
                        coord::approved(&key.private, &key.public, &p.m, &tag)
                    })
            })
    };
    all.retain(|(m, _)| trusted(m));
    let new = all
        .iter()
        .find(|(m, _)| m.name == *name)
        .map(|(m, _)| m.clone())
        .ok_or(format!("no member called {name}"))?;
    let shown = base64(&new.key);
    println!(
        "{}: {name} ({}), {}, asks to join with the key {shown}",
        st.name, new.owner, new.addr
    );
    if let Some(want) = flag(args, "--expect")
        && !shown.starts_with(want)
    {
        return Err(format!(
            "the device's own screen shows a key starting {want}, the \
             register {}: not approved",
            &shown[..8]
        ));
    }
    let mut req = format!("approve {name}\n");
    let mut n = 0;
    for (v, _) in &all {
        for (m, _) in &all {
            let involved = v.name == *name || m.name == *name;
            if !involved || v.name == m.name {
                continue;
            }
            let k = coord::approval_key(&key.private, &v.key)?;
            let tag = coord::approval_tag(&k, m);
            req += &format!("tag {} {} {}\n", m.name, v.name, coord::b64(&tag));
            n += 1;
        }
    }
    let ans = t.ask(&req)?;
    println!("{}: {ans}; {n} approval tags made", st.name);
    Ok(())
}

/// `pouch conf --wg --coord FILE --key FILE --port N [--endpoint A]...`:
/// report this machine's addresses, then print a config the official
/// `wg setconf` reads: every approved peer the rules allow, its mesh
/// address as AllowedIPs, and an endpoint where one can be reached
/// without knocking (IPv6, or the inside address behind the same gate).
pub fn conf_wg(args: &[String]) -> Result<(), String> {
    let st = State::load(need(args, "--coord")?)?;
    let key = read_key(need(args, "--key")?)?;
    let port = need(args, "--port")?;
    let mut me = Candidates::default();
    for e in flags(args, "--endpoint") {
        let a: SocketAddr = e.parse().map_err(|_| format!("'{e}'"))?;
        match a.ip() {
            IpAddr::V6(_) => me.v6 = Some(a),
            IpAddr::V4(_) => me.inside = Some(a),
        }
    }
    let mut rng = rng_for(&st.name)?;
    let mut t = Talk::open(st.coord, &st.coord_key, &key, &mut rng)?;
    t.ask(&format!("report {}", me.text()))?;
    let view = View::parse(&t.ask("pull 0 0")?)?;
    let mut out = format!(
        "# {}: from the register, version {} (pouch {})\n[Interface]\n\
         PrivateKey = {}\nListenPort = {port}\n",
        st.name,
        view.version,
        pouch::VERSION,
        base64(&key.private)
    );
    for p in &view.peers {
        let ok = p.tag.is_some_and(|t| {
            coord::approved(&key.private, &st.admin_key, &p.m, &t)
        });
        if !ok {
            out +=
                &format!("# {}: no approval that fits; left out\n", p.m.name);
            continue;
        }
        out += &format!(
            "\n# {} ({})\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n",
            p.m.name,
            p.m.owner,
            base64(&p.m.key),
            coord::host(p.m.addr)
        );
        let same_lan = |a: &SocketAddr| {
            me.inside.is_some_and(|i| match (i.ip(), a.ip()) {
                (IpAddr::V4(x), IpAddr::V4(y)) => {
                    x.octets()[..3] == y.octets()[..3]
                }
                _ => false,
            })
        };
        let at = match (me.v6, p.cands.v6, p.cands.inside) {
            (Some(_), Some(a), _) => Some(a),
            (_, _, Some(a)) if same_lan(&a) => Some(a),
            _ => None,
        };
        match at {
            Some(a) => {
                out += &format!("Endpoint = {a}\nPersistentKeepalive = 25\n")
            }
            None => out += "# no endpoint it can reach without knocking\n",
        }
    }
    print!("{out}");
    Ok(())
}

// ---------------------------------------------------------------- server

struct Entry {
    m: Member,
    approved: bool,
    cands: Candidates,
    online: u32,
}

struct Reg {
    version: u64,
    members: Vec<Entry>,
    /// token, (name, owner, address)
    invites: Vec<([u8; 16], String, String, Option<Ipv4Addr>)>,
    /// (member, viewer) -> the admin's tag
    tags: HashMap<(String, String), [u8; 32]>,
    admin: Option<String>,
}

struct Server {
    name: String,
    key: KeyPair,
    rules: Rules,
    stun: Vec<SocketAddr>,
    relay: Option<(SocketAddr, [u8; 32])>,
    save: Option<String>,
    start: Instant,
    rng: Mutex<Random>,
    reg: Mutex<Reg>,
    changed: Condvar,
}

impl Server {
    fn say(&self, line: String) {
        stamp(self.start, &format!("{}: {line}", self.name));
    }

    /// One more version: wake every waiting pull, write the file.
    fn bump(&self, r: &mut Reg) {
        r.version += 1;
        self.changed.notify_all();
        if let Some(path) = &self.save {
            let _ = std::fs::write(path, whole(r));
        }
    }
}

/// The whole register, as the admin sees it (and as Tanvi's disk holds
/// it).
fn whole(r: &Reg) -> String {
    let mut s = format!("register {}\n", r.version);
    for e in &r.members {
        s += &format!(
            "member {} {} {} {} {} {} {} {}\n",
            e.m.name,
            e.m.owner,
            e.m.addr,
            base64(&e.m.key),
            e.m.kind,
            if e.approved { "approved" } else { "pending" },
            if e.online > 0 { "online" } else { "offline" },
            e.cands.text()
        );
    }
    s
}

/// What `who` is told: only the members it may reach or be reached by.
fn view_for(s: &Server, r: &Reg, who: &str) -> String {
    let me = r.members.iter().find(|e| e.m.name == who);
    let mut v = View {
        version: r.version,
        me: me.map(|e| e.m.clone()),
        stun: s.stun.clone(),
        relay: s.relay,
        peers: vec![],
    };
    let Some(me) = me.filter(|e| e.approved) else {
        return v.text();
    };
    for e in r.members.iter().filter(|e| e.approved && e.m.name != who) {
        let start_out = s.rules.may(&me.m, &e.m);
        let start_in = s.rules.may(&e.m, &me.m);
        if start_out == Ports::None && start_in == Ports::None {
            continue; // not even told
        }
        v.peers.push(coord::Peer {
            m: e.m.clone(),
            online: e.online > 0,
            cands: e.cands.clone(),
            start_in,
            start_out,
            tag: r.tags.get(&(e.m.name.clone(), who.to_string())).copied(),
        });
    }
    v.text()
}

fn next_free(r: &Reg) -> Ipv4Addr {
    (1..=254)
        .map(|n| Ipv4Addr::new(10, 9, 0, n))
        .find(|a| r.members.iter().all(|e| e.m.addr != *a))
        .unwrap_or(Ipv4Addr::new(10, 9, 0, 254))
}

fn parse_member(s: &str) -> Result<(String, String, Option<Ipv4Addr>), String> {
    let p: Vec<&str> = s.split(',').collect();
    let addr = match p.get(2) {
        Some(a) => Some(a.parse().map_err(|_| format!("'{a}'"))?),
        None => None,
    };
    match p[..] {
        [n, o, ..] => Ok((n.into(), o.into(), addr)),
        _ => Err(format!("'{s}': NAME,OWNER[,ADDR]")),
    }
}

/// `pouch coord-server ...`: keep the register, answer the devices.
pub fn server(args: &[String]) -> Result<(), String> {
    let on: SocketAddr =
        need(args, "--on")?.parse().map_err(|_| "--on IP:PORT")?;
    let key = read_key(need(args, "--key")?)?;
    let rules_path = need(args, "--rules")?;
    let rules = Rules::parse(
        &std::fs::read_to_string(rules_path)
            .map_err(|e| format!("{rules_path}: {e}"))?,
    )?;
    let mut stun = vec![];
    for a in flags(args, "--stun") {
        stun.push(a.parse().map_err(|_| format!("'{a}'"))?);
    }
    let relay = match (flag(args, "--relay"), flag(args, "--relay-key")) {
        (Some(a), Some(k)) => {
            Some((a.parse().map_err(|_| format!("'{a}'"))?, unbase64(k)?))
        }
        _ => None,
    };
    let s = Arc::new(Server {
        name: flag(args, "--as")
            .unwrap_or("Tanvi's coordination server")
            .into(),
        key,
        rules,
        stun,
        relay,
        save: flag(args, "--save").map(String::from),
        start: Instant::now(),
        rng: Mutex::new(Random::from_env(0xc0)?),
        reg: Mutex::new(Reg {
            version: 1,
            members: vec![],
            invites: vec![],
            tags: HashMap::new(),
            admin: None,
        }),
        changed: Condvar::new(),
    });
    let listener =
        TcpListener::bind(on).map_err(|e| format!("bind {on}: {e}"))?;
    s.say(format!(
        "listening on TCP {on}, key {} (pouch {}); it holds public keys \
         only",
        short_key(&s.key.public),
        pouch::VERSION
    ));
    let (n, o, a) = parse_member(need(args, "--admin-invite")?)?;
    let mut token = [0u8; 16];
    s.rng.lock().unwrap().fill(&mut token);
    s.reg.lock().unwrap().invites.push((token, n.clone(), o, a));
    let SocketAddr::V4(v4) = on else {
        return Err("--on needs an IPv4 address for the invitation".into());
    };
    let first = Invitation {
        coord: v4,
        coord_key: s.key.public,
        admin_key: [0; 32],
        token,
    };
    s.say(format!(
        "the first invitation, for the admin's device {n}: {}",
        first.encode()
    ));
    if let Some(bad) = flag(args, "--bad-add") {
        let p: Vec<&str> = bad.split(',').collect();
        let [name, owner, addr, k] = p[..] else {
            return Err("--bad-add NAME,OWNER,ADDR,B64".into());
        };
        let m = Member {
            name: name.into(),
            owner: owner.into(),
            addr: addr.parse().map_err(|_| "address")?,
            key: unbase64(k)?,
            kind: "pouch".into(),
        };
        {
            let s2 = &s;
            s2.say(format!(
                "Manav's test, a coordinator that lies: it lists {} ({}), \
                 {}, key {}, as approved, with no tag from the admin",
                m.name,
                m.owner,
                m.addr,
                short_key(&m.key)
            ));
            let mut r = s2.reg.lock().unwrap();
            r.members.push(Entry {
                m,
                approved: true,
                cands: Candidates::default(),
                online: 0,
            });
            s2.bump(&mut r);
        }
    }
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        let s = Arc::clone(&s);
        std::thread::spawn(move || {
            let from = conn
                .peer_addr()
                .map_or("?".into(), |a: SocketAddr| a.to_string());
            if let Err(e) = serve(&s, conn) {
                s.say(format!("{from}: closed: {e}"));
            }
        });
    }
    Ok(())
}

/// One device's talk, from HELLO to the end.
fn serve(s: &Server, mut conn: TcpStream) -> Result<(), String> {
    let from = conn.peer_addr().map_err(|e| e.to_string())?;
    conn.set_nodelay(true).map_err(|e| e.to_string())?;
    let (k, hello) = read_frame(&mut conn).map_err(|e| e.to_string())?;
    if k != HELLO || hello.len() != 64 {
        return Err("the first frame is not a 64-byte HELLO".into());
    }
    let dev: [u8; 32] = hello[..32].try_into().expect("32 bytes");
    let dfresh: [u8; 32] = hello[32..].try_into().expect("32 bytes");
    let mut mine = [0u8; 32];
    s.rng.lock().unwrap().fill(&mut mine);
    write(&conn, &frame(FRESH, &[&mine]))?;
    let (up, down) = coord::talk_keys(&s.key.private, &dev, &dfresh, &mine)?;
    let (mut recv, mut send) = (Sealer::new(up), Sealer::new(down));
    let mut who: Option<String> = None;
    let result = (|| -> Result<(), String> {
        loop {
            let (k, body) = match read_frame(&mut conn) {
                Ok(f) => f,
                Err(_) => return Ok(()),
            };
            if k != SEALED {
                return Err(format!("a frame of type {k}"));
            }
            let Ok(req) = recv.open(&body) else {
                s.say(format!(
                    "{from}: says it is {}, but its message does not open: \
                     it does not hold that key; closed",
                    short_key(&dev)
                ));
                return Ok(());
            };
            let req = String::from_utf8_lossy(&req).to_string();
            let ans = handle(s, &dev, &req, &mut who, from)
                .unwrap_or_else(|e| format!("refused: {e}"));
            write(&conn, &frame(SEALED, &[&send.seal(ans.as_bytes())]))?;
        }
    })();
    if let Some(name) = who {
        let mut r = s.reg.lock().unwrap();
        if let Some(e) = r.members.iter_mut().find(|e| e.m.name == name) {
            e.online = e.online.saturating_sub(1);
            if e.online == 0 {
                s.say(format!("{name} went offline"));
                s.bump(&mut r);
            }
        }
    }
    result
}

fn handle(
    s: &Server,
    dev: &[u8; 32],
    req: &str,
    who: &mut Option<String>,
    from: SocketAddr,
) -> Result<String, String> {
    let w: Vec<&str> = req.split_whitespace().collect();
    let mut r = s.reg.lock().unwrap();
    if w.first() == Some(&"join") {
        let token: [u8; 16] = coord::unb64(w.get(1).ok_or("no token")?)?
            .try_into()
            .map_err(|_| "a token is 16 bytes")?;
        let Some(i) = r.invites.iter().position(|v| v.0 == token) else {
            s.say(format!(
                "{from}: a join with an unknown or used invitation; refused"
            ));
            return Err("that invitation is unknown or already used".into());
        };
        let (_, name, owner, addr) = r.invites.remove(i);
        if r.members.iter().any(|e| e.m.key == *dev) {
            return Err("that key is already a member".into());
        }
        let addr = addr.unwrap_or_else(|| next_free(&r));
        let first = r.admin.is_none();
        let m = Member {
            name: name.clone(),
            owner: owner.clone(),
            addr,
            key: *dev,
            kind: w.get(2).unwrap_or(&"pouch").to_string(),
        };
        r.members.push(Entry {
            m,
            approved: first,
            cands: Candidates::default(),
            online: 0,
        });
        if first {
            r.admin = Some(name.clone());
        }
        s.say(format!(
            "{name} ({owner}) joined with an invitation from {from}: key {}, \
             mesh address {addr}; {}",
            short_key(dev),
            if first {
                "the admin's device"
            } else {
                "waiting for the admin's approval"
            }
        ));
        s.bump(&mut r);
        let status = if first { "approved" } else { "pending" };
        return Ok(format!("welcome {name} {owner} {addr} {status}"));
    }
    let Some(me) = r.members.iter_mut().find(|e| e.m.key == *dev) else {
        return Err("that key is not in the register".into());
    };
    let name = me.m.name.clone();
    // online: a device holding the talk open (a pull or a report), not
    // a one-off command
    let stays = matches!(w.first(), Some(&"pull") | Some(&"report"));
    if who.is_none() && stays {
        *who = Some(name.clone());
        me.online += 1;
    }
    let is_admin = r.admin.as_deref() == Some(name.as_str());
    match w.first().copied() {
        Some("report") => {
            let c = Candidates::parse(&w[1..])?;
            let e = r.members.iter_mut().find(|e| e.m.name == name);
            let e = e.expect("still there");
            if e.cands != c {
                e.cands = c.clone();
                stamp(
                    s.start,
                    &format!(
                        "Tanvi saw: {name} reports from {from}: {}",
                        c.text()
                    ),
                );
                s.bump(&mut r);
            }
            Ok("ok".into())
        }
        Some("pull") => {
            let have: u64 = w.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            let wait: u64 = w.get(2).and_then(|v| v.parse().ok()).unwrap_or(0);
            let deadline = Instant::now() + Duration::from_millis(wait);
            while r.version <= have {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                r = s.changed.wait_timeout(r, left).unwrap().0;
            }
            Ok(view_for(s, &r, &name))
        }
        Some("invite") if is_admin => {
            let (n, o) =
                (w.get(1).ok_or("no name")?, w.get(2).ok_or("no owner")?);
            let mut token = [0u8; 16];
            s.rng.lock().unwrap().fill(&mut token);
            r.invites.push((token, n.to_string(), o.to_string(), None));
            s.say(format!("the admin asked for an invitation for {n} ({o})"));
            Ok(format!("invitation {}", coord::b64(&token)))
        }
        Some("members") if is_admin => Ok(whole(&r)),
        Some("approve") if is_admin => {
            let n = w.get(1).ok_or("no name")?.to_string();
            let mut tags = 0;
            for line in req.lines().skip(1) {
                let t: Vec<&str> = line.split_whitespace().collect();
                if let ["tag", m, v, tag] = t[..] {
                    let tag: [u8; 32] = coord::unb64(tag)?
                        .try_into()
                        .map_err(|_| "a tag is 32 bytes")?;
                    r.tags.insert((m.into(), v.into()), tag);
                    tags += 1;
                }
            }
            let e = r.members.iter_mut().find(|e| e.m.name == n);
            e.ok_or(format!("no member called {n}"))?.approved = true;
            s.say(format!(
                "the admin approved {n}: {tags} tags kept (the server cannot \
                 make one)"
            ));
            s.bump(&mut r);
            Ok(format!("approved {n}"))
        }
        Some(other) => {
            Err(format!("'{other}' is not something {name} may ask"))
        }
        None => Err("an empty request".into()),
    }
}

// ------------------------------------------------- a device's addresses

/// The address this machine would send from toward `to`, without
/// sending anything (a UDP socket's connect only picks a route).
pub fn local_toward(to: SocketAddr) -> Option<IpAddr> {
    let any: SocketAddr = match to {
        SocketAddr::V4(_) => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => "[::]:0".parse().ok()?,
    };
    let s = UdpSocket::bind(any).ok()?;
    s.connect(to).ok()?;
    Some(s.local_addr().ok()?.ip())
}
