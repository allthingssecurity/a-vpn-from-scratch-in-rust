//! Chapter 2: a network card made of software, on Linux.
//!
//! Open `/dev/net/tun`, then one `ioctl` (TUNSETIFF) turns that open file
//! into a new network card with a name, say `pouch0`. From then on, every
//! packet the system routes to `pouch0` comes out of `read`, and every
//! packet we `write` goes into the system as if it had arrived on a cable
//! (the kernel's Documentation/networking/tuntap.rst).
//!
//! The flag numbers and the request number are plain arithmetic, so they
//! are compiled (and tested) on every system; the device itself only on
//! Linux.

// The ioctl is a call into the operating system that Rust cannot check.
#![allow(unsafe_code)]

/// "A TUN device": IP packets, no Ethernet header (tuntap.rst).
pub const IFF_TUN: u16 = 0x0001;
/// "Do not provide packet information": without it, Linux puts 4 bytes
/// (2 of flags, 2 of EtherType) in front of every packet (tuntap.rst).
pub const IFF_NO_PI: u16 = 0x1000;

/// The flags pouch asks for. Raghav's quick fix leaves out IFF_NO_PI.
pub fn flags(packet_info: bool) -> u16 {
    if packet_info {
        IFF_TUN
    } else {
        IFF_TUN | IFF_NO_PI
    }
}

/// TUNSETIFF is `_IOW('T', 202, int)`: "write" (1 << 30), an argument of
/// 4 bytes (4 << 16), the letter 'T' (0x54 << 8) and the number 202.
pub const TUNSETIFF: u32 = (1 << 30) | (4 << 16) | ((b'T' as u32) << 8) | 202;

/// Bytes in front of each packet that are not the packet: none, with
/// IFF_NO_PI.
pub const HEADER_LEN: usize = 0;

#[cfg(target_os = "linux")]
pub use device::{Tun, recv_many, send_many, set_mark};

#[cfg(target_os = "linux")]
mod device {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;

    /// `struct ifreq` as TUNSETIFF reads it: a 16-byte name, the flags,
    /// and padding up to the structure's 40 bytes.
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: u16,
        _pad: [u8; 22],
    }

    /// An open TUN device. On Linux it adds no header of its own (with
    /// IFF_NO_PI): `read` gives a bare IP packet.
    pub struct Tun {
        file: File,
        name: String,
    }

    impl Tun {
        /// Make the card `name` (or let the kernel pick, with "").
        pub fn open(name: &str, packet_info: bool) -> Result<Tun, String> {
            if name.len() > 15 {
                return Err(format!("name '{name}': at most 15 bytes"));
            }
            // Anyone may open the file; the ioctl is where Linux checks
            // for the administrator (CAP_NET_ADMIN, tuntap.rst).
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")
                .map_err(|e| format!("open /dev/net/tun: {e}"))?;
            let mut req = IfReq {
                name: [0; 16],
                flags: super::flags(packet_info),
                _pad: [0; 22],
            };
            req.name[..name.len()].copy_from_slice(name.as_bytes());
            // SAFETY: the fd is open for the whole call, and `req` is a
            // live, writable 40-byte `struct ifreq`, which is exactly what
            // TUNSETIFF reads and writes back (the name the kernel chose).
            let r = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    super::TUNSETIFF as _,
                    &mut req as *mut IfReq,
                )
            };
            if r < 0 {
                let e = io::Error::last_os_error();
                return Err(format!(
                    "ioctl(TUNSETIFF): {e}; making a network card needs \
                     the administrator: run it with sudo"
                ));
            }
            let end = req.name.iter().position(|&b| b == 0).unwrap_or(16);
            let name = String::from_utf8_lossy(&req.name[..end]).into();
            Ok(Tun { file, name })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        /// One packet, exactly as the kernel hands it over.
        pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            (&self.file).read(buf)
        }

        /// One IP packet into the system, as if it came off a cable.
        pub fn write(&self, packet: &[u8]) -> io::Result<usize> {
            (&self.file).write(packet)
        }

        /// Chapter 10: wait for one packet, then take whatever else is
        /// already waiting, up to `bufs.len()` packets: one `poll`, then
        /// reads until the card's queue is empty (the card is switched to
        /// "never wait" for this). `lens[i]` is packet i's size.
        pub fn read_many(
            &self,
            bufs: &mut [Vec<u8>],
            lens: &mut [usize],
        ) -> io::Result<usize> {
            let fd = self.file.as_raw_fd();
            // SAFETY: fcntl on our own open fd, with integer arguments.
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags & libc::O_NONBLOCK == 0 {
                    libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
            let mut n = 0;
            while n == 0 {
                let mut p = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one live pollfd, and its count, 1.
                if unsafe { libc::poll(&mut p, 1, -1) } < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e);
                }
                while n < bufs.len() {
                    match (&self.file).read(&mut bufs[n]) {
                        Ok(len) => {
                            lens[n] = len;
                            n += 1;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(n)
        }
    }

    /// A socket address in the C layout the kernel reads and writes.
    fn to_c(a: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        // SAFETY: an all-zero sockaddr_storage is a valid value.
        let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match a {
            SocketAddr::V4(v) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: sockaddr_storage is bigger than sockaddr_in and
                // aligned for it.
                unsafe { std::ptr::write(&mut st as *mut _ as *mut _, sin) };
                std::mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v.port().to_be(),
                    sin6_flowinfo: v.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v.ip().octets(),
                    },
                    sin6_scope_id: v.scope_id(),
                };
                // SAFETY: as above, for sockaddr_in6.
                unsafe { std::ptr::write(&mut st as *mut _ as *mut _, sin6) };
                std::mem::size_of::<libc::sockaddr_in6>()
            }
        };
        (st, len as libc::socklen_t)
    }

    fn from_c(st: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match i32::from(st.ss_family) {
            libc::AF_INET => {
                // SAFETY: the family says the storage holds a sockaddr_in.
                let s: &libc::sockaddr_in =
                    unsafe { &*(st as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(s.sin_addr.s_addr.to_ne_bytes());
                Some(SocketAddr::from((ip, u16::from_be(s.sin_port))))
            }
            libc::AF_INET6 => {
                // SAFETY: the family says it holds a sockaddr_in6.
                let s: &libc::sockaddr_in6 =
                    unsafe { &*(st as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(s.sin6_addr.s6_addr);
                Some(SocketAddr::from((ip, u16::from_be(s.sin6_port))))
            }
            _ => None,
        }
    }

    /// Chapter 10: send many letters with one system call, `sendmmsg`
    /// (the kernel's sendmmsg(2)). Returns how many went.
    pub fn send_many(
        sock: &UdpSocket,
        letters: &[(&[u8], SocketAddr)],
    ) -> io::Result<usize> {
        let addrs: Vec<_> = letters.iter().map(|(_, a)| to_c(a)).collect();
        let mut iovs: Vec<libc::iovec> = letters
            .iter()
            .map(|(b, _)| libc::iovec {
                iov_base: b.as_ptr() as *mut libc::c_void,
                iov_len: b.len(),
            })
            .collect();
        // SAFETY: an all-zero mmsghdr is valid; the fields are set below.
        let mut msgs: Vec<libc::mmsghdr> = (0..letters.len())
            .map(|_| unsafe { std::mem::zeroed() })
            .collect();
        for (i, m) in msgs.iter_mut().enumerate() {
            m.msg_hdr.msg_name = &addrs[i].0 as *const _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = addrs[i].1;
            m.msg_hdr.msg_iov = &mut iovs[i];
            m.msg_hdr.msg_iovlen = 1;
        }
        let mut sent = 0;
        while sent < msgs.len() {
            // SAFETY: every header points at a live address and a live
            // iovec over a live buffer, all kept until the call returns.
            let r = unsafe {
                libc::sendmmsg(
                    sock.as_raw_fd(),
                    msgs[sent..].as_mut_ptr(),
                    (msgs.len() - sent) as libc::c_uint,
                    0,
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            sent += r as usize;
        }
        Ok(sent)
    }

    /// Chapter 10: wait for at least one letter, then take every letter
    /// already waiting, up to `bufs.len()`, with one system call,
    /// `recvmmsg` with MSG_WAITFORONE (recvmmsg(2)). `got[i]` is letter
    /// i's size and where it came from.
    pub fn recv_many(
        sock: &UdpSocket,
        bufs: &mut [Vec<u8>],
        got: &mut [(usize, SocketAddr)],
    ) -> io::Result<usize> {
        // SAFETY: all-zero storage and headers are valid values.
        let mut addrs: Vec<libc::sockaddr_storage> = (0..bufs.len())
            .map(|_| unsafe { std::mem::zeroed() })
            .collect();
        let mut iovs: Vec<libc::iovec> = bufs
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr() as *mut libc::c_void,
                iov_len: b.len(),
            })
            .collect();
        let mut msgs: Vec<libc::mmsghdr> = (0..bufs.len())
            .map(|_| unsafe { std::mem::zeroed() })
            .collect();
        for (i, m) in msgs.iter_mut().enumerate() {
            m.msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as _;
            m.msg_hdr.msg_iov = &mut iovs[i];
            m.msg_hdr.msg_iovlen = 1;
        }
        let r = loop {
            // SAFETY: as in send_many; the kernel writes at most iov_len
            // bytes into each buffer and at most msg_namelen into each
            // address.
            let r = unsafe {
                libc::recvmmsg(
                    sock.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    msgs.len() as libc::c_uint,
                    libc::MSG_WAITFORONE,
                    std::ptr::null_mut(),
                )
            };
            if r >= 0 {
                break r as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        };
        for i in 0..r {
            let from = from_c(&addrs[i]).ok_or_else(|| {
                io::Error::other("an address of no known family")
            })?;
            got[i] = (msgs[i].msg_len as usize, from);
        }
        Ok(r)
    }

    /// Chapter 9: put the mark `mark` on every packet this UDP socket
    /// sends (SO_MARK), so a routing rule can tell pouch's own letters
    /// from the traffic they carry. Needs the administrator, like the TUN.
    pub fn set_mark(sock: &std::net::UdpSocket, mark: u32) -> io::Result<()> {
        // SAFETY: the fd is the socket's own, open for the whole call, and
        // the option is a live u32 whose exact size is passed with it.
        let r = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_with_and_without_packet_information() {
        assert_eq!(flags(false), 0x1001);
        assert_eq!(flags(true), 0x0001);
    }

    #[test]
    fn tunsetiff_is_iow_t_202_int() {
        assert_eq!(TUNSETIFF, 0x4004_54ca);
    }
}
