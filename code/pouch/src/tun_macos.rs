//! Chapter 2: a network card made of software, on macOS (utun).
//!
//! macOS has no `/dev/net/tun`. A program asks the kernel's "utun control"
//! for a new card through a special socket: `socket(PF_SYSTEM, ...)`, an
//! `ioctl` to look up the control's number by its name, then `connect`.
//! The `connect` makes the card (utun0, utun1, ...), and it is the one
//! step that needs the administrator. The socket is then the card: `read`
//! gives packets, `write` sends them in (wireguard-go's tun/tun_darwin.go
//! at b3bc704 does the same).
//!
//! Every packet on a utun has 4 bytes in front: the address family, a
//! 32-bit number with its big end first. That part is plain arithmetic, so
//! it is compiled (and tested) on every system.

// socket, ioctl, connect and getsockopt are calls into the operating
// system that Rust cannot check.
#![allow(unsafe_code)]

/// The control's name, which the ioctl turns into a number.
pub const UTUN_CONTROL: &str = "com.apple.net.utun_control";
/// Bytes in front of each packet that are not the packet.
pub const HEADER_LEN: usize = 4;
/// macOS's number for IPv4 (the SDK's sys/socket.h).
pub const AF_INET: u32 = 2;
/// macOS's number for IPv6 (sys/socket.h). Linux uses 10; macOS 30.
pub const AF_INET6: u32 = 30;

/// The 4 bytes utun wants in front of `packet`, chosen by the packet's
/// first half-byte (its IP version).
pub fn family_header(packet: &[u8]) -> Result<[u8; 4], String> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => Ok(AF_INET.to_be_bytes()),
        Some(6) => Ok(AF_INET6.to_be_bytes()),
        Some(v) => Err(format!("first half-byte is {v}, not 4 or 6")),
        None => Err("an empty packet".into()),
    }
}

/// The address family a utun read starts with.
pub fn family_of(raw: &[u8]) -> Option<u32> {
    let head: [u8; 4] = raw.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(head))
}

#[cfg(target_os = "macos")]
pub use device::Tun;

#[cfg(target_os = "macos")]
mod device {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd};

    /// An open utun. `read` gives the 4-byte family header and then the
    /// packet; `write` takes a bare packet and adds the header.
    pub struct Tun {
        file: File,
        name: String,
    }

    fn os_err(step: &str) -> String {
        let e = io::Error::last_os_error();
        format!("{step}: {e}")
    }

    impl Tun {
        /// Make a utun: "utun7" asks for that one, "" for the next free.
        /// `_packet_info` exists for Linux's quick fix; utun always has
        /// its 4-byte header.
        pub fn open(name: &str, _packet_info: bool) -> Result<Tun, String> {
            // utunN is unit N + 1; unit 0 means "the next free one".
            let unit = match name.strip_prefix("utun") {
                Some("") => 0,
                Some(n) => n.parse::<u32>().map_err(|_| "utunN")? + 1,
                None if name.is_empty() => 0,
                None => return Err(format!("'{name}' is not utunN")),
            };
            // SAFETY: socket takes three integers and returns a new fd or
            // -1; nothing is borrowed.
            let fd = unsafe {
                libc::socket(
                    libc::PF_SYSTEM,
                    libc::SOCK_DGRAM,
                    libc::SYSPROTO_CONTROL,
                )
            };
            if fd < 0 {
                return Err(os_err("socket(PF_SYSTEM)"));
            }
            // SAFETY: fd is a new descriptor that nothing else owns; the
            // File closes it when dropped, on every path below.
            let file = unsafe { File::from_raw_fd(fd) };
            // SAFETY: ctl_info is plain integers and bytes; all zeros is a
            // valid value.
            let mut info: libc::ctl_info = unsafe { zeroed() };
            for (i, b) in super::UTUN_CONTROL.bytes().enumerate() {
                info.ctl_name[i] = b as libc::c_char;
            }
            // SAFETY: CTLIOCGINFO reads the name from `info` and writes
            // the number into it; `info` is live and writable.
            if unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut info) } < 0 {
                return Err(os_err("ioctl(CTLIOCGINFO)"));
            }
            // SAFETY: sockaddr_ctl is plain integers; zeros are valid.
            let mut addr: libc::sockaddr_ctl = unsafe { zeroed() };
            addr.sc_len = size_of::<libc::sockaddr_ctl>() as u8;
            addr.sc_family = libc::AF_SYSTEM as u8;
            addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
            addr.sc_id = info.ctl_id;
            addr.sc_unit = unit;
            // SAFETY: `addr` is a live sockaddr_ctl and the length passed
            // is its exact size. This is the step that makes the card,
            // and the one macOS refuses to an ordinary user.
            let r = unsafe {
                libc::connect(
                    fd,
                    (&addr as *const libc::sockaddr_ctl).cast(),
                    size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
                )
            };
            if r < 0 {
                return Err(format!(
                    "{}; making a network card needs the administrator: \
                     run it with sudo",
                    os_err("connect(utun control)")
                ));
            }
            let mut buf = [0u8; 32];
            let mut len = buf.len() as libc::socklen_t;
            // SAFETY: getsockopt writes at most `len` bytes into `buf`,
            // which is live and that long, and updates `len`.
            let r = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SYSPROTO_CONTROL,
                    libc::UTUN_OPT_IFNAME,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            if r < 0 {
                return Err(os_err("getsockopt(UTUN_OPT_IFNAME)"));
            }
            let end = buf.iter().position(|&b| b == 0).unwrap_or(len as _);
            let name = String::from_utf8_lossy(&buf[..end]).into();
            debug_assert!(file.as_raw_fd() == fd);
            Ok(Tun { file, name })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        /// One read, as the kernel hands it over: 4 bytes of family, then
        /// the packet.
        pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            (&self.file).read(buf)
        }

        /// One bare IP packet into the system: the family header first.
        pub fn write(&self, packet: &[u8]) -> io::Result<usize> {
            let head = super::family_header(packet)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let mut out = Vec::with_capacity(4 + packet.len());
            out.extend_from_slice(&head);
            out.extend_from_slice(packet);
            (&self.file).write(&out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_gets_two_and_ipv6_gets_thirty() {
        let v4 = [0x45, 0x00];
        let v6 = [0x60, 0x00];
        assert_eq!(family_header(&v4), Ok([0, 0, 0, 2]));
        assert_eq!(family_header(&v6), Ok([0, 0, 0, 0x1e]));
        // Linux's AF_INET6 would be 10, 0x0a: not on a Mac.
        assert_ne!(family_header(&v6), Ok([0, 0, 0, 0x0a]));
        assert!(family_header(&[0x00]).is_err());
        assert!(family_header(&[]).is_err());
    }

    #[test]
    fn family_is_read_big_end_first() {
        assert_eq!(family_of(&[0, 0, 0, 2, 0x45]), Some(2));
        assert_eq!(family_of(&[0, 0, 0, 30]), Some(30));
        assert_eq!(family_of(&[0, 0]), None);
    }
}
