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
pub use device::{Tun, set_mark};

#[cfg(target_os = "linux")]
mod device {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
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
