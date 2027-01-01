//! Tells whether the program is waiting for something outside of itself.
//!
//! Time only moves ahead when nothing else can happen. A request to a server on
//! the internet, or to a database that unwait did not start, needs real time to
//! be answered, so the clock has to keep its normal speed until then.

use std::collections::{HashMap, HashSet};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::sys::{self, Pid, NS};

const TCP_ESTABLISHED: u8 = 1;
const TCP_SYN_SENT: u8 = 2;
const TCP_LISTEN: u8 = 10;
/// How long a connection without readable statistics counts as busy.
const OPAQUE_PATIENCE: i64 = 10 * NS;
/// An answer may come in pieces. After this much silence it is complete.
const ANSWER_GAP_MS: u32 = 250;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Addr {
    ip: [u8; 16],
    port: u16,
}

impl Addr {
    /// IPv4 and IPv4-mapped IPv6 addresses compare equal.
    fn new(v6: bool, ip: &[u8], port: &[u8]) -> Addr {
        let mut full = [0; 16];
        if v6 {
            full.copy_from_slice(&ip[..16]);
        } else {
            full[10..12].fill(0xff);
            full[12..].copy_from_slice(&ip[..4]);
        }
        Addr { ip: full, port: u16::from_be_bytes([port[0], port[1]]) }
    }

    fn is_v4(&self) -> bool {
        self.ip[..10] == [0; 10] && self.ip[10..12] == [0xff, 0xff]
    }

    fn is_loopback(&self) -> bool {
        (self.is_v4() && self.ip[12] == 127) || self.ip == std::net::Ipv6Addr::LOCALHOST.octets()
    }
}

#[derive(Clone, Debug)]
struct Inet {
    tcp: bool,
    state: u8,
    local: Addr,
    remote: Addr,
    inode: u64,
    /// Bytes sent that the other side has not confirmed.
    unconfirmed: u32,
    /// Milliseconds since data was last sent and received.
    sent_ago: u32,
    received_ago: u32,
}

#[derive(Clone, Debug)]
enum Socket {
    Inet(Inet),
    Unix { peer: u64 },
}

pub struct Outside {
    patience: i64,
    /// When each connection without statistics was first waited for.
    first_seen: HashMap<u64, i64>,
    stdin: Option<String>,
}

impl Outside {
    pub fn new(patience: i64) -> Outside {
        // A file, a terminal or /dev/null is not someone we have to wait for.
        let stdin = std::fs::read_link("/proc/self/fd/0")
            .map(|l| l.to_string_lossy().into_owned())
            .ok()
            .filter(|l| l.starts_with("pipe:") || l.starts_with("socket:"));
        Outside { patience, first_seen: HashMap::new(), stdin }
    }

    /// Whether any of `waits` (thread, file descriptor) is for an answer from
    /// outside of `processes`.
    pub fn is_awaited(&mut self, processes: &[Pid], waits: &[(Pid, i32)]) -> bool {
        let mut sockets = HashSet::new();
        for (tid, fd) in waits {
            let Ok(link) = std::fs::read_link(format!("/proc/{tid}/fd/{fd}")) else { continue };
            let link = link.to_string_lossy();
            if Some(&*link) == self.stdin.as_deref() && self.is_fresh(0) {
                return true;
            }
            sockets.extend(socket_inode(&link));
        }
        if sockets.is_empty() {
            return false;
        }
        let table = match socket_table() {
            Ok(table) => table,
            // Better slow than wrong.
            Err(_) => return true,
        };
        let ours = socket_inodes(processes);
        sockets.into_iter().any(|inode| match verdict(inode, &table, &ours, self.patience) {
            Verdict::Inside => false,
            Verdict::Waiting => true,
            Verdict::Unknown => self.is_fresh(inode),
        })
    }

    fn is_fresh(&mut self, inode: u64) -> bool {
        let now = sys::now();
        now - *self.first_seen.entry(inode).or_insert(now) < OPAQUE_PATIENCE.min(self.patience)
    }
}

#[derive(Debug, PartialEq)]
enum Verdict {
    /// Nothing can arrive unless our own processes do something first.
    Inside,
    Waiting,
    /// Connected to the outside, and the kernel can't say if an answer is due.
    Unknown,
}

fn verdict(inode: u64, table: &[(u64, Socket)], ours: &HashSet<u64>, patience: i64) -> Verdict {
    let Some((_, socket)) = table.iter().find(|(i, _)| *i == inode) else {
        // Another network namespace, or a kind of socket we can't look up.
        return Verdict::Unknown;
    };
    let socket = match socket {
        Socket::Unix { peer } if *peer == 0 || ours.contains(peer) => return Verdict::Inside,
        Socket::Unix { .. } => return Verdict::Unknown,
        Socket::Inet(socket) => socket,
    };
    if socket.state == TCP_LISTEN {
        return Verdict::Inside;
    }
    if !socket.tcp && socket.remote.port == 0 {
        // A UDP socket that talks to anyone. On loopback that is only us.
        return if socket.local.is_loopback() { Verdict::Inside } else { Verdict::Unknown };
    }
    let peer = table.iter().find_map(|(_, s)| match s {
        Socket::Inet(p) if p.tcp == socket.tcp && p.local == socket.remote => {
            let connected = p.remote == socket.local;
            let open_udp = !p.tcp && p.remote.port == 0;
            (connected || open_udp).then_some(p)
        }
        _ => None,
    });
    match peer {
        // Inode 0: still in the accept queue of a listener, or already closed.
        Some(p) if p.inode == 0 || ours.contains(&p.inode) => {
            return if p.unconfirmed > 0 { Verdict::Waiting } else { Verdict::Inside };
        }
        None if socket.remote.is_loopback() && socket.state != TCP_SYN_SENT => return Verdict::Inside,
        _ => {}
    }
    if !socket.tcp {
        return Verdict::Unknown;
    }
    let quiet_ms = (patience / 1_000_000) as u32;
    let due = match socket.state {
        TCP_SYN_SENT => true,
        TCP_ESTABLISHED => {
            let asked_last = socket.sent_ago <= socket.received_ago && socket.sent_ago < quiet_ms;
            asked_last || socket.received_ago < ANSWER_GAP_MS
        }
        _ => false,
    };
    if due {
        Verdict::Waiting
    } else {
        Verdict::Inside
    }
}

fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

fn socket_inodes(processes: &[Pid]) -> HashSet<u64> {
    let mut inodes = HashSet::new();
    for pid in processes {
        let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in dir.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                inodes.extend(socket_inode(&link.to_string_lossy()));
            }
        }
    }
    inodes
}

/// Ask the kernel for all sockets, like `ss` does.
fn socket_table() -> io::Result<Vec<(u64, Socket)>> {
    let fd = unsafe {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        let fd = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_SOCK_DIAG);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd)
    };
    let mut table = vec![];
    for family in [libc::AF_INET, libc::AF_INET6] {
        for protocol in [libc::IPPROTO_TCP, libc::IPPROTO_UDP] {
            let mut request = [0u8; 56];
            request[0] = family as u8;
            request[1] = protocol as u8;
            request[2] = 1 << (INET_DIAG_INFO - 1);
            request[4..8].fill(0xff);
            let tcp = protocol == libc::IPPROTO_TCP;
            dump(&fd, &request, |reply| table.extend(parse_inet(reply, tcp)))?;
        }
    }
    let mut request = [0u8; 24];
    request[0] = libc::AF_UNIX as u8;
    request[4..8].fill(0xff);
    request[12] = 4; // UDIAG_SHOW_PEER
    dump(&fd, &request, |reply| table.extend(parse_unix(reply)))?;
    Ok(table)
}

const INET_DIAG_INFO: u16 = 2;
const UNIX_DIAG_PEER: u16 = 2;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// Find a netlink attribute by type.
fn attribute(mut b: &[u8], kind: u16) -> Option<&[u8]> {
    loop {
        let len = u16_at(b, 0)? as usize;
        if len < 4 {
            return None;
        }
        if u16_at(b, 2)? == kind {
            return b.get(4..len);
        }
        b = b.get(len.next_multiple_of(4)..)?;
    }
}

fn parse_inet(b: &[u8], tcp: bool) -> Option<(u64, Socket)> {
    let v6 = *b.first()? == libc::AF_INET6 as u8;
    let inode = u32_at(b, 68)? as u64;
    let info = attribute(b.get(72..)?, INET_DIAG_INFO).unwrap_or(&[]);
    let socket = Inet {
        tcp,
        state: b[1],
        local: Addr::new(v6, &b[8..24], &b[4..6]),
        remote: Addr::new(v6, &b[24..40], &b[6..8]),
        inode,
        // For a listening socket this is the size of the accept queue.
        unconfirmed: if b[1] == TCP_LISTEN || !tcp { 0 } else { u32_at(b, 60)? },
        sent_ago: u32_at(info, 44).unwrap_or(0),
        received_ago: u32_at(info, 52).unwrap_or(0),
    };
    Some((inode, Socket::Inet(socket)))
}

fn parse_unix(b: &[u8]) -> Option<(u64, Socket)> {
    let inode = u32_at(b, 4)? as u64;
    let peer = attribute(b.get(16..)?, UNIX_DIAG_PEER).and_then(|p| u32_at(p, 0)).unwrap_or(0);
    Some((inode, Socket::Unix { peer: peer as u64 }))
}

fn dump(fd: &OwnedFd, request: &[u8], mut each: impl FnMut(&[u8])) -> io::Result<()> {
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const HEADER: usize = mem::size_of::<libc::nlmsghdr>();
    let len = HEADER + request.len();
    let mut message = Vec::with_capacity(len);
    message.extend((len as u32).to_ne_bytes());
    message.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    message.extend(((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    message.extend([0; 8]);
    message.extend(request);
    let sent = unsafe { libc::send(fd.as_raw_fd(), message.as_ptr() as *const _, len, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let mut rest = &buf[..n as usize];
        while rest.len() >= HEADER {
            let size = u32_at(rest, 0).unwrap_or(0) as usize;
            if size < HEADER || size > rest.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            match u16_at(rest, 4).unwrap_or(0) as i32 {
                libc::NLMSG_DONE => return Ok(()),
                // The kernel was built without this kind of lookup.
                libc::NLMSG_ERROR => return Err(io::ErrorKind::Unsupported.into()),
                _ => each(&rest[HEADER..size]),
            }
            rest = &rest[size.next_multiple_of(4).min(rest.len())..];
        }
    }
}

/// The file descriptors a blocked system call waits for.
pub fn waited_fds(tid: Pid, nr: i64, args: &[u64; 6]) -> Vec<i32> {
    let fd = args[0] as i32;
    match nr {
        libc::SYS_read
        | libc::SYS_readv
        | libc::SYS_recvfrom
        | libc::SYS_recvmsg
        | libc::SYS_recvmmsg
        | libc::SYS_connect
        | libc::SYS_write
        | libc::SYS_writev
        | libc::SYS_sendto
        | libc::SYS_sendmsg => vec![fd],
        libc::SYS_poll | libc::SYS_ppoll => {
            let count = (args[1] as usize).min(65536);
            let mut fds = vec![0u8; count * 8];
            if sys::read_mem(tid, args[0], &mut fds).is_err() {
                return vec![];
            }
            fds.chunks_exact(8).map(|p| i32::from_ne_bytes(p[..4].try_into().unwrap())).collect()
        }
        libc::SYS_select | libc::SYS_pselect6 => {
            let count = (args[0] as usize).min(65536);
            let mut out = vec![];
            for set in &args[1..4] {
                let mut bits = vec![0u8; count.div_ceil(64) * 8];
                if *set != 0 && sys::read_mem(tid, *set, &mut bits).is_ok() {
                    out.extend((0..count).filter(|i| bits[i / 8] >> (i % 8) & 1 == 1).map(|i| i as i32));
                }
            }
            out
        }
        libc::SYS_epoll_wait | libc::SYS_epoll_pwait | libc::SYS_epoll_pwait2 => {
            let info = std::fs::read_to_string(format!("/proc/{tid}/fdinfo/{fd}")).unwrap_or_default();
            info.lines().filter_map(|l| l.strip_prefix("tfd:")?.split_whitespace().next()?.parse().ok()).collect()
        }
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::unix::net::UnixStream;

    fn inode(socket: &impl AsRawFd) -> u64 {
        let link = std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).unwrap();
        socket_inode(&link.to_string_lossy()).unwrap()
    }

    fn look(socket: &impl AsRawFd, ours: &[u64]) -> Verdict {
        let ours = ours.iter().copied().collect();
        verdict(inode(socket), &socket_table().unwrap(), &ours, 60 * NS)
    }

    #[test]
    fn a_connection_within_the_program_is_inside() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert_eq!(look(&listener, &[]), Verdict::Inside);
        // Not accepted yet.
        assert_eq!(look(&client, &[]), Verdict::Inside);
        let (server, _) = listener.accept().unwrap();
        assert_eq!(look(&client, &[inode(&server)]), Verdict::Inside);
    }

    #[test]
    fn an_outside_server_is_waited_for_until_it_has_answered() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        client.write_all(b"question").unwrap();
        assert_eq!(look(&client, &[]), Verdict::Waiting);
        std::thread::sleep(std::time::Duration::from_millis(50));
        server.read_exact(&mut [0; 8]).unwrap();
        server.write_all(b"answer").unwrap();
        assert_eq!(look(&client, &[]), Verdict::Waiting, "more may follow");
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert_eq!(look(&client, &[]), Verdict::Inside);
    }

    #[test]
    fn mapped_addresses_are_the_same() {
        let v4 = Addr::new(false, &[127, 0, 0, 1], &[1, 2]);
        let mut mapped = [0; 16];
        mapped[10..].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
        assert_eq!(v4, Addr::new(true, &mapped, &[1, 2]));
        assert!(v4.is_loopback());
        assert!(!Addr::new(false, &[10, 0, 0, 1], &[1, 2]).is_loopback());
    }

    #[test]
    fn unix_sockets() {
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(look(&a, &[inode(&b)]), Verdict::Inside);
        assert_eq!(look(&a, &[]), Verdict::Unknown);
    }

    #[test]
    fn udp() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(server.local_addr().unwrap()).unwrap();
        assert_eq!(look(&server, &[]), Verdict::Inside);
        assert_eq!(look(&client, &[inode(&server)]), Verdict::Inside);
        assert_eq!(look(&client, &[]), Verdict::Unknown);
    }

    #[test]
    fn patience_runs_out() {
        let mut outside = Outside::new(0);
        assert!(!outside.is_fresh(7));
        let mut outside = Outside::new(60 * NS);
        assert!(outside.is_fresh(7));
    }

    #[test]
    fn reads_the_waited_descriptors() {
        let me = std::process::id() as Pid;
        let polled = [(5i32, 1i32), (9, 1)];
        let args = [polled.as_ptr() as u64, 2, 0, 0, 0, 0];
        assert_eq!(waited_fds(me, libc::SYS_poll, &args), [5, 9]);
        let set = [0u64, 0b10];
        let args = [66, set.as_ptr() as u64, 0, 0, 0, 0];
        assert_eq!(waited_fds(me, libc::SYS_select, &args), [65]);
        assert_eq!(waited_fds(me, libc::SYS_read, &[3, 0, 0, 0, 0, 0]), [3]);
        assert!(waited_fds(me, libc::SYS_futex, &[3, 0, 0, 0, 0, 0]).is_empty());
    }
}
