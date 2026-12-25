//! The root helper of the macOS privilege split (plan phase 14, security review NFR-8).
//!
//! With `[daemon] user` set, scribed started as root on macOS spawns itself as
//! `scribed --privileged-helper` before it drops to that user. The helper stays root and answers
//! four requests over a socket pair, nothing else:
//!
//! | Request | Answer | Why it needs root |
//! |---|---|---|
//! | `Snapshot` | every TCP / UDP socket with its pid (`libproc`) | other users' sockets |
//! | `Path { pid }` | the executable of `pid` | other users' processes |
//! | `Open { interface }` | a read-only BPF descriptor on a `pktap` interface for it (packets with their programs), or on the interface itself, passed with `SCM_RIGHTS` | `/dev/bpf*`, creating the interface |
//! | `TcpStats` | `sysctl net.inet.tcp.stats` (`struct tcpstat`) as the kernel gives it, at most [`MAX_RAW`] bytes | macOS 27 shows it to root only |
//!
//! `TcpStats` reaches modules as the probe [`TCP_STATS`] of [`HelperClient::probe_host`] (kperf
//! spec 13, step 12); kperf parses the struct.
//!
//! Every packet is read and parsed by the unprivileged scribed ([`scribe_sensor_pcap::bpf`]); the
//! helper does no work per packet and parses no traffic. It exits when scribed closes its end
//! (scribed stopped or died). Requests are length-prefixed JSON frames of at most
//! [`MAX_REQUEST`] bytes; answers at most [`MAX_ANSWER`]. A helper that answers nonsense or goes
//! away is reported as an I/O error: capture then fails to start and lookups miss.
//!
//! Only the socket pair reaches the helper: it is scribed's own child, with standard input as its
//! end of the pair, no other descriptors, and an empty environment but `SCRIBE_LIBPCAP`.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use scribe_core::SensorError;
use scribe_module_api::probe::{MAX_RAW, TCP_STATS};
use scribe_module_api::{Probe, ProbeError, ProbeHost, ProbeOptions, ProbeReading};
use scribe_process::{SocketEntry, SocketTable, Transport};
use scribe_sensor_pcap::bpf::HandOver;
use serde::{Deserialize, Serialize};

/// The command-line flag that makes scribed the helper.
pub const FLAG: &str = "--privileged-helper";
/// Largest request frame the helper reads.
pub const MAX_REQUEST: usize = 4096;
/// Largest answer frame scribed reads (a socket table of ~500,000 entries).
pub const MAX_ANSWER: usize = 64 << 20;
const MAX_INTERFACE: usize = 256;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Snapshot,
    Path { pid: u32 },
    Open { interface: Option<String> },
    TcpStats,
}

#[derive(Debug, Serialize, Deserialize)]
struct WireEntry {
    udp: bool,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    pid: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
enum Answer {
    Snapshot {
        entries: Vec<WireEntry>,
    },
    Path {
        path: Option<String>,
    },
    /// The descriptor came with the marker byte before this frame.
    Opened {
        device: String,
        local: Vec<std::net::IpAddr>,
        linktype: i32,
        buffer_len: usize,
    },
    TcpStats {
        bytes: Vec<u8>,
    },
    Failed {
        permission: bool,
        message: String,
    },
}

/// What the helper does as root (a trait so the protocol is tested without root).
pub trait Privileged {
    fn snapshot(&mut self) -> io::Result<Vec<SocketEntry>>;
    fn process_path(&self, pid: u32) -> Option<String>;
    fn open_capture(&mut self, interface: Option<&str>) -> Result<HandOver, SensorError>;
    /// `struct tcpstat` as `sysctl net.inet.tcp.stats` gives it.
    fn tcp_stats(&self) -> io::Result<Vec<u8>>;
}

fn write_frame(stream: &mut UnixStream, value: &impl Serialize) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("frame too large"))?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    stream.write_all(&frame)
}

/// `Ok(None)` at a clean end of the stream (before a frame started).
fn read_frame<T: for<'de> Deserialize<'de>>(
    stream: &mut UnixStream,
    max: usize,
) -> io::Result<Option<T>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(io::Error::other(format!(
            "frame of {len} bytes, at most {max}"
        )));
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body)?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| io::Error::other(format!("bad frame: {e}")))
}

/// One byte, with `fd` attached when given (`SCM_RIGHTS`).
fn send_marker(stream: &UnixStream, fd: Option<RawFd>) -> io::Result<()> {
    let byte = [1u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    // Room for one descriptor (CMSG_SPACE(sizeof(int))), u64-aligned.
    let mut cbuf = [0u64; 4];
    // SAFETY: msghdr is plain data; every pointer refers to a live local buffer.
    let rc = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            let space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        }
        libc::sendmsg(stream.as_raw_fd(), &msg, 0)
    };
    if rc == 1 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The marker byte and the descriptor that came with it, if any.
fn recv_marker(stream: &UnixStream) -> io::Result<Option<OwnedFd>> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut cbuf = [0u64; 4];
    // SAFETY: as in send_marker; the kernel writes at most msg_controllen bytes of control data.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut fd = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let raw = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
                // A second descriptor would leak; the helper never sends one.
                if fd.is_none() && raw >= 0 {
                    fd = Some(OwnedFd::from_raw_fd(raw));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Ok(fd)
    }
}

/// The helper's loop: answer requests until scribed closes the stream.
pub fn serve(mut stream: UnixStream, privileged: &mut dyn Privileged) -> io::Result<()> {
    while let Some(request) = read_frame::<Request>(&mut stream, MAX_REQUEST)? {
        let failed = |e: SensorError| Answer::Failed {
            permission: matches!(e, SensorError::Permission(_)),
            message: e.to_string(),
        };
        match request {
            Request::Snapshot => {
                let answer = match privileged.snapshot() {
                    Ok(entries) => Answer::Snapshot {
                        entries: entries
                            .into_iter()
                            .map(|e| WireEntry {
                                udp: e.transport == Transport::Udp,
                                local: e.local,
                                remote: e.remote,
                                pid: e.pid,
                            })
                            .collect(),
                    },
                    Err(e) => failed(SensorError::Io(e)),
                };
                write_frame(&mut stream, &answer)?;
            }
            Request::Path { pid } => {
                let path = privileged.process_path(pid);
                write_frame(&mut stream, &Answer::Path { path })?;
            }
            Request::TcpStats => {
                let answer = match privileged.tcp_stats() {
                    Ok(bytes) if bytes.len() <= MAX_RAW => Answer::TcpStats { bytes },
                    Ok(bytes) => failed(SensorError::Io(io::Error::other(format!(
                        "tcpstat of {} bytes, at most {MAX_RAW}",
                        bytes.len()
                    )))),
                    Err(e) => failed(SensorError::Io(e)),
                };
                write_frame(&mut stream, &answer)?;
            }
            Request::Open { interface } => {
                if interface.as_ref().is_some_and(|i| i.len() > MAX_INTERFACE) {
                    send_marker(&stream, None)?;
                    write_frame(
                        &mut stream,
                        &failed(SensorError::Io(io::Error::other("interface name too long"))),
                    )?;
                    continue;
                }
                match privileged.open_capture(interface.as_deref()) {
                    Ok(h) => {
                        send_marker(&stream, Some(h.fd.as_raw_fd()))?;
                        write_frame(
                            &mut stream,
                            &Answer::Opened {
                                device: h.device,
                                local: h.local,
                                linktype: h.linktype,
                                buffer_len: h.buffer_len,
                            },
                        )?;
                        // Our copy closes here; scribed's stays open.
                    }
                    Err(e) => {
                        send_marker(&stream, None)?;
                        write_frame(&mut stream, &failed(e))?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// scribed's end of the helper.
pub struct HelperClient {
    stream: Mutex<UnixStream>,
    child: Mutex<Option<std::process::Child>>,
}

impl std::fmt::Debug for HelperClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperClient").finish_non_exhaustive()
    }
}

impl HelperClient {
    /// A client on an already connected stream (tests serve the other end in a thread).
    pub fn on(stream: UnixStream) -> Arc<Self> {
        Arc::new(Self {
            stream: Mutex::new(stream),
            child: Mutex::new(None),
        })
    }

    fn ask(&self, request: &Request) -> io::Result<(Option<OwnedFd>, Answer)> {
        let mut stream = self.stream.lock().unwrap_or_else(|p| p.into_inner());
        write_frame(&mut stream, request)?;
        let fd = match request {
            Request::Open { .. } => recv_marker(&stream)?,
            _ => None,
        };
        let answer = read_frame::<Answer>(&mut stream, MAX_ANSWER)?
            .ok_or_else(|| io::Error::other("the privileged helper has gone"))?;
        Ok((fd, answer))
    }

    pub fn snapshot(&self) -> io::Result<Vec<SocketEntry>> {
        match self.ask(&Request::Snapshot)?.1 {
            Answer::Snapshot { entries } => Ok(entries
                .into_iter()
                .map(|e| SocketEntry {
                    transport: if e.udp {
                        Transport::Udp
                    } else {
                        Transport::Tcp
                    },
                    local: e.local,
                    remote: e.remote,
                    pid: e.pid,
                })
                .collect()),
            Answer::Failed { message, .. } => Err(io::Error::other(message)),
            other => Err(unexpected(&other)),
        }
    }

    pub fn process_path(&self, pid: u32) -> Option<String> {
        match self.ask(&Request::Path { pid }) {
            Ok((_, Answer::Path { path })) => path,
            _ => None,
        }
    }

    pub fn open_capture(&self, interface: Option<&str>) -> Result<HandOver, SensorError> {
        let request = Request::Open {
            interface: interface.map(str::to_owned),
        };
        match self.ask(&request).map_err(SensorError::Io)? {
            (
                Some(fd),
                Answer::Opened {
                    device,
                    local,
                    linktype,
                    buffer_len,
                },
            ) => Ok(HandOver {
                fd,
                device,
                local,
                linktype,
                buffer_len: buffer_len.clamp(4096, 64 << 20),
                tap: None, // the helper keeps it
            }),
            (
                _,
                Answer::Failed {
                    permission: true,
                    message,
                },
            ) => Err(SensorError::Permission(message)),
            (_, Answer::Failed { message, .. }) => Err(SensorError::Io(io::Error::other(message))),
            (_, other) => Err(SensorError::Io(unexpected(&other))),
        }
    }

    /// `struct tcpstat`, read by the helper as root.
    pub fn tcp_stats(&self) -> io::Result<Vec<u8>> {
        match self.ask(&Request::TcpStats)?.1 {
            Answer::TcpStats { bytes } if bytes.len() <= MAX_RAW => Ok(bytes),
            Answer::Failed { message, .. } => Err(io::Error::other(message)),
            other => Err(unexpected(&other)),
        }
    }

    /// The probe host modules get on macOS: [`TCP_STATS`] only, read through the helper.
    pub fn probe_host(self: &Arc<Self>) -> Arc<dyn ProbeHost> {
        Arc::new(HelperProbes(self.clone()))
    }

    /// The pcap sensor's opener: every capture start goes through the helper.
    pub fn opener(self: &Arc<Self>) -> scribe_sensor_pcap::Opener {
        let client = self.clone();
        Arc::new(move |interface| client.open_capture(interface))
    }

    /// The socket table, read by the helper.
    pub fn table(self: &Arc<Self>) -> Box<dyn SocketTable> {
        Box::new(HelperTable(self.clone()))
    }
}

impl Drop for HelperClient {
    fn drop(&mut self) {
        // Closing our end ends the helper's loop; then collect it.
        if let Ok(s) = self.stream.get_mut() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        if let Some(mut child) = self.child.get_mut().ok().and_then(Option::take) {
            let _ = child.wait();
        }
    }
}

fn unexpected(answer: &Answer) -> io::Error {
    io::Error::other(format!(
        "unexpected answer from the privileged helper: {answer:?}"
    ))
}

struct HelperProbes(Arc<HelperClient>);

impl ProbeHost for HelperProbes {
    fn open(&self, name: &str, _options: &ProbeOptions) -> Result<Box<dyn Probe>, ProbeError> {
        if name != TCP_STATS {
            return Err(ProbeError::Unknown(name.to_owned()));
        }
        let mut probe = TcpStatsProbe(self.0.clone());
        // One read now, so a helper that can't answer fails the open rather than every read.
        probe
            .read()
            .map_err(|e| ProbeError::Unavailable(e.to_string()))?;
        Ok(Box::new(probe))
    }
}

struct TcpStatsProbe(Arc<HelperClient>);

impl Probe for TcpStatsProbe {
    fn read(&mut self) -> Result<ProbeReading, ProbeError> {
        self.0
            .tcp_stats()
            .map(ProbeReading::Raw)
            .map_err(|e| ProbeError::Read(e.to_string()))
    }
}

struct HelperTable(Arc<HelperClient>);

impl SocketTable for HelperTable {
    fn snapshot(&mut self) -> io::Result<Vec<SocketEntry>> {
        self.0.snapshot()
    }

    fn process_path(&self, pid: u32) -> Option<String> {
        self.0.process_path(pid)
    }
}

/// Start `scribed --privileged-helper` as a child with standard input as its end of a new socket
/// pair. scribed must still be root.
pub fn spawn() -> io::Result<Arc<HelperClient>> {
    let (ours, theirs) = UnixStream::pair()?;
    let exe = std::env::current_exe()?;
    let mut command = std::process::Command::new(exe);
    command.arg(FLAG).env_clear();
    if let Some(lib) = std::env::var_os("SCRIBE_LIBPCAP") {
        command.env("SCRIBE_LIBPCAP", lib);
    }
    let child = command
        .stdin(std::process::Stdio::from(OwnedFd::from(theirs)))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .spawn()?;
    Ok(Arc::new(HelperClient {
        stream: Mutex::new(ours),
        child: Mutex::new(Some(child)),
    }))
}

/// What the helper process does as root on this system.
#[cfg(target_os = "macos")]
struct OsPrivileged {
    table: Option<Box<dyn SocketTable>>,
    /// The interface of the capture handed over last; removed with the next one and at the end.
    tap: Option<scribe_sensor_pcap::pktap::Tap>,
}

#[cfg(target_os = "macos")]
impl Privileged for OsPrivileged {
    fn snapshot(&mut self) -> io::Result<Vec<SocketEntry>> {
        match &mut self.table {
            Some(t) => t.snapshot(),
            None => Err(io::Error::other("no socket table on this system")),
        }
    }

    fn process_path(&self, pid: u32) -> Option<String> {
        self.table.as_ref()?.process_path(pid)
    }

    fn open_capture(&mut self, interface: Option<&str>) -> Result<HandOver, SensorError> {
        let mut opened = scribe_sensor_pcap::bpf::open_for_handover(interface)?;
        self.tap = opened.tap.take();
        Ok(opened)
    }

    fn tcp_stats(&self) -> io::Result<Vec<u8>> {
        sysctl_bytes(c"net.inet.tcp.stats")
    }
}

/// A sysctl's value as bytes, at most [`MAX_RAW`].
#[cfg(target_os = "macos")]
fn sysctl_bytes(name: &std::ffi::CStr) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_RAW];
    let mut len = buf.len();
    // SAFETY: a NUL-terminated name and a buffer of `len` bytes the kernel writes at most `len`
    // of; no new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len);
    Ok(buf)
}

/// `scribed --privileged-helper`: serve requests on standard input until it closes.
pub fn run() -> std::process::ExitCode {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("scribed: {FLAG} must run as root (scribed starts it itself)");
        return std::process::ExitCode::from(2);
    }
    // SAFETY: fd 0 is the socket pair end scribed gave us; nothing else owns it.
    let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(0) });
    #[cfg(target_os = "macos")]
    let result = {
        let mut privileged = OsPrivileged {
            table: scribe_process::os_table(),
            tap: None,
        };
        serve(stream, &mut privileged)
    };
    #[cfg(not(target_os = "macos"))]
    let result: io::Result<()> = {
        drop(stream);
        Err(io::Error::other("the privileged helper is for macOS"))
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("scribed: privileged helper: {e}");
            std::process::ExitCode::from(1)
        }
    }
}
