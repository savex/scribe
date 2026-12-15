//! The macOS privilege split's helper protocol, served in a thread with a fake for what the
//! helper does as root (the real helper needs root and runs in the macOS install checks).

use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Duration;

use scribe_core::{FlowKind, Observation, Sensor, SensorError};
use scribe_daemon::helper::{serve, HelperClient, Privileged, MAX_REQUEST};
use scribe_process::{SocketEntry, Transport};
use scribe_sensor_pcap::bpf::HandOver;
use scribe_sensor_pcap::PcapSensor;
use scribe_test_support::packets::TcpFlow;

const ETHERNET: i32 = 1;

/// What the helper would do as root: a fixed table, and a pipe of BPF records as the device.
struct Fake {
    table: Vec<SocketEntry>,
    open: Result<Vec<u8>, SensorError>,
    opened: usize,
}

impl Privileged for Fake {
    fn snapshot(&mut self) -> io::Result<Vec<SocketEntry>> {
        Ok(self.table.clone())
    }

    fn process_path(&self, pid: u32) -> Option<String> {
        (pid == 4242).then(|| "/Applications/Example.app/Contents/MacOS/Example".into())
    }

    fn open_capture(&mut self, interface: Option<&str>) -> Result<HandOver, SensorError> {
        self.opened += 1;
        let records = match &self.open {
            Ok(r) => r.clone(),
            Err(SensorError::Permission(m)) => return Err(SensorError::Permission(m.clone())),
            Err(e) => return Err(SensorError::Io(io::Error::other(e.to_string()))),
        };
        let (read_end, mut write_end) = io::pipe()?;
        write_end.write_all(&records)?;
        let fd: OwnedFd = read_end.into();
        non_blocking(&fd);
        Ok(HandOver {
            fd,
            device: interface.unwrap_or("en0").into(),
            local: vec!["192.0.2.10".parse().unwrap()],
            linktype: ETHERNET,
            buffer_len: 4096,
        })
    }
}

fn non_blocking(fd: &OwnedFd) {
    // SAFETY: setting a flag on a descriptor we own.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

/// One macOS `bpf_hdr` record around `frame`.
fn record(frame: &[u8]) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend_from_slice(&1_700_000_000u32.to_ne_bytes());
    r.extend_from_slice(&0u32.to_ne_bytes());
    r.extend_from_slice(&(frame.len() as u32).to_ne_bytes());
    r.extend_from_slice(&(frame.len() as u32).to_ne_bytes());
    r.extend_from_slice(&18u16.to_ne_bytes());
    r.extend_from_slice(frame);
    while r.len() % 4 != 0 {
        r.push(0);
    }
    r
}

fn helper(
    fake: Fake,
) -> (
    std::sync::Arc<HelperClient>,
    std::thread::JoinHandle<(Fake, io::Result<()>)>,
) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let mut fake = fake;
        let result = serve(theirs, &mut fake);
        (fake, result)
    });
    (HelperClient::on(ours), thread)
}

fn fake(open: Result<Vec<u8>, SensorError>) -> Fake {
    Fake {
        table: vec![SocketEntry {
            transport: Transport::Tcp,
            local: "192.0.2.10:50000".parse().unwrap(),
            remote: Some("198.51.100.7:443".parse().unwrap()),
            pid: 4242,
        }],
        open,
        opened: 0,
    }
}

#[test]
fn the_socket_table_and_paths_come_from_the_helper() {
    let (client, thread) = helper(fake(Ok(Vec::new())));
    let mut table = client.table();
    let entries = table.snapshot().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].pid, 4242);
    assert_eq!(entries[0].transport, Transport::Tcp);
    assert_eq!(entries[0].remote, Some("198.51.100.7:443".parse().unwrap()));
    assert_eq!(
        table.process_path(4242).as_deref(),
        Some("/Applications/Example.app/Contents/MacOS/Example")
    );
    assert_eq!(table.process_path(1), None);
    drop(table);
    drop(client);
    let (_, result) = thread.join().unwrap();
    result.expect("the helper ends cleanly when scribed closes its end");
}

#[test]
fn capture_runs_unprivileged_on_the_handed_over_descriptor() {
    let client: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let server: SocketAddr = "198.51.100.7:443".parse().unwrap();
    let records: Vec<u8> = TcpFlow::new(client, server)
        .handshake()
        .iter()
        .flat_map(|f| record(f))
        .collect();
    let (helper_client, thread) = helper(fake(Ok(records)));
    let mut sensor = PcapSensor::new(Some("en7".into())).with_opener(helper_client.opener());
    let (tx, rx) = mpsc::channel::<Observation>();
    sensor.start(tx.into()).unwrap();
    let flow = loop {
        let o = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("a flow from the handed-over capture");
        if o.event.kind == FlowKind::NewFlow {
            break o;
        }
    };
    assert_eq!(flow.event.src, client);
    assert_eq!(flow.event.dst_ip, server.ip());
    assert_eq!(flow.event.dst_port, 443);
    sensor.stop();

    // A restart (after hibernation) asks the helper again.
    let (tx, _rx) = mpsc::channel::<Observation>();
    sensor.start(tx.into()).unwrap();
    sensor.stop();
    drop(sensor);
    drop(helper_client);
    let (fake, result) = thread.join().unwrap();
    result.unwrap();
    assert_eq!(fake.opened, 2);
}

#[test]
fn a_refused_capture_keeps_its_kind() {
    let (client, _thread) = helper(fake(Err(SensorError::Permission(
        "/dev/bpf0: Permission denied".into(),
    ))));
    let err = client.open_capture(None).unwrap_err();
    assert!(
        matches!(&err, SensorError::Permission(m) if m.contains("/dev/bpf0")),
        "{err:?}"
    );
    // The connection still works after a failure.
    assert_eq!(client.snapshot().unwrap().len(), 1);
}

#[test]
fn the_helper_refuses_oversized_requests() {
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || serve(theirs, &mut fake(Ok(Vec::new()))));
    let len = u32::try_from(MAX_REQUEST + 1).unwrap();
    ours.write_all(&len.to_be_bytes()).unwrap();
    let err = thread.join().unwrap().unwrap_err();
    assert!(err.to_string().contains("at most"), "{err}");
}

#[test]
fn a_helper_that_has_gone_is_an_error_not_a_hang() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    drop(theirs);
    let client = HelperClient::on(ours);
    assert!(client.snapshot().is_err());
    assert_eq!(client.process_path(4242), None);
    assert!(matches!(client.open_capture(None), Err(SensorError::Io(_))));
}

#[test]
fn the_helper_flag_refuses_to_run_without_root() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return; // as root it would serve standard input; the install checks cover that
    }
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_scribed"))
        .arg("--privileged-helper")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("must run as root"));
}
