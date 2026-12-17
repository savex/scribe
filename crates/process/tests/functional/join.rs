//! FUN-SN05: `scribe_process::join`, the match of native sensors' connection reports with packet
//! observations (eBPF records on Linux, ETW events on Windows).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use scribe_core::{FlowKind, Observation};
use scribe_process::join::{Connection, Joiner, Owners, OWNER_TTL};
use scribe_process::Transport;
use scribe_test_support::{flow, FakeClock};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn record(transport: Transport, pid: u32, src: &str, dst: &str) -> Connection {
    Connection {
        transport,
        src: addr(src),
        dst: addr(dst),
        pid,
        uid: Some(1000),
        name: Some(format!("app{pid}")),
        path: None,
    }
}

fn owners() -> (Owners, Arc<FakeClock>, Arc<std::sync::Mutex<u32>>) {
    let clock = Arc::new(FakeClock::at_unix(1_800_000_000));
    let reads = Arc::new(std::sync::Mutex::new(0));
    let counted = reads.clone();
    let exe = Box::new(move |pid: u32| {
        *counted.lock().unwrap() += 1;
        (pid != 0).then(|| format!("/opt/app{pid}/bin/app"))
    });
    (Owners::new(clock.clone(), exe), clock, reads)
}

#[test]
fn tcp_flows_match_by_their_exact_addresses_and_transport() {
    let (mut o, _, _) = owners();
    o.record(&record(
        Transport::Tcp,
        42,
        "10.0.0.2:50001",
        "192.0.2.10:443",
    ));
    let owner = o
        .lookup(
            Transport::Tcp,
            addr("10.0.0.2:50001"),
            addr("192.0.2.10:443"),
        )
        .unwrap();
    assert_eq!(
        (owner.pid, owner.uid, owner.name.as_deref()),
        (42, Some(1000), Some("app42"))
    );
    assert_eq!(owner.path.as_deref(), Some("/opt/app42/bin/app"));
    assert!(o
        .lookup(
            Transport::Udp,
            addr("10.0.0.2:50001"),
            addr("192.0.2.10:443")
        )
        .is_none());
    assert!(o
        .lookup(
            Transport::Tcp,
            addr("10.0.0.2:50001"),
            addr("192.0.2.11:443")
        )
        .is_none());
}

#[test]
fn an_unbound_udp_socket_matches_by_port_and_mapped_addresses_by_ipv4() {
    let (mut o, _, _) = owners();
    o.record(&record(Transport::Udp, 7, "0.0.0.0:53001", "192.0.2.53:53"));
    o.record(&record(
        Transport::Udp,
        8,
        "[::]:53002",
        "[2001:db8::53]:53",
    ));
    let pid = |o: &mut Owners, src: &str, dst: &str| {
        o.lookup(Transport::Udp, addr(src), addr(dst))
            .map(|x| x.pid)
    };
    assert_eq!(pid(&mut o, "10.0.0.2:53001", "192.0.2.53:53"), Some(7));
    assert_eq!(
        pid(&mut o, "[::ffff:10.0.0.2]:53001", "[::ffff:192.0.2.53]:53"),
        Some(7)
    );
    assert_eq!(pid(&mut o, "[fd00::2]:53002", "[2001:db8::53]:53"), Some(8));
    assert_eq!(pid(&mut o, "10.0.0.2:53001", "192.0.2.54:53"), None);
}

#[test]
fn observations_get_the_owner_unless_the_sensor_knew_it() {
    let (mut o, _, _) = owners();
    o.record(&record(
        Transport::Tcp,
        42,
        "10.0.0.2:50001",
        "192.0.2.10:443",
    ));
    let mut obs = flow("192.0.2.10:443").observe();
    obs.event.src = addr("10.0.0.2:50001");
    obs.event.kind = FlowKind::NewFlow;
    assert!(o.attribute(&mut obs));
    assert_eq!(obs.event.pid, Some(42));
    assert_eq!(
        obs.event.process_path.as_deref(),
        Some("/opt/app42/bin/app")
    );

    let mut known = flow("192.0.2.10:443")
        .process(5, "/usr/bin/known")
        .observe();
    known.event.src = addr("10.0.0.2:50001");
    assert!(o.attribute(&mut known));
    assert_eq!(known.event.pid, Some(5));

    let mut stranger = flow("198.51.100.4:443").observe();
    assert!(!o.attribute(&mut stranger));
    assert_eq!(stranger.event.pid, None);
}

#[test]
fn owners_expire_after_the_ttl_unless_used() {
    let (mut o, clock, _) = owners();
    o.record(&record(Transport::Tcp, 1, "10.0.0.2:1", "192.0.2.10:443"));
    o.record(&record(Transport::Tcp, 2, "10.0.0.2:2", "192.0.2.10:443"));
    clock.advance(OWNER_TTL - Duration::from_secs(1));
    // Flow 1 stays in use.
    assert!(o
        .lookup(Transport::Tcp, addr("10.0.0.2:1"), addr("192.0.2.10:443"))
        .is_some());
    clock.advance(Duration::from_secs(2));
    o.record(&record(Transport::Tcp, 3, "10.0.0.2:3", "192.0.2.10:443"));
    assert_eq!(o.len(), 2, "flow 2 expired, 1 and 3 remain");
    assert!(o
        .lookup(Transport::Tcp, addr("10.0.0.2:2"), addr("192.0.2.10:443"))
        .is_none());
}

#[test]
fn a_busy_process_has_its_path_read_once_in_a_while() {
    let (mut o, clock, reads) = owners();
    for port in 1..=50 {
        o.record(&record(
            Transport::Tcp,
            9,
            &format!("10.0.0.2:{port}"),
            "192.0.2.10:443",
        ));
    }
    assert_eq!(*reads.lock().unwrap(), 1);
    clock.advance(Duration::from_secs(6));
    o.record(&record(Transport::Tcp, 9, "10.0.0.2:99", "192.0.2.10:443"));
    assert_eq!(
        *reads.lock().unwrap(),
        2,
        "read again: the pid may be reused"
    );
}

#[test]
fn a_reported_path_wins_and_exe_path_is_not_read() {
    let (mut o, _, reads) = owners();
    let mut r = record(Transport::Tcp, 77, "10.0.0.2:1", "192.0.2.10:443");
    r.path = Some("/usr/lib/other-user/app".into());
    o.record(&r);
    let owner = o
        .lookup(Transport::Tcp, addr("10.0.0.2:1"), addr("192.0.2.10:443"))
        .unwrap();
    assert_eq!(owner.path.as_deref(), Some("/usr/lib/other-user/app"));
    assert_eq!(*reads.lock().unwrap(), 0);
}

/// The hold of the Linux sensor; the join itself takes any.
const HOLD: Duration = Duration::from_millis(100);

fn joiner() -> (Joiner, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::at_unix(1_800_000_000));
    let owners = Owners::new(clock.clone(), Box::new(|pid| Some(format!("/bin/p{pid}"))));
    (Joiner::new(owners, clock.clone(), HOLD), clock)
}

fn new_flow(src: &str, dst: &str) -> Observation {
    let mut o = flow(dst).observe();
    o.event.src = addr(src);
    o.event.kind = FlowKind::NewFlow;
    o
}

fn udp_record(pid: u32, src: &str, dst: &str) -> Connection {
    Connection {
        transport: Transport::Udp,
        src: addr(src),
        dst: addr(dst),
        pid,
        uid: Some(0),
        name: Some("dig".into()),
        path: None,
    }
}

#[test]
fn an_observation_waits_for_a_late_record_and_keeps_its_place() {
    let (mut j, clock) = joiner();
    let mut early = new_flow("10.0.0.2:53001", "192.0.2.53:53");
    early.event.proto = scribe_core::Protocol::Udp;
    let mut later = new_flow("10.0.0.2:53002", "192.0.2.54:53");
    later.event.proto = scribe_core::Protocol::Udp;
    assert!(j.push(vec![early, later]).is_empty(), "no owner yet: held");
    assert_eq!(j.held(), 2);

    // The record of the second flow arrives first: it still waits behind the first.
    j.record(&udp_record(8, "0.0.0.0:53002", "192.0.2.54:53"));
    assert!(j.ready().is_empty());
    j.record(&udp_record(7, "0.0.0.0:53001", "192.0.2.53:53"));
    let out = j.ready();
    let pids: Vec<Option<u32>> = out.iter().map(|o| o.event.pid).collect();
    assert_eq!(pids, [Some(7), Some(8)]);
    assert_eq!(out[0].event.process_path.as_deref(), Some("/bin/p7"));
    assert_eq!(j.held(), 0);
    clock.advance(Duration::from_secs(1));
    let s = j.stats();
    assert_eq!((s.attributed, s.missed), (2, 0));
}

#[test]
fn without_a_record_an_observation_goes_out_after_the_hold() {
    let (mut j, clock) = joiner();
    assert!(j
        .push(vec![new_flow("10.0.0.2:1", "192.0.2.10:443")])
        .is_empty());
    clock.advance(HOLD - Duration::from_millis(1));
    assert!(j.ready().is_empty());
    clock.advance(Duration::from_millis(1));
    let out = j.ready();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].event.pid, None);
    let s = j.stats();
    assert_eq!((s.attributed, s.missed), (0, 1));
}

/// A longer hold while the source warms up (a new ETW session's first events come late), then
/// the usual one, also for what is already held.
#[test]
fn the_hold_can_change_while_observations_wait() {
    let (mut j, clock) = joiner();
    j.set_hold(HOLD * 3);
    assert!(j
        .push(vec![new_flow("10.0.0.2:1", "192.0.2.10:443")])
        .is_empty());
    clock.advance(HOLD * 2);
    assert!(j.ready().is_empty(), "still within the longer hold");
    j.set_hold(HOLD);
    assert_eq!(j.ready().len(), 1, "past the usual hold: out");
}

#[test]
fn dns_answers_and_known_processes_pass_at_once_and_flush_empties_the_queue() {
    let (mut j, _) = joiner();
    let mut dns = flow("10.0.0.2:53001").observe();
    dns.event.kind = FlowKind::DnsResponse;
    let known = flow("192.0.2.10:443")
        .process(5, "/usr/bin/known")
        .observe();
    let out = j.push(vec![dns, known]);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].event.pid, None, "DNS answers get no process");

    assert!(j
        .push(vec![new_flow("10.0.0.2:2", "192.0.2.10:443")])
        .is_empty());
    assert_eq!(j.flush().len(), 1);
    assert_eq!(j.held(), 0);
}

#[test]
fn retransmits_pass_at_once_but_stay_behind_a_held_flow() {
    let (mut j, clock) = joiner();
    let mut retransmit = flow("192.0.2.10:443").observe();
    retransmit.event.kind = FlowKind::Retransmit;
    assert_eq!(
        j.push(vec![retransmit.clone()]).len(),
        1,
        "nothing to wait for"
    );

    // Behind a new flow still waiting for its process, it waits too: modules see the flow first.
    assert!(j
        .push(vec![new_flow("10.0.0.2:3", "192.0.2.10:443"), retransmit])
        .is_empty());
    clock.advance(HOLD);
    let out = j.ready();
    let kinds: Vec<_> = out.iter().map(|o| o.event.kind).collect();
    assert_eq!(kinds, [FlowKind::NewFlow, FlowKind::Retransmit]);
    assert_eq!(
        (j.stats().attributed, j.stats().missed),
        (0, 1),
        "not counted as a flow"
    );
}
