//! The sensor: device choice and the libpcap binding (live capture needs privileges and runs in
//! the sensor conformance suite).

use std::net::IpAddr;

use scribe_core::Sensor;
use scribe_sensor_pcap::ffi::{
    Device, Lib, PCAP_IF_CONNECTION_STATUS_DISCONNECTED, PCAP_IF_LOOPBACK, PCAP_IF_RUNNING,
    PCAP_IF_UP,
};
use scribe_sensor_pcap::PcapSensor;
use scribe_sensor_pcap::{choose_device, choose_devices};

fn device(name: &str, flags: u32, addresses: &[&str]) -> Device {
    Device {
        name: name.into(),
        description: String::new(),
        flags,
        addresses: addresses
            .iter()
            .map(|a| a.parse::<IpAddr>().unwrap())
            .collect(),
    }
}

const UP: u32 = PCAP_IF_UP | PCAP_IF_RUNNING;

#[test]
fn any_wins_then_the_first_real_interface() {
    let devices = vec![
        device("lo0", UP | PCAP_IF_LOOPBACK, &["127.0.0.1"]),
        device("utun0", UP, &[]),
        device("en0", UP, &["192.0.2.5", "2001:db8::5"]),
        device("en1", UP, &["198.51.100.5"]),
    ];
    let (name, local) = choose_device(&devices, None).unwrap();
    assert_eq!(name, "en0");
    assert_eq!(local.len(), 4, "every device's addresses are local");
    let mut with_any = devices.clone();
    with_any.push(device("any", UP, &[]));
    assert_eq!(choose_device(&with_any, None).unwrap().0, "any");
    assert_eq!(
        choose_device(&with_any, Some("")).unwrap().0,
        "any",
        "empty = automatic"
    );
}

#[test]
fn disconnected_and_link_local_only_devices_are_passed_over() {
    // As Npcap lists them on a Windows PC (2026-12-21): WAN miniports with no address, then
    // unplugged Bluetooth and Wi-Fi adapters "up and running" with a self-assigned address and the
    // disconnected status, then the Ethernet adapter that carries the traffic.
    const WIRELESS: u32 = 0x8;
    let off = UP | WIRELESS | PCAP_IF_CONNECTION_STATUS_DISCONNECTED;
    let devices = vec![
        device("NPF_wan", UP | 0x10, &[]),
        device("NPF_bluetooth", off, &["169.254.181.194", "fe80::1"]),
        device("NPF_wifi", off, &["169.254.95.251"]),
        device("NPF_ethernet", UP | 0x10, &["192.0.2.234", "2001:db8::234"]),
        device("NPF_Loopback", UP | PCAP_IF_LOOPBACK, &["127.0.0.1"]),
    ];
    assert_eq!(choose_device(&devices, None).unwrap().0, "NPF_ethernet");
    // Two Ethernet adapters on one network both carry traffic: automatic takes both.
    let mut two = devices.clone();
    two.insert(4, device("NPF_usb", UP | 0x10, &["192.0.2.233"]));
    assert_eq!(
        choose_devices(&two, &[]).unwrap().0,
        ["NPF_ethernet", "NPF_usb"]
    );
    // Named ones are taken as they are, each once, in the order given.
    let named: Vec<String> = ["NPF_usb", "NPF_wifi", "NPF_usb"].map(String::from).into();
    assert_eq!(
        choose_devices(&two, &named).unwrap().0,
        ["NPF_usb", "NPF_wifi"]
    );
    let err = choose_devices(&two, &["NPF_gone".to_owned()]).unwrap_err();
    assert!(err.contains("no capture device \"NPF_gone\""), "{err}");
    // A link-local address alone still beats nothing, without a status to go by.
    let only = vec![
        device("NPF_wan", UP, &[]),
        device("NPF_direct", UP, &["169.254.1.2"]),
    ];
    assert_eq!(choose_device(&only, None).unwrap().0, "NPF_direct");
}

#[test]
fn a_named_device_must_exist() {
    let devices = vec![device("lo0", UP | PCAP_IF_LOOPBACK, &["127.0.0.1"])];
    assert_eq!(choose_device(&devices, Some("lo0")).unwrap().0, "lo0");
    let err = choose_device(&devices, Some("eth9")).unwrap_err();
    assert!(
        err.contains("no capture device \"eth9\"") && err.contains("lo0"),
        "{err}"
    );
    let err = choose_device(&devices, None).unwrap_err();
    assert!(err.contains("no capture device is up"), "{err}");
}

#[test]
fn devices_with_no_flags_count_as_up() {
    // Older libpcap and Npcap don't set the UP / RUNNING flags.
    assert!(device("x", 0, &[]).is_up());
    assert!(!device("x", PCAP_IF_UP, &[]).is_up(), "up but not running");
}

#[test]
fn the_system_libpcap_loads_and_lists_devices() {
    let lib = match Lib::load() {
        Ok(lib) => lib,
        Err(e) => {
            // CI machines without libpcap / Npcap: nothing to check here.
            eprintln!("skipped: {e}");
            return;
        }
    };
    let devices = lib.devices().expect("pcap_findalldevs");
    assert!(!devices.is_empty(), "at least a loopback device");
    assert!(devices
        .iter()
        .any(|d| d.is_loopback() || d.name.starts_with("lo")));
}

#[test]
fn the_sensor_reports_no_process_info() {
    let mut s = PcapSensor::new(Some("lo0".into()));
    assert_eq!(s.name(), "pcap");
    assert!(!s.has_process_info());
    s.set_payload(false);
    s.stop(); // stopping a sensor that never started is fine
}

/// A capture that ended by itself (its adapter went away) isn't listed as capturing, so scribed
/// can tell and start it again. Skipped where libpcap or an adapter is missing.
#[cfg(unix)]
#[test]
fn a_capture_that_ended_is_not_listed_as_captured() {
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    use scribe_sensor_pcap::bpf::HandOver;

    let Some(adapter) = PcapSensor::new(None).interfaces().into_iter().next() else {
        return;
    };
    let name = adapter.name.clone();
    let mut sensor = PcapSensor::new(None).with_opener(Arc::new(move |_| {
        // Reading a write-only descriptor fails at once.
        let file = std::fs::File::options().write(true).open("/dev/null")?;
        Ok(HandOver {
            fd: file.into(),
            device: name.clone(),
            local: Vec::new(),
            linktype: scribe_sensor_pcap::decode::LINKTYPE_ETHERNET,
            buffer_len: 4096,
            tap: None,
        })
    }));
    let (tx, _rx) = mpsc::channel();
    sensor.start(tx.into()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while sensor.interfaces().iter().any(|i| i.captured) {
        assert!(Instant::now() < deadline, "still listed as captured");
        std::thread::sleep(Duration::from_millis(10));
    }
    sensor.stop();
}
