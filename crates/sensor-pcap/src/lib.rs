//! Fallback sensor on every OS: libpcap (Linux, macOS) or Npcap (Windows), loaded at run time
//! ([`ffi`]). It sees packets, not processes, so flows carry no pid or path, except on macOS
//! through scribed's root helper, where the kernel names each packet's program ([`pktap`]).
//!
//! [`decode`] turns frames into TCP / UDP packets, [`flows`] turns packets into observations, and
//! [`file`] reads pcap files so captures and fixtures replay through the same code.

pub mod bpf;
pub mod decode;
pub mod ffi;
pub mod file;
pub mod flows;
pub mod pktap;

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use scribe_core::{Clock, Observation, Sensor, SensorError, SystemClock};

use crate::ffi::{Device, Lib, Next, OpenError};
use crate::flows::{FlowTracker, TrackerOptions};

/// Pick the devices to capture on and the local addresses that make a flow outgoing.
///
/// `wanted` names devices, each of which must exist; empty = automatic: Linux's `any` (every
/// interface) when present, else every device that is up, not loopback, not reported disconnected
/// and has an address other than a link-local one (a PC can send through more than one adapter:
/// two Ethernet ports on one network split the traffic between them); failing that, the first
/// that is up, not loopback and has any address. (Npcap lists unplugged Bluetooth and Wi-Fi
/// adapters, up and running with a 169.254 address, before the Ethernet ones: picking one of them
/// captured nothing.) Local addresses are those of every device, so flows from any interface of
/// this machine count as outgoing.
pub fn choose_devices(
    devices: &[Device],
    wanted: &[String],
) -> Result<(Vec<String>, Vec<IpAddr>), String> {
    let local: Vec<IpAddr> = devices
        .iter()
        .flat_map(|d| d.addresses.iter().copied())
        .collect();
    let wanted: Vec<&str> = wanted
        .iter()
        .map(|w| w.trim())
        .filter(|w| !w.is_empty())
        .collect();
    if !wanted.is_empty() {
        let mut names = Vec::new();
        for w in wanted {
            let d = devices.iter().find(|d| d.name == w).ok_or_else(|| {
                let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
                format!("no capture device \"{w}\" (devices: {})", names.join(", "))
            })?;
            if !names.contains(&d.name) {
                names.push(d.name.clone());
            }
        }
        return Ok((names, local));
    }
    if let Some(any) = devices.iter().find(|d| d.name == "any") {
        return Ok((vec![any.name.clone()], local));
    }
    let connected: Vec<String> = devices
        .iter()
        .filter(|d| d.is_capturable())
        .map(|d| d.name.clone())
        .collect();
    if !connected.is_empty() {
        return Ok((connected, local));
    }
    devices
        .iter()
        .find(|d| d.is_up() && !d.is_loopback() && !d.addresses.is_empty())
        .map(|d| (vec![d.name.clone()], local.clone()))
        .ok_or_else(|| "no capture device is up with an address".to_owned())
}

/// One device to capture on (macOS's helper hands over one descriptor): the one named, or the
/// first that [`choose_devices`] picks.
pub fn choose_device(
    devices: &[Device],
    wanted: Option<&str>,
) -> Result<(String, Vec<IpAddr>), String> {
    let wanted: Vec<String> = wanted.into_iter().map(str::to_owned).collect();
    let (names, local) = choose_devices(devices, &wanted)?;
    let first = names.into_iter().next().ok_or("no capture device")?;
    Ok((first, local))
}

struct Running {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    /// The devices captured on.
    devices: Vec<String>,
}

/// Opens the capture in another process and hands the BPF descriptor over (macOS privilege
/// split: `scribed`'s root helper). Gets the first configured interface.
#[cfg(unix)]
pub type Opener =
    Arc<dyn Fn(Option<&str>) -> Result<bpf::HandOver, SensorError> + Send + Sync + 'static>;

/// What the capture thread reads from.
enum Capture {
    Pcap(ffi::Handle),
    #[cfg(unix)]
    Bpf(bpf::BpfReader),
}

impl Capture {
    fn read(&mut self) -> Next<'_> {
        match self {
            Capture::Pcap(h) => h.read(),
            #[cfg(unix)]
            Capture::Bpf(r) => r.read(),
        }
    }

    /// Nothing waiting: pause up to 20 ms, which keeps the loop cheap and `stop` quick. A
    /// handed-over descriptor ends the pause with the next packet, so the program it names is
    /// looked up before it ends.
    fn pause(&self) {
        const PAUSE: Duration = Duration::from_millis(20);
        match self {
            Capture::Pcap(_) => std::thread::sleep(PAUSE),
            #[cfg(unix)]
            Capture::Bpf(r) => r.wait(PAUSE),
        }
    }
}

pub struct PcapSensor {
    /// Capture devices; empty = automatic ([`choose_devices`]).
    pub interfaces: Vec<String>,
    payload: bool,
    programs: Option<flows::Programs>,
    clock: Arc<dyn Clock>,
    #[cfg(unix)]
    opener: Option<Opener>,
    running: Option<Running>,
}

impl PcapSensor {
    /// One named device, or automatic (`None` or empty).
    pub fn new(interface: Option<String>) -> Self {
        Self::with_interfaces(interface.into_iter().collect())
    }

    /// The devices named (empty = automatic: every connected adapter).
    pub fn with_interfaces(interfaces: Vec<String>) -> Self {
        Self {
            interfaces,
            payload: true,
            programs: None,
            clock: Arc::new(SystemClock),
            #[cfg(unix)]
            opener: None,
            running: None,
        }
    }

    /// Take the capture from `opener` instead of opening it here (every start, restarts after
    /// hibernation included).
    #[cfg(unix)]
    pub fn with_opener(mut self, opener: Opener) -> Self {
        self.opener = Some(opener);
        self
    }

    /// Report the program of each flow where the capture names it: its pid, and the path `programs`
    /// finds or else the kernel's short process name.
    pub fn with_programs(mut self, programs: flows::Programs) -> Self {
        self.programs = Some(programs);
        self
    }
}

/// Captures opened: (capture, device, link type) each, and the local addresses.
type Opened = (Vec<(Capture, String, i32)>, Vec<IpAddr>);

impl PcapSensor {
    /// Open the devices here: (capture, device, link type) each, and the local addresses. A device
    /// that can't be opened is skipped with a warning while another one opens.
    fn open_here(&self) -> Result<Opened, SensorError> {
        let lib = Lib::load().map_err(|e| SensorError::Io(std::io::Error::other(e)))?;
        let devices = lib
            .devices()
            .map_err(|e| SensorError::Io(std::io::Error::other(e)))?;
        let (names, local) = choose_devices(&devices, &self.interfaces)
            .map_err(|e| SensorError::Io(std::io::Error::other(e)))?;
        let mut open = Vec::new();
        let mut first_error = None;
        for device in names {
            match lib.open(&device) {
                Ok(handle) => {
                    let linktype = handle.linktype();
                    open.push((Capture::Pcap(handle), device, linktype));
                }
                Err(e) => {
                    let e = match e {
                        OpenError::Permission(m) => {
                            SensorError::Permission(format!("{device}: {m}"))
                        }
                        OpenError::Other(m) => {
                            SensorError::Io(std::io::Error::other(format!("{device}: {m}")))
                        }
                    };
                    tracing::warn!(device = %device, "cannot capture on {device}: {e}");
                    first_error.get_or_insert(e);
                }
            }
        }
        match (open.is_empty(), first_error) {
            (true, Some(e)) => Err(e),
            _ => Ok((open, local)),
        }
    }

    fn open(&self) -> Result<Opened, SensorError> {
        #[cfg(unix)]
        if let Some(opener) = &self.opener {
            let h = opener(self.interfaces.first().map(String::as_str))?;
            let reader = bpf::BpfReader::new(h.fd, h.buffer_len);
            return Ok((vec![(Capture::Bpf(reader), h.device, h.linktype)], h.local));
        }
        self.open_here()
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl Sensor for PcapSensor {
    fn name(&self) -> &'static str {
        "pcap"
    }

    fn has_process_info(&self) -> bool {
        false
    }

    fn set_payload(&mut self, needed: bool) {
        self.payload = needed;
    }

    fn interfaces(&self) -> Vec<scribe_core::Interface> {
        let Ok(devices) = Lib::load().and_then(|lib| lib.devices()) else {
            return Vec::new();
        };
        // A capture that ended by itself (its adapter went away) captures nothing any more.
        let captured: Vec<&str> = self.running.as_ref().map_or_else(Vec::new, |r| {
            r.devices
                .iter()
                .zip(&r.threads)
                .filter(|(_, t)| !t.is_finished())
                .map(|(d, _)| d.as_str())
                .collect()
        });
        devices
            .iter()
            .filter(|d| !d.is_loopback() && d.name != "any")
            .map(|d| scribe_core::Interface {
                name: d.name.clone(),
                description: d.description.clone(),
                addresses: d.addresses.clone(),
                connected: d.is_capturable(),
                captured: captured.contains(&d.name.as_str()) || captured.contains(&"any"),
            })
            .collect()
    }

    fn set_interfaces(&mut self, names: Vec<String>) -> bool {
        self.interfaces = names;
        true
    }

    fn start(&mut self, out: scribe_core::ObservationSender) -> Result<(), SensorError> {
        if self.running.is_some() {
            return Ok(());
        }
        let (captures, local) = self.open()?;
        for (_, device, linktype) in &captures {
            if !decode::supported(*linktype) {
                return Err(SensorError::Io(std::io::Error::other(format!(
                    "{device}: link type {linktype} is not supported"
                ))));
            }
        }
        let devices: Vec<String> = captures.iter().map(|(_, d, _)| d.clone()).collect();
        tracing::info!(
            devices = devices.len(),
            "packet capture on {}",
            devices.join(", ")
        );
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for (handle, device, linktype) in captures {
            let programs = self
                .programs
                .clone()
                .filter(|_| linktype == pktap::DLT_PKTAP);
            if programs.is_some() {
                tracing::info!("{device}: macOS names the program of each packet");
            }
            let opts = TrackerOptions {
                payload: self.payload,
                programs,
                local: local.clone(),
                ..TrackerOptions::default()
            };
            let spawned = spawn_capture(
                handle,
                device,
                linktype,
                opts,
                self.clock.clone(),
                out.clone(),
                stop.clone(),
            );
            match spawned {
                Ok(t) => threads.push(t),
                Err(e) => {
                    stop.store(true, Ordering::Relaxed);
                    for t in threads {
                        let _ = t.join();
                    }
                    return Err(SensorError::Io(e));
                }
            }
        }
        self.running = Some(Running {
            stop,
            threads,
            devices,
        });
        Ok(())
    }

    /// Stops capture and waits (about 20 ms) for the open flows to be closed.
    fn stop(&mut self) {
        if let Some(r) = self.running.take() {
            r.stop.store(true, Ordering::Relaxed);
            for t in r.threads {
                let _ = t.join();
            }
        }
    }
}

/// One device's capture thread: its own flow tracker (a connection's packets all go through one
/// adapter), observations into the shared `out`.
fn spawn_capture(
    mut handle: Capture,
    device: String,
    linktype: i32,
    opts: TrackerOptions,
    clock: Arc<dyn Clock>,
    out: scribe_core::ObservationSender,
    stopping: Arc<AtomicBool>,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name(format!("scribe-pcap-{device}"))
        .spawn(move || {
            let mut tracker = FlowTracker::new(opts);
            let mut last_tick = clock.now();
            let send = |obs: Vec<Observation>| obs.into_iter().all(|o| out.send(o).is_ok());
            while !stopping.load(Ordering::Relaxed) {
                let mut idle = false;
                let batch = match handle.read() {
                    Next::Packet { ts, data } => match decode::decode(linktype, data, ts) {
                        Some(p) => tracker.push(&p),
                        None => Vec::new(),
                    },
                    Next::Timeout => {
                        idle = true;
                        Vec::new()
                    }
                    Next::Error(e) => {
                        tracing::warn!(device = %device, "packet capture stopped: {e}");
                        break;
                    }
                };
                if idle {
                    handle.pause();
                }
                if !send(batch) {
                    break; // the daemon is gone
                }
                let now = clock.now();
                if now.duration_since(last_tick).unwrap_or(Duration::ZERO)
                    >= Duration::from_millis(250)
                {
                    last_tick = now;
                    if !send(tracker.tick(now)) {
                        break;
                    }
                }
            }
            send(tracker.flush());
        })
}

impl Drop for PcapSensor {
    fn drop(&mut self) {
        self.stop();
    }
}
