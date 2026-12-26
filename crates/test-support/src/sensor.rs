use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::{
    FlowEvent, FlowKind, Interface, Notes, Observation, Protocol, Security, Sensor, SensorError,
};

use crate::packets::http;

/// Sensor that replays a fixed list of observations each time it is started.
pub struct FakeSensor {
    observations: Vec<Observation>,
    has_process_info: bool,
    running: bool,
    starts: usize,
    /// Starts that still fail ([`FakeSensor::failing_starts`]).
    failures: usize,
    /// Adapters as `(name, connected)`; none = a sensor with nothing to choose.
    adapters: Vec<(String, bool)>,
    /// The adapters chosen (`set_interfaces`); empty = every connected one.
    chosen: Vec<String>,
}

impl FakeSensor {
    /// Events without payload bytes.
    pub fn new(events: Vec<FlowEvent>) -> Self {
        Self::from_observations(events.into_iter().map(Observation::new).collect())
    }

    pub fn from_observations(observations: Vec<Observation>) -> Self {
        Self {
            observations,
            has_process_info: true,
            running: false,
            starts: 0,
            failures: 0,
            adapters: Vec::new(),
            chosen: Vec::new(),
        }
    }

    /// Adapters to list and choose from, as `(name, connected)`.
    pub fn with_adapters(mut self, adapters: &[(&str, bool)]) -> Self {
        self.adapters = adapters
            .iter()
            .map(|(n, c)| ((*n).to_owned(), *c))
            .collect();
        self
    }

    /// Fail the first `n` starts, as when no adapter is up yet.
    pub fn failing_starts(mut self, n: usize) -> Self {
        self.failures = n;
        self
    }

    /// Behave like the pcap fallback, which cannot attribute flows to processes.
    pub fn without_process_info(mut self) -> Self {
        self.has_process_info = false;
        self
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    /// How often `start` was called (sensors must start again after `stop`).
    pub fn starts(&self) -> usize {
        self.starts
    }
}

impl Sensor for FakeSensor {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn has_process_info(&self) -> bool {
        self.has_process_info
    }

    fn start(&mut self, out: scribe_core::ObservationSender) -> Result<(), SensorError> {
        self.starts += 1;
        if self.failures > 0 {
            self.failures -= 1;
            return Err(SensorError::Io(std::io::Error::other(
                "no capture device is up with an address",
            )));
        }
        self.running = true;
        for observation in &self.observations {
            if out.send(observation.clone()).is_err() {
                break; // receiver gone; the test is over
            }
        }
        Ok(())
    }

    fn stop(&mut self) {
        self.running = false;
    }

    fn interfaces(&self) -> Vec<Interface> {
        self.adapters
            .iter()
            .map(|(name, connected)| Interface {
                name: name.clone(),
                description: format!("{name} adapter"),
                addresses: Vec::new(),
                connected: *connected,
                captured: self.running
                    && if self.chosen.is_empty() {
                        *connected
                    } else {
                        self.chosen.contains(name)
                    },
            })
            .collect()
    }

    fn set_interfaces(&mut self, names: Vec<String>) -> bool {
        if self.adapters.is_empty() {
            return false;
        }
        self.chosen = names;
        true
    }
}

/// Start building a flow event to `dst` (e.g. `"198.51.100.7:8443"` or `"[2001:db8::1]:443"`).
pub fn flow(dst: &str) -> FlowBuilder {
    let dst: SocketAddr = dst.parse().expect("flow(): dst must be ip:port");
    FlowBuilder {
        event: FlowEvent {
            ts: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            pid: None,
            process_path: None,
            proto: Protocol::Tcp,
            src: SocketAddr::from(([10, 0, 0, 2], 50000)),
            dst_ip: dst.ip(),
            dst_port: dst.port(),
            hostname: None,
            ech: false,
            notes: Notes::new(),
            conn_type: None,
            security: Security::Unknown,
            bytes_out: 0,
            kind: FlowKind::NewFlow,
        },
        head: None,
    }
}

#[derive(Debug, Clone)]
pub struct FlowBuilder {
    event: FlowEvent,
    head: Option<Vec<u8>>,
}

impl FlowBuilder {
    pub fn host(mut self, name: &str) -> Self {
        self.event.hostname = Some(name.into());
        self
    }

    pub fn process(mut self, pid: u32, path: &str) -> Self {
        self.event.pid = Some(pid);
        self.event.process_path = Some(path.into());
        self
    }

    pub fn at(mut self, ts: SystemTime) -> Self {
        self.event.ts = ts;
        self
    }

    pub fn after(mut self, offset: Duration) -> Self {
        self.event.ts += offset;
        self
    }

    pub fn tls(mut self) -> Self {
        self.event.security = Security::Tls;
        self
    }

    pub fn plaintext(mut self) -> Self {
        self.event.security = Security::Plaintext;
        self
    }

    pub fn udp(mut self) -> Self {
        self.event.proto = Protocol::Udp;
        self
    }

    pub fn quic(mut self) -> Self {
        self.event.proto = Protocol::Quic;
        self.event.security = Security::Quic;
        self
    }

    pub fn bytes(mut self, bytes_out: u64) -> Self {
        self.event.bytes_out = bytes_out;
        self
    }

    /// TLS with Encrypted Client Hello: `host` is the outer public name.
    pub fn ech(mut self) -> Self {
        self.event.security = Security::Tls;
        self.event.ech = true;
        self
    }

    /// Client bytes seen on an existing flow.
    pub fn payload(mut self, bytes: &[u8]) -> Self {
        self.event.kind = FlowKind::Payload;
        self.head = Some(bytes.to_vec());
        self
    }

    /// A plaintext HTTP GET for `url` (`http://host/path?query`) on an existing flow: the
    /// request bytes a sensor would pass on. Sets the host name from the URL.
    pub fn http_get(mut self, url: &str) -> Self {
        let rest = url
            .strip_prefix("http://")
            .expect("http_get(): url must start with http://");
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        self.event.security = Security::Plaintext;
        self.event.hostname = Some(host.into());
        self.payload(&http::get_request(host, path))
    }

    /// Attach a module note, as the module would.
    pub fn note(mut self, module: &str, value: serde_json::Value) -> Self {
        self.event.notes.insert(module, value);
        self
    }

    pub fn close(mut self) -> Self {
        self.event.kind = FlowKind::Close;
        self
    }

    pub fn build(self) -> FlowEvent {
        self.event
    }

    /// The event with its payload bytes, as a sensor reports it.
    pub fn observe(self) -> Observation {
        match &self.head {
            Some(bytes) => Observation::new(self.event.clone()).with_head(bytes),
            None => Observation::new(self.event),
        }
    }
}
