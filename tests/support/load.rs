//! Load run (plan phase 14, NFR-1 – NFR-3): the real pipeline of `scribed` (enrichment, modules,
//! policy, storage manager, SQLite) fed by [`LoadSensor`] at a fixed rate of new connections, while
//! this process measures CPU, resident memory and how long events take to reach the database.
//!
//! The traffic is generated, never captured: documentation addresses (`2001:db8::/32`,
//! `198.51.100.0/24`) and `example.com` / `example.net` names only. Used by the `scribe-load`
//! binary (full runs, `workfiles/load-test.md`) and by a short integration test.

use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use scribe_core::platform::DefaultPaths;
use scribe_core::{
    FlowEvent, FlowKind, Notes, Observation, Protocol, Security, Sensor, SensorError,
};
use scribe_daemon::config::{context, parse, resolve, HostFacts, Settings, Source};
use scribe_test_support::packets::dns::{self, Answer};
use scribe_test_support::packets::{http, quic, tls};
use serde::Serialize;

/// What to run.
#[derive(Debug, Clone)]
pub struct Options {
    /// New connections per second.
    pub rate: u32,
    /// How long the sensor produces traffic.
    pub duration: Duration,
    /// Distinct known host names (`s<n>.example.com`); popular ones are picked far more often.
    pub hosts: u32,
    /// Share of TLS connections to a host never seen before (`n<seq>.example.net`), 0–1.
    pub fresh: f64,
    /// Policy mode: `learn`, `caution` or `alert`.
    pub mode: String,
    /// Data directory; a temporary one when `None`.
    pub data_dir: Option<PathBuf>,
    /// Seed of the traffic generator, so runs are repeatable.
    pub seed: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            rate: 1_000,
            duration: Duration::from_secs(60),
            hosts: 1_000,
            fresh: 0.2,
            mode: "caution".into(),
            data_dir: None,
            seed: 1,
        }
    }
}

/// Counts of what the generator sent.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Sent {
    pub new_flows: u64,
    pub tls: u64,
    pub tls_fresh: u64,
    pub quic: u64,
    pub http: u64,
    pub raw_ip: u64,
    pub dot: u64,
    pub dns_responses: u64,
    pub closes: u64,
    /// Ticks (10 ms) on which the generator fell behind its schedule.
    pub late_ticks: u64,
}

/// The result of a run.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub rate: u32,
    pub duration_s: f64,
    pub sent: Sent,
    /// New flows reached per second (sent new flows / duration).
    pub achieved_rate: f64,
    /// New-flow rows in the events database at the end (closes only add bytes to host counters).
    pub stored_new_flows: u64,
    /// Hosts in the state store at the end.
    pub stored_hosts: u64,
    pub stored_alerts: u64,
    /// Sent new flows that never reached the database.
    pub lost_new_flows: u64,
    /// CPU of everything but the generator and the measuring thread, in % of one core over the
    /// run (includes start-up and the final drain). `None` where not measured (Windows).
    pub cpu_percent: Option<f64>,
    /// Highest resident memory of the process, MiB. Includes the generator's prepared packets
    /// (`generator_pool_mib`).
    pub peak_rss_mib: Option<f64>,
    /// Resident memory in the first and the last quarter of the run (median of the samples, at
    /// most 4,096 spread over the run), MiB.
    pub rss_first_quarter_mib: Option<f64>,
    pub rss_last_quarter_mib: Option<f64>,
    pub generator_pool_mib: f64,
    /// Age of the newest stored flow, sampled every 250 ms during the run, ms (1 ms buckets).
    pub lag_p50_ms: Option<u64>,
    pub lag_p99_ms: Option<u64>,
    pub lag_max_ms: Option<u64>,
    /// Time from the end of traffic until every flow was stored, ms.
    pub drain_ms: u64,
    pub events_db_mib: f64,
    pub state_db_mib: f64,
}

/// The rate of new connections NFR-2's CPU target applies to (specs, NFR-2).
pub const NFR2_RATE: u32 = 50;

impl Report {
    /// NFR targets this run missed, empty when all hold. NFR-1 (rate reached, nothing lost),
    /// NFR-2 (CPU < 2 % of one core, checked only at rates up to [`NFR2_RATE`]), NFR-3
    /// (memory < 100 MB), latency p99 < 1 s (test-approach, performance).
    pub fn misses(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.achieved_rate < f64::from(self.rate) * 0.98 {
            out.push(format!(
                "NFR-1: {:.0} new flows/s sent, target {}",
                self.achieved_rate, self.rate
            ));
        }
        if self.lost_new_flows > 0 {
            out.push(format!(
                "NFR-1: {} new flows not stored",
                self.lost_new_flows
            ));
        }
        if let Some(cpu) = self.cpu_percent.filter(|_| self.rate <= NFR2_RATE) {
            if cpu >= 2.0 {
                out.push(format!(
                    "NFR-2: CPU {cpu:.1} % of one core, target < 2 % at {NFR2_RATE} new flows/s"
                ));
            }
        }
        if let Some(rss) = self.peak_rss_mib {
            if rss * 1.048_576 >= 100.0 {
                out.push(format!("NFR-3: peak memory {rss:.1} MiB, target < 100 MB"));
            }
        }
        if let Some(p99) = self.lag_p99_ms {
            if p99 >= 1_000 {
                out.push(format!(
                    "latency: p99 {p99} ms to the database, target < 1 s"
                ));
            }
        }
        out
    }

    /// The report as aligned text lines.
    pub fn text(&self) -> String {
        let opt = |v: Option<f64>, unit: &str| {
            v.map_or("not measured".into(), |v| format!("{v:.1} {unit}"))
        };
        let ms = |v: Option<u64>| v.map_or("—".into(), |v| format!("{v} ms"));
        let s = &self.sent;
        format!(
            "rate          {} new flows/s for {:.0} s (reached {:.0}/s, {} late ticks)\n\
             sent          {} new flows: {} TLS ({} to new hosts), {} QUIC, {} HTTP, {} raw IP, {} DoT; {} DNS answers, {} closes\n\
             stored        {} new flows, {} hosts, {} alerts; lost {}\n\
             cpu           {} of one core\n\
             memory        peak {}, first quarter {}, last quarter {} (generator pool {:.1} MiB)\n\
             lag to db     p50 {}, p99 {}, max {}; drain {} ms\n\
             disk          events.db {:.1} MiB, state.db {:.1} MiB\n",
            self.rate,
            self.duration_s,
            self.achieved_rate,
            s.late_ticks,
            s.new_flows,
            s.tls,
            s.tls_fresh,
            s.quic,
            s.http,
            s.raw_ip,
            s.dot,
            s.dns_responses,
            s.closes,
            self.stored_new_flows,
            self.stored_hosts,
            self.stored_alerts,
            self.lost_new_flows,
            opt(self.cpu_percent, "%"),
            opt(self.peak_rss_mib, "MiB"),
            opt(self.rss_first_quarter_mib, "MiB"),
            opt(self.rss_last_quarter_mib, "MiB"),
            self.generator_pool_mib,
            ms(self.lag_p50_ms),
            ms(self.lag_p99_ms),
            ms(self.lag_max_ms),
            self.drain_ms,
            self.events_db_mib,
            self.state_db_mib,
        )
    }
}

/// Runs the pipeline under load and measures it.
pub fn run(opts: &Options) -> anyhow::Result<Report> {
    let temp;
    let dir: &Path = match &opts.data_dir {
        Some(d) => {
            std::fs::create_dir_all(d)?;
            d
        }
        None => {
            temp = tempfile::tempdir()?;
            temp.path()
        }
    };
    let settings = settings(dir, &opts.mode)?;
    let shared = Arc::new(Shared::default());
    let pool = Pool::new(opts.hosts);
    let pool_mib = pool.bytes() as f64 / 1_048_576.0;
    let sensor = LoadSensor {
        opts: opts.clone(),
        pool: Arc::new(pool),
        shared: shared.clone(),
        thread: None,
    };

    let self_cpu0 = thread_cpu();
    let cpu0 = process_cpu();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = std::thread::spawn(move || -> anyhow::Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        rt.block_on(scribe_daemon::app::serve_with(
            settings,
            Box::new(sensor),
            async {
                let _ = stop_rx.await;
            },
        ))
    });

    let events_db = dir.join("events.db");
    let started = Instant::now();
    // Both are allocated in full here, so measuring adds nothing to the memory it measures.
    let mut lags = LagHistogram::new();
    let mut rss = RssSamples::new(opts.duration + DRAIN_LIMIT, SAMPLE_TICK);
    let mut db: Option<rusqlite::Connection> = None;
    let mut traffic_end: Option<Instant> = None;
    let mut stored = 0;
    let mut last_id = 0;
    loop {
        std::thread::sleep(SAMPLE_TICK);
        if let Some(r) = current_rss() {
            rss.push(started.elapsed(), r);
        }
        if db.is_none() && events_db.exists() {
            db = rusqlite::Connection::open_with_flags(
                &events_db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .ok();
        }
        if let Some(conn) = &db {
            if let Ok((id, newest, new_flows)) = flow_rows(conn, last_id) {
                last_id = id.max(last_id);
                stored += new_flows;
                if traffic_end.is_none() {
                    if let Some(ts) = newest {
                        lags.record(now_ms().saturating_sub(ts));
                    }
                }
            }
        }
        let sent = *shared.sent.lock().unwrap();
        if traffic_end.is_none() && shared.done.load(Ordering::Acquire) {
            traffic_end = Some(Instant::now());
        }
        if let Some(end) = traffic_end {
            if stored >= sent.new_flows || end.elapsed() > DRAIN_LIMIT {
                break;
            }
        }
        if daemon.is_finished() {
            break;
        }
    }
    let drain = traffic_end.map_or(Duration::ZERO, |e| e.elapsed());
    let _ = stop_tx.send(());
    daemon
        .join()
        .map_err(|_| anyhow::anyhow!("the daemon thread panicked"))??;
    let cpu1 = process_cpu();
    let self_cpu1 = thread_cpu();

    let sent = *shared.sent.lock().unwrap();
    let gen_cpu = *shared.cpu.lock().unwrap();
    let duration = shared.elapsed.lock().unwrap().unwrap_or(opts.duration);
    let conn = rusqlite::Connection::open_with_flags(
        &events_db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let (_, _, stored_new) = flow_rows(&conn, 0)?;
    let stored_alerts = conn.query_row(
        "SELECT count(*) FROM events WHERE kind = 'alert'",
        [],
        |r| r.get::<_, i64>(0),
    )? as u64;
    let state = rusqlite::Connection::open_with_flags(
        dir.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let stored_hosts =
        state.query_row("SELECT count(*) FROM hosts", [], |r| r.get::<_, i64>(0))? as u64;

    let cpu_percent = match (cpu0, cpu1, self_cpu0, self_cpu1, gen_cpu) {
        (Some(a), Some(b), Some(sa), Some(sb), Some(g)) => {
            let daemon = (b - a).saturating_sub(sb - sa).saturating_sub(g);
            Some(daemon.as_secs_f64() * 100.0 / duration.as_secs_f64())
        }
        _ => None,
    };
    let total = started.elapsed();
    let quarter = |first: bool| {
        let (from, to) = if first {
            (Duration::ZERO, total / 4)
        } else {
            (total * 3 / 4, total)
        };
        rss.median(from, to).map(|b| b as f64 / 1_048_576.0)
    };
    let mib = |p: PathBuf| {
        let wal = p.with_extension("db-wal");
        let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
        (size(&p) + size(&wal)) as f64 / 1_048_576.0
    };
    Ok(Report {
        rate: opts.rate,
        duration_s: duration.as_secs_f64(),
        sent,
        achieved_rate: sent.new_flows as f64 / duration.as_secs_f64(),
        stored_new_flows: stored_new,
        stored_hosts,
        stored_alerts,
        lost_new_flows: sent.new_flows.saturating_sub(stored_new),
        cpu_percent,
        peak_rss_mib: peak_rss().map(|b| b as f64 / 1_048_576.0),
        rss_first_quarter_mib: quarter(true),
        rss_last_quarter_mib: quarter(false),
        generator_pool_mib: pool_mib,
        lag_p50_ms: lags.percentile(0.5),
        lag_p99_ms: lags.percentile(0.99),
        lag_max_ms: lags.max(),
        drain_ms: drain.as_millis() as u64,
        events_db_mib: mib(dir.join("events.db")),
        state_db_mib: mib(dir.join("state.db")),
    })
}

fn settings(dir: &Path, mode: &str) -> anyhow::Result<Settings> {
    let text = format!(
        "mode = '{mode}'\ndata_dir = '{}'\n[log]\nfile = ''\n[modules]\nenabled = ['url', 'encdns']\n",
        dir.display()
    );
    let source = Source::File("load.toml".into());
    let config = parse(&text, &source, &context()).map_err(|e| anyhow::anyhow!("{e}"))?;
    resolve(config, source, &DefaultPaths::current()?, &HostFacts)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("load settings")
}

/// Flow rows after row id `after`: (last row id, newest flow ts in ms, new-flow rows). Reading
/// only new rows keeps the measuring thread cheap.
fn flow_rows(conn: &rusqlite::Connection, after: i64) -> rusqlite::Result<(i64, Option<u64>, u64)> {
    conn.query_row(
        "SELECT coalesce(max(id), 0), max(ts), \
                coalesce(sum(json_extract(payload, '$.kind') = 'new_flow'), 0) \
         FROM events WHERE id > ?1 AND kind = 'flow'",
        [after],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                r.get::<_, i64>(2)? as u64,
            ))
        },
    )
}

/// How often the measuring thread samples memory and the newest stored flow.
const SAMPLE_TICK: Duration = Duration::from_millis(250);

/// How long the run waits after the traffic for every flow to be stored.
const DRAIN_LIMIT: Duration = Duration::from_secs(30);

/// Ages of the newest stored flow in 1 ms buckets up to 65.5 s (longer ones count in the last
/// bucket; the maximum stays exact). Fixed size (256 KiB), so a 24 h soak doesn't grow it.
pub struct LagHistogram {
    buckets: Vec<u32>,
    count: u64,
    max: Option<u64>,
}

impl LagHistogram {
    const BUCKETS: usize = 65_536;

    pub fn new() -> Self {
        Self {
            buckets: vec![0; Self::BUCKETS],
            count: 0,
            max: None,
        }
    }

    pub fn record(&mut self, ms: u64) {
        let i = (ms as usize).min(Self::BUCKETS - 1);
        self.buckets[i] = self.buckets[i].saturating_add(1);
        self.count += 1;
        self.max = Some(self.max.map_or(ms, |m| m.max(ms)));
    }

    /// The nearest-rank value at `p` (0–1), as the sorted list of all samples would give it.
    pub fn percentile(&self, p: f64) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        let rank = ((self.count - 1) as f64 * p).round() as u64;
        let mut seen = 0;
        for (ms, &n) in self.buckets.iter().enumerate() {
            seen += u64::from(n);
            if seen > rank {
                return Some(if ms == Self::BUCKETS - 1 {
                    self.max.unwrap_or(ms as u64)
                } else {
                    ms as u64
                });
            }
        }
        self.max
    }

    pub fn max(&self) -> Option<u64> {
        self.max
    }
}

impl Default for LagHistogram {
    fn default() -> Self {
        Self::new()
    }
}

/// Resident-memory samples, at most [`RssSamples::LIMIT`]: every tick for short runs, every
/// n-th tick for long ones. Allocated in full up front, so it never grows during a run.
pub struct RssSamples {
    every: u64,
    ticks: u64,
    samples: Vec<(Duration, u64)>,
}

impl RssSamples {
    pub const LIMIT: usize = 4_096;

    /// For a run of up to `length` sampled every `tick`.
    pub fn new(length: Duration, tick: Duration) -> Self {
        let ticks = (length.as_millis() / tick.as_millis().max(1)) as u64 + 1;
        Self {
            every: ticks.div_ceil(Self::LIMIT as u64).max(1),
            ticks: 0,
            samples: Vec::with_capacity(Self::LIMIT),
        }
    }

    pub fn push(&mut self, at: Duration, bytes: u64) {
        let keep = self.ticks.is_multiple_of(self.every) && self.samples.len() < Self::LIMIT;
        self.ticks += 1;
        if keep {
            self.samples.push((at, bytes));
        }
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Median of the samples taken from `from` to `to`, both included.
    pub fn median(&self, from: Duration, to: Duration) -> Option<u64> {
        let mut v: Vec<u64> = self
            .samples
            .iter()
            .filter(|(t, _)| (from..=to).contains(t))
            .map(|(_, b)| *b)
            .collect();
        v.sort_unstable();
        (!v.is_empty()).then(|| v[v.len() / 2])
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Default)]
struct Shared {
    sent: Mutex<Sent>,
    /// CPU time the generator thread used.
    cpu: Mutex<Option<Duration>>,
    /// How long the generator ran.
    elapsed: Mutex<Option<Duration>>,
    done: AtomicBool,
    stop: AtomicBool,
}

/// Prepared bytes for the known hosts, so the generator spends little CPU per connection.
struct Pool {
    names: Vec<String>,
    tls: Vec<Vec<u8>>,
    quic: Vec<Vec<u8>>,
    dns: Vec<Vec<u8>>,
}

impl Pool {
    fn new(hosts: u32) -> Self {
        let mut pool = Pool {
            names: Vec::new(),
            tls: Vec::new(),
            quic: Vec::new(),
            dns: Vec::new(),
        };
        for i in 0..hosts.max(1) {
            let name = format!("s{i}.example.com");
            let hello = tls::client_hello(&tls::ClientHelloOptions {
                sni: Some(name.clone()),
                tls13: true,
                alpn: vec!["h3".into()],
                ..Default::default()
            });
            let dcid = (i as u64 + 1).to_be_bytes();
            pool.quic
                .push(quic::client_initials(&dcid, &hello[5..], 1100).remove(0));
            pool.tls.push(tls::client_hello_sni(&name));
            pool.dns.push(dns::response(
                i as u16,
                &name,
                28,
                &[Answer::Aaaa(&name, host_ip(i))],
                300,
            ));
            pool.names.push(name);
        }
        pool
    }

    fn bytes(&self) -> usize {
        let sum = |v: &Vec<Vec<u8>>| v.iter().map(Vec::len).sum::<usize>();
        sum(&self.tls)
            + sum(&self.quic)
            + sum(&self.dns)
            + self.names.iter().map(String::len).sum::<usize>()
    }
}

fn host_ip(i: u32) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, (i >> 16) as u16, i as u16 + 1)
}

/// The paced traffic source: `rate / 100` new connections every 10 ms, plus DNS answers (20 % of
/// the rate) and closes (half of the TLS connections, oldest first).
pub struct LoadSensor {
    opts: Options,
    pool: Arc<Pool>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Sensor for LoadSensor {
    fn name(&self) -> &'static str {
        "load"
    }

    fn has_process_info(&self) -> bool {
        true
    }

    fn start(&mut self, out: scribe_core::ObservationSender) -> Result<(), SensorError> {
        let (opts, pool, shared) = (self.opts.clone(), self.pool.clone(), self.shared.clone());
        self.thread = Some(std::thread::spawn(move || {
            generate(&opts, &pool, &shared, &out)
        }));
        Ok(())
    }

    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// xorshift64*: small, fast, repeatable.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Uniform in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

const TICK: Duration = Duration::from_millis(10);
const PROCESSES: u32 = 40;

fn generate(opts: &Options, pool: &Pool, shared: &Shared, out: &scribe_core::ObservationSender) {
    let cpu0 = thread_cpu();
    let mut rng = Rng(opts.seed.max(1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut sent = Sent::default();
    let mut open: VecDeque<FlowEvent> = VecDeque::new();
    let mut port: u16 = 49_152;
    let mut fresh_seq: u64 = 0;
    let start = Instant::now();
    let ticks = (opts.duration.as_millis() / TICK.as_millis()).max(1) as u64;
    // Carry fractions so any rate is met on average.
    let (mut conn_due, mut dns_due) = (0.0f64, 0.0f64);
    let per_tick = f64::from(opts.rate) * TICK.as_secs_f64();
    'outer: for tick in 0..ticks {
        let due = start + TICK * (tick as u32);
        let now = Instant::now();
        if due > now {
            std::thread::sleep(due - now);
        } else if now - due > TICK {
            sent.late_ticks += 1;
        }
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        conn_due += per_tick;
        dns_due += per_tick * 0.2;
        let ts = SystemTime::now();
        while dns_due >= 1.0 {
            dns_due -= 1.0;
            let i = pick(&mut rng, pool.names.len());
            // A DNS answer travels from the resolver to the client, as the sensors report it.
            let resolver = SocketAddr::from(([198, 51, 100, 53], 53));
            let mut e = event(ts, Protocol::Udp, resolver, client(&mut port));
            e.kind = FlowKind::DnsResponse;
            if out
                .send(Observation::new(e).with_head(&pool.dns[i]))
                .is_err()
            {
                break 'outer;
            }
            sent.dns_responses += 1;
        }
        while conn_due >= 1.0 {
            conn_due -= 1.0;
            let r = rng.unit();
            let proc_n = (rng.next() % u64::from(PROCESSES)) as u32;
            let mut keep_open = false;
            let mut obs = if r < 0.72 {
                let tls_obs = if rng.unit() < opts.fresh {
                    fresh_seq += 1;
                    sent.tls_fresh += 1;
                    let name = format!("n{fresh_seq}.example.net");
                    let ip = Ipv6Addr::new(
                        0x2001,
                        0xdb8,
                        1,
                        0,
                        0,
                        0,
                        (fresh_seq >> 16) as u16,
                        fresh_seq as u16,
                    );
                    let e = event(
                        ts,
                        Protocol::Tcp,
                        client(&mut port),
                        SocketAddr::new(ip.into(), 443),
                    );
                    Observation::new(e).with_head(&tls::client_hello_sni(&name))
                } else {
                    let i = pick(&mut rng, pool.names.len());
                    let e = event(
                        ts,
                        Protocol::Tcp,
                        client(&mut port),
                        SocketAddr::new(host_ip(i as u32).into(), 443),
                    );
                    Observation::new(e).with_head(&pool.tls[i])
                };
                sent.tls += 1;
                keep_open = rng.unit() < 0.5;
                tls_obs
            } else if r < 0.87 {
                let i = pick(&mut rng, pool.names.len());
                sent.quic += 1;
                let e = event(
                    ts,
                    Protocol::Udp,
                    client(&mut port),
                    SocketAddr::new(host_ip(i as u32).into(), 443),
                );
                Observation::new(e).with_head(&pool.quic[i])
            } else if r < 0.95 {
                let i = pick(&mut rng, pool.names.len());
                sent.http += 1;
                let e = event(
                    ts,
                    Protocol::Tcp,
                    client(&mut port),
                    SocketAddr::new(host_ip(i as u32).into(), 80),
                );
                let path = format!("/v1/items?id={}", rng.next() % 100_000);
                Observation::new(e).with_head(&http::get_request(&pool.names[i], &path))
            } else if r < 0.98 {
                sent.raw_ip += 1;
                let dst = SocketAddr::from(([198, 51, 100, (rng.next() % 200) as u8 + 1], 8443));
                Observation::new(event(ts, Protocol::Tcp, client(&mut port), dst))
                    .with_head(b"\x00\x01bin")
            } else {
                sent.dot += 1;
                let e = event(
                    ts,
                    Protocol::Tcp,
                    client(&mut port),
                    SocketAddr::from(([198, 51, 100, 54], 853)),
                );
                Observation::new(e).with_head(&tls::client_hello_sni("dns.example.net"))
            };
            obs.event.pid = Some(1_000 + proc_n);
            obs.event.process_path = Some(format!("/usr/bin/app{proc_n}"));
            if keep_open {
                open.push_back(obs.event.clone());
            }
            if out.send(obs).is_err() {
                break 'outer;
            }
            sent.new_flows += 1;
            // Close an older connection now and then, keeping about 2,000 open.
            if open.len() > 2_000 || (open.len() > 50 && rng.unit() < 0.5) {
                if let Some(mut e) = open.pop_front() {
                    e.ts = ts;
                    e.kind = FlowKind::Close;
                    e.bytes_out = 500 + rng.next() % 50_000;
                    if out.send(Observation::new(e)).is_err() {
                        break 'outer;
                    }
                    sent.closes += 1;
                }
            }
        }
        if tick % 10 == 0 {
            *shared.sent.lock().unwrap() = sent;
        }
    }
    *shared.sent.lock().unwrap() = sent;
    *shared.elapsed.lock().unwrap() = Some(start.elapsed());
    if let (Some(a), Some(b)) = (cpu0, thread_cpu()) {
        *shared.cpu.lock().unwrap() = Some(b - a);
    }
    shared.done.store(true, Ordering::Release);
}

/// Popular hosts first: index = n · u², so the first 10 % of hosts get about a third of the
/// connections.
fn pick(rng: &mut Rng, n: usize) -> usize {
    let u = rng.unit();
    ((u * u) * n as f64) as usize % n
}

fn client(port: &mut u16) -> SocketAddr {
    *port = if *port == u16::MAX { 49_152 } else { *port + 1 };
    SocketAddr::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 2).into(),
        *port,
    )
}

fn event(ts: SystemTime, proto: Protocol, src: SocketAddr, dst: SocketAddr) -> FlowEvent {
    FlowEvent {
        ts,
        pid: None,
        process_path: None,
        proto,
        src,
        dst_ip: dst.ip(),
        dst_port: dst.port(),
        hostname: None,
        ech: false,
        notes: Notes::new(),
        security: Security::Unknown,
        bytes_out: 0,
        kind: FlowKind::NewFlow,
    }
}

// ─── Measurements ──────────────────────────────────────────────────────────────

#[cfg(unix)]
fn process_cpu() -> Option<Duration> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage fills the struct it is given.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return None;
        }
        usage.assume_init()
    };
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1_000);
    Some(tv(usage.ru_utime) + tv(usage.ru_stime))
}

#[cfg(unix)]
fn thread_cpu() -> Option<Duration> {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::zeroed();
    // SAFETY: clock_gettime fills the struct it is given.
    let ts = unsafe {
        if libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, ts.as_mut_ptr()) != 0 {
            return None;
        }
        ts.assume_init()
    };
    Some(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

/// Peak resident memory in bytes.
#[cfg(unix)]
fn peak_rss() -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: as in `process_cpu`.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return None;
        }
        usage.assume_init()
    };
    let max = usage.ru_maxrss as u64;
    // Linux reports KiB, macOS bytes.
    Some(if cfg!(target_os = "macos") {
        max
    } else {
        max * 1024
    })
}

#[cfg(target_os = "linux")]
fn current_rss() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    Some(pages * page.max(1) as u64)
}

#[cfg(target_os = "macos")]
fn current_rss() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    let n = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    // SAFETY: a full-size answer filled the struct.
    (n == size).then(|| unsafe { info.assume_init() }.pti_resident_size)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn current_rss() -> Option<u64> {
    None
}

#[cfg(not(unix))]
fn process_cpu() -> Option<Duration> {
    None
}

#[cfg(not(unix))]
fn thread_cpu() -> Option<Duration> {
    None
}

#[cfg(not(unix))]
fn peak_rss() -> Option<u64> {
    None
}
