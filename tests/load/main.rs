//! `scribe-load`: runs scribed's pipeline under a fixed rate of generated connections and reports
//! CPU, memory and database lag against NFR-1 – NFR-3 (`workfiles/load-test.md`).
//! Build it in release mode: `cargo run --release -p scribe-tests --bin scribe-load -- --help`.

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use scribe_tests::load::{run, CountingAlloc, Options};

// Live-heap counting for the report and the soak samples (two relaxed atomics per allocation).
#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Load run of the scribed pipeline with generated traffic (documentation addresses only).
#[derive(Parser)]
struct Args {
    /// New connections per second
    #[arg(long, default_value_t = 1_000)]
    rate: u32,
    /// How long to generate traffic, e.g. 60s, 10m, 24h
    #[arg(long, default_value = "60s", value_parser = duration)]
    duration: Duration,
    /// Distinct known host names
    #[arg(long, default_value_t = 1_000)]
    hosts: u32,
    /// Share of TLS connections to never-seen hosts (0–1)
    #[arg(long, default_value_t = 0.2)]
    fresh: f64,
    /// Policy mode: learn, caution or alert
    #[arg(long, default_value = "caution")]
    mode: String,
    /// Keep the data here instead of a temporary directory
    #[arg(long)]
    data_dir: Option<std::path::PathBuf>,
    /// Seed of the traffic generator
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Print JSON
    #[arg(long)]
    json: bool,
    /// Exit 1 when an NFR target is missed
    #[arg(long)]
    check: bool,
    /// Squeeze time: scribed's clock runs N times faster and traffic comes N times as often, so
    /// --rate and --duration (virtual) take duration / N of real time at rate × N
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=3600))]
    time_scale: u32,
    /// Write a CSV row (memory, live heap, open files, data, spool) here every --sample-every
    #[arg(long)]
    samples: Option<std::path::PathBuf>,
    /// Virtual time between sample rows
    #[arg(long, default_value = "5m", value_parser = duration)]
    sample_every: Duration,
    /// Run kperf too, logging these sections (net, sched, cpu, mem, disk, fs, syscalls,
    /// tracepoints; comma-separated) with every other one off, or `default` for kperf's own
    /// defaults. Compare the CPU with a run without it for the sections' cost (NFR-2)
    #[arg(long, value_name = "SECTIONS", value_delimiter = ',')]
    kperf: Option<Vec<String>>,
    /// kperf's interval (virtual time), 10s to 1h
    #[arg(long, default_value = "10s", value_parser = duration)]
    kperf_interval: Duration,
}

fn duration(s: &str) -> Result<Duration, String> {
    s.parse::<scribe_core::HumanDuration>()
        .map(Duration::from)
        .map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    let a = Args::parse();
    if cfg!(debug_assertions) {
        eprintln!("scribe-load: a debug build; numbers mean little. Use --release.");
    }
    let opts = Options {
        rate: a.rate,
        duration: a.duration,
        hosts: a.hosts,
        fresh: a.fresh.clamp(0.0, 1.0),
        mode: a.mode,
        data_dir: a.data_dir,
        seed: a.seed,
        time_scale: a.time_scale,
        samples: a.samples,
        sample_every: a.sample_every,
        kperf: a.kperf,
        kperf_interval: a.kperf_interval,
    };
    let report = match run(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scribe-load: {e:#}");
            return ExitCode::from(2);
        }
    };
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        print!("{}", report.text());
    }
    let misses = report.misses();
    for m in &misses {
        eprintln!("missed {m}");
    }
    if a.check && !misses.is_empty() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
