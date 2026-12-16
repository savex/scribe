//! Functional tests of the Linux sensor's decoding half: ring-buffer records and the samples in `testdata/events/linux-ebpf` (no privileges).

mod perf;
mod probes;
mod record;
mod samples;
