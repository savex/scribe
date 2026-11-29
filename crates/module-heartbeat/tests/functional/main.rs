//! Functional tests of `scribe-module-heartbeat`: one behaviour at a time, through the crate's public interface.
//! Run with `cargo nextest run -p scribe-module-heartbeat -E 'binary(functional)'`.

mod beats;
mod conformance;
