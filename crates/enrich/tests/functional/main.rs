//! Functional tests of `scribe-enrich`: one behaviour at a time, through the crate's public interface.
//! Run with `cargo nextest run -p scribe-enrich -E 'binary(functional)'`.

mod conn_type;
mod dns;
mod enricher;
mod http;
mod quic;
mod tls;
