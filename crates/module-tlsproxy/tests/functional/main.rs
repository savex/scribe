//! Functional tests of `scribe-module-tlsproxy`: one behaviour at a time, through the crate's
//! public interface. Run with `cargo nextest run -p scribe-module-tlsproxy -E 'binary(functional)'`.

mod api;
mod conformance;
mod http;
mod proxy;
mod support;
