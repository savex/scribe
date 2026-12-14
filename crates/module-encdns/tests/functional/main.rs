//! Functional tests of `scribe-module-encdns`: one behaviour at a time, through the crate's
//! public interface. Run with `cargo nextest run -p scribe-module-encdns -E 'binary(functional)'`.

mod api;
mod conformance;
mod detect;
mod hook;
mod resolvers;
