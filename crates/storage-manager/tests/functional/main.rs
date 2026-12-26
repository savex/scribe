//! Functional tests of `scribe-storage-manager`: one behaviour at a time, through the crate's public interface.
//! Run with `cargo nextest run -p scribe-storage-manager -E 'binary(functional)'`.

mod batch;
mod cache;
mod manager;
mod retention;
mod spool;
mod state;
mod writer;
