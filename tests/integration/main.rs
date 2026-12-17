//! Integration tests: data passing from one crate to another.
//! Run with `cargo nextest run -E 'binary(integration)'`.

#[cfg(unix)]
mod alerts;
#[cfg(unix)]
mod api;
#[cfg(unix)]
mod cli;
mod daemon;
mod enrich;
mod load;
mod storage;
// The mock API tests run everywhere; the real-scribed ones (`ui::real`) on Unix only, like `api`.
mod ui;
