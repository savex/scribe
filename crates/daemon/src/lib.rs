//! scribed internals, kept in a library so they can be tested directly.

pub mod api;
pub mod app;
pub mod capture;
pub mod chain;
pub mod config;
pub mod elevation;
#[cfg(unix)]
pub mod helper;
pub mod interfaces;
pub mod kept_mode;
pub mod label_history;
pub mod logging;
pub mod modules;
pub mod pipeline;
pub mod privileges;
pub mod security;
pub mod service;
pub mod threats;
