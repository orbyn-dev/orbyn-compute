//! Cross-OS compute node daemon, local CAS store, sandbox runners, and Hub/Engine clients.

pub mod affected;
pub mod aok;
pub mod approval;
pub mod bisect;
pub mod cache;
pub mod changes;
pub mod client;
pub mod client_ops;
pub mod daemon;
pub mod error;
pub mod ipc;
pub mod lan;
pub mod mcp_setup;
pub mod object_store;
pub mod platform;
pub mod policy;
pub mod politeness;
pub mod runner;
pub mod service;
pub mod shell;
pub mod snapshots;
pub mod warm_cache;
pub mod worker;

pub use error::NodeError;
