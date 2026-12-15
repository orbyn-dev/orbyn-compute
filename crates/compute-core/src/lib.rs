//! Pure domain logic for `orbyn-compute` with zero OS, disk, or network I/O.

pub mod affected;
pub mod bisect;
pub mod cache_policy;
pub mod dag;
pub mod derived;
pub mod optimization;
pub mod policy;
pub mod scheduler;
pub mod sparse;
pub mod state;
pub mod workflows;
