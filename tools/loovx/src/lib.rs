//! Reading and writing `.loov` definition databases.
//!
//! The container layout lives in [`loov`]; [`writer`] serialises a parsed
//! database back to bytes so round trips can be tested; [`json`] is a tiny
//! renderer that keeps the CLI dependency-free.

pub mod json;
pub mod loov;
pub mod writer;

pub use loov::{Database, Error, Header, Record, Result};
