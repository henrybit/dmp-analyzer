//! Windows crash-dump analysis used by the DMP Analyzer desktop app.
//!
//! Minidumps (user crashes and blue-screen small dumps) are parsed with
//! rust-minidump. Full and kernel memory dumps are recognized from the
//! `PAGEDUMP` header so the bugcheck code is still reported.

mod bugcheck;
mod kernel;
mod model;
mod parse;
mod report;
mod stack;
mod suspect;

pub use parse::{analyze_path, AnalyzeError};
pub use report::Report;
