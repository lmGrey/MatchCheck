//! Shared, testable logic and read-only Windows adapters for MatchCheck.
pub mod calendar;
pub mod catalog;
pub mod checks;
pub mod evidence;
#[cfg(windows)]
pub mod filecheck;
#[cfg(feature = "ui-harness")]
pub mod fixtures;
pub mod indicators;
#[cfg(windows)]
pub mod isolate;
pub mod links;
pub mod model;
#[cfg(windows)]
pub mod platform;
pub mod projection;
pub mod receipt;
#[cfg(windows)]
pub mod run;
