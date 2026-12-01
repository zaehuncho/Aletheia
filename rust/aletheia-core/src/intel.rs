//! Threat-intelligence outputs built from analysis evidence.
//!
//! Each submodule turns reports the core already produces into a format other
//! tools read. None of them does I/O or opens a network connection.

pub mod ioc;
pub mod stix;
pub mod yara_gen;
