//! Verify files against expected hash values.
#![forbid(unsafe_code)]

mod algo;
mod digest;

pub use algo::{Algorithm, UnknownAlgorithm};
pub use digest::{compute, hash_reader, to_hex};
