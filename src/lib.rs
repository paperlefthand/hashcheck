//! Verify files against expected hash values.
//!
//! The command-line tool `checkhash` is built on this library:
//! [`ExpectedDigest::parse`] turns a hash string (bare hex, `<algo>:<hex>`, or
//! SRI) into an algorithm and digest bytes, and [`compute`] hashes a reader
//! with that algorithm.
#![forbid(unsafe_code)]

mod algo;
mod digest;
mod expected;

pub use algo::{Algorithm, UnknownAlgorithm};
pub use digest::{compute, hash_reader, to_hex};
pub use expected::{ExpectedDigest, ParseError};
