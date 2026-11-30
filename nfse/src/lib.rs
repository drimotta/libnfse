// SPDX-License-Identifier: GPL-3.0-only
//! Builds Brazilian NFS-e service statements (DPS, layout 1.01), signs them
//! with an ICP-Brasil A3 token and submits them to the Emissor Nacional.
//!
//! Without the `token` feature only building, reading and the schema are
//! available, in pure Rust.
//!
//! `unsafe` lives only in the token code (`pkcs11`, `tls`), where OpenSSL and
//! the PKCS#11 module are called directly; every other module forbids it.

#[macro_use]
mod error;

pub mod certificate;
pub mod dps;
pub mod input;
pub mod schema;

#[cfg(feature = "token")]
pub mod connector;
#[cfg(feature = "token")]
mod http;
#[cfg(feature = "token")]
pub mod pkcs11;
#[cfg(feature = "token")]
pub mod session;
#[cfg(feature = "token")]
pub mod tls;

pub use dps::{Dps, Environment};
pub use error::{Error, Result};
