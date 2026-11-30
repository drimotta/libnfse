// SPDX-License-Identifier: GPL-3.0-only
//! The C ABI of the nfse library, declared in `include/nfse.h`.
//!
//! Every call takes a JSON request (UTF-8, NUL-terminated) and writes a JSON
//! response to `*response`, which the caller releases with [`nfse_free`].
//! The return value is [`NFSE_OK`] or one of the `NFSE_ERR_*` codes; on an
//! error the response is `{"error": {"code": "<name>", "message": "<text>"}}`
//! with the details the error carries (`messages`, `dps_id`, `expected`,
//! `found`).
//!
//! The requests and responses are Rust types in `api`, which has no unsafe
//! code; `abi` is the only place that touches C pointers.
//!
//! Built without the `token` feature (as the server uses it), the library
//! only builds and summarizes DPSs, and does not link OpenSSL.

mod abi;
mod api;

pub use abi::*;

pub const NFSE_OK: i32 = 0;
/// The request is malformed or the DPS content is invalid.
pub const NFSE_ERR_INPUT: i32 = 1;
/// The PKCS#11 module, the token or the key cannot be used.
pub const NFSE_ERR_TOKEN: i32 = 2;
/// The token refused the PIN.
pub const NFSE_ERR_PIN: i32 = 3;
/// The PIN is blocked; it must be unblocked with the PUK.
pub const NFSE_ERR_PIN_LOCKED: i32 = 4;
/// The RFB rejected the DPS; fix it and send it as a new DPS.
pub const NFSE_ERR_REJECTED: i32 = 5;
/// The outcome of a submission is unknown: look the DPS id up before sending
/// anything again, and never send it again under a new number.
pub const NFSE_ERR_UNKNOWN_OUTCOME: i32 = 6;
/// A lookup, download or connection failed.
pub const NFSE_ERR_NETWORK: i32 = 7;
/// The chosen certificate is not the expected CNPJ's.
pub const NFSE_ERR_CERTIFICATE_MISMATCH: i32 = 8;
/// A bug in the library.
pub const NFSE_ERR_INTERNAL: i32 = 99;
