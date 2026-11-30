// SPDX-License-Identifier: GPL-3.0-only
//! The one error type of the library. Callers match on its variants instead
//! of reading messages.

use std::fmt::Display;

/// Everything that can go wrong, by what the caller should do about it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The request or the DPS content is wrong; fix the input.
    #[error("{0}")]
    Input(String),
    /// The PKCS#11 module, the token or the key cannot be used.
    #[error("{0}")]
    Token(String),
    /// The token refused the PIN.
    #[error("wrong PIN")]
    Pin,
    /// The PIN is blocked; it must be unblocked with the PUK.
    #[error("the PIN is blocked")]
    PinLocked,
    /// The chosen certificate is not the one of the expected CNPJ.
    #[error("the certificate is for {}, not {expected}", found.as_deref().unwrap_or("no CNPJ"))]
    CertificateMismatch {
        expected: String,
        found: Option<String>,
    },
    /// The RFB rejected the DPS, with its reasons.
    #[error("DPS rejected: {}", .0.join("; "))]
    Rejected(Vec<String>),
    /// The RFB may or may not have issued the NFS-e: look the DPS id up
    /// before sending anything again.
    #[error("unknown outcome for {dps_id}: {message}")]
    UnknownOutcome { dps_id: String, message: String },
    /// A lookup, download or connection failed.
    #[error("{0}")]
    Network(String),
    /// A bug.
    #[error("{0}")]
    Internal(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// The same error with `msg` in front of its message. PIN errors and
    /// RFB outcomes keep their meaning and are returned unchanged.
    pub fn context(self, msg: impl Display) -> Error {
        let wrap = |m: String| format!("{msg}: {m}");
        match self {
            Error::Input(m) => Error::Input(wrap(m)),
            Error::Token(m) => Error::Token(wrap(m)),
            Error::Network(m) => Error::Network(wrap(m)),
            Error::Internal(m) => Error::Internal(wrap(m)),
            other => other,
        }
    }
}

#[cfg(feature = "token")]
impl From<cryptoki::error::Error> for Error {
    fn from(e: cryptoki::error::Error) -> Error {
        use cryptoki::error::{Error as C, RvError};
        match e {
            C::Pkcs11(RvError::PinIncorrect | RvError::PinInvalid | RvError::PinLenRange, _) => {
                Error::Pin
            }
            C::Pkcs11(RvError::PinLocked, _) => Error::PinLocked,
            other => Error::Token(other.to_string()),
        }
    }
}

#[cfg(feature = "token")]
impl From<openssl::error::ErrorStack> for Error {
    fn from(e: openssl::error::ErrorStack) -> Error {
        Error::Network(e.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::Network(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Error {
        Error::Input(e.to_string())
    }
}

/// The kind an error without one becomes, per module.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Kind {
    Input,
    #[allow(dead_code)]
    Token,
    #[allow(dead_code)]
    Network,
}

impl Kind {
    pub(crate) fn error(self, msg: String) -> Error {
        match self {
            Kind::Input => Error::Input(msg),
            Kind::Token => Error::Token(msg),
            Kind::Network => Error::Network(msg),
        }
    }
}

/// `context` on results and options, as each module's `KIND` says.
pub(crate) trait Context<T> {
    fn context_as(self, kind: Kind, msg: impl Display) -> Result<T>;
}

impl<T, E: Display> Context<T> for std::result::Result<T, E> {
    fn context_as(self, kind: Kind, msg: impl Display) -> Result<T> {
        self.map_err(|e| kind.error(format!("{msg}: {e}")))
    }
}

impl<T> Context<T> for Option<T> {
    fn context_as(self, kind: Kind, msg: impl Display) -> Result<T> {
        self.ok_or_else(|| kind.error(msg.to_string()))
    }
}

/// `anyhow!` and `bail!` build an error of the calling module's `KIND`.
macro_rules! anyhow {
    ($($t:tt)*) => { KIND.error(format!($($t)*)) };
}
macro_rules! bail {
    ($($t:tt)*) => { return Err(anyhow!($($t)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_keeps_the_kind_and_prefixes_the_message() {
        let e = Error::Token("no slot".into()).context("cannot open");
        assert!(matches!(&e, Error::Token(m) if m == "cannot open: no slot"));
        assert!(matches!(Error::Pin.context("login"), Error::Pin));
    }

    #[test]
    fn rejections_list_every_reason() {
        let e = Error::Rejected(vec!["E0014 dup".into(), "E0116 IM".into()]);
        assert_eq!(e.to_string(), "DPS rejected: E0014 dup; E0116 IM");
    }

    #[cfg(feature = "token")]
    #[test]
    fn pin_errors_from_the_token_are_their_own_variants() {
        use cryptoki::context::Function;
        use cryptoki::error::{Error as C, RvError};
        let wrong = C::Pkcs11(RvError::PinIncorrect, Function::Login);
        assert!(matches!(Error::from(wrong), Error::Pin));
        let locked = C::Pkcs11(RvError::PinLocked, Function::Login);
        assert!(matches!(Error::from(locked), Error::PinLocked));
        let other = C::Pkcs11(RvError::DeviceRemoved, Function::Login);
        assert!(matches!(Error::from(other), Error::Token(_)));
    }
}
