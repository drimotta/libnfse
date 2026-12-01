// SPDX-License-Identifier: GPL-3.0-only
//! The exported C functions. This is the only module with unsafe code: it
//! reads the request string, writes the response pointer, and hands out and
//! takes back session handles. Everything else is in `api`.

use crate::api;
use crate::*;
use nfse_core::{Error, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Runs `f` on the parsed request and writes its JSON response. Panics are
/// caught and become `NFSE_ERR_INTERNAL`; they never unwind into C.
///
/// # Safety
/// `request` is NULL or a NUL-terminated string; `response` is NULL or a
/// writable pointer.
unsafe fn exchange<Req, Resp>(
    request: *const c_char,
    response: *mut *mut c_char,
    f: impl FnOnce(Req) -> Result<Resp>,
) -> i32
where
    Req: DeserializeOwned,
    Resp: Serialize,
{
    if response.is_null() {
        return NFSE_ERR_INPUT;
    }
    let read = || -> Result<Req> {
        if request.is_null() {
            return Err(Error::Input("no request".into()));
        }
        // SAFETY: the caller passes a NUL-terminated string.
        let text = unsafe { CStr::from_ptr(request) }
            .to_str()
            .map_err(|_| Error::Input("the request is not UTF-8".into()))?;
        api::request(text)
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| f(read()?)))
        .unwrap_or_else(|_| Err(Error::Internal("panic in nfse".into())));
    let (code, body) = match outcome
        .and_then(|r| serde_json::to_value(r).map_err(|e| Error::Internal(e.to_string())))
    {
        Ok(body) => (NFSE_OK, body),
        Err(e) => api::failure(&e),
    };
    // JSON text never holds a NUL byte: serde escapes it as \u0000.
    let text = CString::new(body.to_string()).expect("no NUL in JSON");
    // SAFETY: checked non-null above; the caller owns the slot.
    unsafe { *response = text.into_raw() };
    code
}

/// The library version, a static string.
#[unsafe(no_mangle)]
pub extern "C" fn nfse_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Builds an unsigned DPS. Needs no token.
///
/// # Safety
/// `request` is NULL or a NUL-terminated string; `response` is NULL or
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nfse_build_dps(request: *const c_char, response: *mut *mut c_char) -> i32 {
    unsafe { exchange(request, response, api::build_dps) }
}

/// What a person approves before an unsigned DPS is signed: who is billed,
/// how much and for what, read from the DPS itself. Needs no token.
///
/// # Safety
/// As [`nfse_build_dps`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nfse_dps_summary(
    request: *const c_char,
    response: *mut *mut c_char,
) -> i32 {
    unsafe { exchange(request, response, api::dps_summary) }
}

/// The DPS layout of an environment: `{"environment": "staging"}` gives the
/// `infDPS` element tree and the fields the library fills in. Needs no token.
///
/// # Safety
/// As [`nfse_build_dps`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nfse_dps_schema(
    request: *const c_char,
    response: *mut *mut c_char,
) -> i32 {
    unsafe { exchange(request, response, api::dps_schema) }
}

/// Releases a response. NULL is ignored.
///
/// # Safety
/// `response` is NULL or a response from this library, not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nfse_free(response: *mut c_char) {
    if !response.is_null() {
        // SAFETY: from CString::into_raw in exchange.
        drop(unsafe { CString::from_raw(response) });
    }
}

#[cfg(feature = "token")]
pub use token::*;

#[cfg(feature = "token")]
mod token {
    use super::*;
    use nfse_core::session::Session;

    /// A logged-in token session with the chosen key.
    pub struct NfseSession {
        session: Session,
    }

    /// The session behind a handle, or an input error for NULL.
    ///
    /// # Safety
    /// `s` is NULL or a handle from [`nfse_session_open`], not yet closed.
    unsafe fn session<'a>(s: *const NfseSession) -> Result<&'a Session> {
        // SAFETY: as the caller promises.
        unsafe { s.as_ref() }
            .map(|s| &s.session)
            .ok_or_else(|| Error::Input("no session".into()))
    }

    /// Lists the certificates of a PKCS#11 module's tokens, without a PIN.
    ///
    /// # Safety
    /// As [`nfse_build_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_list_certificates(
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe { exchange(request, response, api::list_certificates) }
    }

    /// Picks the token and key, logs in and checks the certificate's CNPJ.
    /// On success `*session` is set; close it with [`nfse_session_close`].
    ///
    /// # Safety
    /// As [`nfse_build_dps`]; `session` is NULL or writable.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_session_open(
        request: *const c_char,
        session: *mut *mut NfseSession,
        response: *mut *mut c_char,
    ) -> i32 {
        // SAFETY: as the caller promises.
        let Some(slot) = (unsafe { session.as_mut() }) else {
            return unsafe {
                exchange(request, response, |_: serde_json::Value| {
                    Err::<(), _>(Error::Input("no session pointer".into()))
                })
            };
        };
        *slot = std::ptr::null_mut();
        unsafe {
            exchange(request, response, |req| {
                let (s, body) = api::open_session(req)?;
                *slot = Box::into_raw(Box::new(NfseSession { session: s }));
                Ok(body)
            })
        }
    }

    /// Signs an unsigned DPS built by [`nfse_build_dps`].
    ///
    /// # Safety
    /// `s` is NULL or from [`nfse_session_open`]; the rest as
    /// [`nfse_build_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_sign_dps(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe { exchange(request, response, |req| api::sign_dps(session(s)?, req)) }
    }

    /// Signs a login challenge. The signed bytes are `"NFSE-LOGIN-V1\n"`
    /// followed by the challenge, so a challenge can never pass for a
    /// document signature.
    ///
    /// # Safety
    /// As [`nfse_sign_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_sign_challenge(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe {
            exchange(request, response, |req| {
                api::sign_challenge(session(s)?, req)
            })
        }
    }

    /// Submits a signed DPS over mutual TLS with the session's key.
    ///
    /// # Safety
    /// As [`nfse_sign_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_submit(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe { exchange(request, response, |req| api::submit(session(s)?, req)) }
    }

    /// The access key of the NFS-e issued for a DPS id, or null.
    ///
    /// # Safety
    /// As [`nfse_sign_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_lookup(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe { exchange(request, response, |req| api::lookup(session(s)?, req)) }
    }

    /// Downloads the XML of an issued NFS-e.
    ///
    /// # Safety
    /// As [`nfse_sign_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_fetch_nfse(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe { exchange(request, response, |req| api::fetch_nfse(session(s)?, req)) }
    }

    /// Downloads the DANFSe PDF of an issued NFS-e.
    ///
    /// # Safety
    /// As [`nfse_sign_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_fetch_danfe(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe { exchange(request, response, |req| api::fetch_danfe(session(s)?, req)) }
    }

    /// The ISSQN rate a municipality has for a service code (cTribNac and
    /// cTribMun) on a date, from ADN's municipal parameters.
    ///
    /// # Safety
    /// As [`nfse_sign_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_municipal_rate(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe {
            exchange(request, response, |req| {
                api::municipal_rate(session(s)?, req)
            })
        }
    }

    /// The municipal codes a municipality has under a cTribNac on a date,
    /// with their rates, and its convênio: a scan of ADN's municipal
    /// parameters in one session.
    ///
    /// # Safety
    /// As [`nfse_sign_dps`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_municipal_codes(
        s: *mut NfseSession,
        request: *const c_char,
        response: *mut *mut c_char,
    ) -> i32 {
        unsafe {
            exchange(request, response, |req| {
                api::municipal_codes(session(s)?, req)
            })
        }
    }

    /// Logs out and releases the session. NULL is ignored.
    ///
    /// # Safety
    /// `s` is NULL or from [`nfse_session_open`], and is not used again.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn nfse_session_close(s: *mut NfseSession) {
        if !s.is_null() {
            // SAFETY: from Box::into_raw in nfse_session_open.
            drop(unsafe { Box::from_raw(s) });
        }
    }
}
