// SPDX-License-Identifier: GPL-3.0-only
//! The requests and responses of the C API, as Rust types and functions.
#![forbid(unsafe_code)]

use crate::*;
use chrono::{DateTime, Utc};
use nfse_core::dps::{self, Summary, brt};
use nfse_core::schema::{self, Elem, Item};
use nfse_core::{Environment, Error, Result, input};
use serde::Deserialize;
use serde_json::{Map, Value, json};

/// The status code and the response body of a failed call.
pub(crate) fn failure(e: &Error) -> (i32, Value) {
    let (code, name) = match e {
        Error::Input(_) => (NFSE_ERR_INPUT, "input"),
        Error::Token(_) => (NFSE_ERR_TOKEN, "token"),
        Error::Pin => (NFSE_ERR_PIN, "pin"),
        Error::PinLocked => (NFSE_ERR_PIN_LOCKED, "pin_locked"),
        Error::Rejected(_) => (NFSE_ERR_REJECTED, "rejected"),
        Error::UnknownOutcome { .. } => (NFSE_ERR_UNKNOWN_OUTCOME, "unknown_outcome"),
        Error::Network(_) => (NFSE_ERR_NETWORK, "network"),
        Error::CertificateMismatch { .. } => {
            (NFSE_ERR_CERTIFICATE_MISMATCH, "certificate_mismatch")
        }
        Error::Internal(_) => (NFSE_ERR_INTERNAL, "internal"),
    };
    let mut body = json!({"error": {"code": name, "message": e.to_string()}});
    match e {
        Error::Rejected(messages) => body["messages"] = json!(messages),
        Error::UnknownOutcome { dps_id, .. } => body["dps_id"] = json!(dps_id),
        Error::CertificateMismatch { expected, found } => {
            body["expected"] = json!(expected);
            body["found"] = json!(found);
        }
        _ => {}
    }
    (code, body)
}

/// Parses a request; a malformed one is an input error.
pub(crate) fn request<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| Error::Input(format!("bad request: {e}")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Build {
    environment: Environment,
    serie: String,
    n_dps: String,
    /// RFC 3339; now when left out.
    emitted_at: Option<String>,
    /// An earlier DPS or NFS-e whose content is reused.
    reuse_xml: Option<String>,
    #[serde(default)]
    content: Map<String, Value>,
}

pub(crate) fn build_dps(req: Build) -> Result<Value> {
    let now = match &req.emitted_at {
        Some(t) => {
            DateTime::parse_from_rfc3339(t).map_err(|e| Error::Input(format!("emitted_at: {e}")))?
        }
        None => Utc::now().with_timezone(&brt()),
    };
    let reused = match &req.reuse_xml {
        Some(xml) => Some(input::infdps_from_xml(xml).map_err(|e| e.context("reuse_xml"))?),
        None => None,
    };
    let content = input::combine(reused, &req.content, req.environment)?;
    let dps = dps::build_dps_numbered(&content, req.environment, now, &req.serie, &req.n_dps)?;
    Ok(json!({"id": dps.id, "xml": dps.xml()}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Xml {
    xml: String,
}

pub(crate) fn dps_summary(req: Xml) -> Result<Summary> {
    Summary::of_unsigned(&req.xml)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout {
    environment: Environment,
}

/// The `infDPS` element tree the environment accepts, for forms that ask for
/// the DPS fields, and the fields the library fills in itself.
pub(crate) fn dps_schema(req: Layout) -> Result<Value> {
    Ok(json!({
        "generated": input::GENERATED,
        "infDPS": elem_json(schema::inf_dps(req.environment)),
    }))
}

/// An element as `{name, min, max, type, doc, codes, items}`; `max` is null
/// when unbounded, `doc` is the XSD's description (Portuguese, may be empty),
/// `codes` the `{code, doc}` its type allows (empty when not coded), and a
/// choice item is `{choice: [elements], optional}`.
fn elem_json(e: &Elem) -> Value {
    let items: Vec<Value> = e
        .items
        .iter()
        .map(|item| match item {
            Item::Elem(e) => elem_json(e),
            Item::Choice(members, optional) => json!({
                "choice": members.iter().map(elem_json).collect::<Vec<_>>(),
                "optional": optional,
            }),
        })
        .collect();
    let codes: Vec<Value> = e
        .codes
        .iter()
        .map(|c| json!({"code": c.code, "doc": c.doc}))
        .collect();
    json!({"name": e.name, "min": e.min, "max": e.max, "type": e.ty, "doc": e.doc, "codes": codes, "items": items})
}

#[cfg(feature = "token")]
pub(crate) use token::*;

#[cfg(feature = "token")]
mod token {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    use nfse_core::certificate::CertificateInfo;
    use nfse_core::session::{self, Client, ClientOptions, Selection, Session};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn info_json(info: &CertificateInfo) -> Value {
        json!({
            "subject": info.subject,
            "holder": info.holder,
            "cnpj": info.cnpj,
            "cpf": info.cpf,
            "not_before": info.not_before.to_rfc3339(),
            "not_after": info.not_after.to_rfc3339(),
            "usable": info.usable(Utc::now()),
        })
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct List {
        module: PathBuf,
        /// Only certificates that can sign now.
        #[serde(default)]
        usable_only: bool,
    }

    pub(crate) fn list_certificates(req: List) -> Result<Value> {
        let certificates = if req.usable_only {
            session::usable_certificates(&req.module, Utc::now())?
        } else {
            session::list_certificates(&req.module)?
        };
        let certificates: Vec<Value> = certificates
            .iter()
            .map(|c| {
                let mut v = json!({
                    "token_label": c.token_label,
                    "token_serial": c.token_serial,
                    "id": c.id,
                    "label": c.label,
                    "der_b64": B64.encode(&c.der),
                    "usable": false,
                });
                if let Some(Value::Object(info)) = c.info.as_ref().map(info_json) {
                    v.as_object_mut().expect("an object").extend(info);
                }
                v
            })
            .collect();
        Ok(json!({ "certificates": certificates }))
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Open {
        module: PathBuf,
        pin: String,
        token_label: Option<String>,
        key_label: Option<String>,
        /// CKA_ID, hex, as listed.
        key_id: Option<String>,
        /// When set, the certificate must be this CNPJ's.
        cnpj: Option<String>,
    }

    pub(crate) fn open_session(req: Open) -> Result<(Session, Value)> {
        let selection = Selection {
            token_label: req.token_label,
            key_label: req.key_label,
            key_id: req.key_id,
            cnpj: req.cnpj,
        };
        let s = Session::open(Path::new(&req.module), &selection, &req.pin)?;
        let body = json!({
            "certificate_b64": B64.encode(s.certificate()),
            "certificate": s.certificate_info().map(info_json),
        });
        Ok((s, body))
    }

    pub(crate) fn sign_dps(s: &Session, req: Xml) -> Result<Value> {
        let signed = s.sign_dps(&req.xml)?;
        Ok(json!({"id": signed.id, "xml": signed.xml}))
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Challenge {
        challenge_b64: String,
    }

    pub(crate) fn sign_challenge(s: &Session, req: Challenge) -> Result<Value> {
        let challenge = B64
            .decode(&req.challenge_b64)
            .map_err(|e| Error::Input(format!("challenge_b64: {e}")))?;
        let signature = s.sign_challenge(&challenge)?;
        Ok(json!({
            "signature_b64": B64.encode(signature),
            "certificate_b64": B64.encode(s.certificate()),
            "algorithm": "rsa-pkcs1-sha256",
            "prefix": session::CHALLENGE_PREFIX,
        }))
    }

    /// Where the RFB is; every call that talks to it carries these fields.
    #[derive(Deserialize)]
    pub(crate) struct Connection {
        environment: Environment,
        sefin_url: Option<String>,
        adn_url: Option<String>,
        /// Extra trusted CA certificates, PEM.
        ca_bundle: Option<PathBuf>,
        /// Waits before each lookup after an uncertain submission.
        recovery_delays_ms: Option<Vec<u64>>,
    }

    impl Connection {
        fn client(self, s: &Session) -> Result<Client> {
            s.client(&ClientOptions {
                environment: self.environment,
                sefin_url: self.sefin_url,
                adn_url: self.adn_url,
                ca_bundle: self.ca_bundle,
                recovery_delays: self
                    .recovery_delays_ms
                    .map(|ms| ms.into_iter().map(Duration::from_millis).collect()),
            })
        }
    }

    #[derive(Deserialize)]
    pub(crate) struct Submit {
        #[serde(flatten)]
        connection: Connection,
        signed_xml: String,
        dps_id: String,
    }

    pub(crate) fn submit(s: &Session, req: Submit) -> Result<Value> {
        let issued = req
            .connection
            .client(s)?
            .submit(&req.signed_xml, &req.dps_id)?;
        Ok(json!({"chave_acesso": issued.chave_acesso, "nfse_xml": issued.nfse_xml}))
    }

    #[derive(Deserialize)]
    pub(crate) struct Lookup {
        #[serde(flatten)]
        connection: Connection,
        dps_id: String,
    }

    pub(crate) fn lookup(s: &Session, req: Lookup) -> Result<Value> {
        let chave = req.connection.client(s)?.lookup(&req.dps_id)?;
        Ok(json!({ "chave_acesso": chave }))
    }

    #[derive(Deserialize)]
    pub(crate) struct Fetch {
        #[serde(flatten)]
        connection: Connection,
        chave_acesso: String,
    }

    pub(crate) fn fetch_nfse(s: &Session, req: Fetch) -> Result<Value> {
        let xml = req.connection.client(s)?.fetch_nfse(&req.chave_acesso)?;
        Ok(json!({ "xml": xml }))
    }

    pub(crate) fn fetch_danfe(s: &Session, req: Fetch) -> Result<Value> {
        let pdf = req.connection.client(s)?.fetch_danfe(&req.chave_acesso)?;
        Ok(json!({ "pdf_b64": B64.encode(pdf) }))
    }

    #[derive(Deserialize)]
    pub(crate) struct Rate {
        #[serde(flatten)]
        connection: Connection,
        municipality: String,
        c_trib_nac: String,
        c_trib_mun: String,
        /// YYYY-MM-DD.
        date: String,
    }

    pub(crate) fn municipal_rate(s: &Session, req: Rate) -> Result<Value> {
        let r = req.connection.client(s)?.municipal_rate(
            &req.municipality,
            &req.c_trib_nac,
            &req.c_trib_mun,
            &req.date,
        )?;
        Ok(json!({
            "service": r.service, "found": r.found, "incidence": r.incidence, "rate": r.rate,
            "valid_from": r.valid_from, "valid_to": r.valid_to, "message": r.message,
        }))
    }

    #[derive(Deserialize)]
    pub(crate) struct Scan {
        #[serde(flatten)]
        connection: Connection,
        municipality: String,
        c_trib_nac: String,
        /// YYYY-MM-DD.
        date: String,
        /// Missing codes in a row that end the scan.
        max_misses: Option<u32>,
        /// Codes asked at most.
        cap: Option<u32>,
    }

    pub(crate) fn municipal_codes(s: &Session, req: Scan) -> Result<Value> {
        let found = req.connection.client(s)?.municipal_codes(
            &req.municipality,
            &req.c_trib_nac,
            &req.date,
            req.max_misses.unwrap_or(5),
            req.cap.unwrap_or(50),
        )?;
        let codes: Vec<Value> = found
            .codes
            .iter()
            .map(|r| {
                json!({
                    "code": r.service.rsplit('.').next(), "service": r.service, "incidence": r.incidence,
                    "rate": r.rate, "valid_from": r.valid_from, "valid_to": r.valid_to,
                })
            })
            .collect();
        Ok(json!({ "agreement": found.agreement, "codes": codes }))
    }
}
