// SPDX-License-Identifier: GPL-3.0-only
//! What the agent and the CLI use: list the certificates, open the chosen one
//! (checking it belongs to the expected CNPJ), sign DPSs and login
//! challenges, and talk to the RFB with the same key.
#![forbid(unsafe_code)]

use crate::certificate::CertificateInfo;
use crate::connector::{Connector, Endpoints, Issued, MunicipalCodes, MunicipalRate};
use crate::dps::{self, Dps, Environment, Signer};
use crate::error::{Error, Kind, Result};
use crate::pkcs11::{self, Token};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const KIND: Kind = Kind::Input;

/// What a login signature covers before the server's challenge, so the key
/// never signs bytes that could pass for anything else.
pub const CHALLENGE_PREFIX: &str = "NFSE-LOGIN-V1\n";
const CHALLENGE_LEN: std::ops::RangeInclusive<usize> = 16..=1024;

/// A certificate on a token, as shown before login.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub token_label: String,
    pub token_serial: String,
    /// CKA_ID, lowercase hex: what [`Selection::key_id`] takes.
    pub id: String,
    pub label: String,
    pub der: Vec<u8>,
    /// `None` when the certificate cannot be read.
    pub info: Option<CertificateInfo>,
}

/// Every certificate on every token of the module, by token and id.
pub fn list_certificates(module: &Path) -> Result<Vec<Certificate>> {
    let mut all: Vec<Certificate> = pkcs11::list_certificates(module)?
        .into_iter()
        .flat_map(|t| {
            t.certificates.into_iter().map(move |c| Certificate {
                token_label: t.label.clone(),
                token_serial: t.serial.clone(),
                id: hex::encode(&c.id),
                label: c.label,
                info: CertificateInfo::parse(&c.der).ok(),
                der: c.der,
            })
        })
        .collect();
    all.sort_by(|a, b| (&a.token_label, &a.id).cmp(&(&b.token_label, &b.id)));
    Ok(all)
}

/// The certificates that can sign a DPS at `now`: in date, not a CA, with
/// the right key usages.
pub fn usable_certificates(module: &Path, now: DateTime<Utc>) -> Result<Vec<Certificate>> {
    let mut all = list_certificates(module)?;
    all.retain(|c| c.info.as_ref().is_some_and(|i| i.usable(now)));
    Ok(all)
}

/// Which certificate to open.
#[derive(Debug, Default, Clone)]
pub struct Selection {
    pub token_label: Option<String>,
    pub key_label: Option<String>,
    /// CKA_ID, hex, as [`Certificate::id`].
    pub key_id: Option<String>,
    /// When set, the certificate must be this CNPJ's.
    pub cnpj: Option<String>,
}

/// An open token with the chosen key.
#[derive(Debug)]
pub struct Session {
    token: Arc<Token>,
    info: Option<CertificateInfo>,
}

/// A signed DPS, to be sent exactly as it is.
#[derive(Debug, Clone)]
pub struct SignedDps {
    pub id: String,
    pub xml: String,
}

impl Session {
    /// Logs in with `pin` and checks the certificate against
    /// [`Selection::cnpj`].
    pub fn open(module: &Path, selection: &Selection, pin: &str) -> Result<Session> {
        let token = Token::open(
            module,
            &pkcs11::Selection {
                token_label: selection.token_label.clone(),
                key_label: selection.key_label.clone(),
                key_id: selection.key_id.clone(),
            },
            || Ok(pin.to_string()),
        )?;
        let info = CertificateInfo::parse(token.certificate()).ok();
        if let Some(expected) = &selection.cnpj {
            let found = info.as_ref().and_then(|i| i.document()).map(str::to_string);
            if found.as_deref() != Some(expected.as_str()) {
                return Err(Error::CertificateMismatch {
                    expected: expected.clone(),
                    found,
                });
            }
        }
        Ok(Session {
            token: Arc::new(token),
            info,
        })
    }

    /// The certificate, DER.
    pub fn certificate(&self) -> &[u8] {
        self.token.certificate()
    }

    pub fn certificate_info(&self) -> Option<&CertificateInfo> {
        self.info.as_ref()
    }

    /// Signs a DPS this library built (see [`Dps::xml`]); anything else is
    /// refused.
    pub fn sign_dps(&self, unsigned_xml: &str) -> Result<SignedDps> {
        let dps = Dps::from_unsigned_xml(unsigned_xml)?;
        let xml = dps::sign_dps(&dps, self.token.as_ref())?;
        Ok(SignedDps { id: dps.id, xml })
    }

    /// Signs `CHALLENGE_PREFIX || challenge` with RSA-SHA256 (PKCS#1 v1.5).
    pub fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        if !CHALLENGE_LEN.contains(&challenge.len()) {
            bail!(
                "a challenge has {} to {} bytes, not {}",
                CHALLENGE_LEN.start(),
                CHALLENGE_LEN.end(),
                challenge.len()
            );
        }
        let hash = Sha256::new()
            .chain_update(CHALLENGE_PREFIX.as_bytes())
            .chain_update(challenge)
            .finalize();
        self.token
            .sign_digest_info(&dps::digest_info(&dps::SHA256_PREFIX, &hash))
    }

    /// A client of the RFB that authenticates with this session's key.
    pub fn client(&self, options: &ClientOptions) -> Result<Client> {
        let tls = crate::tls::connector(self.token.clone(), options.ca_bundle.as_deref())?;
        let defaults = Endpoints::for_env(options.environment);
        let mut connector = Connector::new(
            tls,
            Endpoints {
                sefin: options.sefin_url.clone().unwrap_or(defaults.sefin),
                adn: options.adn_url.clone().unwrap_or(defaults.adn),
            },
        );
        if let Some(delays) = &options.recovery_delays {
            connector.recovery_delays = delays.clone();
        }
        Ok(Client { connector })
    }
}

/// Where and how the client connects. `None` takes the environment's default.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub environment: Environment,
    pub sefin_url: Option<String>,
    pub adn_url: Option<String>,
    /// Extra CA certificates, PEM.
    pub ca_bundle: Option<PathBuf>,
    /// Waits before each lookup after an uncertain submission.
    pub recovery_delays: Option<Vec<Duration>>,
}

impl ClientOptions {
    pub fn new(environment: Environment) -> ClientOptions {
        ClientOptions {
            environment,
            sefin_url: None,
            adn_url: None,
            ca_bundle: None,
            recovery_delays: None,
        }
    }
}

/// The RFB's Sefin and ADN over mutual TLS.
pub struct Client {
    connector: Connector,
}

impl Client {
    /// Sends a signed DPS; see [`Error::UnknownOutcome`] for when the result
    /// is not known.
    pub fn submit(&self, signed_xml: &str, dps_id: &str) -> Result<Issued> {
        self.connector.submit_dps(signed_xml, dps_id)
    }

    /// The access key of the NFS-e issued for the DPS id, if any.
    pub fn lookup(&self, dps_id: &str) -> Result<Option<String>> {
        self.connector.lookup_dps(dps_id)
    }

    /// The NFS-e XML.
    pub fn fetch_nfse(&self, chave: &str) -> Result<String> {
        self.connector.fetch_xml(chave)
    }

    /// The ISSQN rate a municipality has for cTribNac + cTribMun on a date.
    pub fn municipal_rate(
        &self,
        municipality: &str,
        c_trib_nac: &str,
        c_trib_mun: &str,
        date: &str,
    ) -> Result<MunicipalRate> {
        self.connector
            .municipal_rate(municipality, c_trib_nac, c_trib_mun, date)
    }

    /// A municipality's codes under a cTribNac on a date, and its convênio.
    pub fn municipal_codes(
        &self,
        municipality: &str,
        c_trib_nac: &str,
        date: &str,
        max_misses: u32,
        cap: u32,
    ) -> Result<MunicipalCodes> {
        self.connector
            .municipal_codes(municipality, c_trib_nac, date, max_misses, cap)
    }

    /// The DANFSe PDF.
    pub fn fetch_danfe(&self, chave: &str) -> Result<Vec<u8>> {
        self.connector.fetch_danfe(chave)
    }
}
