// SPDX-License-Identifier: GPL-3.0-only
//! What a certificate says about its holder and whether it can be used to
//! sign a DPS and to authenticate the TLS client.
//!
//! ICP-Brasil certificates carry the holder's CPF or CNPJ in `otherName`
//! entries of the subject alternative name (DOC-ICP-04):
//! `2.16.76.1.3.1` holds the e-CPF holder's data (birth date, then the CPF),
//! `2.16.76.1.3.3` the e-CNPJ's CNPJ. Older certificates may only have it
//! after a colon in the common name (`NAME:12345678000195`).
#![forbid(unsafe_code)]

use crate::error::{Error, Result};
use chrono::{DateTime, Utc};
use x509_parser::prelude::*;

const OID_PF_DATA: &str = "2.16.76.1.3.1";
const OID_CNPJ: &str = "2.16.76.1.3.3";

/// The facts about a certificate that matter for choosing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    /// The full subject, as in `CN=...,OU=...`.
    pub subject: String,
    /// The common name without the `:document` suffix.
    pub holder: String,
    /// The CNPJ of an e-CNPJ certificate.
    pub cnpj: Option<String>,
    /// The CPF of an e-CPF certificate.
    pub cpf: Option<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub is_ca: bool,
    pub digital_signature: bool,
    /// `None` when the certificate has no extended key usage.
    pub client_auth: Option<bool>,
}

impl CertificateInfo {
    pub fn parse(der: &[u8]) -> Result<CertificateInfo> {
        let (_, cert) = parse_x509_certificate(der)
            .map_err(|e| Error::Token(format!("bad certificate: {e}")))?;
        let common_name = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .unwrap_or_default()
            .to_string();
        let (holder, suffix) = match common_name.rsplit_once(':') {
            Some((name, doc)) if is_digits(doc) => (name.to_string(), Some(doc.to_string())),
            _ => (common_name.clone(), None),
        };
        let (mut cnpj, mut cpf) = (None, None);
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for name in &san.value.general_names {
                if let GeneralName::OtherName(oid, value) = name {
                    let Some(text) = der_string(value) else {
                        continue;
                    };
                    match oid.to_id_string().as_str() {
                        OID_CNPJ if text.len() == 14 && is_digits(&text) => cnpj = Some(text),
                        OID_PF_DATA if text.len() >= 19 && is_digits(&text[8..19]) => {
                            cpf = Some(text[8..19].to_string())
                        }
                        _ => {}
                    }
                }
            }
        }
        if cnpj.is_none() && cpf.is_none() {
            match suffix {
                Some(d) if d.len() == 14 => cnpj = Some(d),
                Some(d) if d.len() == 11 => cpf = Some(d),
                _ => {}
            }
        }
        let time = |t: ASN1Time| DateTime::from_timestamp(t.timestamp(), 0).unwrap_or_default();
        let ku = cert.key_usage().ok().flatten();
        let eku = cert.extended_key_usage().ok().flatten();
        let bc = cert.basic_constraints().ok().flatten();
        Ok(CertificateInfo {
            subject: cert.subject().to_string(),
            holder,
            cnpj,
            cpf,
            not_before: time(cert.validity().not_before),
            not_after: time(cert.validity().not_after),
            is_ca: bc.is_some_and(|b| b.value.ca),
            digital_signature: ku.is_none_or(|k| k.value.digital_signature()),
            client_auth: eku.map(|e| e.value.client_auth || e.value.any),
        })
    }

    /// In date at `now`: not expired and already valid.
    pub fn in_date(&self, now: DateTime<Utc>) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    /// In date, not a CA, allowed to sign and to authenticate a TLS client.
    pub fn usable(&self, now: DateTime<Utc>) -> bool {
        self.in_date(now)
            && !self.is_ca
            && self.digital_signature
            && self.client_auth != Some(false)
    }

    /// The document the certificate identifies: the CNPJ, else the CPF.
    pub fn document(&self) -> Option<&str> {
        self.cnpj.as_deref().or(self.cpf.as_deref())
    }
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// The text of a DER string value (OCTET, UTF8, Printable or IA5 STRING),
/// possibly still wrapped in the `[0] EXPLICIT` tag of `otherName`.
fn der_string(mut der: &[u8]) -> Option<String> {
    loop {
        let (&tag, rest) = der.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 2 || rest.len() < n {
                return None;
            }
            let len = rest[..n]
                .iter()
                .fold(0usize, |acc, b| acc << 8 | usize::from(*b));
            rest = &rest[n..];
            len
        };
        let content = rest.get(..len)?;
        match tag {
            0xa0 => der = content,
            0x04 | 0x0c | 0x13 | 0x16 => return String::from_utf8(content.to_vec()).ok(),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "token")]
    use chrono::TimeZone;

    /// A self-signed certificate built with OpenSSL, valid from `from` for
    /// `days` days.
    #[cfg(feature = "token")]
    fn make(cn: &str, other_names: &[(&str, &[u8])], from: i64, days: u32, ca: bool) -> Vec<u8> {
        use openssl::asn1::{Asn1Object, Asn1Time};
        use openssl::bn::BigNum;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::{
            BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
        };
        use openssl::x509::{X509Builder, X509NameBuilder};

        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(from).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(from + i64::from(days) * 86400).unwrap())
            .unwrap();
        if ca {
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
        }
        b.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        b.append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap())
            .unwrap();
        if !other_names.is_empty() {
            let mut san = SubjectAlternativeName::new();
            for (oid, value) in other_names {
                // An OCTET STRING, as ICP-Brasil writes these values.
                let mut der = vec![0x04, value.len() as u8];
                der.extend_from_slice(value);
                san.other_name2(Asn1Object::from_str(oid).unwrap(), &der);
            }
            let ctx = b.x509v3_context(None, None);
            let ext = san.build(&ctx).unwrap();
            b.append_extension(ext).unwrap();
        }
        b.sign(&key, MessageDigest::sha256()).unwrap();
        b.build().to_der().unwrap()
    }

    #[cfg(feature = "token")]
    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap()
    }

    #[cfg(feature = "token")]
    const MAY_2026: i64 = 1_780_000_000;

    #[cfg(feature = "token")]
    #[test]
    fn reads_the_cnpj_of_an_e_cnpj() {
        let der = make(
            "ACME SERVICOS LTDA:12345678000195",
            &[("2.16.76.1.3.3", b"12345678000195")],
            MAY_2026,
            365,
            false,
        );
        let info = CertificateInfo::parse(&der).unwrap();
        assert_eq!(info.holder, "ACME SERVICOS LTDA");
        assert_eq!(info.cnpj.as_deref(), Some("12345678000195"));
        assert_eq!(info.cpf, None);
        assert_eq!(info.document(), Some("12345678000195"));
        assert!(info.usable(now()));
    }

    #[cfg(feature = "token")]
    #[test]
    fn reads_the_cpf_of_an_e_cpf_after_the_birth_date() {
        // Birth date (8), CPF (11), NIS (11), RG, issuer.
        let data = b"0101199012345678901000000000001234567SSPMG";
        let der = make(
            "MARIA DA SILVA:12345678901",
            &[("2.16.76.1.3.1", data)],
            MAY_2026,
            365,
            false,
        );
        let info = CertificateInfo::parse(&der).unwrap();
        assert_eq!(info.holder, "MARIA DA SILVA");
        assert_eq!(info.cpf.as_deref(), Some("12345678901"));
        assert_eq!(info.cnpj, None);
        assert_eq!(info.document(), Some("12345678901"));
    }

    #[cfg(feature = "token")]
    #[test]
    fn falls_back_to_the_document_after_the_colon_in_the_common_name() {
        let der = make("ACME LTDA:12345678000195", &[], MAY_2026, 365, false);
        let info = CertificateInfo::parse(&der).unwrap();
        assert_eq!(info.cnpj.as_deref(), Some("12345678000195"));
        let der = make("MARIA:12345678901", &[], MAY_2026, 365, false);
        assert_eq!(
            CertificateInfo::parse(&der).unwrap().cpf.as_deref(),
            Some("12345678901")
        );
        let der = make("NO DOCUMENT", &[], MAY_2026, 365, false);
        let info = CertificateInfo::parse(&der).unwrap();
        assert_eq!(
            (info.document(), info.holder.as_str()),
            (None, "NO DOCUMENT")
        );
    }

    #[cfg(feature = "token")]
    #[test]
    fn expired_and_not_yet_valid_certificates_are_out_of_date() {
        let expired = make("OLD:12345678000195", &[], MAY_2026 - 400 * 86400, 30, false);
        let info = CertificateInfo::parse(&expired).unwrap();
        assert!(!info.in_date(now()));
        assert!(!info.usable(now()));

        let future = make("NEW:12345678000195", &[], MAY_2026 + 400 * 86400, 30, false);
        let info = CertificateInfo::parse(&future).unwrap();
        assert!(!info.in_date(now()));

        let good = make("OK:12345678000195", &[], MAY_2026, 365, false);
        assert!(CertificateInfo::parse(&good).unwrap().in_date(now()));
    }

    #[cfg(feature = "token")]
    #[test]
    fn a_ca_certificate_is_not_usable() {
        let der = make("SOME CA", &[], MAY_2026, 365, true);
        let info = CertificateInfo::parse(&der).unwrap();
        assert!(info.is_ca);
        assert!(!info.usable(now()));
    }

    #[test]
    fn garbage_is_a_token_error() {
        assert!(matches!(
            CertificateInfo::parse(b"not a certificate"),
            Err(Error::Token(_))
        ));
    }
}
