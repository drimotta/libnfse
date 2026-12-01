// SPDX-License-Identifier: GPL-3.0-only
//! Talks to Sefin Nacional (DPS submission, NFS-e lookup) and ADN (DANFSe
//! PDF, municipal parameters) over mutual TLS.

use crate::dps::Environment;
#[allow(unused_imports)]
use crate::error::{Context as _, Error, Kind, Result};
use crate::http::Client;
use crate::tls::TokenTls;
const KIND: Kind = Kind::Network;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub sefin: String,
    pub adn: String,
}

impl Endpoints {
    pub fn for_env(env: Environment) -> Endpoints {
        match env {
            Environment::Production => Endpoints {
                sefin: "https://sefin.nfse.gov.br/SefinNacional".into(),
                adn: "https://adn.nfse.gov.br".into(),
            },
            Environment::Staging => Endpoints {
                sefin: "https://sefin.producaorestrita.nfse.gov.br/SefinNacional".into(),
                adn: "https://adn.producaorestrita.nfse.gov.br".into(),
            },
        }
    }
}

const PRODUCTION_ADN: &str = "https://adn.nfse.gov.br";
const STAGING_ADN: &str = "https://adn.producaorestrita.nfse.gov.br";

/// Where ADN's municipal parameters are read. Production's in both
/// environments: they are each municipality's real settings, and the
/// restricted environment's /parametrizacao answers every request with an
/// empty 404 (checked with a CNPJ certificate on 2026-12-01, when
/// production's answered). A stand-in ADN, in tests, answers for itself.
pub fn parameters_base(adn: &str) -> String {
    let adn = adn.trim_end_matches('/');
    let base = if adn == STAGING_ADN {
        PRODUCTION_ADN
    } else {
        adn
    };
    format!("{base}/parametrizacao")
}

pub fn gzip_b64(data: &[u8]) -> String {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(data).expect("in-memory write");
    B64.encode(gz.finish().expect("in-memory gzip"))
}

pub fn gunzip_b64(text: &str) -> Result<Vec<u8>> {
    let raw = B64.decode(text.trim()).context_as(KIND, "bad base64")?;
    let mut out = Vec::new();
    GzDecoder::new(&raw[..])
        .read_to_end(&mut out)
        .context_as(KIND, "bad gzip")?;
    Ok(out)
}

/// Looks up a JSON field ignoring case (real responses vary).
fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn text_field(value: &Value, name: &str) -> Option<String> {
    field(value, name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The messages of an error response (`erros`, `erro`, object or array).
pub fn error_messages(body: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["erros", "erro"] {
        let items = match field(body, key) {
            Some(Value::Array(items)) => items.clone(),
            Some(v @ Value::Object(_)) => vec![v.clone()],
            _ => continue,
        };
        for item in items {
            let parts: Vec<String> = ["codigo", "descricao", "complemento", "mensagem"]
                .iter()
                .filter_map(|k| text_field(&item, k))
                .filter(|s| !s.is_empty())
                .collect();
            out.push(if parts.is_empty() {
                item.to_string()
            } else {
                parts.join(" - ")
            });
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct Issued {
    pub chave_acesso: String,
    pub nfse_xml: String,
}

pub struct Connector {
    client: Client,
    endpoints: Endpoints,
    /// Waits between lookups after an uncertain submission.
    pub recovery_delays: Vec<Duration>,
    /// Waits between the queries of a scan of municipal codes, to be light
    /// on ADN.
    pub scan_delay: Duration,
}

impl Connector {
    pub fn new(tls: TokenTls, endpoints: Endpoints) -> Connector {
        Connector {
            client: Client::new(tls),
            endpoints,
            recovery_delays: [2, 5, 10].map(Duration::from_secs).to_vec(),
            scan_delay: Duration::from_millis(100),
        }
    }

    fn get_json(&self, url: &str) -> std::result::Result<Option<Value>, String> {
        let resp = self
            .client
            .request("GET", url, "application/json", None)
            .map_err(|e| format!("{e:#}"))?;
        match resp.status {
            200..=299 => serde_json::from_slice(&resp.body)
                .map(Some)
                .map_err(|e| format!("bad JSON from {url}: {e}")),
            404 => Ok(None),
            code => Err(format!("HTTP {code} from {url}: {}", resp.text())),
        }
    }

    /// The access key of the NFS-e generated from a DPS, if there is one.
    pub fn lookup_dps(&self, dps_id: &str) -> Result<Option<String>> {
        let url = format!("{}/dps/{dps_id}", self.endpoints.sefin);
        match self.get_json(&url).map_err(|e| anyhow!("{e}"))? {
            Some(body) => Ok(Some(
                text_field(&body, "chaveAcesso")
                    .ok_or_else(|| anyhow!("no chaveAcesso in {body}"))?,
            )),
            None => Ok(None),
        }
    }

    /// Sends the signed DPS. When the outcome is uncertain (network error,
    /// 5xx), looks the DPS id up instead of sending it again, and sends the
    /// same bytes once more only if it is still unknown.
    pub fn submit_dps(&self, signed_xml: &str, dps_id: &str) -> Result<Issued> {
        let unknown = |message: String| Error::UnknownOutcome {
            dps_id: dps_id.to_string(),
            message,
        };
        let body = json!({ "dpsXmlGZipB64": gzip_b64(signed_xml.as_bytes()) });
        let mut errors: Vec<String> = Vec::new();
        for attempt in 0..2 {
            match self.post(&body) {
                Ok(issued) => return Ok(issued),
                Err(PostError::Rejected(errors_list)) => {
                    if attempt == 0 {
                        return Err(Error::Rejected(errors_list));
                    }
                    // A rejection of the resend may be the duplicate of a DPS
                    // the first attempt did create.
                    errors.push(format!("resend rejected: {}", errors_list.join("; ")));
                }
                Err(PostError::Uncertain(why)) => errors.push(format!("submit: {why}")),
            }
            for delay in &self.recovery_delays {
                std::thread::sleep(*delay);
                match self.lookup_dps(dps_id) {
                    Ok(Some(chave)) => {
                        return match self.fetch_xml(&chave) {
                            Ok(nfse_xml) => Ok(Issued {
                                chave_acesso: chave,
                                nfse_xml,
                            }),
                            Err(e) => Err(unknown(format!(
                                "NFS-e {chave} exists but cannot be fetched: {e:#}"
                            ))),
                        };
                    }
                    Ok(None) => {}
                    Err(e) => errors.push(format!("lookup: {e:#}")),
                }
            }
        }
        errors.dedup();
        Err(unknown(errors.join("; ")))
    }

    fn post(&self, body: &Value) -> std::result::Result<Issued, PostError> {
        let url = format!("{}/nfse", self.endpoints.sefin);
        let payload = serde_json::to_vec(body).expect("JSON");
        let resp = self
            .client
            .request("POST", &url, "application/json", Some(&payload))
            .map_err(|e| PostError::Uncertain(format!("{e:#}")))?;
        match resp.status {
            200..=299 => {
                let body: Value = serde_json::from_slice(&resp.body)
                    .map_err(|e| PostError::Uncertain(format!("bad JSON: {e}")))?;
                let chave = text_field(&body, "chaveAcesso")
                    .ok_or_else(|| PostError::Uncertain(format!("no chaveAcesso in {body}")))?;
                let xml = text_field(&body, "nfseXmlGZipB64")
                    .ok_or_else(|| PostError::Uncertain(format!("no nfseXmlGZipB64 in {body}")))?;
                let xml = gunzip_b64(&xml).map_err(|e| PostError::Uncertain(format!("{e:#}")))?;
                Ok(Issued {
                    chave_acesso: chave,
                    nfse_xml: String::from_utf8_lossy(&xml).into_owned(),
                })
            }
            code @ 400..=499 => {
                let text = resp.text();
                let messages = serde_json::from_str::<Value>(&text)
                    .map(|v| error_messages(&v))
                    .unwrap_or_default();
                let messages = if messages.is_empty() {
                    vec![format!("HTTP {code}: {text}")]
                } else {
                    messages
                };
                Err(PostError::Rejected(messages))
            }
            code => Err(PostError::Uncertain(format!(
                "HTTP {code}: {}",
                resp.text()
            ))),
        }
    }

    /// The NFS-e XML for an access key.
    pub fn fetch_xml(&self, chave: &str) -> Result<String> {
        let url = format!("{}/nfse/{chave}", self.endpoints.sefin);
        let body = self
            .get_json(&url)
            .map_err(|e| anyhow!("{e}"))?
            .ok_or_else(|| anyhow!("NFS-e {chave} not found"))?;
        let xml = text_field(&body, "nfseXmlGZipB64")
            .ok_or_else(|| anyhow!("no nfseXmlGZipB64 in {body}"))?;
        String::from_utf8(gunzip_b64(&xml)?).context_as(KIND, "NFS-e XML is not UTF-8")
    }

    /// The ISSQN rate a municipality has for cTribNac + cTribMun on a date.
    pub fn municipal_rate(
        &self,
        municipality: &str,
        c_trib_nac: &str,
        c_trib_mun: &str,
        date: &str,
    ) -> Result<MunicipalRate> {
        let url = municipal_rate_url(
            &parameters_base(&self.endpoints.adn),
            municipality,
            c_trib_nac,
            c_trib_mun,
            date,
        )?;
        let service = url.split('/').rev().nth(2).unwrap_or_default().to_string();
        let resp = self
            .client
            .request("GET", &url, "application/json", None)
            .context_as(KIND, "municipal rate")?;
        parse_municipal_rate(&service, resp.status, &resp.body)
    }

    /// The municipality's codes under a cTribNac on a date. ADN has no
    /// route that lists them, so this asks for 001, 002 and on, until
    /// `max_misses` in a row are missing or `cap` codes were asked, one
    /// TLS client and so one PIN for all of it.
    pub fn municipal_codes(
        &self,
        municipality: &str,
        c_trib_nac: &str,
        date: &str,
        max_misses: u32,
        cap: u32,
    ) -> Result<MunicipalCodes> {
        let parameters = parameters_base(&self.endpoints.adn);
        let url = format!("{parameters}/{municipality}/convenio");
        if !digits(municipality, 7) {
            return Err(Error::Input(format!(
                "not a municipality code: {municipality}"
            )));
        }
        let resp = self
            .client
            .request("GET", &url, "application/json", None)
            .context_as(KIND, "convênio")?;
        let agreement = match resp.status {
            200 => serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .and_then(|v| v.get("parametrosConvenio").cloned())
                .filter(|v| !v.is_null()),
            404 => None,
            status => bail!("convênio of {municipality}: HTTP {status}"),
        };
        let mut codes = Vec::new();
        let mut misses = 0;
        for n in 1..=cap.min(999) {
            std::thread::sleep(self.scan_delay);
            let rate = self.municipal_rate(municipality, c_trib_nac, &format!("{n:03}"), date)?;
            if rate.found {
                misses = 0;
                codes.push(rate);
            } else {
                misses += 1;
                if misses >= max_misses {
                    break;
                }
            }
        }
        Ok(MunicipalCodes { agreement, codes })
    }

    /// The DANFSe PDF for an access key.
    pub fn fetch_danfe(&self, chave: &str) -> Result<Vec<u8>> {
        let url = format!("{}/danfse/{chave}", self.endpoints.adn);
        let resp = self
            .client
            .request("GET", &url, "application/pdf", None)
            .context_as(KIND, "DANFSe")?;
        if resp.status != 200 {
            bail!("DANFSe: HTTP {} from {url}", resp.status);
        }
        if !resp.body.starts_with(b"%PDF") {
            bail!("DANFSe response is not a PDF");
        }
        Ok(resp.body)
    }
}

/// What a municipality's parameters say of a service code on a date
/// (ADN `/parametrizacao/{municipio}/{servico}/{competencia}/aliquota`).
#[derive(Debug, Clone, PartialEq)]
pub struct MunicipalRate {
    /// The complete code, II.SS.DD.CCC: cTribNac and cTribMun.
    pub service: String,
    /// Whether the municipality has the code on that date.
    pub found: bool,
    /// "SIM" or "NAO": whether the ISSQN is due.
    pub incidence: Option<String>,
    /// The ISSQN rate, in percent.
    pub rate: Option<f64>,
    /// YYYY-MM-DD.
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    /// ADN's own words.
    pub message: String,
}

fn digits(text: &str, n: usize) -> bool {
    text.len() == n && text.bytes().all(|b| b.is_ascii_digit())
}

/// The ADN query for a service code under `parameters` (see
/// [`parameters_base`]): the code dotted (undotted it is refused), the date
/// ISO (ADN reads other dates month first).
pub fn municipal_rate_url(
    parameters: &str,
    municipality: &str,
    c_trib_nac: &str,
    c_trib_mun: &str,
    date: &str,
) -> Result<String> {
    let iso = date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    if !digits(municipality, 7) || !digits(c_trib_nac, 6) || !digits(c_trib_mun, 3) || !iso {
        return Err(Error::Input(format!(
            "a rate query takes a 7-digit municipality, a 6-digit cTribNac, a 3-digit cTribMun and a YYYY-MM-DD date, not {municipality} {c_trib_nac} {c_trib_mun} {date}"
        )));
    }
    let service = format!(
        "{}.{}.{}.{c_trib_mun}",
        &c_trib_nac[..2],
        &c_trib_nac[2..4],
        &c_trib_nac[4..]
    );
    Ok(format!(
        "{parameters}/{municipality}/{service}/{date}/aliquota"
    ))
}

/// ADN's answer: 200 with the rate in force, 404 when the municipality has
/// no such code; anything else is an error.
pub fn parse_municipal_rate(service: &str, status: u16, body: &[u8]) -> Result<MunicipalRate> {
    let json: Option<Value> = serde_json::from_slice(body).ok();
    let message = json
        .as_ref()
        .and_then(|v| text_field(v, "mensagem"))
        .unwrap_or_default();
    match (status, &json) {
        (200, Some(v)) => {
            let rate = v["aliquotas"]
                .as_object()
                .and_then(|m| m.get(service).or_else(|| m.values().next()))
                .and_then(|list| list.as_array()?.first().cloned())
                .ok_or_else(|| anyhow!("no rate for {service} in {v}"))?;
            let day = |name: &str| {
                rate[name]
                    .as_str()
                    .map(|d| d.chars().take(10).collect::<String>())
            };
            Ok(MunicipalRate {
                service: service.into(),
                found: true,
                incidence: rate["Incidencia"].as_str().map(str::to_string),
                rate: rate["Aliq"].as_f64(),
                valid_from: day("DtIni"),
                valid_to: day("DtFim"),
                message,
            })
        }
        (404, Some(_)) => Ok(MunicipalRate {
            service: service.into(),
            found: false,
            incidence: None,
            rate: None,
            valid_from: None,
            valid_to: None,
            message,
        }),
        _ => bail!(
            "municipal rate of {service}: HTTP {status}: {}",
            if message.is_empty() {
                String::from_utf8_lossy(body).chars().take(300).collect()
            } else {
                message
            }
        ),
    }
}

/// What ADN's municipal parameters say of a municipality under a national
/// service code: its convênio (`parametrosConvenio`, None when it has no
/// active one) and the municipal codes found, with their rates.
#[derive(Debug, Clone, PartialEq)]
pub struct MunicipalCodes {
    pub agreement: Option<Value>,
    pub codes: Vec<MunicipalRate>,
}

enum PostError {
    Rejected(Vec<String>),
    Uncertain(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_round_trip() {
        assert_eq!(gunzip_b64(&gzip_b64(b"<DPS/>")).unwrap(), b"<DPS/>");
    }

    #[test]
    fn error_messages_tolerate_shapes_and_case() {
        let body = json!({"erros": [{"Codigo": "E0004", "Descricao": "Id invalido"}], "erro": {"mensagem": "x"}});
        assert_eq!(error_messages(&body), ["E0004 - Id invalido", "x"]);
        assert!(error_messages(&json!({})).is_empty());
    }

    #[test]
    fn municipal_parameters_come_from_production_adn_in_both_environments() {
        for env in [Environment::Staging, Environment::Production] {
            assert_eq!(
                parameters_base(&Endpoints::for_env(env).adn),
                "https://adn.nfse.gov.br/parametrizacao"
            );
        }
        assert_eq!(
            parameters_base("https://localhost:8443"),
            "https://localhost:8443/parametrizacao",
            "a stand-in ADN answers for itself"
        );
    }

    #[test]
    fn a_municipal_rate_url_takes_the_dotted_service_and_an_iso_date() {
        assert_eq!(
            municipal_rate_url(
                "https://adn/parametrizacao",
                "3106200",
                "010101",
                "001",
                "2026-12-01"
            )
            .unwrap(),
            "https://adn/parametrizacao/3106200/01.01.01.001/2026-12-01/aliquota"
        );
        for (mun, nac, code, date) in [
            ("310620", "010101", "001", "2026-12-01"),
            ("3106200", "01.01.01", "001", "2026-12-01"),
            ("3106200", "010101", "1", "2026-12-01"),
            ("3106200", "010101", "001", "01-12-2026"),
            ("3106200", "010101", "001", "2026-12-01/../x"),
        ] {
            assert!(
                matches!(
                    municipal_rate_url("https://adn/parametrizacao", mun, nac, code, date),
                    Err(Error::Input(_))
                ),
                "{mun} {nac} {code} {date}"
            );
        }
    }

    #[test]
    fn a_malformed_rate_query_is_an_error_with_the_reason() {
        let e = parse_municipal_rate(
            "01.01.01.001",
            400,
            br#"{"aliquotas":null,"mensagem":"Chamada mal formada."}"#,
        )
        .unwrap_err();
        assert!(e.to_string().contains("Chamada mal formada."), "{e}");
        assert!(parse_municipal_rate("01.01.01.001", 500, b"oops").is_err());
    }

    #[test]
    fn endpoints_per_environment() {
        assert!(
            Endpoints::for_env(Environment::Staging)
                .sefin
                .contains("producaorestrita")
        );
        assert_eq!(
            Endpoints::for_env(Environment::Production).adn,
            "https://adn.nfse.gov.br"
        );
    }
}
