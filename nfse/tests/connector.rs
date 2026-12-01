// SPDX-License-Identifier: GPL-3.0-only
//! The connector against a local HTTPS server that requires a client
//! certificate, with the client key on a SoftHSM token.

use nfse::connector::{Connector, Endpoints, MunicipalRate, gunzip_b64, gzip_b64};
use nfse::pkcs11::{Selection, Token};
use nfse_testkit::*;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static LOCK: Mutex<()> = Mutex::new(());

fn connector(t: &TestToken, base: &str) -> Connector {
    let token = Token::open(Path::new(&softhsm_module()), &Selection::default(), || {
        Ok(PIN.into())
    })
    .unwrap();
    let tls = nfse::tls::connector(Arc::new(token), Some(&t.path("ca.pem"))).unwrap();
    let mut c = Connector::new(
        tls,
        Endpoints {
            sefin: format!("{base}/SefinNacional"),
            adn: base.to_string(),
        },
    );
    c.recovery_delays = vec![Duration::from_millis(10)];
    c
}

fn ok_body(xml: &str) -> String {
    format!(
        r#"{{"chaveAcesso":"3106200","nfseXmlGZipB64":"{}"}}"#,
        gzip_b64(xml.as_bytes())
    )
}

fn ready() -> Option<std::sync::MutexGuard<'static, ()>> {
    if !have(&["softhsm2-util", "pkcs11-tool", "openssl"]) {
        eprintln!("skipped: SoftHSM, OpenSC tools or openssl not installed");
        return None;
    }
    Some(LOCK.lock().unwrap_or_else(|e| e.into_inner()))
}

#[test]
fn submits_over_tls12_when_the_server_renegotiates_for_the_certificate() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|method, path, body| {
            assert_eq!((method, path), ("POST", "/SefinNacional/nfse"));
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            let dps = gunzip_b64(v["dpsXmlGZipB64"].as_str().unwrap()).unwrap();
            assert_eq!(dps, b"<DPS>signed</DPS>");
            (201, "application/json".into(), ok_body("<NFSe>ok</NFSe>"))
        }),
    );
    let issued = connector(&t, &base)
        .submit_dps("<DPS>signed</DPS>", "DPS1")
        .unwrap();
    assert_eq!(issued.nfse_xml, "<NFSe>ok</NFSe>");
    assert_eq!(issued.chave_acesso, "3106200");
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.authenticated, 1,
        "client certificate presented and verified"
    );
    assert_eq!(seen.versions, ["TLSv1.2"]);
}

#[test]
fn rejection_lists_the_errors_without_retrying() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|_, _, _| {
            (
                400,
                "application/json".into(),
                r#"{"erros":[{"codigo":"E0004","descricao":"Id"}]}"#.into(),
            )
        }),
    );
    match connector(&t, &base).submit_dps("<DPS/>", "DPS1") {
        Err(nfse::Error::Rejected(e)) => assert_eq!(e, ["E0004 - Id"]),
        other => panic!("{other:?}"),
    }
    assert_eq!(seen.lock().unwrap().requests, ["POST /SefinNacional/nfse"]);
}

#[test]
fn server_error_is_recovered_by_looking_up_the_dps_id() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|method, path, _| match (method, path) {
            ("POST", _) => (502, "text/plain".into(), "bad gateway".into()),
            ("GET", "/SefinNacional/dps/DPS1") => (
                200,
                "application/json".into(),
                r#"{"idDps":"DPS1","chaveAcesso":"K1"}"#.into(),
            ),
            ("GET", "/SefinNacional/nfse/K1") => {
                (200, "application/json".into(), ok_body("<NFSe>K1</NFSe>"))
            }
            _ => (404, "text/plain".into(), String::new()),
        }),
    );
    let issued = connector(&t, &base).submit_dps("<DPS/>", "DPS1").unwrap();
    assert_eq!(issued.nfse_xml, "<NFSe>K1</NFSe>");
    assert_eq!(
        seen.lock().unwrap().requests,
        [
            "POST /SefinNacional/nfse",
            "GET /SefinNacional/dps/DPS1",
            "GET /SefinNacional/nfse/K1"
        ]
    );
}

#[test]
fn unknown_outcome_resends_the_same_payload_once() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|_, _, _| (503, "text/plain".into(), "down".into())),
    );
    match connector(&t, &base).submit_dps("<DPS/>", "DPS1") {
        Err(nfse::Error::UnknownOutcome { .. }) => {}
        other => panic!("{other:?}"),
    }
    let requests = seen.lock().unwrap().requests.clone();
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("POST")).count(),
        2,
        "{requests:?}"
    );
}

#[test]
fn fetches_the_danfse_pdf() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, _) = serve(
        &t,
        Box::new(|_, path, _| {
            assert_eq!(path, "/danfse/K1");
            (200, "application/pdf".into(), "%PDF-1.4 x".into())
        }),
    );
    assert_eq!(
        connector(&t, &base).fetch_danfe("K1").unwrap(),
        b"%PDF-1.4 x"
    );
}

#[test]
fn submits_when_the_certificate_is_asked_in_the_first_handshake() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve_with(
        &t,
        ClientAuth::Initial,
        Box::new(|_, _, _| (201, "application/json".into(), ok_body("<NFSe/>"))),
    );
    connector(&t, &base).submit_dps("<DPS/>", "DPS1").unwrap();
    assert_eq!(seen.lock().unwrap().authenticated, 1);
}

#[test]
fn token_with_always_authenticate_key_works_through_renegotiation() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(true);
    let (base, seen) = serve(
        &t,
        Box::new(|_, _, _| (201, "application/json".into(), ok_body("<NFSe/>"))),
    );
    connector(&t, &base).submit_dps("<DPS/>", "DPS1").unwrap();
    assert_eq!(seen.lock().unwrap().authenticated, 1);
}

#[test]
fn looks_up_the_iss_rate_of_a_municipal_service_code() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, _) = serve(
        &t,
        Box::new(|method, path, _| {
            assert_eq!(method, "GET");
            match path {
                "/parametrizacao/3106200/01.01.01.001/2026-12-01/aliquota" => (
                    200,
                    "application/json".into(),
                    r#"{"aliquotas":{"01.01.01.001":[{"Incidencia":"SIM","Aliq":5.00,"DtIni":"2023-01-02T00:00:00","DtFim":null}]},"mensagem":"Alíquotas recuperadas com sucesso."}"#.into(),
                ),
                "/parametrizacao/3106200/01.01.01.009/2026-12-01/aliquota" => (
                    404,
                    "application/json".into(),
                    r#"{"aliquotas":null,"mensagem":"Não há alíquota para o serviço."}"#.into(),
                ),
                _ => (
                    400,
                    "application/json".into(),
                    r#"{"aliquotas":null,"mensagem":"Chamada mal formada."}"#.into(),
                ),
            }
        }),
    );
    let c = connector(&t, &base);
    let found = c
        .municipal_rate("3106200", "010101", "001", "2026-12-01")
        .unwrap();
    assert_eq!(
        found,
        MunicipalRate {
            service: "01.01.01.001".into(),
            found: true,
            incidence: Some("SIM".into()),
            rate: Some(5.0),
            valid_from: Some("2023-01-02".into()),
            valid_to: None,
            message: "Alíquotas recuperadas com sucesso.".into(),
        }
    );
    let missing = c
        .municipal_rate("3106200", "010101", "009", "2026-12-01")
        .unwrap();
    assert!(!missing.found);
    assert_eq!(missing.rate, None);
    assert_eq!(missing.message, "Não há alíquota para o serviço.");
}

#[test]
fn scans_a_municipality_for_its_codes_under_a_national_one() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|_, path, _| {
            let rate = |aliq: &str| {
                format!(
                    r#"{{"aliquotas":{{"x":[{{"Incidencia":"SIM","Aliq":{aliq},"DtIni":"2023-01-02T00:00:00","DtFim":null}}]}},"mensagem":"ok"}}"#
                )
            };
            match path {
                "/parametrizacao/3106200/convenio" => (
                    200,
                    "application/json".into(),
                    r#"{"parametrosConvenio":{"aderenteAmbienteNacional":1,"aderenteEmissorNacional":1},"mensagem":"ok"}"#.into(),
                ),
                "/parametrizacao/3106200/01.01.01.001/2026-12-01/aliquota" => (200, "application/json".into(), rate("5.00")),
                "/parametrizacao/3106200/01.01.01.002/2026-12-01/aliquota" => (200, "application/json".into(), rate("2.00")),
                "/parametrizacao/3106200/01.01.01.004/2026-12-01/aliquota" => (200, "application/json".into(), rate("3.50")),
                _ => (
                    404,
                    "application/json".into(),
                    r#"{"aliquotas":null,"mensagem":"none"}"#.into(),
                ),
            }
        }),
    );
    let found = connector(&t, &base)
        .municipal_codes("3106200", "010101", "2026-12-01", 3, 50)
        .unwrap();
    assert_eq!(
        found.agreement.unwrap()["aderenteEmissorNacional"],
        serde_json::json!(1)
    );
    let codes: Vec<_> = found
        .codes
        .iter()
        .map(|r| (r.service.as_str(), r.rate))
        .collect();
    assert_eq!(
        codes,
        [
            ("01.01.01.001", Some(5.0)),
            ("01.01.01.002", Some(2.0)),
            ("01.01.01.004", Some(3.5))
        ]
    );
    // The convênio, then 001 to 007: three misses after 004 end the scan.
    let asked = seen.lock().unwrap().requests.len();
    assert_eq!(asked, 8);
}

#[test]
fn a_scan_stops_at_its_cap_and_a_municipality_without_convenio_has_none() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|_, path, _| {
            if path.ends_with("/aliquota") {
                (200, "application/json".into(), r#"{"aliquotas":{"x":[{"Incidencia":"SIM","Aliq":5,"DtIni":"2023-01-02T00:00:00","DtFim":null}]},"mensagem":"ok"}"#.into())
            } else {
                (
                    404,
                    "application/json".into(),
                    r#"{"parametrosConvenio":null,"mensagem":"inativo"}"#.into(),
                )
            }
        }),
    );
    let found = connector(&t, &base)
        .municipal_codes("3106200", "010101", "2026-12-01", 3, 4)
        .unwrap();
    assert!(found.agreement.is_none());
    assert_eq!(found.codes.len(), 4);
    assert_eq!(seen.lock().unwrap().requests.len(), 5);
}
