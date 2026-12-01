// SPDX-License-Identifier: GPL-3.0-only
//! The C API, called the way a C program calls it: JSON strings in, a JSON
//! string and a status code out.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use nfse::*;
use nfse_testkit::*;
use serde_json::{Value, json};
use std::ffi::{CStr, CString, c_char};
use std::process::Command;
use std::ptr;
use std::sync::Mutex;

// SOFTHSM2_CONF is process-wide, so the token tests run one at a time.
static LOCK: Mutex<()> = Mutex::new(());

const NOV: &str = include_str!("fixtures/nfse-ibscbs.xml");

fn ready() -> Option<std::sync::MutexGuard<'static, ()>> {
    if !have(&["softhsm2-util", "pkcs11-tool", "openssl", "xmlsec1"]) {
        eprintln!("skipped: SoftHSM, OpenSC tools, openssl or xmlsec1 not installed");
        return None;
    }
    Some(LOCK.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Takes the response the library allocated and frees it.
fn take(response: *mut c_char) -> Value {
    assert!(!response.is_null(), "no response");
    let text = unsafe { CStr::from_ptr(response) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { nfse_free(response) };
    serde_json::from_str(&text).unwrap()
}

type Fn = unsafe extern "C" fn(*const c_char, *mut *mut c_char) -> i32;
type SessionFn = unsafe extern "C" fn(*mut NfseSession, *const c_char, *mut *mut c_char) -> i32;

fn call(f: Fn, req: &Value) -> (i32, Value) {
    let req = CString::new(req.to_string()).unwrap();
    let mut out = ptr::null_mut();
    let code = unsafe { f(req.as_ptr(), &mut out) };
    (code, take(out))
}

fn call_session(f: SessionFn, s: *mut NfseSession, req: &Value) -> (i32, Value) {
    let req = CString::new(req.to_string()).unwrap();
    let mut out = ptr::null_mut();
    let code = unsafe { f(s, req.as_ptr(), &mut out) };
    (code, take(out))
}

fn open(req: &Value) -> (i32, *mut NfseSession, Value) {
    let req = CString::new(req.to_string()).unwrap();
    let mut out = ptr::null_mut();
    let mut session = ptr::null_mut();
    let code = unsafe { nfse_session_open(req.as_ptr(), &mut session, &mut out) };
    (code, session, take(out))
}

fn content() -> Value {
    let map = nfse_core::input::infdps_from_xml(NOV).unwrap();
    let mut map = nfse_core::input::combine(
        Some(map),
        &Default::default(),
        nfse_core::Environment::Staging,
    )
    .unwrap();
    for f in nfse_core::input::GENERATED {
        map.remove(f);
    }
    Value::Object(map)
}

fn build_request() -> Value {
    json!({
        "environment": "staging",
        "serie": "2026",
        "n_dps": "1126100509",
        "emitted_at": "2026-11-26T10:05:09-03:00",
        "content": content(),
    })
}

fn unsigned_dps() -> (String, String) {
    let (code, resp) = call(nfse_build_dps, &build_request());
    assert_eq!(code, NFSE_OK, "{resp}");
    (
        resp["id"].as_str().unwrap().to_string(),
        resp["xml"].as_str().unwrap().to_string(),
    )
}

fn session_request() -> Value {
    json!({"module": softhsm_module(), "pin": PIN})
}

#[test]
fn version_is_the_crate_version() {
    let v = unsafe { CStr::from_ptr(nfse_version()) }.to_str().unwrap();
    assert_eq!(v, env!("CARGO_PKG_VERSION"));
}

#[test]
fn build_uses_the_given_numbers_and_time() {
    let (code, resp) = call(nfse_build_dps, &build_request());
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["id"], "DPS310620021234567800019502026000001126100509");
    let xml = resp["xml"].as_str().unwrap();
    assert!(xml.contains("<serie>2026</serie><nDPS>1126100509</nDPS>"));
    assert!(xml.contains("<dhEmi>2026-11-26T10:05:09-03:00</dhEmi>"));
    assert!(xml.contains("<tpAmb>2</tpAmb>"));
}

#[test]
fn build_reuses_an_earlier_document_with_overrides() {
    let req = json!({
        "environment": "production",
        "serie": "2026",
        "n_dps": "7",
        "emitted_at": "2026-11-26T10:05:09-03:00",
        "reuse_xml": NOV,
        "content": {"dCompet": "2026-11-01"},
    });
    let (code, resp) = call(nfse_build_dps, &req);
    assert_eq!(code, NFSE_OK, "{resp}");
    let xml = resp["xml"].as_str().unwrap();
    assert!(xml.contains("<dCompet>2026-11-01</dCompet>"), "{xml}");
    assert!(xml.contains("<tpAmb>1</tpAmb>"));
}

#[test]
fn build_errors_are_input_errors_with_a_message() {
    let cases = [
        json!({"environment": "staging", "serie": "1", "n_dps": "1", "content": {}}),
        json!({"environment": "elsewhere", "serie": "1", "n_dps": "1", "content": content()}),
        json!({"environment": "staging", "serie": "1", "n_dps": "01", "content": content()}),
        json!({"environment": "staging", "content": content()}),
        json!({"environment": "staging", "serie": "1", "n_dps": "1", "emitted_at": "yesterday", "content": content()}),
        json!({"environment": "staging", "serie": "1", "n_dps": "1", "content": content(), "typo": 1}),
        json!([1, 2]),
    ];
    for req in cases {
        let (code, resp) = call(nfse_build_dps, &req);
        assert_eq!(code, NFSE_ERR_INPUT, "{req} -> {resp}");
        assert_eq!(resp["error"]["code"], "input");
        assert!(!resp["error"]["message"].as_str().unwrap().is_empty());
    }
}

#[test]
fn summarizes_a_dps_for_the_confirmation_dialog() {
    let (id, xml) = unsigned_dps();
    let (code, resp) = call(nfse_dps_summary, &json!({"xml": xml}));
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["id"], id.as_str());
    assert_eq!(resp["environment"], "staging");
    assert_eq!(resp["taker_name"], "Example Corp");
    assert_eq!(resp["taker_document"], Value::Null);
    assert_eq!(resp["amount"], "5500.00");
    assert_eq!(resp["provider_document"], "12345678000195");
    let (code, _) = call(nfse_dps_summary, &json!({"xml": "<DPS/>"}));
    assert_eq!(code, NFSE_ERR_INPUT);
}

/// Finds the element at `path` (names joined by "/") in a schema tree.
fn element<'a>(tree: &'a Value, path: &str) -> &'a Value {
    let mut at = tree;
    for name in path.split('/') {
        at = at["items"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|item| match item.get("choice") {
                Some(members) => members.as_array().unwrap().iter().collect::<Vec<_>>(),
                None => vec![item],
            })
            .find(|e| e["name"] == name)
            .unwrap_or_else(|| panic!("no {name} in {path}"));
    }
    at
}

#[test]
fn describes_the_dps_layout_of_each_environment() {
    let (code, staging) = call(nfse_dps_schema, &json!({"environment": "staging"}));
    assert_eq!(code, NFSE_OK, "{staging}");
    let (code, production) = call(nfse_dps_schema, &json!({"environment": "production"}));
    assert_eq!(code, NFSE_OK, "{production}");

    // The fields the library fills in itself, which a form leaves out.
    assert_eq!(
        staging["generated"],
        json!(["tpAmb", "dhEmi", "verAplic", "serie", "nDPS"])
    );
    let tree = &staging["infDPS"];
    assert_eq!(tree["name"], "infDPS");
    let competence = element(tree, "dCompet");
    assert_eq!(
        (competence["min"].clone(), competence["max"].clone()),
        (json!(1), json!(1))
    );
    assert_eq!(competence["type"], "TSData");
    assert_eq!(element(tree, "prest/IM")["min"], 0);
    // A coded element lists its codes and their meanings; others none.
    assert_eq!(
        element(tree, "tpEmit")["codes"],
        json!([{"code": "1", "doc": "Prestador"}, {"code": "2", "doc": "Tomador"}, {"code": "3", "doc": "Intermediário"}])
    );
    assert_eq!(competence["codes"], json!([]));
    // Each element carries the XSD's description, for labels and hints.
    assert!(
        element(tree, "serv/locPrest/cLocPrestacao")["doc"]
            .as_str()
            .unwrap()
            .contains("município onde o serviço foi prestado")
    );

    // A choice lists its members, and says whether it may be left out.
    let prest = element(tree, "prest");
    let choice = prest["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i.get("choice").is_some())
        .unwrap();
    assert_eq!(choice["optional"], false);
    let members: Vec<&str> = choice["choice"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(members, ["CNPJ", "CPF", "NIF", "cNaoNIF"]);

    // Staging already runs the newer layout.
    assert_eq!(element(tree, "finNFSe")["min"], 1);
    assert!(element(&production["infDPS"], "prest").is_object());
    assert!(
        production["infDPS"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["name"] != "finNFSe"),
        "production has no finNFSe"
    );

    let (code, _) = call(nfse_dps_schema, &json!({"environment": "moon"}));
    assert_eq!(code, NFSE_ERR_INPUT);
}

#[test]
fn bad_pointers_and_text_do_not_crash() {
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { nfse_build_dps(ptr::null(), &mut out) },
        NFSE_ERR_INPUT
    );
    assert_eq!(take(out)["error"]["code"], "input");
    let bad = [0xffu8, 0xfe, 0];
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { nfse_build_dps(bad.as_ptr() as *const c_char, &mut out) },
        NFSE_ERR_INPUT
    );
    take(out);
    let req = CString::new("{}").unwrap();
    assert_eq!(
        unsafe { nfse_build_dps(req.as_ptr(), ptr::null_mut()) },
        NFSE_ERR_INPUT
    );
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { nfse_sign_dps(ptr::null_mut(), req.as_ptr(), &mut out) },
        NFSE_ERR_INPUT
    );
    take(out);
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { nfse_session_open(req.as_ptr(), ptr::null_mut(), &mut out) },
        NFSE_ERR_INPUT
    );
    take(out);
    unsafe {
        nfse_free(ptr::null_mut());
        nfse_session_close(ptr::null_mut());
    }
}

#[test]
fn lists_certificates_without_a_pin() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (code, resp) = call(nfse_list_certificates, &json!({"module": softhsm_module()}));
    assert_eq!(code, NFSE_OK, "{resp}");
    let certs = resp["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 1, "{resp}");
    let c = &certs[0];
    assert_eq!(c["token_label"], "A3-TEST");
    assert_eq!(c["id"], "01");
    assert_eq!(c["label"], "signing");
    assert_eq!(c["usable"], true);
    assert_eq!(c["holder"], "EMPRESA TESTE");
    assert_eq!(c["cnpj"], "12345678000195");
    assert_eq!(c["cpf"], Value::Null);
    assert!(
        c["subject"]
            .as_str()
            .unwrap()
            .contains("EMPRESA TESTE:12345678000195")
    );
    assert!(c["not_after"].as_str().unwrap().starts_with("20"));
    let der = B64.decode(c["der_b64"].as_str().unwrap()).unwrap();
    assert_eq!(der, t.der("client.pem"));
}

#[test]
fn usable_only_leaves_out_certificates_that_cannot_sign() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    t.add_self_signed("02", "EXPIRED LTDA:11111111000111", -90, -1);
    let all = json!({"module": softhsm_module()});
    let (_, resp) = call(nfse_list_certificates, &all);
    assert_eq!(resp["certificates"].as_array().unwrap().len(), 2, "{resp}");
    let usable = json!({"module": softhsm_module(), "usable_only": true});
    let (code, resp) = call(nfse_list_certificates, &usable);
    assert_eq!(code, NFSE_OK, "{resp}");
    let ids: Vec<&str> = resp["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["01"]);
}

#[test]
fn a_missing_module_is_a_token_error() {
    let (code, resp) = call(
        nfse_list_certificates,
        &json!({"module": "/nonexistent.so"}),
    );
    assert_eq!(code, NFSE_ERR_TOKEN, "{resp}");
    let (code, s, resp) = open(&json!({"module": "/nonexistent.so", "pin": "1"}));
    assert_eq!(code, NFSE_ERR_TOKEN, "{resp}");
    assert!(s.is_null());
}

#[test]
fn a_wrong_pin_is_reported_as_such() {
    let Some(_g) = ready() else { return };
    let _t = TestToken::new(false);
    let (code, s, resp) = open(&json!({"module": softhsm_module(), "pin": "0000"}));
    assert_eq!(code, NFSE_ERR_PIN, "{resp}");
    assert_eq!(resp["error"]["code"], "pin");
    assert!(s.is_null());
    // A failed login leaves the module usable for the next attempt.
    let (code, s, resp) = open(&session_request());
    assert_eq!(code, NFSE_OK, "{resp}");
    unsafe { nfse_session_close(s) };
}

#[test]
fn opening_checks_the_certificate_belongs_to_the_cnpj() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (code, s, resp) = open(&json!({
        "module": softhsm_module(), "pin": PIN, "key_id": "01", "cnpj": "12345678000195",
    }));
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["certificate_b64"], B64.encode(t.der("client.pem")));
    assert_eq!(resp["certificate"]["cnpj"], "12345678000195");
    unsafe { nfse_session_close(s) };

    let (code, s, resp) = open(&json!({
        "module": softhsm_module(), "pin": PIN, "cnpj": "99999999000199",
    }));
    assert_eq!(code, NFSE_ERR_CERTIFICATE_MISMATCH, "{resp}");
    assert_eq!(resp["error"]["code"], "certificate_mismatch");
    assert_eq!(resp["expected"], "99999999000199");
    assert_eq!(resp["found"], "12345678000195");
    assert!(s.is_null());
}

#[test]
fn listing_and_sessions_can_follow_each_other() {
    let Some(_g) = ready() else { return };
    let _t = TestToken::new(false);
    for _ in 0..2 {
        let (code, resp) = call(nfse_list_certificates, &json!({"module": softhsm_module()}));
        assert_eq!(code, NFSE_OK, "{resp}");
        let (code, s, resp) = open(&session_request());
        assert_eq!(code, NFSE_OK, "{resp}");
        unsafe { nfse_session_close(s) };
    }
}

#[test]
fn signs_a_dps_that_xmlsec_verifies() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (id, xml) = unsigned_dps();
    let (code, s, resp) = open(&session_request());
    assert_eq!(code, NFSE_OK, "{resp}");
    let (code, resp) = call_session(nfse_sign_dps, s, &json!({"xml": xml}));
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["id"], id.as_str());
    let file = t.path("signed.xml");
    std::fs::write(&file, resp["xml"].as_str().unwrap()).unwrap();
    let out = Command::new("xmlsec1")
        .args(["--verify", "--trusted-pem"])
        .arg(t.path("ca.pem"))
        .args(["--id-attr:Id", "infDPS"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn refuses_to_sign_anything_but_an_unsigned_dps() {
    let Some(_g) = ready() else { return };
    let _t = TestToken::new(false);
    let (_, xml) = unsigned_dps();
    let (code, s, resp) = open(&session_request());
    assert_eq!(code, NFSE_OK, "{resp}");
    let tampered = xml.replace("</infDPS>", "<x></x></infDPS>");
    let (code, resp) = call_session(nfse_sign_dps, s, &json!({"xml": tampered}));
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_ERR_INPUT, "{resp}");
}

#[test]
fn signs_a_login_challenge_under_its_own_prefix() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (code, s, resp) = open(&session_request());
    assert_eq!(code, NFSE_OK, "{resp}");
    let challenge = [7u8; 32];
    let (code, resp) = call_session(
        nfse_sign_challenge,
        s,
        &json!({"challenge_b64": B64.encode(challenge)}),
    );
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["algorithm"], "rsa-pkcs1-sha256");
    assert_eq!(resp["prefix"], "NFSE-LOGIN-V1\n");
    assert_eq!(resp["certificate_b64"], B64.encode(t.der("client.pem")));

    let cert = openssl::x509::X509::from_der(&t.der("client.pem")).unwrap();
    let key = cert.public_key().unwrap();
    let mut v = openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), &key).unwrap();
    v.update(b"NFSE-LOGIN-V1\n").unwrap();
    v.update(&challenge).unwrap();
    let sig = B64.decode(resp["signature_b64"].as_str().unwrap()).unwrap();
    assert!(v.verify(&sig).unwrap());

    for bad in [
        json!({"challenge_b64": B64.encode([1u8; 15])}),
        json!({"challenge_b64": B64.encode([1u8; 1025])}),
        json!({"challenge_b64": "not base64!"}),
        json!({}),
    ] {
        let (code, resp) = call_session(nfse_sign_challenge, s, &bad);
        assert_eq!(code, NFSE_ERR_INPUT, "{bad} -> {resp}");
    }
    unsafe { nfse_session_close(s) };
}

fn connection(t: &TestToken, base: &str) -> Value {
    json!({
        "environment": "staging",
        "sefin_url": format!("{base}/SefinNacional"),
        "adn_url": base,
        "ca_bundle": t.path("ca.pem").to_str().unwrap(),
        "recovery_delays_ms": [10],
    })
}

fn with(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

#[test]
fn submits_and_reports_the_issued_nfse() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|method, path, _| match (method, path) {
            ("POST", "/SefinNacional/nfse") => (
                201,
                "application/json".into(),
                format!(
                    r#"{{"chaveAcesso":"K1","nfseXmlGZipB64":"{}"}}"#,
                    nfse_core::connector::gzip_b64(b"<NFSe>ok</NFSe>")
                ),
            ),
            _ => (404, "text/plain".into(), String::new()),
        }),
    );
    let (code, s, resp) = open(&session_request());
    assert_eq!(code, NFSE_OK, "{resp}");
    let req = with(
        connection(&t, &base),
        json!({"signed_xml": "<DPS>signed</DPS>", "dps_id": "DPS1"}),
    );
    let (code, resp) = call_session(nfse_submit, s, &req);
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["chave_acesso"], "K1");
    assert_eq!(resp["nfse_xml"], "<NFSe>ok</NFSe>");
    assert_eq!(seen.lock().unwrap().authenticated, 1);
}

#[test]
fn a_rejection_carries_the_rfb_messages() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, _) = serve(
        &t,
        Box::new(|_, _, _| {
            (
                400,
                "application/json".into(),
                r#"{"erros":[{"codigo":"E0004","descricao":"Id"}]}"#.into(),
            )
        }),
    );
    let (_, s, _) = open(&session_request());
    let req = with(
        connection(&t, &base),
        json!({"signed_xml": "<DPS/>", "dps_id": "DPS1"}),
    );
    let (code, resp) = call_session(nfse_submit, s, &req);
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_ERR_REJECTED, "{resp}");
    assert_eq!(resp["error"]["code"], "rejected");
    assert_eq!(resp["messages"], json!(["E0004 - Id"]));
}

#[test]
fn an_unknown_outcome_is_its_own_code() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, _) = serve(
        &t,
        Box::new(|_, _, _| (503, "text/plain".into(), "down".into())),
    );
    let (_, s, _) = open(&session_request());
    let req = with(
        connection(&t, &base),
        json!({"signed_xml": "<DPS/>", "dps_id": "DPS1"}),
    );
    let (code, resp) = call_session(nfse_submit, s, &req);
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_ERR_UNKNOWN_OUTCOME, "{resp}");
    assert_eq!(resp["error"]["code"], "unknown_outcome");
    assert_eq!(resp["dps_id"], "DPS1");
}

#[test]
fn looks_up_and_fetches_an_issued_nfse() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, seen) = serve(
        &t,
        Box::new(|method, path, _| match (method, path) {
            ("GET", "/SefinNacional/dps/DPS9") => (
                200,
                "application/json".into(),
                r#"{"chaveAcesso":"K1"}"#.into(),
            ),
            ("GET", "/SefinNacional/nfse/K1") => (
                200,
                "application/json".into(),
                format!(
                    r#"{{"chaveAcesso":"K1","nfseXmlGZipB64":"{}"}}"#,
                    nfse_core::connector::gzip_b64(b"<NFSe>K1</NFSe>")
                ),
            ),
            ("GET", "/danfse/K1") => (200, "application/pdf".into(), "%PDF-1.4".into()),
            _ => (404, "text/plain".into(), String::new()),
        }),
    );
    let (_, s, _) = open(&session_request());
    let conn = connection(&t, &base);
    let (code, resp) = call_session(
        nfse_lookup,
        s,
        &with(conn.clone(), json!({"dps_id": "DPS9"})),
    );
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["chave_acesso"], "K1");
    let (code, resp) = call_session(
        nfse_lookup,
        s,
        &with(conn.clone(), json!({"dps_id": "DPS8"})),
    );
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["chave_acesso"], Value::Null);
    let (code, resp) = call_session(
        nfse_fetch_nfse,
        s,
        &with(conn.clone(), json!({"chave_acesso": "K1"})),
    );
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["xml"], "<NFSe>K1</NFSe>");
    let (code, resp) = call_session(
        nfse_fetch_danfe,
        s,
        &with(conn, json!({"chave_acesso": "K1"})),
    );
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_OK, "{resp} {:?}", seen.lock().unwrap().requests);
    assert_eq!(
        B64.decode(resp["pdf_b64"].as_str().unwrap()).unwrap(),
        b"%PDF-1.4"
    );
}

#[test]
fn looks_up_the_iss_rate_a_municipality_has_for_a_service_code() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, _) = serve(
        &t,
        Box::new(|_, path, _| {
            match path {
            "/parametrizacao/3106200/01.01.01.001/2026-12-01/aliquota" => (
                200,
                "application/json".into(),
                r#"{"aliquotas":{"01.01.01.001":[{"Incidencia":"SIM","Aliq":5.0,"DtIni":"2023-01-02T00:00:00","DtFim":null}]},"mensagem":"ok"}"#.into(),
            ),
            _ => (
                404,
                "application/json".into(),
                r#"{"aliquotas":null,"mensagem":"sem alíquota"}"#.into(),
            ),
        }
        }),
    );
    let (_, s, _) = open(&session_request());
    let conn = connection(&t, &base);
    let query = |code: &str| {
        with(
            conn.clone(),
            json!({"municipality": "3106200", "c_trib_nac": "010101", "c_trib_mun": code, "date": "2026-12-01"}),
        )
    };
    let (code, found) = call_session(nfse_municipal_rate, s, &query("001"));
    let (_, missing) = call_session(nfse_municipal_rate, s, &query("009"));
    let (bad, _) = call_session(nfse_municipal_rate, s, &query("1"));
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_OK, "{found}");
    assert_eq!(
        found,
        json!({"service": "01.01.01.001", "found": true, "incidence": "SIM", "rate": 5.0,
               "valid_from": "2023-01-02", "valid_to": null, "message": "ok"})
    );
    assert_eq!(missing["found"], false);
    assert_eq!(missing["message"], "sem alíquota");
    assert_eq!(bad, NFSE_ERR_INPUT);
}

#[test]
fn scans_a_municipality_for_its_codes() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, _) = serve(
        &t,
        Box::new(|_, path, _| {
            match path {
            "/parametrizacao/3106200/convenio" => (
                200,
                "application/json".into(),
                r#"{"parametrosConvenio":{"aderenteEmissorNacional":1},"mensagem":"ok"}"#.into(),
            ),
            "/parametrizacao/3106200/01.01.01.001/2026-12-01/aliquota" => (
                200,
                "application/json".into(),
                r#"{"aliquotas":{"01.01.01.001":[{"Incidencia":"SIM","Aliq":5.0,"DtIni":"2023-01-02T00:00:00","DtFim":null}]},"mensagem":"ok"}"#.into(),
            ),
            _ => (404, "application/json".into(), r#"{"aliquotas":null,"mensagem":"no"}"#.into()),
        }
        }),
    );
    let (_, s, _) = open(&session_request());
    let req = with(
        connection(&t, &base),
        json!({"municipality": "3106200", "c_trib_nac": "010101", "date": "2026-12-01", "max_misses": 2}),
    );
    let (code, resp) = call_session(nfse_municipal_codes, s, &req);
    unsafe { nfse_session_close(s) };
    assert_eq!(code, NFSE_OK, "{resp}");
    assert_eq!(resp["agreement"], json!({"aderenteEmissorNacional": 1}));
    assert_eq!(
        resp["codes"],
        json!([{"code": "001", "service": "01.01.01.001", "incidence": "SIM", "rate": 5.0,
                "valid_from": "2023-01-02", "valid_to": null}])
    );
}
