// SPDX-License-Identifier: GPL-3.0-only
//! The session API the agent and the CLI use: listing certificates, opening
//! the chosen one, signing and talking to the RFB.

use chrono::{TimeZone, Utc};
use nfse::session::{self, ClientOptions, Session};
use nfse::{Environment, Error};
use nfse_testkit::*;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

static LOCK: Mutex<()> = Mutex::new(());

fn ready() -> Option<std::sync::MutexGuard<'static, ()>> {
    if !have(&["softhsm2-util", "pkcs11-tool", "openssl"]) {
        eprintln!("skipped: SoftHSM, OpenSC tools or openssl not installed");
        return None;
    }
    Some(LOCK.lock().unwrap_or_else(|e| e.into_inner()))
}

fn module() -> String {
    softhsm_module()
}

/// Writes a key and a certificate valid between the two Unix times to the
/// token, with `cn` as its common name.
fn add_certificate(t: &TestToken, id: &str, cn: &str, from: i64, to: i64) {
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage};
    use openssl::x509::{X509Builder, X509NameBuilder};
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(from).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::from_unix(to).unwrap()).unwrap();
    b.append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    b.append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    let (key_file, cert_file) = (format!("key-{id}.der"), format!("cert-{id}.der"));
    std::fs::write(t.path(&key_file), key.private_key_to_der().unwrap()).unwrap();
    std::fs::write(t.path(&cert_file), b.build().to_der().unwrap()).unwrap();
    t.add_key(id, cn, &key_file, &cert_file);
}

fn unsigned_dps() -> String {
    let xml = include_str!("fixtures/nfse-ibscbs.xml");
    let content = nfse::input::combine(
        Some(nfse::input::infdps_from_xml(xml).unwrap()),
        &Default::default(),
        Environment::Staging,
    )
    .unwrap();
    let now = nfse::dps::brt().with_ymd_and_hms(2026, 11, 26, 10, 5, 9).unwrap();
    nfse::dps::build_dps(&content, Environment::Staging, now)
        .unwrap()
        .xml()
}

fn open(selection: session::Selection) -> nfse::Result<Session> {
    Session::open(Path::new(&module()), &selection, PIN)
}

#[test]
fn lists_every_certificate_with_its_holder_and_document() {
    let Some(_g) = ready() else { return };
    let _t = TestToken::new(false);
    let certs = session::list_certificates(Path::new(&module())).unwrap();
    assert_eq!(certs.len(), 1, "{certs:?}");
    let c = &certs[0];
    assert_eq!(c.token_label, "A3-TEST");
    assert_eq!(c.id, "01");
    let info = c.info.as_ref().unwrap();
    assert_eq!(info.holder, "EMPRESA TESTE");
    assert_eq!(info.cnpj.as_deref(), Some("12345678000195"));
    assert!(info.usable(Utc::now()));
}

#[test]
fn only_usable_certificates_are_offered() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let now = Utc::now().timestamp();
    add_certificate(&t, "02", "EXPIRED LTDA:11111111000111", now - 90 * 86400, now - 86400);
    add_certificate(&t, "03", "FUTURE LTDA:22222222000122", now + 86400, now + 90 * 86400);
    add_certificate(&t, "04", "PESSOA:12345678901", now - 86400, now + 90 * 86400);
    let all = session::list_certificates(Path::new(&module())).unwrap();
    assert_eq!(all.len(), 4);
    let usable = session::usable_certificates(Path::new(&module()), Utc::now()).unwrap();
    let ids: Vec<&str> = usable.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, ["01", "04"]);
}

#[test]
fn opens_the_chosen_certificate_and_checks_its_cnpj() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let now = Utc::now().timestamp();
    add_certificate(&t, "04", "PESSOA:12345678901", now - 86400, now + 90 * 86400);

    let s = open(session::Selection {
        key_id: Some("01".into()),
        cnpj: Some("12345678000195".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(s.certificate_info().unwrap().cnpj.as_deref(), Some("12345678000195"));
    drop(s);

    match open(session::Selection {
        key_id: Some("04".into()),
        cnpj: Some("12345678000195".into()),
        ..Default::default()
    }) {
        Err(Error::CertificateMismatch { expected, found }) => {
            assert_eq!(expected, "12345678000195");
            assert_eq!(found.as_deref(), Some("12345678901"));
        }
        other => panic!("expected a mismatch, got {other:?}"),
    }
}

#[test]
fn a_wrong_pin_is_its_own_error() {
    let Some(_g) = ready() else { return };
    let _t = TestToken::new(false);
    let err = Session::open(Path::new(&module()), &Default::default(), "0000").unwrap_err();
    assert!(matches!(err, Error::Pin), "{err:?}");
}

#[test]
fn signs_only_a_dps_this_library_built() {
    let Some(_g) = ready() else { return };
    let _t = TestToken::new(false);
    let s = open(Default::default()).unwrap();
    let unsigned = unsigned_dps();
    let signed = s.sign_dps(&unsigned).unwrap();
    assert!(signed.id.starts_with("DPS"));
    assert!(signed.xml.contains("<SignatureValue>"));
    // The same content written differently is not what was checked.
    let rewritten = unsigned.replace("<tpEmit>1</tpEmit>", "<tpEmit>1</tpEmit >");
    assert_ne!(rewritten, unsigned);
    assert!(matches!(s.sign_dps(&rewritten), Err(Error::Input(_))));
    assert!(matches!(s.sign_dps("<DPS/>"), Err(Error::Input(_))));
}

#[test]
fn signs_a_login_challenge_under_the_prefix() {
    let Some(_g) = ready() else { return };
    let _t = TestToken::new(false);
    let s = open(Default::default()).unwrap();
    let challenge = [7u8; 32];
    let signature = s.sign_challenge(&challenge).unwrap();

    let cert = openssl::x509::X509::from_der(s.certificate()).unwrap();
    let key = cert.public_key().unwrap();
    let mut v = openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), &key).unwrap();
    v.update(session::CHALLENGE_PREFIX.as_bytes()).unwrap();
    v.update(&challenge).unwrap();
    assert!(v.verify(&signature).unwrap());

    assert!(matches!(s.sign_challenge(&[1u8; 8]), Err(Error::Input(_))));
    assert!(matches!(s.sign_challenge(&[1u8; 2000]), Err(Error::Input(_))));
}

#[test]
fn submits_and_looks_up_through_the_rfb_client() {
    let Some(_g) = ready() else { return };
    let t = TestToken::new(false);
    let (base, _seen) = serve(
        &t,
        Box::new(|method, path, _| match (method, path) {
            ("POST", "/SefinNacional/nfse") => (
                201,
                "application/json".into(),
                format!(
                    r#"{{"chaveAcesso":"31062","nfseXmlGZipB64":"{}"}}"#,
                    nfse::connector::gzip_b64(b"<NFSe/>")
                ),
            ),
            ("GET", "/SefinNacional/dps/DPS9") => {
                (200, "application/json".into(), r#"{"chaveAcesso":"31062"}"#.into())
            }
            _ => (404, "text/plain".into(), "no".into()),
        }),
    );
    let s = open(Default::default()).unwrap();
    let client = s
        .client(&ClientOptions {
            environment: Environment::Staging,
            sefin_url: Some(format!("{base}/SefinNacional")),
            adn_url: Some(base.clone()),
            ca_bundle: Some(t.path("ca.pem")),
            recovery_delays: Some(vec![Duration::from_millis(10)]),
        })
        .unwrap();
    let issued = client.submit("<DPS/>", "DPS1").unwrap();
    assert_eq!(issued.chave_acesso, "31062");
    assert_eq!(client.lookup("DPS9").unwrap().as_deref(), Some("31062"));
    assert_eq!(client.lookup("DPS8").unwrap(), None);
}
