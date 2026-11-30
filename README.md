# libnfse

Builds, signs and submits NFS-e Nacional DPS documents (layout 1.01) with an
ICP-Brasil A3 token, in Rust, with a C ABI for the agent and the server.

| Crate | What it is |
|---|---|
| `nfse` | The library. `#![forbid(unsafe_code)]` everywhere except the PKCS#11 and OpenSSL glue in `pkcs11.rs` and `tls.rs`. |
| `nfse-ffi` | The C ABI (`libnfse.so` / `.dylib` / `.a`) and its generated header, `nfse-ffi/include/nfse.h`. All unsafe code sits in `src/abi.rs`. |
| `nfse-testkit` | Test helpers: a SoftHSM token with an A3-like key, and an HTTPS server that asks for the client certificate. |

## Features

`token` (on by default) brings the PKCS#11 session, signing and the RFB
client, and links OpenSSL 3. Without it (`--no-default-features`) the library
only builds and summarizes DPSs and links no OpenSSL; that is how the server
uses it.

## Using it from Rust

```rust
use nfse::session::{self, ClientOptions, Selection, Session};

let module = std::path::Path::new("/usr/local/lib/opensc-pkcs11.so");
// Only certificates that can sign today: in date, not a CA, right key usages.
let certificates = session::usable_certificates(module, chrono::Utc::now())?;
let s = Session::open(module, &Selection {
    key_id: Some(certificates[0].id.clone()),
    cnpj: Some("12345678000195".into()),   // refused unless the certificate is this CNPJ's
    ..Default::default()
}, &pin)?;
let signed = s.sign_dps(&unsigned_xml)?;   // only a DPS this library wrote
let client = s.client(&ClientOptions::new(nfse::Environment::Staging))?;
let issued = client.submit(&signed.xml, &signed.id)?;
```

Every function returns `nfse::Result`, whose `Error` says what to do:
`Input`, `Token`, `Pin`, `PinLocked`, `CertificateMismatch`, `Rejected`
(with the RFB's messages), `UnknownOutcome` (look the DPS id up before
sending anything again), `Network`, `Internal`.

## The C API

Every function takes a JSON request and writes a JSON response that the
caller frees with `nfse_free()`. It returns `NFSE_OK` (0) or an error code;
the error response is `{"error": {"code", "message"}}` plus, by code,
`messages` (rejected), `dps_id` (unknown outcome) or `expected` and `found`
(certificate mismatch).

| Function | Request | Response |
|---|---|---|
| `nfse_version()` | | a static string |
| `nfse_build_dps` | `environment` (`staging`, `production`), `serie`, `n_dps`, `emitted_at`?, `reuse_xml`?, `content`? | `id`, `xml` |
| `nfse_dps_summary` | `xml` (unsigned) | `id`, `environment`, `serie`, `n_dps`, `emitted_at`, `competence`, `provider_document`, `taker_name`, `taker_document`, `amount`, `description` |
| `nfse_dps_schema` | `environment` | `generated` (the fields the library fills in) and `infDPS`: `{name, min, max, type, items}`, `max` null when unbounded, a choice as `{choice, optional}` |
| `nfse_list_certificates` | `module`, `usable_only`? | `certificates`: `token_label`, `token_serial`, `id`, `label`, `der_b64`, `subject`, `holder`, `cnpj`, `cpf`, `not_before`, `not_after`, `usable` |
| `nfse_session_open` | `module`, `pin`, `token_label`?, `key_label`?, `key_id`?, `cnpj`? | `certificate_b64`, `certificate`; sets `*session` |
| `nfse_sign_dps` | `xml` (unsigned) | `id`, `xml` (signed) |
| `nfse_sign_challenge` | `challenge_b64` (16 to 1024 bytes) | `signature_b64`, `certificate_b64`, `algorithm`, `prefix` |
| `nfse_submit` | connection, `signed_xml`, `dps_id` | `chave_acesso`, `nfse_xml` |
| `nfse_lookup` | connection, `dps_id` | `chave_acesso` or null |
| `nfse_fetch_nfse` | connection, `chave_acesso` | `xml` |
| `nfse_fetch_danfe` | connection, `chave_acesso` | `pdf_b64` |
| `nfse_session_close` | | |

"Connection" is `environment` plus the optional `sefin_url`, `adn_url`,
`ca_bundle` (a PEM file) and `recovery_delays_ms`.

A login challenge is signed as RSA-SHA256 over `"NFSE-LOGIN-V1\n"` followed
by the challenge, so it can never pass for a DPS signature.

## Building and testing

Needs Rust 1.85+, OpenSSL 3 headers and `pkg-config` (for `token`), and for
the tests SoftHSM 2, OpenSC's `pkcs11-tool`, `openssl` and `xmlsec1`. Tests
that need those tools skip themselves when they are missing.

```bash
make test     # Rust tests with and without `token`, clippy, rustfmt, the C smoke test
make header   # regenerate nfse-ffi/include/nfse.h after changing the C API
```

For the Debian 12 server, cross-compile the token-less library with
`cargo zigbuild -p nfse-ffi --no-default-features --release --target x86_64-unknown-linux-gnu.2.36`.

`nfse/tools/xsd2schema.py` regenerates the schema tables from the RFB's XSD
package.

## License

GPL-3.0-only. See `LICENSE`.
