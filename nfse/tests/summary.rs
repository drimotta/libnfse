// SPDX-License-Identifier: GPL-3.0-only
//! What the agent shows before signing comes from the DPS itself.

use chrono::TimeZone;
use nfse::dps::{Summary, brt, build_dps};
use nfse::{Environment, Error};

fn unsigned() -> String {
    let xml = include_str!("fixtures/nfse-ibscbs.xml");
    let content = nfse::input::combine(
        Some(nfse::input::infdps_from_xml(xml).unwrap()),
        &Default::default(),
        Environment::Staging,
    )
    .unwrap();
    let now = brt().with_ymd_and_hms(2026, 11, 26, 10, 5, 9).unwrap();
    build_dps(&content, Environment::Staging, now)
        .unwrap()
        .xml()
}

#[test]
fn summarizes_who_is_billed_and_how_much() {
    let s = Summary::of_unsigned(&unsigned()).unwrap();
    assert!(s.id.starts_with("DPS3106200212345678000195"), "{}", s.id);
    assert_eq!(s.environment, Environment::Staging);
    assert_eq!(s.serie, "2026");
    assert_eq!(s.n_dps, "1126100509");
    assert_eq!(s.emitted_at, "2026-11-26T10:05:09-03:00");
    assert_eq!(s.competence, "2026-10-01");
    assert_eq!(s.provider_document, "12345678000195");
    assert_eq!(s.taker_name.as_deref(), Some("Example Corp"));
    assert_eq!(s.taker_document, None);
    assert_eq!(s.amount, "5500.00");
    assert_eq!(s.description, "Consulting & support");
}

#[test]
fn only_a_dps_this_library_wrote_is_summarized() {
    let rewritten = unsigned().replace("<tpEmit>1</tpEmit>", "<tpEmit>1</tpEmit >");
    assert!(matches!(
        Summary::of_unsigned(&rewritten),
        Err(Error::Input(_))
    ));
    assert!(matches!(
        Summary::of_unsigned("<DPS/>"),
        Err(Error::Input(_))
    ));
}
