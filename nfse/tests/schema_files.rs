// SPDX-License-Identifier: GPL-3.0-only
//! The element trees and code lists in src/schema/ are what
//! tools/xsd2schema.py and tools/xsd2codes.py generate from the XSDs in xsd/.

use std::process::Command;

#[test]
fn schema_files_match_the_xsds() {
    let root = env!("CARGO_MANIFEST_DIR");
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped: python3 not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for env in ["production", "staging"] {
        for (tool, file) in [
            ("xsd2schema", env.to_string()),
            ("xsd2codes", format!("{env}-codes")),
        ] {
            let out = dir.path().join(format!("{file}.txt"));
            let status = Command::new("python3")
                .arg("-I")
                .arg(format!("{root}/tools/{tool}.py"))
                .arg(format!("{root}/xsd/{env}"))
                .arg(&out)
                .status()
                .unwrap();
            assert!(status.success());
            let expected =
                std::fs::read_to_string(format!("{root}/src/schema/{file}.txt")).unwrap();
            assert_eq!(
                std::fs::read_to_string(&out).unwrap(),
                expected,
                "regenerate src/schema/{file}.txt"
            );
        }
    }
}
