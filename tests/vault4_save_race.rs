// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A post-quantum save judges the trust records it holds under the pin
//! lock, not the ones its load read: a revoke recorded between the load and
//! the save stops the save, and nothing is written (SPEC.md, Publication and
//! locks; rule 7 under Trust in a 4.0 vault).
//!
//! One test in its own binary, because it points `HOME` (where the trust
//! records live) at a temporary directory for the whole process.

use std::fs;

use murk_cli::pq::MemberSeed;
use murk_cli::pqtrust;
use murk_cli::vault4::{self, Changes, Member};
use zeroize::Zeroizing;

#[test]
fn a_revoke_recorded_after_the_load_stops_the_save() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    // SAFETY: the only test in this binary, so no other thread reads the
    // environment while it changes.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        for var in [
            "MURK_KEY",
            "MURK_KEY_FILE",
            "MURK_AGENT",
            "MURK_NO_SIGNER_PIN",
        ] {
            std::env::remove_var(var);
        }
    }
    let path = dir.path().join("pq.murk");
    let path_str = path.to_string_lossy().into_owned();
    let me = Member::new(MemberSeed::from_bytes([21; 32]));
    let v = vault4::create(&path, &me, "alice").unwrap();
    let id = v.body.vault_id.clone();

    // Control: a load then a save, with nothing in between, publishes.
    let o = vault4::open(&path, &me).unwrap();
    let mut c = Changes::of(&o);
    c.values.insert("DB".into(), Zeroizing::new("db-1".into()));
    vault4::save(&path, &o, &me, &c).unwrap();

    // The save's load reads the records; then another process records the
    // removal of the vault's signer under the pin lock.
    let o = vault4::open(&path, &me).unwrap();
    let before = fs::read(&path).unwrap();
    let fp = me.recipient_fp().to_string();
    pqtrust::update(&path_str, &id, "trust", |txn| {
        txn.record_removal(&fp, o.file.body.generation + 1);
        Ok(())
    })
    .unwrap();
    let trust = pqtrust::read(&path_str, &id).unwrap().unwrap();
    assert!(trust.is_removed(&fp));

    let mut c = Changes::of(&o);
    c.values.insert("DB".into(), Zeroizing::new("db-2".into()));
    let err = vault4::save(&path, &o, &me, &c).unwrap_err();
    assert!(err.contains("recorded as removed"), "{err}");
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "the vault file is unchanged"
    );
    let after = pqtrust::read(&path_str, &id).unwrap().unwrap();
    assert_eq!(after, trust, "the trust records are unchanged");

    // A vault file changed since the load stops the save too.
    let mut changed = vault4::format::parse(&before).unwrap();
    changed
        .body
        .schema
        .insert("X".into(), murk_cli::types::SchemaEntry::default());
    fs::write(&path, changed.to_bytes()).unwrap();
    let err = vault4::save(&path, &o, &me, &c).unwrap_err();
    assert!(err.contains("changed since murk read it"), "{err}");
}
