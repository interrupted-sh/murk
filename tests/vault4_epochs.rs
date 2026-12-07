// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rule 5 on a post-quantum load, and the capped read of a 4.0 vault file.
//!
//! A machine records each epoch it accepts with its members hash. A vault
//! that carries one of those epochs with another member set (a key re-wrapped
//! to a wider audience without a rotation) is refused as tampering on load,
//! before any value is shown: for the shared epoch, and for a group's.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use assert_fs::TempDir;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use murk_cli::pq::MemberSeed;
use murk_cli::vault4::format::{self, Envelope, Vault4};
use murk_cli::vault4::seal::{self, Aud, AudienceKey, Slot};
use murk_cli::vault4::{self as v4, Member};

mod common;
use common::murk;

const VAULT: &str = "pq.murk";

fn unb64(s: &str) -> Vec<u8> {
    STANDARD.decode(s).unwrap()
}

/// The key of `aud` in `v`, opened by `me` for the member set `members`.
fn key_of(v: &Vault4, me: &Member, aud: Aud, members: BTreeSet<[u8; 32]>) -> AudienceKey {
    let env = match &aud {
        Aud::Shared => v.body.envelopes.shared.clone(),
        Aud::Group(g) => v.body.envelopes.groups[g].clone(),
        Aud::Private(_) => unreachable!(),
    };
    AudienceKey::unwrap(
        &me.seed.identity(),
        &v.vault_id(),
        aud,
        seal::unhex16(&env.epoch).unwrap(),
        &unb64(&env.wrap),
        members,
    )
    .unwrap()
    .unwrap()
}

fn envelope(key: &AudienceKey, v: &Vault4, to: &[&Member], saver: &Member) -> Envelope {
    let to: Vec<age::pq::Recipient> = to.iter().map(|m| m.recipient.clone()).collect();
    Envelope {
        epoch: seal::hex(key.epoch()),
        wrap: STANDARD.encode(key.wrap(&v.vault_id(), &to, &saver.fp).unwrap()),
    }
}

fn read_vault(dir: &Path) -> Vault4 {
    format::parse(&fs::read(dir.join(VAULT)).unwrap()).unwrap()
}

fn publish(dir: &Path, mut v: Vault4, me: &Member) {
    v.body.generation += 1;
    v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();
    fs::write(dir.join(VAULT), v.to_bytes()).unwrap();
}

fn export(dir: &Path, key: &str) -> std::process::Output {
    murk(dir, key)
        .args(["export", "--json", "--vault", VAULT])
        .output()
        .unwrap()
}

#[test]
fn a_load_refuses_an_accepted_epoch_with_another_member_set() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let seed = MemberSeed::from_bytes([31; 32]);
    let key = seed.identity_string().to_string();
    let me = Member::new(seed);
    let other = Member::new(MemberSeed::from_bytes([32; 32]));
    let only_me = BTreeSet::from([me.fp]);
    let both = BTreeSet::from([me.fp, other.fp]);

    let o = murk(dir, &key)
        .args(["init", "--pq", "--vault", VAULT])
        .write_stdin("alice\n")
        .output()
        .unwrap();
    assert!(o.status.success());
    let o = murk(dir, &key)
        .args(["add", "DB", "--vault", VAULT])
        .write_stdin("db-secret\n")
        .output()
        .unwrap();
    assert!(o.status.success());

    // alice's own code adds group prod with a value, and the machine
    // accepts it: both epochs are recorded with alice alone.
    let mut v1 = read_vault(dir);
    let id = v1.vault_id();
    let shared = key_of(&v1, &me, Aud::Shared, only_me.clone());
    let mut meta = format::parse_meta(
        &shared
            .open(&id, &Slot::Meta, &unb64(&v1.body.meta))
            .unwrap(),
    )
    .unwrap();
    meta.groups.insert(
        "prod".into(),
        BTreeSet::from([me.recipient_fp().to_string()]),
    );
    v1.body.meta =
        STANDARD.encode(shared.seal(&id, &Slot::Meta, &serde_json::to_vec(&meta).unwrap()));
    let prod = AudienceKey::generate(Aud::Group("prod".into()), only_me.clone(), &me.fp).unwrap();
    v1.body
        .envelopes
        .groups
        .insert("prod".into(), envelope(&prod, &v1, &[&me], &me));
    v1.body.secrets.insert(
        "STRIPE".into(),
        murk_cli::types::SecretEntry {
            grouped: [(
                "prod".to_string(),
                STANDARD.encode(prod.seal(&id, &Slot::Secret("STRIPE"), b"sk-secret")),
            )]
            .into(),
            ..Default::default()
        },
    );
    publish(dir, v1.clone(), &me);
    let o = export(dir, &key);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v1 = read_vault(dir);
    let accepted = fs::read(dir.join(VAULT)).unwrap();

    // The shared key re-wrapped to alice and bob under the same epoch.
    let mut v = v1.clone();
    v.body.recipients.push(other.recipient.to_string());
    let shared = key_of(&v1, &me, Aud::Shared, both.clone());
    v.body.envelopes.shared = envelope(&shared, &v, &[&me, &other], &me);
    publish(dir, v, &me);
    let o = export(dir, &key);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "a re-wrapped shared epoch loaded");
    assert!(
        stderr.contains("shared epoch") && stderr.contains("another member set"),
        "{stderr}"
    );
    assert!(o.stdout.is_empty(), "a value was printed");

    // The group key re-wrapped to alice and bob under the same epoch, with
    // a properly rotated shared key.
    fs::write(dir.join(VAULT), &accepted).unwrap();
    let mut v = v1.clone();
    v.body.recipients.push(other.recipient.to_string());
    let old_shared = key_of(&v1, &me, Aud::Shared, only_me.clone());
    let new_shared = AudienceKey::generate(Aud::Shared, both.clone(), &me.fp).unwrap();
    v.body.envelopes.shared = envelope(&new_shared, &v, &[&me, &other], &me);
    let mut meta = format::parse_meta(
        &old_shared
            .open(&id, &Slot::Meta, &unb64(&v1.body.meta))
            .unwrap(),
    )
    .unwrap();
    meta.groups.insert(
        "prod".into(),
        BTreeSet::from([
            me.recipient_fp().to_string(),
            other.recipient_fp().to_string(),
        ]),
    );
    v.body.meta =
        STANDARD.encode(new_shared.seal(&id, &Slot::Meta, &serde_json::to_vec(&meta).unwrap()));
    let db = old_shared
        .open(
            &id,
            &Slot::Secret("DB"),
            &unb64(&v1.body.secrets["DB"].shared),
        )
        .unwrap();
    v.body.secrets.get_mut("DB").unwrap().shared =
        STANDARD.encode(new_shared.seal(&id, &Slot::Secret("DB"), &db));
    let prod = key_of(&v1, &me, Aud::Group("prod".into()), both);
    v.body
        .envelopes
        .groups
        .insert("prod".into(), envelope(&prod, &v, &[&me, &other], &me));
    publish(dir, v, &me);
    let o = export(dir, &key);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "a re-wrapped group epoch loaded");
    assert!(
        stderr.contains("group:prod epoch") && stderr.contains("another member set"),
        "{stderr}"
    );
    assert!(o.stdout.is_empty(), "a value was printed");

    // Control: the accepted file still loads.
    fs::write(dir.join(VAULT), &accepted).unwrap();
    assert!(export(dir, &key).status.success());
}

/// The capped read refuses a file over the limit from its size, before
/// reading it, and refuses a symlink.
#[test]
fn the_capped_read_refuses_an_oversized_file_and_a_symlink() {
    let dir = TempDir::new().unwrap();
    let big = dir.path().join("big.murk");
    let f = fs::File::create(&big).unwrap();
    // Sparse: refusing it must not read 64 MiB of it.
    f.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(f);
    let err = v4::read_file(&big).unwrap_err();
    assert!(err.to_string().contains("larger than the 64 MiB"), "{err}");
    assert!(!v4::is_pq_file(&big));

    let small = dir.path().join("small.murk");
    fs::write(&small, br#"{"version":"4.0"}"#).unwrap();
    assert!(v4::is_pq_file(&small));
    #[cfg(unix)]
    {
        let link = dir.path().join("link.murk");
        std::os::unix::fs::symlink(&small, &link).unwrap();
        let err = v4::read_file(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!v4::is_pq_file(&link));
    }
}
