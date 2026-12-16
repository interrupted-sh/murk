// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Agent grants on a post-quantum vault (SPEC.md, Agent grants and Agent
//! grants in a 4.0 vault): one test for each refusal of a grant load, of a
//! write with a grant key, of a mint and of a revoke, and the key file a
//! mint writes. These are not rows: they run in every build.

use std::fs;
use std::path::PathBuf;

use super::driver::{self, Ran};
use super::forge;
use super::json::Json;
use super::keys::Member;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::World;
use crate::common::machines::Machine;

const ANCHOR: &str = "# murk-trusted-signer:";
const ID: &str = "# murk-grant-id:";
const EXPIRES: &str = "# murk-grant-expires:";

/// alice and bob share a vault with two shared values, `DB` and `OTHER`,
/// and alice mints grant `ci` on `DB` alone.
fn scene() -> World {
    let w = World::team(&["alice", "bob"]).expect("a team of two");
    let alice = w.m("alice");
    driver::add(alice, "DB", "db-1", None)
        .need("alice stores DB")
        .unwrap();
    driver::add(alice, "OTHER", "other-1", None)
        .need("alice stores OTHER")
        .unwrap();
    driver::grant(alice, "ci", &["DB"], &w.grant_file("ci"), false)
        .need("alice mints ci on DB")
        .unwrap();
    w
}

/// alice's machine, acting with the key file `key_file`.
fn as_key(w: &World, key_file: PathBuf) -> Machine {
    Machine {
        key_file,
        ..w.m("alice").clone()
    }
}

/// A grant load (`murk export --json`) with a key file holding `text`.
fn load_text(w: &World, text: &str, env: &[(&str, &str)]) -> Ran {
    let path = w.grant_file("edited");
    fs::write(&path, text).expect("write the key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    driver::murk_env(&as_key(w, path), &["export", "--json"], env)
}

fn key_text(w: &World) -> String {
    fs::read_to_string(w.grant_file("ci")).expect("the key file of ci")
}

/// `text` with every line starting with `prefix` replaced by `with`
/// (dropped when `with` is empty).
fn replace_lines(text: &str, prefix: &str, with: &[String]) -> String {
    let mut out = String::new();
    let mut done = false;
    for line in text.lines() {
        if line.starts_with(prefix) {
            if !done {
                for l in with {
                    out.push_str(l);
                    out.push('\n');
                }
                done = true;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn refused(ran: &Ran, says: &str) {
    assert!(
        ran.refused() && ran.says(says),
        "expected a refusal saying {says:?}: {}",
        ran.summary()
    );
}

/// The vault on alice's machine with `edit` applied, one generation on and
/// signed by alice: what a trusted member's own code can write.
fn forged(w: &World, edit: impl FnOnce(&mut Vault4, &[u8; 16])) -> Vec<u8> {
    let mut v = w.vault("alice").expect("alice's vault");
    let id = v.vault_id().expect("a vault id");
    edit(&mut v, &id);
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
    v.sign(&w.key("alice"));
    v.bytes()
}

fn grant_key(w: &World) -> Member {
    w.grant_key("ci").expect("ci's key")
}

/// The key file names every trusted signer this machine believes (bob and
/// alice) as pair entries, then the grant, its expiry and a post-quantum
/// key; the grant's record keeps the same anchors.
#[test]
fn a_mint_writes_the_anchor_the_record_keeps() {
    let w = scene();
    let text = key_text(&w);
    let anchors: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix(ANCHOR).map(str::trim))
        .collect();
    let (alice, bob) = (w.key("alice"), w.key("bob"));
    assert!(anchors.contains(&alice.pair_entry().as_str()), "{text}");
    assert!(anchors.contains(&bob.pair_entry().as_str()), "{text}");
    assert!(
        text.lines().any(|l| l.trim() == format!("{ID} ci")),
        "{text}"
    );
    assert!(text.lines().any(|l| l.starts_with(EXPIRES)), "{text}");
    let meta = w
        .vault("alice")
        .unwrap()
        .meta(&alice)
        .expect("alice reads the meta");
    let recorded: Vec<&str> = meta.raw["grants"]["ci"]["anchors"]
        .as_array()
        .expect("the record's anchors")
        .iter()
        .filter_map(|a| a.as_str())
        .collect();
    assert_eq!(recorded, anchors);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(w.grant_file("ci"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the key file is owner-only");
    }
}

/// A grant load reads its own scope only: a copy of `OTHER` that a trusted
/// member's code seals to the grant, bound to its place, is not read.
#[test]
fn a_grant_load_reads_only_its_scope() {
    let w = scene();
    let g = grant_key(&w);
    let bytes = forged(&w, |v, id| {
        let slot = Slot::Secret("OTHER".into());
        let b = vault4::binding(
            vault4::FORMAT_DIRECT,
            id,
            &Aud::Private(g.recipient_fp()),
            None,
            &slot,
        );
        let blob = vault4::direct_seal(&g.recipient(), &b, b"other-1");
        v.json
            .at_mut(&["secrets", "OTHER"])
            .expect("OTHER has an entry")
            .set("scoped", Json::obj());
        forge::set_place(v, &Place::Direct(g.recipient_fp(), slot), &blob).unwrap();
    });
    w.put("alice", &bytes).unwrap();
    let ran = driver::grant_load(w.m("alice"), &w.grant_file("ci"));
    let values = ran.values();
    assert!(ran.ok, "{}", ran.summary());
    assert_eq!(values.get("DB").map(String::as_str), Some("db-1"));
    assert!(!values.contains_key("OTHER"), "{values:?}");
}

/// No anchor and no `MURK_TRUSTED_SIGNERS`: refused. The variable alone is
/// an anchor.
#[test]
fn a_grant_with_no_anchor_is_refused() {
    let w = scene();
    let bare = replace_lines(&key_text(&w), ANCHOR, &[]);
    refused(&load_text(&w, &bare, &[]), "names no trusted signers");
    let entry = w.key("alice").pair_entry();
    let ran = load_text(&w, &bare, &[("MURK_TRUSTED_SIGNERS", &entry)]);
    assert!(
        ran.ok && ran.values().contains_key("DB"),
        "{}",
        ran.summary()
    );
}

/// A vault signed by a recipient the anchor does not name is refused, and
/// so is one whose signer the anchor pairs with another signing key.
#[test]
fn a_signer_outside_the_anchor_is_refused() {
    let w = scene();
    let (alice, bob) = (w.key("alice"), w.key("bob"));
    let only_bob = replace_lines(
        &key_text(&w),
        ANCHOR,
        &[format!("{ANCHOR} {}", bob.pair_entry())],
    );
    refused(&load_text(&w, &only_bob, &[]), "not a trusted signer");
    let other_key = replace_lines(
        &key_text(&w),
        ANCHOR,
        &[format!(
            "{ANCHOR} {}",
            super::keys::pair_entry(alice.recipient_fp(), bob.signer_fp())
        )],
    );
    refused(&load_text(&w, &other_key, &[]), "names another signer");
}

/// An anchor line that is not a pair entry is refused, never skipped.
#[test]
fn a_malformed_anchor_line_is_refused() {
    let w = scene();
    let text = format!("{ANCHOR} age1notapair\n{}", key_text(&w));
    refused(&load_text(&w, &text, &[]), "not a pair entry");
}

/// A key file that names another grant than the record is refused; so is
/// one past its own expiry, whatever the record says; and an empty or
/// repeated id or expiry line.
#[test]
fn the_key_file_bounds_the_grant() {
    let w = scene();
    let text = key_text(&w);
    let other = replace_lines(&text, ID, &[format!("{ID} other")]);
    refused(&load_text(&w, &other, &[]), "is for grant other");
    let past = replace_lines(&text, EXPIRES, &[format!("{EXPIRES} 2000-01-01T00:00:00Z")]);
    refused(&load_text(&w, &past, &[]), "its key file's expiry");
    let empty = replace_lines(&text, ID, &[ID.to_string()]);
    refused(&load_text(&w, &empty, &[]), "grant id");
    let twice = format!("{EXPIRES} 2999-01-01T00:00:00Z\n{text}");
    refused(&load_text(&w, &twice, &[]), "expiry");
}

/// A grant past its record's expiry is refused.
#[test]
fn an_expired_grant_is_refused() {
    let w = World::team(&["alice"]).expect("a team of one");
    let alice = w.m("alice");
    driver::add(alice, "DB", "db-1", None).need("DB").unwrap();
    let file = w.grant_file("short");
    let out = file.display().to_string();
    driver::murk(
        alice,
        &[
            "agent", "grant", "--name", "short", "--only", "DB", "--ttl", "1s", "--out", &out,
        ],
    )
    .need("a grant of one second")
    .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2100));
    refused(&driver::grant_load(alice, &file), "expired");
}

/// A record sealed to the grant but bound to another vault is tampering.
#[test]
fn a_record_bound_elsewhere_is_refused() {
    let w = scene();
    let g = grant_key(&w);
    let bytes = forged(&w, |v, _| {
        let b = vault4::binding(
            vault4::FORMAT_DIRECT,
            &[9; 16],
            &Aud::Private(g.recipient_fp()),
            None,
            &Slot::GrantRecord,
        );
        let blob = vault4::direct_seal(&g.recipient(), &b, b"{}");
        forge::set_place(
            v,
            &Place::Direct(g.recipient_fp(), Slot::GrantRecord),
            &blob,
        )
        .unwrap();
    });
    w.put("alice", &bytes).unwrap();
    refused(
        &driver::grant_load(w.m("alice"), &w.grant_file("ci")),
        "tampered",
    );
}

/// A copy of a value in the grant's scope bound to another secret name is
/// tampering, and nothing is printed.
#[test]
fn a_copy_bound_elsewhere_is_refused() {
    let w = scene();
    let g = grant_key(&w);
    let bytes = forged(&w, |v, id| {
        let b = vault4::binding(
            vault4::FORMAT_DIRECT,
            id,
            &Aud::Private(g.recipient_fp()),
            None,
            &Slot::Secret("OTHER".into()),
        );
        let blob = vault4::direct_seal(&g.recipient(), &b, b"other-1");
        forge::set_place(
            v,
            &Place::Direct(g.recipient_fp(), Slot::Secret("DB".into())),
            &blob,
        )
        .unwrap();
    });
    w.put("alice", &bytes).unwrap();
    let ran = driver::grant_load(w.m("alice"), &w.grant_file("ci"));
    refused(&ran, "tampered");
    assert!(!ran.stdout.contains("other-1"), "{}", ran.stdout);
}

/// Every write with a grant key is refused: agent grants are read-only.
#[test]
fn a_grant_never_writes() {
    let w = scene();
    let before = w.m("alice").vault();
    let g = as_key(&w, w.grant_file("ci"));
    refused(&driver::add(&g, "NEW", "x", None), "read-only");
    refused(&driver::rm(&g, "DB"), "read-only");
    refused(
        &driver::grant(&g, "ci2", &["DB"], &w.grant_file("ci2"), false),
        "read-only",
    );
    assert_eq!(w.m("alice").vault(), before, "the vault is unchanged");
}

/// A mint of a name in use without `--renew`, of a key with no shared
/// value, and over an existing `--out` without `--force` is refused, and
/// writes nothing.
#[test]
fn mint_refusals() {
    let w = scene();
    let alice = w.m("alice");
    let before = alice.vault();
    refused(
        &driver::grant(alice, "ci", &["DB"], &w.grant_file("again"), false),
        "already exists",
    );
    refused(
        &driver::grant(alice, "g2", &["NOPE"], &w.grant_file("g2"), false),
        "no shared value",
    );
    let out = w.grant_file("ci").display().to_string();
    refused(
        &driver::murk(
            alice,
            &[
                "agent", "grant", "--name", "g3", "--only", "DB", "--out", &out,
            ],
        ),
        "already exists",
    );
    assert_eq!(alice.vault(), before, "the vault is unchanged");
}

/// After `agent revoke`, the grant's key reads nothing, and a second revoke
/// of the same name is refused.
#[test]
fn a_revoked_grant_reads_nothing() {
    let w = scene();
    let alice = w.m("alice");
    driver::grant_revoke(alice, "ci").need("revoke ci").unwrap();
    refused(
        &driver::grant_load(alice, &w.grant_file("ci")),
        "has no grant",
    );
    refused(&driver::grant_revoke(alice, "ci"), "grant not found");
}

/// A renewal revokes the old key in the same save: the old key file reads
/// nothing, the new one reads the scope.
#[test]
fn a_renewal_revokes_the_old_key() {
    let w = scene();
    let alice = w.m("alice");
    let renewed = w.grant_file("renewed");
    driver::grant(alice, "ci", &["DB"], &renewed, true)
        .need("renew ci")
        .unwrap();
    refused(
        &driver::grant_load(alice, &w.grant_file("ci")),
        "has no grant",
    );
    let ran = driver::grant_load(alice, &renewed);
    assert!(
        ran.ok && ran.values().contains_key("DB"),
        "{}",
        ran.summary()
    );
}

/// `circle revoke` of a member revokes every grant that trusts them: one
/// whose recorded anchors name them, one whose key file in this machine's
/// own slot names them though its recorded anchors were trimmed, and one
/// (outside the slot) whose recorded anchors are empty, which trusts an
/// unknown set.
/// It deletes the slot's key files and prints the pair entry to remove from
/// `MURK_TRUSTED_SIGNERS`. A grant that does not trust them stays.
#[test]
fn revoking_a_member_revokes_the_grants_that_trust_them() {
    let w = World::team(&["alice", "bob", "carol"]).expect("a team of three");
    let alice = w.m("alice");
    let (alice_key, bob_key) = (w.key("alice"), w.key("bob"));
    driver::add(alice, "DB", "db-1", None).need("DB").unwrap();
    for name in ["named", "trimmed"] {
        driver::murk(alice, &["agent", "grant", "--name", name, "--only", "DB"])
            .need("a grant in the slot")
            .unwrap();
    }
    let slot_dir = alice.home.join(".config").join("murk").join("agent-keys");
    let slot_files = || -> Vec<String> {
        fs::read_dir(&slot_dir)
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(slot_files().len(), 2, "{:?}", slot_files());
    driver::grant(alice, "empty", &["DB"], &w.grant_file("empty"), false)
        .need("a grant outside the slot")
        .unwrap();
    // A trusted member's code trims bob from the record of `trimmed`.
    let mut v = w.vault("alice").unwrap();
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
    let mine = alice_key.pair_entry();
    forge::edit_meta(&mut v, &alice_key, |meta| {
        meta["grants"]["trimmed"]["anchors"] = serde_json::json!([mine]);
        meta["grants"]["empty"]["anchors"] = serde_json::json!([]);
    })
    .unwrap();
    w.put("alice", &v.bytes()).unwrap();
    driver::load(alice)
        .need("alice loads the trimmed record")
        .unwrap();
    let ran = driver::revoke(alice, "bob", &driver::Revoke::default());
    assert!(ran.ok, "{}", ran.summary());
    for name in ["named", "trimmed", "empty"] {
        assert!(
            ran.says(&format!("revoked agent grant {name}")),
            "{name}: {}",
            ran.stderr
        );
    }
    assert!(
        ran.says(&format!("remove {}", bob_key.pair_entry())),
        "{}",
        ran.stderr
    );
    assert!(slot_files().is_empty(), "{:?}", slot_files());
    let meta = w.vault("alice").unwrap().meta(&alice_key).unwrap();
    assert!(
        meta.raw["grants"].as_object().is_none_or(|g| g.is_empty()),
        "{}",
        meta.raw
    );
}

/// The checks of a grant load come in SPEC.md's order (A grant load): the
/// anchor before the signature, the signature before the record, the record
/// before any value. Each file below fails two of them; the refusal is the
/// earlier one's.
#[test]
fn the_grant_load_checks_come_in_order() {
    let w = scene();
    let g = grant_key(&w);
    let bob = w.key("bob");
    let text = key_text(&w);
    let other_id = replace_lines(&text, ID, &[format!("{ID} other")]);
    // No anchor, and a key file for another grant: the anchor refuses.
    let bare = replace_lines(&other_id, ANCHOR, &[]);
    let ran = load_text(&w, &bare, &[]);
    refused(&ran, "names no trusted signers");
    assert!(!ran.says("is for grant other"), "{}", ran.summary());
    // A signer outside the anchor, and a key file for another grant: the
    // signature refuses.
    let only_bob = replace_lines(
        &other_id,
        ANCHOR,
        &[format!("{ANCHOR} {}", bob.pair_entry())],
    );
    let ran = load_text(&w, &only_bob, &[]);
    refused(&ran, "not a trusted signer");
    assert!(!ran.says("is for grant other"), "{}", ran.summary());
    // A record bound elsewhere and a copy bound elsewhere: the record
    // refuses, and no value is printed.
    let bytes = forged(&w, |v, id| {
        let bound = |vid: &[u8; 16], slot: &Slot| {
            vault4::binding(
                vault4::FORMAT_DIRECT,
                vid,
                &Aud::Private(g.recipient_fp()),
                None,
                slot,
            )
        };
        let rec = vault4::direct_seal(&g.recipient(), &bound(&[9; 16], &Slot::GrantRecord), b"{}");
        forge::set_place(v, &Place::Direct(g.recipient_fp(), Slot::GrantRecord), &rec).unwrap();
        let other = Slot::Secret("OTHER".into());
        let copy = vault4::direct_seal(&g.recipient(), &bound(id, &other), b"other-1");
        forge::set_place(
            v,
            &Place::Direct(g.recipient_fp(), Slot::Secret("DB".into())),
            &copy,
        )
        .unwrap();
    });
    w.put("alice", &bytes).unwrap();
    let ran = driver::grant_load(w.m("alice"), &w.grant_file("ci"));
    refused(&ran, "agent grant record");
    assert!(!ran.stdout.contains("other-1"), "{}", ran.stdout);
}

/// A record that a trusted signer rewrites with a later expiry never keeps
/// a key file working past the expiry it was minted with; with a key file
/// expiry still ahead, the same vault loads.
#[test]
fn a_later_record_never_extends_the_key_file() {
    let w = scene();
    let g = grant_key(&w);
    let alice = w.key("alice");
    let mut record = w.vault("alice").unwrap().meta(&alice).unwrap().raw["grants"]["ci"].clone();
    record["expires_at"] = serde_json::json!("2999-01-01T00:00:00Z");
    let plain = serde_json::json!({"name": "ci", "grant": record}).to_string();
    let bytes = forged(&w, |v, id| {
        let b = vault4::binding(
            vault4::FORMAT_DIRECT,
            id,
            &Aud::Private(g.recipient_fp()),
            None,
            &Slot::GrantRecord,
        );
        let blob = vault4::direct_seal(&g.recipient(), &b, plain.as_bytes());
        forge::set_place(
            v,
            &Place::Direct(g.recipient_fp(), Slot::GrantRecord),
            &blob,
        )
        .unwrap();
    });
    w.put("alice", &bytes).unwrap();
    let text = key_text(&w);
    let ok = load_text(&w, &text, &[]);
    assert!(ok.ok && ok.values().contains_key("DB"), "{}", ok.summary());
    let past = replace_lines(&text, EXPIRES, &[format!("{EXPIRES} 2000-01-01T00:00:00Z")]);
    refused(&load_text(&w, &past, &[]), "its key file's expiry");
}

/// A key that opens the meta loads as an operator, even with an `agents`
/// entry: a trusted member's code wraps the `shared` key to alice and the
/// grant's key (in place of bob's), and the grant's key then reads every
/// shared value, not its scope alone.
#[test]
fn a_key_that_opens_the_meta_loads_as_an_operator() {
    let w = scene();
    let g = grant_key(&w);
    let alice = w.key("alice");
    let bytes = forged(&w, |v, id| {
        let (epoch, _) = v.envelope(&Aud::Shared).unwrap();
        let key = v.audience_key(&Aud::Shared, &alice).unwrap();
        let wrap = vault4::wrap(
            &[alice.recipient(), g.recipient()],
            id,
            &Aud::Shared,
            &epoch,
            &key,
        );
        forge::set_place(v, &Place::Wrap(Aud::Shared), &wrap).unwrap();
    });
    w.put("alice", &bytes).unwrap();
    let ran = driver::grant_load(w.m("alice"), &w.grant_file("ci"));
    assert!(ran.ok, "{}", ran.summary());
    let values = ran.values();
    assert_eq!(
        values.get("OTHER").map(String::as_str),
        Some("other-1"),
        "{values:?}"
    );
}

/// A keyed merge writes `revoked_grants` without the ids this machine
/// re-admitted, and keeps every other revocation (rule 11): a side cut
/// before the re-admission brings neither the re-admitted ids back nor
/// loses the other grant's.
#[test]
fn a_keyed_merge_drops_only_the_readmitted_ids() {
    let w = World::team(&["alice", "bob"]).expect("a team of two");
    let (alice, a_key) = (w.m("alice"), w.key("alice"));
    driver::add(alice, "DB", "db-1", None).need("DB").unwrap();
    for name in ["ci", "ci2"] {
        driver::grant(alice, name, &["DB"], &w.grant_file(name), false)
            .need("a grant")
            .unwrap();
    }
    let ci = w.grant_key("ci").unwrap().recipient_fp().to_string();
    let ci2 = w.grant_key("ci2").unwrap().recipient_fp().to_string();
    for name in ["ci", "ci2"] {
        driver::grant_revoke(alice, name).need("revoke").unwrap();
    }
    w.commit_push("alice", "two revoked grants").unwrap();
    w.pull("bob").unwrap();
    w.branch("bob", "side").unwrap();
    driver::add(w.m("bob"), "SIDE", "s-1", None)
        .need("bob saves on side")
        .unwrap();
    w.commit_push("bob", "side").unwrap();
    driver::trust_re_add(alice, &ci).need("re-add ci").unwrap();
    driver::add(alice, "MAIN", "m-1", None)
        .need("alice saves on main")
        .unwrap();
    w.commit_push("alice", "main").unwrap();
    w.fetch("alice").unwrap();
    let merged = w.merge("alice", "origin/side");
    assert!(merged.clean(), "the keyed merge is clean");
    let v = Vault4::parse(&merged.file).unwrap();
    let meta = v.meta(&a_key).unwrap();
    let revoked = &meta.raw["revoked_grants"];
    assert!(revoked.get(&ci).is_none(), "{revoked}");
    assert!(revoked.get(&ci2).is_some(), "{revoked}");
}

/// A save writes this machine's revocation ids into the vault's set, so a
/// branch that lost them carries them again: bob's code drops the vault's
/// `revoked_grants`, and alice's next save writes the id she saw back.
#[test]
fn a_save_writes_the_ids_this_machine_saw() {
    let w = scene();
    let alice = w.m("alice");
    let a_key = w.key("alice");
    let ci = grant_key(&w).recipient_fp().to_string();
    driver::grant_revoke(alice, "ci").need("revoke ci").unwrap();
    let ids = w.vault("alice").unwrap().meta(&a_key).unwrap().raw["revoked_grants"][&ci].clone();
    assert!(ids.is_array(), "the vault holds ci's id");
    let mut v = w.vault("alice").unwrap();
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
    forge::edit_meta(&mut v, &w.key("bob"), |meta| {
        meta.as_object_mut().unwrap().remove("revoked_grants");
    })
    .unwrap();
    w.put("alice", &v.bytes()).unwrap();
    driver::add(alice, "AFTER", "a-1", None)
        .need("alice saves")
        .unwrap();
    let meta = w.vault("alice").unwrap().meta(&a_key).unwrap();
    assert_eq!(meta.raw["revoked_grants"][&ci], ids, "{}", meta.raw);
}
