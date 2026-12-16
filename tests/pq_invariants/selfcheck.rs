// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Self-checks of the encodings SPEC.md pins ("Encodings"): each runs in
//! every build, needs no 4.0 murk, and fails on the harness's earlier
//! encoder or reader, so the oracles and forgeries follow the SPEC bytes.

use super::driver::{PqRecords, Replace, StopAt};
use super::json::Json;
use super::keys;
use super::strict;
use super::vault4::{self, Place, Slot, Vault4};
use super::{alice, bob, built};

/// The signed message is the canonical document, whatever the file's order:
/// the top-level fields in SPEC order, `repo` and empty `agents` omitted, a
/// secret's slots as shared, scoped, grouped with empty maps omitted, maps
/// sorted, a schema entry in 3.0's order with empty tags omitted, and
/// strings escaped as serde_json writes them. The earlier encoder signed the
/// file's own order and kept the empty maps.
#[test]
fn signed_message_is_the_canonical_document() {
    let file = br#"{
      "meta": "TQ==",
      "secrets": {
        "b": {"grouped": {"z": "Wg==", "a": "QQ=="}, "scoped": {}, "shared": "Ug=="},
        "a": {"shared": ""}
      },
      "agents": {},
      "envelopes": {"groups": {}, "shared": {"wrap": "Vw==", "epoch": "00000000000000000000000000000001"}},
      "schema": {"c": {"example": "", "description": ""}, "b": {"tags": [], "example": "x", "description": "line\u0001/\u00e9\""}},
      "bindings": {"SHA256:b": "Qg==", "SHA256:a": "QQ=="},
      "recipients": ["r2", "r1"],
      "generation": 7,
      "vault_id": "0123456789abcdef0123456789abcdef",
      "repo": "",
      "vault_name": ".murk",
      "created": "2026-12-05T00:00:00Z",
      "version": "4.0",
      "sig": {"signer": "SHA256:a", "v": 3, "sig": "AA=="}
    }"#;
    let v = Vault4::parse(file).expect("the file parses");
    let want = concat!(
        "murk.vault.sig.v3\n",
        r#"{"version":"4.0","created":"2026-12-05T00:00:00Z","vault_name":".murk","#,
        r#""vault_id":"0123456789abcdef0123456789abcdef","generation":7,"recipients":["r2","r1"],"#,
        r#""bindings":{"SHA256:a":"QQ==","SHA256:b":"Qg=="},"#,
        r#""schema":{"b":{"description":"line\u0001/é\"","example":"x"},"c":{"description":"","example":""}},"#,
        r#""envelopes":{"shared":{"epoch":"00000000000000000000000000000001","wrap":"Vw=="}},"#,
        r#""secrets":{"a":{"shared":""},"b":{"shared":"Ug==","grouped":{"a":"QQ==","z":"Wg=="}}},"#,
        r#""meta":"TQ=="}"#
    );
    assert_eq!(String::from_utf8(v.signed_message()).expect("UTF-8"), want);
    // The file murk writes is the same document, `sig` last.
    let mut written = v.clone();
    written.canonicalize();
    let keys: Vec<&str> = written
        .json
        .entries()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(keys.last(), Some(&"sig"));
    assert_eq!(written.signed_message(), v.signed_message());
}

/// SPEC.md's positive vector of the signed message, its fork fingerprint,
/// and the members hash vector, byte for byte.
#[test]
fn spec_vectors_hold() {
    let file = r#"{"version":"4.0","created":"2026-12-06T00:00:00Z","vault_name":".murk","vault_id":"000102030405060708090a0b0c0d0e0f","generation":1,"recipients":["age1pq1example"],"bindings":{"SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE":"AAEC"},"schema":{"DB":{"description":"tab\there é"}},"envelopes":{"shared":{"epoch":"101112131415161718191a1b1c1d1e1f","wrap":"AAEC"}},"secrets":{"DB":{"shared":"AAEC"}},"meta":"AAEC"}"#;
    let v = Vault4::parse(file.as_bytes()).expect("the vector parses");
    let mut want = b"murk.vault.sig.v3\n".to_vec();
    want.extend(file.as_bytes());
    assert_eq!(v.signed_message(), want);
    assert_eq!(
        vault4::to_hex(&v.fork_fp()),
        "96b26d679faa00cc5afbd5a8075ca698"
    );
    let (one, two) = (keys::Fp([1; 32]), keys::Fp([2; 32]));
    assert_eq!(
        vault4::members_hash(&[two, one]),
        "31d06be6a459c106ceaae2ab8405c1dd5b027dbf87921f0cf8745a789fa86e53"
    );
}

/// A grant's `agents` record is `{"name": …, "grant": {its grants entry}}`
/// and reads by the strict grammar; the earlier forger sealed
/// `{"name", "scope", "issuer"}`.
#[test]
fn grant_record_holds_the_whole_grant_entry() {
    let (v, grant) = built();
    let place = Place::Direct(grant.recipient_fp(), Slot::GrantRecord);
    let blob = v
        .ciphertexts()
        .into_iter()
        .find(|(p, _)| *p == place)
        .map(|(_, b)| b)
        .expect("the grant has a record");
    let record = v
        .open_as(&place, &blob, &grant)
        .expect("the grant opens its record");
    strict::check_agents_record(&record).expect("the record reads by the grammar");
    let parsed = Json::parse(&record).expect("JSON");
    let meta = v.meta(&alice()).expect("alice reads the meta");
    let entry = serde_json::to_value(parsed.get("grant").expect("a grant field")).expect("JSON");
    assert_eq!(meta.grants.get("ci"), Some(&entry));
    assert_eq!(parsed.get("name").and_then(Json::as_str), Some("ci"));
}

/// A compliant file and its meta read by the strict grammar.
#[test]
fn a_compliant_build_reads_strictly() {
    let (v, _) = built();
    strict::check_vault(&v.bytes()).expect("a compliant file");
    assert!(super::oracles::strict_file(&v, &v.bytes(), &alice()).is_empty());
}

/// Each byte vector of SPEC.md's Encodings table, put into a compliant file
/// (re-signed where the edit is not textual), is refused with the field
/// named. The earlier reader (`serde_json::Value`) took every one of them.
#[test]
fn strict_reader_refuses_every_byte_vector() {
    let (v, _) = built();
    let text = String::from_utf8(v.bytes()).expect("UTF-8");
    let swap = |from: &str, to: &str| -> Vec<u8> {
        assert!(text.contains(from), "the file holds {from:?}");
        text.replacen(from, to, 1).into_bytes()
    };
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "duplicate top-level key",
            swap(
                "\"version\": \"4.0\"",
                "\"version\": \"4.0\", \"version\": \"4.0\"",
            ),
            "duplicate key",
        ),
        (
            "duplicate key after decoding",
            swap("\"DB\": {", "\"D\\u0042\": {\"shared\": \"\"}, \"DB\": {"),
            "duplicate key",
        ),
        (
            "exponent",
            swap("\"generation\": 1", "\"generation\": 1e3"),
            "generation",
        ),
        (
            "sign",
            swap("\"generation\": 1", "\"generation\": -1"),
            "generation",
        ),
        (
            "leading zero",
            swap("\"generation\": 1", "\"generation\": 01"),
            "strict JSON",
        ),
        (
            "fraction",
            swap("\"generation\": 1", "\"generation\": 1.0"),
            "generation",
        ),
        (
            "2^53",
            swap("\"generation\": 1", "\"generation\": 9007199254740992"),
            "generation",
        ),
        (
            "wrong type",
            swap("\"generation\": 1", "\"generation\": \"12\""),
            "generation",
        ),
        (
            "unknown sig field",
            swap("\"v\": 3,", "\"v\": 3, \"x\": true,"),
            "unknown field",
        ),
        (
            "unknown numeric sig field",
            swap("\"v\": 3,", "\"v\": 3, \"x\": 1,"),
            "sig.x",
        ),
        (
            "a 4.1 file",
            swap("\"version\": \"4.0\"", "\"version\": \"4.1\""),
            "version",
        ),
    ];
    for (what, bytes, field) in &cases {
        let err = strict::check_vault(bytes).expect_err(what);
        assert!(err.contains(field), "{what}: {err}");
    }
    // Base64 without padding and with non-zero padding bits, and a lone
    // surrogate, at fields re-signed by a member's own code.
    let mut edits: Vec<(&str, Edit)> = Vec::new();
    edits.push((
        "base64 without padding",
        Box::new(|v| set_first_binding(v, "YQ")),
    ));
    edits.push((
        "base64 with non-zero padding bits",
        Box::new(|v| set_first_binding(v, "YR==")),
    ));
    edits.push((
        "a short fingerprint",
        Box::new(|v| {
            let mut b = v.json.get("bindings").cloned().expect("bindings");
            if let Json::Obj(fields) = &mut b {
                fields[0].0.truncate(40);
            }
            v.json.set("bindings", b);
        }),
    ));
    for (what, edit) in &edits {
        let mut forged = v.clone();
        edit(&mut forged);
        forged.sign(&alice());
        let err = strict::check_vault(&forged.bytes()).expect_err(what);
        assert!(err.contains("bindings"), "{what}: {err}");
    }
    let surrogate = swap(
        "\"schema\": {}",
        "\"schema\": {\"DB\": {\"description\": \"\\ud800\"}}",
    );
    assert!(strict::check_vault(&surrogate).is_err(), "a lone surrogate");
    let err = strict::check_agents_record(br#"{"name":"a","grant":{},"extra":true}"#)
        .expect_err("an unknown agents field");
    assert!(err.contains("extra"), "{err}");
}

/// An edit of a vault file.
type Edit = Box<dyn Fn(&mut Vault4)>;

fn set_first_binding(v: &mut Vault4, text: &str) {
    if let Some(Json::Obj(fields)) = v.json.get_mut("bindings") {
        fields[0].1 = Json::str(text);
    }
}

/// The members hash carries its tag and a zero byte and sorts the
/// fingerprints: order-free, and unequal to the untagged hash rule 5 used.
#[test]
fn members_hash_is_tagged_and_sorted() {
    use sha2::{Digest, Sha256};
    let (a, b) = (alice().recipient_fp(), bob().recipient_fp());
    assert_eq!(vault4::members_hash(&[a, b]), vault4::members_hash(&[b, a]));
    let mut sorted = [a.0, b.0];
    sorted.sort_unstable();
    let mut want = Sha256::new();
    want.update(b"murk.members.v1\0");
    want.update(sorted.concat());
    assert_eq!(
        vault4::members_hash(&[b, a]),
        vault4::to_hex(&want.finalize())
    );
    let untagged = vault4::to_hex(&Sha256::digest(sorted.concat()));
    assert_ne!(vault4::members_hash(&[a, b]), untagged);
}

/// The SPEC's example of the one 4.0 trust file, with real fingerprints.
fn pq_file() -> String {
    let r = alice().recipient_fp().to_string();
    let s = alice().signer_fp().to_string();
    let g = bob().recipient_fp().to_string();
    let hex32 = "0123456789abcdef0123456789abcdef";
    format!(
        r#"{{"v":1,"vault_id":"{hex32}","kind":"4.0","seq":41,"places":[{{"repo":"/abs/repo/.git","path":".murk","seq":41}}],"accepted_heads":[{{"fork":"{hex32}","seq":40}}],
"trusted":["{r}"],"ever_trusted":["{r}"],"grants":["{g}"],"groups":{{"prod":["{r}"]}},
"pairs":[{{"recipient":"{r}","signer":"{s}","added_by":null,"verified":true}}],
"removed":[{{"key":"{g}","at":12}}],"pending_removals":[{{"key":"{g}","generation":13,"path":"/abs/.murk"}}],
"group_removals":[{{"group":"prod","key":"{g}","at":11}}],
"pending_group_removals":[{{"group":"ops","key":"{g}","generation":13,"path":"/abs/.murk"}}],
"generation":13,"branches":{{"main":13}},"head":"{hex32}","branch_heads":{{"main":"{hex32}"}},
"members_at_mark":{{"main":["{r}"]}},"groups_at_mark":{{"main":{{"prod":["{r}"]}}}},"epochs_at_mark":{{"main":{{"shared":{{"epoch":"{hex32}","key_sha256":"{h}"}}}}}},
"epochs":[{{"audience":"shared","epoch":"{hex32}","members_sha256":"{h}","key_sha256":"{h}","current":true,"replaced":false}}],
"values_at_mark":{{"main":{{"group:prod":{{"values":{{"DB":"{hex32}","OLD":""}},"retired":{{"DB":["{hex32}"],"OLD":["{d2}"]}}}}}}}},
"values":{{"private:{r}":{{"values":{{"DB":"{hex32}"}},"retired":{{"DB":["{d2}","{hex32b}"]}}}}}},
"retired_forgotten":{{"old":{{"group:prod":{{"DB":["{d2}"]}}}}}},
"groups_changed_at":{{"prod":12}},"groups_changed_by":{{"prod":"{hex32}"}},
"deleted_groups":{{"ops":["{r}"]}},"inherited_groups":{{"prod":[{{"from":"{hex32}","members":["{r}"]}}]}},"revoked_grants_seen":{{"{g}":["{hex32}"]}},
"readmitted_grants":{{"{g}":["{hex32}"]}},"grants_live_on":{{"{g}":{{"main":"abc"}}}},
"migration":null}}"#,
        h = "ab".repeat(32),
        d2 = "fe".repeat(16),
        hex32b = "01".repeat(16),
    )
}

/// The one trust file reads strictly: the SPEC's example passes, with the
/// verified flag and the pending removals read; an unknown field, a missing
/// field, another `v`, a duplicate pair, an unsorted list, a `kind.json`-era
/// field and a removal with a branch fail. The earlier reader (two files,
/// fewer fields) refused the example.
#[test]
fn pq_file_reads_strictly() {
    let good = pq_file();
    let rec = PqRecords::parse(good.as_bytes()).expect("the example reads");
    let retired = format!(r#"["{}","{}"]"#, "fe".repeat(16), "01".repeat(16));
    assert!(good.contains(&retired));
    // The retired digests are kept in the order written, oldest first.
    let reordered = good.replace(
        &retired,
        &format!(r#"["{}","{}"]"#, "01".repeat(16), "fe".repeat(16)),
    );
    assert!(PqRecords::parse(reordered.as_bytes()).is_ok());
    assert!(
        rec.pairs
            .first()
            .is_some_and(|p| p.verified && p.independent)
    );
    assert!(rec.counts_removed(&bob().recipient_fp().to_string()));
    assert_eq!(rec.pending_removals.len(), 1);
    let pair = format!(
        r#"{{"recipient":"{}","signer":"{}","added_by":null,"verified":true}}"#,
        alice().recipient_fp(),
        alice().signer_fp()
    );
    let standing = format!(
        r#"{{"from":"0123456789abcdef0123456789abcdef","members":["{}"]}}"#,
        alice().recipient_fp()
    );
    assert!(good.contains(&standing));
    let bad = [
        good.replace("\"kind\"", "\"x\":1,\"kind\""),
        good.replace("\"grants_live_on\"", "\"grants_live_onx\""),
        good.replace("\"v\":1", "\"v\":2"),
        // a fence revision for a group with no stamp
        good.replace(
            "\"groups_changed_at\":{\"prod\":12}",
            "\"groups_changed_at\":{}",
        ),
        // a forgotten branch with an empty list
        good.replace(
            &format!(r#"{{"DB":["{}"]}}"#, "fe".repeat(16)),
            r#"{"DB":[]}"#,
        ),
        good.replace(&pair, &format!("{pair},{pair}")),
        good.replace(
            "\"trusted\":[\"",
            &format!("\"trusted\":[\"{}\",\"", bob().recipient_fp()),
        ),
        good.replace("\"at\":12", "\"at\":12,\"branch\":\"main\""),
        good.replace(",\"verified\":true", ""),
        good.replace("\"audience\":\"shared\"", "\"audience\":\"prod\""),
        good.replace(&standing, &format!("{standing},{standing}")),
        good.replace(&standing, &vec![standing.clone(); 17].join(",")),
        good.replace(&standing, &standing.replace("\"from\"", "\"x\":1,\"from\"")),
        good.replace(
            &standing,
            &standing.replace("0123456789abcdef0123456789abcdef", "0123"),
        ),
        good.replace(",\"replaced\":false", ""),
        good.replace("\"groups_changed_at\":{\"prod\":12},", ""),
        good.replace("\"group:prod\"", "\"prod\""),
        good.replace(&retired, &format!(r#"["{0}","{0}"]"#, "fe".repeat(16))),
        good.replace(&retired, "[]"),
        good.replace("\"OLD\":\"\"", "\"OLD\":\"abc\""),
        good.replace("\"retired\":{\"DB\"", "\"x\":{},\"retired\":{\"DB\""),
    ];
    for (i, text) in bad.iter().enumerate() {
        assert!(PqRecords::parse(text.as_bytes()).is_err(), "case {i}");
    }
}

/// A bundle line is taken with or without one final LF or CRLF and nothing
/// else; the earlier reader trimmed any whitespace.
#[test]
fn bundle_line_takes_one_final_newline_only() {
    let line = alice().bundle();
    for ok in [line.clone(), format!("{line}\n"), format!("{line}\r\n")] {
        assert!(
            keys::parse_bundle(&ok).is_some(),
            "{:?}",
            &ok[ok.len() - 3..]
        );
    }
    for bad in [
        format!("{line} "),
        format!(" {line}"),
        format!("{line}\n\n"),
        format!("{line}\r"),
        format!("{line}=="),
    ] {
        assert!(
            keys::parse_bundle(&bad).is_none(),
            "{:?}",
            &bad[bad.len() - 3..]
        );
    }
}

/// A length field of 2^64 - 1 makes no index overflow: the binding and the
/// envelope readers check every addition. The earlier code overflowed.
#[test]
fn huge_length_fields_do_not_overflow() {
    let mut plain = vault4::SEAL_TAG.as_bytes().to_vec();
    plain.extend([0, vault4::FORMAT_DIRECT]);
    plain.extend([0u8; 16]);
    plain.push(3);
    plain.extend(u64::MAX.to_be_bytes());
    plain.extend([0u8; 40]);
    assert_eq!(vault4::binding_len(&plain), None);
    let mut env = vault4::ENVELOPE_TAG.as_bytes().to_vec();
    env.push(0);
    env.extend([0u8; 16]);
    env.push(1);
    env.extend(u64::MAX.to_be_bytes());
    env.extend([0u8; 48]);
    assert_eq!(vault4::parse_envelope(&env), None);
    let mut body = u64::MAX.to_be_bytes().to_vec();
    body.extend([0u8; 64]);
    let line = format!("{}{}", keys::BUNDLE_PREFIX, vault4::b64(&body));
    assert!(keys::parse_bundle(&line).is_none());
}

/// The stop hook's point names are the SPEC's, so a row that stops a
/// command at one reaches that step and not a name murk never reads.
#[test]
fn stop_points_are_the_spec_names() {
    let spec = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/SPEC.md"))
        .unwrap_or_default();
    let hook = spec
        .split("### Test hook for interrupted saves")
        .nth(1)
        .and_then(|rest| rest.split("\n### ").next())
        .unwrap_or_default();
    assert!(!hook.is_empty(), "SPEC.md has the test hook section");
    let mut points: Vec<StopAt> = StopAt::ALL.to_vec();
    points.extend([StopAt::BeforeRename, StopAt::RecoveryKept]);
    for r in Replace::ALL {
        points.extend([StopAt::TmpWritten(r), StopAt::Renamed(r)]);
    }
    for at in points {
        let name = at.name();
        let (point, stage) = name.split_once('.').unwrap_or((name.as_str(), ""));
        assert!(
            hook.contains(&format!("`{point}`")),
            "{name}: `{point}` is a point of the test hook"
        );
        if !stage.is_empty() {
            assert!(
                hook.contains(&format!("`<point>.{stage}`")),
                "{name}: `<point>.{stage}` is a stage of the test hook"
            );
        }
    }
    assert_eq!(
        StopAt::TmpWritten(Replace::PqJson).name(),
        "pq-json.tmp-written"
    );
}
