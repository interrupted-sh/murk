// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md line 1400, **Strict reading**: "Each byte vector of
//! Encodings is refused with its field named, by a load, a merge side and a
//! grant load. A `4.1` file fails with "written by a newer murk". A
//! conflicted file whose ours was pretty-printed differently by hand, with
//! nothing of theirs merged, still loads as ours." And the bundle line of
//! Authorizing a member: accepted with or without one final LF or CRLF.

use super::driver::{self, Confirm, Ran};
use super::vault4::Vault4;
use super::world::World;
use crate::common::rows::{Probe, check};

/// A byte vector: what it is, the file, the field its refusal names.
type Vector = (&'static str, Vec<u8>, &'static str);

/// The byte vectors of SPEC.md's Encodings table, applied to `file` (a
/// pretty-printed 4.0 vault, re-signed by `alice` where an edit of a
/// covered field needs it), each with the field the refusal must name.
fn vectors(file: &Vault4, alice: &super::keys::Member) -> Result<Vec<Vector>, String> {
    let text = String::from_utf8(file.bytes()).map_err(|e| e.to_string())?;
    let swap = |from: &str, to: &str| -> Result<Vec<u8>, String> {
        text.contains(from)
            .then(|| text.replacen(from, to, 1).into_bytes())
            .ok_or_else(|| format!("the file holds no {from:?}"))
    };
    let generation = format!("\"generation\": {}", file.generation());
    let mut out = vec![
        (
            "a duplicate top-level key",
            swap(
                "\"version\": \"4.0\"",
                "\"version\": \"4.0\", \"version\": \"4.0\"",
            )?,
            "version",
        ),
        (
            "a duplicate key after decoding",
            swap(
                "\"secrets\": {",
                "\"secrets\": {\"D\\u0042\": {\"shared\": \"\"}, \"DB\": {\"shared\": \"\"},",
            )?,
            "DB",
        ),
        (
            "an exponent",
            swap(&generation, "\"generation\": 1e3")?,
            "generation",
        ),
        (
            "a sign",
            swap(&generation, "\"generation\": -1")?,
            "generation",
        ),
        (
            "a leading zero",
            swap(&generation, "\"generation\": 01")?,
            "generation",
        ),
        (
            "a fraction",
            swap(&generation, "\"generation\": 1.0")?,
            "generation",
        ),
        (
            "2^53",
            swap(&generation, "\"generation\": 9007199254740992")?,
            "generation",
        ),
        (
            "a string",
            swap(&generation, "\"generation\": \"12\"")?,
            "generation",
        ),
        (
            "an unknown sig field",
            swap("\"v\": 3,", "\"v\": 3, \"x\": 1,")?,
            "x",
        ),
        (
            "a lone surrogate",
            swap(
                "\"schema\": {",
                "\"schema\": {\"ZZ\": {\"description\": \"\\ud800\"},",
            )?,
            "description",
        ),
    ];
    for (what, b64) in [
        ("base64 without padding", "YQ"),
        ("base64 with non-zero padding bits", "YR=="),
    ] {
        let mut forged = file.clone();
        if let Some(super::json::Json::Obj(fields)) = forged.json.get_mut("bindings")
            && let Some(first) = fields.first_mut()
        {
            first.1 = super::json::Json::str(b64);
        }
        forged.sign(alice);
        out.push((what, forged.bytes(), "bindings"));
    }
    Ok(out)
}

/// A team on a 4.0 vault with one shared value, and with `grant` a grant
/// on it; returns the world and alice's file. Only the grant-load row
/// mints the grant: no byte vector touches a grant's fields, so the other
/// rows do not need one.
fn scene(p: &Probe, grant: bool) -> Result<(World, Vault4), String> {
    let w = World::team(&["alice", "bob"])?;
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores DB")?;
    if grant {
        driver::grant(w.m("alice"), "ci", &["DB"], &w.grant_file("ci"), false)
            .need("alice mints a grant")?;
    }
    w.commit_push("alice", "DB")?;
    w.pull("bob")?;
    p.require(driver::load(w.m("bob")).ok, "control: bob loads the vault")?;
    if grant {
        p.require(
            driver::grant_load(w.m("bob"), &w.grant_file("ci")).ok,
            "control: the grant loads the vault",
        )?;
    }
    let v = w.vault("alice")?;
    Ok((w, v))
}

/// Whether `read` refused and named `field`.
fn named(p: &mut Probe, what: &str, read: &Ran, field: &str) {
    p.target(read.refused(), format!("{what}: refused"));
    p.target(
        read.says(field),
        format!("{what}: the refusal names {field}: {}", read.summary()),
    );
}

/// SPEC.md line 1400: every byte vector is refused by a load, naming the
/// field, and the trust files and the vault are left as they were.
///
/// Mutant: read the vault with the lenient grammar (`strict: false` in
/// `json::parse`: the first of two equal keys wins, lone surrogates and
/// leading zeros are accepted).
#[test]
fn row_pq_t_strict_load() {
    check("PQ-T-strict:load", |p| {
        let (w, v) = scene(p, false)?;
        let cases = vectors(&v, &w.key("alice"))?;
        let main = w.m("bob").vault();
        p.reached();
        for (what, bytes, field) in cases {
            w.put("bob", &bytes)?;
            let before = driver::trust_files(w.m("bob"));
            let read = driver::load(w.m("bob"));
            named(p, &format!("a load of {what}"), &read, field);
            p.target(
                before == driver::trust_files(w.m("bob")) && w.m("bob").vault() == bytes,
                format!("a load of {what}: nothing written"),
            );
        }
        w.put("bob", &main)?;
        Ok(())
    });
}

/// SPEC.md line 1400: every byte vector as theirs in a keyed merge is
/// refused, naming the field. An input murk cannot parse is the one refusal
/// that writes conflict markers (SPEC.md, Inputs), so the working file holds
/// them and never loads.
///
/// Mutant: read merge sides with the lenient parser.
#[test]
fn row_pq_t_strict_merge() {
    check("PQ-T-strict:merge", |p| {
        let (w, v) = scene(p, false)?;
        let cases = vectors(&v, &w.key("alice"))?;
        let base = w.m("bob").vault();
        p.reached();
        for (what, bytes, field) in cases {
            let (ran, result) = driver::merge_driver(w.m("bob"), &base, &base, &bytes, &[])?;
            named(p, &format!("a merge side of {what}"), &ran, field);
            // SPEC.md, Inputs: an input murk cannot parse is the one
            // refusal that writes conflict markers, which never load.
            p.target(
                result.starts_with(b"<<<<<<<") && Vault4::parse(&result).is_err(),
                format!("a merge side of {what}: the working file holds conflict markers"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1400: every byte vector is refused by a grant load, naming
/// the field.
///
/// Mutant: let a grant load skip the strict grammar (it reads only the
/// header and its own seals).
#[test]
fn row_pq_t_strict_grant() {
    check("PQ-T-strict:grant", |p| {
        let (w, v) = scene(p, true)?;
        let cases = vectors(&v, &w.key("alice"))?;
        let main = w.m("bob").vault();
        p.reached();
        for (what, bytes, field) in cases {
            w.put("bob", &bytes)?;
            let read = driver::grant_load(w.m("bob"), &w.grant_file("ci"));
            named(p, &format!("a grant load of {what}"), &read, field);
        }
        w.put("bob", &main)?;
        Ok(())
    });
}

/// SPEC.md lines 978 and 1400: a `4.1` file, signed, fails with "written by
/// a newer murk", not as tampering.
///
/// Mutant: accept any `4.N` header.
#[test]
fn row_pq_t_strict_minor() {
    check("PQ-T-strict:minor", |p| {
        let (w, v) = scene(p, false)?;
        let mut newer = v.clone();
        newer.json.set("version", super::json::Json::str("4.1"));
        newer
            .json
            .set("generation", super::json::Json::num(v.generation() + 1));
        newer.sign(&w.key("alice"));
        w.put("bob", &newer.bytes())?;
        p.reached();
        let read = driver::load(w.m("bob"));
        p.target(read.refused(), "a 4.1 file is refused");
        p.target(
            read.says("newer murk"),
            format!("as written by a newer murk: {}", read.summary()),
        );
        Ok(())
    });
}

/// SPEC.md line 1400: a keyed merge that conflicts, with nothing of theirs
/// merged, keeps ours, and ours loads though it was pretty-printed
/// differently by hand (compact JSON here): only the signed message is
/// canonical.
///
/// Mutant: drop the keep-ours check of the conflicted file, so a merge with
/// nothing of theirs writes ours re-serialized over the working file.
#[test]
fn row_pq_t_strict_reformatted() {
    check("PQ-T-strict:reformatted", |p| {
        let (w, _) = scene(p, false)?;
        let base = w.m("bob").vault();
        driver::add(w.m("alice"), "DB", "db-alice", None).need("alice changes DB")?;
        let ours = Vault4::parse(&w.m("alice").vault())?;
        driver::add(w.m("bob"), "DB", "db-bob", None).need("bob changes DB")?;
        // `murk add` stamps schema.DB.updated to the second. When bob's add
        // lands in a later second than alice's, theirs carries a schema
        // change the merge rightly takes, and nothing of theirs merged no
        // longer holds. Give theirs ours' schema so only DB conflicts.
        let mut theirs = Vault4::parse(&w.m("bob").vault())?;
        let schema = ours
            .json
            .get("schema")
            .cloned()
            .ok_or("ours has no schema")?;
        theirs.json.set("schema", schema);
        theirs.sign(&w.key("bob"));
        let theirs = theirs.bytes();
        let compact = ours.json.compact();
        p.require(compact != ours.bytes(), "ours, compact, differs in bytes")?;
        p.reached();
        let (ran, result) = driver::merge_driver(w.m("alice"), &base, &compact, &theirs, &[])?;
        p.target(
            ran.code == Some(1),
            format!("the conflicting merge exits 1: {}", ran.summary()),
        );
        p.target(
            Vault4::parse(&result).is_ok_and(|r| r.signed_message() == ours.signed_message()),
            "the conflicted file is ours, nothing of theirs merged",
        );
        // SPEC.md lines 826 and 865: with nothing of theirs merged the
        // working file stays ours byte for byte, not a re-serialization.
        p.target(result == compact, "the working file is ours, byte for byte");
        w.put("alice", &result)?;
        p.target(
            driver::load(w.m("alice")).ok,
            "the conflicted file loads as ours",
        );
        Ok(())
    });
}

/// SPEC.md, Authorizing a member: a bundle line is accepted with one final
/// LF or CRLF and refused with any other whitespace.
///
/// Mutant: trim every whitespace around the bundle, or refuse a final CRLF.
#[test]
fn row_pq_t_bundles_newline() {
    check("PQ-T-bundles:newline", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("dave", "dave")?;
        w.machine("erin", "erin")?;
        let dave = w.bundle_of("dave")?;
        let erin = w.bundle_of("erin")?;
        let before = w.m("alice").vault();
        p.reached();
        let spaced = driver::authorize(w.m("alice"), &format!("{erin} "), "erin", &Confirm::Yes);
        p.target(
            spaced.refused() && w.m("alice").vault() == before,
            "a bundle with a trailing space is refused and writes nothing",
        );
        let crlf = driver::authorize(w.m("alice"), &format!("{dave}\r\n"), "dave", &Confirm::Yes);
        p.target(
            crlf.ok,
            format!("a bundle with a final CRLF is accepted: {}", crlf.summary()),
        );
        let lf = driver::authorize(w.m("alice"), &format!("{erin}\n"), "erin", &Confirm::Yes);
        p.target(
            lf.ok,
            format!("a bundle with a final LF is accepted: {}", lf.summary()),
        );
        Ok(())
    });
}
