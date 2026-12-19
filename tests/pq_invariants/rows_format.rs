// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about the file and what
//! may enter it: key bundles, the kinds of key a 4.0 vault takes, signatures,
//! the post-quantum-only stanza rule, vault kinds and versions, merges without
//! a key and the 8 MiB limit.
//!
//! Each row builds its world through the CLI ([`super::driver`]), so today it
//! stops at `murk init --pq` and reports that it did not reach its decisive
//! step. The forgeries are written by test-side code: a member's own code
//! (an edited file, re-signed), or a repo writer's (a file put in place with
//! no key). Ground truth comes from [`super::vault4`] and [`super::keys`],
//! which open and verify the files without murk.
//!
//! The last section holds checks of this file's own forgeries. They need no
//! 4.0 murk and run in every build: each shows that a forged file is what its
//! row says it is (a bad stanza count, a header with another tag, a
//! signature under the wrong context, a file over the limit), so a row that
//! reports a held target is not a vacuous one.
//!
//! What SPEC.md leaves open, and what these rows assume instead:
//!
//! - A refusal's text is asserted only where SPEC.md quotes it: the key kinds
//!   at `circle authorize` (line 1095), "must be signed" (line 1173), "written
//!   by a newer murk" (line 978) and "larger than the 8 MiB" (line 1254).
//!   "Refused as a downgrade" and "refused as another vault" (line 1178) are
//!   asserted by the words `downgrade` and `another vault`. A 4.0 member's key
//!   cannot open a 3.x file and a legacy key cannot open a 4.0 file, so the
//!   kind rule cannot be told from a failed decryption except by its message.
//! - The only way to make a save write an age file with the wrong stanza
//!   count is a bug in murk, so the save-time check of line 1098 is exercised
//!   through a vault that already holds such a file.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;

use super::driver::{self, Confirm, Ran};
use super::forge;
use super::json::Json;
use super::keys::{self, Member, SigningKey};
use super::oracles;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::{Merged, World};
use crate::common::FOREIGN_PK;
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

const MIB: usize = 1024 * 1024;
/// SPEC.md line 1254: "the vault would be N MiB, larger than the 8 MiB that
/// murk reads from git history. Nothing was written".
const SIZE_SAYS: &str = "larger than the 8 MiB";

/// A throwaway ssh-ed25519 public key (twin of the one in `tests/cli.rs`).
const SSH_ED25519_PK: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN";
/// A 2048-bit ssh-rsa public key (twin of the one in `tests/authenticity.rs`).
const SSH_RSA_PK: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDmOSYak3lOkq9+L0NE+a4qpbTBbWBXLxlL9KFDWuEF5Wwd/u/7VozIf9zieSYTkvIfc5UNRFfmaR1so8LDBrwO8iTPM/xc75UF3RTe3P9e6DSktOioMzwF3skCsFcYBf7vxGUOtGQIV/jExLSxk4xwg3uHIrk14ijJ7h1OGaBIKicP+WTr8d3lqG+8gxEAlUjHgBQydUATM4XuVVsxYj289pR4KeCA6NTEqvWfufnluO0LMMb8BxWKMTtZlnS0La7mVNL9h8u2xrnhl8XqShVRm6LO0d29rzoIWqimaooiTNwHu5RhrDPXx4vtp3a1wiM4KWcEA53gmo5ZytW6R4YR";
/// An age `tagpq` recipient (`age1tagpq1…`, stanza tag `mlkem768p256tagv2`):
/// the one test key of the age crate. age can encrypt to it natively, and its
/// label lets it share a file with `age1pq1…` recipients, so a file with a
/// real p256 post-quantum stanza next to genuine member stanzas can be made.
const TAGPQ_RECIPIENT: &str = concat!(
    "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n3",
    "8kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh",
    "7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55g",
    "suc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5s",
    "g59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwz",
    "c86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84f",
    "ylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39kh",
    "x8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95n",
    "ahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkd",
    "wnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0",
    "umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2",
    "uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j",
    "3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0",
    "a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfs",
    "rs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4ed",
    "dz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5",
    "v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4v",
    "nk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpq",
    "h9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6",
    "z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewz",
    "p766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx",
);

// ── Shared helpers ──

/// What a refusal must leave alone: the working vault and every trust file,
/// byte for byte (SPEC.md line 1308).
struct Snap {
    vault: Vec<u8>,
    trust: BTreeMap<String, Vec<u8>>,
}

impl Snap {
    fn of(m: &Machine) -> Self {
        Self {
            vault: m.vault(),
            trust: driver::trust_files(m),
        }
    }

    fn holds(&self, m: &Machine) -> bool {
        m.vault() == self.vault && driver::trust_files(m) == self.trust
    }
}

/// The target of a refusal: `ran` failed and `m` still holds `before`.
fn refuses(p: &mut Probe, what: &str, ran: &Ran, before: &Snap, m: &Machine) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    p.target(
        before.holds(m),
        format!("after {what}, the vault file and the trust files are as they were"),
    );
}

/// A target on the text of a refusal.
fn says(p: &mut Probe, what: &str, ran: &Ran, fragment: &str) {
    p.target(ran.says(fragment), format!("{what} says {fragment:?}"));
}

fn commit_all(w: &World, m: &str, msg: &str) -> Result<(), String> {
    if w.commit(m, msg)? {
        Ok(())
    } else {
        Err(format!("{m}: nothing to commit for {msg}"))
    }
}

/// A team whose founder has stored a shared value `DB`, pushed, every other
/// member synced.
fn team_with_value(names: &[&str]) -> Result<World, String> {
    let founder = *names.first().ok_or("a team needs a founder")?;
    let w = World::team(names)?;
    driver::add(w.m(founder), "DB", "db-shared", None).need("the founder stores a shared value")?;
    w.commit_push(founder, "DB")?;
    for n in &names[1..] {
        w.pull(n)?;
    }
    Ok(w)
}

/// Whether `bytes` is a 4.0 file whose signature verifies under its own
/// `bindings`.
fn file_verifies(bytes: &[u8]) -> bool {
    Vault4::parse(bytes).is_ok_and(|v| v.signature_verifies())
}

/// `v` at `generation`, signed by `who`: the file a member's own code writes
/// after an edit. A generation above the loader's mark keeps the edit from
/// being refused as a fork or a rollback.
fn resigned(mut v: Vault4, who: &Member, generation: u64) -> Vault4 {
    v.json.set("generation", Json::num(generation));
    v.sign(who);
    v
}

/// The top-level fields in which `a` and `b` differ.
fn changed_fields(a: &Vault4, b: &Vault4) -> BTreeSet<String> {
    a.json
        .entries()
        .iter()
        .filter(|(k, v)| b.json.get(k) != Some(v))
        .map(|(k, _)| k.clone())
        .collect()
}

/// The age file of one place of `v`, as bytes.
fn blob_at(v: &Vault4, place: &Place) -> Result<Vec<u8>, String> {
    v.ciphertexts()
        .into_iter()
        .find(|(pl, _)| pl == place)
        .map(|(_, b)| b)
        .ok_or_else(|| format!("no ciphertext at {}", place.label()))
}

// ── Key bundles ──

/// Whether the bundle `line` carries a self-signature that verifies under
/// `context`.
fn bundle_verifies(line: &str, context: &str) -> bool {
    keys::parse_bundle(line).is_some_and(|(r, vk, sig)| {
        keys::verify(&vk, context, &keys::bundle_message(&r, &vk), &sig)
    })
}

/// `good` with one bit of its signature flipped.
fn flipped_signature(good: &str) -> Result<String, String> {
    let (r, vk, mut sig) = keys::parse_bundle(good).ok_or("the bundle parses")?;
    *sig.first_mut().ok_or("the bundle has a signature")? ^= 0x01;
    Ok(keys::bundle_from_parts(&r, &vk, &sig))
}

/// A key `circle authorize` refuses in a 4.0 vault (SPEC.md line 1095).
struct KeyKind {
    /// The word the refusal names the kind with.
    name: &'static str,
    key: String,
    /// Whether the kind is not post-quantum ("An ssh-ed25519 key is not
    /// post-quantum"); a bare `age1pq1…` key is, and lacks only its bundle.
    classic: bool,
}

/// A plugin recipient (`age1<plugin>1…`) of a plugin that does not exist: no
/// plugin is needed to refuse it.
fn plugin_recipient() -> String {
    let hrp = bech32::Hrp::parse_unchecked("age1testplugin");
    bech32::encode::<bech32::Bech32>(hrp, &[7u8; 32]).unwrap_or_default()
}

/// The kinds of key a 4.0 vault never lists.
fn classic_kinds() -> Vec<KeyKind> {
    let kind = |name, key: &str| KeyKind {
        name,
        key: key.to_string(),
        classic: true,
    };
    vec![
        kind("X25519", FOREIGN_PK),
        kind("ssh-ed25519", SSH_ED25519_PK),
        kind("ssh-rsa", SSH_RSA_PK),
        kind("github", "github:octocat"),
        kind("plugin", &plugin_recipient()),
    ]
}

// ── Age files with chosen stanzas ──

/// An age file of `plain` to `to`, which may mix the recipient types that
/// age lets share one file.
fn age_to(to: &[&dyn age::Recipient], plain: &[u8]) -> Result<Vec<u8>, String> {
    let enc = age::Encryptor::with_recipients(to.iter().copied()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).map_err(|e| e.to_string())?;
    w.write_all(plain).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

/// An age file of `plain` with one `mlkem768x25519` stanza for each of
/// `members`, and `extra` besides.
fn age_file(
    members: &[&Member],
    extra: Option<&dyn age::Recipient>,
    plain: &[u8],
) -> Result<Vec<u8>, String> {
    let pq: Vec<age::pq::Recipient> = members.iter().map(|m| m.recipient()).collect();
    let mut to: Vec<&dyn age::Recipient> = pq.iter().map(|r| r as &dyn age::Recipient).collect();
    to.extend(extra);
    age_to(&to, plain)
}

/// An age file of `plain` to an X25519 key: its only stanza is `X25519`.
#[allow(deprecated)]
fn x25519_file(plain: &[u8]) -> Result<Vec<u8>, String> {
    let r: age::x25519::Recipient = FOREIGN_PK.parse().map_err(|e: &str| e.to_string())?;
    age_to(&[&r as &dyn age::Recipient], plain)
}

fn tagpq_recipient() -> Result<age::tagpq::Recipient, String> {
    TAGPQ_RECIPIENT
        .parse()
        .map_err(|e: &str| format!("the tagpq test key does not parse: {e}"))
}

/// `file` with the tag of its first `mlkem768x25519` stanza spelled `to`: a
/// header-level forgery that rewrites the stanza line of a real age file.
/// The header MAC no longer holds, so only a check of the tags can refuse the
/// file before anything is decrypted; a loader that never decrypts the file
/// (a direct seal to someone else) sees nothing else wrong with it.
fn retag(file: &[u8], to: &str) -> Option<Vec<u8>> {
    let from = format!("\n-> {}", vault4::PQ_TAG);
    let end = file.windows(5).position(|w| w == b"\n--- ")?;
    let at = file[..end]
        .windows(from.len())
        .position(|w| w == from.as_bytes())?
        + "\n-> ".len();
    let mut out = file[..at].to_vec();
    out.extend_from_slice(to.as_bytes());
    out.extend_from_slice(&file[at + vault4::PQ_TAG.len()..]);
    Some(out)
}

/// A wrap of the key `opener` holds for `aud`, under the epoch the file
/// holds, to `to` and `extra`.
fn wrap_to(
    base: &Vault4,
    aud: &Aud,
    opener: &Member,
    to: &[&Member],
    extra: Option<&dyn age::Recipient>,
) -> Result<Vec<u8>, String> {
    let id = base.vault_id().ok_or("no vault id")?;
    let (epoch, _) = base
        .envelope(aud)
        .ok_or_else(|| format!("no envelope for {}", aud.label()))?;
    let key = base
        .audience_key(aud, opener)
        .ok_or_else(|| format!("{} cannot open {}", opener.name, aud.label()))?;
    age_file(
        to,
        extra,
        &vault4::envelope_plaintext(&id, aud, &epoch, &key),
    )
}

/// The people of the stanza forgeries.
struct Cast {
    alice: Member,
    bob: Member,
    carol: Member,
    /// A post-quantum key that belongs to no recipient of the vault.
    dave: Member,
    /// The key of grant `ci`.
    grant: Member,
}

/// One age file of a 4.0 file, written wrongly.
struct Forgery {
    what: String,
    place: Place,
    blob: Vec<u8>,
    /// The number of `mlkem768x25519` stanzas its audience calls for.
    count: usize,
}

/// Every wrong age file the rows of "Post-quantum only" put in a 4.0 file
/// (`base` has `alice`, `bob` and `carol`, group `prod` of `alice` and `bob`,
/// a private value `MINE` of `bob` and grant `ci`). Each is chosen so that a
/// loader that skips the stanza check still loads the file: `alice` opens
/// every wrap, and she never decrypts another recipient's direct seal.
fn stanza_forgeries(base: &Vault4, c: &Cast) -> Result<Vec<Forgery>, String> {
    let tag = tagpq_recipient()?;
    let extra: Option<&dyn age::Recipient> = Some(&tag);
    let (shared, prod) = (Aud::Shared, Aud::Group("prod".into()));
    let mut out = Vec::new();
    let mut wrong = |what: &str, place: Place, blob: Vec<u8>, count: usize| {
        out.push(Forgery {
            what: what.to_string(),
            place,
            blob,
            count,
        });
    };
    wrong(
        "the shared wrap with a mlkem768p256tagv2 stanza besides the member stanzas",
        Place::Wrap(shared.clone()),
        wrap_to(
            base,
            &shared,
            &c.alice,
            &[&c.alice, &c.bob, &c.carol],
            extra,
        )?,
        3,
    );
    wrong(
        "the shared wrap with a stanza fewer than its audience",
        Place::Wrap(shared.clone()),
        wrap_to(base, &shared, &c.alice, &[&c.alice, &c.bob], None)?,
        3,
    );
    wrong(
        "the shared wrap with a stanza more than its audience",
        Place::Wrap(shared.clone()),
        wrap_to(
            base,
            &shared,
            &c.alice,
            &[&c.alice, &c.bob, &c.carol, &c.dave],
            None,
        )?,
        3,
    );
    wrong(
        "the prod wrap with a mlkem768p256tagv2 stanza besides the member stanzas",
        Place::Wrap(prod.clone()),
        wrap_to(base, &prod, &c.alice, &[&c.alice, &c.bob], extra)?,
        2,
    );
    wrong(
        "the prod wrap with a stanza fewer than its audience",
        Place::Wrap(prod.clone()),
        wrap_to(base, &prod, &c.alice, &[&c.alice], None)?,
        2,
    );

    let mine = Place::Direct(c.bob.recipient_fp(), Slot::Secret("MINE".into()));
    let binding = base.binding_at(&mine).ok_or("a binding for MINE")?;
    let plain = [binding.as_slice(), b"forged"].concat();
    wrong(
        "bob's private value as an X25519 age file",
        mine.clone(),
        x25519_file(&plain)?,
        1,
    );
    wrong(
        "bob's private value with a second mlkem768x25519 stanza",
        mine.clone(),
        age_file(&[&c.bob, &c.alice], None, &plain)?,
        1,
    );
    let real = blob_at(base, &mine)?;
    for tag_text in ["mlkem768p256tag", "mlkem768p256tagv2"] {
        wrong(
            &format!("bob's private value with its stanza tag rewritten to {tag_text}"),
            mine.clone(),
            retag(&real, tag_text).ok_or("an age header to rewrite")?,
            1,
        );
    }
    let record = Place::Direct(c.grant.recipient_fp(), Slot::GrantRecord);
    let record_plain = [
        base.binding_at(&record)
            .ok_or("a binding for the grant record")?
            .as_slice(),
        b"{}",
    ]
    .concat();
    wrong(
        "the grant's record with a mlkem768p256tagv2 stanza",
        record,
        age_file(&[&c.grant], extra, &record_plain)?,
        1,
    );
    Ok(out)
}

/// `base` with the age file of one forgery in place, signed by `forger`.
fn forged_file(
    base: &Vault4,
    f: &Forgery,
    forger: &Member,
    generation: u64,
) -> Result<Vault4, String> {
    let mut v = base.clone();
    forge::set_place(&mut v, &f.place, &f.blob)?;
    Ok(resigned(v, forger, generation))
}

// ── Forgeries of the keyless rows ──

/// `anc` with the `bindings` entry of `victim` replaced by a key nobody
/// holds, signed by `forger`: it differs from `anc` in `bindings` alone.
fn plant_binding(anc: &Vault4, forger: &Member, victim: &Member) -> Vault4 {
    let mut v = anc.clone();
    v.json.set("generation", Json::num(anc.generation() + 1));
    forge::plant_entry(
        &mut v,
        &victim.recipient_fp(),
        &SigningKey::rogue("keyless-binding"),
        forger,
    );
    v
}

/// `anc` with its `shared` wrap made again for `members` (same key, same
/// epoch, new bytes), signed by `who`: it differs from `anc` in `envelopes`
/// alone.
fn rewrap_shared(anc: &Vault4, who: &Member, members: &[&Member]) -> Result<Vault4, String> {
    let blob = wrap_to(anc, &Aud::Shared, who, members, None)?;
    let mut v = anc.clone();
    forge::set_place(&mut v, &Place::Wrap(Aud::Shared), &blob)?;
    Ok(resigned(v, who, anc.generation() + 1))
}

/// `anc` with the record of `grant` sealed again (same content, new bytes),
/// signed by `who`: it differs from `anc` in `agents` alone.
fn reseal_record(anc: &Vault4, who: &Member, grant: &Member) -> Result<Vault4, String> {
    let place = Place::Direct(grant.recipient_fp(), Slot::GrantRecord);
    let value = anc
        .open_as(&place, &blob_at(anc, &place)?, grant)
        .ok_or("the grant opens its record")?;
    let binding = anc
        .binding_at(&place)
        .ok_or("a binding for the grant record")?;
    let mut v = anc.clone();
    forge::set_place(
        &mut v,
        &place,
        &vault4::direct_seal(&grant.recipient(), &binding, &value),
    )?;
    Ok(resigned(v, who, anc.generation() + 1))
}

/// `v` with a secret `name` of `size` bytes sealed under the shared key,
/// signed by `who` (a member who opens it): what a member's own code writes
/// past the limit that murk's saves keep. `name` must sort after every
/// secret of `v`, so the file keeps murk's key order.
fn with_big_value(v: &Vault4, who: &Member, name: &str, size: usize) -> Result<Vault4, String> {
    let id = v.vault_id().ok_or("no vault id")?;
    let (epoch, _) = v.envelope(&Aud::Shared).ok_or("no shared envelope")?;
    let key = v
        .audience_key(&Aud::Shared, who)
        .ok_or_else(|| format!("{} cannot open shared", who.name))?;
    let binding = vault4::binding(
        vault4::FORMAT_SEALED,
        &id,
        &Aud::Shared,
        Some(&epoch),
        &Slot::Secret(name.to_string()),
    );
    let blob = vault4::seal(&key, &epoch, &binding, &vec![b'x'; size]);
    let mut out = v.clone();
    let mut entry = Json::obj();
    entry.set("shared", Json::str(vault4::b64(&blob)));
    out.json
        .at_mut(&["secrets"])
        .ok_or("no secrets")?
        .set(name, entry);
    let mut schema = Json::obj();
    schema.set("description", Json::str("a value past the limit"));
    out.json
        .at_mut(&["schema"])
        .ok_or("no schema")?
        .set(name, schema);
    out.sign(who);
    Ok(out)
}

// ── Bundles and the kinds of key ──

/// SPEC.md line 1301, **Bundles**: "A bundle whose signature fails, one whose
/// signer fingerprint is paired with another recipient, one for a current
/// grant key and one for a revoked grant key are refused at `circle
/// authorize`" (steps 1 to 3 of line 1122). alice authorizes from a world
/// with a member `erin` she removed, a current grant `ci` and a revoked
/// grant `old`. The decisive step is `circle authorize` of seven bundles for
/// carol: a bit flipped in the signature, a signature by another key, an
/// all-zero signature, carol's recipient with bob's verifying key (the
/// vault pairs it with bob), with erin's (a removed member's pair stays
/// recorded), and the bundles of the two grant keys. The last four are signed
/// by their own key, so only the pairing rule can refuse them. A genuine
/// bundle is authorized on bob's machine as the control.
///
/// Mutant: skip the check of the bundle's self-signature, or the check that
/// the signer fingerprint pairs with no other recipient, or the refusal of a
/// grant key, in `circle authorize`.
#[test]
fn row_pq_t_bundles_refused() {
    check("PQ-T-bundles:refused", |p| {
        let w = World::team(&["alice", "bob", "erin"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        for name in ["ci", "old"] {
            driver::grant(alice, name, &["DB"], &w.grant_file(name), false)
                .need(&format!("alice mints grant {name}"))?;
        }
        driver::grant_revoke(alice, "old").need("alice revokes grant old")?;
        driver::revoke(alice, "erin", &driver::Revoke::default()).need("alice removes erin")?;
        w.commit_push("alice", "grants, erin removed")?;
        w.pull("bob")?;

        let carol = Member::new("carol");
        let genuine = carol.bundle();
        driver::authorize(bob, &genuine, "carol", &Confirm::Yes)
            .need("bob authorizes carol's genuine bundle")?;
        p.require(
            w.vault("bob")?
                .recipient_fps()
                .contains(&carol.recipient_fp().to_string()),
            "carol is a recipient of bob's file after it",
        )?;

        let (r, vk) = (carol.recipient_str(), carol.verifying_key());
        let other_key =
            SigningKey::rogue("not-carol").sign(keys::CTX_BUNDLE, &keys::bundle_message(&r, &vk));
        let grant = |name: &str| {
            w.grant_key(name)
                .ok_or_else(|| format!("the key file of grant {name}"))
        };
        let forged = [
            (
                "a bundle with a bit of its signature flipped",
                flipped_signature(&genuine)?,
                false,
            ),
            (
                "a bundle signed by another key",
                keys::bundle_from_parts(&r, &vk, &other_key),
                false,
            ),
            (
                "a bundle with an all-zero signature",
                keys::bundle_from_parts(&r, &vk, &[0u8; 2420]),
                false,
            ),
            (
                "carol's recipient with bob's verifying key",
                keys::bundle(&r, &w.key("bob").signing_key()),
                true,
            ),
            (
                "carol's recipient with erin's verifying key, a removed member's",
                keys::bundle(&r, &w.key("erin").signing_key()),
                true,
            ),
            (
                "the bundle of the current grant ci",
                grant("ci")?.bundle(),
                true,
            ),
            (
                "the bundle of the revoked grant old",
                grant("old")?.bundle(),
                true,
            ),
        ];
        for (what, line, verifies) in &forged {
            p.require(
                bundle_verifies(line, keys::CTX_BUNDLE) == *verifies,
                format!(
                    "the self-signature of {what} {}",
                    if *verifies { "verifies" } else { "fails" }
                ),
            )?;
        }

        let before = Snap::of(alice);
        p.reached();
        for (what, line, _) in &forged {
            let ran = driver::authorize(alice, line, "carol", &Confirm::Yes);
            refuses(
                p,
                &format!("`circle authorize` of {what}"),
                &ran,
                &before,
                alice,
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1301, **Bundles**: "`circle authorize` refuses an X25519 key,
/// an `ssh-ed25519` key, an `ssh-rsa` key, `github:USER`, a plugin recipient
/// and a bare `age1pq1…` key in a 4.0 vault", and line 1095: "each with a
/// message that names the kind: this vault is post-quantum: it takes only
/// post-quantum age keys, as a key bundle (`murk init --pq` prints one). An
/// ssh-ed25519 key is not post-quantum." The decisive step is `circle
/// authorize` of each of the six keys, none of them a bundle. A bundle is
/// authorized on bob's machine as the control. Each refusal leaves the vault
/// file and the trust files as they were, and says the vault is
/// post-quantum, asks for a key bundle, and, for a key that is not
/// post-quantum, names its kind and says it is not post-quantum. The kind
/// word is asserted as a fragment: a message that only echoes the key would
/// also contain it.
///
/// Mutant: let `circle authorize` of a bare key, or of one kind of key, go
/// through the 3.0 recipient path (or drop the kind from the message).
#[test]
fn row_pq_t_bundles_kinds() {
    check("PQ-T-bundles:kinds", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let carol = Member::new("carol");
        driver::authorize(bob, &carol.bundle(), "carol", &Confirm::Yes)
            .need("bob authorizes a genuine bundle")?;
        p.require(
            w.vault("bob")?
                .recipient_fps()
                .contains(&carol.recipient_fp().to_string()),
            "carol is a recipient of bob's file after it",
        )?;
        let mut kinds = classic_kinds();
        kinds.push(KeyKind {
            name: "bundle",
            key: Member::new("dave").recipient_str(),
            classic: false,
        });

        let before = Snap::of(alice);
        p.reached();
        for kind in &kinds {
            let what = format!("`circle authorize` of a {} key", kind.name);
            let ran = driver::authorize_key(alice, &kind.key);
            refuses(p, &what, &ran, &before, alice);
            says(p, &what, &ran, "takes only post-quantum age keys");
            says(p, &what, &ran, "key bundle");
            if kind.classic {
                says(p, &what, &ran, kind.name);
                says(p, &what, &ran, "not post-quantum");
            }
        }
        Ok(())
    });
}

/// SPEC.md line 1301, **Bundles**: "A 4.0 file that lists any of them fails
/// the load", and line 991: "`recipients`: each an `age1pq1…` key that the age
/// crate parses as a post-quantum recipient. Any other key type fails the
/// load: this post-quantum vault lists a key that is not post-quantum (…)".
/// alice's own code adds an X25519, an ssh-ed25519, an ssh-rsa, a `github:`
/// and a plugin recipient to `recipients`, one file for each, and re-signs
/// (the signature verifies under her pair, at the next generation). The
/// decisive step is her load of each file. A bare `age1pq1…` key is no part
/// of this row: line 993 makes a post-quantum recipient with no `bindings`
/// entry a member whose entry the revision does not carry, so a file that
/// lists one, wrapped to it, loads.
///
/// Mutant: skip the check that every `recipients` entry is an `age1pq1…` key
/// in the 4.0 load-time validation.
#[test]
fn row_pq_t_bundles_listed() {
    check("PQ-T-bundles:listed", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let alice = w.m("alice");
        let alice_key = w.key("alice");
        let base = w.vault("alice")?;
        driver::load(alice).need("alice loads the team vault")?;
        let mut files = Vec::new();
        for (i, kind) in classic_kinds().into_iter().enumerate() {
            let mut v = base.clone();
            let Some(Json::Arr(list)) = v.json.get_mut("recipients") else {
                return Err("the vault has a recipients list".into());
            };
            list.push(Json::str(kind.key));
            let v = resigned(v, &alice_key, base.generation() + 1 + i as u64);
            p.require(
                v.signature_verifies(),
                format!("the file that lists a {} key is signed by alice", kind.name),
            )?;
            files.push((kind.name, v.bytes()));
        }
        let trust = driver::trust_files(alice);
        p.reached();
        for (name, bytes) in &files {
            w.put("alice", bytes)?;
            let ran = driver::load(alice);
            p.note(format!(
                "a load of a file that lists a {name} key: {}",
                ran.summary()
            ));
            p.target(
                ran.refused(),
                format!("a load of a file that lists a {name} key fails"),
            );
            says(
                p,
                &format!("the load of a file that lists a {name} key"),
                &ran,
                "not post-quantum",
            );
        }
        p.target(
            oracles::p9_unchanged(&trust, &driver::trust_files(alice), "the refused loads")
                .is_empty(),
            "the refused loads leave the trust files as they were",
        );
        Ok(())
    });
}

// ── Signatures ──

/// Every way of loading a vault that SPEC.md line 1302 counts as "every key":
/// each team member's machine, a grant, CI under `MURK_TRUSTED_SIGNERS`, and
/// `verify --signature-only`. The machines are `alice`, `bob` and `ci` (a
/// fresh clone, run as alice, with no trust records).
fn every_key(w: &World, grant_file: &Path, entries: &[String]) -> Vec<(&'static str, Ran)> {
    vec![
        ("alice's key", driver::load(w.m("alice"))),
        ("bob's key", driver::load(w.m("bob"))),
        ("the grant", driver::grant_load(w.m("alice"), grant_file)),
        (
            "CI under MURK_TRUSTED_SIGNERS",
            driver::load_trusting(w.m("ci"), entries),
        ),
        (
            "`verify --signature-only`",
            driver::verify_signature_only(w.m("ci"), entries),
        ),
    ]
}

/// SPEC.md line 1302, **Signatures**: "An unsigned or stripped 4.0 vault is
/// refused for every key", and line 1322, property 8: "Unsigned, stripped,
/// wrong-view, wrong-context and cross-purpose signatures are refused
/// everywhere" (a vault signature checked with the bundle context fails: the
/// `bundle context` variant; a bundle signature as the vault's: the last).
/// alice and bob hold a vault with a shared value and a grant. The decisive
/// step is the load of each of the six variants of `oracles::p8_variants`
/// as alice, as bob, as the grant, in CI with `MURK_TRUSTED_SIGNERS` and with
/// `verify --signature-only`. The unchanged file loads everywhere as the
/// control, and every variant fails the test-side signature check.
///
/// Mutant: accept a 4.0 vault with no `sig`, or with an empty one, on one of
/// these paths; or verify `sig` under any context string.
#[test]
fn row_pq_t_signatures_refused() {
    check("PQ-T-signatures:refused", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        driver::add(w.m("alice"), "DB", "db-shared", None).need("alice stores a shared value")?;
        let grant_file = w.grant_file("ci");
        driver::grant(w.m("alice"), "ci", &["DB"], &grant_file, false)
            .need("alice mints a grant")?;
        w.commit_push("alice", "DB and a grant")?;
        w.pull("bob")?;
        w.fresh("ci", "alice")?;
        let entries = vec![w.key("alice").pair_entry(), w.key("bob").pair_entry()];
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let v = w.vault("alice")?;
        p.require(
            v.signature_verifies(),
            "the vault's signature verifies test-side",
        )?;
        for (who, ran) in every_key(&w, &grant_file, &entries) {
            p.require(
                ran.ok,
                format!("the signed vault loads for {who}: {}", ran.summary()),
            )?;
        }
        let variants = oracles::p8_variants(&v, &w.key("alice"));
        for (what, bytes) in &variants {
            p.require(
                !file_verifies(bytes),
                format!("the {what} variant fails the test-side signature check"),
            )?;
        }

        let (trust_alice, trust_bob) = (driver::trust_files(alice), driver::trust_files(bob));
        p.reached();
        let mut results = Vec::new();
        for (what, bytes) in &variants {
            for machine in ["alice", "bob", "ci"] {
                w.put(machine, bytes)?;
            }
            for (who, ran) in every_key(&w, &grant_file, &entries) {
                p.note(format!("{what}, {who}: {}", ran.summary()));
                results.push((format!("{what}, {who}"), ran));
            }
        }
        let judged: Vec<(&str, Ran)> = results
            .iter()
            .map(|(l, r)| (l.as_str(), r.clone()))
            .collect();
        let violations = oracles::p8_judge(&judged);
        p.target(
            violations.is_empty(),
            format!("every variant is refused for every key: {violations:?}"),
        );
        p.target(
            oracles::p9_unchanged(
                &trust_alice,
                &driver::trust_files(alice),
                "the refused loads",
            )
            .is_empty()
                && oracles::p9_unchanged(
                    &trust_bob,
                    &driver::trust_files(bob),
                    "the refused loads",
                )
                .is_empty(),
            "the refused loads leave the trust files as they were",
        );
        Ok(())
    });
}

/// SPEC.md line 1302, **Signatures**: "`murk trust` refuses to re-sign it",
/// and line 1173, Trust in a 4.0 vault, rule 1: "`murk trust` never re-signs
/// a 4.0 vault: it refuses an unsigned or stripped one with: a post-quantum
/// vault must be signed. Check out a signed revision (`git log -- PATH`) and
/// redo the change". bob, who accepted the vault, has each of the six variants
/// of `oracles::p8_variants` put in place and runs `murk trust`. Whatever it
/// says, it never changes the file. For the unsigned and the stripped file it
/// refuses with that message, leaves the trust files as they were, and the
/// next load is still refused.
///
/// Mutant: let `murk trust` sign a 4.0 vault with the trusting machine's key
/// when it has none (3.0's re-sign), or accept it without a signature.
#[test]
fn row_pq_t_signatures_trust() {
    check("PQ-T-signatures:trust", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let bob = w.m("bob");
        driver::load(bob).need("bob loads and so accepts the signed vault")?;
        let v = w.vault("bob")?;
        let variants = oracles::p8_variants(&v, &w.key("alice"));
        for (what, bytes) in &variants {
            p.require(
                !file_verifies(bytes),
                format!("the {what} variant fails the test-side signature check"),
            )?;
        }
        p.reached();
        for (what, bytes) in &variants {
            w.put("bob", bytes)?;
            let trust = driver::trust_files(bob);
            let ran = driver::trust(bob);
            p.note(format!(
                "`murk trust` on the {what} vault: {}",
                ran.summary()
            ));
            p.target(
                bob.vault() == *bytes,
                format!("`murk trust` leaves the {what} vault file as it is: it never re-signs a 4.0 vault"),
            );
            if matches!(*what, "unsigned" | "stripped") {
                let what = format!("`murk trust` on the {what} vault");
                p.target(ran.refused(), format!("{what} is refused"));
                says(p, &what, &ran, "must be signed");
                p.target(
                    driver::trust_files(bob) == trust,
                    format!("after {what}, the trust files are as they were"),
                );
                p.target(
                    driver::load(bob).refused(),
                    format!("after {what}, the next load is refused"),
                );
            }
        }
        Ok(())
    });
}

/// SPEC.md line 1302, **Signatures**: "a bundle signature checked with the
/// vault context fails", and line 1122: `circle authorize` "checks the bundle
/// signature (context `murk.enroll.bundle.v1`)". Two bundles for carol, both
/// refused at `circle authorize` on alice's machine: one whose self-signature
/// is made under the vault context (`murk.vault.sig.v3`, valid under that
/// context and no other), and one that carries the signature bytes of
/// alice's vault, copied as they are. The control is a genuine bundle
/// authorized on bob's machine. The test side also checks that alice's vault
/// signature fails under the bundle context.
///
/// Mutant: verify a bundle's self-signature under the vault context, or
/// under no context string, in `circle authorize`.
#[test]
fn row_pq_t_signatures_bundle() {
    check("PQ-T-signatures:bundle", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let carol = Member::new("carol");
        let (r, vk) = (carol.recipient_str(), carol.verifying_key());
        let message = keys::bundle_message(&r, &vk);
        let vault_ctx_sig = carol.signing_key().sign(keys::CTX_VAULT, &message);
        let vault_context = keys::bundle_from_parts(&r, &vk, &vault_ctx_sig);
        let v = w.vault("alice")?;
        let (_, _, vault_sig) = v.sig().ok_or("the vault is signed")?;
        let cross = keys::bundle_from_parts(&r, &vk, &vault_sig);
        p.require(
            bundle_verifies(&carol.bundle(), keys::CTX_BUNDLE),
            "a genuine bundle verifies under the bundle context",
        )?;
        p.require(
            keys::verify(&vk, keys::CTX_VAULT, &message, &vault_ctx_sig)
                && !bundle_verifies(&vault_context, keys::CTX_BUNDLE),
            "a bundle signed under the vault context verifies under that context only",
        )?;
        p.require(
            !bundle_verifies(&cross, keys::CTX_BUNDLE),
            "a vault signature is no bundle signature",
        )?;
        p.require(
            v.signature_verifies() && !keys::verify(&w.key("alice").verifying_key(), keys::CTX_BUNDLE, &v.signed_message(), &vault_sig),
            "alice's vault signature verifies under the vault context and fails under the bundle context",
        )?;
        driver::authorize(bob, &carol.bundle(), "carol", &Confirm::Yes)
            .need("bob authorizes carol's genuine bundle")?;

        let before = Snap::of(alice);
        p.reached();
        for (what, line) in [
            ("a bundle signed under the vault context", &vault_context),
            ("a bundle carrying the vault's signature", &cross),
        ] {
            let ran = driver::authorize(alice, line, "carol", &Confirm::Yes);
            refuses(
                p,
                &format!("`circle authorize` of {what}"),
                &ran,
                &before,
                alice,
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1302, **Signatures**: "Two signatures of the same content
/// give the same fork fingerprint", and line 1112: a hedged signature
/// differs each time, so the fingerprint the trust records keep for the vault
/// accepted at a mark is "the first 16 bytes of the SHA-256 of the signed
/// message, not of the signature". bob accepted alice's vault. alice's key
/// signs the same content again (the test side shows the signature differs
/// and the fork fingerprint does not), and the new copy is put in place.
/// The decisive step is bob's load of it: it is no fork, and his trust
/// records keep the fork fingerprint of the signed message. The control is a
/// copy with other content at the same generation, which is refused as a
/// fork.
///
/// Mutant: compute the fork fingerprint over the signature text instead of
/// the signed message.
#[test]
fn row_pq_t_signatures_fork() {
    check("PQ-T-signatures:fork", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let bob = w.m("bob");
        let alice_key = w.key("alice");
        driver::load(bob).need("bob loads and so accepts the vault")?;
        let v = w.vault("bob")?;
        let mut again = v.clone();
        again.sign(&alice_key);
        p.require(
            again.signature_verifies() && again.sig() != v.sig() && again.fork_fp() == v.fork_fp(),
            "a second signature of the same content differs and has the same fork fingerprint",
        )?;
        let mut other = v.clone();
        other.json.set("created", Json::str("2026-12-05T01:02:03Z"));
        other.sign(&alice_key);
        p.require(
            other.fork_fp() != v.fork_fp(),
            "other content has another fork fingerprint",
        )?;
        w.put("bob", &other.bytes())?;
        let control = driver::load(bob);
        p.require(
            control.refused(),
            format!(
                "a different vault at the same generation is refused as a fork ({})",
                control.summary()
            ),
        )?;

        w.put("bob", &again.bytes())?;
        p.reached();
        let load = driver::load(bob);
        p.note(format!(
            "the load of the second signature: {}",
            load.summary()
        ));
        p.target(
            load.ok,
            "bob loads the vault he accepted, signed a second time: it is no fork",
        );
        let hex = vault4::to_hex(&v.fork_fp());
        p.target(
            driver::trust_files(bob).values().any(|b| String::from_utf8_lossy(b).contains(&hex)),
            "the trust records keep the first 16 bytes of the SHA-256 of the signed message, as hex",
        );
        Ok(())
    });
}

// ── Post-quantum only ──

/// SPEC.md line 1303, **Post-quantum only**: "A wrap or direct seal with a
/// stanza other than `mlkem768x25519` (the p256 post-quantum tags included),
/// or with a stanza count other than its audience size, fails the load", and
/// line 997 (at most one GREASE stanza, every other stanza
/// `mlkem768x25519`, as many as the audience: the members of `shared`, the
/// group's members, 1 for a direct seal). alice, bob and carol hold a vault
/// with group `prod` (alice, bob), a private value of bob's and grant `ci`.
/// alice's own code puts one wrong age file into it at a time and re-signs
/// (see [`stanza_forgeries`]): a real `mlkem768p256tagv2` stanza next to the
/// member stanzas of the shared and the prod wrap and the grant record, a
/// stanza fewer or more than the audience, bob's private value as an X25519
/// file and with a second post-quantum stanza, and bob's real seal with its
/// stanza tag rewritten to `mlkem768p256tag` and `mlkem768p256tagv2` at the
/// header (a file only a check of the tags refuses before decrypting it).
/// The decisive step is alice's load of each file. Every forged file has
/// one fault and loads for a reader that skips the stanza check: alice opens
/// each wrap, and never decrypts another recipient's direct seal.
///
/// Mutant: count `mlkem768p256tag` and `mlkem768p256tagv2` as post-quantum
/// (`POST_QUANTUM_TAGS` of `src/quantum.rs`) in the 4.0 stanza check, or skip
/// the comparison of the stanza count with the audience size.
#[test]
fn row_pq_t_pq_only_load() {
    check("PQ-T-pq-only:load", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "STRIPE", "sk-prod", Some("prod")).need("alice stores a prod value")?;
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        let grant_file = w.grant_file("ci");
        driver::grant(alice, "ci", &["DB"], &grant_file, false)
            .need("alice mints a grant on DB")?;
        w.commit_push("alice", "prod, DB, grant")?;
        w.pull("bob")?;
        driver::add(bob, "MINE", "bob-only", Some("me")).need("bob stores a private value")?;
        w.commit_push("bob", "bob's private value")?;
        w.pull("alice")?;

        let base = w.vault("alice")?;
        let cast = Cast {
            alice: w.key("alice"),
            bob: w.key("bob"),
            carol: w.key("carol"),
            dave: Member::new("dave"),
            grant: w.grant_key("ci").ok_or("the key file of grant ci")?,
        };
        let meta = base.meta(&cast.alice).ok_or("alice reads the meta")?;
        p.require(
            oracles::p11_stanzas(&base, &meta).is_empty(),
            "every age file murk wrote has only mlkem768x25519 stanzas besides one GREASE stanza, as many as its audience",
        )?;
        p.require(driver::load(alice).ok, "alice loads the unchanged vault")?;
        let forgeries = stanza_forgeries(&base, &cast)?;
        let mut files = Vec::new();
        for (i, f) in forgeries.iter().enumerate() {
            p.require(
                vault4::stanzas(&f.blob).is_some() && vault4::stanzas_ok(&f.blob, f.count).is_err(),
                format!("{} breaks the stanza rule", f.what),
            )?;
            let v = forged_file(&base, f, &cast.alice, base.generation() + 1 + i as u64)?;
            p.require(
                v.signature_verifies(),
                format!("the file with {} is signed by alice", f.what),
            )?;
            files.push((f.what.clone(), v.bytes()));
        }

        let trust = driver::trust_files(alice);
        p.reached();
        for (what, bytes) in &files {
            w.put("alice", bytes)?;
            let ran = driver::load(alice);
            p.note(format!("a load with {what}: {}", ran.summary()));
            p.target(ran.refused(), format!("a load with {what} fails"));
        }
        p.target(
            oracles::p9_unchanged(&trust, &driver::trust_files(alice), "the refused loads")
                .is_empty(),
            "the refused loads leave the trust files as they were",
        );
        Ok(())
    });
}

/// SPEC.md line 1303, **Post-quantum only**: "the same check stops a save
/// before it publishes", and line 1098: "Before it publishes, every save and
/// keyed merge checks every age file it writes into a 4.0 vault by the
/// stanza rule, with the stanza count of its audience. A failed check is an
/// internal error, and nothing is written." Honest code never writes such a
/// file, so no command line makes murk reach the check by itself. The row
/// uses the nearest state: alice's own code publishes a vault whose shared
/// wrap carries a real `mlkem768p256tagv2` stanza next to the member
/// stanzas, bob pulls it, and bob saves (a value, and the authorization of a
/// new member, which writes a new wrap). Each save is refused and leaves the
/// vault file and the trust files as they were. With the load-time check
/// intact the refusal comes at the load; the pre-publish check is the
/// same rule on what the save writes.
///
/// Mutant: drop the stanza check from the pre-publish validation of a save,
/// with the check at load time also skipped.
#[test]
fn row_pq_t_pq_only_save() {
    check("PQ-T-pq-only:save", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let bob = w.m("bob");
        let (alice_key, bob_key) = (w.key("alice"), w.key("bob"));
        let base = w.vault("alice")?;
        let tag = tagpq_recipient()?;
        let blob = wrap_to(
            &base,
            &Aud::Shared,
            &alice_key,
            &[&alice_key, &bob_key],
            Some(&tag),
        )?;
        p.require(
            vault4::stanzas_ok(&blob, 2).is_err(),
            "the forged shared wrap breaks the stanza rule",
        )?;
        let forged = forged_file(
            &base,
            &Forgery {
                what: "the shared wrap with a p256 stanza".into(),
                place: Place::Wrap(Aud::Shared),
                blob,
                count: 2,
            },
            &alice_key,
            base.generation() + 1,
        )?;
        driver::load(bob).need("bob loads the unchanged vault")?;
        w.publish("alice", &forged.bytes(), "a wrap with a p256 stanza")?;
        w.pull("bob")?;
        p.require(bob.vault() == forged.bytes(), "bob holds the forged vault")?;

        let before = Snap::of(bob);
        p.reached();
        let add = driver::add(bob, "NEW", "value", None);
        refuses(
            p,
            "a save of a value over the vault with the bad wrap",
            &add,
            &before,
            bob,
        );
        let authorize =
            driver::authorize(bob, &Member::new("carol").bundle(), "carol", &Confirm::Yes);
        refuses(
            p,
            "`circle authorize` over the vault with the bad wrap",
            &authorize,
            &before,
            bob,
        );
        Ok(())
    });
}

// ── Kinds and versions ──

/// The version a vault file's header names.
fn header_version(bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()?
        .get("version")?
        .as_str()
        .map(str::to_string)
}

/// A murk command on a legacy machine whose `HOME` and working directory
/// are `dir`, run as the 3.x key `secret`.
fn legacy_run(dir: &Path, secret: &str, args: &[&str]) -> Ran {
    match crate::common::murk(dir, secret).args(args).output() {
        Ok(out) => Ran::of(&out),
        Err(e) => Ran {
            ok: false,
            code: None,
            stdout: String::new(),
            stderr: format!("could not run murk: {e}"),
        },
    }
}

/// The trust files of a machine whose `HOME` is `home`.
fn legacy_trust_files(home: &Path) -> BTreeMap<String, Vec<u8>> {
    let dir = home.join(".config").join("murk").join("signer-pins");
    let mut out = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if let (Some(name), Ok(bytes)) = (
                e.file_name().to_str().map(str::to_string),
                fs::read(e.path()),
            ) {
                out.insert(name, bytes);
            }
        }
    }
    out
}

/// SPEC.md line 1624, **Kinds and versions**: "A 3.x file at a vault id this
/// machine knows as 4.0 is refused, and `murk trust` refuses it." Rule 6 (line
/// 1328): "A 2.x or 3.x file at a vault id this machine knows as 4.0 is refused
/// as a downgrade: 'P is a 3.x vault, but this machine accepted vault ID as a
/// post-quantum (4.0) vault. Refusing a downgrade'. `murk trust` refuses both,
/// with the same messages. A vault id is known as 4.0 only on 4.0 evidence for
/// that id: its loss witness, its trust file when that parses and names the
/// id, or a pin at the path that names the id with the marker of rule 7", and
/// the check comes "from the header's `version` before anything is decrypted".
/// bob accepted alice's 4.0 vault, so his trust file and his loss witness name
/// its id as 4.0 and his pin carries the marker. A 3.x vault made by murk with
/// a legacy key, given that id and a generation above his mark, MAC and
/// signature in order, is put in place. The decisive step is his load of it,
/// and `murk trust`, in four states of his records, each keeping only the
/// evidence it names and deleting the other two kinds: all three; the trust
/// file alone; the marker alone (the pin back); the witness alone. Each is
/// refused with the downgrade message (a post-quantum (4.0) vault accepted at
/// that id, "Refusing a downgrade"), leaves the vault file and the trust
/// files as they were, and the load is still refused afterwards. With the
/// marker or the witness alone the trust file is lost, but rule 6 "runs before
/// the loss rule of rule 7" (*Order of checks*): the refusal is the downgrade,
/// not the loss message, and `murk trust` "never accepts it".
///
/// Mutant: skip the comparison of the file's kind with the kind recorded for
/// its vault id in the load and in `murk trust`, take the kind from the pin
/// alone, or run the loss rule before rule 6 for a marker whose trust file is
/// lost.
#[test]
fn row_pq_t_kinds_downgrade() {
    check("PQ-T-kinds:downgrade", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let bob = w.m("bob");
        driver::load(bob).need("bob loads and so records the vault as 4.0")?;
        p.require(
            driver::pq_records(bob).is_some_and(|r| r.kind == "4.0"),
            "bob's machine records the vault as 4.0 in <hash>.pq.json",
        )?;
        p.require(
            driver::pin_marker(bob).is_some(),
            "bob's pin carries the marker: recipient fingerprints in ever_trusted",
        )?;
        let id = w.vault("bob")?.vault_id().ok_or("the vault has an id")?;
        let legacy = forge::legacy_vault_with_id(&vault4::to_hex(&id), 5000, ".murk")?;
        p.require(
            header_version(&legacy).is_some_and(|v| v.starts_with("3.")),
            "the file at the id is a 3.x vault",
        )?;
        w.put("bob", &legacy)?;
        let pin_path = driver::pin_file(bob).ok_or("bob has a pin")?;
        let pq_path = driver::pq_file(bob).ok_or("bob has a trust file")?;
        let witness_path = driver::witness_file_of(bob, &vault4::to_hex(&id))
            .ok_or("the vault id names a loss witness")?;
        let pin_bytes = fs::read(&pin_path).map_err(|e| e.to_string())?;
        let pq_bytes = fs::read(&pq_path).map_err(|e| e.to_string())?;
        let witness_bytes = fs::read(&witness_path)
            .map_err(|e| format!("bob's machine holds the loss witness: {e}"))?;
        let put = |path: &Path, bytes: Option<&[u8]>| -> Result<(), String> {
            match bytes {
                Some(bytes) => fs::write(path, bytes).map_err(|e| e.to_string()),
                None => match fs::remove_file(path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                    _ => Ok(()),
                },
            }
        };

        for evidence in [
            "the trust file, the witness and the marker",
            "the trust file alone",
            "the marker alone",
            "the witness alone",
        ] {
            // Each state keeps only the named evidence: the others are deleted.
            let (pin, pq, witness) = match evidence {
                "the trust file alone" => (false, true, false),
                "the marker alone" => (true, false, false),
                "the witness alone" => (false, false, true),
                _ => (true, true, true),
            };
            put(&pin_path, pin.then_some(pin_bytes.as_slice()))?;
            put(&pq_path, pq.then_some(pq_bytes.as_slice()))?;
            put(&witness_path, witness.then_some(witness_bytes.as_slice()))?;
            let before = Snap::of(bob);
            p.reached();
            let load = driver::load(bob);
            let what = format!("a load of the 3.x file at the 4.0 vault's id ({evidence})");
            refuses(p, &what, &load, &before, bob);
            says(p, &what, &load, "refusing a downgrade");
            says(p, &what, &load, "post-quantum (4.0)");
            p.target(
                !load.says("missing or cannot be read"),
                format!("{what} is not the loss message: rule 6 runs first"),
            );
            let trust = driver::trust(bob);
            let what = format!("`murk trust` of the 3.x file at the 4.0 vault's id ({evidence})");
            refuses(p, &what, &trust, &before, bob);
            says(p, &what, &trust, "refusing a downgrade");
            p.target(
                !trust.says("missing or cannot be read"),
                format!("{what} is not the loss message: rule 6 runs first"),
            );
            p.target(
                driver::load(bob).refused(),
                format!("the load is still refused after `murk trust` ({evidence})"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1489, **Kinds and versions**: "A 4.0 file at an id this machine
/// knows as 3.x is refused, and `murk trust` refuses it too, with the message
/// naming `murk init --pq`." Rule 6 (line 1273): "A 4.0 file at a vault id this
/// machine knows as 3.x is refused: 'P is a post-quantum (4.0) vault, but this
/// machine accepted vault ID as a 3.x vault. A post-quantum vault is a new
/// vault: create one with `murk init --pq`. This machine's records show the id
/// as 3.x: either the vault really was 3.x here, or its post-quantum trust file
/// was lost or damaged next to an old pin. Delete the pin (F) and run `murk
/// trust` only if you know from another source that this vault id is
/// post-quantum; otherwise deleting it would let a post-quantum file replace a
/// 3.x vault on this machine'. `murk trust` refuses both, with the same
/// messages. … It is known as 3.x when the pin names it without the marker and
/// no trust file names it." A legacy machine (its own `HOME`, a 3.x vault made
/// by `murk init`) loaded its vault, so its pin names the id with no marker and
/// no trust file names it. alice's 4.0 vault, given that id and the vault's
/// name and signed again by alice, is put over it. The decisive step is the
/// load and `murk trust`: both are refused, leave the file and the trust files
/// as they were, and give the whole message: this is a post-quantum (4.0)
/// vault, the machine accepted the id as a 3.x vault, a post-quantum vault is
/// made with `murk init --pq`, the records show the id as 3.x (the vault really
/// was 3.x here, or its trust file was lost or damaged next to an old pin), the
/// pin to delete is named (its file name), and deleting it needs another source
/// that says the id is post-quantum, since it would let a post-quantum file
/// replace a 3.x vault on this machine.
///
/// Mutant: skip the comparison of the file's kind with the kind recorded for
/// its vault id in the load and in `murk trust`, or leave the sentences about
/// the records and the pin out of the message.
#[test]
fn row_pq_t_kinds_other_vault() {
    check("PQ-T-kinds:other-vault", |p| {
        let w = World::team(&["alice"])?;
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let (secret, _) = crate::common::init_vault(dir.path());
        let args = ["export", "--json", "--vault", "test.murk"];
        p.require(
            legacy_run(dir.path(), &secret, &args).ok,
            "the legacy machine loads its 3.x vault",
        )?;
        let path = dir.path().join("test.murk");
        let legacy_id = serde_json::from_slice::<serde_json::Value>(
            &fs::read(&path).map_err(|e| e.to_string())?,
        )
        .ok()
        .and_then(|v| v.get("vault_id")?.as_str().map(str::to_string))
        .filter(|id| !id.is_empty())
        .ok_or("the 3.x vault has an id")?;
        let records = legacy_trust_files(dir.path());
        let pin_name = records
            .iter()
            .find(|(name, bytes)| {
                driver::trust_file_kind(name) == "pin"
                    && serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|pin| {
                        pin["vault_id"].as_str() == Some(legacy_id.as_str())
                            && !pin["ever_trusted"].as_array().is_some_and(|keys| {
                                keys.iter()
                                    .any(|k| k.as_str().is_some_and(|k| k.starts_with("SHA256:")))
                            })
                    })
            })
            .map(|(name, _)| name.clone());
        p.require(
            pin_name.is_some() && !records.keys().any(|n| driver::trust_file_kind(n) == "pq"),
            "the legacy machine's pin names the id with no marker and no trust file names it: it knows the id as 3.x",
        )?;
        let pin_name = pin_name.unwrap_or_default();
        let mut v = w.vault("alice")?;
        v.json.set("vault_id", Json::str(legacy_id));
        v.json.set("vault_name", Json::str("test.murk"));
        v.sign(&w.key("alice"));
        p.require(v.signature_verifies(), "the 4.0 file is signed by alice")?;
        fs::write(&path, v.bytes()).map_err(|e| e.to_string())?;

        let (file, trust) = (v.bytes(), legacy_trust_files(dir.path()));
        let held = |p: &mut Probe, what: &str, ran: &Ran| {
            p.note(format!("{what}: {}", ran.summary()));
            p.target(ran.refused(), format!("{what} is refused"));
            p.target(
                fs::read(&path).ok().as_deref() == Some(file.as_slice())
                    && legacy_trust_files(dir.path()) == trust,
                format!("after {what}, the vault file and the trust files are as they were"),
            );
        };
        p.reached();
        let load = legacy_run(dir.path(), &secret, &args);
        held(p, "a load of the 4.0 file at the 3.x vault's id", &load);
        let trusted = legacy_run(
            dir.path(),
            &secret,
            &["trust", "--yes", "--vault", "test.murk"],
        );
        held(
            p,
            "`murk trust` of the 4.0 file at the 3.x vault's id",
            &trusted,
        );
        let message = [
            "post-quantum (4.0) vault",
            "as a 3.x vault",
            "murk init --pq",
            "records show the id as 3.x",
            "either the vault really was 3.x here",
            "lost or damaged next to an old pin",
            "delete the pin",
            "only if you know from another source that this vault id is post-quantum",
            "would let a post-quantum file replace a 3.x vault on this machine",
        ];
        for (what, ran) in [
            ("the load of the 4.0 file at the 3.x vault's id", &load),
            (
                "`murk trust` of the 4.0 file at the 3.x vault's id",
                &trusted,
            ),
        ] {
            for fragment in message.into_iter().chain([pin_name.as_str()]) {
                says(p, what, ran, fragment);
            }
        }
        Ok(())
    });
}

/// SPEC.md line 1624, **Kinds and versions**: "After a murk 0.15.3 rewrites the
/// pin in a shared home directory, the 4.0 records and the marker still apply."
/// Rule 7 (lines 1330 and 1332): `<hash>.pq.json` is a file murk 0.15.x never
/// opens, and the marker "makes murk 0.15.x see that the path holds another kind
/// of vault: 0.15.x cannot load a 4.0 file, and its pin rewrite for this vault id
/// keeps `ever_trusted`", the field that holds the marker. bob accepted alice's
/// 4.0 vault. [`driver::rewrite_pin_as_0_15`] reads his pin into 0.15's pin type
/// and writes it back with a changed mark, as 0.15.3 does. The decisive step is
/// bob's use of the vault afterwards: the marker (the vault id and the recipient
/// fingerprints in `ever_trusted`) and `<hash>.pq.json` are as they were, the 4.0
/// file still loads, a 3.x file at the vault's id is still refused as a
/// downgrade, and with the trust file and the loss witness then deleted the
/// marker alone keeps the vault refused, with the loss message of rule 7
/// ("missing or cannot be read").
///
/// Mutant: keep the marker in a pin field that the 0.15 pin type drops, read the
/// kind or the pairs from the pin instead of `<hash>.pq.json`, or rebuild
/// `<hash>.pq.json` from the pin on a load.
#[test]
fn row_pq_t_kinds_oldpin() {
    check("PQ-T-kinds:oldpin", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let bob = w.m("bob");
        driver::load(bob).need("bob loads and so records the vault")?;
        let records = driver::pq_records(bob).ok_or("bob's machine has <hash>.pq.json")?;
        p.require(
            records.kind == "4.0" && !records.pairs.is_empty() && !records.epochs.is_empty(),
            "<hash>.pq.json records the kind, the pairs and the epochs",
        )?;
        let marker = driver::pin_marker(bob).ok_or("bob's pin carries the marker")?;
        let pq_file = driver::pq_file(bob).ok_or("the path of <hash>.pq.json")?;
        let (pq_bytes, pin) = (
            fs::read(&pq_file).map_err(|e| e.to_string())?,
            driver::pin_json(bob),
        );
        let id = w.vault("bob")?.vault_id().ok_or("the vault has an id")?;
        let legacy = forge::legacy_vault_with_id(&vault4::to_hex(&id), 5000, ".murk")?;
        let witness_file = driver::witness_file_of(bob, &vault4::to_hex(&id))
            .ok_or("the path of the loss witness")?;
        let witness_bytes = fs::read(&witness_file)
            .map_err(|e| format!("bob's machine holds the loss witness: {e}"))?;
        let vault = bob.vault();
        driver::rewrite_pin_as_0_15(bob)?;
        p.require(driver::pin_json(bob) != pin, "murk 0.15.3 changed the pin")?;
        p.require(
            fs::read(&pq_file).ok().as_deref() == Some(pq_bytes.as_slice()),
            "murk 0.15.3 left <hash>.pq.json as it was",
        )?;

        p.reached();
        let load = driver::load(bob);
        p.note(format!("the load after the rewrite: {}", load.summary()));
        p.target(load.ok, "the 4.0 vault loads after the pin was rewritten");
        p.target(
            driver::pin_marker(bob).as_ref() == Some(&marker),
            "the marker (vault id and recipient fingerprints in ever_trusted) is as it was after the rewrite and the load",
        );
        p.target(
            driver::pq_records(bob).as_ref() == Some(&records),
            "the kind, the pairs and the epochs are as they were after the load",
        );
        w.put("bob", &legacy)?;
        let before = Snap::of(bob);
        let downgrade = driver::load(bob);
        refuses(
            p,
            "a load of the 3.x file at the vault's id after the rewrite",
            &downgrade,
            &before,
            bob,
        );
        says(
            p,
            "the load of the 3.x file after the rewrite",
            &downgrade,
            "refusing a downgrade",
        );
        w.put("bob", &vault)?;
        fs::remove_file(&pq_file).map_err(|e| e.to_string())?;
        fs::remove_file(&witness_file).map_err(|e| e.to_string())?;
        let before = Snap::of(bob);
        let lost = driver::load(bob);
        refuses(
            p,
            "a load with the trust file deleted after the rewrite (the marker alone)",
            &lost,
            &before,
            bob,
        );
        says(
            p,
            "the load with the trust file deleted after the rewrite",
            &lost,
            "missing or cannot be read",
        );
        fs::write(&pq_file, &pq_bytes).map_err(|e| e.to_string())?;
        fs::write(&witness_file, &witness_bytes).map_err(|e| e.to_string())?;
        Ok(())
    });
}

/// SPEC.md line 1489, **Kinds and versions**: "A 4.0 fixture parses with the
/// 3.x serde types (so murk 0.14 and later reach their version check), and
/// this build refuses a major 5 file with 'written by a newer murk'", and
/// lines 978-985: the 4.0 layout keeps `version`, `created`, `vault_name`,
/// `recipients` (a list of strings), `schema`, `secrets` (with a string
/// `shared` in each entry), `meta` (a string) and `sig` (`signer`, `v`,
/// `sig`). alice and bob make a vault with a shared, a group and a private
/// value; the 3.x types need only the fields above, so it holds no grant.
/// The decisive step is the parse of the file murk wrote
/// with `murk_cli::types::Vault` through serde_json (it must parse, say 4.0,
/// and keep the fields above), and alice's load of the same file with its
/// `version` changed to `5.0` and signed again, which fails with "written by a
/// newer murk" and leaves the file and the trust files as they were.
///
/// Mutant: add a required field or change the type of one of the 3.x
/// fields in the 4.0 layout, or let a major above 4 through the version
/// check.
#[test]
fn row_pq_t_kinds_versions() {
    check("PQ-T-kinds:versions", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "STRIPE", "sk-prod", Some("prod")).need("alice stores a prod value")?;
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        driver::add(alice, "MINE", "alice-only", Some("me"))
            .need("alice stores a private value")?;
        w.commit_push("alice", "a rich vault")?;
        w.pull("bob")?;
        driver::load(bob).need("bob loads it")?;
        let v = w.vault("alice")?;
        let bytes = alice.vault();

        p.reached();
        let parsed = serde_json::from_slice::<murk_cli::types::Vault>(&bytes);
        p.note(format!(
            "the 3.x serde types read the 4.0 file: {:?}",
            parsed.as_ref().err()
        ));
        p.target(
            parsed.is_ok(),
            "the 4.0 file parses with the 3.x serde types",
        );
        if let Ok(old) = &parsed {
            p.target(
                old.version == "4.0",
                "the 3.x types read its version as 4.0",
            );
            p.target(
                old.recipients == v.recipients(),
                "they read its recipients as the list of strings",
            );
            p.target(
                old.secrets.keys().cloned().collect::<BTreeSet<_>>() == v.secret_names()
                    && !old.meta.is_empty()
                    && !old.vault_name.is_empty()
                    && !old.created.is_empty(),
                "they read its secrets (each with a string shared), meta, vault_name and created",
            );
            p.target(
                old.sig
                    .as_ref()
                    .is_some_and(|s| s.v == 3 && !s.signer.is_empty() && !s.sig.is_empty()),
                "they read its signature: signer, v 3 and sig",
            );
        }

        let mut five = v.clone();
        five.json.set("version", Json::str("5.0"));
        five.sign(&w.key("alice"));
        w.put("alice", &five.bytes())?;
        let before = Snap::of(alice);
        let load = driver::load(alice);
        refuses(p, "a load of a major 5 file", &load, &before, alice);
        says(
            p,
            "the load of a major 5 file",
            &load,
            "written by a newer murk",
        );
        Ok(())
    });
}

// ── Merges without a key ──

/// The ancestor and ours for a keyless merge, on alice's machine.
struct Split {
    /// The commit of the ancestor and its file.
    anc: String,
    anc_vault: Vault4,
    /// The tip of branch `ours`: the ancestor and a keyed save of alice's.
    ours: String,
    ours_bytes: Vec<u8>,
}

/// From the ancestor (alice's current commit), start branch `ours` with a
/// keyed save, and leave alice on it.
fn split(w: &World) -> Result<Split, String> {
    let anc_vault = w.vault("alice")?;
    let anc = w.head("alice")?;
    w.branch("alice", "ours")?;
    driver::add(w.m("alice"), "OURS", "ours-value", None).need("alice saves on ours")?;
    commit_all(w, "alice", "ours")?;
    Ok(Split {
        anc,
        anc_vault,
        ours: w.head("alice")?,
        ours_bytes: w.m("alice").vault(),
    })
}

/// Branch `name` off the ancestor, holding the file `bytes`, written by
/// whoever (no key is needed to put a file in a repository). Leaves alice on
/// `ours`.
fn theirs_with(w: &World, s: &Split, name: &str, bytes: &[u8]) -> Result<(), String> {
    w.checkout("alice", &s.anc)?;
    w.branch("alice", name)?;
    w.put("alice", bytes)?;
    commit_all(w, "alice", name)?;
    w.checkout("alice", "ours")
}

/// Branch `name` off the ancestor with a keyed save by alice: the file
/// `save` leaves. Leaves alice on `ours`.
fn theirs_saved(
    w: &World,
    s: &Split,
    name: &str,
    save: impl FnOnce(&Machine) -> Ran,
) -> Result<(), String> {
    w.checkout("alice", &s.anc)?;
    w.branch("alice", name)?;
    save(w.m("alice")).need(&format!("alice saves on {name}"))?;
    commit_all(w, "alice", name)?;
    w.checkout("alice", "ours")
}

/// The control of the keyless rows: a side whose signed view equals ours'
/// (ours signed again by alice) merges without a key, exits 0 and leaves
/// ours' file. The merge is undone.
fn keyless_control(w: &World, s: &Split) -> Result<(), String> {
    let mut same = Vault4::parse(&s.ours_bytes)?;
    same.sign(&w.key("alice"));
    theirs_with(w, s, "theirs-same", &same.bytes())?;
    let merged = w.merge_keyless("alice", "theirs-same");
    let ok = merged.git.ok && !merged.conflicted && merged.file == s.ours_bytes;
    w.reset_to("alice", &s.ours)?;
    if ok {
        Ok(())
    } else {
        Err(format!(
            "a keyless merge of a side whose signed view equals ours' should exit 0 and leave ours' file ({})",
            merged.git.summary()
        ))
    }
}

/// The targets of every keyless merge that must exit 1 (SPEC.md, Without a
/// key): "Any other case ... exits 1."
fn keyless_refused(p: &mut Probe, what: &str, merged: &Merged, s: &Split) {
    p.note(format!(
        "the keyless merge of {what}: {}",
        merged.git.summary()
    ));
    // The driver's exit 1 is git's exit 1 with the conflict; a merge git
    // could not run at all has no exit code, and its working file is ours
    // only because nothing ran. The driver's own message says it ran.
    p.target(
        merged.conflicted
            && merged.git.code == Some(1)
            && merged.git.says("only a merge with a key can combine"),
        format!("a keyless merge of {what} exits 1 with the driver's refusal"),
    );
    p.target(
        oracles::p7_keyless(&s.ours_bytes, &merged.file, merged.git.ok, true).is_empty(),
        format!("a keyless merge of {what} exits 0 only with ours' signed view and signature"),
    );
}

/// A keyless merge that must exit 1 and lets something of theirs through
/// (SPEC.md, Without a key): "when its signed view differs from ours',
/// ours' signature does not verify over it and it does not load."
fn keyless_exits_1(p: &mut Probe, what: &str, merged: &Merged, s: &Split) {
    keyless_refused(p, what, merged, s);
    let ours_sig = Vault4::parse(&s.ours_bytes)
        .ok()
        .and_then(|v| v.sig())
        .map(|(_, _, sig)| vault4::b64(&sig));
    p.target(
        ours_sig.is_some_and(|sig| String::from_utf8_lossy(&merged.file).contains(&sig)) && !file_verifies(&merged.file),
        format!("the file of a keyless merge of {what} carries ours' signature, which does not verify over it"),
    );
}

/// SPEC.md, **Keyless merges**: "A 4.0 merge without a key whose result
/// differs from ours in `bindings`, `envelopes` or `agents` exits 1", and
/// Without a key: "A 4.0 merge without a key exits 0 only when the result's
/// signed view is ours', and theirs' signed view equals the ancestor's or
/// ours' ... Any other case, including a difference in `bindings`,
/// `envelopes` or `agents`, exits 1. ... when nothing of theirs got
/// through, it is ours' bytes and loads as ours." Nothing of these parts
/// merges by ciphertext, so the file is ours byte for byte. alice's
/// machine holds the ancestor, ours (a keyed save of alice's) and three
/// theirs, each the ancestor with one covered part changed and signed by
/// alice: bob's `bindings` entry replaced by a key nobody holds, the `shared`
/// wrap made again for the same members (same key, same epoch), and the
/// grant's record sealed again with the same content. The decisive step is
/// the merge of each without a key. The control is a side whose signed view
/// equals ours' (ours signed again), which exits 0 and leaves ours' file.
///
/// Mutant: let the keyless driver merge `bindings`, `envelopes` or `agents`
/// (or exit 0) when a side differs only there.
#[test]
fn row_pq_t_keyless_differs() {
    check("PQ-T-keyless:differs", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        driver::grant(w.m("alice"), "ci", &["DB"], &w.grant_file("ci"), false)
            .need("alice mints a grant on DB")?;
        commit_all(&w, "alice", "a grant")?;
        let grant = w.grant_key("ci").ok_or("the key file of grant ci")?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let s = split(&w)?;
        let theirs = [
            (
                "bindings",
                "theirs-bindings",
                plant_binding(&s.anc_vault, &alice, &bob),
            ),
            (
                "envelopes",
                "theirs-envelopes",
                rewrap_shared(&s.anc_vault, &alice, &[&alice, &bob])?,
            ),
            (
                "agents",
                "theirs-agents",
                reseal_record(&s.anc_vault, &alice, &grant)?,
            ),
        ];
        for (field, name, v) in &theirs {
            p.require(
                changed_fields(&s.anc_vault, v)
                    == BTreeSet::from(["generation", *field, "sig"].map(String::from)),
                format!("{name} differs from the ancestor in {field} alone"),
            )?;
            theirs_with(&w, &s, name, &v.bytes())?;
        }
        keyless_control(&w, &s)?;

        p.reached();
        for (field, name, _) in &theirs {
            let what = format!("a side that differs in {field}");
            let merged = w.merge_keyless("alice", name);
            keyless_refused(p, &what, &merged, &s);
            p.target(
                merged.file == s.ours_bytes,
                format!("the file of a keyless merge of {what} is ours, byte for byte"),
            );
            w.reset_to("alice", &s.ours)?;
        }
        Ok(())
    });
}

/// SPEC.md line 1305, **Keyless merges**: "so does one where theirs changed
/// covered content that the result does not carry", and line 1321, property
/// 7: "A keyless merge exits 0 only with ours' signed view and signature, and
/// only when theirs changed nothing the result does not carry." alice's
/// machine holds the ancestor, ours (a keyed save of alice's) and two theirs
/// made by keyed saves of alice's: one adds a shared value, one changes a
/// schema description (plaintext, covered by the signature). The decisive
/// step is the merge of each without a key. The control is a side whose
/// signed view equals ours' (ours signed again), which exits 0 and leaves
/// ours' file.
///
/// Mutant: let the keyless driver take theirs' value or schema changes into
/// ours' file, or exit 0 with ours' file, when theirs changed anything the
/// result does not carry.
#[test]
fn row_pq_t_keyless_uncarried() {
    check("PQ-T-keyless:uncarried", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let s = split(&w)?;
        theirs_saved(&w, &s, "theirs-value", |m| {
            driver::add(m, "THEIRS", "theirs-value", None)
        })?;
        theirs_saved(&w, &s, "theirs-schema", |m| {
            driver::describe(m, "DB", "a new description of DB")
        })?;
        keyless_control(&w, &s)?;

        p.reached();
        for (what, name) in [
            ("a side that adds a value", "theirs-value"),
            ("a side that changes a schema description", "theirs-schema"),
        ] {
            let merged = w.merge_keyless("alice", name);
            keyless_exits_1(p, what, &merged, &s);
            w.reset_to("alice", &s.ours)?;
        }
        Ok(())
    });
}

// ── Size ──

/// SPEC.md line 1306, **Size**: "A save ... whose 4.0 file is larger than 8
/// MiB [is] refused, and the vault file is unchanged", and line 1254: "the
/// vault would be N MiB, larger than the 8 MiB that murk reads from git
/// history. Nothing was written". alice stores two values of 2.5 MiB (a
/// file of about 6.7 MiB: under the limit, the control), and a third.
/// The decisive step is the third save: refused, says the message, the vault
/// file and the trust files are as they were.
///
/// Mutant: skip the size check before a save writes its 4.0 file.
#[test]
fn row_pq_t_size_save() {
    check("PQ-T-size:save", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        let big = "A".repeat(5 * MIB / 2);
        for name in ["BIG1", "BIG2"] {
            driver::add(alice, name, &big, None).need(&format!("alice stores {name}"))?;
        }
        let before = Snap::of(alice);
        p.require(
            before.vault.len() > 5 * MIB && before.vault.len() < vault4::BLOB_LIMIT,
            format!(
                "the file of {} bytes is large and under the limit",
                before.vault.len()
            ),
        )?;
        p.reached();
        let ran = driver::add(alice, "BIG3", &big, None);
        refuses(
            p,
            "a save that makes the file larger than 8 MiB",
            &ran,
            &before,
            alice,
        );
        says(p, "the save", &ran, SIZE_SAYS);
        p.target(
            oracles::p12_size(&alice.vault(), "the save").is_empty(),
            "no 4.0 file over 8 MiB is on disk",
        );
        Ok(())
    });
}

/// SPEC.md line 1306, **Size**: "a keyed merge ... whose 4.0 file is larger
/// than 8 MiB [is] refused, and the vault file is unchanged". alice's main
/// and a branch each add a value of 2 MiB to a vault that holds one of 2.5
/// MiB: each side is under the limit (about 6 MiB), their clean merge
/// (case (a) of SPEC.md line 1234: both sides add values, no membership
/// change) would be about 8.7 MiB. The decisive step is the keyed merge: it
/// is refused, says the message, and ours' file is as it was.
///
/// Mutant: skip the size check before a keyed merge writes its 4.0 file.
#[test]
fn row_pq_t_size_merge() {
    check("PQ-T-size:merge", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::add(alice, "BASE", &"A".repeat(5 * MIB / 2), None)
            .need("alice stores the base value")?;
        commit_all(&w, "alice", "BASE")?;
        let anc_len = alice.vault().len();
        w.branch("alice", "theirs")?;
        driver::add(alice, "THEIRS", &"B".repeat(2 * MIB), None)
            .need("alice adds a value on theirs")?;
        commit_all(&w, "alice", "THEIRS")?;
        let theirs_len = alice.vault().len();
        w.checkout("alice", "main")?;
        driver::add(alice, "OURS", &"C".repeat(2 * MIB), None)
            .need("alice adds a value on ours")?;
        commit_all(&w, "alice", "OURS")?;
        let ours = alice.vault();
        p.require(
            ours.len() < vault4::BLOB_LIMIT
                && theirs_len < vault4::BLOB_LIMIT
                && ours.len() + theirs_len - anc_len > vault4::BLOB_LIMIT,
            format!(
                "each side is under the limit ({} and {theirs_len}) and their merge ({}) is not",
                ours.len(),
                ours.len() + theirs_len - anc_len
            ),
        )?;

        p.reached();
        let merged = w.merge("alice", "theirs");
        p.note(format!("the keyed merge: {}", merged.git.summary()));
        p.target(
            merged.conflicted,
            "the keyed merge whose file would be over 8 MiB is refused",
        );
        says(p, "the keyed merge", &merged.git, SIZE_SAYS);
        p.target(merged.file == ours, "ours' vault file is as it was");
        p.target(
            oracles::p12_size(&merged.file, "the keyed merge").is_empty(),
            "no 4.0 file over 8 MiB is on disk",
        );
        Ok(())
    });
}

/// SPEC.md line 1306, **Size**: "a conflicted merge whose 4.0 file is larger
/// than 8 MiB [is] refused, and the vault file is unchanged", and line 1254:
/// "A conflicted file over the limit is not written". The vault holds `K`
/// and a value of 2.5 MiB. ours sets `K` and adds a value of 2 MiB; theirs
/// sets `K` differently and adds another of 2 MiB. Each side is under the
/// limit. The keyed merge conflicts on `K`, and the conflicted file (ours,
/// with every value under ours' epoch that the conflict lets through) would
/// be about 8.7 MiB. The decisive step is the merge: it is not clean, and
/// ours' file is as it was.
///
/// Mutant: skip the size check before the driver writes a conflicted 4.0
/// file.
#[test]
fn row_pq_t_size_conflict() {
    check("PQ-T-size:conflict", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::add(alice, "K", "v0", None).need("alice stores K")?;
        driver::add(alice, "BASE", &"A".repeat(5 * MIB / 2), None)
            .need("alice stores the base value")?;
        commit_all(&w, "alice", "K and BASE")?;
        let anc_len = alice.vault().len();
        w.branch("alice", "theirs")?;
        driver::add(alice, "K", "v2", None).need("alice sets K on theirs")?;
        driver::add(alice, "THEIRS", &"B".repeat(2 * MIB), None)
            .need("alice adds a value on theirs")?;
        commit_all(&w, "alice", "theirs")?;
        let theirs_len = alice.vault().len();
        w.checkout("alice", "main")?;
        driver::add(alice, "K", "v1", None).need("alice sets K on ours")?;
        driver::add(alice, "OURS", &"C".repeat(2 * MIB), None)
            .need("alice adds a value on ours")?;
        commit_all(&w, "alice", "ours")?;
        let ours = alice.vault();
        p.require(
            ours.len() < vault4::BLOB_LIMIT
                && theirs_len < vault4::BLOB_LIMIT
                && ours.len() + theirs_len - anc_len > vault4::BLOB_LIMIT,
            format!(
                "each side is under the limit ({} and {theirs_len}) and the file with both is not",
                ours.len()
            ),
        )?;

        p.reached();
        let merged = w.merge("alice", "theirs");
        p.note(format!("the keyed merge: {}", merged.git.summary()));
        p.target(
            merged.conflicted,
            "the merge conflicts on K and is not clean",
        );
        p.target(
            merged.file == ours,
            "ours' vault file is as it was: the conflicted file is not written",
        );
        p.target(
            oracles::p12_size(&merged.file, "the conflicted merge").is_empty(),
            "no 4.0 file over 8 MiB is on disk",
        );
        Ok(())
    });
}

/// SPEC.md line 1306, **Size**: "a merge without a key ... whose 4.0 file is
/// larger than 8 MiB [is] refused, and the vault file is unchanged", and
/// line 1254: "This covers every write of a 4.0 file by this release: a save,
/// a keyed merge, a merge without a key, and a conflicted file that the 4.0
/// driver writes. A conflicted file over the limit is not written, and the
/// driver says the merge must be done again with a key." Ours is a file of
/// about 8.7 MiB, written by alice's own code (a member's code is not held to
/// murk's limit; a repo can hold it). Two sides meet it, each from the
/// ancestor: one whose signed view equals ours' (ours signed again), where a
/// keyless merge would exit 0 and write ours as it is, and one that
/// changes a schema description, where it would write a conflicted file.
/// The decisive step is each keyless merge: refused, ours' file as it was,
/// and the first says the message of line 1254 and the second that the merge
/// must be done again with a key.
///
/// Mutant: skip the size check before the keyless driver writes ours'
/// file or a conflicted file.
#[test]
fn row_pq_t_size_keyless() {
    check("PQ-T-size:keyless", |p| {
        let w = team_with_value(&["alice", "bob"])?;
        let alice = w.key("alice");
        let anc = w.head("alice")?;
        let anc_vault = w.vault("alice")?;
        let big = with_big_value(&anc_vault, &alice, "ZZ_BIG", 13 * MIB / 2)?;
        let big = resigned(big, &alice, anc_vault.generation() + 1);
        let mut same = big.clone();
        same.sign(&alice);
        p.require(
            big.bytes().len() > vault4::BLOB_LIMIT && big.signature_verifies() && same.fork_fp() == big.fork_fp(),
            "ours is a signed 4.0 file over 8 MiB, and its second signature has the same signed view",
        )?;
        w.branch("alice", "ours")?;
        w.put("alice", &big.bytes())?;
        commit_all(&w, "alice", "ours, over the limit")?;
        let ours = big.bytes();
        let s = Split {
            anc,
            anc_vault,
            ours: w.head("alice")?,
            ours_bytes: ours.clone(),
        };
        theirs_with(&w, &s, "theirs-same", &same.bytes())?;
        theirs_saved(&w, &s, "theirs-schema", |m| {
            driver::describe(m, "DB", "a new description of DB")
        })?;

        p.reached();
        for (what, name, hint) in [
            (
                "a side whose signed view equals ours'",
                "theirs-same",
                SIZE_SAYS,
            ),
            (
                "a side that changes a schema description",
                "theirs-schema",
                "with a key",
            ),
        ] {
            let merged = w.merge_keyless("alice", name);
            p.note(format!(
                "the keyless merge of {what}: {}",
                merged.git.summary()
            ));
            p.target(
                merged.conflicted,
                format!("a keyless merge of {what} is refused: its file would be over 8 MiB"),
            );
            p.target(
                merged.file == ours,
                format!("after the merge of {what}, ours' vault file is as it was"),
            );
            says(
                p,
                &format!("the keyless merge of {what}"),
                &merged.git,
                hint,
            );
            w.reset_to("alice", &s.ours)?;
        }
        Ok(())
    });
}

// ── Self-checks of this file's forgeries ──
//
// These need no 4.0 murk and run in every build.

/// A 4.0 file of the shape `stanza_forgeries` expects, built test-side.
fn built() -> Result<(Vault4, Cast), String> {
    let cast = Cast {
        alice: Member::new("alice"),
        bob: Member::new("bob"),
        carol: Member::new("carol"),
        dave: Member::new("dave"),
        grant: Member::new("grant-ci"),
    };
    let v = forge::Build::new(&[cast.alice.clone(), cast.bob.clone(), cast.carol.clone()])
        .group("prod", &[cast.alice.clone(), cast.bob.clone()])
        .shared("DB", "db-shared")
        .grouped("prod", "STRIPE", "sk-prod")
        .private(&cast.bob, "MINE", "bob-only")
        .grant("ci", &cast.grant, &["DB"], &cast.alice)
        .file(&cast.alice);
    Ok((v, cast))
}

/// Each forged age file breaks the stanza rule with a header that still
/// parses, the file around it is signed, the original at its place passes
/// the rule, and alice opens every forged wrap.
#[test]
fn stanza_forgeries_break_the_rule_and_nothing_else() -> Result<(), String> {
    let (base, cast) = built()?;
    let meta = base.meta(&cast.alice).ok_or("alice reads the meta")?;
    assert!(
        oracles::p11_stanzas(&base, &meta).is_empty(),
        "the base file follows the rule"
    );
    let forgeries = stanza_forgeries(&base, &cast)?;
    assert_eq!(forgeries.len(), 10);
    for (i, f) in forgeries.iter().enumerate() {
        assert!(
            vault4::stanzas(&f.blob).is_some(),
            "{}: the header parses",
            f.what
        );
        assert!(
            vault4::stanzas_ok(&f.blob, f.count).is_err(),
            "{}: breaks the rule",
            f.what
        );
        let original = blob_at(&base, &f.place)?;
        assert!(
            vault4::stanzas_ok(&original, f.count).is_ok(),
            "{}: the original follows the rule",
            f.what
        );
        let v = forged_file(&base, f, &cast.alice, base.generation() + 1 + i as u64)?;
        assert!(v.signature_verifies(), "{}: the file is signed", f.what);
        if matches!(f.place, Place::Wrap(_)) {
            assert!(
                vault4::unwrap(&cast.alice.identity(), &f.blob).is_some(),
                "{}: alice opens it",
                f.what
            );
        }
    }
    let tags = |what: &str| -> Option<Vec<String>> {
        let f = forgeries.iter().find(|f| f.what.contains(what))?;
        vault4::stanzas(&f.blob)
    };
    let has = |what: &str, tag: &str| tags(what).is_some_and(|t| t.iter().any(|x| x == tag));
    assert!(has(
        "shared wrap with a mlkem768p256tagv2",
        "mlkem768p256tagv2"
    ));
    assert!(has("rewritten to mlkem768p256tag", "mlkem768p256tag"));
    assert!(has("rewritten to mlkem768p256tagv2", "mlkem768p256tagv2"));
    assert!(has("X25519", "X25519"));
    Ok(())
}

/// The three kinds of key the rows hand to age and to `circle authorize` are
/// what they say they are.
#[test]
fn foreign_recipients_parse_as_the_kinds_they_stand_for() {
    use std::str::FromStr;
    assert!(age::plugin::Recipient::from_str(&plugin_recipient()).is_ok());
    assert!(tagpq_recipient().is_ok());
    #[allow(deprecated)]
    {
        assert!(age::x25519::Recipient::from_str(FOREIGN_PK).is_ok());
        assert!(age::ssh::Recipient::from_str(SSH_ED25519_PK).is_ok());
        assert!(age::ssh::Recipient::from_str(SSH_RSA_PK).is_ok());
    }
    assert!(
        age::pq::Recipient::from_str(&Member::new("dave").recipient_str()).is_ok(),
        "the bare key is a post-quantum recipient"
    );
}

/// A bundle with a flipped bit or another signer's signature fails, and one
/// that pairs carol with bob's key is signed correctly under bob's key.
#[test]
fn bundle_forgeries_fail_or_pair_as_claimed() -> Result<(), String> {
    let (carol, bob) = (Member::new("carol"), Member::new("bob"));
    let genuine = carol.bundle();
    assert!(bundle_verifies(&genuine, keys::CTX_BUNDLE));
    assert!(!bundle_verifies(
        &flipped_signature(&genuine)?,
        keys::CTX_BUNDLE
    ));
    let paired = keys::bundle(&carol.recipient_str(), &bob.signing_key());
    assert!(bundle_verifies(&paired, keys::CTX_BUNDLE));
    let (r, vk, _) = keys::parse_bundle(&paired).ok_or("the bundle parses")?;
    assert_eq!((r, vk), (carol.recipient_str(), bob.verifying_key()));
    Ok(())
}

/// Each keyless forgery differs from the ancestor in one covered field and
/// the generation and signature, and is signed; the made-again wrap opens
/// for alice and the made-again record for the grant.
#[test]
fn keyless_forgeries_change_one_field() -> Result<(), String> {
    let (anc, cast) = built()?;
    let want = |field: &str| -> BTreeSet<String> {
        ["generation", field, "sig"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    };
    let bindings = plant_binding(&anc, &cast.alice, &cast.bob);
    assert_eq!(changed_fields(&anc, &bindings), want("bindings"));
    let envelopes = rewrap_shared(&anc, &cast.alice, &[&cast.alice, &cast.bob, &cast.carol])?;
    assert_eq!(changed_fields(&anc, &envelopes), want("envelopes"));
    assert!(envelopes.audience_key(&Aud::Shared, &cast.alice).is_some());
    let agents = reseal_record(&anc, &cast.alice, &cast.grant)?;
    assert_eq!(changed_fields(&anc, &agents), want("agents"));
    let place = Place::Direct(cast.grant.recipient_fp(), Slot::GrantRecord);
    assert!(
        agents
            .open_as(&place, &blob_at(&agents, &place)?, &cast.grant)
            .is_some()
    );
    for v in [&bindings, &envelopes, &agents] {
        assert!(v.signature_verifies());
    }
    Ok(())
}

/// The oversize file is a signed 4.0 file over the limit whose value opens
/// and sorts after every other secret, so it keeps murk's key order.
#[test]
fn oversize_forgery_is_over_the_limit_and_opens() -> Result<(), String> {
    let (base, cast) = built()?;
    assert!(base.bytes().len() < vault4::BLOB_LIMIT);
    let big = with_big_value(&base, &cast.alice, "ZZ_BIG", 13 * MIB / 2)?;
    assert!(big.bytes().len() > vault4::BLOB_LIMIT);
    assert!(big.signature_verifies());
    assert!(!oracles::p12_size(&big.bytes(), "a write").is_empty());
    let place = Place::Sealed(Aud::Shared, Slot::Secret("ZZ_BIG".into()));
    let opened = big
        .open_as(&place, &blob_at(&big, &place)?, &cast.alice)
        .ok_or("alice opens it")?;
    assert_eq!(opened.len(), 13 * MIB / 2);
    let names: Vec<String> = big
        .json
        .get("secrets")
        .map(|s| s.entries().iter().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default();
    assert_eq!(
        names.last().map(String::as_str),
        Some("ZZ_BIG"),
        "the secret comes last: {names:?}"
    );
    assert_eq!(names.len(), base.secret_names().len() + 1);
    Ok(())
}

/// The 3.x fixture is a murk 3.x vault at the given id, counter and name,
/// with its MAC and signature in order (`reseal` checks them).
#[test]
fn legacy_fixture_is_a_3x_vault_at_the_given_id() -> Result<(), String> {
    let id = "0123456789abcdef0123456789abcdef";
    let bytes = forge::legacy_vault_with_id(id, 5000, ".murk")?;
    let v: murk_cli::types::Vault = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    assert!(v.version.starts_with("3."));
    assert_eq!(
        (v.vault_id.as_str(), v.generation, v.vault_name.as_str()),
        (id, 5000, ".murk")
    );
    assert!(v.sig.is_some());
    Ok(())
}
