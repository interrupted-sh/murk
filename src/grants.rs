// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Short-lived agent grants: ephemeral, narrowly-scoped read credentials.
//!
//! A grant mints an ephemeral age identity, hands it to an agent, and gives it
//! read access to a fixed set of keys — without ever exposing the operator's own
//! key. The agent's pubkey is a vault recipient of exactly two kinds of
//! ciphertext: the scoped copies of its keys, and its own grant record in the
//! vault's `agents` map (see [`crate::agents`]). It is excluded from the shared
//! "everyone" layer and is never a recipient of the meta. Grant metadata
//! (scope, TTL, issuer) lives in the encrypted meta (see
//! [`crate::types::Meta::grants`]), covered by the keyed MAC, and, for the
//! agent's own grant, in its `agents` record, covered by the signature.
//!
//! The TTL is enforced at read time by the murk binary: an expired grant fails
//! closed on every value read (CLI, MCP, bindings — see
//! [`crate::enforce_agent_policy`]). That is a guardrail, not cryptography:
//! age keys cannot self-destruct and old `.murk` versions stay readable in
//! git, so a leaked grant key works against history until `agent revoke` +
//! rotate. `agent ls` flags grants that are past their TTL.

use jiff::SignedDuration;

use crate::error::MurkError;
use crate::time::UtcTime;
use crate::types;

/// Validate a short identifier: 1–64 chars of `[A-Za-z0-9_-]`. Shared by grant
/// and group name validation (`noun` customizes the error text, e.g. "grant"
/// or "group").
pub(crate) fn validate_short_name(name: &str, noun: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!("{noun} name cannot be empty"));
    }
    if name.len() > 64 {
        return Err(format!("{noun} name too long (max 64 characters)"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!(
            "invalid {noun} name \"{}\" — use letters, digits, dashes, underscores",
            crate::validate::show(name)
        ));
    }
    Ok(())
}

/// Validate a grant name: 1–64 chars of `[A-Za-z0-9_-]`.
pub fn validate_grant_name(name: &str) -> Result<(), MurkError> {
    validate_short_name(name, "grant").map_err(MurkError::Grant)
}

/// Longest accepted grant TTL. Grants are meant to be short-lived; this bound
/// also keeps `issued_at + ttl` far inside the representable date range.
const MAX_TTL_DAYS: i64 = 365;

/// Parse a TTL like `90s`, `30m`, `2h`, or `7d` into a duration. A bare
/// number is rejected — the unit must be explicit so `2` is never ambiguous.
/// TTLs longer than [`MAX_TTL_DAYS`] are refused.
pub fn parse_ttl(s: &str) -> Result<SignedDuration, MurkError> {
    let s = s.trim();
    let (num, unit) = s.split_at(
        s.find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| MurkError::Grant(format!("ttl \"{s}\" needs a unit: s, m, h, or d")))?,
    );
    let too_long =
        || MurkError::Grant(format!("ttl \"{s}\" is too long — at most {MAX_TTL_DAYS}d"));
    let n: i64 = num.parse().map_err(|e: std::num::ParseIntError| {
        if matches!(e.kind(), std::num::IntErrorKind::PosOverflow) {
            too_long()
        } else {
            MurkError::Grant(format!("invalid ttl \"{s}\" — use e.g. 30m, 2h, 7d"))
        }
    })?;
    if n <= 0 {
        return Err(MurkError::Grant("ttl must be positive".into()));
    }
    let unit_secs: i64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        other => {
            return Err(MurkError::Grant(format!(
                "unknown ttl unit \"{other}\" — use s, m, h, or d"
            )));
        }
    };
    match n.checked_mul(unit_secs) {
        Some(secs) if secs <= MAX_TTL_DAYS * 86_400 => Ok(SignedDuration::from_secs(secs)),
        _ => Err(too_long()),
    }
}

/// The shortest time limit of the grant records `records` (each its
/// `(issued_at, expires_at)`), as a `--ttl` value [`parse_ttl`] accepts: in
/// the largest unit that keeps it exact, and never longer than any of them
/// (or than [`MAX_TTL_DAYS`]). A record whose times do not parse, or whose
/// limit is not positive, gives none; `None` when no record gives one.
pub(crate) fn ttl_arg(records: &[(&str, &str)]) -> Option<String> {
    let secs = records
        .iter()
        .filter_map(|(issued_at, expires_at)| {
            let issued = UtcTime::parse(issued_at)?;
            let expires = UtcTime::parse(expires_at)?;
            let secs = expires
                .duration_since(issued)
                .as_secs()
                .min(MAX_TTL_DAYS * 86_400);
            (secs > 0).then_some(secs)
        })
        .min()?;
    let (n, unit) = [(86_400, "d"), (3_600, "h"), (60, "m")]
        .into_iter()
        .find(|(size, _)| secs % size == 0)
        .map_or((secs, "s"), |(size, unit)| (secs / size, unit));
    Some(format!("{n}{unit}"))
}

/// Create an agent grant in the working state. The caller mints the ephemeral
/// identity, adds `agent_pubkey` to the vault recipients, and registers its
/// display name *before* calling this. Encrypts a private copy of each scope
/// key's shared value to the agent and records the grant metadata.
///
/// Errors if the name is invalid or already used, the scope is empty, or a scope
/// key has no shared value the operator can read (e.g. an unknown key, or one
/// that is group/scoped-only). Returns the recorded [`types::GrantEntry`].
pub fn create_grant(
    current: &mut types::Murk,
    name: &str,
    agent_pubkey: &str,
    scope: &[String],
    issuer_pubkey: &str,
    issued_at: UtcTime,
    ttl: SignedDuration,
) -> Result<types::GrantEntry, MurkError> {
    validate_grant_name(name)?;
    if current.grants.contains_key(name) {
        // The hint is a whole `agent grant` command, not a bare flag: `agent
        // init` reaches this error too and has no `--renew`, so the user must
        // be able to run the line as printed.
        let only: String = scope
            .iter()
            .flat_map(|k| [" --only ", k.as_str()])
            .collect();
        return Err(MurkError::Grant(format!(
            "grant already exists: {name} — replace it with `murk agent grant --name {name}{only} --renew`"
        )));
    }
    // One key, one grant: a pubkey shared across grants would make read-time
    // expiry ambiguous (which TTL applies?), so refuse before mutating anything.
    if let Some(existing) = current
        .grants
        .iter()
        .find_map(|(n, g)| (g.pubkey == agent_pubkey).then_some(n))
    {
        return Err(MurkError::Grant(format!(
            "agent key is already bound to grant {existing} — mint a fresh identity per grant"
        )));
    }
    if scope.is_empty() {
        return Err(MurkError::Grant(
            "a grant needs at least one key — pass --only KEY".into(),
        ));
    }

    // Sort + de-dup so the scope is deterministic (it's MAC-covered) and a key
    // passed twice doesn't double-encrypt.
    let mut scope_sorted = scope.to_vec();
    scope_sorted.sort();
    scope_sorted.dedup();

    for key in &scope_sorted {
        let value = current.values.get(key).ok_or_else(|| {
            MurkError::Grant(format!(
                "cannot grant {key}: no shared value to grant (unknown key, or it is group/scoped-only)"
            ))
        })?;
        current
            .private
            .entry(key.clone())
            .or_default()
            .insert(agent_pubkey.to_string(), value.clone());
    }

    let entry = types::GrantEntry {
        pubkey: agent_pubkey.to_string(),
        scope: scope_sorted,
        issued_at: issued_at.format(),
        expires_at: issued_at
            .checked_add(ttl)
            .ok_or_else(|| MurkError::Grant("grant expiry is past year 9999".into()))?
            .format(),
        issuer: issuer_pubkey.to_string(),
        anchors: Vec::new(),
    };
    current.grants.insert(name.to_string(), entry.clone());
    Ok(entry)
}

/// Remove a grant by name, returning its metadata so the caller can revoke the
/// agent recipient (which clears its private entries) and rotate the scope.
pub fn remove_grant(current: &mut types::Murk, name: &str) -> Result<types::GrantEntry, MurkError> {
    current
        .grants
        .remove(name)
        .ok_or_else(|| MurkError::Grant(format!("grant not found: {name}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_arg_gives_the_original_limit_in_a_form_parse_ttl_takes() {
        let at = |t: &str| format!("2026-01-01T{t}Z");
        for (expires, want) in [
            ("00:15:00", Some("15m")),
            ("02:00:00", Some("2h")),
            ("00:01:30", Some("90s")),
            ("00:01:01", Some("61s")),
            ("00:00:00", None),
        ] {
            let got = ttl_arg(&[(&at("00:00:00"), &at(expires))]);
            assert_eq!(got.as_deref(), want, "{expires}");
            if let Some(ttl) = got {
                let back = parse_ttl(&ttl).unwrap();
                assert_eq!(
                    back.as_secs(),
                    UtcTime::parse(&at(expires))
                        .unwrap()
                        .duration_since(UtcTime::parse(&at("00:00:00")).unwrap())
                        .as_secs()
                );
            }
        }
        assert_eq!(
            ttl_arg(&[("2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z")]).as_deref(),
            Some("7d")
        );
        // Of several records, the shortest, wherever it comes in the list.
        assert_eq!(
            ttl_arg(&[
                ("2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z"),
                ("2026-01-01T00:00:00Z", "2026-01-01T02:00:00Z"),
                ("2026-01-01T00:00:00Z", "2999-01-01T00:00:00Z"),
            ])
            .as_deref(),
            Some("2h")
        );
        // Never longer than murk accepts, and never longer than the original.
        assert_eq!(
            ttl_arg(&[("2026-01-01T00:00:00Z", "2999-01-01T00:00:00Z")]).as_deref(),
            Some("365d")
        );
        assert_eq!(ttl_arg(&[("2026-01-01T00:00:00Z", "not a time")]), None);
        assert_eq!(ttl_arg(&[("", "2026-01-01T00:00:00Z")]), None);
    }
    use zeroize::Zeroizing;

    fn murk_with(keys: &[(&str, &str)]) -> types::Murk {
        let mut m = types::Murk::default();
        for (k, v) in keys {
            m.values
                .insert((*k).to_string(), Zeroizing::new((*v).to_string()));
        }
        m
    }

    #[test]
    fn parse_ttl_units() {
        assert_eq!(parse_ttl("90s").unwrap(), SignedDuration::from_secs(90));
        assert_eq!(parse_ttl("30m").unwrap(), SignedDuration::from_mins(30));
        assert_eq!(parse_ttl("2h").unwrap(), SignedDuration::from_hours(2));
        assert_eq!(parse_ttl("7d").unwrap(), SignedDuration::from_hours(7 * 24));
    }

    #[test]
    fn parse_ttl_rejects_bad_input() {
        assert!(parse_ttl("2").is_err()); // no unit
        assert!(parse_ttl("0h").is_err()); // not positive
        assert!(parse_ttl("-1h").is_err()); // sign is not a digit
        assert!(parse_ttl("2y").is_err()); // unknown unit
        assert!(parse_ttl("abc").is_err());
    }

    #[test]
    fn parse_ttl_caps_length_at_the_boundary() {
        assert_eq!(
            parse_ttl("365d").unwrap(),
            SignedDuration::from_hours(365 * 24)
        );
        assert_eq!(
            parse_ttl("8760h").unwrap(),
            SignedDuration::from_hours(365 * 24)
        );
        assert!(parse_ttl("366d").is_err());
        assert!(parse_ttl("8761h").is_err());
    }

    #[test]
    fn validate_grant_name_rules() {
        assert!(validate_grant_name("codex-debug").is_ok());
        assert!(validate_grant_name("").is_err());
        assert!(validate_grant_name("has space").is_err());
        // Boundary: 64 chars is the max accepted; 65 is rejected.
        assert!(validate_grant_name(&"x".repeat(64)).is_ok());
        assert!(validate_grant_name(&"x".repeat(65)).is_err());
    }

    #[test]
    fn name_errors_escape_control_characters() {
        // Group names reach this validator from CLI args and from vaults.
        for err in [
            validate_grant_name("\u{1b}[31mx").unwrap_err().to_string(),
            crate::groups::validate_group_name("\u{1b}[31mx")
                .unwrap_err()
                .to_string(),
        ] {
            assert!(err.contains("\\u{1b}[31mx"), "{err:?}");
            assert!(
                !err.chars().any(char::is_control),
                "raw control char in {err:?}"
            );
        }
    }

    #[test]
    fn create_grant_encrypts_scope_and_records_metadata() {
        let mut current = murk_with(&[("STRIPE_KEY", "sk_live_1"), ("OTHER", "v")]);
        // A fractional issue time with an offset records as whole UTC seconds.
        let issued = UtcTime::parse("2026-06-16T01:00:00.999+01:00").unwrap();
        let entry = create_grant(
            &mut current,
            "codex",
            "age1agent",
            &["STRIPE_KEY".into()],
            "age1owner",
            issued,
            SignedDuration::from_hours(2),
        )
        .unwrap();

        assert_eq!(entry.pubkey, "age1agent");
        assert_eq!(entry.scope, vec!["STRIPE_KEY".to_string()]);
        assert_eq!(entry.issued_at, "2026-06-16T00:00:00Z");
        assert_eq!(entry.expires_at, "2026-06-16T02:00:00Z");
        assert_eq!(entry.issuer, "age1owner");

        // A private copy is staged for the agent on the granted key only.
        assert_eq!(
            current.private["STRIPE_KEY"]["age1agent"].as_str(),
            "sk_live_1"
        );
        assert!(!current.private.contains_key("OTHER"));
        assert!(current.grants.contains_key("codex"));
    }

    #[test]
    fn create_grant_rejects_unknown_key() {
        let mut current = murk_with(&[("STRIPE_KEY", "sk")]);
        let issued = UtcTime::now();
        let err = create_grant(
            &mut current,
            "codex",
            "age1agent",
            &["NOPE".into()],
            "age1owner",
            issued,
            SignedDuration::from_hours(1),
        )
        .unwrap_err();
        assert!(err.to_string().contains("NOPE"));
        // Nothing recorded on failure.
        assert!(current.grants.is_empty());
    }

    #[test]
    fn create_grant_rejects_pubkey_already_bound_to_another_grant() {
        let mut current = murk_with(&[("STRIPE_KEY", "sk"), ("DB_URL", "pg")]);
        let issued = UtcTime::now();
        create_grant(
            &mut current,
            "codex",
            "age1agent",
            &["STRIPE_KEY".into()],
            "age1owner",
            issued,
            SignedDuration::from_hours(1),
        )
        .unwrap();

        let err = create_grant(
            &mut current,
            "other-bot",
            "age1agent",
            &["DB_URL".into()],
            "age1owner",
            issued,
            SignedDuration::from_hours(1),
        )
        .unwrap_err();
        assert!(err.to_string().contains("already bound to grant codex"));
        // Refused before mutating: no private copy staged for the second scope.
        assert!(!current.private.contains_key("DB_URL"));
        assert!(!current.grants.contains_key("other-bot"));
    }

    #[test]
    fn create_grant_rejects_duplicate_name() {
        let mut current = murk_with(&[("K", "v")]);
        let issued = UtcTime::now();
        create_grant(
            &mut current,
            "dup",
            "age1a",
            &["K".into()],
            "age1owner",
            issued,
            SignedDuration::from_hours(1),
        )
        .unwrap();
        let err = create_grant(
            &mut current,
            "dup",
            "age1b",
            &["K".into(), "J".into()],
            "age1owner",
            issued,
            SignedDuration::from_hours(1),
        )
        .unwrap_err()
        .to_string();
        // The hint is a command that runs as printed, also from `agent init`.
        assert!(
            err.contains("`murk agent grant --name dup --only K --only J --renew`"),
            "{err}"
        );
    }

    #[test]
    fn remove_grant_returns_metadata() {
        let mut current = murk_with(&[("K", "v")]);
        create_grant(
            &mut current,
            "g",
            "age1a",
            &["K".into()],
            "age1owner",
            UtcTime::now(),
            SignedDuration::from_hours(1),
        )
        .unwrap();
        let removed = remove_grant(&mut current, "g").unwrap();
        assert_eq!(removed.pubkey, "age1a");
        assert!(current.grants.is_empty());
        assert!(remove_grant(&mut current, "g").is_err());
    }
}
