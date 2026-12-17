// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What `murk trust` shows when it judges a move (SPEC.md, Moving a 3.x vault
//! to 4.0, M12 and M14, and "Which 3.x records judge a move", A place with
//! no anchor).
//!
//! - [`pin_choices`] lists the 3.x pins of the vault id, one per place, so a
//!   person at a place with no anchor chooses which of them judges the move.
//!   Nothing in the list comes from the candidate vault.
//! - [`statement_lines`] lists the handover statements of a switch for
//!   information, on a machine with no records of the vault.

use crate::handover;
use crate::pins::TrustPin;
use crate::recipients::truncate_pubkey;
use crate::validate::show;
use crate::vault4::format::Vault4;

/// One 3.x pin of the vault id on this machine: a place's record of it.
#[derive(Clone, Debug)]
pub struct PinChoice {
    /// The pin file in the pin directory: 3.x pins store no path.
    pub file: String,
    /// The pin's counter.
    pub counter: u64,
    /// Each legacy recipient the pin holds a verifying key for, canonical.
    pub signers: Vec<String>,
    /// Each branch the pin holds a mark for, with the mark.
    pub branches: Vec<(String, u64)>,
}

impl PinChoice {
    fn of(file: &str, pin: &TrustPin) -> Self {
        Self {
            file: file.to_string(),
            counter: pin.generation,
            signers: pin.signers.keys().cloned().collect(),
            branches: pin.branches.iter().map(|(b, n)| (b.clone(), *n)).collect(),
        }
    }

    /// The lines the list shows for this pin, after its number `n`.
    pub fn lines(&self, n: usize) -> Vec<String> {
        let signers: Vec<String> = self.signers.iter().map(|k| truncate_pubkey(k)).collect();
        let marks: Vec<String> = self
            .branches
            .iter()
            .map(|(b, m)| format!("{} at {m}", show(b)))
            .collect();
        vec![
            format!("{n}. pin {}", self.file),
            format!("   counter  {}", self.counter),
            format!(
                "   signers  {}",
                if signers.is_empty() {
                    "none".to_string()
                } else {
                    signers.join(", ")
                }
            ),
            format!(
                "   branches {}",
                if marks.is_empty() {
                    "no mark".to_string()
                } else {
                    marks.join(", ")
                }
            ),
        ]
    }
}

/// The 3.x pins of vault `id`, in file order, for the choice of an anchor
/// (SPEC.md, A place with no anchor): the files `files` name, read with
/// their sidecars. A pin that does not read is an error for the id.
pub fn pin_choices(id: &str, files: &[String]) -> Result<Vec<PinChoice>, String> {
    let pins = handover::read_pins_of(id)?;
    Ok(files
        .iter()
        .filter_map(|file| {
            pins.iter()
                .find(|(name, _)| name == file)
                .map(|(name, pin)| PinChoice::of(name, pin))
        })
        .collect())
}

/// The statements of `file`'s `migrated`, one block each, for information:
/// the legacy key, the new full pair and whether both signatures verify.
/// A machine with no records of the vault judges it as any 4.0 vault, and
/// shows these only to say what the move handed over (SPEC.md, M12).
pub fn statement_lines(file: &Vault4) -> Vec<String> {
    let Some(migrated) = &file.body.migrated else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for stored in &migrated.handovers {
        let parsed = base64_statement(&stored.statement);
        let Some(st) = parsed else {
            out.push("a statement that does not read".to_string());
            continue;
        };
        let checked = handover::verify(stored, &st.old_recipient, &file.body.vault_id);
        let (recipient, signer, verdict) = match &checked {
            Ok(h) => (
                h.new_fp.to_string(),
                h.signer_fp.to_string(),
                "both signatures verify".to_string(),
            ),
            Err(why) => (
                st.new_recipient.clone(),
                String::new(),
                format!("does not verify: {}", show(why)),
            ),
        };
        out.push(format!(
            "from {}\n      to recipient {recipient}\n      signer {signer}\n      {verdict}",
            show(&st.old_recipient)
        ));
    }
    out
}

fn base64_statement(text: &str) -> Option<handover::Statement> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()?;
    handover::Statement::parse(&bytes).ok()
}
