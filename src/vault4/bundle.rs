// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Key bundles (SPEC.md, Authorizing a member): one line, `murk-bundle-pq1 `
//! and the padded base64 of the length-prefixed recipient string, the
//! 1,312-byte verifying key and the ML-DSA-44 self-signature over them under
//! the bundle context.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::BUNDLE_PREFIX;
use super::format::SIG_LEN;
use crate::pq::{Fingerprint, PqVerifyingKey, SignatureContext};

/// A bundle whose self-signature verified.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub recipient: age::pq::Recipient,
    /// The 1,312 bytes of the verifying key.
    pub verifying_key: Vec<u8>,
}

impl Bundle {
    pub fn recipient_fp(&self) -> Fingerprint {
        crate::pq::recipient_fingerprint(&self.recipient)
    }

    pub fn signer_fp(&self) -> Fingerprint {
        crate::pq::signer_fingerprint(&self.verifying_key)
    }
}

/// What a bundle's self-signature covers: the domain tag, a zero byte, the
/// length-prefixed recipient string and the verifying key.
pub fn signed_message(recipient: &str, verifying_key: &[u8]) -> Vec<u8> {
    let mut msg = SignatureContext::BUNDLE.as_str().as_bytes().to_vec();
    msg.push(0);
    msg.extend_from_slice(&(recipient.len() as u64).to_be_bytes());
    msg.extend_from_slice(recipient.as_bytes());
    msg.extend_from_slice(verifying_key);
    msg
}

/// Whether `text` looks like a bundle line at all (its prefix), so that any
/// other key is refused by kind instead.
pub fn is_bundle(text: &str) -> bool {
    text.starts_with(BUNDLE_PREFIX)
}

/// Read a bundle line: the prefix, canonical padded base64 with no
/// whitespace, at most one final LF or CR LF, a body of exactly the length
/// its parts give, a post-quantum recipient in age's own spelling, and a
/// self-signature that verifies under the bundle context.
pub fn parse(text: &str) -> Result<Bundle, String> {
    let bad = |why: &str| format!("this key bundle is not valid: {why}");
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let b64 = line
        .strip_prefix(BUNDLE_PREFIX)
        .ok_or_else(|| bad("it does not start with `murk-bundle-pq1 `"))?;
    if b64.is_empty() || b64.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad("it holds whitespace or nothing after its prefix"));
    }
    let body = STANDARD
        .decode(b64)
        .map_err(|_| bad("its body is not standard padded base64"))?;
    if STANDARD.encode(&body) != b64 {
        return Err(bad("its body is not canonical base64"));
    }
    let len = body
        .get(..8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| bad("its body is too short"))?;
    let key_at = 8usize
        .checked_add(len)
        .ok_or_else(|| bad("its length is out of range"))?;
    let sig_at = key_at
        .checked_add(PqVerifyingKey::LEN)
        .ok_or_else(|| bad("its length is out of range"))?;
    if body.len() != sig_at.saturating_add(SIG_LEN) {
        return Err(bad("its body has the wrong length"));
    }
    let recipient_text =
        std::str::from_utf8(&body[8..key_at]).map_err(|_| bad("its recipient is not UTF-8"))?;
    let recipient = recipient_text
        .parse::<age::pq::Recipient>()
        .ok()
        .filter(|r| r.to_string() == recipient_text)
        .ok_or_else(|| bad("its recipient is not a post-quantum age key"))?;
    let verifying_key = body[key_at..sig_at].to_vec();
    let vk = PqVerifyingKey::from_bytes(&verifying_key)
        .ok_or_else(|| bad("its verifying key does not decode"))?;
    let msg = signed_message(recipient_text, &verifying_key);
    if !vk.verify(SignatureContext::BUNDLE, &msg, &body[sig_at..]) {
        return Err(
            "this key bundle's self-signature does not verify: it was changed, or not made by `murk init --pq`"
                .into(),
        );
    }
    Ok(Bundle {
        recipient,
        verifying_key,
    })
}

/// Read a bundle from `--bundle FILE`, or from stdin for `-`. The input is
/// bounded: a bundle line is under 8 KiB. From stdin only the first line is
/// read: whatever follows it on the pipe is never taken as an answer, and is
/// not part of the bundle.
pub fn read(source: &str) -> Result<Bundle, String> {
    use std::io::{BufRead, Read};
    const LIMIT: u64 = 16 * 1024;
    let mut text = String::new();
    let read = if source == "-" {
        std::io::stdin().lock().take(LIMIT).read_line(&mut text)
    } else {
        std::fs::File::open(source).and_then(|f| f.take(LIMIT).read_to_string(&mut text))
    };
    read.map_err(|e| format!("cannot read the key bundle from {source}: {e}"))?;
    parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::MemberSeed;
    use crate::vault4::Member;

    fn member(n: u8) -> Member {
        Member::new(MemberSeed::from_bytes([n; 32]))
    }

    #[test]
    fn a_bundle_reads_back_with_one_final_newline_only() {
        let m = member(5);
        let line = m.bundle().unwrap();
        for text in [line.clone(), format!("{line}\n"), format!("{line}\r\n")] {
            let b = parse(&text).unwrap();
            assert_eq!(b.recipient_fp(), m.recipient_fp());
            assert_eq!(b.signer_fp(), m.signer_fp());
        }
        for text in [
            format!("{line} "),
            format!("{line}\n\n"),
            format!(" {line}"),
            line.replacen("pq1 ", "pq1  ", 1),
        ] {
            assert!(parse(&text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_changed_bundle_fails_its_self_signature() {
        let line = member(6).bundle().unwrap();
        let mut body = STANDARD.decode(&line[BUNDLE_PREFIX.len()..]).unwrap();
        let last = body.len() - 1;
        body[last] ^= 1;
        let changed = format!("{BUNDLE_PREFIX}{}", STANDARD.encode(&body));
        assert!(parse(&changed).unwrap_err().contains("does not verify"));
    }
}
