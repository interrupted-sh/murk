// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lowercase hex: the text of vault ids, digests, MAC strings and the names
//! of the pin and trust files.

use std::fmt::Write;

/// `bytes` as lowercase hex, two characters per byte.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("writing to a String cannot fail");
    }
    s
}

/// Exactly `2 * N` lowercase hex characters as `N` bytes. Upper case, a sign,
/// whitespace, any other character and any other length are refused.
pub(crate) fn decode_fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.as_bytes();
    if text.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (o, [hi, lo]) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        *o = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_accepts_only_lowercase_hex_of_the_exact_width() {
        let id = "0123456789abcdef0123456789abcdef";
        let bytes = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(decode_fixed::<16>(id), Some(bytes));
        assert_eq!(encode(&bytes), id);
        let refused = [
            "",
            &id[..31],
            &id[..30],
            "0123456789ABCDEF0123456789abcdef",
            "+123456789abcdef0123456789abcdef",
            " 123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcde\n",
            "0123456789abcdef0123456789abcdé",
            "0123456789abcdef0123456789abcdef00",
        ];
        for text in refused {
            assert_eq!(decode_fixed::<16>(text), None, "{text:?}");
        }
        assert_eq!(decode_fixed::<32>(id), None);
    }
}
