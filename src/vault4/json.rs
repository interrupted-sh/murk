// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The strict JSON grammar of a 4.0 vault, its meta and its grant records
//! (SPEC.md, Encodings, Strict reading).
//!
//! `serde_json` keeps the last of two equal keys, ignores unknown fields and
//! accepts every number spelling, so a 4.0 file is read here first: into a
//! tree that keeps the file's key order, refuses two equal keys at any depth
//! (compared after their escapes are decoded), a lone surrogate, a byte-order
//! mark and anything RFC 8259 does not allow. Numbers are kept as their text
//! and judged by the field that holds them ([`Value::uint`]). Every error
//! names the field it is in, escaped for the terminal.

use crate::validate::show;

/// Deepest nesting a 4.0 document has (a grant record inside the meta is at
/// depth 4). A deeper document is refused before it can exhaust the stack.
const MAX_DEPTH: usize = 16;

/// The largest number the grammar accepts: 2^53 − 1.
pub const MAX_UINT: u64 = (1 << 53) - 1;

/// A parsed JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// A number, as written. Only [`Value::uint`] interprets it.
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    /// An object, its members in file order. Keys are unique.
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// The JSON type, for errors.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "a boolean",
            Value::Num(_) => "a number",
            Value::Str(_) => "a string",
            Value::Arr(_) => "an array",
            Value::Obj(_) => "an object",
        }
    }
}

/// Where a value sits, for errors: `sig.v`, `secrets.DB.scoped`.
#[derive(Clone, Debug, Default)]
pub struct Path(Vec<String>);

impl Path {
    pub fn root() -> Self {
        Self(Vec::new())
    }

    #[must_use]
    pub fn at(&self, key: &str) -> Self {
        let mut p = self.0.clone();
        p.push(key.to_string());
        Self(p)
    }

    /// The path, escaped for the terminal, or `the document` at the root.
    pub fn show(&self) -> String {
        if self.0.is_empty() {
            "the document".into()
        } else {
            self.0.iter().map(|k| show(k)).collect::<Vec<_>>().join(".")
        }
    }

    /// `field <path>: <why>`.
    pub fn err(&self, why: impl std::fmt::Display) -> String {
        format!("field {}: {why}", self.show())
    }
}

/// Where the parser is, borrowed from its call stack: the [`Path`] the
/// document is read under, then the key of each object it is in. The parser
/// passes one down for every field and builds the [`Path`] only for an
/// error.
#[derive(Clone, Copy)]
enum At<'p> {
    Base(&'p Path),
    /// The field `key` of the object at the inner `At`.
    Key(&'p At<'p>, &'p str),
}

impl At<'_> {
    fn err(self, why: impl std::fmt::Display) -> String {
        let mut keys = Vec::new();
        let mut at = self;
        let base = loop {
            match at {
                At::Base(path) => break path,
                At::Key(up, key) => {
                    keys.push(key);
                    at = *up;
                }
            }
        };
        let mut path = base.clone();
        path.0.extend(keys.into_iter().rev().map(str::to_string));
        path.err(why)
    }
}

/// Parse `bytes` by the strict grammar.
pub fn parse(bytes: &[u8]) -> Result<Value, String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("the file starts with a byte-order mark".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        format!(
            "not UTF-8 at byte {}: a post-quantum vault is UTF-8 JSON",
            e.valid_up_to()
        )
    })?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        strict: true,
        keep_depth: usize::MAX,
    };
    let v = p.value(&Path::root(), 0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

/// The top-level `version` of a JSON document, read leniently (two equal
/// keys keep the first, a lone surrogate reads as U+FFFD), or `None` when the
/// document is not JSON or has no string `version`. Only for routing a file
/// to the 4.0 reader, which then reads it by the strict grammar.
pub fn peek_version(bytes: &[u8]) -> Option<String> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(bytes).ok()?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        strict: false,
        // Only the top level's `version`: routing builds no other value.
        keep_depth: 1,
    };
    match p.value(&Path::root(), 0).ok()? {
        Value::Obj(fields) => fields.into_iter().find_map(|(k, v)| match v {
            Value::Str(s) if k == "version" => Some(s),
            _ => None,
        }),
        _ => None,
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    /// Refuse duplicate keys and lone surrogates (off only for routing).
    strict: bool,
    /// Values at this depth or deeper, but for the top level's `version`,
    /// are checked but not built (read as empty).
    keep_depth: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.s.get(self.i) {
            self.i += 1;
        }
    }

    fn bad(&self, path: At, what: &str) -> String {
        path.err(format!("{what} at byte {}", self.i))
    }

    fn lit(&mut self, word: &str, v: Value, path: At) -> Result<Value, String> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(self.bad(path, "invalid JSON"))
        }
    }

    /// The document at the cursor, its fields named under `path`.
    fn value(&mut self, path: &Path, depth: usize) -> Result<Value, String> {
        self.node(At::Base(path), depth, depth < self.keep_depth)
    }

    /// The value at the cursor, built only when the caller keeps it (`keep`).
    fn node(&mut self, path: At, depth: usize, keep: bool) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(self.bad(path, "nested too deeply"));
        }
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => self.object(path, depth, keep),
            Some(b'[') => self.array(path, depth, keep),
            Some(b'"') => self.string(path, keep).map(Value::Str),
            Some(b't') => self.lit("true", Value::Bool(true), path),
            Some(b'f') => self.lit("false", Value::Bool(false), path),
            Some(b'n') => self.lit("null", Value::Null, path),
            Some(b'-' | b'0'..=b'9') => self.number(path, keep),
            _ => Err(self.bad(path, "invalid JSON")),
        }
    }

    fn object(&mut self, path: At, depth: usize, keep: bool) -> Result<Value, String> {
        self.i += 1;
        let mut fields: Vec<(String, Value)> = Vec::new();
        // Keys seen so far, for a linear-time duplicate check.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        self.ws();
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Value::Obj(fields));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return Err(self.bad(path, "expected a key"));
            }
            let key = self.string(path, true)?;
            let at = At::Key(&path, &key);
            self.ws();
            if self.s.get(self.i) != Some(&b':') {
                return Err(self.bad(at, "expected ':'"));
            }
            self.i += 1;
            let keep_v = keep && (depth + 1 < self.keep_depth || depth == 0 && key == "version");
            let v = self.node(at, depth + 1, keep_v)?;
            if keep {
                if seen.contains(&key) {
                    if self.strict {
                        return Err(at.err("duplicate key"));
                    }
                } else {
                    seen.insert(key.clone());
                    fields.push((key, v));
                }
            }
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Obj(fields));
                }
                _ => return Err(self.bad(path, "expected ',' or '}'")),
            }
        }
    }

    fn array(&mut self, path: At, depth: usize, keep: bool) -> Result<Value, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Value::Arr(items));
        }
        loop {
            let v = self.node(path, depth + 1, keep && depth + 1 < self.keep_depth)?;
            if keep {
                items.push(v);
            }
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Arr(items));
                }
                _ => return Err(self.bad(path, "expected ',' or ']'")),
            }
        }
    }

    /// RFC 8259 number syntax, kept as text.
    fn number(&mut self, path: At, keep: bool) -> Result<Value, String> {
        let start = self.i;
        let digits = |p: &mut Self| {
            let from = p.i;
            while p.s.get(p.i).is_some_and(u8::is_ascii_digit) {
                p.i += 1;
            }
            p.i > from
        };
        if self.s.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        let int_start = self.i;
        if !digits(self) {
            return Err(self.bad(path, "invalid number"));
        }
        // Routing reads a leading zero as a number, so that the strict
        // reader is the one that refuses it, naming the field.
        if self.strict && self.s[int_start] == b'0' && self.i - int_start > 1 {
            return Err(path.err("a number with a leading zero"));
        }
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            if !digits(self) {
                return Err(self.bad(path, "invalid number"));
            }
        }
        if let Some(b'e' | b'E') = self.s.get(self.i) {
            self.i += 1;
            if let Some(b'+' | b'-') = self.s.get(self.i) {
                self.i += 1;
            }
            if !digits(self) {
                return Err(self.bad(path, "invalid number"));
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).expect("ASCII");
        Ok(Value::Num(if keep { text.into() } else { String::new() }))
    }

    fn hex4(&mut self, path: At) -> Result<u16, String> {
        let h = self
            .s
            .get(self.i..self.i + 4)
            .and_then(|h| std::str::from_utf8(h).ok())
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|h| u16::from_str_radix(h, 16).ok())
            .ok_or_else(|| self.bad(path, "invalid \\u escape"))?;
        self.i += 4;
        Ok(h)
    }

    /// A string, decoded when `keep` and checked (read as empty) otherwise.
    fn string(&mut self, path: At, keep: bool) -> Result<String, String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(&b) = self.s.get(self.i) {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.i += 1;
            }
            if keep {
                out.push_str(std::str::from_utf8(&self.s[start..self.i]).expect("input is UTF-8"));
            }
            match self.s.get(self.i) {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = self
                        .s
                        .get(self.i)
                        .copied()
                        .ok_or_else(|| self.bad(path, "unterminated string"))?;
                    self.i += 1;
                    let c = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape(path)?,
                        _ => return Err(self.bad(path, "invalid escape")),
                    };
                    if keep {
                        out.push(c);
                    }
                }
                Some(_) => return Err(self.bad(path, "a raw control character in a string")),
                None => return Err(self.bad(path, "unterminated string")),
            }
        }
    }

    fn unicode_escape(&mut self, path: At) -> Result<char, String> {
        let hi = self.hex4(path)?;
        if (0xDC00..0xE000).contains(&hi) {
            return self.lone(path);
        }
        if !(0xD800..0xDC00).contains(&hi) {
            return Ok(char::from_u32(u32::from(hi)).expect("not a surrogate"));
        }
        if !self.s[self.i..].starts_with(b"\\u") {
            return self.lone(path);
        }
        let save = self.i;
        self.i += 2;
        let lo = self.hex4(path)?;
        if !(0xDC00..0xE000).contains(&lo) {
            self.i = save;
            return self.lone(path);
        }
        let c = 0x10000 + ((u32::from(hi) - 0xD800) << 10) + (u32::from(lo) - 0xDC00);
        Ok(char::from_u32(c).expect("a surrogate pair is a scalar value"))
    }

    fn lone(&self, path: At) -> Result<char, String> {
        if self.strict {
            Err(path.err("a lone surrogate in a \\u escape"))
        } else {
            Ok('\u{FFFD}')
        }
    }
}

impl Value {
    /// An unsigned decimal integer: no sign, no leading zero, no fraction or
    /// exponent, at most 2^53 − 1.
    pub fn uint(&self, path: &Path) -> Result<u64, String> {
        let Value::Num(text) = self else {
            return Err(path.err(format!("{} where a number belongs", self.kind())));
        };
        let ok = !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text == "0" || !text.starts_with('0'));
        let n = ok.then(|| text.parse::<u64>().ok()).flatten();
        match n {
            Some(n) if n <= MAX_UINT => Ok(n),
            _ => Err(path.err(format!(
                "{} is not an unsigned decimal integer up to 2^53 - 1",
                show(text)
            ))),
        }
    }

    pub fn str(&self, path: &Path) -> Result<&str, String> {
        match self {
            Value::Str(s) => Ok(s),
            other => Err(path.err(format!("{} where a string belongs", other.kind()))),
        }
    }

    pub fn arr(&self, path: &Path) -> Result<&[Value], String> {
        match self {
            Value::Arr(a) => Ok(a),
            other => Err(path.err(format!("{} where an array belongs", other.kind()))),
        }
    }

    /// The members of a map: an object whose keys the caller validates.
    pub fn map(&self, path: &Path) -> Result<&[(String, Value)], String> {
        match self {
            Value::Obj(o) => Ok(o),
            other => Err(path.err(format!("{} where an object belongs", other.kind()))),
        }
    }

    /// The fields of a struct with the fixed field list `allowed`: any other
    /// field is refused, naming it.
    pub fn fields<'v>(&'v self, path: &Path, allowed: &[&str]) -> Result<Fields<'v>, String> {
        let members = self.map(path)?;
        if let Some((k, _)) = members.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
            return Err(path.at(k).err("unknown field"));
        }
        Ok(Fields {
            members,
            path: path.clone(),
        })
    }
}

/// The fields of a struct, checked against its field list.
pub struct Fields<'v> {
    members: &'v [(String, Value)],
    pub path: Path,
}

impl<'v> Fields<'v> {
    pub fn get(&self, name: &str) -> Option<&'v Value> {
        self.members.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    /// A field that must be present.
    pub fn need(&self, name: &str) -> Result<&'v Value, String> {
        self.get(name)
            .ok_or_else(|| self.path.at(name).err("missing"))
    }

    pub fn path(&self, name: &str) -> Path {
        self.path.at(name)
    }

    pub fn string(&self, name: &str) -> Result<String, String> {
        self.need(name)?.str(&self.path(name)).map(str::to_string)
    }

    pub fn opt_string(&self, name: &str) -> Result<Option<String>, String> {
        self.get(name)
            .map(|v| v.str(&self.path(name)).map(str::to_string))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str, field: &str) {
        let err = parse(text.as_bytes()).expect_err(text);
        assert!(err.contains(field), "{text}: {err}");
    }

    /// SPEC.md, Encodings: the byte vectors refused by the grammar itself.
    #[test]
    fn strict_grammar_refuses_the_spec_vectors() {
        refused(r#"{"version":"4.0","version":"4.0"}"#, "version");
        refused(r#"{"secrets":{"DB":{},"D\u0042":{}}}"#, "secrets.DB");
        refused(
            r#"{"schema":{"K":{"description":"\ud800"}}}"#,
            "description",
        );
        refused(r#"{"a":"\udc00"}"#, "field a");
        refused(r#"{"a":"\ud800\u0041"}"#, "field a");
        refused(r#"{"generation":01}"#, "generation");
        refused("\u{feff}{}", "byte-order mark");
        refused("{\"a\":\"x\ny\"}", "control character");
        refused(r#"{"a":1} x"#, "trailing");
        refused(r#"{"a":1,}"#, "expected a key");
        refused(&"[".repeat(40), "nested too deeply");
    }

    /// Routing reads the version past a number with a leading zero, so the
    /// file reaches the strict reader, which refuses it naming the field.
    #[test]
    fn routing_reads_past_a_leading_zero_the_strict_reader_refuses() {
        let text = br#"{"version":"4.0","generation":01}"#;
        assert_eq!(peek_version(text).as_deref(), Some("4.0"));
        let err = parse(text).unwrap_err();
        assert!(
            err.contains("generation") && err.contains("leading zero"),
            "{err}"
        );
    }

    #[test]
    fn numbers_are_judged_by_the_field() {
        let p = Path::root().at("generation");
        for bad in ["1e3", "-1", "1.0", "9007199254740992"] {
            let v = parse(bad.as_bytes()).unwrap();
            assert!(v.uint(&p).unwrap_err().contains("generation"), "{bad}");
        }
        assert_eq!(parse(b"9007199254740991").unwrap().uint(&p), Ok(MAX_UINT));
        assert_eq!(parse(b"0").unwrap().uint(&p), Ok(0));
        let s = parse(br#""12""#).unwrap();
        assert!(s.uint(&p).unwrap_err().contains("a string where a number"));
    }

    #[test]
    fn strings_decode_escapes_and_pairs() {
        let v = parse(br#""a\u00e9\ud83d\ude00\/\t""#).unwrap();
        assert_eq!(v, Value::Str("a\u{e9}\u{1F600}/\t".into()));
        // Keys are compared as decoded code points, without normalization.
        assert!(parse("{\"\u{e9}\":1,\"e\u{301}\":2}".as_bytes()).is_ok());
    }

    #[test]
    fn unknown_fields_are_named() {
        let v = parse(br#"{"signer":"s","v":3,"sig":"x","x":1}"#).unwrap();
        let err = v
            .fields(&Path::root().at("sig"), &["signer", "v", "sig"])
            .err()
            .unwrap();
        assert_eq!(err, "field sig.x: unknown field");
    }

    #[test]
    fn peek_reads_a_version_the_strict_reader_refuses() {
        assert_eq!(
            peek_version(br#"{"version":"4.0","version":"4.1"}"#).as_deref(),
            Some("4.0")
        );
        assert_eq!(
            peek_version(br#"{"version":"4.0","d":"\ud800"}"#).as_deref(),
            Some("4.0")
        );
        assert_eq!(peek_version(b"not json"), None);
    }
}
