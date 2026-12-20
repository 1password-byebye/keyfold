//! Strict, zero-unsafe, panic-free JSON parser & encoder supporting integers, floats,
//! booleans, strings (including UTF-16 surrogate pairs), arrays, and objects.

use std::collections::BTreeMap;

/// How deep a value may nest. Whatever searches a parsed value can rely on it.
pub(crate) const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

pub(crate) fn is_empty_json_value(v: &JsonValue) -> bool {
    match v {
        JsonValue::Null => true,
        JsonValue::String(s) => s.is_empty(),
        JsonValue::Array(arr) => arr.is_empty(),
        JsonValue::Object(map) => map.is_empty(),
        _ => false,
    }
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Float(f) if f.is_finite() => Some(*f as i64),
            _ => None,
        }
    }

    pub fn as_string_lossy(&self) -> Option<String> {
        match self {
            Self::Float(f) if f.is_finite() => Some(f.to_string()),
            _ => self.exact_scalar_string(),
        }
    }

    /// Values that can be stored as text without inventing a rounded
    /// credential. Float also represents integers outside the i64 range.
    pub(crate) fn exact_scalar_string(&self) -> Option<String> {
        match self {
            Self::String(s) => Some(s.clone()),
            Self::Int(n) => Some(n.to_string()),
            Self::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key)?.as_i64()
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_into(&mut out);
        out
    }

    fn write_into(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                use std::fmt::Write as _;
                let _ = write!(out, "{n}");
            }
            Self::Float(f) => {
                use std::fmt::Write as _;
                if f.is_finite() {
                    let _ = write!(out, "{f}");
                } else {
                    out.push_str("null");
                }
            }
            Self::String(s) => write_escaped_str(s, out),
            Self::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_into(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_into(out);
                }
                out.push('}');
            }
        }
    }
}

pub fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r#"\\"#),
            '\n' => out.push_str(r#"\n"#),
            '\r' => out.push_str(r#"\r"#),
            '\t' => out.push_str(r#"\t"#),
            '\u{08}' => out.push_str(r#"\b"#),
            '\u{0C}' => out.push_str(r#"\f"#),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn obj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

pub fn jstr(s: impl Into<String>) -> JsonValue {
    JsonValue::String(s.into())
}

/// Why a document was refused by [`parse_json_checked`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonParseError {
    Syntax,
    /// An object repeats a member name. RFC 8259 leaves the result undefined, and keeping only
    /// one of the values would silently drop the other (for example one of two `credentials`
    /// arrays), so the document is refused instead of being imported in part.
    DuplicateMember,
}

/// Parses `input`, refusing documents with a repeated object member name.
pub fn parse_json(input: &str) -> Option<JsonValue> {
    parse_json_checked(input).ok()
}

/// Same as [`parse_json`], reporting why the document was refused.
pub fn parse_json_checked(input: &str) -> Result<JsonValue, JsonParseError> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut parser = Parser {
        src: clean,
        bytes: clean.as_bytes(),
        pos: 0,
        depth: 0,
        duplicate_member: false,
    };
    let parsed = parser.parse_value();
    if parser.duplicate_member {
        return Err(JsonParseError::DuplicateMember);
    }
    let val = parsed.ok_or(JsonParseError::Syntax)?;
    parser.skip_ws();
    if parser.pos == parser.bytes.len() {
        Ok(val)
    } else {
        Err(JsonParseError::Syntax)
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    duplicate_member: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Option<JsonValue> {
        self.skip_ws();
        let b = self.peek()?;
        match b {
            b'n' => self.expect_lit(b"null").map(|()| JsonValue::Null),
            b't' => self.expect_lit(b"true").map(|()| JsonValue::Bool(true)),
            b'f' => self.expect_lit(b"false").map(|()| JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(lit.len())?;
        let slice = self.bytes.get(self.pos..end)?;
        if slice == lit {
            self.pos = end;
            Some(())
        } else {
            None
        }
    }

    fn parse_number(&mut self) -> Option<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        let mut is_float = false;
        match self.peek()? {
            b'0' => {
                self.bump();
                // RFC 8259 §6 forbids leading zeros (`00`, `01`, `-01`, `00.5`, `01e2`, `F1191`).
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return None;
                }
            }
            b'1'..=b'9' => {
                self.bump();
                while let Some(b) = self.peek() {
                    if b.is_ascii_digit() {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.bump();
            let mut frac_digits = false;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    frac_digits = true;
                    self.bump();
                } else {
                    break;
                }
            }
            if !frac_digits {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            let mut exp_digits = false;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    exp_digits = true;
                    self.bump();
                } else {
                    break;
                }
            }
            if !exp_digits {
                return None;
            }
        }
        let raw = self.src.get(start..self.pos)?;
        if !is_float
            && let Ok(n) = raw.parse::<i64>()
        {
            return Some(JsonValue::Int(n));
        }
        let f = raw.parse::<f64>().ok()?;
        if f.is_finite() {
            Some(JsonValue::Float(f))
        } else {
            None
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(4)?;
        let hex = self.src.get(self.pos..end)?;
        // RFC 8259 §7 requires exactly four ASCII hex digits; reject `+`/`-` accepted by `from_str_radix` (`F1196`).
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let val = u16::from_str_radix(hex, 16).ok()?;
        self.pos = end;
        Some(val)
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bump() != Some(b'"') {
            return None;
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes.get(self.pos).copied()?;
            if b == b'"' {
                self.pos = self.pos.saturating_add(1);
                return Some(out);
            }
            if b == b'\\' {
                self.pos = self.pos.saturating_add(1);
                let esc = self.bump()?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by \uXXXX low surrogate
                            if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                return None;
                            }
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10)
                                    | (u32::from(low) - 0xDC00));
                            out.push(char::from_u32(cp)?);
                        } else {
                            out.push(char::from_u32(u32::from(code))?);
                        }
                    }
                    _ => return None,
                }
            } else if b < 0x20 {
                return None;
            } else {
                let tail = self.src.get(self.pos..)?;
                let ch = tail.chars().next()?;
                out.push(ch);
                self.pos = self.pos.saturating_add(ch.len_utf8());
            }
        }
        None
    }

    fn parse_array(&mut self) -> Option<JsonValue> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth = self.depth.saturating_add(1);
        self.bump(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            self.depth = self.depth.saturating_sub(1);
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bump()? {
                b',' => continue,
                b']' => {
                    self.depth = self.depth.saturating_sub(1);
                    return Some(JsonValue::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<JsonValue> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth = self.depth.saturating_add(1);
        self.bump(); // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            self.depth = self.depth.saturating_sub(1);
            return Some(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return None;
            }
            let val = self.parse_value()?;
            if map.insert(key, val).is_some() {
                self.duplicate_member = true;
                return None;
            }
            self.skip_ws();
            match self.bump()? {
                b',' => continue,
                b'}' => {
                    self.depth = self.depth.saturating_sub(1);
                    return Some(JsonValue::Object(map));
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_member_names_are_refused() {
        for doc in [
            r#"{"a":1,"a":2}"#,
            r#"{"items":[{"credentials":[1],"credentials":[2]}]}"#,
            r#"{"a":{"b":null,"b":null}}"#,
            "{\"a\":1,\"\\u0061\":2}",
        ] {
            assert_eq!(parse_json_checked(doc), Err(JsonParseError::DuplicateMember), "{doc}");
            assert!(parse_json(doc).is_none(), "{doc}");
        }
        assert!(parse_json(r#"{"a":1,"A":2,"b":{"a":3}}"#).is_some());
        assert_eq!(parse_json_checked("{"), Err(JsonParseError::Syntax));
    }
}
