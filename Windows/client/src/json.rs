//! Strict JSON for controller messages. Duplicate names and trailing data are
//! refused, and nesting is bounded.
use std::fmt::Write;

#[derive(Clone, Debug, PartialEq, Default)]
pub enum Json {
    #[default]
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

static NULL: Json = Json::Null;

impl Json {
    pub fn parse(text: &str) -> Option<Json> {
        let mut p = Parser { s: text.as_bytes(), text, at: 0 };
        let value = p.value(0)?;
        p.space();
        (p.at == p.s.len()).then_some(value)
    }
    /// Missing names read as null.
    pub fn get(&self, name: &str) -> &Json {
        match self {
            Json::Object(v) => v.iter().find(|(k, _)| k == name).map_or(&NULL, |(_, v)| v),
            _ => &NULL,
        }
    }
    pub fn has(&self, name: &str) -> bool {
        matches!(self, Json::Object(v) if v.iter().any(|(k, _)| k == name))
    }
    pub fn is_null(&self) -> bool {
        *self == Json::Null
    }
    pub fn text(&self) -> Option<&str> {
        match self {
            Json::Text(v) => Some(v),
            _ => None,
        }
    }
    /// Text of a member, or "" when it is absent or has another type.
    pub fn str(&self, name: &str) -> &str {
        self.get(name).text().unwrap_or("")
    }
    pub fn bool(&self) -> Option<bool> {
        match self {
            Json::Bool(v) => Some(*v),
            _ => None,
        }
    }
    pub fn yes(&self, name: &str) -> bool {
        self.get(name).bool() == Some(true)
    }
    /// Whole numbers only.
    pub fn int(&self) -> Option<i64> {
        match self {
            Json::Number(v) if v.fract() == 0.0 && v.abs() <= 9_007_199_254_740_991.0 => {
                Some(*v as i64)
            }
            _ => None,
        }
    }
    pub fn list(&self) -> Option<&[Json]> {
        match self {
            Json::List(v) => Some(v),
            _ => None,
        }
    }
    pub fn items(&self, name: &str) -> &[Json] {
        self.get(name).list().unwrap_or(&[])
    }
    pub fn set(&mut self, name: &str, value: impl Into<Json>) {
        if let Json::Object(v) = self {
            let value = value.into();
            match v.iter_mut().find(|(k, _)| k == name) {
                Some((_, old)) => *old = value,
                None => v.push((name.into(), value)),
            }
        }
    }
    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            Json::Number(v) => {
                let _ = write!(out, "{v}");
            }
            Json::Text(v) => quote(v, out),
            Json::List(v) => {
                out.push('[');
                for (i, item) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Object(v) => {
                out.push('{');
                for (i, (name, item)) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    quote(name, out);
                    out.push(':');
                    item.write(out);
                }
                out.push('}');
            }
        }
    }
}
impl std::fmt::Display for Json {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let mut out = String::new();
        self.write(&mut out);
        f.write_str(&out)
    }
}
impl From<&str> for Json {
    fn from(v: &str) -> Json {
        Json::Text(v.into())
    }
}
impl From<String> for Json {
    fn from(v: String) -> Json {
        Json::Text(v)
    }
}
impl From<bool> for Json {
    fn from(v: bool) -> Json {
        Json::Bool(v)
    }
}
impl From<i64> for Json {
    fn from(v: i64) -> Json {
        Json::Number(v as f64)
    }
}
impl From<Vec<Json>> for Json {
    fn from(v: Vec<Json>) -> Json {
        Json::List(v)
    }
}
/// `object([("a", "b".into())])`
pub fn object<const N: usize>(fields: [(&str, Json); N]) -> Json {
    Json::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn quote(v: &str, out: &mut String) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 32 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    s: &'a [u8],
    text: &'a str,
    at: usize,
}
impl Parser<'_> {
    fn space(&mut self) {
        while matches!(self.s.get(self.at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }
    fn eat(&mut self, c: u8) -> bool {
        self.space();
        let hit = self.s.get(self.at) == Some(&c);
        self.at += usize::from(hit);
        hit
    }
    fn word(&mut self, word: &str, value: Json) -> Option<Json> {
        self.s[self.at..].starts_with(word.as_bytes()).then(|| {
            self.at += word.len();
            value
        })
    }
    fn value(&mut self, depth: u32) -> Option<Json> {
        if depth > 32 {
            return None;
        }
        self.space();
        match self.s.get(self.at)? {
            b'n' => self.word("null", Json::Null),
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'"' => self.string().map(Json::Text),
            b'[' => {
                self.at += 1;
                let mut out = Vec::new();
                if self.eat(b']') {
                    return Some(Json::List(out));
                }
                loop {
                    out.push(self.value(depth + 1)?);
                    if self.eat(b']') {
                        return Some(Json::List(out));
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                }
            }
            b'{' => {
                self.at += 1;
                let mut out: Vec<(String, Json)> = Vec::new();
                if self.eat(b'}') {
                    return Some(Json::Object(out));
                }
                loop {
                    self.space();
                    let name = self.string()?;
                    if !self.eat(b':') || out.iter().any(|(k, _)| *k == name) {
                        return None;
                    }
                    let value = self.value(depth + 1)?;
                    out.push((name, value));
                    if self.eat(b'}') {
                        return Some(Json::Object(out));
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                }
            }
            _ => self.number(),
        }
    }
    fn digits(&mut self) -> Option<()> {
        let from = self.at;
        while self.s.get(self.at).is_some_and(u8::is_ascii_digit) {
            self.at += 1;
        }
        (self.at > from).then_some(())
    }
    fn number(&mut self) -> Option<Json> {
        let from = self.at;
        if self.s.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        if self.s.get(self.at) == Some(&b'0') {
            self.at += 1;
        } else {
            self.digits()?;
        }
        if self.s.get(self.at) == Some(&b'.') {
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.s.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.s.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits()?;
        }
        let value: f64 = self.text[from..self.at].parse().ok()?;
        value.is_finite().then_some(Json::Number(value))
    }
    fn unit(&mut self) -> Option<u32> {
        let v = self.s.get(self.at..self.at + 4)?;
        if !v.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        self.at += 4;
        u32::from_str_radix(std::str::from_utf8(v).ok()?, 16).ok()
    }
    fn string(&mut self) -> Option<String> {
        if self.s.get(self.at) != Some(&b'"') {
            return None;
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let from = self.at;
            while !matches!(self.s.get(self.at)?, b'"' | b'\\' | 0..=31) {
                self.at += 1;
            }
            out.push_str(&self.text[from..self.at]);
            let c = self.s[self.at];
            self.at += 1;
            if c == b'"' {
                return Some(out);
            }
            if c != b'\\' {
                return None;
            }
            let c = *self.s.get(self.at)?;
            self.at += 1;
            out.push(match c {
                b'"' | b'\\' | b'/' => c as char,
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let mut v = self.unit()?;
                    if (0xd800..0xdc00).contains(&v) {
                        if self.s.get(self.at..self.at + 2)? != b"\\u" {
                            return None;
                        }
                        self.at += 2;
                        let low = self.unit()?;
                        if !(0xdc00..0xe000).contains(&low) {
                            return None;
                        }
                        v = 0x10000 + ((v - 0xd800) << 10) + (low - 0xdc00);
                    }
                    char::from_u32(v)?
                }
                _ => return None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn values_round_trip() {
        let text = r#"{"a":[1,-2.5,true,null,"x\"\\\n中😀"],"b":{},"c":[]}"#;
        let v = Json::parse(text).unwrap();
        assert_eq!(Json::parse(&v.to_string()).unwrap(), v);
        assert_eq!(v.items("a")[0].int(), Some(1));
        assert_eq!(v.items("a")[1].int(), None);
        assert_eq!(v.items("a")[4].text(), Some("x\"\\\n中😀"));
        assert!(v.get("z").is_null() && !v.has("z") && v.has("b"));
        assert_eq!(Json::parse(r#""\ud83d\ude00""#).unwrap().text(), Some("😀"));
        assert_eq!(object([("n", 5.into())]).to_string(), r#"{"n":5}"#);
    }
    #[test]
    fn malformed_text_is_refused() {
        for bad in [
            "", "{", "[1,]", "{\"a\":1,}", "01", "1.", "+1", "nul", "[1] 2", "\"\u{1}\"",
            r#""\ud800""#, r#""\u12g4""#, r#"{"a":1,"a":2}"#, "'a'", "1e999",
        ] {
            assert!(Json::parse(bad).is_none(), "{bad}");
        }
        assert!(Json::parse(&"[".repeat(40_000)).is_none());
    }
}
