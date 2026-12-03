use std::fmt;

#[derive(Clone, Debug)]
pub enum Atom {
    Byte(u8),
    Any,
}

#[derive(Clone, Debug)]
pub struct Pattern {
    pub id: String,
    pub atoms: Vec<Atom>,
    pub nocase: bool,
}

#[derive(Clone, Debug)]
pub enum Condition {
    Any,
    All,
    AtLeast(usize),
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    pub desc: String,
    pub severity: String,
    pub patterns: Vec<Pattern>,
    pub condition: Condition,
}

#[derive(Debug)]
pub struct ParseError {
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

fn err<T>(line: usize, msg: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError { line, msg: msg.into() })
}

fn parse_hex(line: usize, body: &str) -> Result<Vec<Atom>, ParseError> {
    let mut atoms = Vec::new();
    for tok in body.split_whitespace() {
        if tok == "??" {
            atoms.push(Atom::Any);
        } else if let Some(range) = tok.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            let n: usize = range.parse().or_else(|_| err(line, format!("bad jump {tok}")))?;
            atoms.extend(std::iter::repeat(Atom::Any).take(n));
        } else if tok.len() == 2 {
            atoms.push(Atom::Byte(u8::from_str_radix(tok, 16).or_else(|_| err(line, format!("bad hex byte {tok}")))?));
        } else {
            return err(line, format!("bad hex token {tok}"));
        }
    }
    if !atoms.iter().any(|a| matches!(a, Atom::Byte(_))) {
        return err(line, "hex pattern needs at least one concrete byte");
    }
    Ok(atoms)
}

fn unescape(line: usize, s: &str) -> Result<Vec<u8>, ParseError> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'0' => out.push(0),
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'x' if i + 3 < b.len() => {
                    let h = std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or("zz");
                    out.push(u8::from_str_radix(h, 16).or_else(|_| err(line, format!("bad escape \\x{h}")))?);
                    i += 2;
                }
                c => return err(line, format!("unknown escape \\{}", c as char)),
            }
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn meta_value<'a>(rest: &'a str, key: &str) -> Option<&'a str> {
    let start = rest.find(&format!("{key} ="))? + key.len() + 2;
    let rest = rest[start..].trim_start();
    let rest = rest.strip_prefix('"')?;
    Some(&rest[..rest.find('"')?])
}

pub fn parse(src: &str) -> Result<Vec<Rule>, ParseError> {
    let mut rules = Vec::new();
    let mut cur: Option<Rule> = None;
    for (n, raw) in src.lines().enumerate() {
        let line = n + 1;
        let l = raw.trim();
        if l.is_empty() || l.starts_with("//") {
            continue;
        }
        if let Some(rest) = l.strip_prefix("rule ") {
            if cur.is_some() {
                return err(line, "missing `}` before new rule");
            }
            let name = rest.trim_end_matches('{').trim();
            if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                return err(line, format!("bad rule name `{name}`"));
            }
            cur = Some(Rule {
                name: name.to_string(),
                desc: String::new(),
                severity: "info".into(),
                patterns: Vec::new(),
                condition: Condition::Any,
            });
            continue;
        }
        let Some(rule) = cur.as_mut() else {
            return err(line, "statement outside of a rule");
        };
        if l == "}" {
            if rule.patterns.is_empty() {
                return err(line, format!("rule {} has no strings", rule.name));
            }
            if let Condition::AtLeast(k) = rule.condition {
                if k > rule.patterns.len() {
                    return err(line, format!("rule {} asks for {k} of {} strings", rule.name, rule.patterns.len()));
                }
            }
            rules.push(cur.take().unwrap());
        } else if let Some(rest) = l.strip_prefix("meta:") {
            rule.desc = meta_value(rest, "desc").unwrap_or("").to_string();
            rule.severity = meta_value(rest, "severity").unwrap_or("info").to_string();
        } else if l == "strings:" {
        } else if let Some(rest) = l.strip_prefix("condition:") {
            rule.condition = match rest.trim() {
                "any" | "any of them" => Condition::Any,
                "all" | "all of them" => Condition::All,
                other => {
                    let k = other.split_whitespace().next().and_then(|k| k.parse().ok());
                    match k {
                        Some(k) if other.ends_with("of them") => Condition::AtLeast(k),
                        _ => return err(line, format!("bad condition `{other}`")),
                    }
                }
            };
        } else if l.starts_with('$') {
            let (id, body) = l.split_once('=').map(|(a, b)| (a.trim(), b.trim())).ok_or(ParseError { line, msg: "expected `$id = ...`".into() })?;
            let pattern = if let Some(hex) = body.strip_prefix('{').and_then(|b| b.strip_suffix('}')) {
                Pattern { id: id.into(), atoms: parse_hex(line, hex)?, nocase: false }
            } else if let Some(text) = body.strip_prefix('"') {
                let end = text.rfind('"').ok_or(ParseError { line, msg: "unterminated string".into() })?;
                let nocase = text[end + 1..].trim() == "nocase";
                let bytes = unescape(line, &text[..end])?;
                if bytes.is_empty() {
                    return err(line, "empty string pattern");
                }
                let atoms = bytes.iter().map(|&b| Atom::Byte(if nocase { b.to_ascii_lowercase() } else { b })).collect();
                Pattern { id: id.into(), atoms, nocase }
            } else {
                return err(line, "pattern must be \"text\" or { hex }");
            };
            rule.patterns.push(pattern);
        } else {
            return err(line, format!("unexpected `{l}`"));
        }
    }
    if let Some(r) = cur {
        return err(src.lines().count(), format!("rule {} is not closed", r.name));
    }
    Ok(rules)
}
