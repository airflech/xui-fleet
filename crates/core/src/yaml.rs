//! YAML exactly as `PyYAML` reads and writes it (YAML 1.1 rules): `fleet.yaml` is shared through sync with
//! computers that still run the Python version, so `no`, `on` or `2026-01-01` must mean the same to both.
use anyhow::{anyhow, bail, Result};
use regex::Regex;
use serde_json::{Map, Number, Value};
use std::{collections::HashMap, fmt::Write as _, sync::LazyLock};
use yaml_rust2::{
    parser::{Event, MarkedEventReceiver, Parser},
    scanner::{Marker, TScalarStyle},
};

static INT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$").unwrap()
});
static FLOAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$").unwrap()
});
static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$").unwrap()
});

fn int_of(text: &str) -> Option<i64> {
    let clean = text.replace('_', "");
    let (sign, body) = match clean.as_bytes().first()? {
        b'-' => (-1, &clean[1..]),
        b'+' => (1, &clean[1..]),
        _ => (1, clean.as_str()),
    };
    let n = if body == "0" {
        0
    } else if let Some(b) = body.strip_prefix("0b") {
        i64::from_str_radix(b, 2).ok()?
    } else if let Some(h) = body.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()?
    } else if body.starts_with('0') {
        i64::from_str_radix(body, 8).ok()?
    } else if body.contains(':') {
        body.split(':')
            .try_fold(0_i64, |acc, p| Some(acc * 60 + p.parse::<i64>().ok()?))?
    } else {
        body.parse().ok()?
    };
    Some(sign * n)
}

/// The value of a plain (unquoted) scalar.
fn resolve(text: &str) -> Value {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            return Value::Bool(true)
        }
        "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            return Value::Bool(false)
        }
        _ => {}
    }
    if INT.is_match(text) {
        if let Some(n) = int_of(text) {
            return Value::from(n);
        }
    }
    if FLOAT.is_match(text) {
        if let Some(n) = text
            .replace('_', "")
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
        {
            return Value::Number(n);
        }
    }
    Value::String(text.to_owned())
}

enum Frame {
    Seq(Vec<Value>, usize),
    Map(Vec<(Value, Value)>, Option<Value>, usize),
}

#[derive(Default)]
struct Builder {
    stack: Vec<Frame>,
    anchors: HashMap<usize, Value>,
    docs: Vec<Value>,
}

impl Builder {
    fn push(&mut self, v: Value, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, v.clone());
        }
        match self.stack.last_mut() {
            None => self.docs.push(v),
            Some(Frame::Seq(items, _)) => items.push(v),
            Some(Frame::Map(items, key, _)) => match key.take() {
                None => *key = Some(v),
                Some(k) => items.push((k, v)),
            },
        }
    }
}

fn key_text(k: &Value) -> String {
    match k {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn build_map(items: Vec<(Value, Value)>) -> Value {
    let mut out = Map::new();
    let mut own = Map::new();
    for (k, v) in items {
        if k == "<<" {
            let sources = match v {
                Value::Array(list) => list.into_iter().rev().collect(),
                one => vec![one],
            };
            for s in sources {
                if let Value::Object(m) = s {
                    out.extend(m);
                }
            }
        } else {
            own.insert(key_text(&k), v);
        }
    }
    out.extend(own);
    Value::Object(out)
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, _mark: Marker) {
        match ev {
            Event::Scalar(text, style, anchor, tag) => {
                let v = match &tag {
                    Some(t) if t.suffix == "str" => Value::String(text),
                    _ if style == TScalarStyle::Plain => resolve(&text),
                    _ => Value::String(text),
                };
                self.push(v, anchor);
            }
            Event::SequenceStart(anchor, _) => self.stack.push(Frame::Seq(vec![], anchor)),
            Event::MappingStart(anchor, _) => self.stack.push(Frame::Map(vec![], None, anchor)),
            Event::SequenceEnd | Event::MappingEnd => match self.stack.pop() {
                Some(Frame::Seq(items, a)) => self.push(Value::Array(items), a),
                Some(Frame::Map(items, _, a)) => self.push(build_map(items), a),
                None => {}
            },
            Event::Alias(id) => {
                let v = self.anchors.get(&id).cloned().unwrap_or(Value::Null);
                self.push(v, 0);
            }
            _ => {}
        }
    }
}

/// `yaml.safe_load`: an empty document is `Null`.
pub fn parse(text: &str) -> Result<Value> {
    let mut b = Builder::default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Parser::new_from_str(text)
        .load(&mut b, true)
        .map_err(|e| anyhow!("файл настроек не читается (YAML): {e}"))?;
    if b.docs.len() > 1 {
        bail!("файл настроек не читается (YAML): в файле несколько документов");
    }
    Ok(b.docs.pop().unwrap_or(Value::Null))
}

fn plain_ok(s: &str) -> bool {
    let first = s.chars().next();
    let bad_start = |c: char| "-?:,[]{}#&*!|>'\"%@`=".contains(c);
    !(s.is_empty()
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
        || s.ends_with(':')
        || s.contains(": ")
        || s.contains(" #")
        || first.is_some_and(bad_start)
        || s.starts_with("---")
        || s.starts_with("...")
        || s == "<<"
        || s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{85}' | '\u{a0}' | '\u{2028}' | '\u{2029}' | '\u{feff}'
                )
        })
        || TIMESTAMP.is_match(s)
        || !matches!(resolve(s), Value::String(_)))
}

fn scalar(s: &str) -> String {
    if plain_ok(s) {
        return s.to_owned();
    }
    let special = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{85}' | '\u{a0}' | '\u{2028}' | '\u{2029}' | '\u{feff}'
            )
    };
    if !s.chars().any(special) {
        return format!("'{}'", s.replace('\'', "''"));
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if special(c) => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn float(n: f64) -> String {
    // PyYAML needs a dot before an exponent, or it reads the number back as text.
    let r = crate::pyjson::float_repr(n);
    match r.split_once('e') {
        Some((m, e)) if !m.contains('.') => format!("{m}.0e{e}"),
        _ => r,
    }
}

fn atom(v: &Value) -> Option<String> {
    Some(match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) if n.is_f64() => float(n.as_f64().unwrap_or(0.0)),
        Value::Number(n) => n.to_string(),
        Value::String(s) => scalar(s),
        Value::Array(a) if a.is_empty() => "[]".into(),
        Value::Object(m) if m.is_empty() => "{}".into(),
        _ => return None,
    })
}

fn emit(v: &Value, indent: usize, in_seq: bool, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(m) => {
            for (i, (k, val)) in m.iter().enumerate() {
                if i > 0 || !in_seq {
                    out.push_str(&pad);
                }
                out.push_str(&scalar(k));
                out.push(':');
                if let Some(a) = atom(val) {
                    let _ = writeln!(out, " {a}");
                } else {
                    out.push('\n');
                    emit(
                        val,
                        if val.is_array() { indent } else { indent + 2 },
                        false,
                        out,
                    );
                }
            }
        }
        Value::Array(list) => {
            for (i, item) in list.iter().enumerate() {
                if i > 0 || !in_seq {
                    out.push_str(&pad);
                }
                out.push_str("- ");
                if let Some(a) = atom(item) {
                    let _ = writeln!(out, "{a}");
                } else {
                    emit(item, indent + 2, true, out);
                }
            }
        }
        _ => {}
    }
}

/// `yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)`; long lines are not folded.
pub fn dump(v: &Value) -> String {
    if let Some(a) = atom(v) {
        return format!("{a}\n");
    }
    let mut out = String::new();
    emit(v, 0, false, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn yaml_1_1_scalars() {
        let v = parse("a: no\nb: 'no'\nc: 010\nd: 1_000\ne: 2026-01-02\nf: 1e5\ng: 1.5\nh: ~\ni: on\nj: 1:30\nk: 0x1F").unwrap();
        assert_eq!(
            v,
            json!({"a": false, "b": "no", "c": 8, "d": 1000, "e": "2026-01-02", "f": "1e5", "g": 1.5, "h": null, "i": true, "j": 90, "k": 31})
        );
    }

    #[test]
    fn anchors_and_merge() {
        let v = parse("x: &b {a: 1, c: 2}\ny:\n  <<: *b\n  c: 3\n").unwrap();
        assert_eq!(v["y"], json!({"a": 1, "c": 3}));
    }

    #[test]
    fn dump_reads_back() {
        let doc = json!({"flag": "NO", "no": "off", "date": "2026-01-01", "n": "22", "s": "a: b", "h": "x #y", "e": "",
            "sp": " x ", "emoji": "🇩🇪 Германия", "nl": "a\nb\t\"q\" \\", "list": [1, 2.0, "x", [], {}, [1, [2]], {"a": [{"b": 1}], "c": null}],
            "q": "it's", "u": "domain:steam.com", "ipv6": "::1", "time": "12:30", "d": "-", "star": "*x", "big": 1e20, "eq": "=", "m": "<<"});
        assert_eq!(parse(&dump(&doc)).unwrap(), doc, "{}", dump(&doc));
    }
}
