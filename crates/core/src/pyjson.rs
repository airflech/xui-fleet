//! `json.dumps` as Python writes it: fingerprints of synced data are taken over this text, so a computer with the
//! Python version and one with this program must produce the same bytes.
use serde_json::Value;

/// Python's `repr(float)`.
pub fn float_repr(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if n == 0.0 {
        return if n.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let sci = format!("{n:e}");
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..16).contains(&exp) {
        let s = format!("{n}");
        if s.contains('.') {
            s
        } else {
            s + ".0"
        }
    } else {
        format!("{mant}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs())
    }
}

fn string(s: &str, ascii: bool, out: &mut String) {
    use std::fmt::Write as _;
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if ascii && (c as u32) > 0x7e => {
                let mut buf = [0; 2];
                for u in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Style<'a> {
    item: &'a str,
    key: &'a str,
    sort: bool,
    ascii: bool,
}

fn write(v: &Value, st: &Style, out: &mut String) {
    match v {
        Value::Number(n) if n.is_f64() => out.push_str(&float_repr(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => string(s, st.ascii, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(st.item);
                }
                write(x, st, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            if st.sort {
                keys.sort(); // by bytes of UTF-8 = by code points, as Python sorts
            }
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(st.item);
                }
                string(k, st.ascii, out);
                out.push_str(st.key);
                write(&m[k], st, out);
            }
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn dumps(v: &Value, st: &Style) -> String {
    let mut out = String::new();
    write(v, st, &mut out);
    out
}

/// `json.dumps(v)`.
pub fn ascii(v: &Value) -> String {
    dumps(
        v,
        &Style {
            item: ", ",
            key: ": ",
            sort: false,
            ascii: true,
        },
    )
}

/// `json.dumps(v, ensure_ascii=False)`.
pub fn plain(v: &Value) -> String {
    dumps(
        v,
        &Style {
            item: ", ",
            key: ": ",
            sort: false,
            ascii: false,
        },
    )
}

/// `json.dumps(v, sort_keys=True, ensure_ascii=False)`.
pub fn sorted(v: &Value) -> String {
    dumps(
        v,
        &Style {
            item: ", ",
            key: ": ",
            sort: true,
            ascii: false,
        },
    )
}

/// `json.dumps(v, ensure_ascii=False, separators=(",", ":"))`.
pub fn compact(v: &Value) -> String {
    dumps(
        v,
        &Style {
            item: ",",
            key: ":",
            sort: false,
            ascii: false,
        },
    )
}

/// `json.dumps(v, indent=2, ensure_ascii=False)` (the layout is the same as `serde_json`'s).
pub fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_like_python() {
        for (n, s) in [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1.5e-7, "1.5e-07"),
            (0.0001, "0.0001"),
            (123_456_789.125, "123456789.125"),
            (1e15, "1000000000000000.0"),
        ] {
            assert_eq!(float_repr(n), s);
        }
    }
}
