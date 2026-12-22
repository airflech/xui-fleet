//! Small helpers shared by the modules.
use anyhow::{Context, Result};
use serde_json::Value;
use std::{fs, io::Write, path::Path};

/// Where an operation reports its progress, line by line.
pub type Log = std::sync::Arc<dyn Fn(String) + Send + Sync>;

pub fn no_log() -> Log {
    std::sync::Arc::new(|_| {})
}

/// `" ".join(text.split())`: one space between words, none around.
pub fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn len(text: &str) -> usize {
    text.chars().count()
}

/// The first `n` characters.
pub fn cut(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

/// Seconds since the epoch.
pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

pub fn now_i() -> i64 {
    now() as i64
}

/// Local time in `strftime` form.
pub fn local(ts: f64, fmt: &str) -> String {
    jiff::Timestamp::from_second(ts as i64).map_or_else(
        |_| String::new(),
        |t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime(fmt)
                .to_string()
        },
    )
}

pub fn today() -> jiff::civil::Date {
    jiff::ZonedDateTime::now().date()
}

/// Write a file only its owner can read (secrets), replacing the old one in one step.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)
            .with_context(|| format!("не удалось создать папку {}", dir.display()))?;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".part");
    let tmp = path.with_file_name(name);
    let _ = fs::remove_file(&tmp);
    let mut opt = fs::OpenOptions::new();
    opt.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opt.mode(0o600);
    }
    let mut fh = opt
        .open(&tmp)
        .with_context(|| format!("не удалось записать {}", path.display()))?;
    fh.write_all(data)?;
    fh.sync_all()?;
    drop(fh);
    fs::rename(&tmp, path).with_context(|| format!("не удалось записать {}", path.display()))
}

pub fn chmod(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// `shlex.quote`.
pub fn sh(s: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !s.is_empty() && s.chars().all(safe) {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

pub fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Lenient, as Python's `b64decode`: line breaks inside are fine.
pub fn unb64(text: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let clean: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "+/=".contains(*c))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(clean)
        .context("данные повреждены (base64)")
}

pub fn random_hex(bytes: usize) -> String {
    hex::encode(random_bytes(bytes))
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    (0..n).map(|_| rand::random::<u8>()).collect()
}

/// Python's idea of an "empty" value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// Reading loosely shaped JSON the way the panel sends it: a missing key, `null` and an empty value are the same.
pub trait Loose {
    /// Text of a field; "" when missing. Numbers become text.
    fn s(&self, key: &str) -> String;
    /// Whole number; 0 when missing. Numeric text is accepted.
    fn i(&self, key: &str) -> i64;
    fn f(&self, key: &str) -> f64;
    /// Truthiness of a field.
    fn b(&self, key: &str) -> bool;
    fn arr(&self, key: &str) -> &[Value];
    /// Text items of a list.
    fn strs(&self, key: &str) -> Vec<String>;
    fn has(&self, key: &str) -> bool;
}

pub fn to_i(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Value::String(s) => s.trim().parse().unwrap_or(0),
        Value::Bool(b) => i64::from(*b),
        _ => 0,
    }
}

pub fn to_s(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

impl Loose for Value {
    fn s(&self, key: &str) -> String {
        to_s(&self[key])
    }
    fn i(&self, key: &str) -> i64 {
        to_i(&self[key])
    }
    fn f(&self, key: &str) -> f64 {
        match &self[key] {
            Value::Number(n) => n.as_f64().unwrap_or(0.0),
            Value::String(s) => s.trim().parse().unwrap_or(0.0),
            _ => 0.0,
        }
    }
    fn b(&self, key: &str) -> bool {
        truthy(&self[key])
    }
    fn arr(&self, key: &str) -> &[Value] {
        self[key].as_array().map_or(&[], Vec::as_slice)
    }
    fn strs(&self, key: &str) -> Vec<String> {
        self.arr(key)
            .iter()
            .filter(|v| !v.is_null())
            .map(to_s)
            .collect()
    }
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
}

/// Median as `statistics.median`.
pub fn median(values: &[f64]) -> Option<f64> {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => None,
        n if n % 2 == 1 => Some(v[n / 2]),
        n => Some(f64::midpoint(v[n / 2 - 1], v[n / 2])),
    }
}

/// Python's `round(x)`: halves go to the even number.
pub fn round_i(x: f64) -> i64 {
    x.round_ties_even() as i64
}

/// Put values into a template: `@name@` → value.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    values.iter().fold(template.to_owned(), |text, (k, v)| {
        text.replace(&format!("@{k}@"), v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(sh("a-b.c/d"), "a-b.c/d");
        assert_eq!(sh("it's"), "'it'\"'\"'s'");
        assert_eq!(sh(""), "''");
    }
}
