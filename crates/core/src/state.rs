//! Local secrets the panels only show once (API tokens) plus SSH host keys.
//!
//! Everything else is read back from the master panel on every run, so losing this file is recoverable:
//! tokens are simply re-minted over SSH.
use crate::{pyjson, util};
use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// Shared between threads; copies refer to the same data.
#[derive(Clone)]
pub struct State {
    pub path: PathBuf,
    data: Arc<Mutex<Value>>,
}

impl State {
    pub fn open(path: &Path) -> Result<Self> {
        let mut data = json!({"servers": {}});
        if path.exists() {
            let text = fs::read_to_string(path)?;
            data = serde_json::from_str(&text)
                .with_context(|| format!("файл {} повреждён", path.display()))?;
            if !data["servers"].is_object() {
                data["servers"] = json!({});
            }
        }
        Ok(Self {
            path: path.to_owned(),
            data: Arc::new(Mutex::new(data)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Value> {
        self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn server(&self, name: &str) -> Value {
        self.lock()["servers"]
            .get(name)
            .cloned()
            .unwrap_or_else(|| json!({}))
    }

    /// Set the given fields (an object) of a server.
    pub fn update(&self, name: &str, fields: Value) -> Result<()> {
        let mut d = self.lock();
        let entry = d["servers"]
            .as_object_mut()
            .map(|m| m.entry(name).or_insert_with(|| Value::Object(Map::new())));
        if let (Some(Value::Object(entry)), Value::Object(fields)) = (entry, fields) {
            entry.extend(fields);
        }
        self.save(&d)
    }

    pub fn forget(&self, name: &str) -> Result<()> {
        let mut d = self.lock();
        if let Some(m) = d["servers"].as_object_mut() {
            m.shift_remove(name);
        }
        self.save(&d)
    }

    pub fn drop_key(&self, name: &str, key: &str) -> Result<()> {
        let mut d = self.lock();
        if let Some(m) = d["servers"].get_mut(name).and_then(Value::as_object_mut) {
            m.shift_remove(key);
        }
        self.save(&d)
    }

    pub fn get(&self, name: &str, key: &str) -> Value {
        self.lock()["servers"][name]
            .get(key)
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// A text field; `None` when it is missing or empty.
    pub fn text(&self, name: &str, key: &str) -> Option<String> {
        self.get(name, key)
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn save(&self, d: &Value) -> Result<()> {
        util::write_private(&self.path, pyjson::pretty(d).as_bytes())
    }
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "State({})", self.path.display()) // never the secrets
    }
}
