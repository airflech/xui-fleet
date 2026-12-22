//! The page in an ordinary browser, for its tests (tests/test_ui.py) and for working on it. Not a part of the application:
//! there the page talks to the program through the window.
//!
//!     XUI_FLEET_DATA_DIR=/tmp/xf cargo run --example page -- 8791
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::{
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tiny_http::{Header, Request, Response, Server};
use xui_fleet_core::{
    app::{App, Desktop, Install},
    profiles, provision, ssh,
    util::Log,
};

const SHIM: &str = "<script>window.__TAURI__ = { core: { invoke: async (_, { path, body }) => (await fetch(path, body === null ? {} \
    : { method: 'POST', body: JSON.stringify(body) })).json() } };</script>";

struct Browser;

impl Desktop for Browser {
    fn open(&self, target: &str) -> Result<()> {
        println!("открыть: {target}");
        Ok(())
    }
    fn save_as(&self, name: &str) -> Result<Option<PathBuf>> {
        Ok(Some(profiles::app_dir().join(name)))
    }
    fn download(&self, _version: &str, _log: &Log) -> Result<Install> {
        Err(anyhow!("обновляется только само приложение"))
    }
    fn unattended(&self) -> bool {
        false
    }
}

fn answer(app: &Arc<App>, mut r: Request) -> Result<()> {
    let url = r.url().to_owned();
    if url.starts_with("/api/") {
        let mut body = String::new();
        r.as_reader().read_to_string(&mut body)?;
        let body: Option<Value> = (r.method().as_str() == "POST")
            .then(|| serde_json::from_str(&body))
            .transpose()?;
        let v = app
            .answer(&url, body)
            .unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
        return Ok(r.respond(Response::from_string(v.to_string()))?);
    }
    if url == "/sub-page" {
        // what a person sees when they open their link in a browser, for the documentation
        let apps = ["happ".to_owned(), "incy".to_owned()];
        let html = provision::unsupported_page(&apps, "Мой VPN", "https://t.me/my_support");
        return Ok(r.respond(Response::from_string(html))?);
    }
    let name = url
        .trim_start_matches('/')
        .split('?')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("index.html");
    let inside = Path::new(name)
        .components()
        .all(|c| matches!(c, Component::Normal(_)));
    let Some(mut data) = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../ui")
            .join(name),
    )
    .ok()
    .filter(|_| inside) else {
        return Ok(r.respond(Response::empty(404))?);
    };
    if name == "index.html" {
        data = String::from_utf8(data)?
            .replacen("<head>", &format!("<head>{SHIM}"), 1)
            .into_bytes();
    }
    let kind = match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        _ => "application/octet-stream",
    };
    let header = Header::from_bytes("Content-Type", kind).map_err(|()| anyhow!("заголовок"))?;
    Ok(r.respond(Response::from_data(data).with_header(header))?)
}

fn main() -> Result<()> {
    let port: u16 = std::env::args().nth(1).map_or(Ok(8791), |p| p.parse())?;
    let app = App::new(&profiles::base_config(), ssh::real(), Box::new(Browser));
    let server = Arc::new(Server::http(("127.0.0.1", port)).map_err(|e| anyhow!("{e}"))?);
    println!("http://{}/", server.server_addr());
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let (server, app) = (server.clone(), app.clone());
            std::thread::spawn(move || {
                while let Ok(r) = server.recv() {
                    if let Err(e) = answer(&app, r) {
                        eprintln!("{e:#}");
                    }
                }
            })
        })
        .collect();
    workers.into_iter().for_each(|w| w.join().unwrap_or(()));
    Ok(())
}
