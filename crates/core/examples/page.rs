//! The page in an ordinary browser, for its tests (tests/test_ui.py) and for working on it. Not a part of the application:
//! there the page talks to the program through the window.
//!
//!     XUI_FLEET_DATA_DIR=/tmp/xf cargo run --example page -- 8791
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Component, Path, PathBuf},
    sync::Arc,
};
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

const HTML: &str = "text/html; charset=utf-8";

/// What the browser gets for this address: the status, the type and the content.
fn answer(
    app: &Arc<App>,
    url: &str,
    body: Option<&[u8]>,
) -> Result<(&'static str, &'static str, Vec<u8>)> {
    if url.starts_with("/api/") {
        let body: Option<Value> = body.map(serde_json::from_slice).transpose()?;
        let v = app
            .answer(url, body)
            .unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
        return Ok(("200 OK", "application/json", v.to_string().into_bytes()));
    }
    if url == "/sub-page" {
        // what a person sees when they open their link in a browser, for the documentation
        let apps = ["happ".to_owned(), "incy".to_owned()];
        let html = provision::unsupported_page(&apps, "Мой VPN", "https://t.me/my_support");
        return Ok(("200 OK", HTML, html.to_string().into_bytes()));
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
        return Ok(("404 Not Found", "text/plain", vec![]));
    };
    if name == "index.html" {
        data = String::from_utf8(data)?
            .replacen("<head>", &format!("<head>{SHIM}"), 1)
            .into_bytes();
    }
    let kind = match name.rsplit('.').next() {
        Some("html") => HTML,
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        _ => "application/octet-stream",
    };
    Ok(("200 OK", kind, data))
}

/// One request, one answer, and the connection is closed. By hand, because tiny_http could leave a connection waiting
/// forever for a thread that another open connection holds: on a slow computer the page then never finished loading.
fn serve(app: &Arc<App>, stream: TcpStream) -> Result<()> {
    let mut input = BufReader::new(stream);
    let mut first = String::new();
    if input.read_line(&mut first)? == 0 {
        return Ok(()); // the browser opened a connection in advance and did not need it
    }
    let mut words = first.split_whitespace();
    let (method, url) = (words.next().unwrap_or(""), words.next().unwrap_or("/"));
    let mut length = 0;
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse()?;
            }
        }
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    let (status, kind, data) = answer(app, url, (method == "POST").then_some(&body[..]))?;
    let mut out = input.into_inner();
    write!(
        out,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        data.len()
    )?;
    Ok(out.write_all(&data)?)
}

fn main() -> Result<()> {
    let port: u16 = std::env::args().nth(1).map_or(Ok(8791), |p| p.parse())?;
    let app = App::new(&profiles::base_config(), ssh::real(), Box::new(Browser));
    let server = TcpListener::bind(("127.0.0.1", port))?;
    println!("http://{}/", server.local_addr()?);
    for stream in server.incoming() {
        let (stream, app) = (stream?, app.clone());
        std::thread::spawn(move || {
            if let Err(e) = serve(&app, stream) {
                eprintln!("{e:#}");
            }
        });
    }
    Ok(())
}
