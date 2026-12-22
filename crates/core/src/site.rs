//! Cover website for every server: a plain small-business landing page.
//!
//! A domain that opens nothing (or a bare nginx page) stands out; one that shows an ordinary company site does not. Each
//! domain or server gets a fictional brand picked from its name, so the same name always shows the same site. No external
//! resources: one static HTML file.
use crate::util::{fill, Loose};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

/// Fictional businesses (none of them refers to a real company).
static THEMES: LazyLock<Vec<Value>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../assets/site-themes.json")).expect("themes")
});
const PAGE: &str = include_str!("../assets/site.html");
const EN_NAMES: [&str; 6] = [
    "Kestrel Works",
    "Bluefen Studio",
    "Oakline Digital",
    "Harbor & Pine",
    "Lumenfield",
    "Copperleaf Studio",
];

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn pick(seed: &str, n: usize) -> usize {
    Sha256::digest(seed.as_bytes())
        .iter()
        .fold(0, |rest, b| (rest * 256 + usize::from(*b)) % n)
}

fn capitalize(word: &str) -> String {
    let mut c = word.chars();
    c.next().map_or(String::new(), |first| {
        first
            .to_uppercase()
            .chain(c.as_str().to_lowercase().chars())
            .collect()
    })
}

pub struct Brand {
    pub theme: &'static Value,
    pub name: String,
    pub email: String,
}

/// Theme and brand name for a domain (Russian themes for .ru/.рф/.su) or a bare IP (English).
pub fn brand_for(host: &str) -> Brand {
    static IP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:[\d.]+|[0-9a-f:]+)$").expect("regex"));
    let host = host.to_lowercase();
    let host = host.trim_matches('.');
    let is_ip = IP.is_match(host);
    let ru = !is_ip && ["ru", "su", "xn--p1ai"].contains(&host.rsplit('.').next().unwrap_or(""));
    let themes: Vec<&Value> = THEMES
        .iter()
        .filter(|t| (t["lang"] == "ru") == ru)
        .collect();
    let label = host.split('.').next().unwrap_or("");
    // A name that hints at a business gets that business ("night-play" — board games), others by hash.
    let hints = [
        ("play", 0),
        ("game", 0),
        ("igr", 0),
        ("foto", 1),
        ("photo", 1),
        ("media", 1),
        ("kofe", 2),
        ("coffee", 2),
        ("cafe", 2),
    ];
    let theme = match hints.iter().find(|(k, _)| label.contains(k)) {
        Some((_, i)) if ru => &THEMES[*i],
        _ => themes[pick(&format!("{host}|v2"), themes.len())],
    };
    if is_ip {
        return Brand {
            theme,
            name: EN_NAMES[pick(host, EN_NAMES.len())].into(),
            email: String::new(),
        };
    }
    let words: Vec<String> = label
        .split(['-', '_'])
        .filter(|w| !w.is_empty())
        .map(capitalize)
        .collect();
    Brand {
        theme,
        name: if words.is_empty() {
            host.into()
        } else {
            words.join(" ")
        },
        email: format!("hello@{host}"),
    }
}

pub fn render(host: &str) -> String {
    let b = brand_for(host);
    let t = b.theme;
    let cell = |v: &Value, i: usize| escape(v[i].as_str().unwrap_or(""));
    let feats: String = t
        .arr("features")
        .iter()
        .map(|f| {
            format!(
                r#"<div class="f"><div class="fi">{}</div><h3>{}</h3><p>{}</p></div>"#,
                f[0].as_str().unwrap_or(""),
                cell(f, 1),
                cell(f, 2)
            )
        })
        .collect();
    let prices: String = t
        .arr("prices")
        .iter()
        .map(|p| format!("<li><span>{}</span><b>{}</b></li>", cell(p, 0), cell(p, 1)))
        .collect();
    let email = escape(&b.email);
    let contact = if email.is_empty() {
        String::new()
    } else {
        format!(r#"<a class="btn" href="mailto:{email}">{email}</a>"#)
    };
    let initials: String = b
        .name
        .split_whitespace()
        .take(2)
        .filter_map(|w| w.chars().next())
        .collect::<String>()
        .to_uppercase();
    let e = |key: &str| escape(&t.s(key));

    fill(
        PAGE,
        &[
            ("lang", &t.s("lang")),
            ("name", &escape(&b.name)),
            ("kind", &e("kind")),
            ("lead", &e("lead")),
            ("accent", &t.s("accent")),
            ("bg", &t.s("bg")),
            ("ink", &t.s("ink")),
            ("initials", &escape(&initials)),
            (
                "about",
                if t["lang"] == "ru" {
                    "О нас"
                } else {
                    "About"
                },
            ),
            ("price_title", &e("price_title")),
            ("contact", &e("contact")),
            ("hero", &e("hero")),
            ("cta", &e("cta")),
            ("hours", &e("hours")),
            ("year", "2026"),
            ("footer", &e("footer")),
            ("feats", &feats),
            ("prices", &prices),
            ("button", &contact),
        ],
    )
}
