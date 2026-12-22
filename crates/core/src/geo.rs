//! Country flags for connection names: detected from the server's IP, or chosen by hand.
use crate::config::NodeConfig;
use std::collections::HashMap;

/// Russian names for the countries VPS are usually rented in; anything else shows its ISO code.
pub const COUNTRIES: &[(&str, &str)] = &[
    ("AE", "ОАЭ"),
    ("AM", "Армения"),
    ("AT", "Австрия"),
    ("AU", "Австралия"),
    ("BE", "Бельгия"),
    ("BG", "Болгария"),
    ("BY", "Беларусь"),
    ("CA", "Канада"),
    ("CH", "Швейцария"),
    ("CY", "Кипр"),
    ("CZ", "Чехия"),
    ("DE", "Германия"),
    ("DK", "Дания"),
    ("EE", "Эстония"),
    ("ES", "Испания"),
    ("FI", "Финляндия"),
    ("FR", "Франция"),
    ("GB", "Великобритания"),
    ("GE", "Грузия"),
    ("GR", "Греция"),
    ("HK", "Гонконг"),
    ("HU", "Венгрия"),
    ("IE", "Ирландия"),
    ("IL", "Израиль"),
    ("IN", "Индия"),
    ("IS", "Исландия"),
    ("IT", "Италия"),
    ("JP", "Япония"),
    ("KR", "Южная Корея"),
    ("KZ", "Казахстан"),
    ("LT", "Литва"),
    ("LU", "Люксембург"),
    ("LV", "Латвия"),
    ("MD", "Молдова"),
    ("NL", "Нидерланды"),
    ("NO", "Норвегия"),
    ("PL", "Польша"),
    ("PT", "Португалия"),
    ("RO", "Румыния"),
    ("RS", "Сербия"),
    ("RU", "Россия"),
    ("SE", "Швеция"),
    ("SG", "Сингапур"),
    ("SK", "Словакия"),
    ("TR", "Турция"),
    ("UA", "Украина"),
    ("US", "США"),
    ("UZ", "Узбекистан"),
];

const A: u32 = 0x1F1E6;

fn is_mark(c: char) -> bool {
    (A..A + 26).contains(&(c as u32))
}

/// "DE" → "🇩🇪".
pub fn flag(iso: &str) -> String {
    let iso = iso.trim().to_uppercase();
    if iso.len() != 2 || !iso.bytes().all(|b| b.is_ascii_uppercase()) {
        return String::new();
    }
    iso.bytes()
        .filter_map(|b| char::from_u32(A + u32::from(b - b'A')))
        .collect()
}

/// The leading flag of a text and what follows it.
fn split_flag(text: &str) -> (&str, &str) {
    let mut it = text.char_indices();
    if let (Some((_, a)), Some((i, b))) = (it.next(), it.next()) {
        if is_mark(a) && is_mark(b) {
            return text.split_at(i + b.len_utf8());
        }
    }
    ("", text)
}

pub fn iso_of_flag(text: &str) -> String {
    split_flag(text)
        .0
        .chars()
        .filter_map(|c| char::from_u32(c as u32 - A + u32::from(b'A')))
        .collect()
}

pub fn strip_flag(text: &str) -> String {
    split_flag(text).1.trim().to_owned()
}

/// Name shown in client apps.
///
/// `choice`: `None`/"auto" — the detected country, "none" — no flag, else an ISO code ("DE") or a flag emoji.
/// A label without a flag gets one; a label with a flag gets it replaced only by an explicit choice.
pub fn display_label(
    name: &str,
    label: Option<&str>,
    choice: Option<&str>,
    detected: Option<&str>,
) -> String {
    let label = label.unwrap_or("");
    let mut text = strip_flag(label);
    let own = iso_of_flag(label);
    let choice = choice.unwrap_or("");
    let iso = match choice.to_lowercase().as_str() {
        "none" => String::new(),
        "" | "auto" if own.is_empty() => detected.unwrap_or("").to_uppercase(),
        "" | "auto" => own,
        _ => {
            let by_flag = iso_of_flag(choice);
            if by_flag.is_empty() {
                choice.trim().to_uppercase()
            } else {
                by_flag
            }
        }
    };
    if text.is_empty() {
        text = COUNTRIES
            .iter()
            .find(|(k, _)| *k == iso)
            .map_or(name, |(_, v)| v)
            .to_owned();
    }
    let mark = flag(&iso);
    if mark.is_empty() {
        text
    } else {
        format!("{mark} {text}")
    }
}

/// ipinfo matched the real city on every server we checked; ip-api is the fallback.
pub const DETECT_SCRIPT: &str = "c=$(curl -s -m 6 https://ipinfo.io/country | tr -dc 'A-Z'); \
[ ${#c} -eq 2 ] || c=$(curl -s -m 6 'http://ip-api.com/line/?fields=countryCode' | tr -dc 'A-Z'); \
echo ${c}";

/// Names for all servers at once: servers that would look the same in a client app ("🇩🇪 Germany" twice) get a
/// short number in config order — "🇩🇪 Germany 1", "🇩🇪 Germany 2".
pub fn display_labels(
    nodes: &[NodeConfig],
    countries: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = nodes
        .iter()
        .map(|n| {
            let found = countries.get(&n.name).map(String::as_str);
            (
                n.name.clone(),
                display_label(&n.name, n.label.as_deref(), n.flag.as_deref(), found),
            )
        })
        .collect();
    let mut seen: HashMap<String, Vec<&str>> = HashMap::new();
    for n in nodes.iter().filter(|n| n.enabled) {
        seen.entry(out[&n.name].clone()).or_default().push(&n.name);
    }
    for (label, names) in seen.into_iter().filter(|(_, names)| names.len() > 1) {
        for (i, name) in names.into_iter().enumerate() {
            out.insert(name.to_owned(), format!("{label} {}", i + 1));
        }
    }
    out
}
