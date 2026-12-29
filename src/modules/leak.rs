//! Mode `leak`: vérification d'exposition dans des fuites de données publiques.
//!
//! - Email : API HaveIBeenPwned (clé requise, jamais en dur).
//! - Domaine : catalogue public des fuites HaveIBeenPwned (sans clé).
//! - Mot de passe : Pwned Passwords par k-anonymity (SHA-1 local, seuls les
//!   5 premiers caractères du hash sont envoyés ; le mot de passe ne quitte
//!   jamais la machine).
//!
//! Aucune base de données volée n'est téléchargée ni stockée.

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Config;
use crate::modules::osint;
use crate::reporter::Reporter;

const HIBP_BREACHES_URL: &str = "https://haveibeenpwned.com/api/v3/breaches";
const HIBP_PASSWORD_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BreachInfo {
    pub name: String,
    pub title: Option<String>,
    pub domain: Option<String>,
    pub breach_date: Option<String>,
    pub added_date: Option<String>,
    pub pwn_count: Option<u64>,
    pub data_classes: Vec<String>,
    pub is_verified: Option<bool>,
    pub is_sensitive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordExposure {
    pub checked: bool,
    pub found: bool,
    pub count: u64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LeakReport {
    #[serde(default)]
    pub schema_version: u32,
    pub query: String,
    /// "email", "domain" or "password".
    pub kind: String,
    pub source: String,
    pub checked_at: String,
    pub stamped: bool,
    pub breaches: Vec<BreachInfo>,
    pub password: Option<PasswordExposure>,
    pub notes: Vec<String>,
}

fn now() -> String {
    jiff::Timestamp::now().to_string()
}

fn normalize_domain(input: &str) -> String {
    let mut d = input.trim().to_lowercase();
    if let Some(idx) = d.find("://") {
        d = d[idx + 3..].to_string();
    }
    if let Some(idx) = d.find('/') {
        d.truncate(idx);
    }
    if let Some((_, port)) = d.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            d = d.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or(d);
        }
    }
    d.trim_start_matches('.').trim_end_matches('.').to_string()
}

const XON_EMAIL_URL: &str = "https://api.xposedornot.com/v1/check-email/";

/// Free public breach lookup by email (XposedOrNot). Returns breach names only.
pub(crate) async fn xposed_names(client: &Client, email: &str) -> Result<Vec<String>, String> {
    let mut url =
        reqwest::Url::parse(XON_EMAIL_URL).map_err(|_| "XposedOrNot URL error".to_string())?;
    url.path_segments_mut()
        .map_err(|_| "XposedOrNot URL error".to_string())?
        .push(email);
    let body = crate::config::cached_get_text(
        client,
        url.as_str(),
        None,
        std::time::Duration::from_secs(600),
    )
    .await
    .map_err(|e| format!("XposedOrNot {e}"))?;
    let value: Value =
        serde_json::from_str(&body).map_err(|_| "XposedOrNot unreadable JSON".to_string())?;
    if value.get("Error").is_some() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = Vec::new();
    if let Some(list) = value.get("breaches").and_then(Value::as_array) {
        for item in list {
            match item {
                Value::String(s) => names.push(s.clone()),
                Value::Array(inner) => {
                    for x in inner {
                        if let Some(s) = x.as_str() {
                            names.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    names.retain(|n| !n.trim().is_empty());
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup_by_key(|n| n.to_lowercase());
    Ok(names)
}

async fn xposed_email(client: &Client, email: &str) -> Result<Vec<BreachInfo>, String> {
    Ok(xposed_names(client, email)
        .await?
        .into_iter()
        .map(|name| BreachInfo {
            name,
            ..Default::default()
        })
        .collect())
}

/// Vérifie les fuites connues pour une adresse email.
/// Uses HaveIBeenPwned when a key is configured; otherwise (or on failure) falls
/// back to the free public XposedOrNot breach API (breach names only).
pub async fn check_email(
    client: &Client,
    cfg: &Config,
    email: &str,
    rep: &Reporter,
    fallback_consent: bool,
) -> LeakReport {
    let trimmed = email.trim();
    let email_ok = trimmed.len() <= 254
        && trimmed.contains('@')
        && !trimmed.chars().any(char::is_whitespace)
        && trimmed
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'));
    if !email_ok {
        return LeakReport {
            schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
            query: trimmed.to_string(),
            kind: "email".into(),
            source: "HaveIBeenPwned / XposedOrNot".into(),
            checked_at: now(),
            stamped: false,
            breaches: Vec::new(),
            password: None,
            notes: vec!["Invalid email address (expected: name@example.com).".into()],
        };
    }
    let key_configured = cfg
        .api
        .hibp_api_key
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty());
    let mut fallback_note = if key_configured {
        let res = osint::email_breaches(client, cfg, trimmed, rep).await;
        if res.checked {
            let breaches: Vec<BreachInfo> = res
                .breaches
                .iter()
                .map(|b| BreachInfo {
                    name: b.name.clone(),
                    title: b.title.clone(),
                    domain: None,
                    breach_date: b.date.clone(),
                    added_date: None,
                    pwn_count: b.pwn_count,
                    data_classes: b.data_classes.clone(),
                    is_verified: None,
                    is_sensitive: None,
                })
                .collect();
            return LeakReport {
                schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
                query: trimmed.to_string(),
                kind: "email".into(),
                source: "HaveIBeenPwned (breached account API)".into(),
                checked_at: now(),
                stamped: true,
                breaches,
                password: None,
                notes: res.note.into_iter().collect(),
            };
        }
        res.note
            .unwrap_or_else(|| "HIBP check failed. Free fallback used.".into())
    } else {
        "HIBP key missing (KITTN_HIBP_KEY / api.hibp_api_key).".into()
    };
    if !fallback_consent {
        return LeakReport {
            schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
            query: trimmed.to_string(),
            kind: "email".into(),
            source: "HaveIBeenPwned / XposedOrNot".into(),
            checked_at: now(),
            stamped: false,
            breaches: Vec::new(),
            password: None,
            notes: vec![format!(
                "{fallback_note} Free XposedOrNot fallback not used: pass --fallback (or run interactively) to allow sending the address to this third-party API, or set a HIBP key."
            )],
        };
    }
    fallback_note.push_str(" Free fallback used.");
    rep.info("XposedOrNot: public breach lookup (free fallback)");
    match xposed_email(client, trimmed).await {
        Ok(breaches) => {
            if breaches.is_empty() {
                rep.ok(format!("No known breach for {trimmed} (XposedOrNot)"));
            } else {
                rep.warn(format!(
                    "{} known breach(es) for {trimmed} (XposedOrNot)",
                    breaches.len()
                ));
            }
            let mut notes = vec![
                fallback_note,
                "Fallback source lists breach names only (no dates or account counts).".into(),
            ];
            notes.retain(|n| !n.is_empty());
            LeakReport {
                schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
                query: trimmed.to_string(),
                kind: "email".into(),
                source: "XposedOrNot (public breach API, free fallback)".into(),
                checked_at: now(),
                stamped: true,
                breaches,
                password: None,
                notes,
            }
        }
        Err(err) => {
            rep.warn(format!("XposedOrNot fallback failed: {err}"));
            let mut note = std::mem::take(&mut fallback_note);
            note.push_str(&format!(" XposedOrNot fallback failed: {err}"));
            LeakReport {
                schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
                query: trimmed.to_string(),
                kind: "email".into(),
                source: "HaveIBeenPwned / XposedOrNot".into(),
                checked_at: now(),
                stamped: false,
                breaches: Vec::new(),
                password: None,
                notes: vec![note],
            }
        }
    }
}

/// Liste les fuites connues qui concernent un domaine (catalogue public HIBP, sans clé).
pub async fn check_domain(
    client: &Client,
    cfg: &Config,
    domain: &str,
    rep: &Reporter,
) -> Result<LeakReport, String> {
    let dom = normalize_domain(domain);
    if dom.is_empty()
        || !dom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || !dom.contains('.')
    {
        return Err("Invalid domain (expected: example.com).".into());
    }
    rep.info(format!("HaveIBeenPwned: breach catalogue for {dom}"));
    let body = crate::config::cached_get_text(
        client,
        HIBP_BREACHES_URL,
        None,
        std::time::Duration::from_secs(3600),
    )
    .await
    .map_err(|e| format!("HIBP catalogue: {e}"))?;
    let list: Vec<serde_json::Value> =
        serde_json::from_str(&body).map_err(|_| "HIBP catalogue: unreadable JSON".to_string())?;
    let mut breaches: Vec<BreachInfo> = list
        .iter()
        .filter_map(|b| {
            let d = b["Domain"].as_str().unwrap_or("").to_lowercase();
            let matches = !d.is_empty() && (d == dom || d.ends_with(&format!(".{dom}")));
            if !matches {
                return None;
            }
            Some(BreachInfo {
                name: b["Name"].as_str().unwrap_or("unknown").to_string(),
                title: b["Title"].as_str().map(String::from),
                domain: Some(d),
                breach_date: b["BreachDate"].as_str().map(String::from),
                added_date: b["AddedDate"].as_str().map(String::from),
                pwn_count: b["PwnCount"].as_u64(),
                data_classes: b["DataClasses"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                is_verified: b["IsVerified"].as_bool(),
                is_sensitive: b["IsSensitive"].as_bool(),
            })
        })
        .collect();
    breaches.sort_by(|a, b| b.breach_date.cmp(&a.breach_date));
    breaches.truncate(100);
    if breaches.is_empty() {
        rep.ok(format!("No known breach for domain {dom}"));
    } else {
        rep.warn(format!(
            "{} known breach(es) for domain {dom}",
            breaches.len()
        ));
    }
    let _ = cfg;
    Ok(LeakReport {
        schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
        query: dom,
        kind: "domain".into(),
        source: "HaveIBeenPwned (public breach catalogue)".into(),
        checked_at: now(),
        stamped: true,
        breaches,
        password: None,
        notes: Vec::new(),
    })
}

/// Vérifie si un mot de passe apparaît dans des fuites connues (Pwned Passwords,
/// k-anonymity : seuls les 5 premiers caractères du SHA-1 sont envoyés).
pub async fn check_password(
    client: &Client,
    cfg: &Config,
    password: &str,
    rep: &Reporter,
) -> Result<LeakReport, String> {
    if password.is_empty() {
        return Err("Empty password.".into());
    }
    let hash = sha1_hex(password.as_bytes()).to_uppercase();
    let prefix = &hash[..5];
    let suffix = &hash[5..];
    rep.info("HaveIBeenPwned Pwned Passwords: checking hash prefix");
    let resp = client
        .get(format!("{HIBP_PASSWORD_RANGE_URL}{prefix}"))
        .send()
        .await
        .map_err(|_| "Pwned Passwords network error".to_string())?;
    let status = resp.status();
    if status.as_u16() == 429 {
        return Err("Pwned Passwords: rate limit reached (HTTP 429).".into());
    }
    if !status.is_success() {
        return Err(format!("Pwned Passwords: HTTP {status}"));
    }
    let bytes = crate::config::read_body(resp, 1024 * 1024)
        .await
        .map_err(|e| e.to_string())?;
    let body = std::str::from_utf8(&bytes).map_err(|_| "invalid password service response")?;
    if body.is_empty()
        || !body.lines().all(|line| {
            line.split_once(':').is_some_and(|(key, n)| {
                key.len() == 35
                    && key.bytes().all(|b| b.is_ascii_hexdigit())
                    && n.parse::<u64>().is_ok()
            })
        })
    {
        return Err("invalid password service response".into());
    }
    let count = parse_range_response(body, suffix);
    let found = count > 0;
    if found {
        rep.warn(format!(
            "Password found in known breaches ({count} occurrence(s))"
        ));
    } else {
        rep.ok("Password not found in known breaches");
    }
    let _ = cfg;
    Ok(LeakReport {
        schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
        query: "(password, not stored)".into(),
        kind: "password".into(),
        source: "HaveIBeenPwned Pwned Passwords (k-anonymity)".into(),
        checked_at: now(),
        stamped: true,
        breaches: Vec::new(),
        password: Some(PasswordExposure {
            checked: true,
            found,
            count,
            note: None,
        }),
        notes: Vec::new(),
    })
}

/// Extrait le compteur du suffixe recherché dans une réponse Pwned Passwords.
fn parse_range_response(body: &str, suffix: &str) -> u64 {
    for line in body.lines() {
        if let Some((suf, count)) = line.trim().split_once(':') {
            if suf.eq_ignore_ascii_case(suffix) {
                return count.trim().parse::<u64>().unwrap_or(0);
            }
        }
    }
    0
}

/// SHA-1 local (hexadécimal minuscule). Utilisé uniquement pour Pwned Passwords.
pub fn sha1_hex(data: &[u8]) -> String {
    let digest = sha1_bytes(data);
    let mut out = String::with_capacity(40);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&h.to_be_bytes());
    }
    out
}

/// Résumé court pour la TUI.
pub fn summary_line(r: &LeakReport) -> String {
    match &r.password {
        Some(p) => {
            if p.found {
                format!("Leak check: password exposed ({} occurrence(s))", p.count)
            } else {
                "Leak check: password not found in known breaches".to_string()
            }
        }
        None if !r.stamped => "Leak check: not checked (source unavailable)".to_string(),
        None if r.breaches.is_empty() => "Leak check: no known breach".to_string(),
        None => format!("Leak check: {} known breach(es)", r.breaches.len()),
    }
}

pub fn print_leak(r: &LeakReport) {
    println!();
    println!("=== LEAK CHECK ===");
    println!("  Query            : {}", r.query);
    println!("  Type             : {}", r.kind);
    println!("  Source           : {}", r.source);
    println!(
        "  Checked          : {}",
        if r.stamped { "yes" } else { "no" }
    );
    if let Some(p) = &r.password {
        println!(
            "  Exposed          : {}",
            if p.found { "yes" } else { "no" }
        );
        println!("  Occurrences      : {}", p.count);
        if let Some(n) = &p.note {
            println!("  Note             : {n}");
        }
    } else if r.stamped {
        if r.breaches.is_empty() {
            println!("  Breaches         : none");
        } else {
            println!("  Breaches         : {}", r.breaches.len());
            for b in &r.breaches {
                let title = b
                    .title
                    .clone()
                    .filter(|t| !t.is_empty() && t != &b.name)
                    .map(|t| format!(" — {t}"))
                    .unwrap_or_default();
                let date = b
                    .breach_date
                    .clone()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default();
                let accounts = b
                    .pwn_count
                    .map(|c| format!(" — {c} account(s)"))
                    .unwrap_or_default();
                let data = if b.data_classes.is_empty() {
                    String::new()
                } else {
                    format!(" — data: {}", b.data_classes.join(", "))
                };
                println!("    - {}{title}{date}{accounts}{data}", b.name);
            }
        }
    }
    for n in &r.notes {
        println!("  Note             : {n}");
    }
    if r.kind == "password" {
        println!("  Privacy          : only the first 5 SHA-1 characters were sent.");
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_known_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            sha1_hex(b"password"),
            "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
        );
        assert_eq!(
            sha1_hex(b"The quick brown fox jumps over the lazy dog"),
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
        );
    }

    #[test]
    fn parse_range_response_finds_suffix_count() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\
                    00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n\
                    5BAA6XXXXXXXX:0\r\n";
        assert_eq!(
            parse_range_response(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"),
            2
        );
        assert_eq!(
            parse_range_response(body, "00d4f6e8fa6eecad2a3aa415eec418d38ec"),
            2
        );
        assert_eq!(
            parse_range_response(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            0
        );
        assert_eq!(parse_range_response("", "ABC"), 0);
    }

    #[test]
    fn normalize_domain_variants() {
        assert_eq!(
            normalize_domain(" HTTPS://www.Example.COM:443/path "),
            "www.example.com"
        );
        assert_eq!(normalize_domain("example.com."), "example.com");
        assert_eq!(normalize_domain(".example.com"), "example.com");
    }
}
