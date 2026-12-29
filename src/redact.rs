//! Masquage des données personnelles dans les rapports et messages (option `--redact`).

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, RwLock};

/// Clés dont le contenu est masqué (comparaison en minuscules).
const SENSITIVE_KEYS: &[&str] = &[
    "query",
    "fields",
    "raw",
    "registrant",
    "abuse",
    "org",
    "country",
    "region",
    "city",
    "loc",
    "timezone",
    "country_hint",
    "hostname",
    "id",
    "created_at",
    "profile_url",
    "url",
    "final_url",
    "public_profiles",
    "pivots",
    "dorks",
    "variants",
    "notes",
    "note",
    "error",
    "mx_error",
    "syntax_error",
    "body_error",
    "recommendation",
    "source",
    "data_classes",
    "policy",
    "banner",
    "headers",
    "server",
    "powered_by",
    "technologies",
    "title",
    "subject",
    "issuer",
    "verify_note",
    "evidence",
    "ip",
    "ips",
    "cidr",
    "target",
    "host",
    "subdomains",
    "domains",
    "domain",
    "spf",
    "range",
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "token",
    "api_key",
    "hibp-api-key",
    "name",
    "names",
    "username",
    "usernames",
    "email",
    "emails",
    "phone",
    "local",
    "address",
    "input",
    "e164",
    "discord_id",
];

/// Clés dont les valeurs sont aussi retirées des textes libres (URLs, pivots).
/// « name » est exclu : un nom de fuite (ex : « Adobe ») n'est pas une donnée personnelle.
const SECRET_KEYS: &[&str] = &[
    "names",
    "username",
    "usernames",
    "email",
    "emails",
    "phone",
    "local",
    "address",
    "e164",
    "discord_id",
];

const MASK: &str = "***";

static ENABLED: AtomicBool = AtomicBool::new(false);
static SECRETS: OnceLock<RwLock<Vec<String>>> = OnceLock::new();

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}
fn secrets_store() -> &'static RwLock<Vec<String>> {
    SECRETS.get_or_init(|| RwLock::new(Vec::new()))
}

fn is_sensitive(key: &str) -> bool {
    SENSITIVE_KEYS.contains(&key.to_ascii_lowercase().as_str())
}

/// Active le masquage et mémorise les valeurs personnelles à retirer de tous les
/// textes (messages de progression, journaux, TUI, rapports).
pub fn enable<I: IntoIterator<Item = String>>(values: I) {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        collect_string(&mut out, v.trim());
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.chars().count()));
    if let Ok(mut guard) = secrets_store().write() {
        *guard = out;
    }
    ENABLED.store(true, Ordering::Relaxed);
}

/// Désactive le masquage pour les textes (les rapports utilisent `value`/`struct_value`).
#[cfg(test)]
pub fn disable() {
    ENABLED.store(false, Ordering::Relaxed);
    if let Ok(mut guard) = secrets_store().write() {
        guard.clear();
    }
}

fn collect_string(out: &mut Vec<String>, s: &str) {
    push_secret(out, s);
    if let Some((local, _)) = s.split_once('@') {
        push_secret(out, local);
    }
}

fn push_secret(out: &mut Vec<String>, s: &str) {
    if s.chars().count() >= 2 && !out.iter().any(|x| x == s) {
        out.push(s.to_string());
    }
}

/// Masque toutes les chaînes sous ce nœud (objet, tableau ou chaîne).
fn mask_node(v: &mut Value) {
    match v {
        Value::String(s) if !s.is_empty() => *s = MASK.to_string(),
        Value::Array(arr) => arr.iter_mut().for_each(mask_node),
        Value::Object(map) => map.values_mut().for_each(mask_node),
        _ => {}
    }
}

/// Remplace les adresses email présentes dans un texte libre par « *** ».
pub fn scrub_emails(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' {
            let mut start = i;
            while start > 0
                && (chars[start - 1].is_ascii_alphanumeric()
                    || matches!(chars[start - 1], '.' | '_' | '%' | '+' | '-'))
            {
                start -= 1;
            }
            let mut end = i + 1;
            while end < chars.len()
                && (chars[end].is_ascii_alphanumeric() || matches!(chars[end], '.' | '-'))
            {
                end += 1;
            }
            // Ignore un point final de phrase (« contact@example.com. »).
            let mut d_end = end;
            while d_end > i + 1 && chars[d_end - 1] == '.' {
                d_end -= 1;
            }
            let domain: String = chars[i + 1..d_end].iter().collect();
            if start < i
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
            {
                for _ in start..i {
                    out.pop();
                }
                out.push_str(MASK);
                i = d_end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Remplace `secret` par « *** » seulement s'il est délimité par des caractères
/// non alphanumériques (début/fin, « / », « : », espace, ponctuation).
fn replace_bounded(text: &str, secret: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let sec: Vec<char> = secret.chars().collect();
    let (n, k) = (chars.len(), sec.len());
    if k == 0 {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < n {
        if i + k <= n && chars[i..i + k] == sec[..] {
            let left_ok = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
            let right_ok = i + k == n || !chars[i + k].is_ascii_alphanumeric();
            if left_ok && right_ok {
                out.push_str(MASK);
                i += k;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn scrub_with(text: &str, secrets: &[String]) -> String {
    let mut t = scrub_emails(text);
    for secret in secrets {
        if t.contains(secret.as_str()) {
            t = replace_bounded(&t, secret);
        }
    }
    t
}

/// Masque les valeurs personnelles et les emails d'un texte libre.
/// Retourne le texte tel quel si le masquage n'est pas actif.
pub fn scrub_text(text: &str) -> String {
    if !ENABLED.load(Ordering::Relaxed) {
        return text.to_string();
    }
    match secrets_store().read() {
        Ok(guard) => scrub_with(text, &guard),
        Err(_) => scrub_emails(text),
    }
}

fn collect_secrets(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Array(arr) => arr.iter().for_each(|x| collect_secrets(x, out)),
        Value::Object(map) => {
            for (k, val) in map {
                if SECRET_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                    collect_scalars(val, out);
                } else {
                    collect_secrets(val, out);
                }
            }
        }
        _ => {}
    }
}

fn collect_scalars(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => collect_string(out, s.trim()),
        Value::Array(arr) => arr.iter().for_each(|x| collect_scalars(x, out)),
        Value::Object(map) => map.values().for_each(|x| collect_scalars(x, out)),
        _ => {}
    }
}

fn scrub_node(v: &mut Value, secrets: &[String], in_breaches: bool) {
    match v {
        Value::String(s) => {
            if !s.is_empty() {
                *s = scrub_with(s, secrets);
            }
        }
        Value::Array(arr) => arr
            .iter_mut()
            .for_each(|x| scrub_node(x, secrets, in_breaches)),
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // Le nom d'une fuite HIBP (ex : « Adobe ») n'est pas une donnée personnelle.
                let mask = is_sensitive(k)
                    && !(in_breaches && k == "name")
                    && (k == "fields" || !matches!(val, Value::Object(_)))
                    && !(k == "emails"
                        && val
                            .as_array()
                            .is_some_and(|a| a.iter().any(Value::is_object)));
                // Un objet sous une clé sensible (ex : "input") est parcouru
                // normalement : seuls ses champs personnels sont masqués.
                if matches!(
                    k.as_str(),
                    "severity" | "kind" | "protocol" | "category" | "interpretation"
                ) {
                    continue;
                }
                if mask {
                    mask_node(val);
                } else {
                    scrub_node(val, secrets, in_breaches || k == "breaches");
                }
            }
        }
        _ => {}
    }
}

/// Masque les champs personnels d'une valeur JSON (sur place), y compris leurs
/// occurrences dans les textes libres (URLs de profils, pivots, constats).
pub fn value(v: &mut Value) {
    let mut secrets = Vec::new();
    collect_secrets(v, &mut secrets);
    if let Ok(guard) = secrets_store().read() {
        for s in guard.iter() {
            if !secrets.contains(s) {
                secrets.push(s.clone());
            }
        }
    }
    secrets.sort_by_key(|s| std::cmp::Reverse(s.chars().count()));
    scrub_node(v, &secrets, false);
}

/// Convertit une structure en JSON, applique le masquage, puis la reconstruit.
pub fn struct_value<T: Serialize + DeserializeOwned>(v: &T) -> Result<T> {
    let mut val = serde_json::to_value(v)?;
    value(&mut val);
    Ok(serde_json::from_value(val)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scrub_emails_replaces_addresses_in_text() {
        assert_eq!(scrub_emails("contact: a@b.fr."), "contact: ***.");
        assert_eq!(scrub_emails("pas d'adresse ici"), "pas d'adresse ici");
        assert_eq!(scrub_emails("a@b"), "a@b");
        assert_eq!(scrub_emails("deux: a@b.fr et c@d.org"), "deux: *** et ***");
    }

    #[test]
    fn bounded_replacement_handles_short_values() {
        let s = scrub_with("profil https://github.com/ab ok", &["ab".to_string()]);
        assert_eq!(s, "profil https://github.com/*** ok");
        // Pas de remplacement à l'intérieur d'un mot.
        assert_eq!(replace_bounded("table abri", "ab"), "table abri");
    }

    #[test]
    fn redacts_sensitive_keys_and_keeps_the_rest() {
        let mut v = json!({
            "name": "Jean Dupont",
            "names": ["Jean", "Dupont"],
            "email": "jean@example.com",
            "phone": "+33612345678",
            "input": { "email": "jean@example.com", "domain": "example.com" },
            "evidence": "Contact jean@example.com pour info",
            "username": "jdupont",
            "public_profiles": ["GitHub (https://github.com/jdupont)"],
            "pivots": ["email:jean@example.com -> pseudo potentiel:jean"],
            "breaches": [{ "name": "Adobe", "title": "Adobe", "date": "2013" }],
            "domain": "example.com",
            "note": null,
        });
        value(&mut v);
        assert_eq!(v["name"], MASK);
        assert_eq!(v["names"], json!([MASK, MASK]));
        assert_eq!(v["email"], MASK);
        assert_eq!(v["phone"], MASK);
        assert_eq!(v["input"]["email"], MASK);
        assert_eq!(v["input"]["domain"], MASK);
        assert_eq!(v["evidence"], MASK);
        assert_eq!(v["username"], MASK);
        assert_eq!(v["public_profiles"][0], MASK);
        assert_eq!(v["pivots"][0], MASK);
        assert_eq!(v["breaches"][0]["name"], "Adobe");
        assert_eq!(v["domain"], MASK);
        assert!(v["note"].is_null());
    }

    #[test]
    fn struct_roundtrip_masks_emails_and_names() {
        use crate::modules::osint::OsintInput;
        let input = OsintInput {
            name: Some("Jean".into()),
            username: Some("ab".into()),
            email: Some("jean@example.com".into()),
            domain: Some("example.com".into()),
            ip: None,
            phone: None,
            discord_id: Some("80351110224678912".into()),
        };
        let masked: OsintInput = struct_value(&input).unwrap();
        assert_eq!(masked.name.as_deref(), Some(MASK));
        assert_eq!(masked.username.as_deref(), Some(MASK));
        assert_eq!(masked.email.as_deref(), Some(MASK));
        assert_eq!(masked.discord_id.as_deref(), Some(MASK));
        assert_eq!(masked.domain.as_deref(), Some(MASK));
    }

    #[test]
    fn enabled_scrubbing_masks_text_and_disable_restores_it() {
        let raw = "pseudo: jdupont, mail jean@example.com";
        assert_eq!(scrub_text(raw), raw);
        enable(vec!["jdupont".to_string(), "jean@example.com".to_string()]);
        assert_eq!(scrub_text(raw), "pseudo: ***, mail ***");
        disable();
        assert_eq!(scrub_text(raw), raw);
    }
}
