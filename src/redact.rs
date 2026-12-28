//! Masquage des données personnelles dans les rapports (option `--redact`).

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

/// Clés dont le contenu est masqué (comparaison en minuscules).
const SENSITIVE_KEYS: &[&str] = &[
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
];

/// Clés dont les valeurs sont aussi retirées des textes libres (URLs, pivots).
/// « name » est exclu : un nom de fuite (ex: « Adobe ») n'est pas une donnée personnelle.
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
];

fn is_sensitive(key: &str) -> bool {
    SENSITIVE_KEYS.contains(&key.to_ascii_lowercase().as_str())
}

/// Rassemble les valeurs personnelles (3 caractères ou plus) à retirer des textes.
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

fn push_secret(out: &mut Vec<String>, s: &str) {
    if s.chars().count() >= 3 && !out.iter().any(|x| x == s) {
        out.push(s.to_string());
    }
}

fn collect_scalars(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            let s = s.trim();
            push_secret(out, s);
            if let Some((local, _)) = s.split_once('@') {
                push_secret(out, local);
            }
        }
        Value::Array(arr) => arr.iter().for_each(|x| collect_scalars(x, out)),
        Value::Object(map) => map.values().for_each(|x| collect_scalars(x, out)),
        _ => {}
    }
}

/// Masque toutes les chaînes sous ce nœud (objet, tableau ou chaîne).
fn mask_node(v: &mut Value) {
    match v {
        Value::String(s) if !s.is_empty() => *s = "***".to_string(),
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
                out.push_str("***");
                i = d_end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn scrub_node(v: &mut Value, secrets: &[String]) {
    match v {
        Value::String(s) => {
            if !s.is_empty() {
                for secret in secrets {
                    if s.contains(secret.as_str()) {
                        *s = s.replace(secret.as_str(), "***");
                    }
                }
                *s = scrub_emails(s);
            }
        }
        Value::Array(arr) => arr.iter_mut().for_each(|x| scrub_node(x, secrets)),
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // Un objet sous une clé sensible (ex: "input") est parcouru
                // normalement : seuls ses champs personnels sont masqués.
                if is_sensitive(k) && !matches!(val, Value::Object(_)) {
                    mask_node(val);
                } else {
                    scrub_node(val, secrets);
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
    // Les valeurs les plus longues d'abord (évite un reste de pseudo tronqué).
    secrets.sort_by_key(|s| std::cmp::Reverse(s.chars().count()));
    scrub_node(v, &secrets);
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
        assert_eq!(
            scrub_emails("contact: jean.dupont@example.com."),
            "contact: ***."
        );
        assert_eq!(scrub_emails("pas d'adresse ici"), "pas d'adresse ici");
        assert_eq!(scrub_emails("a@b"), "a@b");
        assert_eq!(scrub_emails("deux: a@b.fr et c@d.org"), "deux: *** et ***");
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
            "domain": "example.com",
            "note": null,
        });
        value(&mut v);
        assert_eq!(v["username"], "***");
        assert_eq!(v["public_profiles"][0], "GitHub (https://github.com/***)");
        assert_eq!(v["pivots"][0], "email:*** -> pseudo potentiel:***");
        assert_eq!(v["name"], "***");
        assert_eq!(v["names"], json!(["***", "***"]));
        assert_eq!(v["email"], "***");
        assert_eq!(v["phone"], "***");
        assert_eq!(v["input"]["email"], "***");
        assert_eq!(v["input"]["domain"], "example.com");
        assert_eq!(v["evidence"], "Contact *** pour info");
        assert_eq!(v["domain"], "example.com");
        assert!(v["note"].is_null());
    }

    #[test]
    fn struct_roundtrip_masks_emails_and_names() {
        use crate::modules::osint::OsintInput;
        let input = OsintInput {
            name: Some("Jean".into()),
            username: Some("jdupont".into()),
            email: Some("jean@example.com".into()),
            domain: Some("example.com".into()),
            ip: None,
            phone: None,
        };
        let masked: OsintInput = struct_value(&input).unwrap();
        assert_eq!(masked.name.as_deref(), Some("***"));
        assert_eq!(masked.username.as_deref(), Some("***"));
        assert_eq!(masked.email.as_deref(), Some("***"));
        assert_eq!(masked.domain.as_deref(), Some("example.com"));
    }
}
