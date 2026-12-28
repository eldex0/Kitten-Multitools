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
    "pseudo",
    "email",
    "emails",
    "phone",
    "telephone",
    "local",
    "address",
    "input",
    "e164",
    "normalized",
];

fn is_sensitive(key: &str) -> bool {
    SENSITIVE_KEYS.contains(&key.to_ascii_lowercase().as_str())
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

fn redact_node(v: &mut Value) {
    match v {
        Value::String(s) => {
            if !s.is_empty() {
                *s = scrub_emails(s);
            }
        }
        Value::Array(arr) => arr.iter_mut().for_each(redact_node),
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // Un objet sous une clé sensible (ex: "input") est parcouru
                // normalement : seuls ses champs personnels sont masqués.
                if is_sensitive(k) && !matches!(val, Value::Object(_)) {
                    mask_node(val);
                } else {
                    redact_node(val);
                }
            }
        }
        _ => {}
    }
}

/// Masque les champs personnels d'une valeur JSON (sur place).
pub fn value(v: &mut Value) {
    redact_node(v);
}

/// Convertit une structure en JSON, applique le masquage, puis la reconstruit.
pub fn struct_value<T: Serialize + DeserializeOwned>(v: &T) -> Result<T> {
    let mut val = serde_json::to_value(v)?;
    redact_node(&mut val);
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
            "domain": "example.com",
            "note": null,
        });
        value(&mut v);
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
