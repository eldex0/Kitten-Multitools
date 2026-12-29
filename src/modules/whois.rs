use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::Config;
use crate::reporter::Reporter;

const IANA_WHOIS: &str = "whois.iana.org";
const MAX_REFERRALS: usize = 3;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhoisFields {
    pub domain: Option<String>,
    pub registrar: Option<String>,
    pub created: Option<String>,
    pub updated: Option<String>,
    pub expires: Option<String>,
    pub status: Vec<String>,
    pub name_servers: Vec<String>,
    #[serde(skip)]
    pub registrant: Option<String>,
    pub country: Option<String>,
    pub netname: Option<String>,
    #[serde(skip)]
    pub org: Option<String>,
    pub range: Option<String>,
    #[serde(skip)]
    pub abuse: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhoisReport {
    #[serde(default)]
    pub schema_version: u32,
    pub query: String,
    /// "domain" ou "ip".
    pub kind: String,
    pub server: String,
    pub fields: WhoisFields,
    #[serde(skip)]
    pub raw: String,
}

/// Normalise la cible : URL, domaine ou IP. Retourne (type, requête).
fn normalize_target(input: &str) -> Result<(String, String)> {
    let t = input.trim();
    if t.is_empty() {
        bail!("Empty target (expected: domain, URL or IP address).");
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(("ip".into(), ip.to_string()));
    }
    let mut host = t.to_string();
    if let Some(idx) = host.find("://") {
        host = host[idx + 3..].to_string();
    }
    if let Some(idx) = host.find(['/', '?', '#']) {
        host.truncate(idx);
    }
    if let Some(idx) = host.rfind('@') {
        host = host[idx + 1..].to_string();
    }
    if let Some((h, port)) = host.rsplit_once(':') {
        if !h.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            host = h.to_string();
        }
    }
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.contains(char::is_whitespace) {
        bail!("Invalid target (expected: domain, URL or IP address).");
    }
    Ok(("domain".into(), host))
}

/// Interroge un serveur WHOIS (port 43) et retourne la réponse brute.
async fn query_whois(server: &str, query: &str, timeout: Duration) -> Result<String, String> {
    let exchange = async {
        let mut stream = TcpStream::connect((server, 43))
            .await
            .map_err(|e| format!("cannot connect to {server}:43: {e}"))?;
        stream
            .write_all(format!("{query}\r\n").as_bytes())
            .await
            .map_err(|e| format!("cannot send to {server}: {e}"))?;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("cannot read from {server}: {e}"))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() >= MAX_RESPONSE_BYTES {
                break;
            }
        }
        Ok::<String, String>(String::from_utf8_lossy(&buf).into_owned())
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| format!("timeout for {server}:43"))?
}

/// Cherche un serveur de référencement dans une réponse WHOIS
/// (Registrar WHOIS Server, ReferralServer, whois: / refer:).
fn referral_server(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        if !matches!(
            key.as_str(),
            "registrar whois server" | "referralserver" | "whois" | "refer"
        ) {
            continue;
        }
        let v = v
            .trim()
            .trim_start_matches("whois://")
            .trim_start_matches("rwhois://");
        let host = v
            .split(|c: char| c == '/' || c.is_whitespace())
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !host.is_empty() && host.contains('.') {
            return Some(host);
        }
    }
    None
}

fn field_value(raw: &str, keys: &[&str]) -> Option<String> {
    for line in raw.lines() {
        let line = line.trim();
        if line.starts_with('%') || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if !val.is_empty() && keys.contains(&key.as_str()) {
            return Some(val.to_string());
        }
    }
    None
}

fn field_values(raw: &str, keys: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.starts_with('%') || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if !val.is_empty() && keys.contains(&key.as_str()) && !out.iter().any(|x| x == val) {
            out.push(val.to_string());
        }
    }
    out
}

/// Fill empty fields of `dst` with values from `src`; extend lists without duplicates.
fn merge_fields(dst: &mut WhoisFields, src: &WhoisFields) {
    fn fill(d: &mut Option<String>, s: &Option<String>) {
        if d.is_none() {
            *d = s.clone();
        }
    }
    fill(&mut dst.domain, &src.domain);
    fill(&mut dst.registrar, &src.registrar);
    fill(&mut dst.created, &src.created);
    fill(&mut dst.updated, &src.updated);
    fill(&mut dst.expires, &src.expires);
    fill(&mut dst.registrant, &src.registrant);
    fill(&mut dst.country, &src.country);
    fill(&mut dst.netname, &src.netname);
    fill(&mut dst.org, &src.org);
    fill(&mut dst.range, &src.range);
    fill(&mut dst.abuse, &src.abuse);
    for s in &src.status {
        if dst.status.len() < 8 && !dst.status.contains(s) {
            dst.status.push(s.clone());
        }
    }
    for ns in &src.name_servers {
        if dst.name_servers.len() < 8 && !dst.name_servers.contains(ns) {
            dst.name_servers.push(ns.clone());
        }
    }
}

fn parse_fields(raw: &str, kind: &str) -> WhoisFields {
    let country = field_value(raw, &["registrant country", "country"]);
    let abuse = field_value(raw, &["abuse-mailbox", "abuse email", "orgabuseemail"]);
    if kind == "ip" {
        return WhoisFields {
            netname: field_value(raw, &["netname", "net-name", "net name"]),
            org: field_value(
                raw,
                &[
                    "orgname",
                    "org-name",
                    "org",
                    "organization",
                    "organisation",
                    "owner",
                    "descr",
                ],
            ),
            range: field_value(raw, &["inetnum", "inet6num", "netrange", "cidr"]),
            country,
            abuse,
            ..Default::default()
        };
    }
    let mut status = field_values(raw, &["domain status", "status", "state"]);
    status.truncate(8);
    let mut name_servers = field_values(
        raw,
        &["name server", "name servers", "nameserver", "nserver"],
    );
    name_servers.truncate(8);
    WhoisFields {
        domain: field_value(raw, &["domain", "domain name", "domain_name"]),
        registrar: field_value(
            raw,
            &[
                "registrar",
                "sponsoring registrar",
                "registrar name",
                "registrar organization",
                "registrar organisation",
            ],
        ),
        created: field_value(
            raw,
            &[
                "creation date",
                "created",
                "created on",
                "created on date",
                "created date",
                "registered on",
                "registered",
                "registration date",
                "domain registration date",
                "record created on",
                "domain record activated",
                "domain date registered",
                "domain registration date",
            ],
        ),
        updated: field_value(
            raw,
            &[
                "updated date",
                "last updated",
                "last-update",
                "last modified",
                "changed",
                "modified",
                "last update",
                "record last updated on",
                "domain record last updated",
                "last updated date",
                "last update date",
            ],
        ),
        expires: field_value(
            raw,
            &[
                "registry expiry date",
                "registrar registration expiration date",
                "expiration date",
                "expiry date",
                "expires",
                "expires on",
                "expire",
                "expiration time",
                "paid-till",
                "expiry",
                "record expires on",
                "domain expiration date",
                "domain date expiration",
                "expiration date",
                "paid-till",
            ],
        ),
        status,
        name_servers,
        registrant: field_value(
            raw,
            &[
                "registrant organization",
                "registrant org",
                "registrant name",
                "registrant",
                "holder",
                "owner",
                "organisation",
                "organization",
                "org",
            ],
        ),
        country,
        abuse,
        ..Default::default()
    }
}

/// Lignes de synthèse (libellé : valeur) pour l'affichage CLI et TUI.
pub fn summary_lines(r: &WhoisReport) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.push(format!("Target : {}", r.query));
    out.push(format!(
        "Type : {}",
        if r.kind == "ip" {
            "IP address"
        } else {
            "domain"
        }
    ));
    out.push(format!("Server : {}", r.server));
    let push = |out: &mut Vec<String>, label: &str, val: &Option<String>| {
        if let Some(v) = val.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            out.push(format!("{label} : {v}"));
        }
    };
    let f = &r.fields;
    if r.kind == "ip" {
        push(&mut out, "Netname", &f.netname);
        push(&mut out, "Organization", &f.org);
        push(&mut out, "Range", &f.range);
        push(&mut out, "Country", &f.country);
        push(&mut out, "Abuse", &f.abuse);
    } else {
        push(&mut out, "Domain", &f.domain);
        push(&mut out, "Registrar", &f.registrar);
        push(&mut out, "Registrant", &f.registrant);
        push(&mut out, "Country", &f.country);
        push(&mut out, "Created", &f.created);
        push(&mut out, "Updated", &f.updated);
        push(&mut out, "Expires", &f.expires);
        if !f.status.is_empty() {
            out.push(format!("Status : {}", f.status.join(", ")));
        }
        if !f.name_servers.is_empty() {
            out.push(format!("Name servers : {}", f.name_servers.join(", ")));
        }
        push(&mut out, "Abuse", &f.abuse);
    }
    out
}

/// Vrai si au moins un champ a été reconnu dans la réponse.
pub fn has_fields(r: &WhoisReport) -> bool {
    r.fields.domain.is_some()
        || r.fields.registrar.is_some()
        || r.fields.created.is_some()
        || r.fields.updated.is_some()
        || r.fields.expires.is_some()
        || !r.fields.status.is_empty()
        || !r.fields.name_servers.is_empty()
        || r.fields.registrant.is_some()
        || r.fields.country.is_some()
        || r.fields.netname.is_some()
        || r.fields.org.is_some()
        || r.fields.range.is_some()
        || r.fields.abuse.is_some()
}

pub async fn run_whois(target: &str, cfg: &Config, rep: &Reporter) -> Result<WhoisReport> {
    let (kind, query) = normalize_target(target)?;
    let timeout = Duration::from_secs(cfg.socket_timeout().clamp(3, 30));
    // IANA ne répond que pour le TLD (domaine) ou l'IP, pas pour un nom complet.
    let iana_query = if kind == "ip" {
        query.clone()
    } else {
        query.rsplit('.').next().unwrap_or(&query).to_string()
    };
    rep.progress(10, format!("WHOIS: querying {IANA_WHOIS}"));
    let iana = query_whois(IANA_WHOIS, &iana_query, timeout)
        .await
        .map_err(anyhow::Error::msg)?;
    let mut server = referral_server(&iana).unwrap_or_else(|| IANA_WHOIS.to_string());
    let mut visited: Vec<String> = vec![IANA_WHOIS.to_string()];
    let mut queried = server.clone();
    let mut raw = if kind == "ip" { iana } else { String::new() };
    let mut raws: Vec<String> = if kind == "ip" {
        vec![raw.clone()]
    } else {
        Vec::new()
    };
    for step in 0..MAX_REFERRALS {
        if visited.iter().any(|s| s.eq_ignore_ascii_case(&server)) {
            break;
        }
        visited.push(server.clone());
        rep.progress(30 + (step as u8) * 20, format!("WHOIS: querying {server}"));
        raw = query_whois(&server, &query, timeout)
            .await
            .map_err(anyhow::Error::msg)?;
        raws.push(raw.clone());
        queried = server.clone();
        match referral_server(&raw) {
            Some(next)
                if !next.eq_ignore_ascii_case(&server)
                    && !visited.iter().any(|s| s.eq_ignore_ascii_case(&next)) =>
            {
                server = next
            }
            _ => break,
        }
    }
    if raw.trim().is_empty() {
        bail!("WHOIS response unavailable");
    }
    // Merge fields from every server response (registry, then registrar):
    // thin registry answers and registrar answers complete each other.
    let mut fields = WhoisFields::default();
    for text in &raws {
        let parsed = parse_fields(text, &kind);
        merge_fields(&mut fields, &parsed);
    }
    rep.progress(100, "WHOIS: done");
    Ok(WhoisReport {
        schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
        query,
        kind,
        server: queried,
        fields,
        raw,
    })
}

pub fn print_whois(r: &WhoisReport, raw: bool) {
    println!();
    println!("=== WHOIS ===");
    for line in summary_lines(r) {
        println!("  {line}");
    }
    if !has_fields(r) {
        println!("  No field recognized (unregistered domain or unknown format).");
        if !raw {
            println!("  Use --raw to show the raw server response.");
        }
    }
    if raw {
        println!();
        println!("--- Raw response ({}) ---", r.server);
        println!("{}", r.raw.trim_end());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_target_handles_urls_ports_and_ips() {
        assert_eq!(
            normalize_target("https://www.Example.COM:8443/path?q=1").unwrap(),
            ("domain".to_string(), "www.example.com".to_string())
        );
        assert_eq!(
            normalize_target("example.com.").unwrap(),
            ("domain".to_string(), "example.com".to_string())
        );
        assert_eq!(
            normalize_target("8.8.8.8").unwrap(),
            ("ip".to_string(), "8.8.8.8".to_string())
        );
        assert_eq!(
            normalize_target("2001:4860:4860::8888").unwrap(),
            ("ip".to_string(), "2001:4860:4860::8888".to_string())
        );
        assert!(normalize_target("pasundomaine").is_err());
        assert!(normalize_target("  ").is_err());
    }

    #[test]
    fn parse_fields_extracts_domain_fields() {
        let raw = "\
   Domain Name: EXAMPLE.COM\r\n\
   Registrar: RESERVED-Internet Assigned Numbers Authority\r\n\
   Registrar WHOIS Server: whois.iana.org\r\n\
   Creation Date: 1995-08-14T04:00:00Z\r\n\
   Updated Date: 2025-08-14T07:01:34Z\r\n\
   Registry Expiry Date: 2026-08-13T04:00:00Z\r\n\
   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited\r\n\
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\r\n\
   Name Server: A.IANA-SERVERS.NET\r\n\
   Name Server: B.IANA-SERVERS.NET\r\n\
   DNSSEC: signedDelegation\r\n";
        let f = parse_fields(raw, "domain");
        assert_eq!(f.domain.as_deref(), Some("EXAMPLE.COM"));
        assert_eq!(
            f.registrar.as_deref(),
            Some("RESERVED-Internet Assigned Numbers Authority")
        );
        assert_eq!(f.created.as_deref(), Some("1995-08-14T04:00:00Z"));
        assert_eq!(f.updated.as_deref(), Some("2025-08-14T07:01:34Z"));
        assert_eq!(f.expires.as_deref(), Some("2026-08-13T04:00:00Z"));
        assert_eq!(f.status.len(), 2);
        assert_eq!(
            f.name_servers,
            vec![
                "A.IANA-SERVERS.NET".to_string(),
                "B.IANA-SERVERS.NET".to_string()
            ]
        );
    }

    #[test]
    fn parse_fields_extracts_ip_fields() {
        let raw = "\
NetRange:       8.8.8.0 - 8.8.8.255\r\n\
CIDR:           8.8.8.0/24\r\n\
NetName:        GOOGLE-DNS\r\n\
OrgName:        Google LLC\r\n\
Country:        US\r\n\
OrgAbuseEmail:  network-abuse@google.com\r\n";
        let f = parse_fields(raw, "ip");
        assert_eq!(f.netname.as_deref(), Some("GOOGLE-DNS"));
        assert_eq!(f.org.as_deref(), Some("Google LLC"));
        assert_eq!(f.range.as_deref(), Some("8.8.8.0 - 8.8.8.255"));
        assert_eq!(f.country.as_deref(), Some("US"));
        assert_eq!(f.abuse.as_deref(), Some("network-abuse@google.com"));
    }

    #[test]
    fn referral_server_reads_registrar_and_iana_lines() {
        let iana = "\
% IANA WHOIS server\r\n\
domain:       COM\r\n\
whois:        whois.verisign-grs.com\r\n";
        assert_eq!(
            referral_server(iana).as_deref(),
            Some("whois.verisign-grs.com")
        );
        let arin = "refer:        whois.arin.net\r\n";
        assert_eq!(referral_server(arin).as_deref(), Some("whois.arin.net"));
        let verisign = "   Registrar WHOIS Server: whois.markmonitor.com\r\n";
        assert_eq!(
            referral_server(verisign).as_deref(),
            Some("whois.markmonitor.com")
        );
        let ripe = "ReferralServer: whois://whois.ripe.net\r\n";
        assert_eq!(referral_server(ripe).as_deref(), Some("whois.ripe.net"));
        assert_eq!(referral_server("Domain Name: EXAMPLE.COM\r\n"), None);
    }
}
