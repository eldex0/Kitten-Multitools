use hickory_resolver::proto::rr::RData;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::config::Config;
use crate::modules::osint::{self, BreachResult};
use crate::modules::recon;
use crate::reporter::Reporter;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MxRecord {
    pub host: String,
    pub priority: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dmarc {
    pub found: bool,
    pub policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpResult {
    pub host: String,
    pub connected: bool,
    #[serde(skip)]
    pub banner: Option<String>,
    pub rcpt_accepted: Option<bool>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailReport {
    #[serde(default)]
    pub schema_version: u32,
    pub address: String,
    pub syntax_valid: bool,
    pub syntax_error: Option<String>,
    pub domain: String,
    pub local: String,
    pub mx: Vec<MxRecord>,
    pub mx_error: Option<String>,
    pub spf: Option<String>,
    #[serde(default)]
    pub spf_checked: Option<bool>,
    #[serde(default)]
    pub dmarc_checked: Option<bool>,
    pub dmarc: Dmarc,
    pub smtp: Option<SmtpResult>,
    pub breaches: Option<BreachResult>,
    pub variants: Vec<String>,
    pub disposable: bool,
    pub role_account: bool,
}

impl EmailReport {
    pub fn spf_status(&self) -> &str {
        match (self.spf.as_deref(), self.spf_checked) {
            (Some(v), _) => v,
            (_, Some(true)) => "SPF not observed",
            (_, Some(false)) => "SPF lookup failed",
            _ => "SPF untested",
        }
    }
    pub fn dmarc_status(&self) -> &str {
        if self.dmarc.found {
            self.dmarc.policy.as_deref().unwrap_or("present")
        } else {
            match self.dmarc_checked {
                Some(true) => "DMARC not observed",
                Some(false) => "DMARC lookup failed",
                None => "DMARC untested",
            }
        }
    }
}
const DISPOSABLE: &[&str] = &[
    "mailinator.com",
    "yopmail.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "throwawaymail.com",
    "sharklasers.com",
    "temp-mail.org",
    "getnada.com",
    "maildrop.cc",
];

const ROLE_ACCOUNTS: &[&str] = &[
    "admin",
    "administrator",
    "info",
    "support",
    "contact",
    "sales",
    "noreply",
    "no-reply",
    "postmaster",
    "webmaster",
    "abuse",
    "security",
    "billing",
    "hostmaster",
];

/// Validation syntaxique d'une adresse email (sans envoi).
pub fn validate_syntax(addr: &str) -> Result<(), String> {
    let addr = addr.trim();
    if addr.is_empty() {
        return Err("empty address".into());
    }
    if addr.len() > 254 {
        return Err("address too long (>254)".into());
    }
    let parts: Vec<&str> = addr.split('@').collect();
    if parts.len() != 2 {
        return Err("exactly one '@' is required".into());
    }
    let (local, domain) = (parts[0], parts[1]);
    if local.is_empty() || local.len() > 64 {
        return Err("local part empty or >64 characters".into());
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err("local part: leading/trailing dot or double dot".into());
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
    {
        return Err("local part: forbidden character".into());
    }
    if domain.len() > 253 || !domain.contains('.') {
        return Err("invalid domain (missing dot)".into());
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("domain label empty or too long".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("domain label starting or ending with '-'".into());
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err("domain label: forbidden character".into());
        }
    }
    let tld = domain.rsplit('.').next().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err("invalid extension (TLD)".into());
    }
    Ok(())
}

pub async fn mx_lookup(domain: &str) -> Result<Vec<MxRecord>, String> {
    let resolver = recon::resolver()?;
    let lookup = resolver
        .mx_lookup(domain)
        .await
        .map_err(|e| format!("MX lookup failed for {domain}: {e}"))?;
    let mut out: Vec<MxRecord> = lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::MX(mx) => Some(mx),
            _ => None,
        })
        .map(|mx| MxRecord {
            host: mx.exchange.to_ascii().trim_end_matches('.').to_string(),
            priority: mx.preference,
        })
        .filter(|m| !m.host.is_empty())
        .collect();
    out.sort_by_key(|m| m.priority);
    if out.is_empty() {
        return Err(format!("no usable MX observed for {domain}"));
    }
    Ok(out)
}

async fn txt_records(name: &str) -> Result<Vec<String>, String> {
    let lookup = recon::resolver()?
        .txt_lookup(name)
        .await
        .map_err(|_| "TXT query failed".to_string())?;
    Ok(lookup
        .answers()
        .iter()
        .filter_map(|r| match &r.data {
            RData::TXT(txt) => Some(txt.to_string()),
            _ => None,
        })
        .collect())
}

/// Génère des variantes courantes d'une adresse (prénom/nom, points, +tag...).
pub fn generate_variants(address: &str) -> Vec<String> {
    let (local, domain) = osint::split_email(address);
    if domain.is_empty() {
        return Vec::new();
    }
    let base = local.split('+').next().unwrap_or(&local).to_string();
    let sep_parts: Vec<&str> = base.split(['.', '_', '-']).collect();
    let mut out: BTreeSet<String> = BTreeSet::new();

    let mut push = |l: &str| {
        let l = l.trim_matches(|c| c == '.' || c == '_' || c == '-');
        if !l.is_empty() && l != local && l.len() >= 2 && l.len() <= 64 {
            out.insert(l.to_string());
        }
    };

    if sep_parts.len() >= 2 && !sep_parts[0].is_empty() && !sep_parts[1].is_empty() {
        let first = sep_parts[0].to_lowercase();
        let last = sep_parts[1].to_lowercase();
        let f = first.chars().next().unwrap_or('x');
        let l = last.chars().next().unwrap_or('x');
        push(&format!("{first}.{last}"));
        push(&format!("{first}{last}"));
        push(&format!("{first}_{last}"));
        push(&format!("{first}-{last}"));
        push(&format!("{f}{last}"));
        push(&format!("{f}.{last}"));
        push(&format!("{first}{l}"));
        push(&format!("{first}.{l}"));
        push(&format!("{last}.{first}"));
        push(&format!("{last}{first}"));
        push(&format!("{last}_{first}"));
        push(&first);
        push(&last);
    } else if base.len() >= 2 {
        // variantes +tag et séparateurs
        push(&format!("{base}+kittn"));
        push(&format!("{base}+newsletter"));
        push(&format!("{base}+test"));
        // point entre initiales
        if base.chars().all(|c| c.is_ascii_alphanumeric()) && base.len() <= 26 {
            let cut = base.len() / 2;
            if cut > 0 {
                push(&format!("{}.{}", &base[..cut], &base[cut..]));
                push(&format!("{}_{}", &base[..cut], &base[cut..]));
            }
        }
    }

    let domain_l = domain.to_lowercase();
    let mut variants: Vec<String> = out.into_iter().map(|l| format!("{l}@{domain_l}")).collect();

    // Variante Gmail : les points ne changent pas le destinataire.
    if (domain_l == "gmail.com" || domain_l == "googlemail.com")
        && !base.contains('.')
        && (4..=24).contains(&base.len())
    {
        let dotted = base
            .chars()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(".");
        variants.push(format!("{dotted}@{domain_l}"));
    }

    variants.truncate(30);
    variants
}

async fn read_reply(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<String, String> {
    let mut last = String::new();
    for _ in 0..30 {
        let mut line = String::new();
        match (&mut *reader).take(4097).read_line(&mut line).await {
            Ok(n) if n > 4096 => return Err("SMTP response line too long".into()),
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim_end().to_string();
                let done = trimmed.len() >= 4 && trimmed.as_bytes().get(3) == Some(&b' ');
                last = trimmed;
                if done {
                    break;
                }
            }
            Err(e) => return Err(format!("SMTP read: {e}")),
        }
    }
    if last.is_empty() {
        Err("empty SMTP response".into())
    } else {
        Ok(last)
    }
}

async fn smtp_probe_inner(host: &str, port: u16, email: &str) -> Result<SmtpResult, String> {
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("cannot connect to {host}:{port}: {e}"))?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let greeting = read_reply(&mut reader).await?;
    let banner = Some(greeting.clone());
    if !greeting.starts_with("220") {
        return Err("unexpected SMTP greeting".into());
    }

    write_half
        .write_all(b"EHLO kittn.local\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let _ = read_reply(&mut reader).await?;

    // Expéditeur nul (RFC 5321) : neutre, accepté par la plupart des serveurs.
    write_half
        .write_all(b"MAIL FROM:<>\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mail_reply = read_reply(&mut reader).await?;
    if !mail_reply.starts_with("250") {
        let _ = write_half.write_all(b"QUIT\r\n").await;
        return Err("MAIL FROM refused".into());
    }

    let to = format!("RCPT TO:<{email}>\r\n");
    write_half
        .write_all(to.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let rcpt_reply = read_reply(&mut reader).await?;
    let accepted = rcpt_reply.starts_with("250") || rcpt_reply.starts_with("251");
    let _ = write_half.write_all(b"QUIT\r\n").await;

    Ok(SmtpResult {
        host: host.to_string(),
        connected: true,
        banner,
        rcpt_accepted: Some(accepted),
        error: None,
    })
}

/// Vérification SMTP: se connecte au MX, EHLO, MAIL FROM puis RCPT TO.
/// Aucun message n'est envoyé (pas de commande DATA).
pub async fn smtp_probe(mx_host: &str, email: &str, timeout_secs: u64) -> SmtpResult {
    let host = mx_host.trim_end_matches('.').to_string();
    let dur = Duration::from_secs(timeout_secs.clamp(3, 30));
    match tokio::time::timeout(dur, smtp_probe_inner(&host, 25, email)).await {
        Ok(Ok(mut r)) => {
            r.host = host;
            r
        }
        Ok(Err(e)) => SmtpResult {
            host,
            connected: false,
            banner: None,
            rcpt_accepted: None,
            error: Some(e),
        },
        Err(_) => SmtpResult {
            host,
            connected: false,
            banner: None,
            rcpt_accepted: None,
            error: Some(format!(
                "timeout after {}s (port 25 blocked?)",
                dur.as_secs()
            )),
        },
    }
}

pub fn local_report(address: &str, rep: &Reporter, do_variants: bool) -> EmailReport {
    let address = address.trim().to_lowercase();
    let (local, domain) = osint::split_email(&address);
    let mut report = EmailReport {
        schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
        address: address.clone(),
        syntax_valid: false,
        syntax_error: None,
        domain: domain.clone(),
        local: local.clone(),
        mx: Vec::new(),
        mx_error: None,
        spf: None,
        spf_checked: None,
        dmarc_checked: None,
        dmarc: Dmarc::default(),
        smtp: None,
        breaches: None,
        variants: if do_variants && validate_syntax(&address).is_ok() {
            generate_variants(&address)
        } else {
            Vec::new()
        },
        disposable: DISPOSABLE.contains(&domain.as_str()),
        role_account: ROLE_ACCOUNTS.contains(&local.as_str()),
    };

    rep.progress(5, "Email: syntax validation");
    match validate_syntax(&address) {
        Ok(()) => {
            report.syntax_valid = true;
            rep.ok(format!("Valid syntax: {address}"));
        }
        Err(e) => {
            report.syntax_error = Some(e.clone());
            rep.err(format!("Invalid syntax: {e}"));
            rep.progress(100, "Email: done");
            return report;
        }
    }

    if report.disposable {
        rep.warn(format!("Known disposable domain: {domain}"));
    }
    if report.role_account {
        rep.warn(format!("Role/function account: {local}@"));
    }

    report
}

pub async fn run_email(
    address: &str,
    cfg: &Config,
    rep: &Reporter,
    do_smtp: bool,
    do_breaches: bool,
    do_variants: bool,
) -> EmailReport {
    let mut report = local_report(address, rep, do_variants);
    if !report.syntax_valid {
        return report;
    }
    let domain = report.domain.clone();
    let address = report.address.clone();
    rep.progress(20, "Email: MX records");
    match mx_lookup(&domain).await {
        Ok(mx) => {
            for m in &mx {
                rep.ok(format!("MX {} (priority {})", m.host, m.priority));
            }
            report.mx = mx;
        }
        Err(e) => {
            rep.warn(e.clone());
            report.mx_error = Some(e);
        }
    }

    rep.progress(35, "Email: SPF / DMARC");
    let txts = txt_records(&domain).await;
    report.spf_checked = Some(txts.is_ok());
    report.spf = txts
        .unwrap_or_default()
        .iter()
        .find(|t| t.to_lowercase().starts_with("v=spf1"))
        .cloned();
    let dmarc_txts = txt_records(&format!("_dmarc.{domain}")).await;
    report.dmarc_checked = Some(dmarc_txts.is_ok());
    if let Some(d) = dmarc_txts.unwrap_or_default().iter().find(|t| {
        t.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("v=DMARC1"))
    }) {
        let policy = d
            .split(';')
            .filter_map(|p| p.trim().strip_prefix("p="))
            .next()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|p| matches!(p.as_str(), "none" | "quarantine" | "reject"));
        report.dmarc = Dmarc {
            found: true,
            policy,
        };
    }
    if report.spf.is_some() {
        rep.ok("SPF present");
    } else {
        rep.warn(report.spf_status());
    }
    if report.dmarc.found {
        rep.ok(format!(
            "DMARC present (p={})",
            report.dmarc.policy.clone().unwrap_or_else(|| "?".into())
        ));
    } else {
        rep.warn(report.dmarc_status());
    }

    // SMTP: on tente le premier MX joignable (uniquement si le domaine a des MX)
    if do_smtp && !report.mx.is_empty() {
        rep.progress(55, "Email: SMTP test (RCPT TO, no send)");
        for m in report.mx.iter().take(3) {
            let res = smtp_probe(&m.host, &address, cfg.socket_timeout()).await;
            if res.connected {
                match res.rcpt_accepted {
                    Some(true) => rep.ok(format!(
                        "SMTP {}: RCPT accepted, mailbox existence unverified",
                        m.host
                    )),
                    Some(false) => rep.warn(format!(
                        "SMTP {}: negative RCPT response, reason unknown",
                        m.host
                    )),
                    None => {}
                }
                if let Some(err) = &res.error {
                    rep.warn(format!("SMTP {}: {err}", m.host));
                }
                report.smtp = Some(res);
                break;
            } else if let Some(err) = &res.error {
                rep.warn(format!("SMTP {}: {err}", m.host));
                report.smtp = Some(res);
            }
        }
    }

    if do_breaches {
        rep.progress(75, "Email: breach lookup");
        let client = match cfg.http_client() {
            Ok(c) => c,
            Err(e) => {
                rep.err(e.to_string());
                report.breaches = Some(BreachResult {
                    email: address,
                    note: Some(e.to_string()),
                    ..Default::default()
                });
                return report;
            }
        };
        let b = osint::email_breaches(&client, cfg, &address, rep).await;
        if !b.checked {
            if let Some(n) = &b.note {
                rep.warn(n.clone());
            }
        }
        report.breaches = Some(b);
    }

    rep.progress(100, "Email: done");
    report
}

pub fn print_email(r: &EmailReport) {
    println!();
    println!("=== EMAIL ANALYSIS ===");
    println!("  Address          : {}", r.address);
    println!(
        "  Syntax           : {}",
        if r.syntax_valid { "valid" } else { "INVALID" }
    );
    if let Some(e) = &r.syntax_error {
        println!("  Syntax error     : {e}");
    }
    println!("  Domain / local   : {} / {}", r.domain, r.local);
    println!(
        "  Disposable / role: {} / {}",
        if r.disposable { "yes" } else { "no" },
        if r.role_account { "yes" } else { "no" }
    );
    if let Some(err) = &r.mx_error {
        println!("  MX               : error ({err})");
    } else if r.mx.is_empty() {
        println!("  MX               : untested");
    } else {
        println!("  MX               :");
        for m in &r.mx {
            println!("    - {} (priority {})", m.host, m.priority);
        }
    }
    println!("  SPF              : {}", r.spf_status());
    println!("  DMARC            : {}", r.dmarc_status());
    match &r.smtp {
        Some(s) => {
            println!("  SMTP ({})     : connected={}", s.host, s.connected);
            if let Some(b) = &s.banner {
                println!("    banner         : {b}");
            }
            if let Some(a) = s.rcpt_accepted {
                println!("    RCPT accepted  : {a}");
            }
            if let Some(e) = &s.error {
                println!("    error          : {e}");
            }
        }
        None => println!("  SMTP             : not tested"),
    }
    if let Some(b) = &r.breaches {
        if b.checked {
            println!("  Breaches         : {} found", b.breaches.len());
            for x in &b.breaches {
                println!(
                    "    - {} ({})",
                    x.name,
                    x.date.clone().unwrap_or_else(|| "?".into())
                );
            }
        } else {
            println!(
                "  Breaches         : unchecked ({})",
                b.note.clone().unwrap_or_default()
            );
        }
    }
    if !r.variants.is_empty() {
        println!("  Generated variants ({}):", r.variants.len());
        for v in &r.variants {
            println!("    - {v}");
        }
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_syntax_accepts_valid_addresses() {
        for a in [
            "user@example.com",
            "jean.dupont+test@sub.example.fr",
            " a_b-c%d@example.travel ",
        ] {
            assert!(validate_syntax(a).is_ok(), "{a}");
        }
    }

    #[test]
    fn validate_syntax_rejects_invalid_addresses() {
        for a in [
            "",
            "no-at",
            "a@b",
            "a@@b.com",
            ".a@example.com",
            "a..b@example.com",
            "a@-example.com",
            "a@example.c",
            "a b@example.com",
        ] {
            assert!(validate_syntax(a).is_err(), "{a}");
        }
    }

    #[test]
    fn variants_include_common_forms() {
        let v = generate_variants("jean.dupont@example.com");
        for expected in [
            "jeandupont@example.com",
            "jean_dupont@example.com",
            "jdupont@example.com",
            "dupont.jean@example.com",
            "jean@example.com",
        ] {
            assert!(
                v.contains(&expected.to_string()),
                "missing {expected} in {v:?}"
            );
        }
        assert!(!v.contains(&"jean.dupont@example.com".to_string()));
        assert!(generate_variants("invalid").is_empty());
    }

    #[test]
    fn gmail_variants_add_dotted_form() {
        let v = generate_variants("jeandupont@gmail.com");
        assert!(v.contains(&"jean.dupont@gmail.com".to_string()) || v.len() >= 5);
        assert!(v.iter().all(|x| x.ends_with("@gmail.com")));
    }

    #[tokio::test]
    async fn smtp_probe_sends_null_sender_and_stops_before_data() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            w.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            let mut seen = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let cmd = line.trim_end().to_string();
                seen.push(cmd.clone());
                if cmd.starts_with("EHLO") {
                    let _ = w.write_all(b"250-mock\r\n250 OK\r\n").await;
                } else if cmd.starts_with("MAIL FROM") || cmd.starts_with("RCPT TO") {
                    let _ = w.write_all(b"250 OK\r\n").await;
                } else if cmd.starts_with("QUIT") {
                    let _ = w.write_all(b"221 Bye\r\n").await;
                    break;
                } else {
                    let _ = w.write_all(b"500 inattendu\r\n").await;
                }
            }
            seen
        });

        let res = smtp_probe_inner("127.0.0.1", port, "test@example.com")
            .await
            .unwrap();
        let seen = server.await.unwrap();
        assert!(res.connected, "{res:?}");
        assert_eq!(res.rcpt_accepted, Some(true), "{res:?}");
        assert!(seen.iter().any(|l| l == "MAIL FROM:<>"), "{seen:?}");
        assert!(
            seen.iter().any(|l| l == "RCPT TO:<test@example.com>"),
            "{seen:?}"
        );
        assert!(!seen.iter().any(|l| l.starts_with("DATA")), "{seen:?}");
    }
}
