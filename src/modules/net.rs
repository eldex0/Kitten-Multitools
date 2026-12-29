//! Network intelligence tools: DNS records, email security and HTTP header audit.
//! Only public information is queried. No cookies, no credentials, no exploits.
use crate::config::Config;
use crate::modules::recon;
use anyhow::{bail, ensure, Context, Result};
use hickory_resolver::proto::rr::{RData, RecordType};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

fn clean_domain(input: &str) -> Result<String> {
    let lower = input.trim().trim_end_matches('.').to_lowercase();
    let lower = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower)
        .to_string();
    let mut d = lower
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_string();
    ensure!(!d.is_empty() && d.len() <= 253, "invalid domain");
    if d.parse::<IpAddr>().is_ok() {
        return Ok(d);
    }
    // Host:port input (one colon) is accepted; bare IPv6 is handled above.
    if d.matches(':').count() == 1 {
        if let Some((host, port)) = d.split_once(':') {
            ensure!(
                !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()),
                "invalid port"
            );
            d = host.to_string();
        }
    }
    ensure!(!d.is_empty(), "invalid domain");
    ensure!(
        d.contains('.'),
        "invalid domain: include a dot (e.g. example.com)"
    );
    ensure!(
        d.split('.').all(|l| !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')),
        "invalid domain"
    );
    Ok(d)
}

async fn query_records(
    resolver: &hickory_resolver::TokioResolver,
    name: &str,
    rtype: RecordType,
) -> Vec<String> {
    query_answers(resolver, name, rtype)
        .await
        .into_iter()
        .map(|(v, _)| v)
        .collect()
}

async fn query_answers(
    resolver: &hickory_resolver::TokioResolver,
    name: &str,
    rtype: RecordType,
) -> Vec<(String, Option<u32>)> {
    let Ok(lookup) = resolver.lookup(name, rtype).await else {
        return Vec::new();
    };
    let mut out: Vec<(String, Option<u32>)> = Vec::new();
    for rec in lookup.answers() {
        let value = match &rec.data {
            RData::A(a) => a.0.to_string(),
            RData::AAAA(a) => a.0.to_string(),
            RData::CNAME(c) => c.0.to_ascii().trim_end_matches('.').to_string(),
            RData::NS(n) => n.0.to_ascii().trim_end_matches('.').to_string(),
            RData::PTR(p) => p.0.to_ascii().trim_end_matches('.').to_string(),
            RData::MX(m) => {
                let exchange = m.exchange.to_ascii();
                let exchange = exchange.trim_end_matches('.');
                format!(
                    "{} {}",
                    m.preference,
                    if exchange.is_empty() { "." } else { exchange }
                )
            }
            RData::TXT(t) => t
                .txt_data
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect::<Vec<_>>()
                .join(""),
            RData::SOA(s) => format!(
                "{} {} serial {}",
                s.mname.to_ascii().trim_end_matches('.'),
                s.rname.to_ascii().trim_end_matches('.'),
                s.serial
            ),
            _ => continue,
        };
        if !value.is_empty() {
            out.push((value, Some(rec.ttl)));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsReport {
    pub domain: String,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub mx: Vec<String>,
    pub txt: Vec<String>,
    pub ns: Vec<String>,
    pub cname: Vec<String>,
    pub soa: Option<String>,
    pub ptr: Vec<String>,
    /// Per-record time to live, e.g. "A example.com — TTL 300s".
    #[serde(default)]
    pub ttl: Vec<String>,
    pub notes: Vec<String>,
}

/// Collect public DNS records for a domain, or PTR records for an IP address.
pub async fn collect_dns(input: &str) -> Result<DnsReport> {
    collect_dns_filtered(input, None).await
}

/// Same as `collect_dns`, optionally limited to some record types
/// (A, AAAA, MX, TXT, NS, CNAME, SOA, PTR or ANY).
pub async fn collect_dns_filtered(input: &str, types: Option<&[String]>) -> Result<DnsReport> {
    let domain = clean_domain(input)?;
    let resolver = recon::resolver().map_err(anyhow::Error::msg)?;
    let mut r = DnsReport {
        domain: domain.clone(),
        ..Default::default()
    };
    let filters: Option<Vec<String>> = types
        .map(|t| {
            t.iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    if let Some(list) = &filters {
        for t in list {
            ensure!(
                matches!(
                    t.as_str(),
                    "A" | "AAAA" | "MX" | "TXT" | "NS" | "CNAME" | "SOA" | "PTR" | "ANY"
                ),
                "unknown DNS type: {t} (use A, AAAA, MX, TXT, NS, CNAME, SOA, PTR or ANY)"
            );
        }
    }
    let want = |t: &str| match &filters {
        None => true,
        Some(list) => list.iter().any(|x| x == "ANY" || x == t),
    };
    if let Ok(ip) = domain.parse::<IpAddr>() {
        if want("PTR") {
            if let Ok(lookup) = resolver.reverse_lookup(ip).await {
                for rec in lookup.answers() {
                    if let RData::PTR(p) = &rec.data {
                        let name = p.0.to_ascii().trim_end_matches('.').to_string();
                        if !name.is_empty() && !r.ptr.contains(&name) {
                            r.ttl
                                .push(format!("PTR {domain} -> {name} — TTL {}s", rec.ttl));
                            r.ptr.push(name);
                        }
                    }
                }
            }
        }
        if r.ptr.is_empty() {
            r.notes.push("No PTR record found for this IP.".into());
        }
        return Ok(r);
    }
    let fill = |rtype_name: &str,
                answers: Vec<(String, Option<u32>)>,
                target: &mut Vec<String>,
                ttl: &mut Vec<String>| {
        for (value, t) in answers {
            ttl.push(match t {
                Some(secs) => format!("{rtype_name} {domain} -> {value} — TTL {secs}s"),
                None => format!("{rtype_name} {domain} -> {value} — TTL unknown"),
            });
            target.push(value);
        }
    };
    if want("A") {
        let answers = query_answers(&resolver, &domain, RecordType::A).await;
        fill("A", answers, &mut r.a, &mut r.ttl);
    }
    if want("AAAA") {
        let answers = query_answers(&resolver, &domain, RecordType::AAAA).await;
        fill("AAAA", answers, &mut r.aaaa, &mut r.ttl);
    }
    if want("MX") {
        let answers = query_answers(&resolver, &domain, RecordType::MX).await;
        fill("MX", answers, &mut r.mx, &mut r.ttl);
    }
    if want("TXT") {
        let answers = query_answers(&resolver, &domain, RecordType::TXT).await;
        fill("TXT", answers, &mut r.txt, &mut r.ttl);
    }
    if want("NS") {
        let answers = query_answers(&resolver, &domain, RecordType::NS).await;
        fill("NS", answers, &mut r.ns, &mut r.ttl);
    }
    if want("CNAME") {
        let answers = query_answers(&resolver, &domain, RecordType::CNAME).await;
        fill("CNAME", answers, &mut r.cname, &mut r.ttl);
    }
    if want("SOA") {
        let answers = query_answers(&resolver, &domain, RecordType::SOA).await;
        if let Some((value, _)) = answers.first() {
            r.soa = Some(value.clone());
        }
        fill("SOA", answers, &mut Vec::new(), &mut r.ttl);
    }
    if r.a.is_empty()
        && r.aaaa.is_empty()
        && r.mx.is_empty()
        && r.txt.is_empty()
        && r.ns.is_empty()
        && r.cname.is_empty()
        && r.soa.is_none()
    {
        bail!("no DNS records found (domain may not exist)");
    }
    Ok(r)
}

pub fn dns_lines(r: &DnsReport) -> Vec<String> {
    let mut out = vec![format!("DNS RECORDS — {}", r.domain)];
    let mut section = |title: &str, values: &[String]| {
        if values.is_empty() {
            return;
        }
        out.push(format!("{title} ({})", values.len()));
        for v in values {
            out.push(format!("  {v}"));
        }
    };
    section("PTR", &r.ptr);
    section("A", &r.a);
    section("AAAA", &r.aaaa);
    section("CNAME", &r.cname);
    section("MX", &r.mx);
    section("NS", &r.ns);
    section("TXT", &r.txt);
    if let Some(soa) = &r.soa {
        out.push("SOA".into());
        out.push(format!("  {soa}"));
    }
    if !r.ttl.is_empty() {
        out.push(format!("TTL ({})", r.ttl.len()));
        for t in &r.ttl {
            out.push(format!("  {t}"));
        }
    }
    for n in &r.notes {
        out.push(format!("  {n}"));
    }
    out
}

// ---------- Email security ----------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MailSecReport {
    pub domain: String,
    pub mx: Vec<String>,
    pub spf: Option<String>,
    pub spf_verdict: String,
    pub spf_issues: Vec<String>,
    pub dmarc: Option<String>,
    pub dmarc_verdict: String,
    pub dmarc_issues: Vec<String>,
    pub dkim_selector: Option<String>,
    pub dkim: Option<String>,
    pub dkim_verdict: String,
    pub mta_sts: Option<String>,
    pub notes: Vec<String>,
}

/// Analyze SPF TXT records: (record, verdict, issues).
pub fn analyze_spf(records: &[String]) -> (Option<String>, String, Vec<String>) {
    let spf: Vec<&String> = records
        .iter()
        .filter(|r| r.trim().to_ascii_lowercase().starts_with("v=spf1"))
        .collect();
    if spf.is_empty() {
        return (
            None,
            "Missing".into(),
            vec!["No SPF record. Publish one TXT record starting with v=spf1 ... -all.".into()],
        );
    }
    if spf.len() > 1 {
        return (
            Some(spf[0].trim().to_string()),
            "Invalid".into(),
            vec!["Multiple SPF records found. Keep exactly one.".into()],
        );
    }
    let record = spf[0].trim().to_string();
    let lower = record.to_lowercase();
    let terms: Vec<&str> = lower.split_whitespace().skip(1).collect();
    let mut issues = Vec::new();
    let all = terms
        .iter()
        .rev()
        .find(|t| t.trim_start_matches(['+', '-', '~', '?']) == "all")
        .copied();
    let verdict = match all {
        None => {
            issues.push("No 'all' mechanism. End the record with -all.".into());
            "Weak"
        }
        Some(t) if t.starts_with('-') => "Strict",
        Some(t) if t.starts_with('~') => {
            issues
                .push("Soft fail (~all). Use -all once every legitimate sender is listed.".into());
            "Soft"
        }
        Some(t) if t.starts_with('?') || t.starts_with('+') || t == "all" => {
            issues.push(
                "The 'all' mechanism allows anyone to send mail for this domain. Use -all.".into(),
            );
            "Weak"
        }
        Some(_) => "Weak",
    };
    let includes = terms.iter().filter(|t| t.starts_with("include:")).count();
    if includes > 10 {
        issues.push(format!(
            "{includes} include mechanisms: this exceeds the 10-lookup SPF limit."
        ));
    }
    if record.len() > 512 {
        issues.push("Very long SPF record. Keep it short and readable.".into());
    }
    (Some(record), verdict.to_string(), issues)
}

/// Analyze DMARC TXT records: (record, verdict, issues).
pub fn analyze_dmarc(records: &[String]) -> (Option<String>, String, Vec<String>) {
    let dmarc: Vec<&String> = records
        .iter()
        .filter(|r| r.trim().to_ascii_lowercase().starts_with("v=dmarc1"))
        .collect();
    if dmarc.is_empty() {
        return (
            None,
            "Missing".into(),
            vec![
                "No DMARC record at _dmarc. Start with p=none to monitor, then move to p=reject."
                    .into(),
            ],
        );
    }
    if dmarc.len() > 1 {
        return (
            Some(dmarc[0].trim().to_string()),
            "Invalid".into(),
            vec!["Multiple DMARC records found. Keep exactly one.".into()],
        );
    }
    let record = dmarc[0].trim().to_string();
    let mut issues = Vec::new();
    let mut policy = None;
    for part in record.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_ascii_lowercase();
            match k.as_str() {
                "p" => policy = Some(v),
                "pct" => {
                    if v != "100" {
                        issues.push(format!("pct={v}: only part of failing mail is affected."));
                    }
                }
                "rua" => {}
                _ => {}
            }
        }
    }
    if !record.to_lowercase().contains("rua=") {
        issues.push("No aggregate report address (rua=). Add one to monitor failures.".into());
    }
    let verdict = match policy.as_deref() {
        Some("reject") => "Strict",
        Some("quarantine") => {
            issues.push("Policy is quarantine. Move to p=reject when ready.".into());
            "Partial"
        }
        Some("none") => {
            issues.push("Policy p=none only monitors. Spoofed mail is still delivered.".into());
            "Monitor only"
        }
        Some(_) => {
            issues.push("Unknown DMARC policy value.".into());
            "Invalid"
        }
        None => {
            issues.push("Missing p= policy tag.".into());
            "Invalid"
        }
    };
    (Some(record), verdict.to_string(), issues)
}

fn analyze_dkim(records: &[String]) -> (Option<String>, String) {
    let dkim: Vec<&String> = records
        .iter()
        .filter(|r| {
            let l = r.trim().to_lowercase();
            l.starts_with("v=dkim1") || r.to_lowercase().contains("p=")
        })
        .collect();
    if dkim.is_empty() {
        return (None, "Not found".into());
    }
    let record = dkim[0].trim().to_string();
    let lower = record.to_lowercase();
    let key = lower
        .split(';')
        .find_map(|p| p.trim().strip_prefix("p="))
        .map(|v| v.trim().to_string());
    let verdict = match key {
        Some(k) if !k.is_empty() => "Published",
        Some(_) => "Revoked (empty p=)",
        None => "No key (p= missing)",
    };
    (Some(record), verdict.to_string())
}

async fn txt_at(resolver: &hickory_resolver::TokioResolver, name: &str) -> Vec<String> {
    query_records(resolver, name, RecordType::TXT).await
}

/// Check SPF, DMARC, optional DKIM selector and MTA-STS for a domain.
pub async fn collect_mailsec(input: &str, selector: Option<&str>) -> Result<MailSecReport> {
    let domain = clean_domain(input)?;
    ensure!(
        domain.parse::<IpAddr>().is_err(),
        "provide a domain, not an IP address"
    );
    let selector = selector
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(sel) = &selector {
        ensure!(
            !sel.contains('.')
                && sel
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "invalid DKIM selector"
        );
    }
    let resolver = recon::resolver().map_err(anyhow::Error::msg)?;
    let mut r = MailSecReport {
        domain: domain.clone(),
        dkim_selector: selector.clone(),
        ..Default::default()
    };
    r.mx = query_records(&resolver, &domain, RecordType::MX).await;
    let txt = txt_at(&resolver, &domain).await;
    let (spf, spf_verdict, spf_issues) = analyze_spf(&txt);
    r.spf = spf;
    r.spf_verdict = spf_verdict;
    r.spf_issues = spf_issues;
    let dmarc_txt = txt_at(&resolver, &format!("_dmarc.{domain}")).await;
    let (dmarc, dmarc_verdict, dmarc_issues) = analyze_dmarc(&dmarc_txt);
    r.dmarc = dmarc;
    r.dmarc_verdict = dmarc_verdict;
    r.dmarc_issues = dmarc_issues;
    if let Some(sel) = &selector {
        let dkim_txt = txt_at(&resolver, &format!("{sel}._domainkey.{domain}")).await;
        let (dkim, dkim_verdict) = analyze_dkim(&dkim_txt);
        r.dkim = dkim;
        r.dkim_verdict = dkim_verdict;
    } else {
        // No selector given: probe common selectors until one publishes a key.
        for candidate in ["default", "google", "selector1", "selector2", "k1"] {
            let dkim_txt = txt_at(&resolver, &format!("{candidate}._domainkey.{domain}")).await;
            let (dkim, dkim_verdict) = analyze_dkim(&dkim_txt);
            // Skip revoked keys (empty p=): they do not sign mail.
            if dkim.is_some() && !dkim_verdict.starts_with("Revoked") {
                r.dkim_selector = Some(candidate.to_string());
                r.dkim = dkim;
                r.dkim_verdict = dkim_verdict;
                break;
            }
        }
    }
    let sts_txt = txt_at(&resolver, &format!("_mta-sts.{domain}")).await;
    r.mta_sts = sts_txt
        .into_iter()
        .find(|t| t.to_lowercase().starts_with("v=stsv1"));
    if r.mx.is_empty() {
        r.notes
            .push("No MX record observed for this domain.".into());
    }
    r.notes
        .push("DNS text records are checked once. DNS changes may take time.".into());
    Ok(r)
}

pub fn mailsec_lines(r: &MailSecReport) -> Vec<String> {
    let mut out = vec![format!("EMAIL SECURITY — {}", r.domain)];
    if !r.mx.is_empty() {
        out.push(format!("MX       : {}", r.mx.join(", ")));
    }
    out.push(format!("SPF      : {}", r.spf_verdict));
    if let Some(spf) = &r.spf {
        out.push(format!("  {spf}"));
    }
    for i in &r.spf_issues {
        out.push(format!("  ! {i}"));
    }
    out.push(format!("DMARC    : {}", r.dmarc_verdict));
    if let Some(dmarc) = &r.dmarc {
        out.push(format!("  {dmarc}"));
    }
    for i in &r.dmarc_issues {
        out.push(format!("  ! {i}"));
    }
    match &r.dkim_selector {
        Some(sel) => {
            out.push(format!("DKIM     : selector {sel} — {}", r.dkim_verdict));
            if let Some(dkim) = &r.dkim {
                out.push(format!("  {dkim}"));
            }
        }
        None => out.push(
            "DKIM     : not found (tried default, google, selector1, selector2, k1; use --selector <name>)"
                .into(),
        ),
    }
    out.push(format!(
        "MTA-STS  : {}",
        if r.mta_sts.is_some() {
            "enabled"
        } else {
            "not found"
        }
    ));
    if let Some(sts) = &r.mta_sts {
        out.push(format!("  {sts}"));
    }
    for n in &r.notes {
        out.push(format!("  {n}"));
    }
    out
}

// ---------- HTTP header audit ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderCheck {
    pub name: String,
    pub present: bool,
    pub value: Option<String>,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieCheck {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebCheckReport {
    pub url: String,
    /// Final URL when redirects were followed (--follow).
    #[serde(default)]
    pub final_url: Option<String>,
    pub status: Option<u16>,
    pub redirect: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub checks: Vec<HeaderCheck>,
    pub cookies: Vec<CookieCheck>,
    pub score: u8,
    pub grade: String,
    pub notes: Vec<String>,
}

pub fn normalize_url(input: &str) -> Result<String> {
    let t = input.trim();
    ensure!(!t.is_empty(), "provide a URL or a domain");
    let lower = t.to_ascii_lowercase();
    let has_http = lower.starts_with("http://") || lower.starts_with("https://");
    ensure!(
        !t.contains("://") || has_http,
        "only http and https URLs are supported"
    );
    let url = if has_http {
        t.to_string()
    } else {
        format!("https://{t}")
    };
    let parsed = reqwest::Url::parse(&url).context("invalid URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "only http and https URLs are supported"
    );
    ensure!(parsed.host_str().is_some(), "URL has no host");
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "URL credentials are not supported"
    );
    Ok(url)
}

pub fn grade(checks: &[HeaderCheck]) -> (u8, String) {
    if checks.is_empty() {
        return (0, "F".into());
    }
    let present = checks.iter().filter(|c| c.present).count();
    let score = ((present * 100) / checks.len()) as u8;
    let grade = match score {
        100 => "A",
        80..=99 => "B",
        60..=79 => "C",
        40..=59 => "D",
        _ => "F",
    };
    (score, grade.to_string())
}

pub fn parse_cookie(header: &str) -> Option<CookieCheck> {
    let first = header.split(';').next()?.trim();
    let name = first.split('=').next()?.trim();
    if name.is_empty() {
        return None;
    }
    let mut cookie = CookieCheck {
        name: name.chars().take(64).collect(),
        secure: false,
        http_only: false,
        same_site: None,
    };
    for part in header.split(';').skip(1) {
        let part = part.trim();
        let lower = part.to_lowercase();
        if lower == "secure" {
            cookie.secure = true;
        } else if lower == "httponly" {
            cookie.http_only = true;
        } else if let Some(v) = lower.strip_prefix("samesite=") {
            cookie.same_site = Some(v.trim().to_string());
        }
    }
    Some(cookie)
}

/// Fetch response headers and check security headers and cookie flags.
/// With `follow`, follow up to 3 same-scheme HTTP(S) redirects.
pub async fn run_webcheck(input: &str, cfg: &Config, follow: bool) -> Result<WebCheckReport> {
    let url = normalize_url(input)?;
    let client = cfg.http_client()?;
    let mut current = url.clone();
    let mut redirect: Option<String> = None;
    let mut hops = 0usize;
    let resp = loop {
        let resp = client
            .get(&current)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("request failed: {e}"))?;
        let code = resp.status().as_u16();
        if (300..400).contains(&code) {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| resp.url().join(v).ok())
                .filter(|u| matches!(u.scheme(), "http" | "https"))
                .map(|u| format!("{}/", u.origin().ascii_serialization()));
            if follow && hops < 3 {
                if let Some(next) = location {
                    hops += 1;
                    current = next;
                    continue;
                }
            }
            redirect = location;
        }
        break resp;
    };
    let final_url = (current != url).then(|| current.clone());
    let status = resp.status().as_u16();
    let https = resp.url().scheme() == "https";
    let get = |name: &str| -> Option<String> {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                let clean: String = v.chars().filter(|c| !c.is_control()).collect();
                clean.chars().take(160).collect()
            })
    };
    let mut report = WebCheckReport {
        url: url.clone(),
        final_url,
        status: Some(status),
        server: get("server"),
        powered_by: get("x-powered-by"),
        redirect,
        ..Default::default()
    };
    let checks: &[(&str, &str, &str)] = &[
        (
            "strict-transport-security",
            "Strict-Transport-Security",
            "Add HSTS with a long max-age so browsers enforce HTTPS.",
        ),
        (
            "content-security-policy",
            "Content-Security-Policy",
            "Add a CSP to limit injected scripts and resources.",
        ),
        (
            "x-frame-options",
            "X-Frame-Options",
            "Add X-Frame-Options: DENY (or use CSP frame-ancestors).",
        ),
        (
            "x-content-type-options",
            "X-Content-Type-Options",
            "Add X-Content-Type-Options: nosniff.",
        ),
        (
            "referrer-policy",
            "Referrer-Policy",
            "Add a Referrer-Policy such as strict-origin-when-cross-origin.",
        ),
        (
            "permissions-policy",
            "Permissions-Policy",
            "Add a Permissions-Policy to disable unused browser features.",
        ),
    ];
    for (key, label, advice) in checks {
        if *key == "strict-transport-security" && !https {
            continue;
        }
        let value = get(key);
        report.checks.push(HeaderCheck {
            name: (*label).to_string(),
            present: value.is_some(),
            value,
            advice: (*advice).to_string(),
        });
    }
    // X-Content-Type-Options is only useful with the nosniff value.
    if let Some(c) = report
        .checks
        .iter_mut()
        .find(|c| c.name == "X-Content-Type-Options")
    {
        if let Some(v) = &c.value {
            if !v.to_lowercase().contains("nosniff") {
                c.present = false;
                c.advice = "Use X-Content-Type-Options: nosniff.".into();
            }
        }
    }
    for (i, value) in resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .enumerate()
    {
        if i >= 20 {
            report
                .notes
                .push("More than 20 cookies: extra cookies not analyzed.".into());
            break;
        }
        if let Ok(text) = value.to_str() {
            if let Some(cookie) = parse_cookie(text) {
                report.cookies.push(cookie);
            }
        }
    }
    let insecure = report
        .cookies
        .iter()
        .filter(|c| !c.secure || !c.http_only)
        .count();
    if insecure > 0 {
        report.notes.push(format!(
            "{insecure} cookie(s) without Secure or HttpOnly. Set both flags."
        ));
    }
    if !https {
        report
            .notes
            .push("Plain HTTP: HSTS is not applied. Serve this site over HTTPS.".into());
    }
    let (score, grade) = grade(&report.checks);
    report.score = score;
    report.grade = grade;
    report.notes.insert(
        0,
        "Heuristic audit. Verify with a browser and manual review.".into(),
    );
    Ok(report)
}

pub fn webcheck_lines(r: &WebCheckReport) -> Vec<String> {
    let mut out = vec![format!("HTTP HEADER AUDIT — {}", r.url)];
    out.push(format!(
        "Status   : {}   Grade: {} ({}%)",
        r.status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into()),
        r.grade,
        r.score
    ));
    if let Some(server) = &r.server {
        out.push(format!("Server   : {server}"));
    }
    if let Some(pb) = &r.powered_by {
        out.push(format!("PoweredBy: {pb}"));
    }
    if let Some(final_url) = &r.final_url {
        out.push(format!("Final    : {final_url}"));
    }
    if let Some(red) = &r.redirect {
        out.push(format!("Redirect : {red}"));
    }
    out.push("SECURITY HEADERS".into());
    for c in &r.checks {
        out.push(format!(
            "  [{}] {}{}",
            if c.present { "OK" } else { "--" },
            c.name,
            if c.present { "" } else { " — missing" }
        ));
        if !c.present {
            out.push(format!("      {}", c.advice));
        } else if let Some(v) = &c.value {
            out.push(format!("      {v}"));
        }
    }
    if !r.cookies.is_empty() {
        out.push("COOKIES".into());
        for c in &r.cookies {
            out.push(format!(
                "  {}  Secure={} HttpOnly={} SameSite={}",
                c.name,
                c.secure,
                c.http_only,
                c.same_site.as_deref().unwrap_or("unset")
            ));
        }
    }
    for n in &r.notes {
        out.push(format!("  {n}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(name: &str, present: bool) -> HeaderCheck {
        HeaderCheck {
            name: name.into(),
            present,
            value: None,
            advice: String::new(),
        }
    }

    #[test]
    fn spf_analysis_flags_missing_duplicate_and_weak_policies() {
        let (rec, verdict, issues) = analyze_spf(&[]);
        assert!(rec.is_none() && verdict == "Missing" && !issues.is_empty());
        let (rec, verdict, issues) = analyze_spf(&["v=spf1 include:_spf.example.com -all".into()]);
        assert!(rec.is_some() && verdict == "Strict" && issues.is_empty());
        let (_, verdict, _) = analyze_spf(&["v=spf1 ~all".into()]);
        assert_eq!(verdict, "Soft");
        let (_, verdict, issues) = analyze_spf(&["v=spf1 +all".into()]);
        assert_eq!(verdict, "Weak");
        assert!(!issues.is_empty());
        let (_, verdict, _) = analyze_spf(&["v=spf1 -all".into(), "v=spf1 ~all".into()]);
        assert_eq!(verdict, "Invalid");
    }

    #[test]
    fn dmarc_analysis_flags_policy_levels() {
        let (_, verdict, _) = analyze_dmarc(&[]);
        assert_eq!(verdict, "Missing");
        let (_, verdict, issues) =
            analyze_dmarc(&["v=DMARC1; p=reject; rua=mailto:d@example.com".into()]);
        assert_eq!(verdict, "Strict");
        assert!(issues.is_empty());
        let (_, verdict, issues) = analyze_dmarc(&["v=DMARC1; p=none".into()]);
        assert_eq!(verdict, "Monitor only");
        assert!(issues.len() >= 2);
        let (_, verdict, _) =
            analyze_dmarc(&["v=DMARC1; p=quarantine".into(), "v=DMARC1; p=reject".into()]);
        assert_eq!(verdict, "Invalid");
    }

    #[test]
    fn dkim_analysis_detects_published_and_revoked_keys() {
        assert_eq!(analyze_dkim(&[]).1, "Not found");
        assert_eq!(
            analyze_dkim(&["v=DKIM1; k=rsa; p=ABCDEF".into()]).1,
            "Published"
        );
        assert_eq!(
            analyze_dkim(&["v=DKIM1; p=".into()]).1,
            "Revoked (empty p=)"
        );
    }

    #[test]
    fn grade_uses_present_ratio() {
        let all = vec![check("a", true), check("b", true), check("c", true)];
        assert_eq!(grade(&all), (100, "A".into()));
        let some = vec![check("a", true), check("b", true), check("c", false)];
        assert_eq!(grade(&some), (66, "C".into()));
        let none = vec![check("a", false), check("b", false)];
        assert_eq!(grade(&none), (0, "F".into()));
        assert_eq!(grade(&[]), (0, "F".into()));
    }

    #[test]
    fn cookie_parser_reads_flags_without_values() {
        let c = parse_cookie("session=secret; Path=/; Secure; HttpOnly; SameSite=Lax").unwrap();
        assert_eq!(c.name, "session");
        assert!(c.secure && c.http_only);
        assert_eq!(c.same_site.as_deref(), Some("lax"));
        let c = parse_cookie("theme=dark").unwrap();
        assert!(!c.secure && !c.http_only && c.same_site.is_none());
        assert!(parse_cookie("=bad").is_none());
    }

    #[test]
    fn normalize_url_rejects_bad_inputs() {
        assert_eq!(normalize_url("example.com").unwrap(), "https://example.com");
        assert_eq!(normalize_url("http://a.test/x").unwrap(), "http://a.test/x");
        assert!(normalize_url("").is_err());
        assert!(normalize_url("ftp://a.test").is_err());
        assert!(normalize_url("https://user:pass@a.test").is_err());
        assert!(normalize_url("HTTPS://example.com/Path").is_ok());
    }

    #[test]
    fn domain_cleaner_accepts_domains_and_ips() {
        assert_eq!(clean_domain(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(
            clean_domain("https://example.com/path").unwrap(),
            "example.com"
        );
        assert_eq!(clean_domain("192.0.2.1").unwrap(), "192.0.2.1");
        assert_eq!(
            clean_domain("https://example.com:8443/path").unwrap(),
            "example.com"
        );
        assert_eq!(clean_domain("example.com:8080").unwrap(), "example.com");
        assert!(clean_domain("example.com:abc").is_err());
        assert!(clean_domain("bad domain").is_err());
        assert!(clean_domain("nodot").is_err());
    }

    #[tokio::test]
    async fn webcheck_reads_headers_from_a_local_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                Strict-Transport-Security: max-age=31536000\r\n\
                X-Content-Type-Options: nosniff\r\n\
                Set-Cookie: sid=abc; Secure; HttpOnly\r\n\
                Content-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(body.as_bytes()).await;
        });
        let r = run_webcheck(&format!("http://{addr}/"), &Config::default(), false)
            .await
            .unwrap();
        assert_eq!(r.status, Some(200));
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "X-Content-Type-Options" && c.present));
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "Content-Security-Policy" && !c.present));
        assert_eq!(r.cookies.len(), 1);
        assert!(r.cookies[0].secure && r.cookies[0].http_only);
        assert!(!r.grade.is_empty());
    }
}
