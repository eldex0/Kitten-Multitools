use anyhow::{Context, Result};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::PathBuf;

use crate::config::Config;
use crate::modules::auto::AutoReport;
use crate::modules::recon::{HostResult, ReconReport};
use crate::modules::vuln::{self, Finding, Severity};

/// Version du format JSON des rapports (mode auto et scan).
/// Incrémenter à chaque changement non rétrocompatible des structures.
pub const REPORT_SCHEMA_VERSION: u32 = 3;

pub fn reports_dir(cfg: &Config) -> PathBuf {
    let p = PathBuf::from(&cfg.tools.reports_dir);
    let _ = std::fs::create_dir_all(&p);
    p
}

pub fn now_stamp() -> String {
    // Précision milliseconde pour éviter d'écraser deux rapports dans la même seconde.
    chrono::Local::now().format("%Y%m%d-%H%M%S-%3f").to_string()
}

pub fn save_json<T: Serialize>(value: &T, name: &str, cfg: &Config) -> Result<PathBuf> {
    let path = reports_dir(cfg).join(name);
    let text = serde_json::to_string_pretty(value)?;
    std::fs::write(&path, text).with_context(|| format!("Cannot write: {}", path.display()))?;
    Ok(path)
}

pub fn save_text(text: &str, name: &str, cfg: &Config) -> Result<PathBuf> {
    let path = reports_dir(cfg).join(name);
    std::fs::write(&path, text).with_context(|| format!("Cannot write: {}", path.display()))?;
    Ok(path)
}

fn sev_badge(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "🔴 CRITICAL",
        Severity::High => "🟠 HIGH",
        Severity::Medium => "🟡 MEDIUM",
        Severity::Low => "🔵 LOW",
        Severity::Info => "⚪ INFO",
    }
}

/// Rend un rapport du mode auto en Markdown.
pub fn render_markdown(r: &AutoReport) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Kitten Multitools Auto Report\n");
    let _ = writeln!(s, "- **Generated on**: {}", r.generated_at);
    let _ = writeln!(s, "- **Tool**: {} v{}", r.tool, r.version);
    let _ = writeln!(s, "- **Risk score**: {}/100", r.summary.risk_score);
    let _ = writeln!(
        s,
        "- **Findings**: {} (critical {}, high {}, medium {}, low {}, info {})\n",
        r.summary.total_findings,
        r.summary.critical,
        r.summary.high,
        r.summary.medium,
        r.summary.low,
        r.summary.info
    );
    let _ = writeln!(
        s,
        "> ⚠️ Legal and educational use only. Passive analysis or analysis performed on an authorized target.\n"
    );

    let _ = writeln!(s, "## 1. Prioritized summary\n");
    if r.findings.is_empty() {
        let _ = writeln!(s, "_No priority finding._\n");
    } else {
        let _ = writeln!(
            s,
            "| # | Severity | Category | Finding | Evidence | Recommendation |"
        );
        let _ = writeln!(
            s,
            "|---|---------|-----------|---------|--------|----------------|"
        );
        for (i, f) in r.findings.iter().enumerate() {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} |",
                i + 1,
                sev_badge(f.severity),
                md_cell(&f.category),
                md_cell(&f.title),
                md_cell(&f.evidence),
                md_cell(&f.recommendation)
            );
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 2. Enriched profile\n");
    let p = &r.profile;
    let list = |title: &str, items: &[String]| -> String {
        if items.is_empty() {
            format!("- **{title}** : -\n")
        } else {
            format!("- **{title}** : {}\n", items.join(", "))
        }
    };
    s.push_str(&list("Names", &p.names));
    s.push_str(&list("Usernames", &p.usernames));
    s.push_str(&list("Emails", &p.emails));
    s.push_str(&list("Domains", &p.domains));
    s.push_str(&list("IPs", &p.ips));
    s.push_str(&list("Subdomains", &p.subdomains));
    let ports: Vec<String> = p.open_ports.iter().map(|x| x.to_string()).collect();
    s.push_str(&list("Open ports", &ports));
    s.push_str(&list("Public profiles", &p.public_profiles));
    let _ = writeln!(
        s,
        "- **Phone**: {}\n",
        p.phone.clone().unwrap_or_else(|| "-".into())
    );

    if !p.pivots.is_empty() {
        let _ = writeln!(s, "### Pivot chain\n");
        for x in &p.pivots {
            let _ = writeln!(s, "- {x}");
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 3. OSINT\n");
    if let Some(ip) = &r.osint.ip_info {
        let _ = writeln!(
            s,
            "- **IP**: {} — host {}, location {} {} {}, organization {}, source {}\n",
            ip.ip,
            ip.hostname.clone().unwrap_or_else(|| "-".into()),
            ip.city.clone().unwrap_or_default(),
            ip.region.clone().unwrap_or_default(),
            ip.country.clone().unwrap_or_default(),
            ip.org.clone().unwrap_or_else(|| "-".into()),
            ip.source
        );
    }
    let hits: Vec<&crate::modules::osint::UsernameHit> =
        r.osint.username_hits.iter().filter(|h| h.found).collect();
    if hits.is_empty() {
        let _ = writeln!(s, "- **Public profiles**: none found\n");
    } else {
        let _ = writeln!(s, "- **Public profiles**:");
        for h in hits {
            let _ = writeln!(s, "  - {} : {}", h.site, h.url);
        }
        let _ = writeln!(s);
    }
    for b in &r.osint.breaches {
        if b.checked {
            let _ = writeln!(
                s,
                "- **Breaches for {}**: {} ({})",
                b.email,
                if b.breaches.is_empty() {
                    "none".to_string()
                } else {
                    b.breaches
                        .iter()
                        .map(|x| x.name.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                b.breaches.len()
            );
        } else {
            let _ = writeln!(
                s,
                "- **Breaches for {}**: not checked ({})",
                b.email,
                b.note.clone().unwrap_or_default()
            );
        }
    }
    if let Some(ph) = &r.osint.phone {
        let _ = writeln!(
            s,
            "- **Phone**: {} → {} (valid: {}, country: {})",
            ph.input,
            ph.e164.clone().unwrap_or_else(|| "-".into()),
            ph.valid,
            ph.country_hint.clone().unwrap_or_else(|| "-".into())
        );
    }
    if let Some(n) = &r.osint.input.name {
        let _ = writeln!(s, "- **Name analyzed**: {n}");
    }
    let _ = writeln!(s);
    if !r.osint.dorks.is_empty() {
        let _ = writeln!(s, "### Suggested Google Dorks\n");
        for d in &r.osint.dorks {
            let _ = writeln!(s, "- `{d}`");
        }
        let _ = writeln!(s);
    }
    if !r.osint.notes.is_empty() {
        let _ = writeln!(s, "### Notes OSINT\n");
        for n in &r.osint.notes {
            let _ = writeln!(s, "- {n}");
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 4. Email analysis\n");
    if r.emails.is_empty() {
        let _ = writeln!(s, "_No email address analyzed._\n");
    }
    for e in &r.emails {
        let _ = writeln!(s, "### {}\n", e.address);
        let _ = writeln!(s, "- Valid syntax: {}", e.syntax_valid);
        if let Some(err) = &e.syntax_error {
            let _ = writeln!(s, "- Syntax error: {err}");
        }
        let mxs: Vec<String> =
            e.mx.iter()
                .map(|m| format!("{} ({})", m.host, m.priority))
                .collect();
        let _ = writeln!(
            s,
            "- MX : {}",
            if mxs.is_empty() {
                e.mx_error.clone().unwrap_or_else(|| "-".into())
            } else {
                mxs.join(", ")
            }
        );
        let _ = writeln!(
            s,
            "- SPF : {}",
            e.spf.clone().unwrap_or_else(|| "missing".into())
        );
        let _ = writeln!(
            s,
            "- DMARC : {}",
            if e.dmarc.found {
                format!(
                    "present (p={})",
                    e.dmarc.policy.clone().unwrap_or_else(|| "?".into())
                )
            } else {
                "missing".into()
            }
        );
        match &e.smtp {
            Some(sm) => {
                let _ = writeln!(
                    s,
                    "- SMTP {}: connected={}, RCPT accepted={} {}",
                    sm.host,
                    sm.connected,
                    sm.rcpt_accepted
                        .map(|b| b.to_string())
                        .unwrap_or_else(|| "?".into()),
                    sm.error.clone().unwrap_or_default()
                );
            }
            None => {
                let _ = writeln!(s, "- SMTP: not tested");
            }
        }
        if let Some(b) = &e.breaches {
            let _ = writeln!(
                s,
                "- Breaches: {}",
                if b.checked {
                    if b.breaches.is_empty() {
                        "none".to_string()
                    } else {
                        format!(
                            "{} ({})",
                            b.breaches
                                .iter()
                                .map(|x| x.name.clone())
                                .collect::<Vec<_>>()
                                .join(", "),
                            b.breaches.len()
                        )
                    }
                } else {
                    format!("not checked ({})", b.note.clone().unwrap_or_default())
                }
            );
        }
        let _ = writeln!(
            s,
            "- Disposable: {} | Role account: {}",
            e.disposable, e.role_account
        );
        if !e.variants.is_empty() {
            let _ = writeln!(s, "- Variants: {}", e.variants.join(", "));
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 5. Reconnaissance\n");
    if r.recons.is_empty() {
        let _ = writeln!(s, "_No reconnaissance performed (no domain or IP)._");
        let _ = writeln!(s);
    }
    for rec in &r.recons {
        let _ = writeln!(s, "### Target: {}\n", rec.target);
        let _ = writeln!(
            s,
            "- IP(s): {}\n",
            if rec.ips.is_empty() {
                "-".into()
            } else {
                rec.ips.join(", ")
            }
        );
        if !rec.open_ports.is_empty() {
            let _ = writeln!(s, "#### Open ports\n");
            let _ = writeln!(s, "| IP | Port | Service | Banner |");
            let _ = writeln!(s, "|----|------|---------|----------|");
            for p in &rec.open_ports {
                let _ = writeln!(
                    s,
                    "| {} | {}/{} | {} | {} |",
                    p.ip,
                    p.port,
                    p.protocol,
                    p.service,
                    md_cell(p.banner.as_deref().unwrap_or("-"))
                );
            }
            let _ = writeln!(s);
        }
        if let Some(h) = &rec.http {
            let _ = writeln!(s, "#### HTTP : {}\n", h.url);
            let _ = writeln!(s, "- Status: {}", h.status);
            let _ = writeln!(
                s,
                "- Server: {}",
                h.server.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(
                s,
                "- X-Powered-By : {}",
                h.powered_by.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(
                s,
                "- Title: {}",
                h.title.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(
                s,
                "- Technologies : {}",
                if h.technologies.is_empty() {
                    "-".into()
                } else {
                    h.technologies.join(", ")
                }
            );
            let _ = writeln!(
                s,
                "- Missing security headers: {}",
                if h.missing_headers.is_empty() {
                    "none".into()
                } else {
                    h.missing_headers.join(", ")
                }
            );
            if h.downgraded {
                let _ = writeln!(
                    s,
                    "- ALERT: HTTPS to HTTP redirect ({})",
                    h.final_url.clone().unwrap_or_default()
                );
            }
            let _ = writeln!(s);
        }
        if !rec.certs.is_empty() {
            let _ = writeln!(s, "#### TLS certificates\n");
            let _ = writeln!(s, "| Port | Subject | Issuer | Expiration | Days left | Expired | Valid for this name |");
            let _ = writeln!(s, "|------|-------|----------|------------|----------------|--------|--------------------|");
            for c in &rec.certs {
                let _ = writeln!(
                    s,
                    "| {} | {} | {} | {} | {} | {} | {} |",
                    c.port,
                    md_cell(&c.subject),
                    md_cell(&c.issuer),
                    c.not_after,
                    c.days_left,
                    c.expired,
                    if c.trusted {
                        "yes".to_string()
                    } else {
                        format!(
                            "NO ({})",
                            c.verify_note
                                .clone()
                                .unwrap_or_else(|| "validation failed".into())
                        )
                    }
                );
            }
            let _ = writeln!(s);
        }
        if !rec.subdomains.is_empty() {
            let _ = writeln!(s, "#### Subdomains ({})\n", rec.subdomains.len());
            for sub in &rec.subdomains {
                let _ = writeln!(s, "- {sub}");
            }
            let _ = writeln!(s);
        }
        if !rec.notes.is_empty() {
            let _ = writeln!(s, "#### Notes\n");
            for n in &rec.notes {
                let _ = writeln!(s, "- {n}");
            }
            let _ = writeln!(s);
        }
    }

    let _ = writeln!(s, "---\n");
    let _ = writeln!(
        s,
        "*Report generated by Kitten Multitools. Findings are passive indicators to confirm. Use on authorized targets only.*"
    );
    s
}

/// Rend un rapport de scan (`eldx scan`) en Markdown.
pub fn render_scan_markdown(recon: &ReconReport, findings: &[Finding]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Kitten Multitools Scan Report\n");
    let _ = writeln!(s, "- **Target**: {}", recon.target);
    let _ = writeln!(
        s,
        "- **IP(s)** : {}",
        if recon.ips.is_empty() {
            "-".to_string()
        } else {
            recon.ips.join(", ")
        }
    );
    let _ = writeln!(s, "- **Risk score**: {}/100", vuln::risk_score(findings));
    let _ = writeln!(s, "- **Findings**: {}\n", findings.len());
    let _ = writeln!(
        s,
        "> ⚠️ Legal and educational use only. Passive analysis or analysis performed on an authorized target.\n"
    );

    let _ = writeln!(s, "## 1. Prioritized summary\n");
    if findings.is_empty() {
        let _ = writeln!(s, "_No priority finding._\n");
    } else {
        let _ = writeln!(
            s,
            "| # | Severity | Category | Finding | Evidence | Recommendation |"
        );
        let _ = writeln!(
            s,
            "|---|---------|-----------|---------|--------|----------------|"
        );
        for (i, f) in findings.iter().enumerate() {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} |",
                i + 1,
                sev_badge(f.severity),
                md_cell(&f.category),
                md_cell(&f.title),
                md_cell(&f.evidence),
                md_cell(&f.recommendation)
            );
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 2. Open ports\n");
    if recon.open_ports.is_empty() {
        let _ = writeln!(s, "_No open port detected._\n");
    } else {
        let _ = writeln!(s, "| IP | Port | Service | Banner |");
        let _ = writeln!(s, "|----|------|---------|----------|");
        for p in &recon.open_ports {
            let _ = writeln!(
                s,
                "| {} | {}/{} | {} | {} |",
                md_cell(&p.ip),
                p.port,
                md_cell(&p.protocol),
                md_cell(&p.service),
                md_cell(p.banner.as_deref().unwrap_or("-"))
            );
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 3. HTTP\n");
    match &recon.http {
        Some(h) => {
            let _ = writeln!(s, "- **URL** : {}", h.url);
            if let Some(u) = &h.final_url {
                let _ = writeln!(s, "- **Final URL**: {u}");
            }
            if h.downgraded {
                let _ = writeln!(s, "- **⚠️ HTTPS to HTTP redirect**");
            }
            let _ = writeln!(s, "- **Status**: {}", h.status);
            let _ = writeln!(
                s,
                "- **Server**: {}",
                h.server.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(
                s,
                "- **Title**: {}",
                h.title.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(s, "- **Technologies** : {}", h.technologies.join(", "));
            let _ = writeln!(
                s,
                "- **Missing headers**: {}\n",
                if h.missing_headers.is_empty() {
                    "-".to_string()
                } else {
                    h.missing_headers.join(", ")
                }
            );
        }
        None => {
            let _ = writeln!(s, "_No HTTP response._\n");
        }
    }

    let _ = writeln!(s, "## 4. TLS certificates\n");
    if recon.certs.is_empty() {
        let _ = writeln!(s, "_No certificate retrieved._\n");
    } else {
        let _ = writeln!(
            s,
            "| Port | Subject | Issuer | Expiration | Days left | Expired | Valid for this name |"
        );
        let _ = writeln!(
            s,
            "|------|-------|----------|------------|----------------|--------|--------------------|"
        );
        for c in &recon.certs {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {} |",
                c.port,
                md_cell(&c.subject),
                md_cell(&c.issuer),
                md_cell(&c.not_after),
                c.days_left,
                c.expired,
                if c.trusted { "yes" } else { "NO" }
            );
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 5. Subdomains\n");
    if recon.subdomains.is_empty() {
        let _ = writeln!(s, "_No subdomain found._\n");
    } else {
        for sub in &recon.subdomains {
            let _ = writeln!(s, "- {sub}");
        }
        let _ = writeln!(s);
    }

    if !recon.notes.is_empty() {
        let _ = writeln!(s, "## 6. Notes\n");
        for n in &recon.notes {
            let _ = writeln!(s, "- {n}");
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "---\n");
    let _ = writeln!(
        s,
        "*Report generated by Kitten Multitools. Findings are passive indicators to confirm. Use on authorized targets only.*"
    );
    s
}

/// Rend un rapport de scan (`eldx scan`) en HTML autonome.
pub fn render_scan_html(recon: &ReconReport, findings: &[Finding]) -> String {
    let e = |x: &str| html_escape(x);
    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    let _ = write!(
        h,
        "<title>Kitten Multitools Scan — {}</title>",
        e(&recon.target)
    );
    h.push_str("<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1117;color:#e6e6e6;margin:0;padding:32px;line-height:1.5}h1,h2{color:#7ee7ff}.meta{color:#9aa4b2;font-size:14px;margin-bottom:24px}table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #2a3140;padding:6px 10px;text-align:left;font-size:14px}th{background:#1d2330}.warn{background:#2a1f10;border:1px solid #f76b15;padding:10px 14px;border-radius:8px;color:#ffd7b3}.finding{background:#181c26;border-radius:8px;padding:10px 14px;margin:8px 0}.tag{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;margin-right:8px;background:#2a3140}footer{margin-top:32px;color:#9aa4b2;font-size:12px}</style></head><body>");
    let _ = write!(
        h,
        "<h1>Kitten Multitools Scan Report</h1><div class=\"meta\">Target: {} — score {}/100 — {} finding(s)</div>",
        e(&recon.target),
        vuln::risk_score(findings),
        findings.len()
    );
    h.push_str("<div class=\"warn\">⚠️ Legal and educational use only. Passive analysis or analysis performed on an authorized target.</div>");

    h.push_str("<h2>Prioritized findings</h2>");
    if findings.is_empty() {
        h.push_str("<p>No priority finding.</p>");
    }
    for f in findings {
        let _ = write!(
            h,
            "<div class=\"finding {}\"><div><span class=\"tag\">{}</span>{} <small>[{}]</small></div><div><b>Evidence:</b> {}</div><div><b>Recommendation:</b> {}</div></div>",
            sev_class(f.severity),
            e(f.severity.label()),
            e(&f.title),
            e(&f.category),
            e(&f.evidence),
            e(&f.recommendation)
        );
    }

    h.push_str("<h2>Open ports</h2>");
    if recon.open_ports.is_empty() {
        h.push_str("<p>No open port detected.</p>");
    } else {
        h.push_str("<table><tr><th>IP</th><th>Port</th><th>Service</th><th>Banner</th></tr>");
        for p in &recon.open_ports {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td></tr>",
                e(&p.ip),
                p.port,
                e(&p.protocol),
                e(&p.service),
                e(p.banner.as_deref().unwrap_or("-"))
            );
        }
        h.push_str("</table>");
    }

    h.push_str("<h2>HTTP</h2>");
    match &recon.http {
        Some(info) => {
            let _ = write!(
                h,
                "<p><b>URL:</b> {}<br><b>Status:</b> {}<br><b>Server:</b> {}<br><b>Title:</b> {}<br><b>Technologies:</b> {}</p>",
                e(&info.url),
                info.status,
                e(info.server.as_deref().unwrap_or("-")),
                e(info.title.as_deref().unwrap_or("-")),
                e(&info.technologies.join(", "))
            );
            if let Some(u) = &info.final_url {
                let _ = write!(h, "<p><b>Final URL:</b> {}</p>", e(u));
            }
            if info.downgraded {
                h.push_str("<p class=\"warn\">⚠️ HTTPS to HTTP redirect detected.</p>");
            }
        }
        None => h.push_str("<p>No HTTP response.</p>"),
    }

    h.push_str("<h2>TLS certificates</h2>");
    if recon.certs.is_empty() {
        h.push_str("<p>No certificate retrieved.</p>");
    } else {
        h.push_str("<table><tr><th>Port</th><th>Subject</th><th>Issuer</th><th>Expiration</th><th>Days</th><th>Expired</th><th>Valid for this name</th></tr>");
        for c in &recon.certs {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                c.port,
                e(&c.subject),
                e(&c.issuer),
                e(&c.not_after),
                c.days_left,
                c.expired,
                if c.trusted { "yes" } else { "NO" }
            );
        }
        h.push_str("</table>");
    }

    let _ = write!(h, "<h2>Subdomains ({})</h2>", recon.subdomains.len());
    if recon.subdomains.is_empty() {
        h.push_str("<p>No subdomain found.</p>");
    } else {
        let _ = write!(h, "<p>{}</p>", e(&recon.subdomains.join(", ")));
    }

    h.push_str("<footer>Report generated by Kitten Multitools. Use on authorized targets only. This document is not an authorization to exploit.</footer></body></html>");
    h
}

/// Rapport Markdown d'une découverte d'hôtes (`scan --hosts`).
pub fn render_hosts_markdown(cidr: &str, hosts: &[HostResult]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Kitten Multitools Report — Host Discovery\n");
    let _ = writeln!(s, "- **Network**: {cidr}");
    let _ = writeln!(s, "- **Hosts online**: {}\n", hosts.len());
    let _ = writeln!(
        s,
        "> ⚠️ Legal and educational use only. Analysis performed on an authorized target.\n"
    );
    let _ = writeln!(s, "## Hosts online\n");
    if hosts.is_empty() {
        let _ = writeln!(s, "_No host online detected._\n");
        return s;
    }
    let _ = writeln!(s, "| IP | Open ports |");
    let _ = writeln!(s, "|----|----------------|");
    for h in hosts {
        let ports: Vec<String> = h
            .open_ports
            .iter()
            .map(|p| format!("{}/{} {}", p.port, p.protocol, p.service))
            .collect();
        let _ = writeln!(s, "| {} | {} |", md_cell(&h.ip), md_cell(&ports.join(", ")));
    }
    s
}

/// Rapport HTML d'une découverte d'hôtes (`scan --hosts`).
pub fn render_hosts_html(cidr: &str, hosts: &[HostResult]) -> String {
    let e = |x: &str| html_escape(x);
    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<title>Kitten Multitools — Host Discovery</title>");
    h.push_str("<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1117;color:#e6e6e6;margin:0;padding:32px;line-height:1.5}h1,h2{color:#7ee7ff}.meta{color:#9aa4b2;font-size:14px;margin-bottom:24px}table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #2a3140;padding:6px 10px;text-align:left;font-size:14px}th{background:#1d2330}.warn{background:#2a1f10;border:1px solid #f76b15;padding:10px 14px;border-radius:8px;color:#ffd7b3}</style></head><body>");
    let _ = write!(
        h,
        "<h1>Host Discovery</h1><div class=\"meta\">Network: {} — {} host(s) online</div>",
        e(cidr),
        hosts.len()
    );
    h.push_str("<div class=\"warn\">⚠️ Legal and educational use only. Analysis performed on an authorized target.</div>");
    h.push_str("<h2>Hosts online</h2>");
    if hosts.is_empty() {
        h.push_str("<p>No host online detected.</p>");
    } else {
        h.push_str("<table><tr><th>IP</th><th>Open ports</th></tr>");
        for host in hosts {
            let ports: Vec<String> = host
                .open_ports
                .iter()
                .map(|p| format!("{}/{} {}", p.port, p.protocol, p.service))
                .collect();
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td></tr>",
                e(&host.ip),
                e(&ports.join(", "))
            );
        }
        h.push_str("</table>");
    }
    h.push_str("</body></html>");
    h
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// Rend un rapport du mode auto en HTML autonome (export avancé ULTRA).
pub fn render_html(r: &AutoReport) -> String {
    let e = |x: &str| html_escape(x);
    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str(&format!(
        "<title>Kitten Multitools Auto — {}</title>",
        e(&r.generated_at)
    ));
    h.push_str("<style>
body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1117;color:#e6e6e6;margin:0;padding:32px;line-height:1.5}
h1,h2,h3{color:#7ee7ff} h1{margin-bottom:4px} .meta{color:#9aa4b2;font-size:14px;margin-bottom:24px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0}
.card{background:#181c26;border:1px solid #2a3140;border-radius:10px;padding:14px}
.card .n{font-size:26px;font-weight:700} .critical{border-left:5px solid #e5484d} .high{border-left:5px solid #f76b15}
.medium{border-left:5px solid #f5d90a} .low{border-left:5px solid #3b82f6} .info{border-left:5px solid #8b93a1}
.finding{background:#181c26;border-radius:10px;padding:14px 16px;margin:10px 0}
.finding h4{margin:0 0 6px 0} .tag{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;margin-right:8px;background:#2a3140}
.critical .tag{background:#e5484d;color:#fff} .high .tag{background:#f76b15;color:#111} .medium .tag{background:#f5d90a;color:#111}
.low .tag{background:#3b82f6;color:#fff} .info .tag{background:#8b93a1;color:#111}
table{border-collapse:collapse;width:100%;margin:12px 0} th,td{border:1px solid #2a3140;padding:6px 10px;text-align:left;font-size:14px}
th{background:#1d2330} code{background:#1d2330;padding:2px 6px;border-radius:4px;font-size:13px}
.warn{background:#2a1f10;border:1px solid #f76b15;padding:10px 14px;border-radius:8px;color:#ffd7b3}
footer{margin-top:32px;color:#9aa4b2;font-size:12px}
</style></head><body>");
    let _ = write!(
        h,
        "<h1>Kitten Multitools Auto Report</h1><div class=\"meta\">Generated on {} — {} v{}</div>",
        e(&r.generated_at),
        e(&r.tool),
        e(&r.version)
    );
    h.push_str("<div class=\"warn\">⚠️ Legal and educational use only. Passive analysis or analysis performed on a target authorized in writing. Findings are indicators to confirm.</div>");

    let _ = write!(
        h,
        "<div class=\"grid\"><div class=\"card\"><div class=\"n\">{}/100</div><div>Risk score</div></div>\
<div class=\"card critical\"><div class=\"n\">{}</div><div>Critical</div></div>\
<div class=\"card high\"><div class=\"n\">{}</div><div>High</div></div>\
<div class=\"card medium\"><div class=\"n\">{}</div><div>Medium</div></div>\
<div class=\"card low\"><div class=\"n\">{}</div><div>Low</div></div>\
<div class=\"card info\"><div class=\"n\">{}</div><div>Info</div></div></div>",
        r.summary.risk_score,
        r.summary.critical,
        r.summary.high,
        r.summary.medium,
        r.summary.low,
        r.summary.info
    );

    h.push_str("<h2>Prioritized findings</h2>");
    if r.findings.is_empty() {
        h.push_str("<p>No priority finding.</p>");
    }
    for f in &r.findings {
        let _ = write!(
            h,
            "<div class=\"finding {}\"><h4><span class=\"tag\">{}</span>{} <small style=\"color:#9aa4b2\">[{}]</small></h4>\
<div><b>Evidence:</b> {}</div><div><b>Recommendation:</b> {}</div></div>",
            sev_class(f.severity),
            e(f.severity.label()),
            e(&f.title),
            e(&f.category),
            e(&f.evidence),
            e(&f.recommendation)
        );
    }

    h.push_str("<h2>Enriched profile</h2><table>");
    let p = &r.profile;
    let rows: [(&str, String); 9] = [
        ("Names", p.names.join(", ")),
        ("Usernames", p.usernames.join(", ")),
        ("Emails", p.emails.join(", ")),
        ("Domains", p.domains.join(", ")),
        ("IPs", p.ips.join(", ")),
        ("Subdomains", p.subdomains.join(", ")),
        (
            "Open ports",
            p.open_ports
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        ("Public profiles", p.public_profiles.join(" ; ")),
        ("Phone", p.phone.clone().unwrap_or_default()),
    ];
    for (k, v) in rows {
        let _ = write!(
            h,
            "<tr><th>{}</th><td>{}</td></tr>",
            e(k),
            if v.is_empty() { "-".to_string() } else { e(&v) }
        );
    }
    h.push_str("</table>");

    if !p.pivots.is_empty() {
        h.push_str("<h3>Pivot chain</h3><ul>");
        for x in &p.pivots {
            let _ = write!(h, "<li>{}</li>", e(x));
        }
        h.push_str("</ul>");
    }

    h.push_str("<h2>OSINT</h2><ul>");
    if let Some(ip) = &r.osint.ip_info {
        let _ = write!(
            h,
            "<li><b>IP {} :</b> {} — {} ({}), source {}</li>",
            e(&ip.ip),
            e(&ip.org.clone().unwrap_or_else(|| "-".into())),
            e(&ip.loc.clone().unwrap_or_else(|| "-".into())),
            e(&ip.country.clone().unwrap_or_else(|| "-".into())),
            e(&ip.source)
        );
    }
    for hit in r.osint.username_hits.iter().filter(|x| x.found) {
        let _ = write!(
            h,
            "<li><b>Public profile:</b> {} — <code>{}</code></li>",
            e(&hit.site),
            e(&hit.url)
        );
    }
    for b in &r.osint.breaches {
        if b.checked {
            let _ = write!(
                h,
                "<li><b>Breaches {}:</b> {}</li>",
                e(&b.email),
                e(&if b.breaches.is_empty() {
                    "none".to_string()
                } else {
                    b.breaches
                        .iter()
                        .map(|x| x.name.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
            );
        } else {
            let _ = write!(
                h,
                "<li><b>Breaches {}:</b> not checked ({})</li>",
                e(&b.email),
                e(&b.note.clone().unwrap_or_default())
            );
        }
    }
    if let Some(ph) = &r.osint.phone {
        let _ = write!(
            h,
            "<li><b>Phone:</b> {} → {} (country: {})</li>",
            e(&ph.input),
            e(&ph.e164.clone().unwrap_or_else(|| "-".into())),
            e(&ph.country_hint.clone().unwrap_or_else(|| "-".into()))
        );
    }
    h.push_str("</ul>");
    if !r.osint.dorks.is_empty() {
        h.push_str("<h3>Suggested Google Dorks</h3><ul>");
        for d in &r.osint.dorks {
            let _ = write!(h, "<li><code>{}</code></li>", e(d));
        }
        h.push_str("</ul>");
    }

    h.push_str("<h2>Email analysis</h2>");
    if r.emails.is_empty() {
        h.push_str("<p>No email address analyzed.</p>");
    }
    for em in &r.emails {
        let _ = write!(h, "<h3>{}</h3><ul>", e(&em.address));
        let _ = write!(h, "<li>Valid syntax: {}</li>", em.syntax_valid);
        let mxs: Vec<String> = em
            .mx
            .iter()
            .map(|m| format!("{} ({})", m.host, m.priority))
            .collect();
        let _ = write!(
            h,
            "<li>MX : {}</li>",
            e(&if mxs.is_empty() {
                em.mx_error.clone().unwrap_or_else(|| "-".into())
            } else {
                mxs.join(", ")
            })
        );
        let _ = write!(
            h,
            "<li>SPF : {}</li><li>DMARC : {}</li>",
            e(&em.spf.clone().unwrap_or_else(|| "missing".into())),
            e(&if em.dmarc.found {
                format!(
                    "present (p={})",
                    em.dmarc.policy.clone().unwrap_or_else(|| "?".into())
                )
            } else {
                "missing".into()
            })
        );
        if let Some(sm) = &em.smtp {
            let _ = write!(
                h,
                "<li>SMTP {}: connected={}, RCPT accepted={}</li>",
                e(&sm.host),
                sm.connected,
                e(&sm
                    .rcpt_accepted
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "?".into()))
            );
        }
        if let Some(b) = &em.breaches {
            let _ = write!(
                h,
                "<li>Breaches: {}</li>",
                e(&if b.checked {
                    if b.breaches.is_empty() {
                        "none".to_string()
                    } else {
                        b.breaches
                            .iter()
                            .map(|x| x.name.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                } else {
                    format!("not checked ({})", b.note.clone().unwrap_or_default())
                })
            );
        }
        if !em.variants.is_empty() {
            let _ = write!(h, "<li>Variants: {}</li>", e(&em.variants.join(", ")));
        }
        h.push_str("</ul>");
    }

    h.push_str("<h2>Reconnaissance</h2>");
    if r.recons.is_empty() {
        h.push_str("<p>No reconnaissance performed (no domain or IP).</p>");
    }
    for rec in &r.recons {
        let _ = write!(
            h,
            "<h3>Target: {} — IP(s): {}</h3>",
            e(&rec.target),
            e(&if rec.ips.is_empty() {
                "-".to_string()
            } else {
                rec.ips.join(", ")
            })
        );
        if !rec.open_ports.is_empty() {
            h.push_str("<table><tr><th>IP</th><th>Port</th><th>Service</th><th>Banner</th></tr>");
            for pt in &rec.open_ports {
                let _ = write!(
                    h,
                    "<tr><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td></tr>",
                    e(&pt.ip),
                    pt.port,
                    e(&pt.protocol),
                    e(&pt.service),
                    e(pt.banner.as_deref().unwrap_or("-"))
                );
            }
            h.push_str("</table>");
        }
        if let Some(ht) = &rec.http {
            let _ = write!(
                h,
                "<ul><li><b>HTTP:</b> {} (status {}){}</li><li><b>Server:</b> {}</li><li><b>Technologies:</b> {}</li><li><b>Missing headers:</b> {}</li></ul>",
                e(&ht.url),
                ht.status,
                if ht.downgraded {
                    format!(
                        " — <b>redirect to HTTP:</b> {}",
                        e(&ht.final_url.clone().unwrap_or_default())
                    )
                } else {
                    String::new()
                },
                e(&ht.server.clone().unwrap_or_else(|| "-".into())),
                e(&if ht.technologies.is_empty() { "-".to_string() } else { ht.technologies.join(", ") }),
                e(&if ht.missing_headers.is_empty() { "none".to_string() } else { ht.missing_headers.join(", ") })
            );
        }
        if !rec.certs.is_empty() {
            h.push_str("<table><tr><th>Port</th><th>Issuer</th><th>Expiration</th><th>Days</th><th>Expired</th><th>Valid for this name</th></tr>");
            for c in &rec.certs {
                let _ = write!(
                    h,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    c.port,
                    e(&c.issuer),
                    e(&c.not_after),
                    c.days_left,
                    c.expired,
                    if c.trusted {
                        "yes".to_string()
                    } else {
                        format!(
                            "NO ({})",
                            e(c.verify_note.as_deref().unwrap_or("validation failed"))
                        )
                    }
                );
            }
            h.push_str("</table>");
        }
        if !rec.subdomains.is_empty() {
            let _ = write!(
                h,
                "<p><b>Subdomains ({}) :</b> {}</p>",
                rec.subdomains.len(),
                e(&rec.subdomains.join(", "))
            );
        }
    }

    h.push_str("<footer>Report generated by Kitten Multitools. Use on authorized targets only. This document is not an authorization to exploit.</footer></body></html>");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::auto::Summary;
    use crate::modules::osint::{OsintInput, OsintReport};
    use crate::modules::recon::{CertInfo, HttpInfo, OpenPort};
    use crate::modules::vuln::Finding;

    fn finding(sev: Severity, title: &str) -> Finding {
        Finding {
            title: title.to_string(),
            severity: sev,
            category: "test".into(),
            evidence: "preuve".into(),
            recommendation: "corriger".into(),
        }
    }

    fn sample_report() -> AutoReport {
        AutoReport {
            schema_version: REPORT_SCHEMA_VERSION,
            tool: "Kitten Multitools".into(),
            version: "0.1.0".into(),
            generated_at: "2026-01-01T00:00:00+00:00".into(),
            input: OsintInput::default(),
            profile: Default::default(),
            osint: OsintReport::default(),
            emails: vec![],
            recons: vec![],
            findings: vec![finding(Severity::High, "Titre <script>")],
            summary: Summary::default(),
        }
    }

    fn sample_scan() -> ReconReport {
        ReconReport {
            target: "example.com".into(),
            ips: vec!["1.2.3.4".into()],
            open_ports: vec![OpenPort {
                ip: "1.2.3.4".into(),
                port: 443,
                protocol: "tcp".into(),
                service: "https".into(),
                banner: None,
            }],
            subdomains: vec!["www.example.com".into()],
            http: Some(HttpInfo {
                url: "https://example.com/".into(),
                final_url: Some("http://example.com/".into()),
                downgraded: true,
                status: 200,
                server: Some("nginx".into()),
                powered_by: None,
                title: Some("Example".into()),
                technologies: vec!["Nginx".into()],
                headers: vec![],
                missing_headers: vec!["HSTS".into()],
            }),
            certs: vec![CertInfo {
                port: 443,
                subject: "CN=example.com".into(),
                issuer: "CA".into(),
                not_after: "2027-01-01".into(),
                days_left: 10,
                expired: false,
                trusted: false,
                verify_note: Some("UnknownIssuer".into()),
            }],
            notes: vec![],
        }
    }

    #[test]
    fn now_stamp_has_millisecond_precision() {
        let a = now_stamp();
        let b = now_stamp();
        assert_eq!(a.len(), 19, "format AAAAAMMJJ-HHMMSS-mmm: {a}");
        assert_eq!(&a[8..9], "-");
        assert_eq!(&a[15..16], "-");
        assert!(a.chars().filter(|c| c.is_ascii_digit()).count() >= 17);
        assert!(!b.is_empty());
    }

    #[test]
    fn md_cell_escapes_pipes_and_newlines() {
        assert_eq!(md_cell("a|b\nc\r"), "a\\|b c ");
    }

    #[test]
    fn html_escape_escapes_specials() {
        assert_eq!(html_escape("<a & \"b\">"), "&lt;a &amp; &quot;b&quot;&gt;");
    }

    #[test]
    fn auto_markdown_and_html_contain_findings_escaped() {
        let r = sample_report();
        let md = render_markdown(&r);
        assert!(md.contains("Kitten Multitools Auto Report"));
        assert!(md.contains("Titre <script>"));
        let html = render_html(&r);
        assert!(html.contains("Titre &lt;script&gt;"));
        assert!(!html.contains("Titre <script>"));
    }

    #[test]
    fn scan_markdown_contains_ports_certs_and_findings() {
        let recon = sample_scan();
        let findings = vec![finding(Severity::High, "Certificat TLS non valide")];
        let md = render_scan_markdown(&recon, &findings);
        assert!(md.contains("Kitten Multitools Scan Report"));
        assert!(md.contains("1.2.3.4"));
        assert!(md.contains("443/tcp"));
        assert!(md.contains("HTTPS to HTTP redirect"));
        assert!(md.contains("| NO |"));
        assert!(md.contains("www.example.com"));
        assert!(md.contains("Certificat TLS non valide"));
    }

    #[test]
    fn scan_html_renders_and_escapes() {
        let mut recon = sample_scan();
        recon.target = "example.com<script>".into();
        let findings = vec![finding(Severity::Low, "Constat <b>")];
        let html = render_scan_html(&recon, &findings);
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("Constat &lt;b&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("Valid for this name"));
    }

    #[test]
    fn hosts_reports_render_markdown_and_html() {
        let hosts = vec![HostResult {
            ip: "192.168.1.2".into(),
            open_ports: vec![OpenPort {
                ip: "192.168.1.2".into(),
                port: 22,
                protocol: "tcp".into(),
                service: "ssh".into(),
                banner: None,
            }],
        }];
        let md = render_hosts_markdown("192.168.1.0/30", &hosts);
        assert!(md.contains("Host Discovery"));
        assert!(md.contains("192.168.1.0/30"));
        assert!(md.contains("| 192.168.1.2 | 22/tcp ssh |"));
        let html = render_hosts_html("192.168.1.0/30<script>", &hosts);
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("22/tcp ssh"));
        let empty = render_hosts_markdown("10.0.0.0/30", &[]);
        assert!(empty.contains("No host online"));
    }

    #[test]
    fn schema_version_is_serialized() {
        let v = serde_json::to_value(sample_report()).unwrap();
        assert_eq!(
            v["schema_version"].as_u64(),
            Some(REPORT_SCHEMA_VERSION as u64)
        );
    }
}
