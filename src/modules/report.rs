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
    std::fs::write(&path, text)
        .with_context(|| format!("Écriture impossible: {}", path.display()))?;
    Ok(path)
}

pub fn save_text(text: &str, name: &str, cfg: &Config) -> Result<PathBuf> {
    let path = reports_dir(cfg).join(name);
    std::fs::write(&path, text)
        .with_context(|| format!("Écriture impossible: {}", path.display()))?;
    Ok(path)
}

fn sev_badge(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "🔴 CRITIQUE",
        Severity::High => "🟠 ÉLEVÉ",
        Severity::Medium => "🟡 MOYEN",
        Severity::Low => "🔵 FAIBLE",
        Severity::Info => "⚪ INFO",
    }
}

/// Rend un rapport du mode auto en Markdown.
pub fn render_markdown(r: &AutoReport) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Rapport Kitten Multitools Auto\n");
    let _ = writeln!(s, "- **Généré le** : {}", r.generated_at);
    let _ = writeln!(s, "- **Outil** : {} v{}", r.tool, r.version);
    let _ = writeln!(s, "- **Score de risque** : {}/100", r.summary.risk_score);
    let _ = writeln!(
        s,
        "- **Constats** : {} (critique {}, élevé {}, moyen {}, faible {}, info {})\n",
        r.summary.total_findings,
        r.summary.critical,
        r.summary.high,
        r.summary.medium,
        r.summary.low,
        r.summary.info
    );
    let _ = writeln!(
        s,
        "> ⚠️ Usage légal et éducatif uniquement. Analyse passive ou réalisée sur cible autorisée.\n"
    );

    let _ = writeln!(s, "## 1. Synthèse priorisée\n");
    if r.findings.is_empty() {
        let _ = writeln!(s, "_Aucun constat prioritaire._\n");
    } else {
        let _ = writeln!(
            s,
            "| # | Gravité | Catégorie | Constat | Preuve | Recommandation |"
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

    let _ = writeln!(s, "## 2. Profil enrichi\n");
    let p = &r.profile;
    let list = |title: &str, items: &[String]| -> String {
        if items.is_empty() {
            format!("- **{title}** : -\n")
        } else {
            format!("- **{title}** : {}\n", items.join(", "))
        }
    };
    s.push_str(&list("Noms", &p.names));
    s.push_str(&list("Pseudos", &p.usernames));
    s.push_str(&list("Emails", &p.emails));
    s.push_str(&list("Domaines", &p.domains));
    s.push_str(&list("IPs", &p.ips));
    s.push_str(&list("Sous-domaines", &p.subdomains));
    let ports: Vec<String> = p.open_ports.iter().map(|x| x.to_string()).collect();
    s.push_str(&list("Ports ouverts", &ports));
    s.push_str(&list("Comptes publics", &p.public_profiles));
    let _ = writeln!(
        s,
        "- **Téléphone** : {}\n",
        p.phone.clone().unwrap_or_else(|| "-".into())
    );

    if !p.pivots.is_empty() {
        let _ = writeln!(s, "### Chaîne de pivots\n");
        for x in &p.pivots {
            let _ = writeln!(s, "- {x}");
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 3. OSINT\n");
    if let Some(ip) = &r.osint.ip_info {
        let _ = writeln!(
            s,
            "- **IP** : {} — hôte {}, localisation {} {} {}, organisation {}, source {}\n",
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
        let _ = writeln!(s, "- **Comptes publics** : aucun trouvé\n");
    } else {
        let _ = writeln!(s, "- **Comptes publics** :");
        for h in hits {
            let _ = writeln!(s, "  - {} : {}", h.site, h.url);
        }
        let _ = writeln!(s);
    }
    for b in &r.osint.breaches {
        if b.checked {
            let _ = writeln!(
                s,
                "- **Fuites pour {}** : {} ({})",
                b.email,
                if b.breaches.is_empty() {
                    "aucune".to_string()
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
                "- **Fuites pour {}** : non vérifié ({})",
                b.email,
                b.note.clone().unwrap_or_default()
            );
        }
    }
    if let Some(ph) = &r.osint.phone {
        let _ = writeln!(
            s,
            "- **Téléphone** : {} → {} (valide: {}, pays: {})",
            ph.input,
            ph.e164.clone().unwrap_or_else(|| "-".into()),
            ph.valid,
            ph.country_hint.clone().unwrap_or_else(|| "-".into())
        );
    }
    if let Some(n) = &r.osint.input.name {
        let _ = writeln!(s, "- **Nom analysé** : {n}");
    }
    let _ = writeln!(s);
    if !r.osint.dorks.is_empty() {
        let _ = writeln!(s, "### Google Dorks suggérés\n");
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

    let _ = writeln!(s, "## 4. Analyse email\n");
    if r.emails.is_empty() {
        let _ = writeln!(s, "_Aucune adresse email analysée._\n");
    }
    for e in &r.emails {
        let _ = writeln!(s, "### {}\n", e.address);
        let _ = writeln!(s, "- Syntaxe valide : {}", e.syntax_valid);
        if let Some(err) = &e.syntax_error {
            let _ = writeln!(s, "- Erreur syntaxe : {err}");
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
            e.spf.clone().unwrap_or_else(|| "absent".into())
        );
        let _ = writeln!(
            s,
            "- DMARC : {}",
            if e.dmarc.found {
                format!(
                    "présent (p={})",
                    e.dmarc.policy.clone().unwrap_or_else(|| "?".into())
                )
            } else {
                "absent".into()
            }
        );
        match &e.smtp {
            Some(sm) => {
                let _ = writeln!(
                    s,
                    "- SMTP {} : connecté={}, RCPT accepté={} {}",
                    sm.host,
                    sm.connected,
                    sm.rcpt_accepted
                        .map(|b| b.to_string())
                        .unwrap_or_else(|| "?".into()),
                    sm.error.clone().unwrap_or_default()
                );
            }
            None => {
                let _ = writeln!(s, "- SMTP : non testé");
            }
        }
        if let Some(b) = &e.breaches {
            let _ = writeln!(
                s,
                "- Fuites : {}",
                if b.checked {
                    if b.breaches.is_empty() {
                        "aucune".to_string()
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
                    format!("non vérifié ({})", b.note.clone().unwrap_or_default())
                }
            );
        }
        let _ = writeln!(
            s,
            "- Jetable : {} | Compte de rôle : {}",
            e.disposable, e.role_account
        );
        if !e.variants.is_empty() {
            let _ = writeln!(s, "- Variantes : {}", e.variants.join(", "));
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 5. Reconnaissance\n");
    if r.recons.is_empty() {
        let _ = writeln!(s, "_Aucune reconnaissance réalisée (ni domaine ni IP)._");
        let _ = writeln!(s);
    }
    for rec in &r.recons {
        let _ = writeln!(s, "### Cible : {}\n", rec.target);
        let _ = writeln!(
            s,
            "- IP(s) : {}\n",
            if rec.ips.is_empty() {
                "-".into()
            } else {
                rec.ips.join(", ")
            }
        );
        if !rec.open_ports.is_empty() {
            let _ = writeln!(s, "#### Ports ouverts\n");
            let _ = writeln!(s, "| IP | Port | Service | Bannière |");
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
            let _ = writeln!(s, "- Statut : {}", h.status);
            let _ = writeln!(
                s,
                "- Serveur : {}",
                h.server.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(
                s,
                "- X-Powered-By : {}",
                h.powered_by.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(
                s,
                "- Titre : {}",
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
                "- En-têtes de sécurité manquants : {}",
                if h.missing_headers.is_empty() {
                    "aucun".into()
                } else {
                    h.missing_headers.join(", ")
                }
            );
            if h.downgraded {
                let _ = writeln!(
                    s,
                    "- ALERTE : redirection HTTPS vers HTTP ({})",
                    h.final_url.clone().unwrap_or_default()
                );
            }
            let _ = writeln!(s);
        }
        if !rec.certs.is_empty() {
            let _ = writeln!(s, "#### Certificats TLS\n");
            let _ = writeln!(s, "| Port | Sujet | Émetteur | Expiration | Jours restants | Expiré | Valide pour ce nom |");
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
                        "oui".to_string()
                    } else {
                        format!(
                            "NON ({})",
                            c.verify_note
                                .clone()
                                .unwrap_or_else(|| "validation échouée".into())
                        )
                    }
                );
            }
            let _ = writeln!(s);
        }
        if !rec.subdomains.is_empty() {
            let _ = writeln!(s, "#### Sous-domaines ({})\n", rec.subdomains.len());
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
        "*Rapport généré par Kitten Multitools. Les constats sont des indices passifs à confirmer. Utilisation sur cibles autorisées uniquement.*"
    );
    s
}

/// Rend un rapport de scan (`eldx scan`) en Markdown.
pub fn render_scan_markdown(recon: &ReconReport, findings: &[Finding]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Rapport Kitten Multitools Scan\n");
    let _ = writeln!(s, "- **Cible** : {}", recon.target);
    let _ = writeln!(
        s,
        "- **IP(s)** : {}",
        if recon.ips.is_empty() {
            "-".to_string()
        } else {
            recon.ips.join(", ")
        }
    );
    let _ = writeln!(
        s,
        "- **Score de risque** : {}/100",
        vuln::risk_score(findings)
    );
    let _ = writeln!(s, "- **Constats** : {}\n", findings.len());
    let _ = writeln!(
        s,
        "> ⚠️ Usage légal et éducatif uniquement. Analyse passive ou réalisée sur cible autorisée.\n"
    );

    let _ = writeln!(s, "## 1. Synthèse priorisée\n");
    if findings.is_empty() {
        let _ = writeln!(s, "_Aucun constat prioritaire._\n");
    } else {
        let _ = writeln!(
            s,
            "| # | Gravité | Catégorie | Constat | Preuve | Recommandation |"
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

    let _ = writeln!(s, "## 2. Ports ouverts\n");
    if recon.open_ports.is_empty() {
        let _ = writeln!(s, "_Aucun port ouvert détecté._\n");
    } else {
        let _ = writeln!(s, "| IP | Port | Service | Bannière |");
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
                let _ = writeln!(s, "- **URL finale** : {u}");
            }
            if h.downgraded {
                let _ = writeln!(s, "- **⚠️ Redirection HTTPS vers HTTP**");
            }
            let _ = writeln!(s, "- **Statut** : {}", h.status);
            let _ = writeln!(
                s,
                "- **Serveur** : {}",
                h.server.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(
                s,
                "- **Titre** : {}",
                h.title.clone().unwrap_or_else(|| "-".into())
            );
            let _ = writeln!(s, "- **Technologies** : {}", h.technologies.join(", "));
            let _ = writeln!(
                s,
                "- **En-têtes manquants** : {}\n",
                if h.missing_headers.is_empty() {
                    "-".to_string()
                } else {
                    h.missing_headers.join(", ")
                }
            );
        }
        None => {
            let _ = writeln!(s, "_Aucune réponse HTTP._\n");
        }
    }

    let _ = writeln!(s, "## 4. Certificats TLS\n");
    if recon.certs.is_empty() {
        let _ = writeln!(s, "_Aucun certificat récupéré._\n");
    } else {
        let _ = writeln!(
            s,
            "| Port | Sujet | Émetteur | Expiration | Jours restants | Expiré | Valide pour ce nom |"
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
                if c.trusted { "oui" } else { "NON" }
            );
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 5. Sous-domaines\n");
    if recon.subdomains.is_empty() {
        let _ = writeln!(s, "_Aucun sous-domaine trouvé._\n");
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
        "*Rapport généré par Kitten Multitools. Les constats sont des indices passifs à confirmer. Utilisation sur cibles autorisées uniquement.*"
    );
    s
}

/// Rend un rapport de scan (`eldx scan`) en HTML autonome.
pub fn render_scan_html(recon: &ReconReport, findings: &[Finding]) -> String {
    let e = |x: &str| html_escape(x);
    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"fr\"><head><meta charset=\"utf-8\">");
    let _ = write!(
        h,
        "<title>Kitten Multitools Scan — {}</title>",
        e(&recon.target)
    );
    h.push_str("<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1117;color:#e6e6e6;margin:0;padding:32px;line-height:1.5}h1,h2{color:#7ee7ff}.meta{color:#9aa4b2;font-size:14px;margin-bottom:24px}table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #2a3140;padding:6px 10px;text-align:left;font-size:14px}th{background:#1d2330}.warn{background:#2a1f10;border:1px solid #f76b15;padding:10px 14px;border-radius:8px;color:#ffd7b3}.finding{background:#181c26;border-radius:8px;padding:10px 14px;margin:8px 0}.tag{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;margin-right:8px;background:#2a3140}footer{margin-top:32px;color:#9aa4b2;font-size:12px}</style></head><body>");
    let _ = write!(
        h,
        "<h1>Rapport Kitten Multitools Scan</h1><div class=\"meta\">Cible : {} — score {}/100 — {} constat(s)</div>",
        e(&recon.target),
        vuln::risk_score(findings),
        findings.len()
    );
    h.push_str("<div class=\"warn\">⚠️ Usage légal et éducatif uniquement. Analyse passive ou réalisée sur cible autorisée.</div>");

    h.push_str("<h2>Constats priorisés</h2>");
    if findings.is_empty() {
        h.push_str("<p>Aucun constat prioritaire.</p>");
    }
    for f in findings {
        let _ = write!(
            h,
            "<div class=\"finding {}\"><div><span class=\"tag\">{}</span>{} <small>[{}]</small></div><div><b>Preuve :</b> {}</div><div><b>Recommandation :</b> {}</div></div>",
            sev_class(f.severity),
            e(f.severity.label()),
            e(&f.title),
            e(&f.category),
            e(&f.evidence),
            e(&f.recommendation)
        );
    }

    h.push_str("<h2>Ports ouverts</h2>");
    if recon.open_ports.is_empty() {
        h.push_str("<p>Aucun port ouvert détecté.</p>");
    } else {
        h.push_str("<table><tr><th>IP</th><th>Port</th><th>Service</th><th>Bannière</th></tr>");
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
                "<p><b>URL :</b> {}<br><b>Statut :</b> {}<br><b>Serveur :</b> {}<br><b>Titre :</b> {}<br><b>Technologies :</b> {}</p>",
                e(&info.url),
                info.status,
                e(info.server.as_deref().unwrap_or("-")),
                e(info.title.as_deref().unwrap_or("-")),
                e(&info.technologies.join(", "))
            );
            if let Some(u) = &info.final_url {
                let _ = write!(h, "<p><b>URL finale :</b> {}</p>", e(u));
            }
            if info.downgraded {
                h.push_str("<p class=\"warn\">⚠️ Redirection HTTPS vers HTTP détectée.</p>");
            }
        }
        None => h.push_str("<p>Aucune réponse HTTP.</p>"),
    }

    h.push_str("<h2>Certificats TLS</h2>");
    if recon.certs.is_empty() {
        h.push_str("<p>Aucun certificat récupéré.</p>");
    } else {
        h.push_str("<table><tr><th>Port</th><th>Sujet</th><th>Émetteur</th><th>Expiration</th><th>Jours</th><th>Expiré</th><th>Valide pour ce nom</th></tr>");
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
                if c.trusted { "oui" } else { "NON" }
            );
        }
        h.push_str("</table>");
    }

    let _ = write!(h, "<h2>Sous-domaines ({})</h2>", recon.subdomains.len());
    if recon.subdomains.is_empty() {
        h.push_str("<p>Aucun sous-domaine trouvé.</p>");
    } else {
        let _ = write!(h, "<p>{}</p>", e(&recon.subdomains.join(", ")));
    }

    h.push_str("<footer>Rapport généré par Kitten Multitools. Utilisation sur cibles autorisées uniquement. Ce document ne constitue pas une autorisation d'exploitation.</footer></body></html>");
    h
}

/// Rapport Markdown d'une découverte d'hôtes (`scan --hosts`).
pub fn render_hosts_markdown(cidr: &str, hosts: &[HostResult]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Rapport Kitten Multitools — Découverte d'hôtes\n");
    let _ = writeln!(s, "- **Réseau** : {cidr}");
    let _ = writeln!(s, "- **Hôtes en ligne** : {}\n", hosts.len());
    let _ = writeln!(
        s,
        "> ⚠️ Usage légal et éducatif uniquement. Analyse réalisée sur cible autorisée.\n"
    );
    let _ = writeln!(s, "## Hôtes en ligne\n");
    if hosts.is_empty() {
        let _ = writeln!(s, "_Aucun hôte en ligne détecté._\n");
        return s;
    }
    let _ = writeln!(s, "| IP | Ports ouverts |");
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
    h.push_str("<!DOCTYPE html>\n<html lang=\"fr\"><head><meta charset=\"utf-8\">");
    h.push_str("<title>Kitten Multitools — Découverte d'hôtes</title>");
    h.push_str("<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1117;color:#e6e6e6;margin:0;padding:32px;line-height:1.5}h1,h2{color:#7ee7ff}.meta{color:#9aa4b2;font-size:14px;margin-bottom:24px}table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #2a3140;padding:6px 10px;text-align:left;font-size:14px}th{background:#1d2330}.warn{background:#2a1f10;border:1px solid #f76b15;padding:10px 14px;border-radius:8px;color:#ffd7b3}</style></head><body>");
    let _ = write!(
        h,
        "<h1>Découverte d'hôtes</h1><div class=\"meta\">Réseau : {} — {} hôte(s) en ligne</div>",
        e(cidr),
        hosts.len()
    );
    h.push_str("<div class=\"warn\">⚠️ Usage légal et éducatif uniquement. Analyse réalisée sur cible autorisée.</div>");
    h.push_str("<h2>Hôtes en ligne</h2>");
    if hosts.is_empty() {
        h.push_str("<p>Aucun hôte en ligne détecté.</p>");
    } else {
        h.push_str("<table><tr><th>IP</th><th>Ports ouverts</th></tr>");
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
    h.push_str("<!DOCTYPE html>\n<html lang=\"fr\"><head><meta charset=\"utf-8\">");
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
        "<h1>Rapport Kitten Multitools Auto</h1><div class=\"meta\">Généré le {} — {} v{}</div>",
        e(&r.generated_at),
        e(&r.tool),
        e(&r.version)
    );
    h.push_str("<div class=\"warn\">⚠️ Usage légal et éducatif uniquement. Analyse passive ou réalisée sur cible autorisée par écrit. Les constats sont des indices à confirmer.</div>");

    let _ = write!(
        h,
        "<div class=\"grid\"><div class=\"card\"><div class=\"n\">{}/100</div><div>Score de risque</div></div>\
<div class=\"card critical\"><div class=\"n\">{}</div><div>Critique</div></div>\
<div class=\"card high\"><div class=\"n\">{}</div><div>Élevé</div></div>\
<div class=\"card medium\"><div class=\"n\">{}</div><div>Moyen</div></div>\
<div class=\"card low\"><div class=\"n\">{}</div><div>Faible</div></div>\
<div class=\"card info\"><div class=\"n\">{}</div><div>Info</div></div></div>",
        r.summary.risk_score,
        r.summary.critical,
        r.summary.high,
        r.summary.medium,
        r.summary.low,
        r.summary.info
    );

    h.push_str("<h2>Constats priorisés</h2>");
    if r.findings.is_empty() {
        h.push_str("<p>Aucun constat prioritaire.</p>");
    }
    for f in &r.findings {
        let _ = write!(
            h,
            "<div class=\"finding {}\"><h4><span class=\"tag\">{}</span>{} <small style=\"color:#9aa4b2\">[{}]</small></h4>\
<div><b>Preuve :</b> {}</div><div><b>Recommandation :</b> {}</div></div>",
            sev_class(f.severity),
            e(f.severity.label()),
            e(&f.title),
            e(&f.category),
            e(&f.evidence),
            e(&f.recommendation)
        );
    }

    h.push_str("<h2>Profil enrichi</h2><table>");
    let p = &r.profile;
    let rows: [(&str, String); 9] = [
        ("Noms", p.names.join(", ")),
        ("Pseudos", p.usernames.join(", ")),
        ("Emails", p.emails.join(", ")),
        ("Domaines", p.domains.join(", ")),
        ("IPs", p.ips.join(", ")),
        ("Sous-domaines", p.subdomains.join(", ")),
        (
            "Ports ouverts",
            p.open_ports
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        ("Comptes publics", p.public_profiles.join(" ; ")),
        ("Téléphone", p.phone.clone().unwrap_or_default()),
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
        h.push_str("<h3>Chaîne de pivots</h3><ul>");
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
            "<li><b>Compte public :</b> {} — <code>{}</code></li>",
            e(&hit.site),
            e(&hit.url)
        );
    }
    for b in &r.osint.breaches {
        if b.checked {
            let _ = write!(
                h,
                "<li><b>Fuites {} :</b> {}</li>",
                e(&b.email),
                e(&if b.breaches.is_empty() {
                    "aucune".to_string()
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
                "<li><b>Fuites {} :</b> non vérifié ({})</li>",
                e(&b.email),
                e(&b.note.clone().unwrap_or_default())
            );
        }
    }
    if let Some(ph) = &r.osint.phone {
        let _ = write!(
            h,
            "<li><b>Téléphone :</b> {} → {} (pays : {})</li>",
            e(&ph.input),
            e(&ph.e164.clone().unwrap_or_else(|| "-".into())),
            e(&ph.country_hint.clone().unwrap_or_else(|| "-".into()))
        );
    }
    h.push_str("</ul>");
    if !r.osint.dorks.is_empty() {
        h.push_str("<h3>Google Dorks suggérés</h3><ul>");
        for d in &r.osint.dorks {
            let _ = write!(h, "<li><code>{}</code></li>", e(d));
        }
        h.push_str("</ul>");
    }

    h.push_str("<h2>Analyse email</h2>");
    if r.emails.is_empty() {
        h.push_str("<p>Aucune adresse email analysée.</p>");
    }
    for em in &r.emails {
        let _ = write!(h, "<h3>{}</h3><ul>", e(&em.address));
        let _ = write!(h, "<li>Syntaxe valide : {}</li>", em.syntax_valid);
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
            e(&em.spf.clone().unwrap_or_else(|| "absent".into())),
            e(&if em.dmarc.found {
                format!(
                    "présent (p={})",
                    em.dmarc.policy.clone().unwrap_or_else(|| "?".into())
                )
            } else {
                "absent".into()
            })
        );
        if let Some(sm) = &em.smtp {
            let _ = write!(
                h,
                "<li>SMTP {} : connecté={}, RCPT accepté={}</li>",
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
                "<li>Fuites : {}</li>",
                e(&if b.checked {
                    if b.breaches.is_empty() {
                        "aucune".to_string()
                    } else {
                        b.breaches
                            .iter()
                            .map(|x| x.name.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                } else {
                    format!("non vérifié ({})", b.note.clone().unwrap_or_default())
                })
            );
        }
        if !em.variants.is_empty() {
            let _ = write!(h, "<li>Variantes : {}</li>", e(&em.variants.join(", ")));
        }
        h.push_str("</ul>");
    }

    h.push_str("<h2>Reconnaissance</h2>");
    if r.recons.is_empty() {
        h.push_str("<p>Aucune reconnaissance réalisée (ni domaine ni IP).</p>");
    }
    for rec in &r.recons {
        let _ = write!(
            h,
            "<h3>Cible : {} — IP(s) : {}</h3>",
            e(&rec.target),
            e(&if rec.ips.is_empty() {
                "-".to_string()
            } else {
                rec.ips.join(", ")
            })
        );
        if !rec.open_ports.is_empty() {
            h.push_str("<table><tr><th>IP</th><th>Port</th><th>Service</th><th>Bannière</th></tr>");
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
                "<ul><li><b>HTTP :</b> {} (statut {}){}</li><li><b>Serveur :</b> {}</li><li><b>Technologies :</b> {}</li><li><b>En-têtes manquants :</b> {}</li></ul>",
                e(&ht.url),
                ht.status,
                if ht.downgraded {
                    format!(
                        " — <b>redirection vers HTTP :</b> {}",
                        e(&ht.final_url.clone().unwrap_or_default())
                    )
                } else {
                    String::new()
                },
                e(&ht.server.clone().unwrap_or_else(|| "-".into())),
                e(&if ht.technologies.is_empty() { "-".to_string() } else { ht.technologies.join(", ") }),
                e(&if ht.missing_headers.is_empty() { "aucun".to_string() } else { ht.missing_headers.join(", ") })
            );
        }
        if !rec.certs.is_empty() {
            h.push_str("<table><tr><th>Port</th><th>Émetteur</th><th>Expiration</th><th>Jours</th><th>Expiré</th><th>Valide pour ce nom</th></tr>");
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
                        "oui".to_string()
                    } else {
                        format!(
                            "NON ({})",
                            e(c.verify_note.as_deref().unwrap_or("validation échouée"))
                        )
                    }
                );
            }
            h.push_str("</table>");
        }
        if !rec.subdomains.is_empty() {
            let _ = write!(
                h,
                "<p><b>Sous-domaines ({}) :</b> {}</p>",
                rec.subdomains.len(),
                e(&rec.subdomains.join(", "))
            );
        }
    }

    h.push_str("<footer>Rapport généré par Kitten Multitools. Utilisation sur cibles autorisées uniquement. Ce document ne constitue pas une autorisation d'exploitation.</footer></body></html>");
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
        assert!(md.contains("Rapport Kitten Multitools Auto"));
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
        assert!(md.contains("Rapport Kitten Multitools Scan"));
        assert!(md.contains("1.2.3.4"));
        assert!(md.contains("443/tcp"));
        assert!(md.contains("Redirection HTTPS vers HTTP"));
        assert!(md.contains("| NON |"));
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
        assert!(html.contains("Valide pour ce nom"));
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
        assert!(md.contains("Découverte d'hôtes"));
        assert!(md.contains("192.168.1.0/30"));
        assert!(md.contains("| 192.168.1.2 | 22/tcp ssh |"));
        let html = render_hosts_html("192.168.1.0/30<script>", &hosts);
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("22/tcp ssh"));
        let empty = render_hosts_markdown("10.0.0.0/30", &[]);
        assert!(empty.contains("Aucun hôte en ligne"));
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
