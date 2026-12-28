use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::config::Config;
use crate::modules::email::{self, EmailReport};
use crate::modules::osint::{self, OsintInput, OsintReport};
use crate::modules::recon::{self, ReconReport, ScanOptions};
use crate::modules::vuln::{self, Finding};
use crate::reporter::Reporter;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Profile {
    pub names: Vec<String>,
    pub usernames: Vec<String>,
    pub emails: Vec<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub subdomains: Vec<String>,
    pub open_ports: Vec<u16>,
    pub public_profiles: Vec<String>,
    pub phone: Option<String>,
    pub pivots: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total_findings: usize,
    pub risk_score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoReport {
    /// Version du format JSON (voir `report::REPORT_SCHEMA_VERSION`). 0 = ancien rapport.
    #[serde(default)]
    pub schema_version: u32,
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub input: OsintInput,
    pub profile: Profile,
    pub osint: OsintReport,
    pub emails: Vec<EmailReport>,
    pub recons: Vec<ReconReport>,
    pub findings: Vec<Finding>,
    pub summary: Summary,
}

/// Choix des phases du mode auto (`--only` / `--skip`) et parallélisme du scan.
#[derive(Debug, Clone, Copy)]
pub struct AutoOptions {
    pub do_osint: bool,
    pub do_emails: bool,
    pub do_recon: bool,
    pub do_vuln: bool,
    pub concurrency: Option<usize>,
}

impl Default for AutoOptions {
    fn default() -> Self {
        Self {
            do_osint: true,
            do_emails: true,
            do_recon: true,
            do_vuln: true,
            concurrency: None,
        }
    }
}

/// Mode auto : enchaîne OSINT -> emails -> domaine -> sous-domaines -> IP -> ports/doc ->
/// vulnérabilités, croise les résultats et produit un rapport priorisé.
/// Les phases désactivées via `AutoOptions` sont ignorées proprement.
pub async fn run(
    input: &OsintInput,
    opts: &AutoOptions,
    cfg: &Config,
    rep: &Reporter,
) -> AutoReport {
    let client = cfg.http_client();

    // ── Phase 1: OSINT ────────────────────────────────────────────────
    rep.progress(5, "Mode auto 1/6 — collecte OSINT");
    let mut osint = if opts.do_osint {
        osint::run_osint(input, cfg, rep, true).await
    } else {
        rep.warn("Mode auto : phase OSINT ignorée (--skip osint)");
        OsintReport {
            input: input.clone(),
            ..Default::default()
        }
    };

    let mut profile = Profile::default();
    if let Some(n) = &input.name {
        let n = n.trim();
        if !n.is_empty() {
            profile.names.push(n.to_string());
        }
    }
    if let Some(u) = &input.username {
        let u = u.trim().trim_start_matches('@').to_string();
        if !u.is_empty() {
            profile.usernames.push(u);
        }
    }
    if let Some(p) = &input.phone {
        profile.phone = Some(p.trim().to_string());
    }
    for h in osint.username_hits.iter().filter(|h| h.found) {
        profile
            .public_profiles
            .push(format!("{} ({})", h.site, h.url));
    }

    // ── Phase 2: emails (fourni + pseudo déduit) ─────────────────────
    rep.progress(25, "Mode auto 2/6 — analyse des emails");
    let mut emails: Vec<String> = Vec::new();
    if let Some(e) = &input.email {
        let e = e.trim().to_lowercase();
        if !e.is_empty() {
            emails.push(e);
        }
    }
    for e in &emails {
        if let Some(u) = osint::username_from_email(e) {
            if !profile.usernames.contains(&u) {
                profile.usernames.push(u);
            }
        }
    }
    profile.emails = emails.clone();

    let mut email_reports: Vec<EmailReport> = Vec::new();
    if opts.do_emails {
        for (i, e) in emails.iter().take(3).enumerate() {
            let r = email::run_email(e, cfg, rep, i < 2, true, true).await;
            email_reports.push(r);
        }
    } else {
        rep.warn("Mode auto : phase emails ignorée (--skip emails)");
    }

    // ── Phase 3: pivots domaine ───────────────────────────────────────
    let mut domains: Vec<String> = Vec::new();
    if let Some(d) = &input.domain {
        let d = d
            .trim()
            .trim_start_matches('.')
            .trim_start_matches("www.")
            .to_lowercase();
        if !d.is_empty() {
            domains.push(d);
        }
    }
    for e in &emails {
        let (_, d) = osint::split_email(e);
        if !d.is_empty() && !osint::is_free_email_domain(&d) && !domains.contains(&d) {
            domains.push(d);
        }
    }
    profile.domains = domains.clone();

    // ── Phase 4: reconnaissance de TOUS les domaines dérivés (+ IP fournie) ──
    rep.progress(45, "Mode auto 3/6 — reconnaissance");
    let mut scan_targets: Vec<String> = domains.iter().take(4).cloned().collect();
    if let Some(ip) = &input.ip {
        let ip = ip.trim().to_string();
        if !ip.is_empty() && !scan_targets.contains(&ip) {
            scan_targets.push(ip);
        }
    }

    let mut recons: Vec<ReconReport> = Vec::new();
    let mut scanned_ips: Vec<String> = Vec::new();
    if !opts.do_recon {
        rep.warn("Mode auto : phase reconnaissance ignorée (--skip recon)");
    } else {
        if scan_targets.is_empty() {
            rep.warn("Mode auto : ni domaine ni IP fournis — phase reconnaissance ignorée");
        }
        let scan_opts = ScanOptions {
            ports: "quick".into(),
            subdomains: true,
            http: true,
            timeout_secs: cfg.socket_timeout().min(10),
            concurrency: opts.concurrency,
            ..Default::default()
        };
        for (i, t) in scan_targets.iter().enumerate() {
            // Une IP fournie déjà couverte par la résolution d'un domaine n'est pas rescannée.
            if t.parse::<std::net::IpAddr>().is_ok() && scanned_ips.contains(t) {
                continue;
            }
            rep.progress(
                (45 + i * 8).min(76) as u8,
                format!("Mode auto 3/6 — reconnaissance {t}"),
            );
            let r = recon::run_scan(t, &scan_opts, cfg, rep).await;
            for sub in &r.subdomains {
                if !profile.subdomains.contains(sub) {
                    profile.subdomains.push(sub.clone());
                }
            }
            for p in &r.open_ports {
                if !profile.open_ports.contains(&p.port) {
                    profile.open_ports.push(p.port);
                }
            }
            profile.open_ports.sort_unstable();
            for ip in &r.ips {
                if !profile.ips.contains(ip) {
                    profile.ips.push(ip.clone());
                }
                if !scanned_ips.contains(ip) {
                    scanned_ips.push(ip.clone());
                }
            }
            recons.push(r);
        }
    }
    if let Some(ip) = &input.ip {
        let ip = ip.trim().to_string();
        if !ip.is_empty() && !profile.ips.contains(&ip) {
            profile.ips.push(ip);
        }
    }

    // Enrichissement: lookup de la première IP résolue s'il n'a pas déjà été fait.
    if osint.ip_info.is_none() {
        if let Some(ip) = profile.ips.first().cloned() {
            rep.progress(62, format!("Mode auto 4/6 — lookup IP {ip}"));
            match osint::ip_lookup(&client, cfg, &ip, rep).await {
                Ok(info) => osint.ip_info = Some(info),
                Err(e) => rep.warn(format!("Lookup IP {ip} échoué: {e}")),
            }
        }
    }

    // ── Phase 5: croisement / pivots ─────────────────────────────────
    rep.progress(70, "Mode auto 5/6 — croisement des résultats");
    let mut pivots: Vec<String> = osint.pivots.clone();
    for e in &emails {
        let (local, dom) = osint::split_email(e);
        if !local.is_empty() {
            pivots.push(format!("email:{e} -> pseudo potentiel:{local}"));
        }
        if !dom.is_empty() && !osint::is_free_email_domain(&dom) {
            pivots.push(format!("email:{e} -> domaine:{dom}"));
        }
    }
    for r in &recons {
        pivots.push(format!(
            "cible:{} -> {} sous-domaine(s) -> {} IP -> {} port(s) ouvert(s)",
            r.target,
            r.subdomains.len(),
            r.ips.len(),
            r.open_ports.len()
        ));
    }
    for ip in &profile.ips {
        let port_count = recons
            .iter()
            .flat_map(|r| r.open_ports.iter())
            .filter(|p| &p.ip == ip)
            .count();
        pivots.push(format!(
            "IP:{ip} -> {port_count} port(s) ouvert(s){}",
            match &osint.ip_info {
                Some(i) if i.ip == *ip => format!(
                    " — {} / {}",
                    i.org.clone().unwrap_or_else(|| "org ?".into()),
                    i.country.clone().unwrap_or_else(|| "pays ?".into())
                ),
                _ => String::new(),
            }
        ));
    }
    for p in &profile.public_profiles {
        pivots.push(format!("pseudo -> compte public:{p}"));
    }
    if let Some(ph) = &osint.phone {
        if ph.valid {
            pivots.push(format!(
                "téléphone:{} -> pays:{}",
                ph.input,
                ph.country_hint.clone().unwrap_or_else(|| "?".into())
            ));
        }
    }
    if !profile.public_profiles.is_empty() && !profile.emails.is_empty() {
        pivots.push(
            "pseudo confirmé -> vérifier la réutilisation de l'email sur les comptes publics trouvés"
                .to_string(),
        );
    }
    // Déduplication ordonnée
    let mut seen = BTreeSet::new();
    profile.pivots = pivots
        .into_iter()
        .filter(|p| seen.insert(p.clone()))
        .collect();

    // ── Phase 6: vulnérabilités ───────────────────────────────────────
    rep.progress(82, "Mode auto 6/6 — analyse des vulnérabilités");
    let mut findings: Vec<Finding> = Vec::new();
    if opts.do_vuln {
        for er in &email_reports {
            findings.extend(vuln::analyze_email(er));
        }
        for r in &recons {
            findings.extend(vuln::analyze_recon(r));
        }
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.title.cmp(&b.title))
                .then(a.evidence.cmp(&b.evidence))
        });
        findings.dedup_by(|a, b| a.title == b.title && a.evidence == b.evidence);
    } else {
        rep.warn("Mode auto : phase vulnérabilités ignorée (--skip vuln)");
    }

    let (critical, high, medium, low, info) = vuln::count_by_severity(&findings);
    let summary = Summary {
        critical,
        high,
        medium,
        low,
        info,
        total_findings: findings.len(),
        risk_score: vuln::risk_score(&findings),
    };

    rep.progress(100, "Mode auto terminé");
    AutoReport {
        schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
        tool: "Eldex Toolkit".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated_at: Utc::now().to_rfc3339(),
        input: input.clone(),
        profile,
        osint,
        emails: email_reports,
        recons,
        findings,
        summary,
    }
}

pub fn print_auto(r: &AutoReport) {
    println!();
    println!("╔══════════════════════════════════════════════════════════════════════╗");
    println!("║                    ELDEX AUTO — RAPPORT CONSOLIDÉ                    ║");
    println!("╚══════════════════════════════════════════════════════════════════════╝");
    println!("  Généré le     : {}", r.generated_at);
    println!("  Outil         : {} v{}", r.tool, r.version);
    println!(
        "  Score de risque: {}/100   Constats: {} (CRITIQUE {}, ÉLEVÉ {}, MOYEN {}, FAIBLE {}, INFO {})",
        r.summary.risk_score,
        r.summary.total_findings,
        r.summary.critical,
        r.summary.high,
        r.summary.medium,
        r.summary.low,
        r.summary.info
    );

    // Profil
    println!("\n=== PROFIL ENRICHI ===");
    let p = &r.profile;
    if !p.names.is_empty() {
        println!("  Noms             : {}", p.names.join(", "));
    }
    if !p.usernames.is_empty() {
        println!("  Pseudos          : {}", p.usernames.join(", "));
    }
    if !p.emails.is_empty() {
        println!("  Emails           : {}", p.emails.join(", "));
    }
    if !p.domains.is_empty() {
        println!("  Domaines         : {}", p.domains.join(", "));
    }
    if !p.ips.is_empty() {
        println!("  IPs              : {}", p.ips.join(", "));
    }
    if !p.subdomains.is_empty() {
        println!("  Sous-domaines    : {}", p.subdomains.join(", "));
    }
    if !p.open_ports.is_empty() {
        let ports: Vec<String> = p.open_ports.iter().map(|x| x.to_string()).collect();
        println!("  Ports ouverts    : {}", ports.join(", "));
    }
    if let Some(ph) = &p.phone {
        println!("  Téléphone        : {ph}");
    }
    if !p.public_profiles.is_empty() {
        println!("  Comptes publics  : {}", p.public_profiles.join(" ; "));
    }
    if !p.pivots.is_empty() {
        println!("\n  [Chaîne de pivots]");
        for x in &p.pivots {
            println!("    - {x}");
        }
    }

    // OSINT détail
    osint::print_osint(&r.osint);

    // Emails
    for e in &r.emails {
        email::print_email(e);
    }

    // Recon
    for rec in &r.recons {
        recon::print_recon(rec);
    }

    // Vulnérabilités
    vuln::print_findings(&r.findings, "VULNÉRABILITÉS POTENTIELLES PRIORISÉES");
    println!("  Rappel: ces constats sont des indices passifs, à confirmer manuellement.");
    println!("  N'exploitez rien sans autorisation écrite de la cible.\n");
}
