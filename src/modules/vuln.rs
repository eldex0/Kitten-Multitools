use serde::{Deserialize, Serialize};

use crate::modules::email::EmailReport;
use crate::modules::recon::ReconReport;

fn has_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 3,
            Severity::Medium => 8,
            Severity::High => 15,
            Severity::Critical => 25,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub title: String,
    pub severity: Severity,
    pub category: String,
    pub evidence: String,
    pub recommendation: String,
}

impl Finding {
    fn new(
        severity: Severity,
        category: &str,
        title: &str,
        evidence: impl Into<String>,
        recommendation: &str,
    ) -> Self {
        Self {
            title: title.to_string(),
            severity,
            category: category.to_string(),
            evidence: evidence.into(),
            recommendation: recommendation.to_string(),
        }
    }
}

/// Analyse les résultats de reconnaissance et produit des constats priorisés.
pub fn analyze_recon(recon: &ReconReport) -> Vec<Finding> {
    let mut out = Vec::new();

    // Ports sensibles
    for p in &recon.open_ports {
        let (sev, title, rec) = match p.port {
            23 => (
                Severity::High,
                "Open Telnet (port 23)",
                "Disable Telnet and use SSH with key authentication.",
            ),
            21 => (
                Severity::Medium,
                "Open FTP (port 21)",
                "Replace FTP with SFTP/FTPS and restrict allowed sources.",
            ),
            445 => (
                Severity::High,
                "Exposed SMB (port 445)",
                "Do not expose SMB to the Internet; filter and disable SMBv1.",
            ),
            3389 => (
                Severity::High,
                "Exposed RDP (port 3389)",
                "Put RDP behind a VPN, enable MFA and restrict by IP.",
            ),
            6379 => (
                Severity::Critical,
                "Exposed Redis (port 6379)",
                "Redis without authentication allows code execution. Bind it to 127.0.0.1 and enable requirepass.",
            ),
            27017 => (
                Severity::Critical,
                "Exposed MongoDB (port 27017)",
                "Enable authentication, bind MongoDB to localhost and filter the port.",
            ),
            11211 => (
                Severity::High,
                "Exposed Memcached (port 11211)",
                "Bind to 127.0.0.1 and block UDP/11211 from the Internet (DDoS amplification).",
            ),
            9200 => (
                Severity::High,
                "Exposed Elasticsearch (port 9200)",
                "Enable X-Pack security and restrict network access.",
            ),
            3306 => (
                Severity::Medium,
                "Exposed MySQL (port 3306)",
                "Restrict the database to a private network and remove unnecessary remote accounts.",
            ),
            5432 => (
                Severity::Medium,
                "Exposed PostgreSQL (port 5432)",
                "Restrict pg_hba.conf and do not expose the database to the Internet.",
            ),
            5900 => (
                Severity::High,
                "Exposed VNC (port 5900)",
                "Put VNC behind a VPN and enable a strong password.",
            ),
            5985 => (
                Severity::Medium,
                "Exposed WinRM (port 5985)",
                "Use WinRM over HTTPS (5986) behind a VPN or bastion.",
            ),
            1433 => (
                Severity::Medium,
                "Exposed MSSQL (port 1433)",
                "Restrict network access and disable the default sa account.",
            ),
            110 | 143 => (
                Severity::Low,
                "Cleartext mail (POP3/IMAP)",
                "Disable unencrypted POP3/IMAP and enforce TLS (993/995).",
            ),
            _ => continue,
        };
        out.push(Finding::new(
            sev,
            "ports",
            title,
            format!(
                "Port {}/{} open on {} ({}){}",
                p.port,
                p.protocol,
                p.ip,
                recon.target,
                p.banner
                    .as_ref()
                    .map(|b| format!(" — banner: {b}"))
                    .unwrap_or_default()
            ),
            rec,
        ));
    }

    // Versions obsolètes / bannières connues
    for p in &recon.open_ports {
        let Some(banner) = &p.banner else { continue };
        let b = banner.to_lowercase();

        let obsolete: Option<(Severity, &str, &str)> = if b.contains("vsftpd 2.3.4") {
            Some((
                Severity::Critical,
                "vsftpd 2.3.4 (known backdoor)",
                "Replace vsftpd with a recent version immediately.",
            ))
        } else if has_any(
            &b,
            &[
                "openssh_5.",
                "openssh_6.",
                "openssh_7.0",
                "openssh_7.1",
                "openssh_7.2",
                "openssh_7.3",
                "openssh_7.4",
            ],
        ) {
            Some((
                Severity::High,
                "Outdated OpenSSH",
                "Update OpenSSH and disable password authentication.",
            ))
        } else if b.contains("openssh_for_windows") {
            Some((
                Severity::Medium,
                "OpenSSH for Windows detected",
                "Check the version and patches, restrict access by IP.",
            ))
        } else if has_any(
            &b,
            &[
                "apache/2.2",
                "apache/2.4.1",
                "apache/2.4.2",
                "apache/2.4.3",
                "apache/2.4.4",
                "apache/2.4.5",
            ],
        ) {
            Some((
                Severity::High,
                "Outdated Apache HTTP Server",
                "Update Apache (>= recent 2.4.x) and remove unnecessary modules.",
            ))
        } else if has_any(
            &b,
            &[
                "nginx/1.1",
                "nginx/1.2",
                "nginx/1.3",
                "nginx/1.4",
                "nginx/1.5",
                "nginx/1.6",
                "nginx/1.8",
                "nginx/1.9",
                "nginx/1.10",
                "nginx/1.12",
                "nginx/1.14",
                "nginx/1.16",
                "nginx/1.18",
            ],
        ) {
            Some((
                Severity::Medium,
                "Outdated Nginx",
                "Update Nginx to the current stable branch.",
            ))
        } else if has_any(
            &b,
            &["microsoft-iis/5", "microsoft-iis/6", "microsoft-iis/7"],
        ) {
            Some((
                Severity::High,
                "Outdated Microsoft IIS",
                "Update Windows/IIS and disable unnecessary Web services.",
            ))
        } else if has_any(
            &b,
            &[
                "proftpd 1.3.0",
                "proftpd 1.3.1",
                "proftpd 1.3.2",
                "proftpd 1.3.3",
            ],
        ) {
            Some((
                Severity::High,
                "Outdated ProFTPD",
                "Update ProFTPD or replace it with SFTP.",
            ))
        } else {
            None
        };

        if let Some((sev, title, rec)) = obsolete {
            out.push(Finding::new(
                sev,
                "versions",
                title,
                format!("Port {}/{}: {banner}", p.port, p.protocol),
                rec,
            ));
        }
    }

    // En-têtes de sécurité manquants (HTTP)
    if let Some(http) = &recon.http {
        for missing in &http.missing_headers {
            let (sev, rec) = if missing.contains("HSTS") {
                (
                    Severity::Medium,
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                )
            } else if missing.contains("CSP") {
                (
                    Severity::Medium,
                    "Set a restrictive Content-Security-Policy (default-src 'self').",
                )
            } else if missing.contains("X-Frame-Options") {
                (
                    Severity::Medium,
                    "Add X-Frame-Options: DENY or frame-ancestors 'none' to prevent clickjacking.",
                )
            } else if missing.contains("X-Content-Type-Options") {
                (Severity::Low, "Add X-Content-Type-Options: nosniff.")
            } else {
                (Severity::Low, "Add the recommended security header.")
            };
            out.push(Finding::new(
                sev,
                "headers",
                &format!("Missing security header: {missing}"),
                format!("{} (statut HTTP {})", http.url, http.status),
                rec,
            ));
        }

        // Technologies / versions exposées
        if let Some(server) = &http.server {
            if server.chars().any(|c| c.is_ascii_digit()) {
                out.push(Finding::new(
                    Severity::Low,
                    "headers",
                    "Server version exposed",
                    format!("Server header: {server}"),
                    "Hide the version (server_tokens off for Nginx, ServerTokens Prod for Apache).",
                ));
            }
        }
        if let Some(pb) = &http.powered_by {
            out.push(Finding::new(
                Severity::Low,
                "headers",
                "Technology exposed via X-Powered-By",
                format!("X-Powered-By header: {pb}"),
                "Remove the X-Powered-By header.",
            ));
        }
        if http.url.starts_with("http://") && http.status > 0 {
            out.push(Finding::new(
                Severity::Medium,
                "encryption",
                "Unencrypted HTTP service",
                format!(
                    "{} reachable in clear text (HTTPS unavailable or failing)",
                    http.url
                ),
                "Enable HTTPS and redirect all HTTP traffic to HTTPS.",
            ));
        }
        if http.downgraded {
            out.push(Finding::new(
                Severity::Medium,
                "encryption",
                "HTTPS to HTTP redirect",
                format!(
                    "{} redirects to {} (unencrypted)",
                    http.url,
                    http.final_url.clone().unwrap_or_default()
                ),
                "Remove the redirect to HTTP and enable HSTS (includeSubDomains).",
            ));
        }
    }

    // Certificats TLS (un ou plusieurs ports)
    for c in &recon.certs {
        if !c.trusted {
            out.push(Finding::new(
                Severity::High,
                "tls",
                "TLS certificate not valid for this name",
                format!(
                    "{}:{} — {}",
                    recon.target,
                    c.port,
                    c.verify_note
                        .clone()
                        .unwrap_or_else(|| "validation failed".into())
                ),
                "Install a valid certificate for this name (full chain to a trusted authority, name included).",
            ));
        }
        if c.expired {
            out.push(Finding::new(
                Severity::Critical,
                "tls",
                "Expired TLS certificate",
                format!(
                    "Port {} — expired on {} ({} days left)",
                    c.port, c.not_after, c.days_left
                ),
                "Renew the certificate immediately and automate renewal (ACME).",
            ));
        } else if c.days_left <= 14 {
            out.push(Finding::new(
                Severity::High,
                "tls",
                "TLS certificate expiring soon",
                format!(
                    "Port {} — expires on {} ({} days left)",
                    c.port, c.not_after, c.days_left
                ),
                "Renew the certificate soon and automate renewal.",
            ));
        } else if c.days_left <= 30 {
            out.push(Finding::new(
                Severity::Medium,
                "tls",
                "TLS certificate near expiration",
                format!(
                    "Port {} — expires on {} ({} days left)",
                    c.port, c.not_after, c.days_left
                ),
                "Plan the certificate renewal.",
            ));
        }
    }

    out
}

/// Analyse un rapport email (SPF, DMARC, fuites, domaine jetable).
pub fn analyze_email(email: &EmailReport) -> Vec<Finding> {
    let mut out = Vec::new();
    if !email.syntax_valid {
        return out;
    }
    if let Some(b) = &email.breaches {
        if b.checked && !b.breaches.is_empty() {
            let names: Vec<String> = b.breaches.iter().map(|x| x.name.clone()).collect();
            out.push(Finding::new(
                Severity::High,
                "breaches",
                "Email address found in data breaches",
                format!("{} breach(es): {}", b.breaches.len(), names.join(", ")),
                "Change passwords of affected accounts, enable MFA and check for reuse.",
            ));
        }
    }
    // SPF/DMARC n'ont de sens que si le domaine accepte du courrier (MX présents).
    if !email.mx.is_empty() {
        if email.spf.is_none() {
            out.push(Finding::new(
                Severity::Medium,
                "email",
                "SPF missing",
                format!("No SPF record for {}", email.domain),
                "Publish an SPF record (v=spf1 ... -all) to limit sender spoofing.",
            ));
        }
        if !email.dmarc.found {
            out.push(Finding::new(
                Severity::Medium,
                "email",
                "DMARC missing",
                format!("No _dmarc record for {}", email.domain),
                "Publish a DMARC policy (p=quarantine then p=reject) with aggregate reporting.",
            ));
        } else if email.dmarc.policy.as_deref() == Some("none") {
            out.push(Finding::new(
                Severity::Low,
                "email",
                "DMARC in monitoring mode (p=none)",
                format!("_dmarc.{} : p=none", email.domain),
                "Move gradually to p=quarantine then p=reject.",
            ));
        }
    }
    if email.disposable {
        out.push(Finding::new(
            Severity::Low,
            "email",
            "Disposable email domain",
            format!("{} comes from a disposable service", email.address),
            "Block these domains in forms unless legitimately needed.",
        ));
    }
    if email.role_account {
        out.push(Finding::new(
            Severity::Info,
            "email",
            "Role/function account",
            format!("{} is a generic mailbox", email.address),
            "Protect these mailboxes with MFA and limit their use as a login identifier.",
        ));
    }
    out
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.category.cmp(&b.category))
    });
}

pub fn risk_score(findings: &[Finding]) -> u32 {
    let total: u32 = findings.iter().map(|f| f.severity.weight()).sum();
    total.min(100)
}

pub fn count_by_severity(findings: &[Finding]) -> (usize, usize, usize, usize, usize) {
    let mut c = (0, 0, 0, 0, 0); // critical, high, medium, low, info
    for f in findings {
        match f.severity {
            Severity::Critical => c.0 += 1,
            Severity::High => c.1 += 1,
            Severity::Medium => c.2 += 1,
            Severity::Low => c.3 += 1,
            Severity::Info => c.4 += 1,
        }
    }
    c
}

pub fn print_findings(findings: &[Finding], title: &str) {
    let mut sorted = findings.to_vec();
    sort_findings(&mut sorted);
    let (crit, high, med, low, info) = count_by_severity(&sorted);
    println!();
    println!("=== {title} ===");
    println!(
        "  Risk score: {}/100 — CRITICAL:{crit} HIGH:{high} MEDIUM:{med} LOW:{low} INFO:{info}",
        risk_score(&sorted)
    );
    if sorted.is_empty() {
        println!("  No obvious weakness detected in the collected data.");
    }
    for (i, f) in sorted.iter().enumerate() {
        println!();
        println!(
            "  {}. [{}][{}] {}",
            i + 1,
            f.severity.label(),
            f.category,
            f.title
        );
        println!("     Evidence       : {}", f.evidence);
        println!("     Recommendation : {}", f.recommendation);
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::recon::{CertInfo, HttpInfo, OpenPort};

    fn finding(sev: Severity, title: &str) -> Finding {
        Finding::new(sev, "test", title, "preuve", "corriger")
    }

    fn base_recon() -> ReconReport {
        ReconReport {
            target: "example.com".into(),
            ips: vec!["10.0.0.1".into()],
            ..Default::default()
        }
    }

    #[test]
    fn risk_score_sums_weights_and_caps_at_100() {
        assert_eq!(risk_score(&[]), 0);
        assert_eq!(
            risk_score(&[finding(Severity::Low, "a"), finding(Severity::Medium, "b")]),
            11
        );
        let many: Vec<Finding> = (0..5).map(|_| finding(Severity::Critical, "c")).collect();
        assert_eq!(risk_score(&many), 100);
    }

    #[test]
    fn sort_and_count_by_severity() {
        let mut list = vec![
            finding(Severity::Low, "l"),
            finding(Severity::Info, "i"),
            finding(Severity::Critical, "c"),
            finding(Severity::Medium, "m"),
            finding(Severity::High, "h"),
        ];
        sort_findings(&mut list);
        let sevs: Vec<Severity> = list.iter().map(|f| f.severity).collect();
        assert_eq!(
            sevs,
            vec![
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info
            ]
        );
        assert_eq!(count_by_severity(&list), (1, 1, 1, 1, 1));
    }

    #[test]
    fn sensitive_open_port_produces_finding_with_evidence() {
        let mut r = base_recon();
        r.open_ports = vec![OpenPort {
            ip: "10.0.0.1".into(),
            port: 6379,
            protocol: "tcp".into(),
            service: "redis".into(),
            banner: None,
        }];
        let out = analyze_recon(&r);
        let f = out
            .iter()
            .find(|f| f.title.contains("Redis"))
            .expect("constat Redis attendu");
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.evidence.contains("6379"), "{}", f.evidence);
        assert!(f.evidence.contains("10.0.0.1"), "{}", f.evidence);
    }

    #[test]
    fn untrusted_certificate_and_downgrade_produce_findings() {
        let mut r = base_recon();
        r.certs = vec![CertInfo {
            port: 8443,
            subject: "CN=example.com".into(),
            issuer: "CA".into(),
            not_after: "2027-01-01".into(),
            days_left: 100,
            expired: false,
            trusted: false,
            verify_note: Some("UnknownIssuer".into()),
        }];
        r.http = Some(HttpInfo {
            url: "https://example.com/".into(),
            final_url: Some("http://example.com/".into()),
            downgraded: true,
            status: 200,
            server: None,
            powered_by: None,
            title: None,
            technologies: vec![],
            headers: vec![],
            missing_headers: vec![],
        });
        let out = analyze_recon(&r);
        let cert = out
            .iter()
            .find(|f| f.title == "TLS certificate not valid for this name")
            .expect("constat certificat attendu");
        assert_eq!(cert.severity, Severity::High);
        assert!(cert.evidence.contains("8443") && cert.evidence.contains("UnknownIssuer"));
        let down = out
            .iter()
            .find(|f| f.title == "HTTPS to HTTP redirect")
            .expect("constat redirection attendu");
        assert_eq!(down.severity, Severity::Medium);
        assert!(down.evidence.contains("http://example.com/"));
    }

    #[test]
    fn expired_certificates_are_critical() {
        let mut r = base_recon();
        r.certs = vec![CertInfo {
            port: 443,
            subject: "CN=example.com".into(),
            issuer: "CA".into(),
            not_after: "2020-01-01".into(),
            days_left: -10,
            expired: true,
            trusted: true,
            verify_note: None,
        }];
        let out = analyze_recon(&r);
        let f = out
            .iter()
            .find(|f| f.title == "Expired TLS certificate")
            .expect("constat expiration attendu");
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.evidence.contains("443"));
    }

    #[test]
    fn missing_security_headers_produce_findings() {
        let mut r = base_recon();
        r.http = Some(HttpInfo {
            url: "https://example.com/".into(),
            final_url: None,
            downgraded: false,
            status: 200,
            server: None,
            powered_by: None,
            title: None,
            technologies: vec![],
            headers: vec![],
            missing_headers: vec![
                "Content-Security-Policy (CSP)".into(),
                "X-Content-Type-Options".into(),
            ],
        });
        let out = analyze_recon(&r);
        assert!(out.iter().any(|f| f.title
            == "Missing security header: Content-Security-Policy (CSP)"
            && f.severity == Severity::Medium));
        assert!(out.iter().any(
            |f| f.title == "Missing security header: X-Content-Type-Options"
                && f.severity == Severity::Low
        ));
    }
}
