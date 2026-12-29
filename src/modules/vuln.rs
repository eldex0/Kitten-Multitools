use serde::{Deserialize, Serialize};

#[cfg(test)]
use crate::modules::email::EmailReport;
use crate::modules::recon::ReconReport;

pub const NOTICE: &str = "Heuristic findings require manual verification. They do not prove a vulnerability or compromise. Scores are indicative only. Missing results do not establish safety.";
pub fn notice() -> String {
    NOTICE.into()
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

/// How strong the observation behind a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Name or pattern heuristic: a lead to verify.
    Clue,
    /// Strong indication, but indirect or third-party data.
    #[default]
    Probable,
    /// Observed directly (header, port, DNS answer, certificate).
    Confirmed,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Clue => "CLUE",
            Confidence::Probable => "PROBABLE",
            Confidence::Confirmed => "CONFIRMED",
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
    #[serde(default)]
    pub confidence: Confidence,
    /// Exact rule that produced this finding (shown with --explain).
    #[serde(default)]
    pub rule: String,
}

fn rule_for(category: &str, title: &str) -> String {
    match category {
        "ports" => "TCP connect succeeded twice on this port, which is in the sensitive-service list. A reachable port does not prove which service runs.".into(),
        "headers" if title.starts_with("Missing security header") => {
            "The HTTP response has a 2xx status, and the header named in the title is absent.".into()
        }
        "headers" if title.contains("server version") => {
            "The Server response header contains at least one ASCII digit.".into()
        }
        "headers" if title.contains("X-Powered-By") => {
            "An X-Powered-By response header is present.".into()
        }
        "encryption" if title.contains("Unencrypted") => {
            "The audited URL uses the http:// scheme and answered with a non-zero status.".into()
        }
        "encryption" => "The HTTPS URL redirected to an http:// URL.".into(),
        "tls" if title.contains("validation failed") => {
            "TLS certificate verification failed while building the chain for this name.".into()
        }
        "tls" if title.contains("Expired") => {
            "The certificate not-after date is in the past.".into()
        }
        "tls" if title.contains("expiring soon") => "Certificate days_left is between 0 and 14.".into(),
        "tls" => "Certificate days_left is between 15 and 30.".into(),
        "breaches" => {
            "The breach provider returned this address in at least one known breach.".into()
        }
        "email" if title.starts_with("SPF") => {
            "A TXT lookup for the domain succeeded, and no v=spf1 record was found.".into()
        }
        "email" if title.starts_with("DMARC missing") => {
            "The _dmarc TXT lookup succeeded, and no DMARC record exists.".into()
        }
        "email" if title.contains("monitoring") => {
            "The DMARC record exists with p=none.".into()
        }
        "email" if title.contains("disposable") => {
            "The email domain is in the local disposable-domain list.".into()
        }
        "email" if title.contains("role") => {
            "The address local part is in the local role-name list.".into()
        }
        _ => format!("Category '{category}', title '{title}'."),
    }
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
            confidence: Confidence::Probable,
            rule: rule_for(category, title),
        }
    }

    fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }
}

/// Analyse les résultats de reconnaissance et produit des constats priorisés.
pub fn analyze_recon(recon: &ReconReport) -> Vec<Finding> {
    let mut out = Vec::new();

    // Ports sensibles
    for p in &recon.open_ports {
        if matches!(
            p.port,
            23 | 21
                | 445
                | 3389
                | 6379
                | 27017
                | 11211
                | 9200
                | 3306
                | 5432
                | 5900
                | 5985
                | 1433
                | 110
                | 143
        ) {
            out.push(
                Finding::new(
                    Severity::Info,
                    "ports",
                    "Port reachable, service unverified",
                    format!("Port {}/{} responded on {}", p.port, p.protocol, p.ip),
                    "Verify the service, intended reachability and access controls.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
    }

    // A banner alone cannot establish patch status.
    if let Some(http) = &recon.http {
        for missing in http
            .missing_headers
            .iter()
            .filter(|_| (200..300).contains(&http.status))
        {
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
            out.push(
                Finding::new(
                    sev,
                    "headers",
                    &format!("Missing security header: {missing}"),
                    format!("{} (statut HTTP {})", http.url, http.status),
                    rec,
                )
                .with_confidence(Confidence::Confirmed),
            );
        }

        // Technologies / versions exposées
        if let Some(server) = &http.server {
            if server.chars().any(|c| c.is_ascii_digit()) {
                out.push(Finding::new(
                    Severity::Low,
                    "headers",
                    "Possible server version disclosure",
                    "Server header contains digits",
                    "Hide the version (server_tokens off for Nginx, ServerTokens Prod for Apache).",
                )
                .with_confidence(Confidence::Probable));
            }
        }
        if http.powered_by.is_some() {
            out.push(
                Finding::new(
                    Severity::Low,
                    "headers",
                    "Technology exposed via X-Powered-By",
                    "X-Powered-By header present",
                    "Remove the X-Powered-By header.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
        if http.url.starts_with("http://") && http.status > 0 {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "encryption",
                    "Unencrypted HTTP service",
                    format!(
                        "{} reachable in clear text (HTTPS unavailable or failing)",
                        http.url
                    ),
                    "Enable HTTPS and redirect all HTTP traffic to HTTPS.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
        if http.downgraded {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "encryption",
                    "HTTPS to HTTP redirect",
                    format!(
                        "{} redirects to {} (unencrypted)",
                        http.url,
                        http.final_url.clone().unwrap_or_default()
                    ),
                    "Remove the redirect to HTTP and enable HSTS (includeSubDomains).",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
    }

    // Certificats TLS (un ou plusieurs ports)
    for c in &recon.certs {
        if !c.trusted {
            out.push(Finding::new(
                Severity::High,
                "tls",
                "TLS certificate validation failed",
                format!(
                    "{}:{} — {}",
                    recon.target,
                    c.port,
                    c.verify_note
                        .clone()
                        .unwrap_or_else(|| "validation failed".into())
                ),
                "Install a valid certificate for this name (full chain to a trusted authority, name included).",
            )
            .with_confidence(Confidence::Confirmed));
        }
        if c.expired {
            out.push(
                Finding::new(
                    Severity::High,
                    "tls",
                    "Expired TLS certificate",
                    format!(
                        "Port {} — expired on {} ({} days left)",
                        c.port, c.not_after, c.days_left
                    ),
                    "Renew the certificate immediately and automate renewal (ACME).",
                )
                .with_confidence(Confidence::Confirmed),
            );
        } else if c.days_left <= 14 {
            out.push(
                Finding::new(
                    Severity::High,
                    "tls",
                    "TLS certificate expiring soon",
                    format!(
                        "Port {} — expires on {} ({} days left)",
                        c.port, c.not_after, c.days_left
                    ),
                    "Renew the certificate soon and automate renewal.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        } else if c.days_left <= 30 {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "tls",
                    "TLS certificate near expiration",
                    format!(
                        "Port {} — expires on {} ({} days left)",
                        c.port, c.not_after, c.days_left
                    ),
                    "Plan the certificate renewal.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
    }

    out
}

/// Analyse un rapport email (SPF, DMARC, fuites, domaine jetable).
#[cfg(test)]
pub fn analyze_email(email: &EmailReport) -> Vec<Finding> {
    let mut out = Vec::new();
    if !email.syntax_valid {
        return out;
    }
    if let Some(b) = &email.breaches {
        if b.checked && !b.breaches.is_empty() {
            let names: Vec<String> = b.breaches.iter().map(|x| x.name.clone()).collect();
            out.push(
                Finding::new(
                    Severity::High,
                    "breaches",
                    "Email address found in data breaches",
                    format!("{} breach(es): {}", b.breaches.len(), names.join(", ")),
                    "Change passwords of affected accounts, enable MFA and check for reuse.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
    }
    // SPF/DMARC n'ont de sens que si le domaine accepte du courrier (MX présents).
    if !email.mx.is_empty() {
        if email.spf_checked == Some(true) && email.spf.is_none() {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "email",
                    "SPF missing",
                    format!("No SPF record for {}", email.domain),
                    "Publish an SPF record (v=spf1 ... -all) to limit sender spoofing.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
        if email.dmarc_checked == Some(true) && !email.dmarc.found {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "email",
                    "DMARC missing",
                    format!("No _dmarc record for {}", email.domain),
                    "Publish a DMARC policy (p=quarantine then p=reject) with aggregate reporting.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        } else if email.dmarc.policy.as_deref() == Some("none") {
            out.push(
                Finding::new(
                    Severity::Low,
                    "email",
                    "DMARC in monitoring mode (p=none)",
                    format!("_dmarc.{} : p=none", email.domain),
                    "Move gradually to p=quarantine then p=reject.",
                )
                .with_confidence(Confidence::Confirmed),
            );
        }
    }
    if email.disposable {
        out.push(
            Finding::new(
                Severity::Info,
                "email",
                "Possible disposable email domain",
                format!("{} comes from a disposable service", email.address),
                "Block these domains in forms unless legitimately needed.",
            )
            .with_confidence(Confidence::Probable),
        );
    }
    if email.role_account {
        out.push(
            Finding::new(
                Severity::Info,
                "email",
                "Possible role account",
                "Local part matches a common role name",
                "Protect these mailboxes with MFA and limit their use as a login identifier.",
            )
            .with_confidence(Confidence::Clue),
        );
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

pub fn print_findings(findings: &[Finding], title: &str, explain: bool) {
    let mut sorted = findings.to_vec();
    sort_findings(&mut sorted);
    let (crit, high, med, low, info) = count_by_severity(&sorted);
    println!();
    println!("=== {title} ===");
    println!("{NOTICE}");
    if sorted.is_empty() {
        println!("  No findings. Indicative score unavailable.");
        return;
    }
    println!(
        "  Indicative score: {}/100 — CRITICAL:{crit} HIGH:{high} MEDIUM:{med} LOW:{low} INFO:{info}",
        risk_score(&sorted)
    );

    for (i, f) in sorted.iter().enumerate() {
        println!();
        println!(
            "  {}. [{}][{}] {}",
            i + 1,
            f.severity.label(),
            f.category,
            f.title
        );
        println!("     Confidence     : {}", f.confidence.label());
        if explain {
            println!("     Rule           : {}", f.rule);
        }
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
    fn failed_or_skipped_dns_is_not_a_missing_policy() {
        let mut email = crate::modules::email::local_report(
            "fake@example.invalid",
            &crate::reporter::Reporter::cli(true),
            false,
        );
        email.mx.push(crate::modules::email::MxRecord {
            host: "mail.invalid".into(),
            priority: 1,
        });
        for state in [None, Some(false), Some(true)] {
            email.spf_checked = state;
            email.dmarc_checked = state;
            let count = analyze_email(&email).len();
            assert_eq!(count, if state == Some(true) { 2 } else { 0 });
        }
    }
    #[test]
    fn confidence_labels_and_legacy_json_default() {
        assert_eq!(Confidence::Clue.label(), "CLUE");
        assert_eq!(Confidence::Probable.label(), "PROBABLE");
        assert_eq!(Confidence::Confirmed.label(), "CONFIRMED");
        let f = finding(Severity::Low, "legacy");
        assert_eq!(f.confidence, Confidence::Probable);
        assert!(!f.rule.is_empty());
        let mut v = serde_json::to_value(&f).unwrap();
        v.as_object_mut().unwrap().remove("confidence");
        let back: Finding = serde_json::from_value(v).unwrap();
        assert_eq!(back.confidence, Confidence::Probable);
        assert_eq!(
            serde_json::to_value(Confidence::Confirmed).unwrap(),
            serde_json::json!("confirmed")
        );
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
            .find(|f| f.title.contains("service unverified"))
            .expect("constat Redis attendu");
        assert_eq!(f.severity, Severity::Info);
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
            headers: Vec::new(),
            body_error: None,
            missing_headers: vec![],
        });
        let out = analyze_recon(&r);
        let cert = out
            .iter()
            .find(|f| f.title == "TLS certificate validation failed")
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
    fn expired_certificates_are_high_priority() {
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
        assert_eq!(f.severity, Severity::High);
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
            headers: Vec::new(),
            body_error: None,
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
