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
            Severity::Low => "FAIBLE",
            Severity::Medium => "MOYEN",
            Severity::High => "ÉLEVÉ",
            Severity::Critical => "CRITIQUE",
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
                "Telnet ouvert (port 23)",
                "Désactivez Telnet et utilisez SSH avec authentification par clé.",
            ),
            21 => (
                Severity::Medium,
                "FTP ouvert (port 21)",
                "Remplacez FTP par SFTP/FTPS et restreignez les sources autorisées.",
            ),
            445 => (
                Severity::High,
                "SMB exposé (port 445)",
                "Ne publiez pas SMB sur Internet; filtrez et désactivez SMBv1.",
            ),
            3389 => (
                Severity::High,
                "RDP exposé (port 3389)",
                "Placez RDP derrière un VPN, activez le MFA et verrouillez par IP.",
            ),
            6379 => (
                Severity::Critical,
                "Redis exposé (port 6379)",
                "Redis sans authentification permet l'exécution de code. Liez-le à 127.0.0.1 et activez requirepass.",
            ),
            27017 => (
                Severity::Critical,
                "MongoDB exposé (port 27017)",
                "Activez l'authentification, liez MongoDB à localhost et filtrez le port.",
            ),
            11211 => (
                Severity::High,
                "Memcached exposé (port 11211)",
                "Lie à 127.0.0.1 et bloquez UDP/11211 depuis Internet (amplification DDoS).",
            ),
            9200 => (
                Severity::High,
                "Elasticsearch exposé (port 9200)",
                "Activez la sécurité X-Pack et restreignez l'accès réseau.",
            ),
            3306 => (
                Severity::Medium,
                "MySQL exposé (port 3306)",
                "Restreignez la base à un réseau privé et supprimez les comptes distants inutiles.",
            ),
            5432 => (
                Severity::Medium,
                "PostgreSQL exposé (port 5432)",
                "Restreignez pg_hba.conf et n'exposez pas la base sur Internet.",
            ),
            5900 => (
                Severity::High,
                "VNC exposé (port 5900)",
                "Placez VNC derrière un VPN et activez un mot de passe fort.",
            ),
            5985 => (
                Severity::Medium,
                "WinRM exposé (port 5985)",
                "Utilisez WinRM sur HTTPS (5986) derrière un VPN ou un bastion.",
            ),
            1433 => (
                Severity::Medium,
                "MSSQL exposé (port 1433)",
                "Restreignez l'accès réseau et désactivez le compte sa par défaut.",
            ),
            110 | 143 => (
                Severity::Low,
                "Messagerie en clair (POP3/IMAP)",
                "Désactivez POP3/IMAP non chiffrés et imposez TLS (993/995).",
            ),
            _ => continue,
        };
        out.push(Finding::new(
            sev,
            "ports",
            title,
            format!(
                "Port {}/{} ouvert sur {} ({}){}",
                p.port,
                p.protocol,
                p.ip,
                recon.target,
                p.banner
                    .as_ref()
                    .map(|b| format!(" — bannière: {b}"))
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
                "vsftpd 2.3.4 (porte dérobée connue)",
                "Remplacez immédiatement vsftpd par une version récente.",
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
                "OpenSSH obsolète",
                "Mettez à jour OpenSSH et désactivez l'authentification par mot de passe.",
            ))
        } else if b.contains("openssh_for_windows") {
            Some((
                Severity::Medium,
                "OpenSSH for Windows détecté",
                "Vérifiez la version et les correctifs, restreignez l'accès par IP.",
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
                "Apache HTTP Server obsolète",
                "Mettez à jour Apache (>= 2.4.x récent) et retirez les modules inutiles.",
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
                "Nginx ancien",
                "Mettez à jour Nginx vers la branche stable actuelle.",
            ))
        } else if has_any(
            &b,
            &["microsoft-iis/5", "microsoft-iis/6", "microsoft-iis/7"],
        ) {
            Some((
                Severity::High,
                "Microsoft IIS obsolète",
                "Mettez à jour Windows/IIS et désactivez les services Web inutiles.",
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
                "ProFTPD obsolète",
                "Mettez à jour ProFTPD ou remplacez-le par SFTP.",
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
                    "Ajoutez Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                )
            } else if missing.contains("CSP") {
                (
                    Severity::Medium,
                    "Définissez une Content-Security-Policy restrictive (default-src 'self').",
                )
            } else if missing.contains("X-Frame-Options") {
                (
                    Severity::Medium,
                    "Ajoutez X-Frame-Options: DENY ou frame-ancestors 'none' pour contrer le clickjacking.",
                )
            } else if missing.contains("X-Content-Type-Options") {
                (Severity::Low, "Ajoutez X-Content-Type-Options: nosniff.")
            } else {
                (Severity::Low, "Ajoutez l'en-tête de sécurité recommandé.")
            };
            out.push(Finding::new(
                sev,
                "headers",
                &format!("En-tête de sécurité manquant: {missing}"),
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
                    "Version du serveur exposée",
                    format!("En-tête Server: {server}"),
                    "Masquez la version (server_tokens off pour Nginx, ServerTokens Prod pour Apache).",
                ));
            }
        }
        if let Some(pb) = &http.powered_by {
            out.push(Finding::new(
                Severity::Low,
                "headers",
                "Technologie exposée via X-Powered-By",
                format!("En-tête X-Powered-By: {pb}"),
                "Supprimez l'en-tête X-Powered-By.",
            ));
        }
        if http.url.starts_with("http://") && http.status > 0 {
            out.push(Finding::new(
                Severity::Medium,
                "chiffrement",
                "Service HTTP sans chiffrement",
                format!(
                    "{} accessible en clair (HTTPS indisponible ou en échec)",
                    http.url
                ),
                "Activez HTTPS et redirigez tout le trafic HTTP vers HTTPS.",
            ));
        }
        if http.downgraded {
            out.push(Finding::new(
                Severity::Medium,
                "chiffrement",
                "Redirection HTTPS vers HTTP",
                format!(
                    "{} redirige vers {} (non chiffré)",
                    http.url,
                    http.final_url.clone().unwrap_or_default()
                ),
                "Supprimez la redirection vers HTTP et activez HSTS (includeSubDomains).",
            ));
        }
    }

    // Certificats TLS (un ou plusieurs ports)
    for c in &recon.certs {
        if !c.trusted {
            out.push(Finding::new(
                Severity::High,
                "tls",
                "Certificat TLS non valide pour ce nom",
                format!(
                    "{}:{} — {}",
                    recon.target,
                    c.port,
                    c.verify_note
                        .clone()
                        .unwrap_or_else(|| "validation échouée".into())
                ),
                "Installez un certificat valide pour ce nom (chaîne complète vers une autorité reconnue, nom inclus).",
            ));
        }
        if c.expired {
            out.push(Finding::new(
                Severity::Critical,
                "tls",
                "Certificat TLS expiré",
                format!(
                    "Port {} — expiré le {} ({} jours restants)",
                    c.port, c.not_after, c.days_left
                ),
                "Renouvelez immédiatement le certificat et automatisez le renouvellement (ACME).",
            ));
        } else if c.days_left <= 14 {
            out.push(Finding::new(
                Severity::High,
                "tls",
                "Certificat TLS bientôt expiré",
                format!(
                    "Port {} — expire le {} ({} jours restants)",
                    c.port, c.not_after, c.days_left
                ),
                "Renouvelez le certificat rapidement et automatisez le renouvellement.",
            ));
        } else if c.days_left <= 30 {
            out.push(Finding::new(
                Severity::Medium,
                "tls",
                "Certificat TLS proche de l'expiration",
                format!(
                    "Port {} — expire le {} ({} jours restants)",
                    c.port, c.not_after, c.days_left
                ),
                "Planifiez le renouvellement du certificat.",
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
                "fuites",
                "Adresse email présente dans des fuites de données",
                format!("{} fuite(s): {}", b.breaches.len(), names.join(", ")),
                "Changez les mots de passe des comptes concernés, activez le MFA et vérifiez les réutilisations.",
            ));
        }
    }
    // SPF/DMARC n'ont de sens que si le domaine accepte du courrier (MX présents).
    if !email.mx.is_empty() {
        if email.spf.is_none() {
            out.push(Finding::new(
                Severity::Medium,
                "email",
                "SPF absent",
                format!("Aucun enregistrement SPF pour {}", email.domain),
                "Publiez un enregistrement SPF (v=spf1 ... -all) pour limiter l'usurpation d'expéditeur.",
            ));
        }
        if !email.dmarc.found {
            out.push(Finding::new(
                Severity::Medium,
                "email",
                "DMARC absent",
                format!("Aucun enregistrement _dmarc pour {}", email.domain),
                "Publiez une politique DMARC (p=quarantine puis p=reject) avec un rapport agrégé.",
            ));
        } else if email.dmarc.policy.as_deref() == Some("none") {
            out.push(Finding::new(
                Severity::Low,
                "email",
                "DMARC en mode observation (p=none)",
                format!("_dmarc.{} : p=none", email.domain),
                "Passez progressivement à p=quarantine puis p=reject.",
            ));
        }
    }
    if email.disposable {
        out.push(Finding::new(
            Severity::Low,
            "email",
            "Domaine email jetable",
            format!("{} provient d'un service jetable", email.address),
            "Bloquez ces domaines dans les formulaires si ce n'est pas un usage légitime.",
        ));
    }
    if email.role_account {
        out.push(Finding::new(
            Severity::Info,
            "email",
            "Compte de rôle/fonction",
            format!("{} est une boîte générique", email.address),
            "Protégez ces boîtes par MFA et limitez leur usage comme identifiant de connexion.",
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
        "  Score de risque: {}/100 — CRITIQUE:{crit} ÉLEVÉ:{high} MOYEN:{med} FAIBLE:{low} INFO:{info}",
        risk_score(&sorted)
    );
    if sorted.is_empty() {
        println!("  Aucune faiblesse évidente détectée sur les données collectées.");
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
        println!("     Preuve         : {}", f.evidence);
        println!("     Recommandation : {}", f.recommendation);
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
            .find(|f| f.title == "Certificat TLS non valide pour ce nom")
            .expect("constat certificat attendu");
        assert_eq!(cert.severity, Severity::High);
        assert!(cert.evidence.contains("8443") && cert.evidence.contains("UnknownIssuer"));
        let down = out
            .iter()
            .find(|f| f.title == "Redirection HTTPS vers HTTP")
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
            .find(|f| f.title == "Certificat TLS expiré")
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
            == "En-tête de sécurité manquant: Content-Security-Policy (CSP)"
            && f.severity == Severity::Medium));
        assert!(out.iter().any(|f| f.title
            == "En-tête de sécurité manquant: X-Content-Type-Options"
            && f.severity == Severity::Low));
    }
}
