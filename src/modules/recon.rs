use chrono::Utc;
use reqwest::Client;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

use crate::config::Config;
use crate::reporter::Reporter;

pub const QUICK_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1723, 2049, 3306,
    3389, 5432, 5900, 5985, 6379, 8080, 8443, 8888, 9200, 11211, 27017,
];

const SUBDOMAIN_WORDS: &[&str] = &[
    "www", "mail", "api", "dev", "staging", "test", "admin", "portal", "vpn", "ftp", "ns1", "ns2",
    "cdn", "app", "blog", "shop", "auth", "sso", "git", "ci", "webmail", "mx", "remote",
    "intranet", "docs", "status", "m", "mobile", "beta", "demo", "backup", "db", "sql", "files",
    "media", "static", "assets", "monitor", "grafana", "jenkins", "jira", "wiki", "cloud",
    "support", "help", "store", "pay", "billing", "crm", "erp",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPort {
    pub ip: String,
    pub port: u16,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub service: String,
    pub banner: Option<String>,
}

fn default_protocol() -> String {
    "tcp".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpInfo {
    pub url: String,
    pub final_url: Option<String>,
    pub downgraded: bool,
    pub status: u16,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub title: Option<String>,
    pub technologies: Vec<String>,
    pub headers: Vec<(String, String)>,
    pub missing_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertInfo {
    pub port: u16,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub days_left: i64,
    pub expired: bool,
    pub trusted: bool,
    pub verify_note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconReport {
    pub target: String,
    pub ips: Vec<String>,
    pub open_ports: Vec<OpenPort>,
    pub subdomains: Vec<String>,
    pub http: Option<HttpInfo>,
    pub certs: Vec<CertInfo>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub ports: String,
    pub subdomains: bool,
    pub http: bool,
    pub timeout_secs: u64,
    pub max_ips: usize,
    pub concurrency: Option<usize>,
    pub certs: bool,
    pub tcp: bool,
    pub udp: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            ports: "quick".into(),
            subdomains: false,
            http: true,
            timeout_secs: 8,
            max_ips: 4,
            concurrency: None,
            certs: true,
            tcp: true,
            udp: false,
        }
    }
}

/// Paramètres communs d'un scan de ports (cible simple ou découverte d'hôtes).
#[derive(Debug, Clone, Copy)]
pub struct ScanTask {
    pub timeout: Duration,
    pub rate_limit: Duration,
    pub concurrency: usize,
}

/// Limite de la découverte d'hôtes (nombre d'adresses d'un CIDR).
const MAX_DISCOVERY_HOSTS: u64 = 1024;
/// Limite du nombre total de sondes d'une découverte d'hôtes (hôtes × ports).
const MAX_DISCOVERY_PROBES: usize = 65_536;

/// Hôte en ligne détecté lors d'une découverte `--hosts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub ip: String,
    pub open_ports: Vec<OpenPort>,
}

pub fn resolver() -> hickory_resolver::TokioAsyncResolver {
    use hickory_resolver::config::{ResolverConfig, ResolverOpts};
    hickory_resolver::TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default())
}

pub fn port_service(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "smb",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1723 => "pptp",
        2049 => "nfs",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5900 => "vnc",
        5985 => "winrm",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        8888 => "http-alt",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        _ => "inconnu",
    }
}

/// Analyse une spécification de ports: "quick", "full", "all", "1-1000", "22,80,443".
pub fn parse_ports(spec: &str) -> Vec<u16> {
    let s = spec.trim().to_lowercase();
    match s.as_str() {
        "quick" => QUICK_PORTS.to_vec(),
        "full" => {
            let mut v: Vec<u16> = (1..=1024).collect();
            for &p in QUICK_PORTS {
                if !v.contains(&p) {
                    v.push(p);
                }
            }
            v.sort_unstable();
            v
        }
        "all" => (1..=65535).collect(),
        _ => {
            let mut set = BTreeSet::new();
            for part in s.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                if let Some((a, b)) = part.split_once('-') {
                    if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        for p in a.min(b)..=a.max(b) {
                            set.insert(p);
                        }
                    }
                } else if let Ok(p) = part.parse::<u16>() {
                    set.insert(p);
                }
            }
            let mut v: Vec<u16> = set.into_iter().filter(|p| *p > 0).collect();
            if v.is_empty() {
                v = QUICK_PORTS.to_vec();
            }
            v
        }
    }
}

pub fn normalize_target(target: &str) -> String {
    let t = target.trim();
    let t = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t);
    t.split('/')
        .next()
        .unwrap_or(t)
        .split(':')
        .next()
        .unwrap_or(t)
        .to_string()
}

pub async fn resolve_target(target: &str) -> Vec<String> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return vec![ip.to_string()];
    }
    let resolver = resolver();
    match resolver.lookup_ip(target).await {
        Ok(lookup) => {
            let mut v: Vec<String> = lookup.iter().map(|ip| ip.to_string()).collect();
            v.sort();
            v.dedup();
            v
        }
        Err(_) => Vec::new(),
    }
}

fn clean_banner(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let flat: String = text
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    flat.chars().take(200).collect()
}

fn is_tls_port(port: u16) -> bool {
    matches!(port, 443 | 465 | 636 | 993 | 995 | 8443)
}

fn is_http_port(port: u16) -> bool {
    matches!(port, 80 | 3000 | 5000 | 8000 | 8008 | 8080 | 8888 | 9000)
}

async fn probe_port(ip: String, port: u16, timeout: Duration) -> Option<OpenPort> {
    let addr = format!("{ip}:{port}");
    let mut stream = match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
        Ok(Ok(s)) => s,
        _ => return None,
    };
    let mut banner = None;
    if is_http_port(port) {
        let req = format!(
            "HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: KittenMultitools\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(req.as_bytes()).await;
    }
    if !is_tls_port(port) {
        let mut buf = vec![0u8; 512];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(900), stream.read(&mut buf)).await
        {
            if n > 0 {
                banner = Some(clean_banner(&buf[..n]));
            }
        }
    }
    Some(OpenPort {
        ip,
        port,
        protocol: "tcp".into(),
        service: port_service(port).to_string(),
        banner,
    })
}

/// Charge utile minimale pour quelques services UDP courants (les autres reçoivent
/// un datagramme vide).
fn udp_payload(port: u16) -> &'static [u8] {
    match port {
        // Requête DNS : racine, type NS, classe IN.
        53 => &[
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x01,
        ],
        // Requête NTP v3 client (48 octets).
        123 => &[
            0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        // SNMPv1 get sysDescr.0, communauté « public ».
        161 => &[
            0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0xa0,
            0x19, 0x02, 0x04, 0x01, 0x02, 0x03, 0x04, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30,
            0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00,
        ],
        _ => &[],
    }
}

/// Sonde UDP basique : envoie une charge utile (vide par défaut) et attend une réponse.
/// Sans réponse, le port est considéré « ouvert ou filtré » et n'est pas signalé :
/// la détection UDP est indicative et peu fiable (protocole sans handshake).
async fn probe_udp(ip: String, port: u16, timeout: Duration) -> Option<OpenPort> {
    let bind = if ip.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = tokio::net::UdpSocket::bind(bind).await.ok()?;
    let addr = format!("{ip}:{port}");
    sock.connect(&addr).await.ok()?;
    sock.send(udp_payload(port)).await.ok()?;
    let mut buf = [0u8; 512];
    match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            let banner = if n > 0 {
                Some(clean_banner(&buf[..n]))
            } else {
                None
            };
            Some(OpenPort {
                ip,
                port,
                protocol: "udp".into(),
                service: port_service(port).to_string(),
                banner,
            })
        }
        _ => None,
    }
}

/// Scan asynchrone (TCP ou UDP) avec sémaphore de concurrence.
pub async fn scan_ports(
    ips: &[String],
    ports: &[u16],
    scan: &ScanTask,
    max_ips: usize,
    protocol: &str,
    rep: &Reporter,
) -> Vec<OpenPort> {
    if ips.is_empty() || ports.is_empty() {
        return Vec::new();
    }
    let concurrency = scan.concurrency.clamp(1, 2048);
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut set = JoinSet::new();

    // On limite le nombre d'IPs et de tâches en attente pour borner la mémoire
    // (important avec --ports all).
    let targets: Vec<String> = ips.iter().take(max_ips.clamp(1, 64)).cloned().collect();
    let total = targets.len() * ports.len();
    let max_in_flight = (concurrency * 2).min(4096);
    let mut next = 0usize;
    let mut done = 0usize;
    let mut open = Vec::new();
    let proto = protocol.to_string();
    let scan = *scan;
    let rate_limit = scan.rate_limit;
    let timeout = scan.timeout;

    while next < total || !set.is_empty() {
        while next < total && set.len() < max_in_flight {
            let ip = targets[next / ports.len()].clone();
            let port = ports[next % ports.len()];
            next += 1;
            let sem = sem.clone();
            let proto = proto.clone();
            set.spawn(async move {
                let _permit = sem.acquire().await.ok();
                // Limite de débit: chaque sonde attend rate_limit_ms avant de se connecter.
                if !rate_limit.is_zero() {
                    tokio::time::sleep(rate_limit).await;
                }
                if proto == "udp" {
                    probe_udp(ip, port, timeout).await
                } else {
                    probe_port(ip, port, timeout).await
                }
            });
        }
        let Some(res) = set.join_next().await else {
            break;
        };
        done += 1;
        if done.is_multiple_of(50) || done == total {
            let pct = 20 + ((done * 60 / total.max(1)) as u8).min(60);
            rep.progress(pct, format!("Scan {proto}: {done}/{total} ports testés"));
        }
        if let Ok(Some(op)) = res {
            rep.ok(format!(
                "Port ouvert: {}/{} sur {} ({}){}",
                op.port,
                op.protocol,
                op.ip,
                op.service,
                op.banner
                    .as_ref()
                    .map(|b| format!(" — {b}"))
                    .unwrap_or_default()
            ));
            open.push(op);
        }
    }
    open.sort_by(|a, b| {
        a.ip.cmp(&b.ip)
            .then(a.port.cmp(&b.port))
            .then(a.protocol.cmp(&b.protocol))
    });
    open
}

/// Étend une notation CIDR IPv4 (« 192.168.1.0/24 ») en liste d'adresses.
/// Pour un préfixe ≤ 30, l'adresse réseau et l'adresse de diffusion sont exclues.
pub fn parse_cidr(cidr: &str) -> Result<Vec<String>, String> {
    let (base, prefix) = match cidr.split_once('/') {
        Some((b, p)) => (b.trim(), Some(p.trim())),
        None => (cidr.trim(), None),
    };
    let ip: std::net::Ipv4Addr = base
        .parse()
        .map_err(|_| format!("CIDR invalide (IPv4 attendu): {cidr}"))?;
    let prefix: u32 = match prefix {
        Some(p) => p
            .parse()
            .map_err(|_| format!("Préfixe CIDR invalide: {cidr}"))?,
        None => 32,
    };
    if prefix > 32 {
        return Err(format!("Préfixe CIDR invalide (0-32): {cidr}"));
    }
    let host_bits = 32 - prefix;
    let size = 1u64 << host_bits;
    if size > MAX_DISCOVERY_HOSTS {
        return Err(format!(
            "Réseau trop grand ({size} hôtes, max {MAX_DISCOVERY_HOSTS}): {cidr}"
        ));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << host_bits
    };
    let network = u32::from(ip) & mask;
    let block_end = network + size as u32 - 1;
    let (first, last) = if prefix <= 30 {
        (network + 1, block_end - 1)
    } else {
        (network, block_end)
    };
    Ok((first..=last)
        .map(|addr| std::net::Ipv4Addr::from(addr).to_string())
        .collect())
}

/// Découverte d'hôtes : sonde les ports donnés sur chaque IP du CIDR (TCP).
pub async fn discover_hosts(
    cidr: &str,
    ports: &[u16],
    scan: &ScanTask,
    rep: &Reporter,
) -> Result<Vec<HostResult>, String> {
    let hosts = parse_cidr(cidr)?;
    if ports.is_empty() {
        return Err("Aucun port à tester pour la découverte d'hôtes".into());
    }
    let total = hosts.len() * ports.len();
    if total > MAX_DISCOVERY_PROBES {
        return Err(format!(
            "Trop de sondes ({total} = {} hôte(s) × {} port(s), max {MAX_DISCOVERY_PROBES}) : réduisez --ports.",
            hosts.len(),
            ports.len()
        ));
    }
    let concurrency = scan.concurrency.clamp(1, 2048);
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut set = JoinSet::new();
    let max_in_flight = (concurrency * 2).min(4096);
    let mut next = 0usize;
    let mut done = 0usize;
    let mut found: std::collections::BTreeMap<String, Vec<OpenPort>> =
        std::collections::BTreeMap::new();
    let rate_limit = scan.rate_limit;
    let timeout = scan.timeout;

    while next < total || !set.is_empty() {
        while next < total && set.len() < max_in_flight {
            let ip = hosts[next / ports.len()].clone();
            let port = ports[next % ports.len()];
            next += 1;
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire().await.ok();
                if !rate_limit.is_zero() {
                    tokio::time::sleep(rate_limit).await;
                }
                probe_port(ip, port, timeout).await
            });
        }
        let Some(res) = set.join_next().await else {
            break;
        };
        done += 1;
        if done.is_multiple_of(50) || done == total {
            let pct = ((done * 100 / total.max(1)) as u8).min(100);
            rep.progress(pct, format!("Découverte: {done}/{total} sondes"));
        }
        if let Ok(Some(op)) = res {
            found.entry(op.ip.clone()).or_default().push(op);
        }
    }
    let mut out: Vec<HostResult> = found
        .into_iter()
        .map(|(ip, mut open_ports)| {
            open_ports.sort_by_key(|p| p.port);
            HostResult { ip, open_ports }
        })
        .collect();
    out.sort_by_key(|h| h.ip.parse::<std::net::Ipv4Addr>().ok());
    rep.ok(format!(
        "Découverte: {}/{} hôte(s) en ligne",
        out.len(),
        hosts.len()
    ));
    Ok(out)
}

pub fn print_hosts(hosts: &[HostResult]) {
    println!();
    println!("=== DÉCOUVERTE D'HÔTES ===");
    if hosts.is_empty() {
        println!("  Aucun hôte en ligne détecté sur les ports testés.");
    }
    for h in hosts {
        let ports: Vec<String> = h
            .open_ports
            .iter()
            .map(|p| format!("{}/{}", p.port, p.protocol))
            .collect();
        println!(
            "  {} — {} port(s) ouvert(s): {}",
            h.ip,
            h.open_ports.len(),
            ports.join(", ")
        );
    }
    println!();
}

/// Énumération de sous-domaines: crt.sh (certificats publics) + wordlist DNS.
pub async fn enumerate_subdomains(client: &Client, domain: &str, rep: &Reporter) -> Vec<String> {
    let domain = domain.to_lowercase();
    let mut found: BTreeSet<String> = BTreeSet::new();
    let suffix = format!(".{domain}");

    // 1. crt.sh (une nouvelle tentative en cas d'erreur réseau ou 5xx)
    rep.info(format!("crt.sh: certificats publics pour {domain}"));
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    for attempt in 0..2 {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<Value>().await {
                    Ok(v) => {
                        if let Some(arr) = v.as_array() {
                            for entry in arr {
                                if let Some(name) = entry["name_value"].as_str() {
                                    for line in name.lines() {
                                        let n = line.trim().trim_start_matches("*.").to_lowercase();
                                        if n.ends_with(&suffix) && n != domain && !n.contains(' ') {
                                            found.insert(n);
                                        }
                                    }
                                }
                            }
                        }
                        rep.ok(format!("crt.sh: {} candidat(s)", found.len()));
                    }
                    Err(e) => rep.warn(format!("crt.sh: réponse illisible ({e})")),
                }
                break;
            }
            Ok(resp) if resp.status().is_server_error() && attempt == 0 => {
                rep.info(format!(
                    "crt.sh: HTTP {}, nouvelle tentative...",
                    resp.status()
                ));
                tokio::time::sleep(Duration::from_millis(700)).await;
            }
            Ok(resp) => {
                rep.warn(format!("crt.sh: HTTP {}", resp.status()));
                break;
            }
            Err(e) if attempt == 0 => {
                rep.info(format!(
                    "crt.sh: erreur réseau ({e}), nouvelle tentative..."
                ));
                tokio::time::sleep(Duration::from_millis(700)).await;
            }
            Err(e) => {
                rep.warn(format!("crt.sh: indisponible ({e})"));
                break;
            }
        }
    }

    // 2. Wordlist DNS
    rep.info(format!(
        "DNS: résolution de {} sous-domaines courants",
        SUBDOMAIN_WORDS.len()
    ));
    let resolver = Arc::new(resolver());
    let sem = Arc::new(Semaphore::new(24));
    let mut set = JoinSet::new();
    for word in SUBDOMAIN_WORDS {
        let host = format!("{word}.{domain}");
        let resolver = resolver.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire().await.ok();
            match resolver.lookup_ip(&host).await {
                Ok(lookup) => {
                    let ip = lookup
                        .iter()
                        .next()
                        .map(|i| i.to_string())
                        .unwrap_or_default();
                    if ip.is_empty() {
                        None
                    } else {
                        Some((host, ip))
                    }
                }
                Err(_) => None,
            }
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some((host, ip))) = res {
            rep.ok(format!("Sous-domaine résolu: {host} -> {ip}"));
            found.insert(host);
        }
    }

    let mut out: Vec<String> = found.into_iter().collect();
    out.truncate(300);
    rep.ok(format!("{} sous-domaine(s) trouvé(s)", out.len()));
    out
}

fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let end = lower[open_end..].find("</title>")? + open_end;
    let raw = html.get(open_end..end)?.trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.chars().take(150).collect())
    }
}

fn detect_technologies(headers: &[(String, String)], body: &str) -> Vec<String> {
    let mut techs: BTreeSet<String> = BTreeSet::new();
    let body_l = body.to_lowercase();
    let get_header = |name: &str| -> Option<String> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    if let Some(s) = get_header("server") {
        let sl = s.to_lowercase();
        for (needle, label) in [
            ("nginx", "Nginx"),
            ("apache", "Apache"),
            ("iis", "Microsoft IIS"),
            ("cloudflare", "Cloudflare"),
            ("caddy", "Caddy"),
            ("litespeed", "LiteSpeed"),
            ("openresty", "OpenResty"),
            ("gunicorn", "Gunicorn"),
            ("werkzeug", "Werkzeug/Flask"),
            ("kestrel", "ASP.NET Kestrel"),
            ("tomcat", "Apache Tomcat"),
            ("jetty", "Jetty"),
        ] {
            if sl.contains(needle) {
                techs.insert(label.to_string());
            }
        }
    }
    if let Some(p) = get_header("x-powered-by") {
        techs.insert(format!("X-Powered-By: {}", p.trim()));
    }
    if let Some(g) = get_header("x-generator") {
        techs.insert(g.trim().to_string());
    }
    if let Some(c) = get_header("set-cookie") {
        let cl = c.to_lowercase();
        for (needle, label) in [
            ("phpsessid", "PHP"),
            ("jsessionid", "Java"),
            ("asp.net_sessionid", "ASP.NET"),
            ("csrftoken", "Django"),
            ("laravel_session", "Laravel"),
            ("wordpress", "WordPress"),
            ("express", "Express"),
        ] {
            if cl.contains(needle) {
                techs.insert(label.to_string());
            }
        }
    }
    for (needle, label) in [
        ("wp-content", "WordPress"),
        ("wp-includes", "WordPress"),
        ("/_next/", "Next.js"),
        ("__next_data__", "Next.js"),
        ("data-reactroot", "React"),
        ("ng-version", "Angular"),
        ("drupal", "Drupal"),
        ("joomla", "Joomla"),
        ("cdn.shopify", "Shopify"),
        ("bootstrap", "Bootstrap"),
        ("jquery", "jQuery"),
        ("vue.js", "Vue.js"),
        ("csrfmiddlewaretoken", "Django"),
    ] {
        if body_l.contains(needle) {
            techs.insert(label.to_string());
        }
    }
    techs.into_iter().collect()
}

/// Vrai si une requête partie en HTTPS a fini sur une URL HTTP (redirection non chiffrée).
fn is_https_downgrade(scheme: &str, final_url: &str) -> bool {
    scheme == "https" && final_url.starts_with("http://")
}

/// Récupère les en-têtes HTTP et heuristiques technologiques.
pub async fn http_headers(client: &Client, host: &str) -> Option<HttpInfo> {
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{host}/");
        let resp = match client.get(&url).send().await {
            Ok(r) => r,
            Err(_) => continue,
        };
        let final_url = resp.url().to_string();
        let downgraded = is_https_downgrade(scheme, &final_url);
        let status = resp.status().as_u16();
        let mut headers: Vec<(String, String)> = Vec::new();
        for (k, v) in resp.headers() {
            headers.push((k.as_str().to_string(), v.to_str().unwrap_or("").to_string()));
        }
        let body = resp.text().await.unwrap_or_default();
        let body_cut: String = body.chars().take(250_000).collect();

        let get = |name: &str| -> Option<String> {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_string())
        };
        let server = get("server");
        let powered_by = get("x-powered-by");
        let title = extract_title(&body_cut);
        let technologies = detect_technologies(&headers, &body_cut);

        let mut missing = Vec::new();
        let checks: &[(&str, &str)] = &[
            (
                "strict-transport-security",
                "Strict-Transport-Security (HSTS)",
            ),
            ("content-security-policy", "Content-Security-Policy (CSP)"),
            ("x-frame-options", "X-Frame-Options"),
            ("x-content-type-options", "X-Content-Type-Options"),
            ("referrer-policy", "Referrer-Policy"),
            ("permissions-policy", "Permissions-Policy"),
        ];
        for (key, label) in checks {
            if key == &"strict-transport-security" && scheme != "https" {
                continue;
            }
            let present = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(key));
            if !present {
                missing.push(label.to_string());
            }
        }

        return Some(HttpInfo {
            url,
            final_url: Some(final_url),
            downgraded,
            status,
            server,
            powered_by,
            title,
            technologies,
            headers,
            missing_headers: missing,
        });
    }
    None
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // Repli uniquement : on lit les dates d'un certificat déjà signalé invalide
        // (trusted=false dans le rapport). Aucune donnée applicative n'est échangée.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(deprecated)]
fn tls_verified_config() -> Option<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .into()
}

#[allow(deprecated)]
fn tls_insecure_config() -> Option<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth()
        .into()
}

async fn fetch_leaf_cert(
    host: &str,
    port: u16,
    timeout: Duration,
    verified: bool,
) -> Result<Vec<u8>, String> {
    let config = if verified {
        tls_verified_config().ok_or("configuration TLS de vérification indisponible")?
    } else {
        tls_insecure_config().ok_or("configuration TLS de repli indisponible")?
    };
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("connexion: {e}")),
        Err(_) => return Err("timeout de connexion".into()),
    };
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|e| format!("nom invalide: {e}"))?;
    let tls = match tokio::time::timeout(timeout, connector.connect(server_name, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("timeout TLS".into()),
    };
    let (_, conn) = tls.get_ref();
    conn.peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| "aucun certificat reçu".to_string())
}

/// Lit le certificat TLS d'un port et vérifie s'il est valide pour ce nom.
/// Essaie d'abord une validation complète (chaîne + nom) ; en cas d'échec,
/// relit les dates sans validation et marque `trusted = false`.
pub async fn cert_info(host: &str, port: u16, timeout_secs: u64) -> Option<CertInfo> {
    let host = host.trim().to_lowercase();
    let dur = Duration::from_secs(timeout_secs.clamp(3, 20));

    let (der, trusted, verify_note) = match fetch_leaf_cert(&host, port, dur, true).await {
        Ok(der) => (der, true, None),
        Err(verr) => match fetch_leaf_cert(&host, port, dur, false).await {
            Ok(der) => (
                der,
                false,
                Some(format!("validation du certificat échouée: {verr}")),
            ),
            Err(_) => return None,
        },
    };

    let (_, cert) = X509Certificate::from_der(&der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let not_after = cert.validity().not_after.to_datetime();
    let ts = not_after.unix_timestamp();
    let now = Utc::now().timestamp();
    let days_left = (ts - now) / 86_400;
    let not_after_str = chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "date inconnue".to_string());
    Some(CertInfo {
        port,
        subject,
        issuer,
        not_after: not_after_str,
        days_left,
        expired: ts <= now,
        trusted,
        verify_note,
    })
}

pub async fn run_scan(
    target: &str,
    opts: &ScanOptions,
    cfg: &Config,
    rep: &Reporter,
) -> ReconReport {
    let host = normalize_target(target);
    let client = cfg.http_client();
    let mut report = ReconReport {
        target: host.clone(),
        ..Default::default()
    };

    rep.progress(5, format!("Recon: cible {host}"));
    let is_ip = host.parse::<IpAddr>().is_ok();
    let ips = resolve_target(&host).await;
    if ips.is_empty() {
        rep.warn(format!("Résolution impossible pour {host}"));
        report
            .notes
            .push(format!("Résolution DNS impossible pour {host}"));
    } else {
        rep.ok(format!("Résolution: {} -> {}", host, ips.join(", ")));
        report.ips = ips;
    }

    // Sous-domaines (domaine uniquement)
    if opts.subdomains && !is_ip {
        rep.progress(10, "Recon: énumération des sous-domaines");
        report.subdomains = enumerate_subdomains(&client, &host, rep).await;
        // Pivots: sous-domaines -> IPs (ajoutées au rapport)
        let resolver = resolver();
        for sub in report.subdomains.iter().take(15) {
            if let Ok(lookup) = resolver.lookup_ip(sub.as_str()).await {
                for ip in lookup.iter() {
                    let s = ip.to_string();
                    if !report.ips.contains(&s) {
                        report.ips.push(s);
                    }
                }
            }
        }
    }

    // Ports
    let ports = parse_ports(&opts.ports);
    let proto_label = match (opts.tcp, opts.udp) {
        (true, true) => "tcp+udp",
        (false, true) => "udp",
        _ => "tcp",
    };
    rep.progress(
        20,
        format!(
            "Scan {proto_label}: {} port(s) sur {}",
            ports.len(),
            if report.ips.is_empty() {
                host.clone()
            } else {
                report.ips.join(",")
            }
        ),
    );
    // Toutes les IP résolues sont scannées (bornées par max_ips).
    let scan_ips: Vec<String> = report.ips.clone();
    let scan = ScanTask {
        timeout: Duration::from_secs(opts.timeout_secs.clamp(1, 30)),
        rate_limit: cfg.rate_limit(),
        concurrency: opts.concurrency.unwrap_or(256),
    };
    let mut open = Vec::new();
    if opts.tcp {
        open.extend(scan_ports(&scan_ips, &ports, &scan, opts.max_ips, "tcp", rep).await);
    }
    if opts.udp {
        open.extend(scan_ports(&scan_ips, &ports, &scan, opts.max_ips, "udp", rep).await);
    }
    open.sort_by(|a, b| {
        a.ip.cmp(&b.ip)
            .then(a.port.cmp(&b.port))
            .then(a.protocol.cmp(&b.protocol))
    });
    if open.is_empty() && !scan_ips.is_empty() {
        rep.warn("Aucun port ouvert détecté sur la liste testée");
    }
    report.open_ports = open;

    // En-têtes HTTP (TCP uniquement : un scan UDP ne fait pas de requête HTTP)
    if opts.http && opts.tcp {
        rep.progress(82, "Recon: en-têtes HTTP et technologies");
        match http_headers(&client, &host).await {
            Some(info) => {
                rep.ok(format!(
                    "HTTP {} -> {} (serveur: {})",
                    info.url,
                    info.status,
                    info.server.clone().unwrap_or_else(|| "inconnu".into())
                ));
                if !info.technologies.is_empty() {
                    rep.ok(format!("Technologies: {}", info.technologies.join(", ")));
                }
                if !info.missing_headers.is_empty() {
                    rep.warn(format!(
                        "En-têtes de sécurité manquants: {}",
                        info.missing_headers.join(", ")
                    ));
                }
                report.http = Some(info);
            }
            None => {
                rep.warn("Aucune réponse HTTP (port 80/443 fermé ou filtré)");
                report.notes.push("Aucune réponse HTTP exploitable".into());
            }
        }
    }

    // Certificats TLS (TCP) : port 443 + ports TLS ouverts détectés (max 4)
    if !is_ip && opts.certs && opts.tcp {
        let mut tls_ports: Vec<u16> = Vec::new();
        for p in &report.open_ports {
            if is_tls_port(p.port) && !tls_ports.contains(&p.port) {
                tls_ports.push(p.port);
            }
        }
        tls_ports.truncate(4);
        if !tls_ports.contains(&443) && tls_ports.len() < 4 {
            tls_ports.push(443);
        }
        tls_ports.sort_unstable();
        for port in tls_ports {
            if !cfg.rate_limit().is_zero() {
                tokio::time::sleep(cfg.rate_limit()).await;
            }
            rep.progress(92, format!("Recon: certificat TLS (port {port})"));
            match cert_info(&host, port, cfg.socket_timeout()).await {
                Some(c) => {
                    let etat = if c.trusted {
                        "valide pour ce nom"
                    } else {
                        "NON VALIDE"
                    };
                    rep.ok(format!(
                        "Certificat TLS:{port} — {} — expire le {} ({} jour(s), {etat})",
                        c.subject, c.not_after, c.days_left
                    ));
                    if let Some(n) = &c.verify_note {
                        rep.warn(format!("Certificat TLS:{port} — {n}"));
                    }
                    report.certs.push(c);
                }
                None => {
                    rep.info(format!(
                        "Certificat TLS:{port} — non récupéré (port fermé ou TLS indisponible)"
                    ));
                }
            }
        }
    }

    rep.progress(100, "Recon: terminé");
    report
}

pub fn print_recon(r: &ReconReport) {
    println!();
    println!("=== RECONNAISSANCE ===");
    println!("  Cible            : {}", r.target);
    println!(
        "  IP(s)            : {}",
        if r.ips.is_empty() {
            "-".into()
        } else {
            r.ips.join(", ")
        }
    );

    println!("\n  [Ports ouverts]");
    if r.open_ports.is_empty() {
        println!("    aucun");
    } else {
        for p in &r.open_ports {
            println!(
                "    - {:<15} {:<5}/{:<3} {:<14} {}",
                p.ip,
                p.port,
                p.protocol,
                p.service,
                p.banner.clone().unwrap_or_default()
            );
        }
    }

    if !r.subdomains.is_empty() {
        println!("\n  [Sous-domaines] ({})", r.subdomains.len());
        for s in &r.subdomains {
            println!("    - {s}");
        }
    }

    if let Some(h) = &r.http {
        println!("\n  [HTTP] {}", h.url);
        println!("    Statut        : {}", h.status);
        println!(
            "    Serveur       : {}",
            h.server.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    X-Powered-By  : {}",
            h.powered_by.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Titre         : {}",
            h.title.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Technologies  : {}",
            if h.technologies.is_empty() {
                "-".into()
            } else {
                h.technologies.join(", ")
            }
        );
        println!(
            "    En-têtes manquants : {}",
            if h.missing_headers.is_empty() {
                "aucun".into()
            } else {
                h.missing_headers.join(", ")
            }
        );
    }

    for c in &r.certs {
        println!("\n  [Certificat TLS :{}]", c.port);
        println!("    Sujet         : {}", c.subject);
        println!("    Émetteur      : {}", c.issuer);
        println!("    Expiration    : {}", c.not_after);
        println!(
            "    Jours restants: {} {}",
            c.days_left,
            if c.expired { "(EXPIRÉ)" } else { "" }
        );
        println!(
            "    Validation    : {}",
            if c.trusted {
                "valide pour ce nom".to_string()
            } else {
                format!(
                    "NON VALIDE ({})",
                    c.verify_note
                        .clone()
                        .unwrap_or_else(|| "validation échouée".into())
                )
            }
        );
    }

    if !r.notes.is_empty() {
        println!("\n  [Notes]");
        for n in &r.notes {
            println!("    - {n}");
        }
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ports_quick_returns_known_list() {
        assert_eq!(parse_ports("quick"), QUICK_PORTS.to_vec());
        assert_eq!(parse_ports(" QUICK "), QUICK_PORTS.to_vec());
    }

    #[test]
    fn parse_ports_full_and_all() {
        let full = parse_ports("full");
        assert!(full.contains(&80) && full.contains(&8080) && full.contains(&1024));
        assert!(!full.contains(&1025));
        assert_eq!(parse_ports("all").len(), 65535);
    }

    #[test]
    fn parse_ports_ranges_and_lists() {
        assert_eq!(parse_ports("22,80,443"), vec![22, 80, 443]);
        assert_eq!(parse_ports("1-4, 80"), vec![1, 2, 3, 4, 80]);
        assert_eq!(parse_ports("5-3"), vec![3, 4, 5]);
        assert_eq!(parse_ports("0,0"), QUICK_PORTS.to_vec());
        assert_eq!(parse_ports("abc"), QUICK_PORTS.to_vec());
    }

    #[test]
    fn normalize_target_strips_scheme_path_port() {
        assert_eq!(
            normalize_target(" https://Example.com/a/b?x=1 "),
            "Example.com"
        );
        assert_eq!(normalize_target("http://example.com:8080/"), "example.com");
        assert_eq!(normalize_target("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn port_service_labels_common_ports() {
        assert_eq!(port_service(22), "ssh");
        assert_eq!(port_service(80), "http");
        assert_eq!(port_service(443), "https");
        assert_eq!(port_service(8443), "https-alt");
        assert_eq!(port_service(65500), "inconnu");
    }

    #[test]
    fn tls_and_http_port_classification() {
        assert!(is_tls_port(443) && is_tls_port(8443) && !is_tls_port(80));
        assert!(is_http_port(80) && is_http_port(8080) && !is_http_port(443));
    }

    #[test]
    fn extract_title_reads_title_tag() {
        assert_eq!(
            extract_title("<html><title> Hello </title></html>").as_deref(),
            Some("Hello")
        );
        assert_eq!(extract_title("<TITLE>Maj</TITLE>").as_deref(), Some("Maj"));
        assert_eq!(extract_title("<html></html>"), None);
    }

    #[test]
    fn detect_technologies_from_headers_and_body() {
        let headers = vec![
            ("Server".to_string(), "cloudflare".to_string()),
            ("X-Powered-By".to_string(), "PHP/8.2".to_string()),
        ];
        let techs =
            detect_technologies(&headers, "<html><body class=\"wp-content\"></body></html>");
        assert!(techs.iter().any(|t| t == "Cloudflare"), "{techs:?}");
        assert!(techs.iter().any(|t| t == "WordPress"), "{techs:?}");
        assert!(techs.iter().any(|t| t.contains("PHP/8.2")), "{techs:?}");
        assert!(detect_technologies(&[], "").is_empty());
    }

    #[test]
    fn downgrade_detection() {
        assert!(is_https_downgrade("https", "http://example.com/"));
        assert!(!is_https_downgrade("https", "https://example.com/"));
        assert!(!is_https_downgrade("http", "http://example.com/"));
    }

    #[test]
    fn clean_banner_flattens_and_truncates() {
        assert_eq!(
            clean_banner(b"SSH-2.0-OpenSSH\r\nline2\r\n"),
            "SSH-2.0-OpenSSH | line2"
        );
        assert_eq!(clean_banner(&[b'a'; 300]).len(), 200);
    }

    /// Test de bout en bout de la détection HTTPS→HTTP : un serveur TLS local
    /// (certificat auto-signé des fixtures) redirige vers un serveur HTTP local.
    #[allow(deprecated)]
    #[tokio::test]
    async fn http_headers_detects_https_to_http_downgrade() {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Serveur HTTP local : répond 200.
        let http_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = http_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 16\r\nConnection: close\r\n\r\n<title>ok</title>",
                    )
                    .await;
            }
        });

        // 2. Serveur HTTPS local : certificat auto-signé, redirige vers le serveur HTTP.
        let cert = CertificateDer::from(
            include_bytes!("../../tests/fixtures/localhost-cert.der").to_vec(),
        );
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/localhost-key.der").to_vec(),
        ));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let tls_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let tls_port = tls_listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let tls_srv = tokio::spawn(async move {
            if let Ok((stream, _)) = tls_listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://localhost:{http_port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            }
        });

        // Client de test : accepte le certificat auto-signé (on teste la redirection, pas la validation).
        let client = Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let info = http_headers(&client, &format!("localhost:{tls_port}"))
            .await
            .expect("réponse HTTP attendue");
        let _ = http_srv.await;
        let _ = tls_srv.await;
        assert_eq!(info.status, 200);
        assert!(info.url.starts_with("https://"), "{}", info.url);
        assert!(info.downgraded, "final_url={:?}", info.final_url);
        assert_eq!(
            info.final_url.as_deref(),
            Some(format!("http://localhost:{http_port}/").as_str())
        );
        assert!(info.missing_headers.iter().any(|h| h.contains("HSTS")));
    }

    #[test]
    fn parse_cidr_handles_prefix_and_limits() {
        let hosts = parse_cidr("192.168.1.0/30").unwrap();
        assert_eq!(hosts, vec!["192.168.1.1", "192.168.1.2"]);
        assert_eq!(parse_cidr("10.0.0.5").unwrap(), vec!["10.0.0.5"]);
        let hosts = parse_cidr("172.16.0.7/24").unwrap();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], "172.16.0.1");
        assert_eq!(hosts[253], "172.16.0.254");
        assert_eq!(
            parse_cidr("10.0.0.0/31").unwrap(),
            vec!["10.0.0.0", "10.0.0.1"]
        );
        assert!(parse_cidr("10.0.0.0/8").is_err(), "réseau trop grand");
        assert!(parse_cidr("192.168.1.0/33").is_err());
        assert!(parse_cidr("exemple.fr").is_err());
        assert!(parse_cidr("::1/64").is_err());
    }

    #[tokio::test]
    async fn probe_udp_detects_a_responding_socket() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            if let Ok((n, peer)) = server.recv_from(&mut buf).await {
                let _ = server.send_to(&buf[..n], peer).await;
            }
        });
        let found = probe_udp("127.0.0.1".into(), port, Duration::from_secs(1)).await;
        let _ = echo.await;
        let p = found.expect("réponse UDP attendue");
        assert_eq!(p.protocol, "udp");
        assert_eq!(p.port, port);
    }

    #[tokio::test]
    async fn probe_udp_ignores_silent_port() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        assert!(
            probe_udp("127.0.0.1".into(), port, Duration::from_millis(150))
                .await
                .is_none()
        );
        drop(server);
    }

    #[test]
    fn open_port_defaults_to_tcp_for_old_reports() {
        let old = r#"{"ip":"1.2.3.4","port":80,"service":"http","banner":null}"#;
        let p: OpenPort = serde_json::from_str(old).unwrap();
        assert_eq!(p.protocol, "tcp");
        let udp = r#"{"ip":"1.2.3.4","port":53,"protocol":"udp","service":"dns","banner":null}"#;
        let p: OpenPort = serde_json::from_str(udp).unwrap();
        assert_eq!(p.protocol, "udp");
    }
}
