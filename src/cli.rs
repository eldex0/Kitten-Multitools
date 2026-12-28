use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "eldx",
    version,
    about = "Kitten Multitools — OSINT, reconnaissance, vulnérabilités. Usage légal, éducatif ou cible autorisée uniquement."
)]
pub struct Cli {
    /// Ne pas afficher la bannière et l'avertissement légal
    #[arg(long, global = true)]
    pub no_banner: bool,
    /// Mode silencieux (erreurs et avertissements uniquement)
    #[arg(long, global = true)]
    pub quiet: bool,
    /// Ne rien écrire dans logs/ (journaux désactivés)
    #[arg(long, global = true)]
    pub no_log: bool,
    /// Dossier où écrire les rapports (remplace reports_dir)
    #[arg(long, global = true, value_name = "DOSSIER")]
    pub output_dir: Option<PathBuf>,
    /// Masque noms, pseudos, emails et téléphones (sorties, messages, journaux, TUI, rapports)
    #[arg(long, global = true)]
    pub redact: bool,
    /// Timeout des requêtes HTTP en secondes (défaut : timeout_secs)
    #[arg(long, global = true, value_name = "SECS")]
    pub http_timeout: Option<u64>,
    /// Timeout des connexions TCP/SMTP/TLS en secondes (défaut : timeout_secs)
    #[arg(long, global = true, value_name = "SECS")]
    pub socket_timeout: Option<u64>,
    /// Proxy HTTP(S) pour les requêtes HTTP (ex: http://127.0.0.1:8080)
    #[arg(long, global = true, value_name = "URL")]
    pub proxy: Option<String>,
    /// User-Agent des requêtes HTTP
    #[arg(long, global = true, value_name = "UA")]
    pub useragent: Option<String>,
    /// Cookie envoyé avec les requêtes HTTP (ex: "session=abc")
    #[arg(long, global = true, value_name = "COOKIE")]
    pub cookie: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Recherche OSINT par nom, pseudo, email, domaine, IP, téléphone ou ID Discord
    Osint(OsintArgs),
    /// Analyse d'adresse email: syntaxe, MX, SMTP, fuites, variantes
    Email(EmailArgs),
    /// Reconnaissance: scan de ports, bannières, sous-domaines, headers, technologies
    Scan(ScanArgs),
    /// Simulation de phishing: template HTML + serveur local de suivi des clics
    Phishing {
        #[command(subcommand)]
        action: PhishCmd,
    },
    /// WHOIS : informations d'enregistrement d'un domaine ou d'une adresse IP
    Whois(WhoisArgs),
    /// Mode auto : enchaîne tous les modules et croise les résultats
    Auto(AutoArgs),
    /// Ré-exporte un rapport JSON en Markdown ou HTML
    Report(ReportArgs),
    /// Affiche la configuration (secrets masqués) ou les chemins utilisés
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Interface TUI en temps réel (ratatui + crossterm)
    Tui,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SimpleFormat {
    Table,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
    Markdown,
    Html,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Json,
    Markdown,
    Html,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ScanProtocol {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AutoModule {
    Osint,
    Emails,
    Recon,
    Vuln,
}

#[derive(Args, Debug)]
pub struct OsintArgs {
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub email: Option<String>,
    #[arg(long)]
    pub domain: Option<String>,
    #[arg(long)]
    pub ip: Option<String>,
    #[arg(long)]
    pub phone: Option<String>,
    /// Identifiant Discord (snowflake, 17 à 20 chiffres)
    #[arg(long, value_name = "ID")]
    pub discord: Option<String>,
    /// Ne pas générer de Google Dorks
    #[arg(long)]
    pub no_dorks: bool,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Enregistre aussi le rapport JSON dans reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Args, Debug)]
pub struct EmailArgs {
    /// Adresse email à analyser
    pub address: String,
    /// Ne pas tester le SMTP (RCPT TO)
    #[arg(long)]
    pub no_smtp: bool,
    /// Ne pas interroger HaveIBeenPwned
    #[arg(long)]
    pub no_breaches: bool,
    /// Ne pas générer de variantes d'adresse
    #[arg(long)]
    pub no_variants: bool,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Enregistre aussi le rapport JSON dans reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Domaine, URL ou IP à analyser (ou utiliser --hosts)
    pub target: Option<String>,
    /// Découverte d'hôtes TCP sur un réseau IPv4 (ex: 192.168.1.0/24, max 1024 adresses,
    /// réseau et diffusion exclus)
    #[arg(long, value_name = "CIDR", conflicts_with = "target")]
    pub hosts: Option<String>,
    /// quick | full | all | 1-1000 | 22,80,443
    #[arg(long, default_value = "quick")]
    pub ports: String,
    /// Protocole de scan : tcp, udp ou both
    #[arg(long, value_enum, default_value = "tcp")]
    pub protocol: ScanProtocol,
    /// Nombre maximal d'IP scannées par cible
    #[arg(long, default_value_t = 4)]
    pub max_ips: usize,
    /// Ne pas récupérer les certificats TLS
    #[arg(long)]
    pub no_cert: bool,
    /// Énumère les sous-domaines (crt.sh + DNS)
    #[arg(long)]
    pub subdomains: bool,
    /// Désactive la récupération HTTP des en-têtes
    #[arg(long)]
    pub no_http: bool,
    /// Timeout de connexion par port (secondes, défaut : --socket-timeout ou config)
    #[arg(long)]
    pub timeout: Option<u64>,
    /// Temps d'attente avant chaque sonde en ms (remplace rate_limit_ms)
    #[arg(long)]
    pub rate_limit_ms: Option<u64>,
    /// Nombre de sondes simultanées (défaut 256, max 2048)
    #[arg(long)]
    pub concurrency: Option<usize>,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Enregistre aussi le rapport JSON dans reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Subcommand, Debug)]
pub enum PhishCmd {
    /// Génère un template HTML de test et un descriptif de campagne
    Generate {
        #[arg(long, default_value = "login")]
        template: String,
        #[arg(long, default_value = "reports/phishing")]
        output_dir: PathBuf,
    },
    /// Lance le serveur local de suivi des clics (127.0.0.1)
    Serve {
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, default_value = "login")]
        template: String,
    },
}

#[derive(Args, Debug)]
pub struct WhoisArgs {
    /// Domaine, URL ou adresse IP à interroger
    pub target: String,
    /// Affiche aussi la réponse brute du serveur WHOIS
    #[arg(long)]
    pub raw: bool,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Enregistre aussi le rapport JSON dans reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Args, Debug)]
pub struct AutoArgs {
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub email: Option<String>,
    #[arg(long)]
    pub domain: Option<String>,
    #[arg(long)]
    pub ip: Option<String>,
    #[arg(long)]
    pub phone: Option<String>,
    /// Identifiant Discord (snowflake, 17 à 20 chiffres)
    #[arg(long, value_name = "ID")]
    pub discord: Option<String>,
    /// Modules à exécuter (séparés par des virgules, ex: osint,emails)
    #[arg(long, value_enum, value_delimiter = ',', conflicts_with = "skip")]
    pub only: Option<Vec<AutoModule>>,
    /// Modules à ignorer (séparés par des virgules, ex: recon,vuln)
    #[arg(long, value_enum, value_delimiter = ',')]
    pub skip: Option<Vec<AutoModule>>,
    /// Temps d'attente avant chaque sonde réseau en ms (remplace rate_limit_ms)
    #[arg(long)]
    pub rate_limit_ms: Option<u64>,
    /// Nombre de sondes simultanées pour le scan (défaut 256, max 2048)
    #[arg(long)]
    pub concurrency: Option<usize>,
    #[arg(long, value_enum, default_value = "table")]
    pub output: OutputFormat,
    /// N'enregistre pas de rapport sur disque
    #[arg(long)]
    pub no_save: bool,
}

#[derive(Args, Debug)]
pub struct ReportArgs {
    /// Rapport JSON généré par auto ou scan
    pub input: PathBuf,
    #[arg(long, value_enum, default_value = "markdown")]
    pub format: ReportFormat,
    /// Fichier de sortie (sinon impression sur stdout)
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Affiche la configuration effective avec secrets masqués
    Show,
    /// Affiche les emplacements de config, logs et rapports
    Path,
}
