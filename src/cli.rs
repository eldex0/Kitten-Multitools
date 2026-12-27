use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "eldx",
    version,
    about = "Eldex Toolkit — OSINT, reconnaissance, vulnérabilités. Usage légal, éducatif ou cible autorisée uniquement."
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
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Recherche OSINT par nom, pseudo, email, domaine, IP ou téléphone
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
    /// Mode Armageddon: enchaîne tous les modules et croise les résultats
    Armageddon(ArmageddonArgs),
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
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Enregistre aussi le rapport JSON dans reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Domaine, URL ou IP à analyser
    pub target: String,
    /// quick | full | all | 1-1000 | 22,80,443
    #[arg(long, default_value = "quick")]
    pub ports: String,
    /// Énumère les sous-domaines (crt.sh + DNS)
    #[arg(long)]
    pub subdomains: bool,
    /// Désactive la récupération HTTP des en-têtes
    #[arg(long)]
    pub no_http: bool,
    /// Timeout de connexion par port (secondes)
    #[arg(long, default_value_t = 8)]
    pub timeout: u64,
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
pub struct ArmageddonArgs {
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
    #[arg(long, value_enum, default_value = "table")]
    pub output: OutputFormat,
    /// N'enregistre pas de rapport sur disque
    #[arg(long)]
    pub no_save: bool,
}

#[derive(Args, Debug)]
pub struct ReportArgs {
    /// Rapport JSON généré par armageddon ou scan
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
