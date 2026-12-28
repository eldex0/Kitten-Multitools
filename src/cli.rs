use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "eldx",
    version,
    long_version = concat!(
        env!("CARGO_PKG_VERSION"),
        " — Kitten Multitools\nModules: osint, email, whois, scan, phishing, auto, report, config, tui\nReport schema: 3"
    ),
    about = "Kitten Multitools — OSINT, reconnaissance, vulnerabilities. Authorized, legal or educational use only."
)]
pub struct Cli {
    /// Do not show the banner and the legal warning
    #[arg(long, global = true)]
    pub no_banner: bool,
    /// Quiet mode (errors and warnings only)
    #[arg(long, global = true)]
    pub quiet: bool,
    /// Do not write to logs/ (logging disabled)
    #[arg(long, global = true)]
    pub no_log: bool,
    /// Directory for reports (overrides reports_dir)
    #[arg(long, global = true, value_name = "DIR")]
    pub output_dir: Option<PathBuf>,
    /// Mask names, usernames, emails and phones (outputs, messages, logs, TUI, reports)
    #[arg(long, global = true)]
    pub redact: bool,
    /// HTTP request timeout in seconds (default: timeout_secs)
    #[arg(long, global = true, value_name = "SECS")]
    pub http_timeout: Option<u64>,
    /// TCP/SMTP/TLS connection timeout in seconds (default: timeout_secs)
    #[arg(long, global = true, value_name = "SECS")]
    pub socket_timeout: Option<u64>,
    /// HTTP(S) proxy for HTTP requests (e.g. http://127.0.0.1:8080)
    #[arg(long, global = true, value_name = "URL")]
    pub proxy: Option<String>,
    /// User-Agent for HTTP requests
    #[arg(long, global = true, value_name = "UA")]
    pub useragent: Option<String>,
    /// Cookie sent with HTTP requests (e.g. "session=abc")
    #[arg(long, global = true, value_name = "COOKIE")]
    pub cookie: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// OSINT search by name, username, email, domain, IP, phone or Discord ID
    Osint(OsintArgs),
    /// Email address analysis: syntax, MX, SMTP, breaches, variants
    Email(EmailArgs),
    /// Reconnaissance: port scan, banners, subdomains, headers, technologies
    Scan(ScanArgs),
    /// Phishing simulation: HTML template + local click-tracking server
    Phishing {
        #[command(subcommand)]
        action: PhishCmd,
    },
    /// WHOIS: registration details for a domain or an IP address
    Whois(WhoisArgs),
    /// Leak check: known data breaches for an email or a domain, or a password
    Leak(LeakArgs),
    /// Auto mode: runs every module and cross-references the results
    Auto(AutoArgs),
    /// Re-export a JSON report as Markdown or HTML
    Report(ReportArgs),
    /// Show the configuration (secrets masked) or the paths in use
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Real-time TUI (ratatui + crossterm)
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
    /// Discord ID (snowflake, 17 to 20 digits)
    #[arg(long, value_name = "ID")]
    pub discord: Option<String>,
    /// Do not generate Google Dorks
    #[arg(long)]
    pub no_dorks: bool,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Also save the JSON report in reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Args, Debug)]
pub struct EmailArgs {
    /// Email address to analyze
    pub address: String,
    /// Do not test SMTP (RCPT TO)
    #[arg(long)]
    pub no_smtp: bool,
    /// Do not query HaveIBeenPwned
    #[arg(long)]
    pub no_breaches: bool,
    /// Do not generate address variants
    #[arg(long)]
    pub no_variants: bool,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Also save the JSON report in reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Domain, URL or IP to analyze (or use --hosts)
    pub target: Option<String>,
    /// TCP host discovery on an IPv4 network (e.g. 192.168.1.0/24, up to 1024 addresses,
    /// network and broadcast excluded)
    #[arg(long, value_name = "CIDR", conflicts_with = "target")]
    pub hosts: Option<String>,
    /// quick | full | all | 1-1000 | 22,80,443
    #[arg(long, default_value = "quick")]
    pub ports: String,
    /// Scan protocol: tcp, udp or both
    #[arg(long, value_enum, default_value = "tcp")]
    pub protocol: ScanProtocol,
    /// Maximum number of IPs scanned per target
    #[arg(long, default_value_t = 4)]
    pub max_ips: usize,
    /// Do not retrieve TLS certificates
    #[arg(long)]
    pub no_cert: bool,
    /// Enumerate subdomains (crt.sh + DNS)
    #[arg(long)]
    pub subdomains: bool,
    /// Disable HTTP header retrieval
    #[arg(long)]
    pub no_http: bool,
    /// Connection timeout per port (seconds, default: --socket-timeout or config)
    #[arg(long)]
    pub timeout: Option<u64>,
    /// Delay before each probe in ms (overrides rate_limit_ms)
    #[arg(long)]
    pub rate_limit_ms: Option<u64>,
    /// Number of concurrent probes (default 256, max 2048)
    #[arg(long)]
    pub concurrency: Option<usize>,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Also save the JSON report in reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Subcommand, Debug)]
pub enum PhishCmd {
    /// Generate a test HTML template and a campaign description
    Generate {
        #[arg(long, default_value = "login")]
        template: String,
        #[arg(long, default_value = "reports/phishing")]
        output_dir: PathBuf,
    },
    /// Start the local click-tracking server (127.0.0.1)
    Serve {
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, default_value = "login")]
        template: String,
    },
}

#[derive(Args, Debug)]
pub struct WhoisArgs {
    /// Domain, URL or IP address to query
    pub target: String,
    /// Also show the raw WHOIS server response
    #[arg(long)]
    pub raw: bool,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Also save the JSON report in reports/
    #[arg(long)]
    pub save: bool,
}

#[derive(Args, Debug)]
pub struct LeakArgs {
    /// Email address to check on HaveIBeenPwned (API key required)
    #[arg(long, value_name = "EMAIL")]
    pub email: Option<String>,
    /// Domain to check against the public HaveIBeenPwned breach catalogue (no key)
    #[arg(long, value_name = "DOMAIN")]
    pub domain: Option<String>,
    /// Read a password on stdin and check it with Pwned Passwords (k-anonymity,
    /// only the first 5 SHA-1 characters are sent)
    #[arg(long)]
    pub password_stdin: bool,
    #[arg(long, value_enum, default_value = "table")]
    pub output: SimpleFormat,
    /// Also save the JSON report in reports/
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
    /// Discord ID (snowflake, 17 to 20 digits)
    #[arg(long, value_name = "ID")]
    pub discord: Option<String>,
    /// Modules to run (comma-separated, e.g. osint,emails)
    #[arg(long, value_enum, value_delimiter = ',', conflicts_with = "skip")]
    pub only: Option<Vec<AutoModule>>,
    /// Modules to skip (comma-separated, e.g. recon,vuln)
    #[arg(long, value_enum, value_delimiter = ',')]
    pub skip: Option<Vec<AutoModule>>,
    /// Delay before each network probe in ms (overrides rate_limit_ms)
    #[arg(long)]
    pub rate_limit_ms: Option<u64>,
    /// Number of concurrent scan probes (default 256, max 2048)
    #[arg(long)]
    pub concurrency: Option<usize>,
    #[arg(long, value_enum, default_value = "table")]
    pub output: OutputFormat,
    /// Do not save reports to disk
    #[arg(long)]
    pub no_save: bool,
}

#[derive(Args, Debug)]
pub struct ReportArgs {
    /// JSON report generated by auto, scan or whois
    pub input: PathBuf,
    #[arg(long, value_enum, default_value = "markdown")]
    pub format: ReportFormat,
    /// Output file (otherwise printed to stdout)
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Show the effective configuration with secrets masked
    Show,
    /// Show the config, logs and reports locations
    Path,
}
