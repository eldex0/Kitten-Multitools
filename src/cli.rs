use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "kittn",
    version,
    long_version = concat!(
        env!("CARGO_PKG_VERSION"),
        " — Kitten Multitools\nModules: osint, user, ip, email, whois, leak, scan, phishing, auto, report, config, encode, decode, hash, strings, exif, search, ipgen, dns, mailsec, webcheck, discord, plugin, doctor, tui\nReport schema: 3"
    ),
    after_help = "Run kittn with no arguments in a terminal to open the dashboard. F1 opens Help.",
    about = "Kitten Multitools — personal exposure review and local utilities. Use only with permission."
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
    /// Deprecated and ignored. Unscoped cookies are disabled
    #[arg(long, global = true, value_name = "COOKIE")]
    pub cookie: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// OSINT search by name, username, email, domain, IP, phone or Discord ID
    Osint(OsintArgs),
    /// Search a username on public websites (no login, no private data)
    #[command(alias = "username")]
    User {
        /// Username (letters, digits, dot, dash, underscore; max 39)
        username: String,
        #[arg(long, value_enum, default_value = "table")]
        output: SimpleFormat,
        /// Also save the JSON report in reports/
        #[arg(long)]
        save: bool,
    },
    /// Public IP address lookup: location, organization, hostname (IPinfo)
    Ip {
        /// IPv4 or IPv6 address
        address: String,
        #[arg(long, value_enum, default_value = "table")]
        output: SimpleFormat,
        /// Also save the JSON report in reports/
        #[arg(long)]
        save: bool,
    },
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
    /// Encode UTF-8 text as Base64, or read stdin when omitted
    Encode {
        text: Option<String>,
        /// Use the URL-safe Base64 alphabet (- and _ instead of + and /)
        #[arg(long)]
        url: bool,
    },
    /// Decode Base64 into printable UTF-8, or read stdin when omitted
    Decode {
        text: Option<String>,
        /// Input uses the URL-safe Base64 alphabet
        #[arg(long)]
        url: bool,
    },
    /// Hash one local regular file or text (SHA-256 by default)
    Hash {
        /// Local regular file to hash (or use --text)
        file: Option<PathBuf>,
        /// Hash this text instead of a file
        #[arg(long, conflicts_with = "file")]
        text: Option<String>,
        /// Hash algorithm: md5, sha1, sha256, sha512 or all
        #[arg(long, value_enum, default_value_t = HashAlgo::Sha256)]
        algo: HashAlgo,
    },
    /// Extract printable text strings from a local file (offline)
    Strings {
        file: PathBuf,
        /// Minimum string length (3-64)
        #[arg(long, default_value_t = 4)]
        min: usize,
        /// Also extract UTF-16LE (wide) ASCII strings
        #[arg(long)]
        wide: bool,
    },
    /// DNS records for a domain, or PTR records for an IP address
    Dns {
        /// Domain or IP address to query
        domain: String,
        /// Record types to query (comma-separated: A, AAAA, MX, TXT, NS, CNAME, SOA, PTR, ANY)
        #[arg(long, value_name = "TYPE", value_delimiter = ',')]
        types: Vec<String>,
        #[arg(long, value_enum, default_value = "table")]
        output: SimpleFormat,
    },
    /// Email security: SPF, DMARC, MTA-STS and optional DKIM selector
    Mailsec {
        /// Domain to check
        domain: String,
        /// DKIM selector to check (e.g. default, google)
        #[arg(long)]
        selector: Option<String>,
        #[arg(long, value_enum, default_value = "table")]
        output: SimpleFormat,
    },
    /// HTTP security header audit: HSTS, CSP, cookie flags and grade
    Webcheck {
        /// URL or domain to audit
        url: String,
        /// Follow up to 3 HTTP(S) redirects and audit the final page
        #[arg(long)]
        follow: bool,
        #[arg(long, value_enum, default_value = "table")]
        output: SimpleFormat,
    },
    /// Public Discord tools: snowflake, invite, widget, template and link (no login)
    Discord {
        #[command(subcommand)]
        action: DiscordCmd,
    },
    /// Python plugins in the plugins/ folder (local scripts, JSON protocol)
    Plugin {
        #[command(subcommand)]
        action: PluginCmd,
    },
    /// Read EXIF metadata from a local JPEG image (camera, date, GPS)
    Exif { file: PathBuf },
    /// Search a local text file offline (case-insensitive, line numbers)
    Search {
        file: PathBuf,
        /// Text to find
        #[arg(long, short)]
        query: String,
        /// Number of context lines around each match (0-10)
        #[arg(long, short, default_value_t = 0)]
        context: usize,
        /// Treat the query as a regular expression (case-insensitive)
        #[arg(long)]
        regex: bool,
    },
    /// Generate random IPv4 or IPv6 addresses for local testing
    Ipgen {
        /// Number of addresses (1-10000)
        #[arg(long, default_value_t = 1)]
        count: usize,
        /// Restrict to an IPv4 CIDR (e.g. 192.168.1.0/24)
        #[arg(long)]
        cidr: Option<String>,
        /// Generate global unicast IPv6 addresses (2000::/3) instead of IPv4
        #[arg(long, conflicts_with = "cidr")]
        ipv6: bool,
    },
    /// Local configuration diagnostics and safety tips, without network requests
    Doctor,
    /// Personal exposure review for yourself or a consenting person. Local by default
    Auto(AutoArgs),
    /// Re-export JSON as Markdown, HTML, JSON or TXT (personal reviews)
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
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    All,
}

impl HashAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlgo::Md5 => "md5",
            HashAlgo::Sha1 => "sha1",
            HashAlgo::Sha256 => "sha256",
            HashAlgo::Sha512 => "sha512",
            HashAlgo::All => "all",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum PluginCmd {
    /// List Python plugins found in plugins/
    List,
    /// Run one Python plugin by name
    Run {
        /// Plugin name (file name without .py)
        name: String,
        /// Input text (stdin when omitted)
        #[arg(long)]
        input: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DiscordCmd {
    /// Decode a Discord snowflake ID (timestamp, worker, process, increment)
    Snowflake { id: String },
    /// Build a snowflake ID from Unix seconds or an ISO 8601 timestamp
    Encode { timestamp: String },
    /// Public information about a Discord invite (no login)
    Invite { code: String },
    /// Public widget information for a Discord server (no login)
    Widget { guild_id: String },
    /// Public guild template information (no login)
    Template { code: String },
    /// Decode a Discord message or channel link locally (IDs and dates)
    Link { url: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SimpleFormat {
    Table,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Table,
    #[value(alias = "text")]
    Txt,
    Json,
    Markdown,
    Html,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    #[value(alias = "text")]
    Txt,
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
    /// Full name (or use several values for one search)
    #[arg(long)]
    pub name: Option<String>,
    /// One or more usernames (repeat or comma-separate)
    #[arg(long, value_delimiter = ',')]
    pub username: Vec<String>,
    /// One or more email addresses (repeat or comma-separate)
    #[arg(long, value_delimiter = ',')]
    pub email: Vec<String>,
    /// One or more domains (repeat or comma-separate)
    #[arg(long, value_delimiter = ',')]
    pub domain: Vec<String>,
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
    /// Show the exact detection rule behind each finding
    #[arg(long)]
    pub explain: bool,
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
    /// Allow the free XposedOrNot fallback: without an HIBP key (or if HIBP fails),
    /// the email address is sent to this third-party public API. In an interactive
    /// terminal you are asked first when this flag is absent.
    #[arg(long)]
    pub fallback: bool,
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
    /// Offer to send the supplied email to Have I Been Pwned after interactive consent
    #[arg(long, requires = "email")]
    pub check_breaches: bool,
    /// Local sections to include. Legacy recon is disabled
    #[arg(long, value_enum, value_delimiter = ',', conflicts_with = "skip")]
    pub only: Option<Vec<AutoModule>>,
    /// Modules to skip (comma-separated, e.g. recon,vuln)
    #[arg(long, value_enum, value_delimiter = ',')]
    pub skip: Option<Vec<AutoModule>>,
    #[arg(long, value_enum, default_value = "table")]
    pub output: OutputFormat,
    /// Save a masked report locally in --output-dir. Multiple formats may be comma-separated.
    #[arg(long,value_enum,value_delimiter=',',num_args=0..=1,default_missing_value="txt",conflicts_with="no_save")]
    pub save: Vec<ReportFormat>,
    /// Explicitly keep reports in memory (the default)
    #[arg(long)]
    pub no_save: bool,
}

#[derive(Args, Debug)]
pub struct ReportArgs {
    /// JSON from auto, scan, hosts, email, osint, leak, whois, user or ip
    pub input: PathBuf,
    #[arg(long, value_enum, default_value = "markdown")]
    pub format: ReportFormat,
    /// Output file (otherwise printed to stdout)
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Keep real values instead of masking personal data (use with care)
    #[arg(long)]
    pub no_mask: bool,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Show the effective configuration with secrets masked
    Show,
    /// Show the config, logs and reports locations
    Path,
}
