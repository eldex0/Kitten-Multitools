use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// ~/.config/eldx (ou %USERPROFILE%\.config\eldx sous Windows).
fn user_config_dir() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config").join("eldx")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub api: ApiConfig,
    pub net: NetConfig,
    pub tools: ToolsConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub hibp_api_key: Option<String>,
    pub ipinfo_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetConfig {
    pub timeout_secs: u64,
    pub rate_limit_ms: u64,
    pub user_agent: String,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            rate_limit_ms: 250,
            user_agent: "EldexToolkit/0.1 (+usage-autorise)".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolsConfig {
    pub phishing_port: u16,
    pub reports_dir: String,
    pub logs_dir: String,
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            phishing_port: 8080,
            reports_dir: "reports".into(),
            logs_dir: "logs".into(),
        }
    }
}

pub fn candidate_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(p) = std::env::var("ELDX_CONFIG") {
        paths.push(PathBuf::from(p));
    }
    paths.push(PathBuf::from("eldx.toml"));
    paths.push(user_config_dir().join("eldx.toml"));
    paths
}

impl Config {
    /// Charge eldx.toml (cwd puis ~/.config/eldx) et applique les variables d'environnement.
    /// Aucune clé n'est codée en dur.
    pub fn load() -> (Config, Option<PathBuf>) {
        let mut cfg = Config::default();
        let mut used: Option<PathBuf> = None;
        for p in candidate_paths() {
            if p.is_file() {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    match toml::from_str::<Config>(&text) {
                        Ok(c) => {
                            cfg = c;
                            used = Some(p);
                        }
                        Err(e) => eprintln!("[!] eldx.toml invalide ({}): {e}", p.display()),
                    }
                }
                break;
            }
        }

        let env = |names: &[&str]| -> Option<String> {
            names
                .iter()
                .filter_map(|n| std::env::var(n).ok())
                .find(|v| !v.trim().is_empty())
        };

        if let Some(v) = env(&["ELDX_HIBP_KEY", "HIBP_API_KEY"]) {
            cfg.api.hibp_api_key = Some(v);
        }
        if let Some(v) = env(&["ELDX_IPINFO_TOKEN", "IPINFO_TOKEN"]) {
            cfg.api.ipinfo_token = Some(v);
        }
        if let Some(v) = env(&["ELDX_TIMEOUT_SECS"]).and_then(|v| v.parse().ok()) {
            cfg.net.timeout_secs = v;
        }
        if let Some(v) = env(&["ELDX_RATE_LIMIT_MS"]).and_then(|v| v.parse().ok()) {
            cfg.net.rate_limit_ms = v;
        }
        if let Some(v) = env(&["ELDX_PHISHING_PORT"]).and_then(|v| v.parse().ok()) {
            cfg.tools.phishing_port = v;
        }
        (cfg, used)
    }

    pub fn http_client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(self.net.timeout_secs.max(2)))
            .user_agent(self.net.user_agent.clone())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    pub fn rate_limit(&self) -> Duration {
        Duration::from_millis(self.net.rate_limit_ms)
    }
}

/// Masque une valeur secrète: 4 premiers caractères + **** + 2 derniers.
pub fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 6 {
        return "****".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}****{tail}")
}

pub fn mask_opt(value: &Option<String>) -> String {
    match value {
        Some(v) if !v.trim().is_empty() => mask(v.trim()),
        _ => "non configurée".to_string(),
    }
}

impl Config {
    /// Affiche la configuration avec les secrets masqués.
    pub fn display_masked(&self, path: &Option<PathBuf>) {
        println!("Configuration:");
        match path {
            Some(p) => println!("  fichier          : {}", p.display()),
            None => println!(
                "  fichier          : aucun (valeurs par défaut + variables d'environnement)"
            ),
        }
        println!("  HIBP API key     : {}", mask_opt(&self.api.hibp_api_key));
        println!("  IPinfo token     : {}", mask_opt(&self.api.ipinfo_token));
        println!("  timeout_secs     : {}", self.net.timeout_secs);
        println!("  rate_limit_ms    : {}", self.net.rate_limit_ms);
        println!("  user_agent       : {}", self.net.user_agent);
        println!("  phishing_port    : {}", self.tools.phishing_port);
        println!("  reports_dir      : {}", self.tools.reports_dir);
        println!("  logs_dir         : {}", self.tools.logs_dir);
    }
}
