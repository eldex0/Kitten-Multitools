use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// ~/.config/kittn (ou %USERPROFILE%\.config\kittn sous Windows).
fn user_config_dir(name: &str) -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config").join(name)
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
    /// Timeout HTTP (secondes). None = utiliser timeout_secs.
    pub http_timeout_secs: Option<u64>,
    /// Timeout TCP/SMTP/TLS (secondes). None = utiliser timeout_secs.
    pub socket_timeout_secs: Option<u64>,
    /// Proxy HTTP(S), ex: http://127.0.0.1:8080 (requêtes HTTP uniquement).
    pub proxy: Option<String>,
    /// Legacy setting, ignored. No cookie has an authorized origin.
    pub cookie: Option<String>,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            rate_limit_ms: 250,
            user_agent: "KittenMultitools/1.0.0".into(),
            http_timeout_secs: None,
            socket_timeout_secs: None,
            proxy: None,
            cookie: None,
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

fn setting(suffix: &str) -> Option<String> {
    let read = |prefix: &str| {
        std::env::var(format!("{prefix}_{suffix}"))
            .ok()
            .filter(|v| !v.trim().is_empty())
    };
    read("KITTN").or_else(|| {
        let v = read("ELDX")?;
        eprintln!("[!] ELDX_{suffix} is deprecated. Use KITTN_{suffix}.");
        Some(v)
    })
}

pub fn candidate_paths() -> Vec<PathBuf> {
    let mut paths: Vec<_> = setting("CONFIG").map(PathBuf::from).into_iter().collect();
    for name in ["kittn", "eldx"] {
        let file = format!("{name}.toml");
        paths.push(PathBuf::from(&file));
        paths.push(user_config_dir(name).join(&file));
    }
    paths
}

impl Config {
    /// Charge kittn.toml (cwd puis ~/.config/kittn) et applique les variables d'environnement.
    /// Aucune clé n'est codée en dur.
    pub fn load() -> (Config, Option<PathBuf>) {
        let mut cfg = Config::default();
        let mut used: Option<PathBuf> = None;
        for p in candidate_paths() {
            if p.is_file() {
                if p.ends_with("eldx.toml") {
                    eprintln!("[!] eldx.toml is deprecated. Use kittn.toml.");
                }
                if let Ok(text) = std::fs::read_to_string(&p) {
                    match toml::from_str::<Config>(&text) {
                        Ok(c) => {
                            cfg = c;
                            used = Some(p);
                            break;
                        }
                        Err(_) => {
                            eprintln!(
                                "[!] Invalid configuration file ignored. Trying next location."
                            )
                        }
                    }
                } else {
                    break;
                }
            }
        }

        let fallback = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        if let Some(v) = setting("HIBP_KEY").or_else(|| fallback("HIBP_API_KEY")) {
            cfg.api.hibp_api_key = Some(v);
        }
        if let Some(v) = setting("IPINFO_TOKEN").or_else(|| fallback("IPINFO_TOKEN")) {
            cfg.api.ipinfo_token = Some(v);
        }
        if let Some(v) = setting("TIMEOUT_SECS").and_then(|v| v.parse().ok()) {
            cfg.net.timeout_secs = v;
        }
        if let Some(v) = setting("RATE_LIMIT_MS").and_then(|v| v.parse().ok()) {
            cfg.net.rate_limit_ms = v;
        }
        if let Some(v) = setting("PHISHING_PORT").and_then(|v| v.parse().ok()) {
            cfg.tools.phishing_port = v;
        }
        (cfg, used)
    }

    pub fn http_client(&self) -> anyhow::Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .timeout(self.http_timeout())
            .user_agent(&self.net.user_agent);
        if let Some(proxy) = self
            .net
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let url =
                reqwest::Url::parse(proxy).map_err(|_| anyhow::anyhow!("invalid proxy URL"))?;
            anyhow::ensure!(
                matches!(url.scheme(), "http" | "https")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.path() == "/",
                "only credential-free HTTP(S) proxy origins are supported"
            );
            builder = builder
                .proxy(reqwest::Proxy::all(url).map_err(|_| anyhow::anyhow!("invalid proxy"))?);
        }
        builder
            .build()
            .map_err(|_| anyhow::anyhow!("invalid HTTP client configuration"))
    }

    /// Timeout des requêtes HTTP (minimum 2 s).
    pub fn http_timeout(&self) -> Duration {
        Duration::from_secs(
            self.net
                .http_timeout_secs
                .unwrap_or(self.net.timeout_secs)
                .max(2),
        )
    }

    /// Timeout des connexions TCP, SMTP et TLS (secondes, minimum 1).
    pub fn socket_timeout(&self) -> u64 {
        self.net
            .socket_timeout_secs
            .unwrap_or(self.net.timeout_secs)
            .max(1)
    }

    pub fn rate_limit(&self) -> Duration {
        Duration::from_millis(self.net.rate_limit_ms)
    }
}

pub fn mask_opt(value: &Option<String>) -> String {
    match value {
        Some(v) if !v.trim().is_empty() => "****".into(),
        _ => "not set".to_string(),
    }
}

impl Config {
    /// Affiche la configuration avec les secrets masqués.
    pub fn display_masked(&self, path: &Option<PathBuf>) {
        println!("Configuration:");
        match path {
            Some(p) => println!("  file             : {}", p.display()),
            None => println!("  file             : none (default values + environment variables)"),
        }
        println!("  HIBP API key     : {}", mask_opt(&self.api.hibp_api_key));
        println!("  IPinfo token     : {}", mask_opt(&self.api.ipinfo_token));
        println!("  timeout_secs     : {}", self.net.timeout_secs);
        println!("  http_timeout     : {} s", self.http_timeout().as_secs());
        println!("  socket_timeout   : {} s", self.socket_timeout());
        println!("  rate_limit_ms    : {}", self.net.rate_limit_ms);
        println!("  user_agent       : configured");
        println!("  proxy            : {}", mask_opt(&self.net.proxy));
        println!("  cookie           : {}", mask_opt(&self.net.cookie));
        println!("  phishing_port    : {}", self.tools.phishing_port);
        println!("  reports_dir      : {}", self.tools.reports_dir);
        println!("  logs_dir         : {}", self.tools.logs_dir);
    }
}

/// Drop the response as soon as the decoded byte budget is exhausted.
/// Partial API documents must never be treated as negative results.
pub async fn read_body(mut response: reqwest::Response, limit: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(limit.min(8192));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("HTTP body interrupted"))?
    {
        anyhow::ensure!(
            chunk.len() <= limit - bytes.len(),
            "HTTP response too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
pub async fn read_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> anyhow::Result<T> {
    let bytes = read_body(response, 4 * 1024 * 1024).await?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid JSON response"))
}

/// Short in-memory cache for public API replies (per process).
static HTTP_CACHE: OnceLock<Mutex<HashMap<String, (Instant, String)>>> = OnceLock::new();

/// GET a public API with a short in-memory cache and up to 3 attempts.
/// Retries on network errors, HTTP 429 and 5xx, with a small backoff.
/// `bearer` is only used to build the request; the cache key never stores it.
pub async fn cached_get_text(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
    ttl: Duration,
) -> Result<String, String> {
    let cache = HTTP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{url}|bearer={}", bearer.is_some());
    if let Ok(guard) = cache.lock() {
        if let Some((at, body)) = guard.get(&key) {
            if at.elapsed() < ttl {
                return Ok(body.clone());
            }
        }
    }
    let mut last = "network error".to_string();
    for attempt in 0..3u64 {
        let mut request = client.get(url);
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        match request.send().await {
            Ok(resp) => {
                let status = resp.status();
                let code = status.as_u16();
                if status.is_success() {
                    let bytes = read_body(resp, 2 * 1024 * 1024)
                        .await
                        .map_err(|_| "unreadable response".to_string())?;
                    let body = String::from_utf8(bytes)
                        .map_err(|_| "invalid UTF-8 response".to_string())?;
                    if let Ok(mut guard) = cache.lock() {
                        if guard.len() > 128 {
                            guard.clear();
                        }
                        guard.insert(key.clone(), (Instant::now(), body.clone()));
                    }
                    return Ok(body);
                }
                last = format!("HTTP {code}");
                if (code == 429 || status.is_server_error()) && attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(400 * (attempt + 1))).await;
                    continue;
                }
                return Err(last);
            }
            Err(_) => {
                last = "network error".into();
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(400 * (attempt + 1))).await;
                }
            }
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn receive(listener: &TcpListener, reply: &[u8]) -> String {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut b = [0; 512];
        while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
            let n = socket.read(&mut b).await.unwrap();
            assert_ne!(n, 0);
            request.extend_from_slice(&b[..n]);
        }
        let _ = socket.write_all(reply).await;
        String::from_utf8(request).unwrap().to_ascii_lowercase()
    }

    #[tokio::test]
    async fn no_cookie_or_credentials_on_redirect_or_reuse() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}/", first.local_addr().unwrap());
        let other = format!("http://{}/", second.local_addr().unwrap());
        let redirect=format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {other}\r\nSet-Cookie: test=fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let mut cfg = Config::default();
        cfg.net.cookie = Some("session=fake-cookie".into());
        cfg.api.hibp_api_key = Some("fake-key".into());
        cfg.api.ipinfo_token = Some("fake-token".into());
        cfg.net.http_timeout_secs = Some(2);
        let client = cfg.http_client().unwrap();
        let (a, status) = tokio::join!(
            receive(&first, redirect.as_bytes()),
            client
                .get(&origin)
                .header("hibp-api-key", "fake-key")
                .bearer_auth("fake-token")
                .send()
        );
        assert_eq!(status.unwrap().status(), 307);
        assert!(a.contains("fake-key") && a.contains("fake-token"));
        assert!(!a.contains("cookie:"));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), second.accept())
                .await
                .is_err()
        );
        let (b, status) = tokio::join!(
            receive(
                &second,
                b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
            ),
            client.get(other).send()
        );
        assert_eq!(status.unwrap().status(), 204);
        for marker in [
            "authorization",
            "cookie",
            "fake-",
            "hibp-api-key",
            "referer",
        ] {
            assert!(!b.contains(marker));
        }
    }

    #[tokio::test]
    async fn body_limit_applies_to_chunked_responses_and_interrupted_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = Config::default().http_client().unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        for (reply, expected) in [
            (
                "Transfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n0\r\n\r\n",
                Ok("1234"),
            ),
            (
                "Transfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n2\r\n56\r\n0\r\n\r\n",
                Err("HTTP response too large"),
            ),
            ("Content-Length: 4\r\n\r\n12", Err("HTTP body interrupted")),
        ] {
            let reply = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n{reply}");
            let (_, response) = tokio::join!(
                receive(&listener, reply.as_bytes()),
                client.get(&url).send()
            );
            let result = read_body(response.unwrap(), 4).await;
            assert_eq!(
                result
                    .map(|v| String::from_utf8(v).unwrap())
                    .map_err(|e| e.to_string()),
                expected.map(String::from).map_err(String::from)
            );
        }
    }

    #[test]
    fn invalid_client_settings_fail_closed() {
        let mut cfg = Config::default();
        cfg.net.proxy = Some("http://fixture:fake@127.0.0.1:1".into());
        assert!(!cfg.http_client().unwrap_err().to_string().contains("fake"));
        cfg.net.proxy = None;
        cfg.net.user_agent = "broken\r\nCookie: fake".into();
        assert!(cfg.http_client().is_err());
    }
}
