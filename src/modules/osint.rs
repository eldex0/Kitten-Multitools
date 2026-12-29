use anyhow::Result;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

use crate::config::Config;
use crate::reporter::Reporter;

pub const FREE_EMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.fr",
    "outlook.com",
    "outlook.fr",
    "hotmail.com",
    "hotmail.fr",
    "live.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "gmx.com",
    "gmx.fr",
    "aol.com",
    "yandex.com",
    "orange.fr",
    "free.fr",
    "laposte.net",
    "sfr.fr",
    "wanadoo.fr",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsintInput {
    pub name: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub phone: Option<String>,
    /// Identifiant Discord (snowflake).
    #[serde(default)]
    pub discord_id: Option<String>,
}

impl OsintInput {
    /// Valeurs personnelles fournies (pour le masquage `--redact`).
    pub fn personal_values(&self) -> Vec<String> {
        [
            &self.name,
            &self.username,
            &self.email,
            &self.phone,
            &self.discord_id,
        ]
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.username.is_none()
            && self.email.is_none()
            && self.domain.is_none()
            && self.ip.is_none()
            && self.phone.is_none()
            && self.discord_id.is_none()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpInfo {
    pub ip: String,
    pub hostname: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub org: Option<String>,
    pub loc: Option<String>,
    pub timezone: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsernameHit {
    pub site: String,
    pub url: String,
    pub found: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Breach {
    pub name: String,
    pub title: Option<String>,
    pub date: Option<String>,
    pub pwn_count: Option<u64>,
    pub data_classes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BreachResult {
    pub email: String,
    pub checked: bool,
    pub note: Option<String>,
    pub breaches: Vec<Breach>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhoneInfo {
    pub input: String,
    pub e164: Option<String>,
    pub valid: bool,
    pub country_hint: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscordInfo {
    pub id: String,
    pub valid: bool,
    /// Date de création du compte, déduite du snowflake (UTC).
    pub created_at: Option<String>,
    pub profile_url: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsintReport {
    #[serde(default)]
    pub schema_version: u32,
    pub input: OsintInput,
    pub ip_info: Option<IpInfo>,
    pub username_hits: Vec<UsernameHit>,
    pub breaches: Vec<BreachResult>,
    pub phone: Option<PhoneInfo>,
    #[serde(default)]
    pub discord: Option<DiscordInfo>,
    pub dorks: Vec<String>,
    pub pivots: Vec<String>,
    pub notes: Vec<String>,
}

pub fn split_email(email: &str) -> (String, String) {
    match email.split_once('@') {
        Some((l, d)) => (l.to_lowercase(), d.to_lowercase()),
        None => (email.to_lowercase(), String::new()),
    }
}

pub fn is_free_email_domain(domain: &str) -> bool {
    FREE_EMAIL_DOMAINS.contains(&domain.to_lowercase().as_str())
}

/// Pseudo déduit d'une adresse email (partie locale sans séparateurs ni suffixe +tag).
pub fn username_from_email(email: &str) -> Option<String> {
    let (local, _) = split_email(email);
    let base = local.split('+').next().unwrap_or("").to_string();
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect();
    if cleaned.len() >= 3 {
        Some(cleaned)
    } else {
        None
    }
}

pub async fn ip_lookup(client: &Client, cfg: &Config, ip: &str, rep: &Reporter) -> Result<IpInfo> {
    rep.info(format!("IPinfo: querying {ip}"));
    let ip = ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| anyhow::anyhow!("invalid IP address"))?;
    let mut request = client.get(format!("https://ipinfo.io/{ip}/json"));
    if let Some(token) = &cfg.api.ipinfo_token {
        request = request.bearer_auth(token);
    }
    let resp = tokio::time::timeout(
        Duration::from_secs(cfg.net.timeout_secs.max(5)),
        request.send(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timeout IPinfo"))?
    .map_err(|_| anyhow::anyhow!("IPinfo request failed"))?;
    let status = resp.status();
    if status.as_u16() == 429 {
        anyhow::bail!("IPinfo: rate limit reached (HTTP 429)");
    }
    if !status.is_success() {
        anyhow::bail!("IPinfo: HTTP {status}");
    }
    let v: Value = crate::config::read_json(resp).await?;
    if v.get("error").is_some() {
        anyhow::bail!("IPinfo service error");
    }
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
    Ok(IpInfo {
        ip: get("ip").unwrap_or_else(|| ip.to_string()),
        hostname: get("hostname"),
        city: get("city"),
        region: get("region"),
        country: get("country"),
        org: get("org"),
        loc: get("loc"),
        timezone: get("timezone"),
        source: if cfg.api.ipinfo_token.is_some() {
            "ipinfo.io (token)".into()
        } else {
            "ipinfo.io (no token)".into()
        },
    })
}

/// Username accepted by public profile sites: 1-39 chars, letters, digits, dot, dash, underscore.
pub fn valid_username(username: &str) -> bool {
    let u = username.trim().trim_start_matches('@');
    !u.is_empty()
        && u.len() <= 39
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Vérifie la présence d'un pseudo sur plusieurs sites publics (idée: username tracker).
pub async fn username_check(
    client: &Client,
    cfg: &Config,
    username: &str,
    rep: &Reporter,
) -> Vec<UsernameHit> {
    let u = username.trim().trim_start_matches('@').to_string();
    if !valid_username(&u) {
        rep.warn("Invalid username: use 1-39 letters, digits, dot, dash or underscore");
        return Vec::new();
    }
    let mut hits = Vec::new();
    rep.info(format!("Searching username \"{u}\" on public platforms"));

    // (site, url de profil, url d'API, type de contrôle)
    let sites: Vec<(&str, String, String, &str)> = vec![
        (
            "GitHub",
            format!("https://github.com/{u}"),
            format!("https://api.github.com/users/{u}"),
            "github",
        ),
        (
            "GitLab",
            format!("https://gitlab.com/{u}"),
            format!("https://gitlab.com/api/v4/users?username={u}"),
            "gitlab",
        ),
        (
            "Reddit",
            format!("https://www.reddit.com/user/{u}"),
            format!("https://www.reddit.com/user/{u}/about.json"),
            "reddit",
        ),
        (
            "HackerNews",
            format!("https://news.ycombinator.com/user?id={u}"),
            format!("https://hacker-news.firebaseio.com/v0/user/{u}.json"),
            "hn",
        ),
        (
            "Keybase",
            format!("https://keybase.io/{u}"),
            format!("https://keybase.io/_/api/1.0/user/lookup.json?username={u}"),
            "keybase",
        ),
        (
            "Bluesky",
            format!("https://bsky.app/profile/{u}.bsky.social"),
            format!(
                "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social"
            ),
            "status200",
        ),
        (
            "Mastodon",
            format!("https://mastodon.social/@{u}"),
            format!("https://mastodon.social/api/v1/accounts/lookup?acct={u}"),
            "status200",
        ),
        (
            "PyPI",
            format!("https://pypi.org/user/{u}/"),
            format!("https://pypi.org/pypi/{u}/json"),
            "status200",
        ),
        (
            "npm",
            format!("https://www.npmjs.com/~{u}"),
            format!("https://registry.npmjs.org/-/user/org.couchdb.user:{u}"),
            "status200",
        ),
        // Mainstream platforms
        (
            "DockerHub",
            format!("https://hub.docker.com/u/{u}"),
            format!("https://hub.docker.com/v2/users/{u}/"),
            "status200",
        ),
        (
            "HuggingFace",
            format!("https://huggingface.co/{u}"),
            format!("https://huggingface.co/{u}"),
            "status200",
        ),
        (
            "Dev.to",
            format!("https://dev.to/{u}"),
            format!("https://dev.to/{u}"),
            "status200",
        ),
        (
            "SoundCloud",
            format!("https://soundcloud.com/{u}"),
            format!("https://soundcloud.com/{u}"),
            "status200",
        ),
        (
            "Chess.com",
            format!("https://www.chess.com/member/{u}"),
            format!("https://api.chess.com/pub/player/{u}"),
            "status200",
        ),
        (
            "Scratch",
            format!("https://scratch.mit.edu/users/{u}/"),
            format!("https://scratch.mit.edu/users/{u}/"),
            "status200",
        ),
        (
            "Pastebin",
            format!("https://pastebin.com/u/{u}"),
            format!("https://pastebin.com/u/{u}"),
            "status200",
        ),
        (
            "Wattpad",
            format!("https://www.wattpad.com/user/{u}"),
            format!("https://www.wattpad.com/user/{u}"),
            "status200",
        ),
        (
            "CodeWars",
            format!("https://www.codewars.com/users/{u}"),
            format!("https://www.codewars.com/users/{u}"),
            "status200",
        ),
        (
            "RubyGems",
            format!("https://rubygems.org/profiles/{u}"),
            format!("https://rubygems.org/profiles/{u}"),
            "status200",
        ),
        // Niche platforms
        (
            "crates.io",
            format!("https://crates.io/users/{u}"),
            format!("https://crates.io/api/v1/users/{u}"),
            "status200",
        ),
        (
            "Bitbucket",
            format!("https://bitbucket.org/{u}/"),
            format!("https://bitbucket.org/{u}/"),
            "softredir",
        ),
        (
            "Lichess",
            format!("https://lichess.org/@/{u}"),
            format!("https://lichess.org/api/user/{u}"),
            "status200",
        ),
        (
            "Codeberg",
            format!("https://codeberg.org/{u}"),
            format!("https://codeberg.org/{u}"),
            "status200",
        ),
        (
            "Gitea",
            format!("https://gitea.com/{u}"),
            format!("https://gitea.com/{u}"),
            "status200",
        ),
        (
            "Hackaday",
            format!("https://hackaday.io/{u}"),
            format!("https://hackaday.io/{u}"),
            "status200",
        ),
        (
            "Launchpad",
            format!("https://launchpad.net/~{u}"),
            format!("https://launchpad.net/~{u}"),
            "status200",
        ),
        (
            "MyAnimeList",
            format!("https://myanimelist.net/profile/{u}"),
            format!("https://myanimelist.net/profile/{u}"),
            "status200",
        ),
        (
            "itch.io",
            format!("https://{u}.itch.io/"),
            format!("https://{u}.itch.io/"),
            "softredir",
        ),
    ];

    let site_count = sites.len();
    for (site_index, (site, profile, api, kind)) in sites.into_iter().enumerate() {
        let mut hit = UsernameHit {
            site: site.to_string(),
            url: profile.clone(),
            found: false,
            note: None,
        };
        match client.get(&api).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                match kind {
                    "github" => hit.found = code == 200,
                    "status200" => hit.found = code == 200,
                    // Existing profile redirects to its canonical URL; missing profiles return 404.
                    "softredir" => hit.found = matches!(code, 200 | 301 | 302 | 307 | 308),
                    "gitlab" if code == 200 => {
                        hit.found = crate::config::read_json::<Value>(resp)
                            .await
                            .map(|v| v.as_array().map(|a| !a.is_empty()).unwrap_or(false))
                            .unwrap_or_else(|_| {
                                hit.note = Some("unreadable response".into());
                                false
                            });
                    }
                    "reddit" if code == 200 => {
                        hit.found = crate::config::read_json::<Value>(resp)
                            .await
                            .map(|v| v["data"]["name"].is_string())
                            .unwrap_or_else(|_| {
                                hit.note = Some("unreadable response".into());
                                false
                            });
                    }
                    "hn" if code == 200 => {
                        hit.found = crate::config::read_json::<Value>(resp)
                            .await
                            .map(|v| !v.is_null())
                            .unwrap_or_else(|_| {
                                hit.note = Some("unreadable response".into());
                                false
                            });
                    }
                    "keybase" if code == 200 => {
                        hit.found = crate::config::read_json::<Value>(resp)
                            .await
                            .map(|v| {
                                let ok = v["status"]["name"].as_str() == Some("OK");
                                let them = v["them"]
                                    .as_array()
                                    .map(|a| a.iter().any(|x| !x.is_null()))
                                    .unwrap_or(false);
                                ok && them
                            })
                            .unwrap_or_else(|_| {
                                hit.note = Some("unreadable response".into());
                                false
                            });
                    }
                    _ => {}
                }
                let soft_ok = kind == "softredir" && matches!(code, 301 | 302 | 307 | 308);
                if code != 200 && code != 404 && !soft_ok && !(kind == "status200" && code == 400) {
                    hit.note = Some(if matches!(code, 403 | 429) {
                        format!(
                            "HTTP {code}: site blocked the automated check (not a negative result)"
                        )
                    } else {
                        format!("HTTP {code} (check inconclusive)")
                    });
                }
            }
            Err(_) => {
                hit.note = Some("network error".into());
            }
        }
        if hit.found {
            rep.ok(format!("Username found on {site}: {}", hit.url));
        } else if let Some(n) = &hit.note {
            rep.warn(format!("{site}: {n}"));
        } else {
            rep.info(format!("{site}: no public account for \"{u}\""));
        }
        hits.push(hit);
        if site_index + 1 < site_count {
            tokio::time::sleep(cfg.rate_limit()).await;
        }
    }
    hits
}

/// Recherche de fuites via HaveIBeenPwned (clé API requise, jamais en dur).
pub async fn email_breaches(
    client: &Client,
    cfg: &Config,
    email: &str,
    rep: &Reporter,
) -> BreachResult {
    let result = fetch_breaches(client, cfg, email).await;
    if result.checked {
        rep.info(format!(
            "HIBP completed. {} known breach(es).",
            result.breaches.len()
        ));
    }
    result
}

/// Breach lookup for an email: HIBP when a key is configured, otherwise (or on
/// failure) the free public XposedOrNot API (breach names only).
pub(super) async fn fetch_breaches(client: &Client, cfg: &Config, email: &str) -> BreachResult {
    let key_configured = cfg
        .api
        .hibp_api_key
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty());
    let hibp = if key_configured {
        Some(fetch_hibp_breaches(client, cfg, email).await)
    } else {
        None
    };
    if let Some(res) = &hibp {
        if res.checked {
            return res.clone();
        }
    }
    match crate::modules::leak::xposed_names(client, email).await {
        Ok(names) => {
            let breaches = names
                .into_iter()
                .map(|name| Breach {
                    name,
                    title: None,
                    date: None,
                    pwn_count: None,
                    data_classes: Vec::new(),
                })
                .collect();
            let mut note = hibp.and_then(|r| r.note).unwrap_or_else(|| {
                "HIBP key missing (KITTN_HIBP_KEY / api.hibp_api_key). Free fallback used.".into()
            });
            note.push_str(" Source: XposedOrNot (breach names only).");
            BreachResult {
                email: email.to_string(),
                checked: true,
                note: Some(note),
                breaches,
            }
        }
        Err(e) => {
            let mut note = hibp
                .and_then(|r| r.note)
                .unwrap_or_else(|| "HIBP key missing (KITTN_HIBP_KEY / api.hibp_api_key).".into());
            note.push_str(&format!(" XposedOrNot fallback failed: {e}"));
            BreachResult {
                email: email.to_string(),
                checked: false,
                note: Some(note),
                breaches: Vec::new(),
            }
        }
    }
}

/// This path never logs the address, URL or untrusted response.
async fn fetch_hibp_breaches(client: &Client, cfg: &Config, email: &str) -> BreachResult {
    let Some(key) = cfg
        .api
        .hibp_api_key
        .as_ref()
        .filter(|k| !k.trim().is_empty())
    else {
        return BreachResult {
            email: email.to_string(),
            checked: false,
            note: Some(
                "HIBP key missing (KITTN_HIBP_KEY / api.hibp_api_key). Breach check skipped."
                    .to_string(),
            ),
            breaches: Vec::new(),
        };
    };

    let Ok(mut key_header) = reqwest::header::HeaderValue::from_str(key.trim()) else {
        return BreachResult {
            email: email.into(),
            note: Some("invalid HIBP key format".into()),
            ..Default::default()
        };
    };
    key_header.set_sensitive(true);
    let mut url = reqwest::Url::parse("https://haveibeenpwned.com/api/v3/breachedaccount")
        .expect("static HTTPS origin");
    url.path_segments_mut().expect("HTTPS path").push(email);
    url.set_query(Some("truncateResponse=false"));
    let resp = match client
        .get(url)
        .header("hibp-api-key", key_header)
        .header("user-agent", cfg.net.user_agent.clone())
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => {
            return BreachResult {
                email: email.to_string(),
                checked: false,
                note: Some("HIBP network error".into()),
                breaches: Vec::new(),
            }
        }
    };

    let code = resp.status().as_u16();
    match code {
        200 => {
            let Ok(list) = crate::config::read_json::<Vec<Value>>(resp).await else {
                return BreachResult {
                    email: email.into(),
                    note: Some("HIBP response unreadable or too large".into()),
                    ..Default::default()
                };
            };
            if list
                .iter()
                .any(|b| !b["Name"].as_str().is_some_and(|n| !n.trim().is_empty()))
            {
                return BreachResult {
                    email: email.into(),
                    note: Some("Invalid HIBP metadata".into()),
                    ..Default::default()
                };
            }
            let breaches: Vec<Breach> = list
                .iter()
                .map(|b| Breach {
                    name: b["Name"].as_str().unwrap_or("unknown").to_string(),
                    title: b["Title"].as_str().map(String::from),
                    date: b["BreachDate"].as_str().map(String::from),
                    pwn_count: b["PwnCount"].as_u64(),
                    data_classes: b["DataClasses"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect();
            BreachResult {
                email: email.to_string(),
                checked: true,
                note: None,
                breaches,
            }
        }
        404 => BreachResult {
            email: email.to_string(),
            checked: true,
            note: None,
            breaches: Vec::new(),
        },
        401 => BreachResult {
            email: email.to_string(),
            checked: false,
            note: Some("Invalid HIBP API key (HTTP 401).".into()),
            breaches: Vec::new(),
        },
        429 => BreachResult {
            email: email.to_string(),
            checked: false,
            note: Some("HIBP rate limit reached (HTTP 429).".into()),
            breaches: Vec::new(),
        },
        other => BreachResult {
            email: email.to_string(),
            checked: false,
            note: Some(format!("HIBP returned HTTP {other}.")),
            breaches: Vec::new(),
        },
    }
}

/// Analyse d'un identifiant Discord (snowflake) : validation et date de création du compte.
/// Le snowflake encode le nombre de millisecondes depuis l'époque Discord (2015-01-01 UTC)
/// dans ses 42 bits de poids fort. Aucune API Discord n'est appelée.
pub fn discord_lookup(input: &str, rep: &Reporter) -> DiscordInfo {
    const DISCORD_EPOCH_MS: u64 = 1_420_070_400_000;
    let cleaned: String = input
        .trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '@' | '!'))
        .to_string();
    let digits_ok = !cleaned.is_empty() && cleaned.chars().all(|c| c.is_ascii_digit());
    let parsed = if digits_ok {
        cleaned.parse::<u64>().ok()
    } else {
        None
    };
    let created_ms = parsed.and_then(|id| {
        let ts = (id >> 22) + DISCORD_EPOCH_MS;
        jiff::Timestamp::from_millisecond(ts as i64).ok()
    });
    let valid = parsed.is_some()
        && (17..=20).contains(&cleaned.len())
        && created_ms
            .map(|d| d.as_millisecond() >= DISCORD_EPOCH_MS as i64)
            .unwrap_or(false);
    let created_at = if valid {
        created_ms.map(|d| d.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
    } else {
        None
    };
    let profile_url = if valid {
        format!("https://discord.com/users/{cleaned}")
    } else {
        String::new()
    };
    let note = if valid {
        Some(
            "Discord ID (snowflake): the account creation date is derived from the timestamp. \
             The username and email are only accessible with authenticated API access."
                .into(),
        )
    } else {
        Some(
            "Invalid Discord ID: expected a numeric ID of 17 to 20 digits \
             (e.g. 80351110224678912)."
                .into(),
        )
    };
    if valid {
        rep.ok(format!(
            "Valid Discord ID: {cleaned} — account created on {}",
            created_at.clone().unwrap_or_else(|| "unknown date".into())
        ));
    } else {
        rep.warn(format!("Discord ID \"{input}\" invalid"));
    }
    DiscordInfo {
        id: cleaned,
        valid,
        created_at,
        profile_url,
        note,
    }
}

/// Analyse basique d'un numéro de téléphone (validation + indicatif pays).
/// Aucune API payante n'est utilisée: le pays est déduit de l'indicatif.
pub fn phone_lookup(input: &str, rep: &Reporter) -> PhoneInfo {
    let digits: String = input.chars().filter(|c| c.is_ascii_digit()).collect();
    let raw = input.trim();
    let e164 = if raw.starts_with('+') && !digits.is_empty() {
        Some(format!("+{digits}"))
    } else if raw.starts_with("00") && digits.len() > 2 {
        Some(format!("+{}", &digits[2..]))
    } else if digits.len() == 10 && digits.starts_with('0') {
        // Plan de numérotation français
        Some(format!("+33{}", &digits[1..]))
    } else if digits.len() == 11 && digits.starts_with('1') {
        // Amérique du Nord
        Some(format!("+{digits}"))
    } else {
        None
    };

    let countries: &[(&str, &str)] = &[
        ("+33", "France"),
        ("+32", "Belgium"),
        ("+41", "Switzerland"),
        ("+44", "United Kingdom"),
        ("+49", "Germany"),
        ("+34", "Spain"),
        ("+39", "Italy"),
        ("+351", "Portugal"),
        ("+212", "Morocco"),
        ("+213", "Algeria"),
        ("+216", "Tunisia"),
        ("+221", "Senegal"),
        ("+225", "Ivory Coast"),
        ("+237", "Cameroon"),
        ("+243", "DR Congo"),
        ("+509", "Haiti"),
        ("+1", "United States / Canada"),
    ];

    let country_hint = e164.as_ref().and_then(|n| {
        countries
            .iter()
            .filter(|(prefix, _)| n.starts_with(*prefix))
            .max_by_key(|(prefix, _)| prefix.len())
            .map(|(_, c)| c.to_string())
    });

    let valid = e164
        .as_ref()
        .map(|n| (8..=16).contains(&n.len()))
        .unwrap_or(false);
    let note = if e164.is_some() {
        Some("International format (E.164) normalized. Carrier and owner cannot be verified without a paid specialized API.".into())
    } else {
        Some("Cannot normalize number: provide an international format (+XX...).".into())
    };

    if valid {
        rep.ok(format!(
            "Phone normalized: {} ({})",
            e164.clone().unwrap_or_default(),
            country_hint
                .clone()
                .unwrap_or_else(|| "unknown country".into())
        ));
    } else {
        rep.warn(format!("Phone \"{input}\": invalid or incomplete format"));
    }

    PhoneInfo {
        input: input.to_string(),
        e164,
        valid,
        country_hint,
        note,
    }
}

/// Génère des requêtes Google Dorks (idée: Google Dorking) à partir des données fournies.
pub fn build_dorks(input: &OsintInput) -> Vec<String> {
    let mut d: Vec<String> = Vec::new();
    if let Some(n) = &input.name {
        let n = n.trim();
        if !n.is_empty() {
            d.push(format!(
                "\"{n}\" (site:linkedin.com OR site:facebook.com OR site:x.com)"
            ));
            d.push(format!("\"{n}\" filetype:pdf OR filetype:docx"));
            d.push(format!("\"{n}\" CV OR contact OR email"));
        }
    }
    if let Some(u) = &input.username {
        let u = u.trim().trim_start_matches('@');
        if !u.is_empty() {
            d.push(format!("\"{u}\" (site:github.com OR site:gitlab.com)"));
            d.push(format!(
                "\"{u}\" (site:reddit.com OR site:x.com OR site:instagram.com)"
            ));
            d.push(format!("inurl:\"{u}\" -site:github.com"));
        }
    }
    if let Some(e) = &input.email {
        let e = e.trim();
        let (_, dom) = split_email(e);
        d.push(format!("\"{e}\""));
        d.push(format!(
            "\"{e}\" filetype:pdf OR filetype:xlsx OR filetype:csv"
        ));
        if !dom.is_empty() {
            d.push(format!("\"@{dom}\" -site:{dom}"));
        }
    }
    if let Some(dom) = &input.domain {
        let dom = dom
            .trim()
            .trim_start_matches('*')
            .trim_start_matches('.')
            .to_lowercase();
        if !dom.is_empty() {
            d.push(format!("site:{dom} -www"));
            d.push(format!(
                "site:{dom} filetype:pdf OR filetype:xlsx OR filetype:doc OR filetype:csv"
            ));
            d.push(format!(
                "site:{dom} ext:env OR ext:log OR ext:bak OR ext:sql OR ext:ini"
            ));
            d.push(format!("site:{dom} intitle:\"index of\""));
            d.push(format!(
                "site:{dom} inurl:admin OR inurl:login OR inurl:dashboard"
            ));
            d.push(format!(
                "site:{dom} \"password\" OR \"api_key\" OR \"token\""
            ));
        }
    }
    if let Some(ip) = &input.ip {
        d.push(format!(
            "\"{ip}\" (site:shodan.io OR site:abuseipdb.com OR site:censys.io)"
        ));
    }
    if let Some(p) = &input.phone {
        d.push(format!("\"{p}\""));
        d.push(format!(
            "\"{p}\" (site:truecaller.com OR site:pagesjaunes.fr)"
        ));
    }
    if let Some(id) = &input.discord_id {
        let id = id
            .trim()
            .trim_matches(|c| matches!(c, '<' | '>' | '@' | '!'));
        if !id.is_empty() {
            d.push(format!(
                "\"{id}\" (site:discord.com OR site:discord.id OR site:discordlookup.com)"
            ));
            d.push(format!("site:discord.com/users/{id}"));
        }
    }
    d
}

/// Module OSINT complet à partir des informations fournies.
async fn run_osint_inner(
    input: &OsintInput,
    cfg: &Config,
    rep: &Reporter,
    do_dorks: bool,
    final_progress: bool,
) -> OsintReport {
    let mut report = OsintReport {
        schema_version: crate::modules::report::REPORT_SCHEMA_VERSION,
        input: input.clone(),
        ..Default::default()
    };

    let client = match cfg.http_client() {
        Ok(c) => c,
        Err(e) => {
            rep.err(e.to_string());
            report.notes.push(e.to_string());
            return report;
        }
    };
    rep.progress(5, "OSINT: preparing");
    if do_dorks {
        report.dorks = build_dorks(input);
    }

    // 1. Lookup IP
    if let Some(ip) = &input.ip {
        rep.progress(15, "OSINT: lookup IP");
        match ip_lookup(&client, cfg, ip.trim(), rep).await {
            Ok(info) => report.ip_info = Some(info),
            Err(e) => {
                rep.warn(format!("IP lookup failed: {e}"));
                report.notes.push(format!("IP lookup failed: {e}"));
            }
        }
    }

    // 2. Pseudo: fourni + déduit d'un éventuel email
    let mut usernames: Vec<String> = Vec::new();
    if let Some(u) = &input.username {
        usernames.push(u.trim().trim_start_matches('@').to_string());
    }
    if let Some(e) = &input.email {
        if let Some(u) = username_from_email(e) {
            if !usernames.contains(&u) {
                usernames.push(u);
            }
        }
    }
    usernames.retain(|u| !u.is_empty());
    for (i, u) in usernames.iter().enumerate() {
        rep.progress(25 + (i as u8 * 15), format!("OSINT: username \"{u}\""));
        let hits = username_check(&client, cfg, u, rep).await;
        report.username_hits.extend(hits);
    }

    // 3. Fuites email
    let mut emails: Vec<String> = Vec::new();
    if let Some(e) = &input.email {
        if !e.trim().is_empty() {
            emails.push(e.trim().to_string());
        }
    }
    for e in &emails {
        rep.progress(60, "OSINT: breach lookup");
        let b = email_breaches(&client, cfg, e, rep).await;
        if !b.checked {
            if let Some(n) = &b.note {
                rep.warn(n.clone());
                report.notes.push(n.clone());
            }
        }
        report.breaches.push(b);
        tokio::time::sleep(cfg.rate_limit()).await;
    }

    // 4. Téléphone
    if let Some(p) = &input.phone {
        rep.progress(75, "OSINT: phone");
        report.phone = Some(phone_lookup(p, rep));
    }

    // 5. Identifiant Discord
    if let Some(d) = &input.discord_id {
        rep.progress(80, "OSINT: Discord ID");
        report.discord = Some(discord_lookup(d, rep));
    }

    // 6. Pivots (relations entre les données)
    if let Some(e) = &input.email {
        let (local, dom) = split_email(e);
        report.pivots.push(format!("email:{e} -> username:{local}"));
        if !dom.is_empty() && !is_free_email_domain(&dom) {
            report.pivots.push(format!("email:{e} -> domain:{dom}"));
        }
    }
    for hit in report.username_hits.iter().filter(|h| h.found) {
        report.pivots.push(format!(
            "username -> public profile:{} ({})",
            hit.site, hit.url
        ));
    }
    if let Some(dom) = &input.domain {
        report
            .pivots
            .push(format!("domain:{dom} -> subdomains / IP / ports"));
    }
    if report.ip_info.is_some() {
        report.pivots.push(format!(
            "ip:{} -> ports / services / banner",
            input.ip.clone().unwrap_or_default()
        ));
    }
    if let Some(d) = report.discord.as_ref().filter(|d| d.valid) {
        report
            .pivots
            .push(format!("discord:{} -> profile:{}", d.id, d.profile_url));
    }

    if report.username_hits.is_empty()
        && report.ip_info.is_none()
        && report.phone.is_none()
        && report.discord.is_none()
    {
        report
            .notes
            .push("No active search could be started (missing data or network).".into());
    }
    if final_progress {
        rep.progress(100, "OSINT: done");
    }
    report
}

/// Split a list of values into (first, extras), dropping blanks and duplicates.
pub fn split_values(values: Vec<String>) -> (Option<String>, Vec<String>) {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        let value = value.trim().to_string();
        if !value.is_empty() && !out.iter().any(|v| v.eq_ignore_ascii_case(&value)) {
            out.push(value);
        }
    }
    let first = out.first().cloned();
    (first, out.into_iter().skip(1).collect())
}

fn merge_reports(base: &mut OsintReport, other: OsintReport) {
    base.username_hits.extend(other.username_hits);
    base.breaches.extend(other.breaches);
    base.dorks.extend(other.dorks);
    base.pivots.extend(other.pivots);
    for note in other.notes {
        if !base.notes.contains(&note) {
            base.notes.push(note);
        }
    }
    if base.ip_info.is_none() {
        base.ip_info = other.ip_info;
    }
    if base.phone.is_none() {
        base.phone = other.phone;
    }
    if base.discord.is_none() {
        base.discord = other.discord;
    }
}

/// Run OSINT for the main input plus extra usernames, emails and domains.
/// Results are merged into one report. Duplicates are skipped.
pub async fn run_osint_multi(
    input: &OsintInput,
    extra_usernames: &[String],
    extra_emails: &[String],
    extra_domains: &[String],
    cfg: &Config,
    rep: &Reporter,
    do_dorks: bool,
) -> OsintReport {
    let mut report = run_osint_inner(input, cfg, rep, do_dorks, false).await;
    let mut seen_users: Vec<String> = input
        .username
        .iter()
        .map(|u| u.trim().trim_start_matches('@').to_lowercase())
        .collect();
    let mut seen_emails: Vec<String> = input
        .email
        .iter()
        .map(|e| e.trim().to_lowercase())
        .collect();
    let mut seen_domains: Vec<String> = input
        .domain
        .iter()
        .map(|d| d.trim().to_lowercase())
        .collect();
    let mut extra: Vec<OsintInput> = Vec::new();
    for u in extra_usernames {
        let key = u.trim().trim_start_matches('@').to_lowercase();
        if !key.is_empty() && !seen_users.contains(&key) {
            seen_users.push(key);
            extra.push(OsintInput {
                username: Some(u.trim().to_string()),
                ..Default::default()
            });
        }
    }
    for e in extra_emails {
        let key = e.trim().to_lowercase();
        if !key.is_empty() && !seen_emails.contains(&key) {
            seen_emails.push(key);
            extra.push(OsintInput {
                email: Some(e.trim().to_string()),
                ..Default::default()
            });
        }
    }
    for d in extra_domains {
        let key = d.trim().to_lowercase();
        if !key.is_empty() && !seen_domains.contains(&key) {
            seen_domains.push(key);
            extra.push(OsintInput {
                domain: Some(d.trim().to_lowercase()),
                ..Default::default()
            });
        }
    }
    for item in extra {
        let other = run_osint_inner(&item, cfg, rep, do_dorks, false).await;
        merge_reports(&mut report, other);
    }
    rep.progress(100, "OSINT: done");
    report
}

pub fn ip_lines(r: &IpInfo) -> Vec<String> {
    vec![
        format!("IP LOOKUP — {}", r.ip),
        format!("Hostname     : {}", r.hostname.as_deref().unwrap_or("-")),
        format!(
            "Location     : {}",
            [r.city.as_deref(), r.region.as_deref(), r.country.as_deref()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!("Organization : {}", r.org.as_deref().unwrap_or("-")),
        format!("Coordinates  : {}", r.loc.as_deref().unwrap_or("-")),
        format!("Timezone     : {}", r.timezone.as_deref().unwrap_or("-")),
        format!("Source       : {}", r.source),
        "  A location is approximate and can change. Verify before using it.".into(),
    ]
}

pub fn username_lines(username: &str, hits: &[UsernameHit]) -> Vec<String> {
    let u = username.trim().trim_start_matches('@');
    let mut out = vec![format!("USERNAME SEARCH — {u}")];
    let found = hits.iter().filter(|h| h.found).count();
    let unknown = hits.iter().filter(|h| !h.found && h.note.is_some()).count();
    out.push(format!(
        "{} possible match(es), {} unknown, {} checked site(s)",
        found,
        unknown,
        hits.len()
    ));
    for h in hits {
        let status = if h.found {
            "possible match"
        } else if h.note.is_some() {
            "unknown"
        } else {
            "no match"
        };
        out.push(format!("  {:<10} {:<14} {}", h.site, status, h.url));
        if let Some(n) = &h.note {
            out.push(format!("             note: {n}"));
        }
    }
    out.push("  A match proves neither identity nor ownership. Check manually.".into());
    out
}

pub fn print_osint(r: &OsintReport) {
    println!();
    println!("=== OSINT REPORT ===");
    if let Some(n) = &r.input.name {
        println!("  Name             : {n}");
    }
    if let Some(u) = &r.input.username {
        println!("  Username         : {u}");
    }
    if let Some(e) = &r.input.email {
        println!("  Email            : {e}");
    }
    if let Some(d) = &r.input.domain {
        println!("  Domain           : {d}");
    }
    if let Some(ip) = &r.input.ip {
        println!("  IP               : {ip}");
    }
    if let Some(p) = &r.input.phone {
        println!("  Phone            : {p}");
    }
    if let Some(d) = &r.input.discord_id {
        println!("  Discord ID       : {d}");
    }

    if let Some(ip) = &r.ip_info {
        println!("\n  [IP] {}", ip.ip);
        println!(
            "    Host       : {}",
            ip.hostname.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Location     : {} {} {}",
            ip.city.clone().unwrap_or_default(),
            ip.region.clone().unwrap_or_default(),
            ip.country.clone().unwrap_or_default()
        );
        println!(
            "    Organization : {}",
            ip.org.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Coordinates  : {}",
            ip.loc.clone().unwrap_or_else(|| "-".into())
        );
        println!("    Source       : {}", ip.source);
    }

    if !r.username_hits.is_empty() {
        println!("\n  [Username]");
        for h in &r.username_hits {
            let status = if h.found {
                "possible match"
            } else if h.note.is_some() {
                "unknown"
            } else {
                "no match"
            };
            println!("    - {:<12} {:<8} {}", h.site, status, h.url);
            if let Some(n) = &h.note {
                println!("        note: {n}");
            }
        }
    }

    for b in &r.breaches {
        println!("\n  [Breaches] {}", b.email);
        if !b.checked {
            println!("    unchecked: {}", b.note.clone().unwrap_or_default());
        } else if b.breaches.is_empty() {
            println!("    no known breach");
        } else {
            for x in &b.breaches {
                println!(
                    "    - {} ({}) — {} account(s) — data: {}",
                    x.name,
                    x.date.clone().unwrap_or_else(|| "unknown date".into()),
                    x.pwn_count
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "?".into()),
                    if x.data_classes.is_empty() {
                        "-".into()
                    } else {
                        x.data_classes.join(", ")
                    }
                );
            }
        }
    }

    if let Some(p) = &r.phone {
        println!("\n  [Phone] {}", p.input);
        println!(
            "    E.164      : {}",
            p.e164.clone().unwrap_or_else(|| "-".into())
        );
        println!("    Valid      : {}", if p.valid { "yes" } else { "no" });
        println!(
            "    Country (code) : {}",
            p.country_hint.clone().unwrap_or_else(|| "-".into())
        );
    }

    if let Some(d) = &r.discord {
        println!("\n  [Discord ID] {}", d.id);
        println!("    Valid      : {}", if d.valid { "yes" } else { "no" });
        println!(
            "    Account created: {}",
            d.created_at.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Profile    : {}",
            if d.profile_url.is_empty() {
                "-"
            } else {
                &d.profile_url
            }
        );
        if let Some(n) = &d.note {
            println!("    Note       : {n}");
        }
    }

    if !r.dorks.is_empty() {
        println!("\n  [Suggested Google Dorks]");
        for d in &r.dorks {
            println!("    - {d}");
        }
    }

    if !r.pivots.is_empty() {
        println!("\n  [Pivots]");
        for p in &r.pivots {
            println!("    - {p}");
        }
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
    fn split_email_lowercases_and_splits() {
        assert_eq!(
            split_email("Jean.Dupont@Example.COM"),
            ("jean.dupont".to_string(), "example.com".to_string())
        );
        assert_eq!(
            split_email("sansarobase"),
            ("sansarobase".to_string(), String::new())
        );
    }

    #[test]
    fn free_email_domain_detection() {
        assert!(is_free_email_domain("Gmail.com"));
        assert!(!is_free_email_domain("entreprise.fr"));
    }

    #[test]
    fn username_from_email_strips_tag_and_requires_3_chars() {
        assert_eq!(
            username_from_email("Jean.Dupont+news@example.com").as_deref(),
            Some("jean.dupont")
        );
        assert_eq!(username_from_email("ab@example.com"), None);
    }

    #[test]
    fn valid_username_filters_unsafe_input() {
        assert!(valid_username("torvalds"));
        assert!(valid_username("@jean.dupont_1-a"));
        assert!(!valid_username(""));
        assert!(!valid_username("bad name"));
        assert!(!valid_username("a/b?x=1"));
        assert!(!valid_username(&"a".repeat(40)));
    }

    #[test]
    fn build_dorks_uses_inputs() {
        let input = OsintInput {
            name: None,
            username: Some("@torvalds".into()),
            email: None,
            domain: Some("example.com".into()),
            ip: Some("8.8.8.8".into()),
            phone: None,
            discord_id: Some("80351110224678912".into()),
        };
        let d = build_dorks(&input);
        assert!(d
            .iter()
            .any(|x| x.contains("site:github.com") && x.contains("torvalds")));
        assert!(d.iter().any(|x| x == "site:example.com -www"));
        assert!(d
            .iter()
            .any(|x| x.contains("80351110224678912") && x.contains("discord.com")));
        assert!(d
            .iter()
            .any(|x| x.contains("8.8.8.8") && x.contains("shodan.io")));
        assert!(build_dorks(&OsintInput::default()).is_empty());
    }

    #[test]
    fn phone_lookup_rejects_empty_or_incomplete_numbers() {
        let rep = Reporter::cli(true);
        let plus = phone_lookup("+", &rep);
        assert!(!plus.valid && plus.e164.is_none());
        let zeros = phone_lookup("00", &rep);
        assert!(!zeros.valid && zeros.e164.is_none());
        let fr = phone_lookup("0612345678", &rep);
        assert!(fr.valid);
        assert_eq!(fr.e164.as_deref(), Some("+33612345678"));
        assert_eq!(fr.country_hint.as_deref(), Some("France"));
        let intl = phone_lookup("0033612345678", &rep);
        assert_eq!(intl.e164.as_deref(), Some("+33612345678"));
    }

    #[test]
    fn split_values_keeps_first_and_drops_duplicates() {
        let (first, extras) = split_values(vec![
            " jean ".into(),
            "".into(),
            "JEAN".into(),
            "jd".into(),
            "jd".into(),
            "marie".into(),
        ]);
        assert_eq!(first.as_deref(), Some("jean"));
        assert_eq!(extras, vec!["jd", "marie"]);
        let (none, empty) = split_values(vec![" ".into()]);
        assert!(none.is_none() && empty.is_empty());
    }

    #[test]
    fn discord_lookup_decodes_snowflake_and_rejects_invalid_ids() {
        const EPOCH: u64 = 1_420_070_400_000;
        let ms = 1_700_000_000_000u64;
        let id = ((ms - EPOCH) << 22).to_string();
        let rep = Reporter::cli(true);
        let info = discord_lookup(&id, &rep);
        assert!(info.valid);
        assert!(info
            .created_at
            .as_deref()
            .unwrap_or("")
            .starts_with("2023-11-14T22:13:20"));
        assert_eq!(info.profile_url, format!("https://discord.com/users/{id}"));
        let mention = discord_lookup("<@80351110224678912>", &rep);
        assert!(mention.valid);
        assert_eq!(mention.id, "80351110224678912");
        let bad = discord_lookup("12345", &rep);
        assert!(!bad.valid);
        assert!(bad.created_at.is_none());
        assert!(discord_lookup("abc", &rep).profile_url.is_empty());
    }
}
