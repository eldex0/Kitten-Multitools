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
    rep.info(format!("IPinfo: interrogation de {ip}"));
    let mut url = format!("https://ipinfo.io/{ip}/json");
    if let Some(t) = &cfg.api.ipinfo_token {
        url.push_str(&format!("?token={t}"));
    }
    let resp = tokio::time::timeout(
        Duration::from_secs(cfg.net.timeout_secs.max(5)),
        client.get(&url).send(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timeout IPinfo"))??;
    let status = resp.status();
    if status.as_u16() == 429 {
        anyhow::bail!("IPinfo: limite de débit atteinte (HTTP 429)");
    }
    if !status.is_success() {
        anyhow::bail!("IPinfo: HTTP {status}");
    }
    let v: Value = resp.json().await?;
    if let Some(err) = v.get("error") {
        anyhow::bail!("IPinfo: {}", err.as_str().unwrap_or("erreur inconnue"));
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
            "ipinfo.io (sans token)".into()
        },
    })
}

/// Vérifie la présence d'un pseudo sur plusieurs sites publics (idée: username tracker).
pub async fn username_check(
    client: &Client,
    cfg: &Config,
    username: &str,
    rep: &Reporter,
) -> Vec<UsernameHit> {
    let u = username.trim().trim_start_matches('@').to_string();
    if u.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    rep.info(format!(
        "Recherche du pseudo « {u} » sur les plateformes publiques"
    ));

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
    ];

    for (site, profile, api, kind) in sites {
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
                    "gitlab" if code == 200 => {
                        hit.found = resp
                            .json::<Value>()
                            .await
                            .map(|v| v.as_array().map(|a| !a.is_empty()).unwrap_or(false))
                            .unwrap_or(false);
                    }
                    "reddit" if code == 200 => {
                        hit.found = resp
                            .json::<Value>()
                            .await
                            .map(|v| v["data"]["name"].is_string())
                            .unwrap_or(false);
                    }
                    "hn" if code == 200 => {
                        hit.found = resp
                            .json::<Value>()
                            .await
                            .map(|v| !v.is_null())
                            .unwrap_or(false);
                    }
                    "keybase" if code == 200 => {
                        hit.found = resp
                            .json::<Value>()
                            .await
                            .map(|v| {
                                let ok = v["status"]["name"].as_str() == Some("OK");
                                let them = v["them"]
                                    .as_array()
                                    .map(|a| a.iter().any(|x| !x.is_null()))
                                    .unwrap_or(false);
                                ok && them
                            })
                            .unwrap_or(false);
                    }
                    _ => {}
                }
                if code == 403 || code == 429 {
                    hit.note = Some(format!("HTTP {code} (limite de débit ou accès refusé)"));
                }
            }
            Err(e) => {
                hit.note = Some(format!("erreur réseau: {e}"));
            }
        }
        if hit.found {
            rep.ok(format!("Pseudo trouvé sur {site}: {}", hit.url));
        } else if let Some(n) = &hit.note {
            rep.warn(format!("{site}: {n}"));
        } else {
            rep.info(format!("{site}: aucun compte public pour « {u} »"));
        }
        hits.push(hit);
        tokio::time::sleep(cfg.rate_limit()).await;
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
                "Clé HIBP absente (ELDX_HIBP_KEY / api.hibp_api_key). Vérification des fuites ignorée."
                    .to_string(),
            ),
            breaches: Vec::new(),
        };
    };

    rep.info(format!(
        "HaveIBeenPwned: vérification des fuites pour {email}"
    ));
    let encoded = email.replace('@', "%40").replace('+', "%2B");
    let url = format!(
        "https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}?truncateResponse=false"
    );
    let resp = match client
        .get(&url)
        .header("hibp-api-key", key.trim())
        .header("user-agent", cfg.net.user_agent.clone())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return BreachResult {
                email: email.to_string(),
                checked: false,
                note: Some(format!("Erreur réseau HIBP: {e}")),
                breaches: Vec::new(),
            }
        }
    };

    let code = resp.status().as_u16();
    match code {
        200 => {
            let list: Vec<Value> = resp.json().await.unwrap_or_default();
            let breaches: Vec<Breach> = list
                .iter()
                .map(|b| Breach {
                    name: b["Name"].as_str().unwrap_or("inconnu").to_string(),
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
            if breaches.is_empty() {
                rep.ok(format!("Aucune fuite connue pour {email}"));
            } else {
                rep.warn(format!(
                    "{} fuite(s) trouvée(s) pour {email}",
                    breaches.len()
                ));
            }
            BreachResult {
                email: email.to_string(),
                checked: true,
                note: None,
                breaches,
            }
        }
        404 => {
            rep.ok(format!("Aucune fuite connue pour {email}"));
            BreachResult {
                email: email.to_string(),
                checked: true,
                note: None,
                breaches: Vec::new(),
            }
        }
        401 => BreachResult {
            email: email.to_string(),
            checked: false,
            note: Some("Clé API HIBP invalide (HTTP 401).".into()),
            breaches: Vec::new(),
        },
        429 => BreachResult {
            email: email.to_string(),
            checked: false,
            note: Some("Limite de débit HIBP atteinte (HTTP 429).".into()),
            breaches: Vec::new(),
        },
        other => BreachResult {
            email: email.to_string(),
            checked: false,
            note: Some(format!("HIBP a répondu HTTP {other}.")),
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
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ts as i64)
    });
    let valid = parsed.is_some()
        && (17..=20).contains(&cleaned.len())
        && created_ms
            .map(|d| d.timestamp_millis() >= DISCORD_EPOCH_MS as i64)
            .unwrap_or(false);
    let created_at = if valid {
        created_ms.map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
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
            "ID Discord (snowflake) : la date de création du compte est déduite du timestamp. \
             Le pseudo et l'email ne sont accessibles qu'avec un accès API authentifié."
                .into(),
        )
    } else {
        Some(
            "ID Discord invalide : attendu un identifiant numérique de 17 à 20 chiffres \
             (ex. 80351110224678912)."
                .into(),
        )
    };
    if valid {
        rep.ok(format!(
            "Discord ID valide : {cleaned} — compte créé le {}",
            created_at.clone().unwrap_or_else(|| "date inconnue".into())
        ));
    } else {
        rep.warn(format!("Discord ID « {input} » invalide"));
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
    let e164 = if raw.starts_with('+') {
        Some(format!("+{digits}"))
    } else if raw.starts_with("00") {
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
        ("+32", "Belgique"),
        ("+41", "Suisse"),
        ("+44", "Royaume-Uni"),
        ("+49", "Allemagne"),
        ("+34", "Espagne"),
        ("+39", "Italie"),
        ("+351", "Portugal"),
        ("+212", "Maroc"),
        ("+213", "Algérie"),
        ("+216", "Tunisie"),
        ("+221", "Sénégal"),
        ("+225", "Côte d'Ivoire"),
        ("+237", "Cameroun"),
        ("+243", "RD Congo"),
        ("+509", "Haïti"),
        ("+1", "États-Unis / Canada"),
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
        Some("Format international (E.164) normalisé. Opérateur et propriétaire non vérifiables sans API spécialisée payante.".into())
    } else {
        Some("Numéro non normalisable: fournissez un format international (+XX...).".into())
    };

    if valid {
        rep.ok(format!(
            "Téléphone normalisé: {} ({})",
            e164.clone().unwrap_or_default(),
            country_hint
                .clone()
                .unwrap_or_else(|| "pays inconnu".into())
        ));
    } else {
        rep.warn(format!(
            "Téléphone « {input} »: format invalide ou incomplet"
        ));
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
pub async fn run_osint(
    input: &OsintInput,
    cfg: &Config,
    rep: &Reporter,
    do_dorks: bool,
) -> OsintReport {
    let client = cfg.http_client();
    let mut report = OsintReport {
        input: input.clone(),
        ..Default::default()
    };

    rep.progress(5, "OSINT: préparation");
    if do_dorks {
        report.dorks = build_dorks(input);
    }

    // 1. Lookup IP
    if let Some(ip) = &input.ip {
        rep.progress(15, "OSINT: lookup IP");
        match ip_lookup(&client, cfg, ip.trim(), rep).await {
            Ok(info) => report.ip_info = Some(info),
            Err(e) => {
                rep.warn(format!("Lookup IP échoué: {e}"));
                report.notes.push(format!("Lookup IP échoué: {e}"));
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
        rep.progress(25 + (i as u8 * 15), format!("OSINT: pseudo « {u} »"));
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
        rep.progress(60, "OSINT: recherche de fuites");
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
        rep.progress(75, "OSINT: téléphone");
        report.phone = Some(phone_lookup(p, rep));
    }

    // 5. Identifiant Discord
    if let Some(d) = &input.discord_id {
        rep.progress(80, "OSINT: identifiant Discord");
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
            "username -> profil public:{} ({})",
            hit.site, hit.url
        ));
    }
    if let Some(dom) = &input.domain {
        report
            .pivots
            .push(format!("domain:{dom} -> sous-domaines / IP / ports"));
    }
    if report.ip_info.is_some() {
        report.pivots.push(format!(
            "ip:{} -> ports / services / bannière",
            input.ip.clone().unwrap_or_default()
        ));
    }
    if let Some(d) = report.discord.as_ref().filter(|d| d.valid) {
        report
            .pivots
            .push(format!("discord:{} -> profil:{}", d.id, d.profile_url));
    }

    if report.username_hits.is_empty()
        && report.ip_info.is_none()
        && report.phone.is_none()
        && report.discord.is_none()
    {
        report.notes.push(
            "Aucune recherche active n'a pu être lancée (données manquantes ou réseau).".into(),
        );
    }
    rep.progress(100, "OSINT: terminé");
    report
}

pub fn print_osint(r: &OsintReport) {
    println!();
    println!("=== RAPPORT OSINT ===");
    if let Some(n) = &r.input.name {
        println!("  Nom              : {n}");
    }
    if let Some(u) = &r.input.username {
        println!("  Pseudo           : {u}");
    }
    if let Some(e) = &r.input.email {
        println!("  Email            : {e}");
    }
    if let Some(d) = &r.input.domain {
        println!("  Domaine          : {d}");
    }
    if let Some(ip) = &r.input.ip {
        println!("  IP               : {ip}");
    }
    if let Some(p) = &r.input.phone {
        println!("  Téléphone        : {p}");
    }
    if let Some(d) = &r.input.discord_id {
        println!("  Discord ID       : {d}");
    }

    if let Some(ip) = &r.ip_info {
        println!("\n  [IP] {}", ip.ip);
        println!(
            "    Hôte      : {}",
            ip.hostname.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Localisation : {} {} {}",
            ip.city.clone().unwrap_or_default(),
            ip.region.clone().unwrap_or_default(),
            ip.country.clone().unwrap_or_default()
        );
        println!(
            "    Organisation : {}",
            ip.org.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Coordonnées  : {}",
            ip.loc.clone().unwrap_or_else(|| "-".into())
        );
        println!("    Source       : {}", ip.source);
    }

    if !r.username_hits.is_empty() {
        println!("\n  [Pseudo]");
        for h in &r.username_hits {
            let status = if h.found { "TROUVÉ" } else { "absent" };
            println!("    - {:<12} {:<8} {}", h.site, status, h.url);
            if let Some(n) = &h.note {
                println!("        note: {n}");
            }
        }
    }

    for b in &r.breaches {
        println!("\n  [Fuites] {}", b.email);
        if !b.checked {
            println!("    non vérifié: {}", b.note.clone().unwrap_or_default());
        } else if b.breaches.is_empty() {
            println!("    aucune fuite connue");
        } else {
            for x in &b.breaches {
                println!(
                    "    - {} ({}) — {} compte(s) — données: {}",
                    x.name,
                    x.date.clone().unwrap_or_else(|| "date inconnue".into()),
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
        println!("\n  [Téléphone] {}", p.input);
        println!(
            "    E.164      : {}",
            p.e164.clone().unwrap_or_else(|| "-".into())
        );
        println!("    Valide     : {}", if p.valid { "oui" } else { "non" });
        println!(
            "    Pays (indicatif) : {}",
            p.country_hint.clone().unwrap_or_else(|| "-".into())
        );
    }

    if let Some(d) = &r.discord {
        println!("\n  [Discord ID] {}", d.id);
        println!("    Valide     : {}", if d.valid { "oui" } else { "non" });
        println!(
            "    Compte créé le : {}",
            d.created_at.clone().unwrap_or_else(|| "-".into())
        );
        println!(
            "    Profil     : {}",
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
        println!("\n  [Google Dorks suggérés]");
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
