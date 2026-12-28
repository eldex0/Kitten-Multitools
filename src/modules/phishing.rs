use anyhow::{bail, Context, Result};
use rand::Rng;
use std::collections::{BTreeSet, HashSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::Config;
use crate::logger;
use crate::reporter::Reporter;

const LOGIN_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Internal portal — Awareness simulation</title>
<style>
  *{box-sizing:border-box} body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#eef1f6;font-family:system-ui,Segoe UI,Arial,sans-serif;color:#1d2433}
  .card{background:#fff;width:min(420px,92vw);border-radius:14px;box-shadow:0 18px 40px rgba(20,30,60,.15);padding:32px}
  .badge{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.08em;background:#fff4e5;color:#a15c00;border:1px solid #ffd8a8;border-radius:999px;padding:4px 10px;margin-bottom:14px}
  h1{font-size:21px;margin:0 0 8px} .muted{color:#5b667a;font-size:14px;margin:0 0 20px}
  label{display:block;font-size:13px;font-weight:600;margin:12px 0 6px} input{width:100%;padding:11px 12px;border:1px solid #cbd3e1;border-radius:9px;font-size:15px}
  button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:9px;background:#1c64f2;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
  .foot{margin:18px 0 0;font-size:12px;color:#7a8599;text-align:center}
</style>
</head>
<body>
<div class="card">
  <div class="badge">SECURITY TRAINING — SIMULATION</div>
  <h1>Internal portal login</h1>
  <p class="muted">This email is part of an authorized awareness campaign. No credential is sent or stored.</p>
  <form id="f" autocomplete="off">
    <label>Work email address
      <input type="email" placeholder="first.last@example.tld" autocomplete="off" data-decoy="true">
    </label>
    <label>Password
      <input type="password" autocomplete="new-password" data-decoy="true">
    </label>
    <button type="submit">Sign in</button>
  </form>
  <p class="foot">Phishing simulation — legal and authorized use only.</p>
</div>
<script>
document.getElementById('f').addEventListener('submit', function (ev) {
  ev.preventDefault();
  window.location.href = '/c/{{TOKEN}}';
});
</script>
</body>
</html>
"##;

const MFA_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Two-step verification — Awareness simulation</title>
<style>
  *{box-sizing:border-box} body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0e1726;font-family:system-ui,Segoe UI,Arial,sans-serif;color:#e8eefc}
  .card{background:#16233a;width:min(420px,92vw);border-radius:14px;box-shadow:0 18px 40px rgba(0,0,0,.35);padding:32px;border:1px solid #24365a}
  .badge{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.08em;background:#3a2c10;color:#ffcf7a;border:1px solid #7a5a17;border-radius:999px;padding:4px 10px;margin-bottom:14px}
  h1{font-size:21px;margin:0 0 8px} .muted{color:#93a4c3;font-size:14px;margin:0 0 20px}
  input{width:100%;padding:12px;border:1px solid #2f456e;border-radius:9px;font-size:20px;letter-spacing:.35em;text-align:center;background:#0f1a2d;color:#fff}
  button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:9px;background:#3b82f6;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
  .foot{margin:18px 0 0;font-size:12px;color:#7385a6;text-align:center}
</style>
</head>
<body>
<div class="card">
  <div class="badge">SECURITY TRAINING — SIMULATION</div>
  <h1>Two-step verification</h1>
  <p class="muted">Enter a fake code. No data is sent or stored.</p>
  <form id="f" autocomplete="off">
    <input type="text" inputmode="numeric" maxlength="6" placeholder="000000" autocomplete="off" data-decoy="true">
    <button type="submit">Verify</button>
  </form>
  <p class="foot">Phishing simulation — legal and authorized use only.</p>
</div>
<script>
document.getElementById('f').addEventListener('submit', function (ev) {
  ev.preventDefault();
  window.location.href = '/c/{{TOKEN}}';
});
</script>
</body>
</html>
"##;

const LANDING_PAGE: &str = r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Simulation — you clicked</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f0fdf4;font-family:system-ui,Segoe UI,Arial,sans-serif;color:#14532d;padding:24px}
.card{background:#fff;max-width:560px;border-radius:14px;padding:32px;box-shadow:0 18px 40px rgba(20,60,40,.15);border-top:6px solid #16a34a}
h1{margin:0 0 12px;font-size:22px} p{line-height:1.6;margin:0 0 12px;color:#1f3d2b}
code{background:#e8f5ec;padding:2px 6px;border-radius:4px}
</style></head>
<body><div class="card">
<h1>This was a phishing simulation ✅</h1>
<p>You just clicked a test link sent as part of a security awareness campaign.</p>
<p><b>Key habits:</b> check the sender, hover over links before clicking, be wary of urgent password or MFA code requests, and report any suspicious message.</p>
<p><b>No credential was collected</b>: this demo page is static and transmits no data.</p>
<p>Legal and authorized use only — Kitten Multitools.</p>
</div></body></html>
"##;

#[derive(Debug, Clone)]
struct Click {
    time: String,
    token: String,
    remote: String,
    user_agent: String,
}

fn template_body(name: &str) -> Result<&'static str> {
    match name.trim().to_lowercase().as_str() {
        "login" | "webmail" | "portail" => Ok(LOGIN_TEMPLATE),
        "mfa" | "2fa" | "otp" => Ok(MFA_TEMPLATE),
        other => bail!("Unknown template: \"{other}\". Available templates: login, mfa."),
    }
}

fn new_token() -> String {
    format!("{:08x}", rand::thread_rng().gen::<u32>())
}

/// Rend un template HTML de test avec le jeton de suivi intégré.
pub fn render_template(template: &str, token: &str) -> Result<String> {
    let body = template_body(template)?;
    Ok(body.replace("{{TOKEN}}", token))
}

fn clicks_file() -> String {
    format!("{}/phishing_clicks.jsonl", logger::log_dir())
}

fn record_click(clicks: &Mutex<Vec<Click>>, click: Click) {
    if let Ok(mut guard) = clicks.lock() {
        guard.push(click.clone());
    }
    // --no-log désactive aussi le journal des clics (les stats restent en mémoire).
    if !logger::enabled() {
        return;
    }
    let path = clicks_file();
    if let Some(parent) = Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        use std::io::Write;
        let _ = writeln!(
            f,
            "{}",
            serde_json::json!({
                "time": click.time,
                "token": click.token,
                "remote": click.remote,
                "user_agent": click.user_agent,
            })
        );
    }
}

/// Génère un template HTML de test + un descriptif de campagne dans un dossier.
pub fn generate_campaign(
    template: &str,
    out_dir: &PathBuf,
    _cfg: &Config,
    rep: &Reporter,
) -> Result<PathBuf> {
    let _ = render_template(template, "00000000")?;
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("Cannot create directory: {}", out_dir.display()))?;

    let preview_token = "demo0000";
    let html = render_template(template, preview_token)?;
    let html_path = out_dir.join("index.html");
    std::fs::write(&html_path, html).with_context(|| "Cannot write the template")?;

    let meta = serde_json::json!({
        "template": template,
        "created_at": chrono::Utc::now().to_rfc3339(),
        "purpose": "Phishing awareness simulation — authorized target only",
        "preview_file": "index.html",
        "usage": {
            "serve": "eldx phishing serve --port 8080 --template login",
            "stats": "http://127.0.0.1:8080/stats?key=<key shown when the server starts>",
            "note": "Each visit to / issues a unique token; only issued tokens are counted; clicks are logged in logs/phishing_clicks.jsonl and visible on /stats with the session key. No credential is collected."
        }
    });
    let meta_path = out_dir.join("campaign.json");
    std::fs::write(&meta_path, serde_json::to_string_pretty(&meta)?)?;

    rep.ok(format!("HTML template generated: {}", html_path.display()));
    rep.info(format!("Campaign description: {}", meta_path.display()));
    rep.info("To track clicks: eldx phishing serve --port 8080 --template <login|mfa>");
    Ok(html_path)
}

fn html_response(status: u16, body: String) -> tiny_http::Response<Cursor<Vec<u8>>> {
    let header =
        tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
            .expect("valid static header");
    tiny_http::Response::from_string(body)
        .with_status_code(status)
        .with_header(header)
}

fn json_response(status: u16, body: String) -> tiny_http::Response<Cursor<Vec<u8>>> {
    let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
        .expect("valid static header");
    tiny_http::Response::from_string(body)
        .with_status_code(status)
        .with_header(header)
}

/// État partagé du serveur de simulation.
struct ServerState {
    clicks: Mutex<Vec<Click>>,
    /// Jetons réellement émis par une visite de la page de test.
    issued: Mutex<HashSet<String>>,
    /// Clé de session pour accéder à /stats.
    stats_key: String,
}

fn handle_request(
    method: &tiny_http::Method,
    url: &str,
    remote: &str,
    ua: &str,
    template: &str,
    state: &Arc<ServerState>,
    rep: &Reporter,
) -> tiny_http::Response<Cursor<Vec<u8>>> {
    if *method != tiny_http::Method::Get {
        return json_response(
            405,
            serde_json::json!({"error": "method not allowed"}).to_string(),
        );
    }
    let (path, query) = match url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (url, ""),
    };
    if path == "/" || path == "/login" || path == "/index.html" {
        let token = new_token();
        if let Ok(mut issued) = state.issued.lock() {
            issued.insert(token.clone());
        }
        match render_template(template, &token) {
            Ok(html) => {
                rep.info(format!("Visit to {path} by {remote} (token {token})"));
                html_response(200, html)
            }
            Err(e) => html_response(500, format!("Template error: {e}")),
        }
    } else if let Some(token) = path.strip_prefix("/c/") {
        let token = token.trim().to_string();
        let known = state
            .issued
            .lock()
            .map(|s| s.contains(&token))
            .unwrap_or(false);
        if !known {
            rep.warn(format!(
                "Click ignored — unknown token {token} from {remote}"
            ));
            logger::audit(
                "PHISH_IGNORED",
                &format!("unknown token={token} source={remote}"),
            );
            return html_response(404, "<h1>404 — unknown token</h1>".to_string());
        }
        let click = Click {
            time: chrono::Utc::now().to_rfc3339(),
            token: token.clone(),
            remote: remote.to_string(),
            user_agent: ua.to_string(),
        };
        record_click(&state.clicks, click);
        logger::audit("PHISH_CLICK", &format!("token={token} source={remote}"));
        rep.warn(format!(
            "CLICK recorded — token {token} from {remote} ({ua})"
        ));
        html_response(200, LANDING_PAGE.to_string())
    } else if path == "/stats" {
        // Les statistiques contiennent des données de clics : clé de session requise.
        let provided = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("key="))
            .unwrap_or("");
        if provided != state.stats_key {
            return json_response(
                401,
                serde_json::json!({"error": "key required: /stats?key=..."}).to_string(),
            );
        }
        let guard = state.clicks.lock().map(|g| g.clone()).unwrap_or_default();
        let unique: BTreeSet<&str> = guard.iter().map(|c| c.token.as_str()).collect();
        let body = serde_json::json!({
            "clicks": guard.len(),
            "unique_tokens": unique.len(),
            "note": "Awareness simulation — no credential collected.",
            "events": guard.iter().map(|c| serde_json::json!({
                "time": c.time, "token": c.token, "remote": c.remote
            })).collect::<Vec<_>>(),
        });
        json_response(200, body.to_string())
    } else {
        html_response(404, "<h1>404</h1>".to_string())
    }
}

/// Lance le serveur HTTP local de suivi des clics (écoute sur 127.0.0.1 uniquement).
pub async fn serve(port: u16, template: &str, _cfg: &Config, rep: &Reporter) -> Result<()> {
    let _ = render_template(template, "00000000")?;
    let addr = format!("127.0.0.1:{port}");
    let server = tiny_http::Server::http(addr.as_str())
        .map_err(|e| anyhow::anyhow!("Cannot listen on {addr}: {e}"))?;
    let server = Arc::new(server);
    let stats_key = format!("{:016x}", rand::thread_rng().gen::<u64>());
    let state = Arc::new(ServerState {
        clicks: Mutex::new(Vec::new()),
        issued: Mutex::new(HashSet::new()),
        stats_key: stats_key.clone(),
    });
    let stop = Arc::new(AtomicBool::new(false));

    // Affichage direct (println) : la clé /stats doit rester visible même avec --quiet.
    println!("[+] Simulation server started on http://{addr}/ (Ctrl+C to stop)");
    println!("[*] Test page: http://{addr}/ (unique token per visit)");
    println!("[*] Click tracking: http://{addr}/stats?key={stats_key}");
    println!("[*] Click log: {}", clicks_file());
    logger::audit("PHISH_SERVE", &format!("server started on {addr}"));
    let _ = rep;

    let server_bg = server.clone();
    let state_bg = state.clone();
    let stop_bg = stop.clone();
    let tpl_bg = template.to_string();
    let rep_bg = rep.clone();

    let handle = tokio::task::spawn_blocking(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match server_bg.recv_timeout(Duration::from_millis(200)) {
                Ok(Some(req)) => {
                    let method = req.method().clone();
                    let url = req.url().to_string();
                    let remote = req
                        .remote_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "unknown".into());
                    let ua = req
                        .headers()
                        .iter()
                        .find(|h| h.field.equiv("User-Agent"))
                        .map(|h| h.value.as_str().to_string())
                        .unwrap_or_default();
                    let resp =
                        handle_request(&method, &url, &remote, &ua, &tpl_bg, &state_bg, &rep_bg);
                    let _ = req.respond(resp);
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
    });

    tokio::select! {
        _ = handle => {},
        _ = tokio::signal::ctrl_c() => {
            stop.store(true, Ordering::Relaxed);
        }
    }

    let count = state.clicks.lock().map(|c| c.len()).unwrap_or(0);
    rep.info(format!(
        "Server stopped — {count} click(s) recorded in {}",
        clicks_file()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> Arc<ServerState> {
        // Pas d'écriture de journaux pendant les tests.
        logger::disable();
        Arc::new(ServerState {
            clicks: Mutex::new(Vec::new()),
            issued: Mutex::new(HashSet::new()),
            stats_key: "secretkey".into(),
        })
    }

    fn status(state: &Arc<ServerState>, method: &tiny_http::Method, url: &str) -> u16 {
        let rep = Reporter::cli(true);
        handle_request(
            method,
            url,
            "127.0.0.1:1",
            "test-agent",
            "login",
            state,
            &rep,
        )
        .status_code()
        .0
    }

    #[test]
    fn token_is_short_hex_and_unique() {
        let a = new_token();
        let b = new_token();
        assert_eq!(a.len(), 8, "{a}");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
        assert_ne!(a, b);
    }

    #[test]
    fn render_template_contains_token_and_rejects_unknown() {
        let html = render_template("login", "abc12345").unwrap();
        assert!(html.contains("abc12345"));
        assert!(render_template("mfa", "abc12345").is_ok());
        assert!(render_template("inconnu", "abc12345").is_err());
    }

    #[test]
    fn only_issued_tokens_are_counted() {
        let st = test_state();
        let get = tiny_http::Method::Get;
        assert_eq!(status(&st, &get, "/"), 200);
        let token = {
            let issued = st.issued.lock().unwrap();
            assert_eq!(issued.len(), 1);
            issued.iter().next().unwrap().clone()
        };
        // Jeton inventé : 404, rien n'est compté.
        assert_eq!(status(&st, &get, "/c/jetoninvente"), 404);
        assert!(st.clicks.lock().unwrap().is_empty());
        // Jeton émis : 200, un clic compté.
        assert_eq!(status(&st, &get, &format!("/c/{token}")), 200);
        assert_eq!(st.clicks.lock().unwrap().len(), 1);
        // Chemin inconnu et méthode non GET.
        assert_eq!(status(&st, &get, "/autre"), 404);
        assert_eq!(status(&st, &tiny_http::Method::Post, "/"), 405);
    }

    #[test]
    fn stats_require_session_key() {
        let st = test_state();
        let get = tiny_http::Method::Get;
        assert_eq!(status(&st, &get, "/stats"), 401);
        assert_eq!(status(&st, &get, "/stats?key=mauvais"), 401);
        assert_eq!(status(&st, &get, "/stats?key=secretkey"), 200);
        assert_eq!(status(&st, &get, "/stats?foo=1&key=secretkey"), 200);
    }
}
