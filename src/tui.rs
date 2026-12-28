use anyhow::{bail, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Gauge, Paragraph, Wrap};
use tokio::sync::mpsc::{self, UnboundedSender};

use crate::banner::{logo_rows, VERSION};
use crate::config::Config;
use crate::modules::{
    auto, email, leak,
    osint::{self, OsintInput},
    recon::{self, ScanOptions},
    report, vuln, whois,
};
use crate::redact;
use crate::reporter::{LogLevel, Reporter, UiEvent};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Osint,
    Email,
    Scan,
    Whois,
    Leak,
    Auto,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Action::Osint => "OSINT search",
            Action::Email => "Email analysis",
            Action::Scan => "Network scan",
            Action::Whois => "WHOIS",
            Action::Leak => "Leak check",
            Action::Auto => "Auto mode",
        }
    }

    fn prompt(self) -> &'static str {
        match self {
            Action::Osint => {
                "OSINT (email/username/domain/IP or key=val, e.g. user=jean email=a@b.tld)"
            }
            Action::Email => "Email address to analyze",
            Action::Scan => "Target to scan (domain or IP)",
            Action::Whois => "Domain, URL or IP to query (WHOIS)",
            Action::Leak => "Email or domain to check for known data breaches",
            Action::Auto => "Auto mode (email, username, domain, ip, phone=..., comma-separated)",
        }
    }
}

/// Short tips shown in the left panel; one is picked at startup.
const TIPS: [&str; 8] = [
    "Use --redact to mask personal data.",
    "Use --no-log to write no log file.",
    "Use --output json for scripts.",
    "Use --proxy <URL> for HTTP requests.",
    "eldx report exports JSON to MD or HTML.",
    "scan --hosts finds hosts on a LAN.",
    "Auto mode saves JSON, MD and HTML.",
    "Scan only systems you are allowed to test.",
];

/// Small ASCII kitten shown at the bottom of the left panel.
const CAT: [&str; 3] = [" /\\_/\\", "( o.o )", " > ^ <"];

struct App {
    logs: Vec<(LogLevel, String)>,
    progress: u8,
    progress_msg: String,
    status: String,
    input: String,
    prompt: String,
    input_mode: bool,
    pending: Option<Action>,
    busy: bool,
    quit: bool,
    target: String,
    module: String,
    result: String,
    last_report: String,
    tip: &'static str,
}

impl App {
    fn new() -> Self {
        use rand::seq::SliceRandom;
        let tip = TIPS
            .choose(&mut rand::thread_rng())
            .copied()
            .unwrap_or(TIPS[0]);
        Self {
            logs: vec![
                (LogLevel::Info, "Welcome to Kitten Multitools (TUI).".into()),
                (
                    LogLevel::Warn,
                    "Authorized and legal use only — targets authorized in writing.".into(),
                ),
                (
                    LogLevel::Info,
                    "Press 1-6 to start an action, q to quit.".into(),
                ),
            ],
            progress: 0,
            progress_msg: "Ready".into(),
            status: "Ready".into(),
            input: String::new(),
            prompt: String::new(),
            input_mode: false,
            pending: None,
            busy: false,
            quit: false,
            target: "—".into(),
            module: "—".into(),
            result: "ready".into(),
            last_report: "—".into(),
            tip,
        }
    }
}

/// Coupe un texte à `max` caractères et ajoute une ellipse si besoin.
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else if max == 0 {
        String::new()
    } else if max == 1 {
        "…".to_string()
    } else {
        let mut out: String = s.chars().take(max - 1).collect();
        out.push('…');
        out
    }
}

/// Découpe un texte en lignes (coupure aux espaces), avec une largeur différente
/// pour la première ligne et les suivantes.
fn wrap_words_widths(text: &str, first: usize, rest: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut limit = first.max(1);
    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur = word.to_string();
        } else if cur.chars().count() + 1 + word.chars().count() <= limit {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(std::mem::take(&mut cur));
            cur = word.to_string();
            limit = rest.max(1);
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn section_header(title: &str) -> Line<'static> {
    Line::from(Span::styled(title.to_string(), violet_bold()))
}

fn field_line(label: &str, value: &str, width: usize) -> Line<'static> {
    let clean = redact::scrub_text(value).replace(['\r', '\n'], " ");
    let prefix = format!(" {label} : ");
    let plen = prefix.chars().count();
    if plen >= width {
        return Line::from(Span::raw(truncate_chars(&clean, width)));
    }
    let max = width - plen;
    Line::from(vec![
        Span::styled(prefix, Style::default().fg(Color::LightMagenta)),
        Span::raw(truncate_chars(&clean, max)),
    ])
}

/// Contenu du panneau de gauche : menu, session, exemples, touches, astuce et chat.
/// Les blocs secondaires sont omis si la hauteur disponible est trop petite.
fn left_panel_lines(app: &App, width: usize, height: usize) -> Vec<Line<'static>> {
    let dim = Style::default().fg(Color::DarkGray);
    let mut lines: Vec<Line<'static>> = vec![
        menu_line("[1]", "OSINT"),
        menu_line("[2]", "Email analysis"),
        menu_line("[3]", "Network scan"),
        menu_line("[4]", "Auto mode"),
        menu_line("[5]", "Whois"),
        menu_line("[6]", "Leak check"),
        menu_line("[q]", "Quit"),
    ];

    let report_name = std::path::Path::new(&app.last_report)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&app.last_report)
        .to_string();
    let session = vec![
        section_header("Session"),
        field_line("Target", &app.target, width),
        field_line("Module", &app.module, width),
        field_line("Result", &app.result, width),
        field_line("Report", &report_name, width),
    ];
    let examples = vec![
        section_header("Examples"),
        Line::from(Span::styled(" osint   user=torvalds", dim)),
        Line::from(Span::styled(" scan    example.com", dim)),
        Line::from(Span::styled(" whois   example.com", dim)),
        Line::from(Span::styled(" auto    email, username", dim)),
        Line::from(Span::styled(" discord 17-20 digits", dim)),
    ];
    let tip_chunks = wrap_words_widths(app.tip, width.saturating_sub(7), width.saturating_sub(2));
    let mut tip_lines: Vec<Line<'static>> = Vec::new();
    for (i, chunk) in tip_chunks.into_iter().enumerate() {
        if i == 0 {
            tip_lines.push(Line::from(vec![
                Span::styled(" Tip   ", violet_bold()),
                Span::styled(chunk, dim),
            ]));
        } else {
            tip_lines.push(Line::from(Span::styled(format!("  {chunk}"), dim)));
        }
    }
    let mut cat_lines = Vec::new();
    for row in CAT {
        cat_lines.push(Line::from(Span::styled(
            row,
            Style::default()
                .fg(Color::LightMagenta)
                .add_modifier(Modifier::BOLD),
        )));
    }

    for block in [session, examples, tip_lines, cat_lines] {
        let fits_width = block.iter().all(|l| l.width() <= width);
        if fits_width && lines.len() + block.len() <= height {
            lines.extend(block);
        }
    }
    lines
}

fn violet_bold() -> Style {
    Style::default()
        .fg(Color::Magenta)
        .add_modifier(Modifier::BOLD)
}

fn panel(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Magenta))
        .title(Line::from(Span::styled(
            format!(" {title} "),
            violet_bold(),
        )))
}

fn menu_line(key: &str, label: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(key.to_string(), violet_bold()),
        Span::styled(format!(" {label}"), Style::default().fg(Color::White)),
    ])
}

fn log_color(lvl: LogLevel) -> Color {
    match lvl {
        LogLevel::Info => Color::White,
        LogLevel::Ok => Color::Green,
        LogLevel::Warn => Color::Yellow,
        LogLevel::Err => Color::Red,
    }
}

fn prefix(lvl: LogLevel) -> &'static str {
    match lvl {
        LogLevel::Info => "[*]",
        LogLevel::Ok => "[+]",
        LogLevel::Warn => "[!]",
        LogLevel::Err => "[-]",
    }
}

/// Badge et sous-titre de l'en-tête selon la largeur intérieure disponible.
fn brand_for_width(inner: usize) -> (&'static str, String) {
    if inner >= 68 {
        (
            " MULTITOOLS ",
            format!("v{VERSION}  —  OSINT / Reconnaissance / Vulnerabilities"),
        )
    } else if inner >= 30 {
        (" KITTEN MULTITOOLS ", format!("v{VERSION}"))
    } else {
        (" KITTEN ", String::new())
    }
}

/// Rappel légal le plus complet qui tient dans la largeur intérieure.
fn legal_for_width(inner: usize) -> &'static str {
    if inner >= 67 {
        " Authorized, legal or educational use only. No destructive action."
    } else if inner >= 47 {
        " For legal, educational or authorized use only."
    } else if inner >= 36 {
        " For authorized and legal use only."
    } else {
        " Legal use only."
    }
}

fn header_title_for_width(inner: usize) -> &'static str {
    if inner >= 38 {
        "KITTEN MULTITOOLS — Dashboard"
    } else {
        "Kitten Multitools"
    }
}

/// Hauteur de la ligne de statut : 4 lignes en fenêtre étroite (retour à la ligne).
fn status_height_for_width(inner: usize) -> u16 {
    if inner >= 85 {
        3
    } else {
        4
    }
}

fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let inner = (area.width as usize).saturating_sub(2);

    // En-tête adaptatif : logo 35 colonnes si la place suffit, sinon badge seul.
    let logo = if inner >= 35 { logo_rows() } else { Vec::new() };
    let header_h = logo.len() as u16 + 4;
    let chunks = Layout::vertical([
        Constraint::Length(header_h),
        Constraint::Min(6),
        Constraint::Length(3),
        Constraint::Length(status_height_for_width(inner)),
    ])
    .split(area);

    // En-tête : bannière ASCII violette (style RedTiger) + marque Kitten Multitools
    let mut header_lines: Vec<Line> = logo
        .into_iter()
        .map(|row| Line::from(Span::styled(row, violet_bold())))
        .collect();
    let (badge, subtitle) = brand_for_width(inner);
    let mut brand_spans = vec![Span::styled(
        badge,
        Style::default()
            .fg(Color::White)
            .bg(Color::Magenta)
            .add_modifier(Modifier::BOLD),
    )];
    if !subtitle.is_empty() {
        brand_spans.push(Span::raw("  ×  "));
        brand_spans.push(Span::styled(
            subtitle,
            Style::default()
                .fg(Color::LightMagenta)
                .add_modifier(Modifier::BOLD),
        ));
    }
    header_lines.push(Line::from(brand_spans));
    header_lines.push(Line::from(Span::styled(
        legal_for_width(inner),
        Style::default().fg(Color::Yellow),
    )));
    let header = Paragraph::new(header_lines).block(panel(header_title_for_width(inner)));
    frame.render_widget(header, chunks[0]);

    // Corps: panneau gauche (menu + session + aide) + journal
    let body = Layout::horizontal([Constraint::Length(30), Constraint::Min(20)]).split(chunks[1]);
    let left_w = body[0].width.saturating_sub(2) as usize;
    let left_h = body[0].height.saturating_sub(2) as usize;
    let menu =
        Paragraph::new(left_panel_lines(app, left_w, left_h)).block(panel("Kitten Multitools"));
    frame.render_widget(menu, body[0]);

    let h = body[1].height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(h.max(1));
    let lines: Vec<Line> = app.logs[start..]
        .iter()
        .map(|(lvl, msg)| {
            let mut t: String = msg.chars().take(400).collect();
            t = t.replace(['\r', '\n'], " ");
            Line::from(vec![
                Span::styled(
                    format!("{} ", prefix(*lvl)),
                    Style::default().fg(log_color(*lvl)),
                ),
                Span::raw(t),
            ])
        })
        .collect();
    let log = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(panel("Live log"));
    frame.render_widget(log, body[1]);

    // Progression (jauge violette)
    let gauge = Gauge::default()
        .block(panel("Progress"))
        .gauge_style(Style::default().fg(Color::Magenta).bg(Color::Black))
        .percent(app.progress as u16)
        .label(Span::styled(
            format!("{}% {}", app.progress, app.progress_msg),
            Style::default().fg(Color::White),
        ));
    frame.render_widget(gauge, chunks[2]);

    // Ligne de saisie (invite style terminal RedTiger) / statut
    let (title, text, color) = if app.input_mode {
        (
            format!("{} — Enter: run, Esc: cancel", app.prompt),
            format!("┌──(kitten@multitools)─$ {}█", app.input),
            Color::White,
        )
    } else {
        (
            "Status".to_string(),
            format!(
                "Kitten Multitools · {}  |  {}",
                app.status,
                if app.busy {
                    "..."
                } else {
                    "[1] OSINT [2] Email [3] Scan [4] Auto [5] Whois [6] Leak [q] Quit"
                }
            ),
            Color::Gray,
        )
    };
    let input = Paragraph::new(text)
        .style(Style::default().fg(color))
        .block(panel(&title));
    // En fenêtre étroite, la ligne de statut passe sur deux lignes.
    let input = if app.input_mode {
        input
    } else {
        input.wrap(Wrap { trim: false })
    };
    frame.render_widget(input, chunks[3]);
}

fn apply_event(app: &mut App, ev: UiEvent) {
    match ev {
        UiEvent::Log(lvl, msg) => {
            if let Some(path) = msg
                .strip_prefix("JSON report: ")
                .or_else(|| msg.strip_prefix("Markdown report: "))
            {
                app.last_report = path.trim().to_string();
            }
            app.logs.push((lvl, msg));
            if app.logs.len() > 2000 {
                app.logs.drain(..500);
            }
        }
        UiEvent::Progress(p, msg) => {
            app.progress = p;
            app.progress_msg = msg;
        }
        UiEvent::Done(s) => {
            app.busy = false;
            app.progress = 100;
            app.progress_msg = s.clone();
            app.result = s.clone();
            app.status = s;
        }
    }
}

fn auto_classify(token: &str, input: &mut OsintInput) {
    let t = token.trim();
    if t.is_empty() {
        return;
    }
    if t.contains('@') {
        input.email.get_or_insert_with(|| t.to_string());
    } else if t.parse::<std::net::IpAddr>().is_ok() {
        input.ip.get_or_insert_with(|| t.to_string());
    } else if t.chars().all(|c| c.is_ascii_digit()) && (17..=20).contains(&t.len()) {
        input.discord_id.get_or_insert_with(|| t.to_string());
    } else if t.starts_with('+') || (t.chars().all(|c| c.is_ascii_digit()) && t.len() >= 8) {
        input.phone.get_or_insert_with(|| t.to_string());
    } else if t.contains('.') {
        input.domain.get_or_insert_with(|| t.to_string());
    } else {
        input.username.get_or_insert_with(|| t.to_string());
    }
}

fn parse_input(value: &str) -> OsintInput {
    let mut input = OsintInput::default();
    for token in value.split(|c: char| c.is_whitespace() || c == ',') {
        if token.is_empty() {
            continue;
        }
        if let Some((k, v)) = token.split_once('=') {
            let v = v.to_string();
            match k.to_lowercase().as_str() {
                "name" | "nom" => input.name = Some(v),
                "username" | "user" | "pseudo" => input.username = Some(v),
                "email" | "mail" => input.email = Some(v),
                "domain" | "domaine" => input.domain = Some(v),
                "ip" => input.ip = Some(v),
                "phone" | "tel" | "telephone" => input.phone = Some(v),
                "discord" | "discord_id" => input.discord_id = Some(v),
                _ => auto_classify(token, &mut input),
            }
        } else {
            auto_classify(token, &mut input);
        }
    }
    input
}

fn begin_input(app: &mut App, action: Action) {
    if app.busy {
        app.status = "A task is already running, please wait...".into();
        return;
    }
    app.prompt = action.prompt().to_string();
    app.pending = Some(action);
    app.input_mode = true;
    app.input.clear();
}

fn start_action(
    app: &mut App,
    action: Action,
    value: String,
    tx: &UnboundedSender<UiEvent>,
    cfg: &Config,
    redact: bool,
) {
    if app.busy {
        app.status = "A task is already running, please wait...".into();
        return;
    }
    if redact {
        let secrets = match action {
            Action::Email => vec![value.trim().to_string()],
            Action::Osint | Action::Auto => parse_input(&value).personal_values(),
            Action::Leak if value.contains('@') => vec![value.trim().to_string()],
            Action::Scan | Action::Whois | Action::Leak => Vec::new(),
        };
        redact::enable(secrets);
    } else {
        redact::disable();
    }
    app.busy = true;
    app.progress = 0;
    app.progress_msg = format!("{}...", action.label());
    app.status = format!("{} running", action.label());
    app.target = value.trim().to_string();
    app.module = action.label().to_string();
    app.result = "running...".into();
    app.last_report = "—".into();

    let tx_bg = tx.clone();
    let tx_done = tx.clone();
    let cfg = cfg.clone();

    tokio::spawn(async move {
        let rep = Reporter::channel(tx_bg.clone());
        let result: Result<String> = async {
            match action {
                Action::Osint => {
                    let input = parse_input(&value);
                    if input.is_empty() {
                        bail!("No data recognized in \"{value}\"");
                    }
                    let r = osint::run_osint(&input, &cfg, &rep, true).await;
                    let found = r.username_hits.iter().filter(|h| h.found).count();
                    let breaches: usize = r.breaches.iter().map(|b| b.breaches.len()).sum();
                    rep.ok(format!(
                        "OSINT finished: {found} public account(s), {breaches} breach(es), {} dork(s)",
                        r.dorks.len()
                    ));
                    if let Some(ip) = &r.ip_info {
                        rep.ok(format!(
                            "IP {} — {} ({})",
                            ip.ip,
                            ip.org.clone().unwrap_or_else(|| "-".into()),
                            ip.loc.clone().unwrap_or_else(|| "-".into())
                        ));
                    }
                    for h in r.username_hits.iter().filter(|h| h.found) {
                        rep.ok(format!("{}: {}", h.site, h.url));
                    }
                    for d in r.dorks.iter().take(5) {
                        rep.info(format!("dork: {d}"));
                    }
                    Ok("OSINT finished".to_string())
                }
                Action::Email => {
                    let r = email::run_email(value.trim(), &cfg, &rep, true, true, true).await;
                    rep.ok(format!(
                        "Email {} — syntax={} MX={} SPF={} DMARC={} breaches={} variants={}",
                        r.address,
                        r.syntax_valid,
                        r.mx.len(),
                        r.spf.is_some(),
                        r.dmarc.found,
                        r.breaches
                            .as_ref()
                            .map(|b| b.breaches.len().to_string())
                            .unwrap_or_else(|| "untested".into()),
                        r.variants.len()
                    ));
                    for m in &r.mx {
                        rep.info(format!("MX {} ({})", m.host, m.priority));
                    }
                    Ok("Email analysis finished".to_string())
                }
                Action::Scan => {
                    let target = value.trim().to_string();
                    let opts = ScanOptions {
                        ports: "quick".into(),
                        subdomains: true,
                        http: true,
                        timeout_secs: cfg.socket_timeout(),
                        ..Default::default()
                    };
                    let r = recon::run_scan(&target, &opts, &cfg, &rep).await;
                    let findings = vuln::analyze_recon(&r);
                    rep.ok(format!(
                        "Scan finished: {} open port(s), {} subdomain(s), {} finding(s), risk {}/100",
                        r.open_ports.len(),
                        r.subdomains.len(),
                        findings.len(),
                        vuln::risk_score(&findings)
                    ));
                    let mut sorted = findings.clone();
                    vuln::sort_findings(&mut sorted);
                    for f in sorted.iter().take(10) {
                        rep.warn(format!(
                            "[{}] {} — {}",
                            f.severity.label(),
                            f.title,
                            f.recommendation
                        ));
                    }
                    Ok("Network scan finished".to_string())
                }
                Action::Whois => {
                    let r = whois::run_whois(&value, &cfg, &rep).await?;
                    for line in whois::summary_lines(&r) {
                        rep.info(line);
                    }
                    if !whois::has_fields(&r) {
                        rep.warn("WHOIS: no field recognized (unregistered domain or unknown format)");
                    }
                    rep.ok(format!(
                        "WHOIS finished: {} (server {})",
                        r.query, r.server
                    ));
                    Ok("WHOIS finished".to_string())
                }
                Action::Leak => {
                    let v = value.trim();
                    let client = cfg.http_client();
                    let mut r = if v.contains('@') {
                        leak::check_email(&client, &cfg, v, &rep).await
                    } else {
                        leak::check_domain(&client, &cfg, v, &rep)
                            .await
                            .map_err(anyhow::Error::msg)?
                    };
                    if redact {
                        r = redact::struct_value(&r)?;
                    }
                    for b in &r.breaches {
                        rep.warn(format!(
                            "Breach: {}{}",
                            b.name,
                            b.breach_date
                                .as_ref()
                                .map(|d| format!(" ({d})"))
                                .unwrap_or_default()
                        ));
                    }
                    for n in &r.notes {
                        rep.info(n.clone());
                    }
                    rep.ok(leak::summary_line(&r));
                    Ok("Leak check finished".to_string())
                }
                Action::Auto => {
                    let input = parse_input(&value);
                    if input.is_empty() {
                        bail!("No data recognized in \"{value}\"");
                    }
                    let mut r = auto::run(&input, &auto::AutoOptions::default(), &cfg, &rep).await;
                    if redact {
                        r = redact::struct_value(&r)?;
                    }
                    rep.ok(format!(
                        "Auto mode finished — risk {}/100, {} finding(s) (C{} H{} M{} L{} I{})",
                        r.summary.risk_score,
                        r.summary.total_findings,
                        r.summary.critical,
                        r.summary.high,
                        r.summary.medium,
                        r.summary.low,
                        r.summary.info
                    ));
                    for f in r.findings.iter().take(15) {
                        rep.warn(format!(
                            "[{}] {} — {}",
                            f.severity.label(),
                            f.title,
                            f.recommendation
                        ));
                    }
                    let stamp = report::now_stamp();
                    if let Ok(p) = report::save_json(&r, &format!("auto-{stamp}.json"), &cfg) {
                        rep.ok(format!("JSON report: {}", p.display()));
                    }
                    let md = report::render_markdown(&r);
                    if let Ok(p) = report::save_text(&md, &format!("auto-{stamp}.md"), &cfg) {
                        rep.ok(format!("Markdown report: {}", p.display()));
                    }
                    let html = report::render_html(&r);
                    if let Ok(p) = report::save_text(&html, &format!("auto-{stamp}.html"), &cfg)
                    {
                        rep.ok(format!("HTML report: {}", p.display()));
                    }
                    Ok("Auto mode finished".to_string())
                }
            }
        }
        .await;

        match result {
            Ok(msg) => {
                rep.progress(100, "finished");
                let _ = tx_done.send(UiEvent::Done(msg));
            }
            Err(e) => {
                rep.err(format!("{e:#}"));
                let _ = tx_done.send(UiEvent::Done(format!("Failed: {e}")));
            }
        }
    });
}

fn handle_key(
    app: &mut App,
    key: KeyEvent,
    ev_tx: &UnboundedSender<UiEvent>,
    cfg: &Config,
    redact: bool,
) {
    // Sur certains terminaux (Windows), un appui produit aussi un événement de relâchement :
    // on ne traite que l'appui, sinon la touche du menu s'inscrit dans le champ de saisie.
    if key.kind != KeyEventKind::Press {
        return;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.quit = true;
        return;
    }
    if app.input_mode {
        match key.code {
            KeyCode::Esc => {
                app.input_mode = false;
                app.pending = None;
                app.input.clear();
                app.status = "Input cancelled".into();
            }
            KeyCode::Enter => {
                let value = app.input.trim().to_string();
                let action = app.pending.take();
                app.input_mode = false;
                app.input.clear();
                match action {
                    Some(a) if !value.is_empty() => start_action(app, a, value, ev_tx, cfg, redact),
                    Some(_) => app.status = "Empty input — action cancelled".into(),
                    None => {}
                }
            }
            KeyCode::Backspace => {
                app.input.pop();
            }
            KeyCode::Char(c) if app.input.chars().count() < 300 => app.input.push(c),
            _ => {}
        }
        return;
    }
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => app.quit = true,
        KeyCode::Char('1') => begin_input(app, Action::Osint),
        KeyCode::Char('2') => begin_input(app, Action::Email),
        KeyCode::Char('3') => begin_input(app, Action::Scan),
        KeyCode::Char('4') => begin_input(app, Action::Auto),
        KeyCode::Char('5') => begin_input(app, Action::Whois),
        KeyCode::Char('6') => begin_input(app, Action::Leak),
        _ => {}
    }
}

/// Lance l'interface TUI en temps réel.
pub async fn run(cfg: Config, redact: bool) -> Result<()> {
    let mut app = App::new();
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<UiEvent>();
    let (key_tx, mut key_rx) = mpsc::unbounded_channel::<KeyEvent>();

    std::thread::spawn(move || loop {
        match event::read() {
            Ok(Event::Key(k)) => {
                if key_tx.send(k).is_err() {
                    break;
                }
            }
            Ok(Event::Resize(_, _)) => {
                // Redessin automatique à la boucle suivante; on envoie une touche neutre.
                let _ = key_tx.send(KeyEvent::new(KeyCode::Null, KeyModifiers::NONE));
            }
            Ok(_) => {}
            Err(_) => break,
        }
    });

    let mut terminal = ratatui::init();
    let mut result: Result<()> = Ok(());
    loop {
        if let Err(e) = terminal.draw(|f| draw(f, &app)) {
            result = Err(e.into());
            break;
        }
        if app.quit {
            break;
        }
        tokio::select! {
            Some(ev) = ev_rx.recv() => apply_event(&mut app, ev),
            Some(k) = key_rx.recv() => handle_key(&mut app, k, &ev_tx, &cfg, redact),
            else => break,
        }
    }
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_variants_fit_narrow_widths() {
        for inner in [20usize, 28, 29, 30, 36, 47, 52, 65, 66, 67, 68, 80, 100] {
            let (badge, subtitle) = brand_for_width(inner);
            let mut width = badge.chars().count();
            if !subtitle.is_empty() {
                width += 5 + subtitle.chars().count();
            }
            assert!(width <= inner, "brand too wide ({width} > {inner})");
            assert!(
                legal_for_width(inner).chars().count() <= inner,
                "legal notice too wide for {inner}"
            );
            assert!(header_title_for_width(inner).chars().count() + 2 <= inner);
        }
        assert_eq!(status_height_for_width(65), 4);
        assert_eq!(status_height_for_width(90), 3);
    }

    #[test]
    fn left_panel_blocks_fit_and_fill_available_height() {
        let app = App::new();
        let lines = left_panel_lines(&app, 28, 60);
        for line in &lines {
            let w: usize = line.spans.iter().map(|s| s.content.chars().count()).sum();
            assert!(w <= 28, "left panel line too wide ({w}): {:?}", line);
        }
        let text: Vec<String> = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect();
        let joined = text.join("\n");
        for heading in ["[1] OSINT", "[q] Quit", "Session", "Examples", "Tip"] {
            assert!(joined.contains(heading), "missing block: {heading}");
        }
        assert!(!joined.contains("Keys"), "no Keys block expected");
        assert!(joined.contains(" /\\_/\\"), "missing kitten");
        assert!(joined.contains("Target") && joined.contains("Report"));
    }

    #[test]
    fn left_panel_hides_blocks_when_short() {
        let app = App::new();
        let lines = left_panel_lines(&app, 28, 8);
        assert!(lines.len() <= 8);
        let joined: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("[1] OSINT"));
        assert!(!joined.contains("Session"));
    }

    #[test]
    fn left_panel_lines_fit_inner_width_for_all_widths() {
        let app = App::new();
        for width in [20usize, 28, 40] {
            for line in left_panel_lines(&app, width, 60) {
                let w: usize = line.spans.iter().map(|s| s.content.chars().count()).sum();
                assert!(w <= width, "line {w} wider than {width}: {:?}", line);
            }
        }
    }

    #[test]
    fn session_tracks_input_result_and_report() {
        let mut app = App::new();
        app.target = "example.com".into();
        app.module = "Network scan".into();
        apply_event(&mut app, UiEvent::Done("Network scan finished".into()));
        assert_eq!(app.result, "Network scan finished");
        assert_eq!(app.status, "Network scan finished");
        apply_event(
            &mut app,
            UiEvent::Log(LogLevel::Ok, "JSON report: reports/auto-1-2.json".into()),
        );
        assert_eq!(app.last_report, "reports/auto-1-2.json");
        let lines = left_panel_lines(&app, 28, 60);
        let joined: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Target : example.com"));
        assert!(joined.contains("Module : Network scan"));
        assert!(joined.contains("Report : auto-1-2.json"));
    }

    #[test]
    fn logo_rows_are_aligned_and_fit_80_columns() {
        let rows = logo_rows();
        assert_eq!(rows.len(), 5);
        let width = rows[0].chars().count();
        assert!(width <= 74, "logo too wide: {width}");
        for row in &rows {
            assert_eq!(row.chars().count(), width, "line {row}");
        }
        assert!(rows[0].contains("█████"));
    }
}
