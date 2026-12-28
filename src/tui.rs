use anyhow::{bail, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Wrap};
use tokio::sync::mpsc::{self, UnboundedSender};

use crate::banner::{logo_rows, VERSION};
use crate::config::Config;
use crate::modules::{
    auto, email,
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
    Auto,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Action::Osint => "Recherche OSINT",
            Action::Email => "Analyse email",
            Action::Scan => "Scan réseau",
            Action::Whois => "WHOIS",
            Action::Auto => "Mode auto",
        }
    }

    fn prompt(self) -> &'static str {
        match self {
            Action::Osint => {
                "OSINT (email/pseudo/domaine/IP ou key=val, ex: user=jean email=a@b.tld)"
            }
            Action::Email => "Adresse email à analyser",
            Action::Scan => "Cible à scanner (domaine ou IP)",
            Action::Whois => "Domaine, URL ou IP à interroger (WHOIS)",
            Action::Auto => {
                "Mode auto (email, pseudo, domaine, ip, phone=..., séparés par virgules)"
            }
        }
    }
}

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
}

impl App {
    fn new() -> Self {
        Self {
            logs: vec![
                (
                    LogLevel::Info,
                    "Bienvenue dans Kitten Multitools (TUI).".into(),
                ),
                (
                    LogLevel::Warn,
                    "Usage légal et autorisé uniquement — cibles autorisées par écrit.".into(),
                ),
                (
                    LogLevel::Info,
                    "Touches 1-5 pour lancer une action, q pour quitter.".into(),
                ),
            ],
            progress: 0,
            progress_msg: "Prêt".into(),
            status: "Prêt".into(),
            input: String::new(),
            prompt: String::new(),
            input_mode: false,
            pending: None,
            busy: false,
            quit: false,
        }
    }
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

fn menu_item(key: &str, label: &str) -> ListItem<'static> {
    ListItem::new(Line::from(vec![
        Span::styled(key.to_string(), violet_bold()),
        Span::styled(format!(" {label}"), Style::default().fg(Color::White)),
    ]))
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
    if inner >= 67 {
        (
            " MULTITOOLS ",
            format!("v{VERSION}  —  OSINT / Reconnaissance / Vulnérabilités"),
        )
    } else if inner >= 30 {
        (" KITTEN MULTITOOLS ", format!("v{VERSION}"))
    } else {
        (" KITTEN ", String::new())
    }
}

/// Rappel légal le plus complet qui tient dans la largeur intérieure.
fn legal_for_width(inner: usize) -> &'static str {
    if inner >= 80 {
        " Usage légal, éducatif ou cible autorisée uniquement. Aucune action destructive."
    } else if inner >= 53 {
        " Usage légal, éducatif ou cible autorisée uniquement."
    } else if inner >= 36 {
        " Usage légal et autorisé uniquement."
    } else {
        " Usage légal."
    }
}

fn header_title_for_width(inner: usize) -> &'static str {
    if inner >= 38 {
        "KITTEN MULTITOOLS — Tableau de bord"
    } else {
        "Kitten Multitools"
    }
}

/// Hauteur de la ligne de statut : 4 lignes en fenêtre étroite (retour à la ligne).
fn status_height_for_width(inner: usize) -> u16 {
    if inner >= 88 {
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

    // Corps: menu numéroté (style RedTiger) + journal
    let body = Layout::horizontal([Constraint::Length(30), Constraint::Min(20)]).split(chunks[1]);
    let dim = Style::default().fg(Color::DarkGray);
    let items: Vec<ListItem> = vec![
        menu_item("[1]", "OSINT"),
        menu_item("[2]", "Analyse email"),
        menu_item("[3]", "Scan réseau"),
        menu_item("[4]", "Mode auto"),
        menu_item("[5]", "Whois"),
        ListItem::new(""),
        menu_item("[q]", "Quitter"),
        ListItem::new(""),
        ListItem::new(Span::styled("Scan : quick, HTTP,", dim)),
        ListItem::new(Span::styled("sous-domaines, cert TLS.", dim)),
    ];
    let menu = List::new(items).block(panel("Kitten Multitools"));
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
        .block(panel("Journal en temps réel"));
    frame.render_widget(log, body[1]);

    // Progression (jauge violette)
    let gauge = Gauge::default()
        .block(panel("Progression"))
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
            format!("{} — Entrée: lancer, Échap: annuler", app.prompt),
            format!("┌──(kitten@multitools)─$ {}█", app.input),
            Color::White,
        )
    } else {
        (
            "Statut".to_string(),
            format!(
                "Kitten Multitools · {}  |  {}",
                app.status,
                if app.busy {
                    "..."
                } else {
                    "[1] OSINT [2] Email [3] Scan [4] Auto [5] Whois [q] Quitter"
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
        app.status = "Une tâche est déjà en cours, patientez...".into();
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
        app.status = "Une tâche est déjà en cours, patientez...".into();
        return;
    }
    if redact {
        let secrets = match action {
            Action::Email => vec![value.trim().to_string()],
            Action::Osint | Action::Auto => parse_input(&value).personal_values(),
            Action::Scan | Action::Whois => Vec::new(),
        };
        redact::enable(secrets);
    } else {
        redact::disable();
    }
    app.busy = true;
    app.progress = 0;
    app.progress_msg = format!("{}...", action.label());
    app.status = format!("{} en cours", action.label());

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
                        bail!("Aucune donnée reconnue dans « {value} »");
                    }
                    let r = osint::run_osint(&input, &cfg, &rep, true).await;
                    let found = r.username_hits.iter().filter(|h| h.found).count();
                    let breaches: usize = r.breaches.iter().map(|b| b.breaches.len()).sum();
                    rep.ok(format!(
                        "OSINT terminé: {found} compte(s) public(s), {breaches} fuite(s), {} dork(s)",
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
                    Ok("OSINT terminé".to_string())
                }
                Action::Email => {
                    let r = email::run_email(value.trim(), &cfg, &rep, true, true, true).await;
                    rep.ok(format!(
                        "Email {} — syntaxe={} MX={} SPF={} DMARC={} fuites={} variantes={}",
                        r.address,
                        r.syntax_valid,
                        r.mx.len(),
                        r.spf.is_some(),
                        r.dmarc.found,
                        r.breaches
                            .as_ref()
                            .map(|b| b.breaches.len().to_string())
                            .unwrap_or_else(|| "non testé".into()),
                        r.variants.len()
                    ));
                    for m in &r.mx {
                        rep.info(format!("MX {} ({})", m.host, m.priority));
                    }
                    Ok("Analyse email terminée".to_string())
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
                        "Scan terminé: {} port(s) ouvert(s), {} sous-domaine(s), {} constat(s), risque {}/100",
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
                    Ok("Scan réseau terminé".to_string())
                }
                Action::Whois => {
                    let r = whois::run_whois(&value, &cfg, &rep).await?;
                    for line in whois::summary_lines(&r) {
                        rep.info(line);
                    }
                    if !whois::has_fields(&r) {
                        rep.warn("WHOIS : aucun champ reconnu (domaine non enregistré ou format inconnu)");
                    }
                    rep.ok(format!(
                        "WHOIS terminé : {} (serveur {})",
                        r.query, r.server
                    ));
                    Ok("WHOIS terminé".to_string())
                }
                Action::Auto => {
                    let input = parse_input(&value);
                    if input.is_empty() {
                        bail!("Aucune donnée reconnue dans « {value} »");
                    }
                    let mut r = auto::run(&input, &auto::AutoOptions::default(), &cfg, &rep).await;
                    if redact {
                        r = redact::struct_value(&r)?;
                    }
                    rep.ok(format!(
                        "Mode auto terminé — risque {}/100, {} constat(s) (C{} É{} M{} F{} I{})",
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
                        rep.ok(format!("Rapport JSON: {}", p.display()));
                    }
                    let md = report::render_markdown(&r);
                    if let Ok(p) = report::save_text(&md, &format!("auto-{stamp}.md"), &cfg) {
                        rep.ok(format!("Rapport Markdown: {}", p.display()));
                    }
                    let html = report::render_html(&r);
                    if let Ok(p) = report::save_text(&html, &format!("auto-{stamp}.html"), &cfg)
                    {
                        rep.ok(format!("Rapport HTML: {}", p.display()));
                    }
                    Ok("Mode auto terminé".to_string())
                }
            }
        }
        .await;

        match result {
            Ok(msg) => {
                rep.progress(100, "terminé");
                let _ = tx_done.send(UiEvent::Done(msg));
            }
            Err(e) => {
                rep.err(format!("{e:#}"));
                let _ = tx_done.send(UiEvent::Done(format!("Échec: {e}")));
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
                app.status = "Saisie annulée".into();
            }
            KeyCode::Enter => {
                let value = app.input.trim().to_string();
                let action = app.pending.take();
                app.input_mode = false;
                app.input.clear();
                match action {
                    Some(a) if !value.is_empty() => start_action(app, a, value, ev_tx, cfg, redact),
                    Some(_) => app.status = "Entrée vide — action annulée".into(),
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
        for inner in [20usize, 28, 29, 30, 36, 52, 53, 65, 66, 67, 80, 100] {
            let (badge, subtitle) = brand_for_width(inner);
            let mut width = badge.chars().count();
            if !subtitle.is_empty() {
                width += 5 + subtitle.chars().count();
            }
            assert!(width <= inner, "marque trop large ({width} > {inner})");
            assert!(
                legal_for_width(inner).chars().count() <= inner,
                "rappel légal trop large pour {inner}"
            );
            assert!(header_title_for_width(inner).chars().count() + 2 <= inner);
        }
        assert_eq!(status_height_for_width(65), 4);
        assert_eq!(status_height_for_width(90), 3);
    }

    #[test]
    fn logo_rows_are_aligned_and_fit_80_columns() {
        let rows = logo_rows();
        assert_eq!(rows.len(), 5);
        let width = rows[0].chars().count();
        assert!(width <= 74, "logo trop large: {width}");
        for row in &rows {
            assert_eq!(row.chars().count(), width, "ligne « {row} »");
        }
        assert!(rows[0].contains("█████"));
    }
}
