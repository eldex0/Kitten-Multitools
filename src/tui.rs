use anyhow::{bail, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::prelude::*;
use ratatui::widgets::{Block, BorderType, Borders, Clear, Gauge, Paragraph, Wrap};
use tokio::sync::mpsc::{self, Sender};

use crate::banner::{logo_rows, VERSION};
use crate::config::Config;
use crate::modules::{
    auto, discord, email, leak, local, net,
    osint::{self, OsintInput},
    plugins,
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
    LeakFallback,
    Auto,
    Confirmed,
    Encode,
    Decode,
    Hash,
    Exif,
    Search,
    Ipgen,
    Strings,
    Dns,
    Mailsec,
    Webcheck,
    Ip,
    User,
    Plugin,
    DiscordInvite,
    DiscordWidget,
    DiscordSnowflake,
    DiscordEncode,
    DiscordTemplate,
    DiscordLink,
    Doctor,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Action::Osint => "OSINT search",
            Action::Email => "Email analysis",
            Action::Scan => "Network scan",
            Action::Whois => "WHOIS",
            Action::Leak | Action::LeakFallback => "Leak check",
            Action::Auto | Action::Confirmed => "Personal review",
            Action::Encode => "Base64 encode",
            Action::Decode => "Base64 decode",
            Action::Hash => "SHA-256",
            Action::Exif => "EXIF metadata",
            Action::Search => "Local search",
            Action::Ipgen => "Random IPv4",
            Action::Strings => "Extract strings",
            Action::Dns => "DNS records",
            Action::Mailsec => "Email security",
            Action::Webcheck => "HTTP header audit",
            Action::DiscordInvite => "Discord invite",
            Action::DiscordWidget => "Discord widget",
            Action::DiscordSnowflake => "Discord snowflake",
            Action::DiscordEncode => "Discord snowflake encode",
            Action::DiscordTemplate => "Discord template",
            Action::DiscordLink => "Discord link",
            Action::Ip => "IP lookup",
            Action::User => "Username search",
            Action::Plugin => "Python plugin",
            Action::Doctor => "Diagnostics",
        }
    }

    fn prompt(self) -> &'static str {
        match self {
            Action::Osint => {
                "OSINT: several values OK, sep. space , ; and quotes (e.g. name=\"Jean Dupont\"; user=jean, jd; email=a@b.tld)"
            }
            Action::Email => "Email address to analyze",
            Action::Scan => "Target to scan (domain or IP)",
            Action::Whois => "Domain, URL or IP to query (WHOIS)",
            Action::Leak | Action::LeakFallback => {
                "Email or domain to check for known data breaches"
            }
            Action::Auto | Action::Confirmed => {
                "Own or consented data • Enter local • F2 preview HIBP (one email)"
            }
            Action::Encode => "Local text to encode",
            Action::Decode => "Base64 text to decode",
            Action::Hash => "Local file path",
            Action::Exif => "Local JPEG image path",
            Action::Search => "Local file | text to find (e.g. notes.txt|password)",
            Action::Ipgen => "Count and optional CIDR (e.g. 5 192.168.1.0/24)",
            Action::Strings => "Local file path (strings, min length 4)",
            Action::Dns => "Domain or IP for DNS records",
            Action::Mailsec => "Domain for SPF / DMARC / MTA-STS (selector@domain for DKIM)",
            Action::Webcheck => "URL or domain for HTTP security headers",
            Action::DiscordInvite => "Discord invite code or URL (e.g. discord.gg/abc123)",
            Action::DiscordWidget => "Discord server ID (17 to 20 digits)",
            Action::DiscordSnowflake => "Discord user or server ID to decode",
            Action::DiscordEncode => "Unix seconds or ISO date (e.g. 2024-01-01T12:00:00Z)",
            Action::DiscordTemplate => "Discord template code or URL (e.g. 2TffvPucqHkN)",
            Action::DiscordLink => "Discord message link (discord.com/channels/...)",
            Action::Ip => "IPv4 or IPv6 address to look up (IPinfo)",
            Action::User => "Username to search on public websites",
            Action::Plugin => "Plugin input",
            Action::Doctor => "Diagnostics",
        }
    }
}

/// Short tips shown in the left panel; one is picked at startup.
const TIPS: [&str; 8] = [
    "Use --redact to mask personal data.",
    "Use --no-log to write no log file.",
    "Use --output json for scripts.",
    "Use --proxy <URL> for HTTP requests.",
    "kittn report exports JSON to MD or HTML.",
    "scan --hosts finds hosts on a LAN.",
    "Auto: T saves TXT, S saves all.",
    "Scan only systems you are allowed to test.",
];

/// Small ASCII kitten shown at the bottom of the left panel.
const CAT: [&str; 3] = [" /\\_/\\", "( o.o )", " > ^ <"];

const VIOLET: Color = Color::Rgb(177, 130, 255);
const LAVENDER: Color = Color::Rgb(211, 183, 255);

struct App {
    logs: Vec<(LogLevel, String)>,
    progress: u8,
    progress_msg: String,
    status: String,
    input: String,
    prompt: String,
    input_mode: bool,
    help_open: bool,
    tools_open: bool,
    plugins_open: bool,
    discord_open: bool,
    plugins: plugins::Discovery,
    pending_plugin: Option<String>,
    preview: Option<String>,
    review: Option<Box<auto::AutoReport>>,
    output: Vec<String>,
    scroll: u16,
    pending: Option<Action>,
    busy: bool,
    worker: Option<tokio::task::JoinHandle<()>>,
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
                (LogLevel::Info, vuln::NOTICE.into()),
                (
                    LogLevel::Warn,
                    "Authorized and legal use only — targets authorized in writing.".into(),
                ),
                (
                    LogLevel::Info,
                    "Press 1-7 to select a module or F1 for help.".into(),
                ),
            ],
            progress: 0,
            progress_msg: "Ready".into(),
            status: "Ready".into(),
            input: String::new(),
            prompt: String::new(),
            input_mode: false,
            help_open: false,
            tools_open: false,
            plugins_open: false,
            discord_open: false,
            plugins: plugins::Discovery::default(),
            pending_plugin: None,
            preview: None,
            review: None,
            output: Vec::new(),
            scroll: 0,
            pending: None,
            busy: false,
            worker: None,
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

/// Bandeau de section du panneau lateral : pastille violette + filet discret.
fn sidebar_header(title: &str, width: usize) -> Line<'static> {
    let label = format!(" {title} ");
    let lw = label.chars().count();
    let rule = width.saturating_sub(lw);
    let pill = Style::default()
        .fg(Color::Black)
        .bg(VIOLET)
        .add_modifier(Modifier::BOLD);
    Line::from(vec![
        Span::styled(label, pill),
        Span::styled(
            "─".repeat(rule),
            Style::default().fg(Color::Rgb(88, 62, 138)),
        ),
    ])
}

fn field_line(label: &str, value: &str, width: usize) -> Line<'static> {
    let clean = redact::scrub_text(value).replace(['\r', '\n'], " ");
    let prefix = format!("{label} : ");
    let plen = prefix.chars().count();
    if plen >= width {
        return Line::from(Span::raw(truncate_chars(&clean, width)));
    }
    let max = width - plen;
    Line::from(vec![
        Span::styled(prefix, Style::default().fg(LAVENDER)),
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
        menu_line("[4]", "Auto • Exposure"),
        menu_line("[5]", "Whois"),
        menu_line("[6]", "Leak check"),
        menu_line("[7]", "Tools"),
        menu_line("[q]", "Quit"),
    ];

    let report_name = std::path::Path::new(&app.last_report)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&app.last_report)
        .to_string();
    let mut session = vec![
        sidebar_header("Session", width),
        field_line("Target", &app.target, width),
        field_line("Module", &app.module, width),
        field_line("Result", &app.result, width),
        field_line("Report", &report_name, width),
    ];
    if height < lines.len() + session.len() && height >= lines.len() + 3 {
        session.truncate(height - lines.len());
    }
    let examples = vec![
        sidebar_header("Examples", width),
        Line::from(Span::styled(" osint   user=torvalds", dim)),
        Line::from(Span::styled(" scan    example.com", dim)),
        Line::from(Span::styled(" whois   example.com", dim)),
        Line::from(Span::styled(" auto    email, username", dim)),
        Line::from(Span::styled(" leak    example.com", dim)),
    ];
    let discord_block = vec![
        sidebar_header("Discord", width),
        Line::from(Span::styled(" invite • widget • template", dim)),
        Line::from(Span::styled(" snowflake • link • app ID", dim)),
        Line::from(Span::styled(" Tools [7] then [d]", dim)),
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
            Style::default().fg(LAVENDER).add_modifier(Modifier::BOLD),
        )));
    }

    for block in [session, examples, discord_block, tip_lines, cat_lines] {
        let fits_width = block.iter().all(|l| l.width() <= width);
        if fits_width && lines.len() + block.len() <= height {
            lines.extend(block);
        }
    }
    lines
}

fn violet_bold() -> Style {
    Style::default().fg(VIOLET).add_modifier(Modifier::BOLD)
}

fn panel(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(VIOLET))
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

fn draw_sidebar(frame: &mut Frame, area: Rect, app: &App) {
    // Keep the eight menu entries visible and preserve Session when it fits.
    let help_height = match area.height {
        19.. => 5,
        13..=18 => 3,
        _ => 0,
    };
    let [menu, help] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(help_height)]).areas(area);
    let lines = left_panel_lines(
        app,
        menu.width.saturating_sub(2) as usize,
        menu.height.saturating_sub(2) as usize,
    );
    frame.render_widget(
        Paragraph::new(lines).block(panel("Kitten Multitools")),
        menu,
    );
    if help_height > 0 {
        let shortcuts = vec![
            menu_line(" F1 / ?", "Keyboard guide"),
            menu_line(" Enter ", "Run selection"),
            menu_line(" Esc   ", "Cancel input"),
        ];
        frame.render_widget(Paragraph::new(shortcuts).block(panel("Help")), help);
    }
}

fn draw_help(frame: &mut Frame) {
    let area = frame.area();
    let lines = vec![
        section_header(" Navigation"),
        menu_line(" 1-7       ", "Choose a module or local tools"),
        menu_line(" F1        ", "Toggle help at any time"),
        menu_line(" ?         ", "Toggle help from the menu"),
        menu_line(" q / Esc   ", "Quit from the menu"),
        menu_line(" Ctrl+C    ", "Quit and stop the current task"),
        Line::default(),
        section_header(" Editing"),
        menu_line(" Enter     ", "Submit input"),
        menu_line(" Backspace ", "Delete the last character"),
        menu_line(" Esc       ", "Cancel input"),
        Line::default(),
        section_header(" Privacy"),
        Line::from(" Auto: Enter local, F2 preview a HIBP check."),
        Line::from(" Use only your data or with explicit consent."),
        Line::from(" Results: arrows scroll, T saves TXT, S all."),
        Line::from(" --redact masks input and report details."),
        Line::from(" --no-log disables logs. Auto saves on request."),
    ];
    let width = area.width.min(52);
    let height = area.height.min(lines.len() as u16 + 2);
    let popup = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, popup);
    let block =
        panel("Help").title_bottom(Line::styled(" Esc to close ", violet_bold()).centered());
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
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

/// Credit shown on the startup intro and in the CLI banner.
pub const CREDIT: &str = "Made by KittenCode x eldex0";
const INTRO_FRAMES: usize = 24;
const INTRO_TICK_MS: u64 = 100;

fn cat_art(blink: bool) -> [&'static str; 5] {
    if blink {
        [
            "        /\\_/\\",
            "       ( -.- )",
            "        > ^ <",
            "       /|   |\\",
            "      (_|   |_)",
        ]
    } else {
        [
            "        /\\_/\\",
            "       ( o.o )",
            "        > ^ <",
            "       /|   |\\",
            "      (_|   |_)",
        ]
    }
}

fn intro_lines(tick: usize) -> Vec<Line<'static>> {
    let blink = tick % 8 == 5;
    let mut rows: Vec<(Style, String)> = vec![(Style::default(), String::new())];
    for row in cat_art(blink) {
        rows.push((
            Style::default().fg(LAVENDER).add_modifier(Modifier::BOLD),
            row.to_string(),
        ));
    }
    rows.push((Style::default(), String::new()));
    rows.push((
        Style::default()
            .fg(Color::White)
            .bg(Color::Rgb(101, 56, 179))
            .add_modifier(Modifier::BOLD),
        "  KITTEN MULTITOOLS  ".into(),
    ));
    rows.push((
        Style::default().fg(LAVENDER),
        format!("v{VERSION}  •  OSINT  •  Recon  •  Local tools"),
    ));
    rows.push((Style::default(), String::new()));
    rows.push((violet_bold(), format!("  {CREDIT}  ")));
    rows.push((Style::default(), String::new()));
    rows.push((
        Style::default().fg(Color::DarkGray),
        "Press any key to skip".into(),
    ));
    let reveal = (2 + tick).min(rows.len());
    rows.into_iter()
        .take(reveal)
        .map(|(style, text)| Line::from(Span::styled(text, style)))
        .collect()
}

fn draw_intro(frame: &mut Frame, tick: usize) {
    let area = frame.area();
    frame.render_widget(Clear, area);
    let lines = intro_lines(tick);
    let w = lines.iter().map(|l| l.width()).max().unwrap_or(20) as u16 + 4;
    let h = lines.len() as u16 + 2;
    let pw = w.min(area.width);
    let ph = h.min(area.height);
    let popup = Rect::new(
        area.x + (area.width - pw) / 2,
        area.y + (area.height - ph) / 2,
        pw,
        ph,
    );
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .block(panel("Kitten Multitools")),
        popup,
    );
}

/// Play the startup intro. Any key skips it. The key is consumed.
fn play_intro(terminal: &mut ratatui::DefaultTerminal) -> std::io::Result<()> {
    let start = std::time::Instant::now();
    for tick in 0..INTRO_FRAMES {
        terminal.draw(|f| draw_intro(f, tick))?;
        if event::poll(std::time::Duration::from_millis(INTRO_TICK_MS))? {
            match event::read()? {
                // Skip only on a real key press, after a short grace period.
                // Early keys (e.g. Enter from the shell) and resizes are ignored.
                Event::Key(k)
                    if k.kind == KeyEventKind::Press && start.elapsed().as_millis() >= 400 =>
                {
                    break;
                }
                _ => {}
            }
        }
    }
    Ok(())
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
    let logo = if inner >= 35 && area.height >= 28 {
        logo_rows()
    } else {
        Vec::new()
    };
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
            .bg(Color::Rgb(101, 56, 179))
            .add_modifier(Modifier::BOLD),
    )];
    if !subtitle.is_empty() {
        brand_spans.push(Span::raw("  ×  "));
        brand_spans.push(Span::styled(
            subtitle,
            Style::default().fg(LAVENDER).add_modifier(Modifier::BOLD),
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
    draw_sidebar(frame, body[0], app);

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
    if app.output.is_empty() {
        frame.render_widget(log, body[1]);
    } else {
        let title = if app.review.is_some() {
            "Auto  ↑↓ Scroll   T Save TXT   S Save all"
        } else {
            "Local tools  ↑↓ Scroll   Esc Clear"
        };
        let rows = app
            .output
            .iter()
            .skip(app.scroll as usize)
            .flat_map(|line| line.split('\n'))
            .map(|line| {
                if !line.is_empty() && line.chars().all(|c| c.is_ascii_uppercase() || c == ' ') {
                    section_header(line)
                } else {
                    Line::raw(line)
                }
            })
            .collect::<Vec<_>>();
        frame.render_widget(
            Paragraph::new(rows)
                .block(panel(title))
                .wrap(Wrap { trim: false }),
            body[1],
        );
    }

    // Progression (jauge violette)
    let gauge = Gauge::default()
        .block(panel("Progress"))
        .gauge_style(Style::default().fg(VIOLET).bg(Color::Black))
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
            format!(
                "┌──(kitten@multitools)─$ {}█",
                if redact::enabled() || app.pending == Some(Action::Auto) {
                    "***"
                } else {
                    app.input.as_str()
                }
            ),
            Color::White,
        )
    } else {
        (
            "Status   [F1] Help".to_string(),
            format!(
                "Kitten Multitools · {}  |  {}",
                app.status,
                if app.busy {
                    "..."
                } else {
                    "[1] OSINT [2] Email [3] Scan [4] Auto [5] Whois [6] Leak [7] Tools [q] Quit"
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
    if app.plugins_open {
        draw_popup(frame, "Python plugins", &plugin_popup_text(&app.plugins));
    }
    if app.discord_open {
        draw_popup(
            frame,
            "Discord tools",
            "[1] Invite info (public)\n[2] Server widget info (public)\n[3] Snowflake decode (ID -> date)\n[4] Snowflake encode (date -> ID)\n[5] Guild template info (public)\n[6] Parse message/channel link (local)\n\nNo login or token. Public data only. Esc returns to Tools.",
        );
    }
    if app.tools_open {
        draw_popup(
            frame,
            "Tools",
            "[1] Encode text to Base64\n[2] Decode Base64 to text\n[3] SHA-256 of a local file\n[4] EXIF metadata of a local JPEG\n[5] Search a local text file offline\n[6] Generate random IPv4 addresses\n[7] DNS records (domain or IP)\n[8] Email security (SPF, DMARC, DKIM)\n[9] HTTP security headers audit\n[s] Extract strings from a local file\n[d] Discord tools (invite, widget, template...)\n[p] IP lookup (IPinfo)\n[u] Username search (public sites)\n[x] Python plugins (plugins/ folder)\n[i] Configuration and safety tips\n\nLocal tools send nothing. Network tools query public data only. Esc returns.",
        );
    }
    if let Some(preview) = &app.preview {
        if preview_fits(frame.area().width, frame.area().height) {
            draw_popup(frame, "Optional external check", preview);
        } else {
            draw_popup(
                frame,
                "Check paused",
                "Enlarge terminal to 64 × 18 or press Esc.",
            );
        }
    }
    if app.help_open {
        draw_help(frame);
    }
}

fn preview_fits(width: u16, height: u16) -> bool {
    width >= 64 && height >= 18
}

fn plugin_popup_text(d: &plugins::Discovery) -> String {
    if d.plugins.is_empty() {
        let note = d
            .note
            .clone()
            .unwrap_or_else(|| "Add Python .py files to the plugins/ folder.".into());
        return format!("{note}\n\nEsc returns to the menu.");
    }
    let mut text = String::new();
    for (i, p) in d.plugins.iter().take(9).enumerate() {
        text.push_str(&format!("[{}] {} — {}\n", i + 1, p.name, p.description));
    }
    text.push_str(&format!(
        "\nFolder: {}\nEsc returns. Each plugin is a Python script. Only run plugins you trust.",
        d.folder
    ));
    text
}

fn draw_popup(frame: &mut Frame, title: &str, text: &str) {
    let area = frame.area();
    let w = area.width.min(72);
    let h = area.height.min(18);
    let popup = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: true })
            .block(panel(title)),
        popup,
    );
}

fn apply_event(app: &mut App, ev: UiEvent) {
    match ev {
        UiEvent::Output(lines) => app.output = lines,
        UiEvent::Saved(path) => app.last_report = path,
        UiEvent::Review(r) => {
            if let Some(review) = &r.review {
                app.output = review.lines(&r.generated_at);
            }
            app.review = Some(r);
        }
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
            app.worker.take();
            app.busy = false;
            app.progress = 100;
            app.progress_msg = s.clone();
            app.result = s.clone();
            app.status = s;
        }
    }
}

/// OSINT input with one main value per type plus extra usernames, emails and domains.
#[derive(Default)]
struct ParsedInput {
    primary: OsintInput,
    usernames: Vec<String>,
    emails: Vec<String>,
    domains: Vec<String>,
}

impl ParsedInput {
    fn is_empty(&self) -> bool {
        self.primary.is_empty()
            && self.usernames.is_empty()
            && self.emails.is_empty()
            && self.domains.is_empty()
    }

    fn personal_values(&self) -> Vec<String> {
        let mut out = self.primary.personal_values();
        out.extend(self.usernames.iter().cloned());
        out.extend(self.emails.iter().cloned());
        out
    }
}

/// Split OSINT input on spaces, commas and semicolons; quotes keep values together.
fn input_tokens(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for c in value.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => current.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() || c == ',' || c == ';' => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn push_extra(first: &mut Option<String>, extras: &mut Vec<String>, value: String) {
    if value.is_empty() {
        return;
    }
    if first.is_none() {
        *first = Some(value);
    } else if !extras.iter().any(|e| e.eq_ignore_ascii_case(&value)) {
        extras.push(value);
    }
}

fn auto_classify(token: &str, input: &mut ParsedInput) {
    let t = token.trim();
    if t.is_empty() {
        return;
    }
    if t.contains(char::is_whitespace) {
        input.primary.name.get_or_insert_with(|| t.to_string());
    } else if t.contains('@') {
        push_extra(&mut input.primary.email, &mut input.emails, t.to_string());
    } else if t.parse::<std::net::IpAddr>().is_ok() {
        input.primary.ip.get_or_insert_with(|| t.to_string());
    } else if t.chars().all(|c| c.is_ascii_digit()) && (17..=20).contains(&t.len()) {
        input
            .primary
            .discord_id
            .get_or_insert_with(|| t.to_string());
    } else if t.starts_with('+') || (t.chars().all(|c| c.is_ascii_digit()) && t.len() >= 8) {
        input.primary.phone.get_or_insert_with(|| t.to_string());
    } else if t.contains('.') {
        push_extra(&mut input.primary.domain, &mut input.domains, t.to_string());
    } else {
        push_extra(
            &mut input.primary.username,
            &mut input.usernames,
            t.to_string(),
        );
    }
}

fn parse_input_full(value: &str) -> ParsedInput {
    let mut parsed = ParsedInput::default();
    for token in input_tokens(value) {
        if token.is_empty() {
            continue;
        }
        if let Some((k, v)) = token.split_once('=') {
            let v = v.trim().to_string();
            match k.to_lowercase().as_str() {
                "name" | "nom" => parsed.primary.name = Some(v),
                "username" | "user" | "pseudo" => {
                    push_extra(&mut parsed.primary.username, &mut parsed.usernames, v)
                }
                "email" | "mail" => push_extra(&mut parsed.primary.email, &mut parsed.emails, v),
                "domain" | "domaine" | "dom" => {
                    push_extra(&mut parsed.primary.domain, &mut parsed.domains, v)
                }
                "ip" => parsed.primary.ip = Some(v),
                "phone" | "tel" | "telephone" => parsed.primary.phone = Some(v),
                "discord" | "discord_id" => parsed.primary.discord_id = Some(v),
                _ => auto_classify(&token, &mut parsed),
            }
        } else {
            auto_classify(&token, &mut parsed);
        }
    }
    parsed
}

fn parse_input(value: &str) -> OsintInput {
    parse_input_full(value).primary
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
    tx: &Sender<UiEvent>,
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
            Action::Osint => parse_input_full(&value).personal_values(),
            Action::Auto => parse_input(&value).personal_values(),
            Action::Leak | Action::LeakFallback if value.contains('@') => {
                vec![value.trim().to_string()]
            }
            Action::User | Action::Ip => vec![value.trim().trim_start_matches('@').to_string()],
            Action::Plugin
            | Action::DiscordInvite
            | Action::DiscordWidget
            | Action::DiscordSnowflake
            | Action::DiscordEncode
            | Action::DiscordTemplate
            | Action::DiscordLink => vec![value.trim().to_string()],
            _ => Vec::new(),
        };
        redact::enable(secrets);
    }
    app.review = None;
    app.output.clear();
    app.scroll = 0;
    app.busy = true;
    app.progress = 0;
    app.progress_msg = format!("{}...", action.label());
    app.status = format!("{} running", action.label());
    app.target = if redact
        || matches!(
            action,
            Action::Auto
                | Action::Confirmed
                | Action::Encode
                | Action::Decode
                | Action::Hash
                | Action::Exif
                | Action::Search
                | Action::Ipgen
                | Action::Strings
                | Action::Doctor
        ) {
        "***".into()
    } else {
        value.trim().to_string()
    };
    app.module = action.label().to_string();
    app.result = "running...".into();
    app.last_report = "—".into();

    let tx_bg = tx.clone();
    let tx_done = tx.clone();
    let cfg = cfg.clone();
    let plugin_file = app.pending_plugin.clone().unwrap_or_default();

    app.worker = Some(tokio::spawn(async move {
        let rep = Reporter::channel(tx_bg.clone());
        let result: Result<String> = async {
            match action {
                Action::Osint => {
                    let parsed = parse_input_full(&value);
                    if parsed.is_empty() {
                        bail!("No data recognized in \"{value}\"");
                    }
                    let r = osint::run_osint_multi(
                        &parsed.primary,
                        &parsed.usernames,
                        &parsed.emails,
                        &parsed.domains,
                        &cfg,
                        &rep,
                        true,
                    )
                    .await;
                    let found = r.username_hits.iter().filter(|h| h.found).count();
                    let breaches=if r.breaches.iter().any(|b|b.checked){
                        r.breaches.iter().filter(|b|b.checked).map(|b|b.breaches.len()).sum::<usize>().to_string()
                    }else{"untested".into()};
                    rep.ok(format!(
                        "OSINT finished: {found} possible profile match(es), breaches={breaches}, {} dork(s)",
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
                        if r.mx_error.is_some() {"failed".into()} else if !r.syntax_valid {"untested".into()} else {r.mx.len().to_string()},
                        r.spf_status(),
                        r.dmarc_status(),
                        r.breaches
                            .as_ref()
                            .filter(|b|b.checked).map(|b| b.breaches.len().to_string())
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
                        subdomains: false,
                        http: true,
                        timeout_secs: cfg.socket_timeout(),
                        ..Default::default()
                    };
                    let r = recon::run_scan(&target, &opts, &cfg, &rep).await;
                    let findings = vuln::analyze_recon(&r);
                    rep.info(vuln::NOTICE);
                    rep.ok(format!(
                        "Scan finished: {} open port(s), {} subdomain(s), {} finding(s), indicative score {}",
                        r.open_ports.len(),
                        r.subdomains.len(),
                        findings.len(),
                        report::score_label(&findings)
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
                    let mut r = whois::run_whois(&value, &cfg, &rep).await?; if redact {r=redact::struct_value(&r)?;}
                    for line in whois::summary_lines(&r) {
                        rep.info(line);
                    }
                    if !whois::has_fields(&r) {
                        rep.warn("WHOIS: no usable fields");
                    }
                    rep.ok(format!(
                        "WHOIS finished: {} (server {})",
                        r.query, r.server
                    ));
                    Ok("WHOIS finished".to_string())
                }
                Action::Leak | Action::LeakFallback => {
                    let v = value.trim();
                    let client = cfg.http_client()?;
                    let consent = action == Action::LeakFallback;
                    let mut r = if v.contains('@') {
                        leak::check_email(&client, &cfg, v, &rep, consent).await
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
                Action::Auto | Action::Confirmed => {
                    let (input,choice)=if action==Action::Confirmed{
                        (review_address(&value),auto::Choice::Confirm)
                    }else{(parse_input(&value),auto::Choice::Local)};
                    let r=auto::run(&input,&auto::Sections::default(),&cfg,choice).await?;
                    let _=tx_bg.send(UiEvent::Review(Box::new(r))).await;
                    Ok("Review ready • T saves TXT, S saves all".into())
                }
                Action::Ip => {
                    let client = cfg.http_client()?;
                    let mut lines = osint::ip_lines(
                        &osint::ip_lookup(&client, &cfg, value.trim(), &rep).await?,
                    );
                    if redact { lines = lines.iter().map(|l| redact::scrub_text(l)).collect(); }
                    let _ = tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("IP lookup finished • Esc clears".into())
                }
                Action::User => {
                    let u = value.trim().trim_start_matches('@');
                    if !osint::valid_username(u) {
                        bail!("Invalid username: use 1-39 letters, digits, dot, dash or underscore");
                    }
                    let client = cfg.http_client()?;
                    let hits = osint::username_check(&client, &cfg, u, &rep).await;
                    let mut lines = osint::username_lines(u, &hits);
                    if redact { lines = lines.iter().map(|l| redact::scrub_text(l)).collect(); }
                    let _ = tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("Username search finished • Esc clears".into())
                }
                Action::Plugin => {
                    let mut lines = plugins::run(&plugin_file, value.trim()).await?;
                    if redact { lines = lines.iter().map(|l| redact::scrub_text(l)).collect(); }
                    let _ = tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("Plugin finished • Esc clears".into())
                }
                Action::Dns => {
                    let mut lines = net::dns_lines(&net::collect_dns(value.trim()).await?);
                    if redact { lines = lines.iter().map(|l| redact::scrub_text(l)).collect(); }
                    let _ = tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("DNS records • Esc clears".into())
                }
                Action::Mailsec => {
                    let v = value.trim();
                    let (domain, selector) = match v.split_once('@') {
                        Some((d, s)) => (d.trim(), Some(s.trim())),
                        None => (v, None),
                    };
                    let mut lines = net::mailsec_lines(&net::collect_mailsec(domain, selector).await?);
                    if redact { lines = lines.iter().map(|l| redact::scrub_text(l)).collect(); }
                    let _ = tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("Email security checked • Esc clears".into())
                }
                Action::Webcheck => {
                    let mut lines = net::webcheck_lines(
                        &net::run_webcheck(value.trim(), &cfg, false).await?,
                    );
                    if redact { lines = lines.iter().map(|l| redact::scrub_text(l)).collect(); }
                    let _ = tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("Header audit finished • Esc clears".into())
                }
                Action::DiscordInvite
                | Action::DiscordWidget
                | Action::DiscordSnowflake
                | Action::DiscordEncode
                | Action::DiscordTemplate
                | Action::DiscordLink => {
                    let v = value.trim();
                    let mut lines = match action {
                        Action::DiscordInvite => {
                            let client = cfg.http_client()?;
                            discord::invite_lines(&discord::fetch_invite(&client, v).await?)
                        }
                        Action::DiscordWidget => {
                            let client = cfg.http_client()?;
                            discord::widget_lines(&discord::fetch_widget(&client, v).await?)
                        }
                        Action::DiscordSnowflake => {
                            discord::snowflake_lines(&discord::decode_snowflake(v)?)
                        }
                        Action::DiscordEncode => vec![discord::encode_snowflake(v)?],
                        Action::DiscordTemplate => {
                            let client = cfg.http_client()?;
                            discord::template_lines(&discord::fetch_template(&client, v).await?)
                        }
                        _ => discord::link_lines(&discord::parse_discord_link(v)?),
                    };
                    if redact {
                        lines = lines.iter().map(|l| redact::scrub_text(l)).collect();
                    }
                    let _ = tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("Discord lookup finished • Esc clears".into())
                }
                Action::Encode|Action::Decode|Action::Hash|Action::Exif|Action::Search|Action::Ipgen|Action::Strings|Action::Doctor=>{
                    let mut lines=match action {
                        Action::Doctor=>local::diagnostics(&cfg),
                        Action::Strings=>{
                            let path=std::path::PathBuf::from(value.trim());
                            tokio::task::spawn_blocking(move||local::extract_strings(&path,4)).await??
                        }
                        Action::Hash=>vec![tokio::task::spawn_blocking(move||local::hash_file(std::path::Path::new(&value))).await??],
                        Action::Exif=>{
                            let path=std::path::PathBuf::from(value.trim());
                            tokio::task::spawn_blocking(move||local::exif(&path)).await??
                        }
                        Action::Search=>{
                            let (path,query)=value.split_once('|').unwrap_or((value.trim(),""));
                            let path=std::path::PathBuf::from(path.trim());
                            let query=query.trim().to_string();
                            if query.is_empty(){bail!("Use: path | text to find");}
                            let (total,lines)=tokio::task::spawn_blocking(move||local::search_file(&path,&query,1)).await??;
                            let mut out=vec![format!("{total} match(es)")];
                            out.extend(lines);
                            out
                        }
                        Action::Ipgen=>{
                            let mut parts=value.split_whitespace();
                            let count:usize=parts.next().unwrap_or("1").parse().map_err(|_|anyhow::anyhow!("invalid count"))?;
                            let cidr=parts.next().map(str::to_string);
                            if parts.next().is_some(){bail!("Use: count [CIDR]");}
                            local::generate_ips(count,cidr.as_deref())?
                        }
                        _=>vec![local::codec(&value,action==Action::Decode)?],
                    };
                    if redact { lines=lines.iter().map(|l| redact::scrub_text(l)).collect(); }
                    let _=tx_bg.send(UiEvent::Output(lines)).await;
                    Ok("Local result • Esc clears".into())
                }
            }
        }
        .await;

        let status = match result {
            Ok(msg) => msg,
            Err(e) => {
                rep.err(e.to_string());
                "Operation failed".to_string()
            }
        };
        // Completion waits for capacity off the UI thread, unlike transient events.
        let _ = tx_done.send(UiEvent::Done(status)).await;
    }));
}

fn review_address(value: &str) -> OsintInput {
    let value = value.trim();
    OsintInput {
        email: Some(value.strip_prefix("email=").unwrap_or(value).to_string()),
        ..Default::default()
    }
}

fn save_review(app: &mut App, all: bool, tx: &Sender<UiEvent>, cfg: &Config) {
    use crate::cli::ReportFormat::*;
    let Some(review) = app.review.clone() else {
        return;
    };
    let tx = tx.clone();
    let cfg = cfg.clone();
    app.busy = true;
    app.status = "Saving…".into();
    app.worker = Some(tokio::spawn(async move {
        let result = tokio::task::spawn_blocking(move || {
            let formats: &[_] = if all {
                &[Txt, Json, Markdown, Html]
            } else {
                &[Txt]
            };
            report::save_review(&review, formats, &cfg)
        })
        .await;
        let status = match result {
            Ok(Ok(paths)) => {
                let name = paths[0]
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let _ = tx.send(UiEvent::Saved(name.clone())).await;
                format!("Saved {} file(s) • {name}", paths.len())
            }
            _ => "Save incomplete • check the local output folder".into(),
        };
        let _ = tx.send(UiEvent::Done(status)).await;
    }));
}

fn handle_key(app: &mut App, key: KeyEvent, ev_tx: &Sender<UiEvent>, cfg: &Config, redact: bool) {
    // Sur certains terminaux (Windows), un appui produit aussi un événement de relâchement :
    // on ne traite que l'appui, sinon la touche du menu s'inscrit dans le champ de saisie.
    if key.kind != KeyEventKind::Press {
        return;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.quit = true;
        return;
    }
    if key.code == KeyCode::F(1)
        || (key.code == KeyCode::Char('?') && (!app.input_mode || app.help_open))
    {
        app.help_open = !app.help_open;
        return;
    }
    if app.help_open {
        if key.code == KeyCode::Esc {
            app.help_open = false;
        }
        return;
    }
    if app.tools_open {
        let action = match key.code {
            KeyCode::Char('1') => Action::Encode,
            KeyCode::Char('2') => Action::Decode,
            KeyCode::Char('3') => Action::Hash,
            KeyCode::Char('4') => Action::Exif,
            KeyCode::Char('5') => Action::Search,
            KeyCode::Char('6') => Action::Ipgen,
            KeyCode::Char('7') => Action::Dns,
            KeyCode::Char('8') => Action::Mailsec,
            KeyCode::Char('9') => Action::Webcheck,
            KeyCode::Char('s' | 'S') => Action::Strings,
            KeyCode::Char('x' | 'X') => {
                app.tools_open = false;
                app.plugins_open = true;
                return;
            }
            KeyCode::Char('p' | 'P') => Action::Ip,
            KeyCode::Char('u' | 'U') => Action::User,
            KeyCode::Char('d' | 'D') => {
                app.tools_open = false;
                app.discord_open = true;
                return;
            }
            KeyCode::Char('i' | 'I') => Action::Doctor,
            KeyCode::Esc => {
                app.tools_open = false;
                return;
            }
            _ => return,
        };
        app.tools_open = false;
        if action == Action::Doctor {
            start_action(app, action, String::new(), ev_tx, cfg, redact)
        } else {
            begin_input(app, action)
        }
        return;
    }
    if app.discord_open {
        let action = match key.code {
            KeyCode::Char('1') => Action::DiscordInvite,
            KeyCode::Char('2') => Action::DiscordWidget,
            KeyCode::Char('3') => Action::DiscordSnowflake,
            KeyCode::Char('4') => Action::DiscordEncode,
            KeyCode::Char('5') => Action::DiscordTemplate,
            KeyCode::Char('6') => Action::DiscordLink,
            KeyCode::Esc => {
                app.discord_open = false;
                return;
            }
            _ => return,
        };
        app.discord_open = false;
        begin_input(app, action);
        return;
    }
    if app.plugins_open {
        match key.code {
            KeyCode::Esc => app.plugins_open = false,
            KeyCode::Char(c) if c.is_ascii_digit() => {
                let idx = c.to_digit(10).map(|d| d as usize).unwrap_or(0);
                if idx >= 1 {
                    if let Some(p) = app.plugins.plugins.get(idx - 1) {
                        let file = p.file.trim_end_matches(".py").to_string();
                        let prompt = p.prompt.clone();
                        app.plugins_open = false;
                        app.pending_plugin = Some(file);
                        begin_input(app, Action::Plugin);
                        app.prompt = prompt;
                    }
                }
            }
            _ => {}
        }
        return;
    }
    if app.preview.is_some() {
        match key.code {
            KeyCode::Esc | KeyCode::Char('n' | 'N') => {
                let was_leak = app.pending == Some(Action::LeakFallback);
                app.preview = None;
                if was_leak {
                    app.pending = None;
                    app.input.clear();
                    app.status = "Cancelled, nothing was sent".into();
                }
            }
            KeyCode::Char('y' | 'Y')
                if crossterm::terminal::size().is_ok_and(|(w, h)| preview_fits(w, h)) =>
            {
                app.preview = None;
                let action = if app.pending == Some(Action::LeakFallback) {
                    Action::LeakFallback
                } else {
                    Action::Confirmed
                };
                app.pending = None;
                app.input_mode = false;
                let value = std::mem::take(&mut app.input);
                start_action(app, action, value, ev_tx, cfg, redact);
            }
            _ => {}
        }
        return;
    }
    if app.input_mode {
        match key.code {
            KeyCode::F(2) if app.pending == Some(Action::Auto) => {
                let input = review_address(&app.input);
                match auto::preflight(&input,cfg){
                    Ok(())=>app.preview=Some(format!("{}\n\n[Y] I own this address or have explicit consent. Send it.\n[N / Esc] Return without sending.",auto::disclosure(cfg))),
                    Err(status)=>app.prompt=status.label().into(),
                }
            }
            KeyCode::Esc => {
                app.input_mode = false;
                app.pending = None;
                app.input.clear();
                app.status = "Input cancelled".into();
            }
            KeyCode::Enter => {
                let value = if app.pending == Some(Action::Encode) {
                    std::mem::take(&mut app.input)
                } else {
                    app.input.trim().to_string()
                };
                let action = app.pending.take();
                app.input_mode = false;
                app.input.clear();
                match action {
                    // Ask before sending an email to the free XposedOrNot API.
                    Some(Action::Leak)
                        if value.contains('@')
                            && cfg
                                .api
                                .hibp_api_key
                                .as_deref()
                                .is_none_or(|k| k.trim().is_empty()) =>
                    {
                        app.input = value;
                        app.pending = Some(Action::LeakFallback);
                        app.preview = Some(
                            "HIBP key is not set.\n\nSend this email to the free public XposedOrNot API?\nThe address leaves this machine.\n\n[Y] Yes, send\n[N / Esc] No, cancel"
                                .into(),
                        );
                        app.status = "Waiting for confirmation".into();
                    }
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
        KeyCode::Esc if !app.busy && !app.output.is_empty() => {
            app.output.clear();
            app.review = None;
            app.status = "Ready".into();
            app.progress_msg = "Ready".into();
        }
        KeyCode::Char('7') if !app.busy => app.tools_open = true,
        KeyCode::Char(c @ ('s' | 'S' | 't' | 'T')) if !app.busy => {
            save_review(app, c.eq_ignore_ascii_case(&'s'), ev_tx, cfg)
        }
        KeyCode::Down => {
            app.scroll = app
                .scroll
                .saturating_add(1)
                .min(app.output.len().saturating_sub(1) as u16)
        }
        KeyCode::Up => app.scroll = app.scroll.saturating_sub(1),
        KeyCode::Home => app.scroll = 0,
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
    let (ev_tx, mut ev_rx) = mpsc::channel::<UiEvent>(256);
    let (key_tx, mut key_rx) = mpsc::channel::<KeyEvent>(32);

    // The dashboard has its own RGB palette, independent of CLI colour settings.
    crossterm::style::force_color_output(true);
    let mut terminal = ratatui::try_init()?;
    if let Err(e) = play_intro(&mut terminal) {
        let _ = ratatui::try_restore();
        return Err(e.into());
    }
    app.plugins = plugins::discover().await;
    std::thread::spawn(move || loop {
        if key_tx.is_closed() {
            break;
        }
        match event::poll(std::time::Duration::from_millis(100)) {
            Ok(false) => continue,
            Err(_) => break,
            Ok(true) => {}
        }
        match event::read() {
            Ok(Event::Key(k)) => {
                if key_tx.blocking_send(k).is_err() {
                    break;
                }
            }
            Ok(Event::Resize(_, _)) => {
                // Redessin automatique à la boucle suivante; on envoie une touche neutre.
                let _ = key_tx.try_send(KeyEvent::new(KeyCode::Null, KeyModifiers::NONE));
            }
            Ok(_) => {}
            Err(_) => break,
        }
    });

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
            Some(ev) = ev_rx.recv() => {
              apply_event(&mut app,ev);
              for _ in 0..31 { let Ok(ev)=ev_rx.try_recv() else{break;}; apply_event(&mut app,ev); }
            },
            key = key_rx.recv() => match key {
               Some(k)=>handle_key(&mut app,k,&ev_tx,&cfg,redact),
               None=>{result=Err(anyhow::anyhow!("terminal input unavailable")); break;}
            },
        }
    }
    ev_rx.close();
    key_rx.close();
    if let Some(task) = app.worker.take() {
        task.abort();
        let _ = task.await;
    }
    ratatui::try_restore()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intro_shows_cat_and_credit() {
        use ratatui::backend::TestBackend;
        for (width, height) in [(80, 24), (120, 30)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal
                .draw(|frame| draw_intro(frame, INTRO_FRAMES - 1))
                .unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(text.contains("/\\_/\\"), "cat missing on {width}x{height}");
            assert!(text.contains("KittenCode x eldex0"));
            assert!(text.contains("KITTEN MULTITOOLS"));
        }
        let early: String = intro_lines(0)
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        let full: String = intro_lines(INTRO_FRAMES - 1)
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!early.contains("KittenCode") && full.contains("KittenCode x eldex0"));
    }

    #[test]
    fn plugin_popup_lists_plugins_and_handles_missing_python() {
        let d = plugins::Discovery {
            folder: "plugins".into(),
            python: Some("python".into()),
            python_version: "Python 3.12.0".into(),
            plugins: vec![plugins::PluginInfo {
                file: "word_count.py".into(),
                name: "word_count".into(),
                description: "Count words".into(),
                prompt: "Text".into(),
            }],
            note: None,
        };
        let text = plugin_popup_text(&d);
        assert!(text.contains("[1] word_count") && text.contains("Esc returns"));
        let empty = plugins::Discovery {
            note: Some("Python not found.".into()),
            ..Default::default()
        };
        assert!(plugin_popup_text(&empty).contains("Python not found."));
    }

    #[test]
    fn transient_events_are_bounded_and_never_block() {
        let (tx, mut rx) = mpsc::channel(2);
        let rep = Reporter::channel(tx);
        for _ in 0..1000 {
            rep.progress(42, "working");
        }
        assert_eq!(rx.len(), 2);
        rx.close();
        rep.progress(99, "closed");
    }

    #[tokio::test]
    async fn completion_survives_backpressure_and_receiver_shutdown() {
        for close in [false, true] {
            let (tx, mut rx) = mpsc::channel(1);
            tx.try_send(UiEvent::Progress(0, String::new())).unwrap();
            let mut app = App::new();
            // Closed local proxy: the optional fallback request fails fast, no real network.
            let mut cfg = Config::default();
            cfg.net.proxy = Some("http://127.0.0.1:1".into());
            start_action(
                &mut app,
                Action::Leak,
                "test@example.invalid".into(),
                &tx,
                &cfg,
                false,
            );
            let task = app.worker.take().unwrap();
            tokio::task::yield_now().await;
            if close {
                rx.close();
            } else {
                let done = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    loop {
                        match rx.recv().await {
                            Some(event @ UiEvent::Done(_)) => break Some(event),
                            Some(_) => continue,
                            None => break None,
                        }
                    }
                })
                .await
                .unwrap()
                .expect("Done event expected");
                apply_event(&mut app, done);
                assert!(!app.busy);
            }
            tokio::time::timeout(std::time::Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn osint_input_accepts_several_values() {
        let parsed = parse_input_full(
            "name=\"Jean Dupont\"; user=jean, jd; email=a@b.tld, c@d.tld; dom=x.org y.net",
        );
        assert_eq!(parsed.primary.name.as_deref(), Some("Jean Dupont"));
        assert_eq!(parsed.primary.username.as_deref(), Some("jean"));
        assert_eq!(parsed.usernames, vec!["jd"]);
        assert_eq!(parsed.primary.email.as_deref(), Some("a@b.tld"));
        assert_eq!(parsed.emails, vec!["c@d.tld"]);
        assert_eq!(parsed.primary.domain.as_deref(), Some("x.org"));
        assert_eq!(parsed.domains, vec!["y.net"]);
        let auto = parse_input_full("jean jd a@b.tld x.org");
        assert_eq!(auto.primary.username.as_deref(), Some("jean"));
        assert_eq!(auto.usernames, vec!["jd"]);
        assert_eq!(auto.primary.email.as_deref(), Some("a@b.tld"));
        assert_eq!(auto.primary.domain.as_deref(), Some("x.org"));
        assert!(!parsed.is_empty());
        assert!(parse_input_full("  ").is_empty());
    }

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
    fn help_preserves_input_and_does_not_trigger_actions() {
        let mut app = App::new();
        let (tx, _) = mpsc::channel(1);
        let cfg = Config::default();
        let press = |app: &mut App, code| {
            handle_key(
                app,
                KeyEvent::new(code, KeyModifiers::NONE),
                &tx,
                &cfg,
                false,
            );
        };
        press(&mut app, KeyCode::Char('?'));
        assert!(app.help_open);
        press(&mut app, KeyCode::Char('4'));
        assert!(!app.input_mode);
        press(&mut app, KeyCode::Esc);
        assert!(!app.help_open && !app.quit);
        press(&mut app, KeyCode::Char('4'));
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.input, "?");
        press(&mut app, KeyCode::F(1));
        press(&mut app, KeyCode::Enter);
        assert!(app.help_open && !app.busy);
        press(&mut app, KeyCode::F(1));
        assert!(app.input_mode && !app.help_open);
        assert_eq!(app.input, "?");
        assert!(app.pending == Some(Action::Auto));
    }

    #[test]
    fn leak_fallback_asks_for_confirmation() {
        let cfg = Config::default();
        let (tx, _rx) = mpsc::channel(16);
        let mut app = App::new();
        let press = |app: &mut App, code| {
            handle_key(
                app,
                KeyEvent::new(code, KeyModifiers::NONE),
                &tx,
                &cfg,
                false,
            )
        };
        press(&mut app, KeyCode::Char('6'));
        app.input = "sample@example.invalid".into();
        press(&mut app, KeyCode::Enter);
        assert!(!app.busy);
        let preview = app.preview.as_deref().unwrap_or_default();
        assert!(preview.contains("XposedOrNot"));
        press(&mut app, KeyCode::Char('n'));
        assert!(app.preview.is_none());
        assert!(!app.busy);
        assert!(app.pending.is_none());
    }

    #[tokio::test]
    async fn review_consent_can_be_cancelled_and_local_save_is_explicit() {
        let mut app = App::new();
        let mut cfg = Config::default();
        let dir = std::env::temp_dir().join(format!(
            "kittn-ui-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        cfg.tools.reports_dir = dir.display().to_string();
        cfg.api.hibp_api_key = Some("dummy-key".into());
        let (tx, mut rx) = mpsc::channel(16);
        let press = |app: &mut App, code| {
            handle_key(
                app,
                KeyEvent::new(code, KeyModifiers::NONE),
                &tx,
                &cfg,
                false,
            )
        };
        press(&mut app, KeyCode::Char('4'));
        app.input = "sample@example.invalid".into();
        press(&mut app, KeyCode::F(2));
        let preview = app.preview.as_ref().unwrap();
        assert!(preview.contains("haveibeenpwned.com") && !preview.contains("dummy-key"));
        press(&mut app, KeyCode::Enter);
        assert!(app.preview.is_some() && !app.busy);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);
        while app.busy {
            apply_event(&mut app, rx.recv().await.unwrap());
        }
        assert_eq!(app.target, "***");
        assert!(app.output.join(" ").contains("Local only"));
        assert!(!dir.exists());
        press(&mut app, KeyCode::Char('t'));
        while app.busy {
            apply_event(&mut app, rx.recv().await.unwrap());
        }
        assert!(app.last_report.ends_with(".txt"));
        let path = dir.join(app.last_report);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.contains("Scope  •")
                && !saved.contains("sample@")
                && !saved.contains("dummy-key")
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn help_renders_in_violet_on_compact_and_full_screens() {
        use ratatui::backend::TestBackend;
        for (width, height) in [(80, 24), (120, 30), (160, 46)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            let mut app = App::new();
            let render = |terminal: &mut Terminal<TestBackend>, app: &App| {
                terminal.draw(|frame| draw(frame, app)).unwrap();
                let cells = terminal.backend().buffer().content();
                assert!(cells.iter().any(|cell| cell.fg == VIOLET));
                cells.iter().map(|cell| cell.symbol()).collect::<String>()
            };
            let dashboard = render(&mut terminal, &app);
            assert!(dashboard.contains("Keyboard guide"));
            assert!(dashboard.contains("[q] Quit"));
            app.help_open = true;
            let guide = render(&mut terminal, &app);
            for label in ["Navigation", "Editing", "Privacy", "Esc to close"] {
                assert!(guide.contains(label), "{label} missing on {width}x{height}");
            }
            app.help_open = false;
            assert_eq!(dashboard, render(&mut terminal, &app));
        }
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
            UiEvent::Log(
                LogLevel::Ok,
                "JSON report: reports/kittn-auto-1-2.json".into(),
            ),
        );
        assert_eq!(app.last_report, "reports/kittn-auto-1-2.json");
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
        assert!(joined.contains("Report : kittn-auto-1-2.json"));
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
