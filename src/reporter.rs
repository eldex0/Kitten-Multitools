use crate::logger;
use crate::redact;
use tokio::sync::mpsc::Sender;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
    Err,
}

/// Événements envoyés à la TUI.
#[derive(Debug)]
pub enum UiEvent {
    Log(LogLevel, String),
    Progress(u8, String),
    Review(Box<crate::modules::auto::AutoReport>),
    Output(Vec<String>),
    Saved(String),
    Done(String),
}

/// Affiche les messages en CLI ou les envoie à la TUI.
#[derive(Clone)]
pub struct Reporter {
    tx: Option<Sender<UiEvent>>,
    quiet: bool,
}

impl Reporter {
    pub fn cli(quiet: bool) -> Self {
        Self { tx: None, quiet }
    }

    pub fn channel(tx: Sender<UiEvent>) -> Self {
        Self {
            tx: Some(tx),
            quiet: true,
        }
    }

    fn emit(&self, lvl: LogLevel, msg: String) {
        if redact::enabled() {
            return;
        }
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(UiEvent::Log(lvl, msg.chars().take(1024).collect()));
            return;
        }
        let tag = match lvl {
            LogLevel::Info => "[*]",
            LogLevel::Ok => "[+]",
            LogLevel::Warn => "[!]",
            LogLevel::Err => "[-]",
        };
        if !self.quiet || matches!(lvl, LogLevel::Warn | LogLevel::Err) {
            eprintln!("{tag} {msg}");
        }
    }

    // Tous les messages passent par `redact::scrub_text` : quand `--redact` est actif,
    // les données personnelles sont masquées dans la console, la TUI et les journaux.
    pub fn info(&self, m: impl Into<String>) {
        let m = redact::scrub_text(&m.into());
        logger::audit("INFO");
        self.emit(LogLevel::Info, m);
    }

    pub fn ok(&self, m: impl Into<String>) {
        let m = redact::scrub_text(&m.into());
        logger::audit("OK");
        self.emit(LogLevel::Ok, m);
    }

    pub fn warn(&self, m: impl Into<String>) {
        let m = redact::scrub_text(&m.into());
        logger::audit("WARN");
        self.emit(LogLevel::Warn, m);
    }

    pub fn err(&self, m: impl Into<String>) {
        let m = redact::scrub_text(&m.into());
        logger::audit("ERROR");
        self.emit(LogLevel::Err, m);
    }

    pub fn progress(&self, pct: u8, msg: impl Into<String>) {
        let msg = if redact::enabled() {
            "working".into()
        } else {
            msg.into().chars().take(256).collect()
        };
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(UiEvent::Progress(pct.min(100), msg));
        } else if !self.quiet {
            eprintln!("[~] {:>3}% {}", pct.min(100), msg);
        }
    }
}
