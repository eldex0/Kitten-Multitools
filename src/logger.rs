use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

static LOG_DIR: OnceLock<String> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(!cfg!(test));

/// Initialise le dossier de journalisation (par défaut: logs/).
pub fn init(dir: &str) {
    let _ = LOG_DIR.set(dir.to_string());
    if ENABLED.load(Ordering::Relaxed) {
        let _ = std::fs::create_dir_all(dir);
    }
}

/// Désactive l'écriture des journaux (option --no-log).
pub fn disable() {
    ENABLED.store(false, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

fn dir() -> &'static str {
    LOG_DIR.get().map(|s| s.as_str()).unwrap_or("logs")
}

/// Ajoute une ligne horodatée dans logs/kittn-YYYY-MM-DD.log.
pub fn audit(level: &'static str) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let dir = dir();
    let _ = std::fs::create_dir_all(dir);
    let path = format!(
        "{}/kittn-{}.log",
        dir,
        jiff::Zoned::now().strftime("%Y-%m-%d")
    );
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        // Les journaux peuvent contenir des données personnelles : accès propriétaire.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let _ = writeln!(
            f,
            "{} [{}]",
            jiff::Zoned::now().strftime("%Y-%m-%d %H:%M:%S"),
            level
        );
    }
}

pub fn log_dir() -> &'static str {
    dir()
}
