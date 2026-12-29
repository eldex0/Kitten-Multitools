//! Python plugins. Each plugin is a local script in `plugins/` run as a child
//! process with JSON over stdout. No shell, no network added by the host.
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const MAX_PLUGIN_INPUT: usize = 8 * 1024;
const MAX_PLUGIN_LINES: usize = 500;
const MAX_PLUGIN_LINE_CHARS: usize = 500;
const DISCOVER_TIMEOUT_SECS: u64 = 5;
const RUN_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInfo {
    pub file: String,
    pub name: String,
    pub description: String,
    pub prompt: String,
}

#[derive(Debug, Clone, Default)]
pub struct Discovery {
    pub folder: String,
    pub python: Option<String>,
    pub python_version: String,
    pub plugins: Vec<PluginInfo>,
    pub note: Option<String>,
}

pub fn plugins_dir() -> PathBuf {
    std::env::var_os("KITTN_PLUGINS_DIR")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("plugins"))
}

/// Bundled plugins shipped inside the binary.
const BUNDLED: &[(&str, &str)] = &[
    ("word_count.py", include_str!("../../plugins/word_count.py")),
    ("url_info.py", include_str!("../../plugins/url_info.py")),
    (
        "json_pretty.py",
        include_str!("../../plugins/json_pretty.py"),
    ),
    ("hash_text.py", include_str!("../../plugins/hash_text.py")),
    ("timestamp.py", include_str!("../../plugins/timestamp.py")),
    ("cidr_info.py", include_str!("../../plugins/cidr_info.py")),
    (
        "password_strength.py",
        include_str!("../../plugins/password_strength.py"),
    ),
    ("jwt_decode.py", include_str!("../../plugins/jwt_decode.py")),
];

fn has_python_plugin(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .any(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("py"))
        })
        .unwrap_or(false)
}

/// Write the bundled plugins into `dir` only when it has no Python plugin yet.
/// Existing files are never overwritten. Returns the number of files written.
fn install_defaults_in(dir: &Path) -> usize {
    if has_python_plugin(dir) {
        return 0;
    }
    if std::fs::create_dir_all(dir).is_err() {
        return 0;
    }
    let mut written = 0;
    for (name, body) in BUNDLED {
        let path = dir.join(name);
        if !path.exists() && std::fs::write(&path, body).is_ok() {
            written += 1;
        }
    }
    written
}

/// Preinstall bundled plugins in the configured plugins folder when it is empty or missing.
pub fn install_defaults_if_empty() -> usize {
    install_defaults_in(&plugins_dir())
}

fn python_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(p) = std::env::var("KITTN_PYTHON") {
        let p = p.trim().to_string();
        if !p.is_empty() {
            out.push(p);
        }
    }
    out.push("python".into());
    out.push("python3".into());
    out
}

/// Find a working Python 3 interpreter: (command, version line).
pub async fn find_python() -> Option<(String, String)> {
    for candidate in python_candidates() {
        let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(3),
            Command::new(&candidate).arg("--version").output(),
        )
        .await
        else {
            continue;
        };
        if out.status.success() {
            let raw = if out.stdout.is_empty() {
                &out.stderr
            } else {
                &out.stdout
            };
            let version: String = String::from_utf8_lossy(raw)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .chars()
                .take(80)
                .collect();
            return Some((candidate, version));
        }
    }
    None
}

fn clean(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(max)
        .collect()
}

/// One output line: keeps leading spaces (JSON indent), removes control chars.
fn clean_line(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim_end()
        .chars()
        .take(max)
        .collect()
}

/// Parse a plugin manifest, with safe defaults when a script does not describe itself.
pub fn parse_manifest(file: &str, text: &str) -> PluginInfo {
    let stem = Path::new(file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file)
        .to_string();
    let mut info = PluginInfo {
        file: file.to_string(),
        name: stem,
        description: "Python plugin".into(),
        prompt: "Input value".into(),
    };
    if let Ok(v) = serde_json::from_str::<Value>(json_slice(text)) {
        if let Some(name) = v.get("name").and_then(Value::as_str) {
            let name = clean(name, 40);
            if !name.is_empty() {
                info.name = name;
            }
        }
        if let Some(desc) = v.get("description").and_then(Value::as_str) {
            let desc = clean(desc, 120);
            if !desc.is_empty() {
                info.description = desc;
            }
        }
        if let Some(prompt) = v.get("prompt").and_then(Value::as_str) {
            let prompt = clean(prompt, 120);
            if !prompt.is_empty() {
                info.prompt = prompt;
            }
        }
    }
    info
}

/// Parse plugin output JSON: {"lines": [...]} with optional {"error": "..."}.
/// Extract the JSON object from plugin output, ignoring stray warning lines.
fn json_slice(text: &str) -> &str {
    let t = text.trim();
    match (t.find('{'), t.rfind('}')) {
        (Some(a), Some(b)) if b > a => &t[a..=b],
        _ => t,
    }
}

pub fn parse_output(text: &str) -> Result<Vec<String>> {
    let value: Value = serde_json::from_str(json_slice(text))
        .map_err(|_| anyhow!("plugin returned invalid JSON"))?;
    if let Some(err) = value.get("error").and_then(Value::as_str) {
        if !err.trim().is_empty() {
            bail!("plugin error: {}", clean(err, 300));
        }
    }
    let lines = value
        .get("lines")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .take(MAX_PLUGIN_LINES)
                .map(|line| clean_line(line, MAX_PLUGIN_LINE_CHARS))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(lines)
}

pub fn valid_plugin_name(name: &str) -> bool {
    let n = name.trim().trim_end_matches(".py");
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

async fn run_python(
    python: &str,
    script: &Path,
    arg: &str,
    stdin_data: Option<&str>,
    timeout_secs: u64,
) -> Result<(bool, String, String)> {
    let mut child = Command::new(python)
        .arg(script)
        .arg(arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| anyhow!("cannot start Python ({python})"))?;
    if let Some(data) = stdin_data {
        if let Some(mut sin) = child.stdin.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                let _ = sin.write_all(data.as_bytes()).await;
                let _ = sin.shutdown().await;
            })
            .await;
        }
    } else {
        drop(child.stdin.take());
    }
    let wait = async {
        let out = child.wait_with_output().await?;
        Ok::<_, std::io::Error>(out)
    };
    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), wait)
        .await
        .map_err(|_| anyhow!("plugin timed out after {timeout_secs}s"))?
        .map_err(|_| anyhow!("plugin process failed"))?;
    let stdout: String = String::from_utf8_lossy(&out.stdout)
        .chars()
        .take(200_000)
        .collect();
    let stderr: String = String::from_utf8_lossy(&out.stderr)
        .chars()
        .take(2_000)
        .collect();
    Ok((out.status.success(), stdout, stderr))
}

/// List plugins in the plugins folder. Requires Python for the describe step.
pub async fn discover() -> Discovery {
    let dir = plugins_dir();
    let installed = install_defaults_if_empty();
    let folder = dir.display().to_string();
    let Some((python, version)) = find_python().await else {
        return Discovery {
            folder,
            python: None,
            python_version: String::new(),
            plugins: Vec::new(),
            note: Some("Python not found. Install Python 3 or set KITTN_PYTHON.".into()),
        };
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("py"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let mut plugins = Vec::new();
    let mut notes = Vec::new();
    if installed > 0 {
        notes.push(format!(
            "Installed {installed} bundled plugin(s) in {folder}."
        ));
    }
    for path in files {
        let Some(file) = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if !valid_plugin_name(&file) {
            notes.push(format!("skipped unsafe file name: {}", clean(&file, 60)));
            continue;
        }
        let manifest =
            match run_python(&python, &path, "describe", None, DISCOVER_TIMEOUT_SECS).await {
                Ok((true, stdout, _)) => parse_manifest(&file, &stdout),
                _ => parse_manifest(&file, ""),
            };
        plugins.push(manifest);
    }
    if plugins.is_empty() {
        notes.push(format!(
            "No .py plugins found in {folder}. Add Python scripts with describe/run modes."
        ));
    } else {
        notes.push("Only run plugins you trust: they run local code.".into());
    }
    Discovery {
        folder,
        python: Some(python),
        python_version: version,
        plugins,
        note: Some(notes.join(" ")),
    }
}

pub fn discovery_lines(d: &Discovery) -> Vec<String> {
    let mut out = vec!["PYTHON PLUGINS".to_string()];
    out.push(format!("Folder : {}", d.folder));
    match (&d.python, &d.python_version) {
        (Some(p), v) if !v.is_empty() => out.push(format!("Python : {p} ({v})")),
        (Some(p), _) => out.push(format!("Python : {p}")),
        (None, _) => out.push("Python : not found".into()),
    }
    out.push(format!("Plugins ({})", d.plugins.len()));
    for p in &d.plugins {
        out.push(format!("  {:<16} {}", p.name, p.description));
        out.push(format!("    file: {}   prompt: {}", p.file, p.prompt));
    }
    if let Some(note) = &d.note {
        out.push(format!("  {note}"));
    }
    out
}

/// Run one plugin by file stem (e.g. "word_count") with a text input on stdin.
pub async fn run(plugin: &str, input: &str) -> Result<Vec<String>> {
    ensure!(valid_plugin_name(plugin), "invalid plugin name");
    ensure!(
        input.len() <= MAX_PLUGIN_INPUT,
        "plugin input too long (max 8 KiB)"
    );
    let name = plugin.trim().trim_end_matches(".py");
    let dir = plugins_dir();
    let _ = install_defaults_if_empty();
    let path = dir.join(format!("{name}.py"));
    ensure!(
        path.is_file(),
        "plugin not found: {name} (look in {})",
        dir.display()
    );
    if let (Ok(cd), Ok(cp)) = (std::fs::canonicalize(&dir), std::fs::canonicalize(&path)) {
        ensure!(cp.starts_with(&cd), "invalid plugin path");
    }
    let Some((python, _)) = find_python().await else {
        bail!("Python not found. Install Python 3 or set KITTN_PYTHON.");
    };
    let (ok, stdout, stderr) =
        run_python(&python, &path, "run", Some(input), RUN_TIMEOUT_SECS).await?;
    if !ok {
        // A plugin may still return structured JSON on a warning or error exit.
        if let Ok(lines) = parse_output(&stdout) {
            return Ok(lines);
        }
        if let Ok(v) = serde_json::from_str::<Value>(json_slice(&stdout)) {
            if let Some(e) = v.get("error").and_then(Value::as_str) {
                if !e.trim().is_empty() {
                    bail!("plugin error: {}", clean(e, 300));
                }
            }
        }
        let detail = clean(&stderr, 300);
        if detail.is_empty() {
            bail!("plugin failed (exit code not 0)");
        }
        bail!("plugin failed: {detail}");
    }
    parse_output(&stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_uses_defaults_and_sanitizes() {
        let info = parse_manifest("word_count.py", "");
        assert_eq!(info.file, "word_count.py");
        assert_eq!(info.name, "word_count");
        assert_eq!(info.description, "Python plugin");
        assert_eq!(info.prompt, "Input value");
        let info = parse_manifest(
            "demo.py",
            r#"{"name":"demo","description":"Line1\nLine2","prompt":"Enter text"}"#,
        );
        assert_eq!(info.name, "demo");
        assert_eq!(info.description, "Line1 Line2");
        assert_eq!(info.prompt, "Enter text");
        let info = parse_manifest("x.py", "not json");
        assert_eq!(info.name, "x");
    }

    #[test]
    fn output_parser_reads_lines_and_errors() {
        let lines = parse_output(r#"{"lines":["one","two"]}"#).unwrap();
        assert_eq!(lines, vec!["one", "two"]);
        assert!(parse_output(r#"{"error":"bad input"}"#)
            .unwrap_err()
            .to_string()
            .contains("bad input"));
        assert!(parse_output("plain text").is_err());
        let many = format!(
            "{{\"lines\":[{}]}}",
            (0..600).map(|_| "\"x\"").collect::<Vec<_>>().join(",")
        );
        assert_eq!(parse_output(&many).unwrap().len(), MAX_PLUGIN_LINES);
    }

    #[test]
    fn bundled_plugins_install_only_in_empty_folder() {
        assert!(BUNDLED.len() >= 8);
        let base = std::env::temp_dir().join(format!(
            "kittn-plugins-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let empty = base.join("empty");
        assert_eq!(install_defaults_in(&empty), BUNDLED.len());
        for (name, _) in BUNDLED {
            assert!(empty.join(name).is_file(), "missing {name}");
        }
        assert_eq!(install_defaults_in(&empty), 0);
        let custom = base.join("custom");
        std::fs::create_dir_all(&custom).unwrap();
        std::fs::write(custom.join("mine.py"), "print('mine')").unwrap();
        assert_eq!(install_defaults_in(&custom), 0);
        assert!(!custom.join("word_count.py").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn plugin_names_reject_traversal() {
        assert!(valid_plugin_name("word_count"));
        assert!(valid_plugin_name("my-tool.py"));
        assert!(!valid_plugin_name("../secret"));
        assert!(!valid_plugin_name("a/b"));
        assert!(!valid_plugin_name("bad name"));
        assert!(!valid_plugin_name(""));
    }
}
