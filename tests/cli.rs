use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eldx"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eldx-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = bin().args(args).output().expect("run eldx");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn help_is_english_and_lists_commands() {
    let (code, stdout, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("OSINT search by name"));
    assert!(stdout.contains("Real-time TUI"));
    assert!(!stdout.contains("Recherche"));
}

#[test]
fn version_shows_release_and_modules() {
    let (code, stdout, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(stdout.contains("Kitten Multitools"));
    assert!(stdout.contains("Modules:"));
    assert!(stdout.contains("Report schema: 3"));
    let (code, short, _) = run(&["-V"]);
    assert_eq!(code, 0);
    assert!(short.contains("eldx"));
    assert!(short.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn unknown_command_fails_without_panic() {
    let (code, _, stderr) = run(&["does-not-exist"]);
    assert_ne!(code, 0);
    assert!(!stderr.contains("panicked"));
    assert!(!stderr.is_empty());
}

#[test]
fn osint_without_input_fails_cleanly() {
    let (code, _, stderr) = run(&["--no-banner", "osint"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Provide at least one option"));
    assert!(!stderr.contains("panicked"));
}

#[test]
fn scan_without_target_fails_cleanly() {
    let (code, _, stderr) = run(&["--no-banner", "scan"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Provide a target"));
    assert!(!stderr.contains("panicked"));
}

#[test]
fn hosts_rejects_udp_and_extra_options() {
    let (code, _, stderr) = run(&[
        "--no-banner",
        "scan",
        "--hosts",
        "192.168.1.0/30",
        "--protocol",
        "udp",
    ]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--hosts does TCP discovery only"));
    let (code, _, stderr) = run(&[
        "--no-banner",
        "scan",
        "--hosts",
        "192.168.1.0/30",
        "--subdomains",
    ]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--hosts does TCP discovery only"));
    let (code, _, stderr) = run(&["--no-banner", "scan", "--hosts", "not-a-cidr"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("CIDR") || stderr.contains("IPv4"));
    assert!(!stderr.contains("panicked"));
}

#[test]
fn report_errors_are_clear() {
    let dir = temp_dir("report");
    let missing = dir.join("missing.json");
    let (code, _, stderr) = run(&["--no-banner", "report", missing.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Cannot read:"));
    assert!(!stderr.contains("panicked"));

    let invalid = dir.join("invalid.json");
    std::fs::write(&invalid, "{not json").unwrap();
    let (code, _, stderr) = run(&["--no-banner", "report", invalid.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Unreadable JSON"));
    assert!(!stderr.contains("panicked"));

    let no_schema = dir.join("no-schema.json");
    std::fs::write(&no_schema, "{}").unwrap();
    let (code, _, stderr) = run(&["--no-banner", "report", no_schema.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Report without a schema version"));
    assert!(!stderr.contains("panicked"));

    let future = dir.join("future.json");
    std::fs::write(&future, r#"{"schema_version": 999, "recons": []}"#).unwrap();
    let (code, _, stderr) = run(&["--no-banner", "report", future.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Report newer than this tool"));
    assert!(!stderr.contains("panicked"));

    let unknown = dir.join("unknown.json");
    std::fs::write(&unknown, r#"{"schema_version": 3, "other": 1}"#).unwrap();
    let (code, _, stderr) = run(&["--no-banner", "report", unknown.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Unrecognized report"));
    assert!(!stderr.contains("panicked"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_reads_hosts_and_scan_reports() {
    let dir = temp_dir("export");
    let hosts = dir.join("hosts.json");
    std::fs::write(
        &hosts,
        r#"{"schema_version":3,"cidr":"192.168.1.0/30","hosts":[{"ip":"192.168.1.2","open_ports":[{"ip":"192.168.1.2","port":22,"protocol":"tcp","service":"ssh","banner":null}]}]}"#,
    )
    .unwrap();
    let (code, stdout, _) = run(&[
        "--no-banner",
        "report",
        hosts.to_str().unwrap(),
        "--format",
        "markdown",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("Host Discovery"));
    assert!(stdout.contains("| 192.168.1.2 | 22/tcp ssh |"));

    let out_file = dir.join("hosts.html");
    let (code, _, _) = run(&[
        "--no-banner",
        "report",
        hosts.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_file.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let html = std::fs::read_to_string(&out_file).unwrap();
    assert!(html.contains("lang=\"en\""));
    assert!(html.contains("22/tcp ssh"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phishing_generate_writes_english_page_and_rejects_unknown_template() {
    let dir = temp_dir("phishing");
    let (code, _, stderr) = run(&[
        "--no-banner",
        "--no-log",
        "--quiet",
        "phishing",
        "generate",
        "--template",
        "nope",
        "--output-dir",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Unknown template"));
    assert!(!stderr.contains("panicked"));

    let (code, _, stderr) = run(&[
        "--no-banner",
        "--no-log",
        "--quiet",
        "phishing",
        "generate",
        "--template",
        "login",
        "--output-dir",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let html = std::fs::read_to_string(dir.join("index.html")).unwrap();
    assert!(html.contains("Internal portal login"));
    assert!(html.contains("lang=\"en\""));
    assert!(!html.contains("Connexion"));
    let meta = std::fs::read_to_string(dir.join("campaign.json")).unwrap();
    assert!(meta.contains("\"purpose\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn leak_requires_one_option_and_clean_errors() {
    let (code, _, stderr) = run(&["--no-banner", "leak"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Provide one option"));
    assert!(!stderr.contains("panicked"));

    let (code, _, stderr) = run(&[
        "--no-banner",
        "leak",
        "--email",
        "a@b.tld",
        "--domain",
        "example.com",
    ]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Provide only one option"));
    assert!(!stderr.contains("panicked"));

    let (code, _, stderr) = run(&["--no-banner", "leak", "--domain", "not a domain"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Invalid domain"));
    assert!(!stderr.contains("panicked"));

    let out = bin()
        .args(["--no-banner", "--no-log", "leak", "--password-stdin"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run eldx");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Empty password on stdin"));
    assert!(!stderr.contains("panicked"));
}

#[test]
fn config_path_shows_locations() {
    let (code, stdout, _) = run(&["--no-banner", "--no-log", "config", "path"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("config  :"));
    assert!(stdout.contains("logs    :"));
    assert!(stdout.contains("reports :"));
}
