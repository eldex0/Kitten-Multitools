use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    let dir = std::env::temp_dir().join(format!("kittn-it-{}-sandbox", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(".env"), "").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_kittn"));
    command
        .env_clear()
        .env("HOME", &dir)
        .env("USERPROFILE", &dir)
        .current_dir(&dir);
    #[cfg(windows)]
    command.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
    command
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kittn-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = bin().args(args).output().expect("run kittn");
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
    assert!(short.contains("kittn"));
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
    assert!(stdout.contains("| *** | 22/tcp ssh |"));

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
        .expect("run kittn");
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

fn isolated(dir: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    std::fs::write(dir.join(".env"), "").unwrap();
    let out = bin()
        .current_dir(dir)
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn leak_save_and_export_all_formats_without_credentials() {
    let dir = temp_dir("leak-save");
    let (code, out, err) = isolated(
        &dir,
        &[
            "leak",
            "--email",
            "fakeperson@example.invalid",
            "--output",
            "json",
            "--save",
            "--no-log",
            "--redact",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["schema_version"], 3);
    assert!(v["stamped"].is_boolean());
    assert_eq!(v["query"], "***");
    assert!(!format!("{out}{err}").contains("fakeperson"));
    let path = std::fs::read_dir(dir.join("reports"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&path).unwrap())
            .unwrap(),
        v
    );
    for fmt in ["html", "markdown", "json"] {
        let (code, text, err) = isolated(
            &dir,
            &[
                "report",
                path.to_str().unwrap(),
                "--format",
                fmt,
                "--no-log",
            ],
        );
        assert_eq!(code, 0, "{err}");
        if fmt == "json" {
            assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), v);
        } else {
            assert!(text.contains("Leak Report"));
        }
        assert!(!format!("{text}{err}").contains("fakeperson"));
    }
    assert!(!dir.join("logs").exists());
}

#[test]
fn legacy_standalone_reports_are_recognized_and_redacted() {
    let dir = temp_dir("legacy");
    let whois = serde_json::json!({"query":"private.invalid","kind":"domain","server":"fake.test","fields":{"domain":"private.invalid","status":["fixturephone"],"name_servers":["private.invalid"],"registrant":"fixtureperson","org":"fixtureorg","abuse":"fixturecontact","country":"fixturecountry"},"raw":"fixture-raw"});
    let leak = serde_json::json!({"query":"fixtureperson@example.invalid","kind":"email","source":"mock","checked_at":"2026","stamped":false,"breaches":[],"password":null,"notes":["fixture-free-text"]});
    for v in [whois, leak] {
        std::fs::write(dir.join("test.json"), v.to_string()).unwrap();
        for fmt in ["html", "markdown", "json"] {
            let (code, text, err) = isolated(
                &dir,
                &[
                    "--redact",
                    "report",
                    "test.json",
                    "--format",
                    fmt,
                    "--no-log",
                ],
            );
            assert_eq!(code, 0, "{err}");
            for s in ["fixture", "private.invalid", "fake.test"] {
                assert!(!format!("{text}{err}").contains(s));
            }
            if fmt == "json" {
                let exported: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(exported["schema_version"], 3);
                assert!(exported.get("raw").is_none());
            }
        }
    }
}

#[test]
fn legacy_scan_excludes_headers_and_banners_even_without_redact() {
    let dir = temp_dir("scan-privacy");
    let data = serde_json::json!({"schema_version":3,"recon":{"target":"localhost","ips":[],"open_ports":[{"port":80,"ip":"127.0.0.1","service":"http","banner":"fixture-banner"}],"subdomains":[],"http":{
 "url":"https://localhost/?key=fixture","final_url":"https://user:fixture@localhost/path?token=fixture","status":200,"downgraded":false,"title":"fixture-title","server":"fixture-server","powered_by":"fixture-version","technologies":["X-Powered-By: fixture"],"headers":[["Set-Cookie","fixture-cookie"],["Authorization","fixture-auth"],["X-Foo","fixture-header"]],"missing_headers":[]},
 "certs":[],"notes":[]},"findings":[]});
    std::fs::write(dir.join("scan.json"), data.to_string()).unwrap();
    for fmt in ["json", "markdown", "html"] {
        let (code, out, err) =
            isolated(&dir, &["report", "scan.json", "--format", fmt, "--no-log"]);
        assert_eq!(code, 0, "{err}");
        assert!(!out.contains("fixture"));
        assert!(out.contains("do not prove a vulnerability or compromise"));
    }
}

#[test]
fn auto_is_local_by_default_and_rejects_derived_scope() {
    let dir = temp_dir("local-auto");
    let (code, out, err) = isolated(
        &dir,
        &[
            "auto",
            "--email",
            "fixture@private.invalid",
            "--domain",
            "www.demo.invalid",
            "--ip",
            "127.0.0.1",
            "--output",
            "json",
            "--no-save",
            "--no-log",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["recons"], serde_json::json!([]));
    assert_eq!(v["profile"]["domains"], serde_json::json!([]));
    assert_eq!(v["review"]["checks"]["Domain"], true);
    assert_eq!(v["review"]["status"], "local_only");
    assert_eq!(v["emails"], serde_json::json!([]));
    assert!(
        !out.contains("private.invalid")
            && !out.contains("demo.invalid")
            && !out.contains("127.0.0.1")
    );
    assert!(v["osint"]["ip_info"].is_null());
    assert_eq!(v["osint"]["username_hits"], serde_json::json!([]));
    assert_eq!(v["findings"], serde_json::json!([]));
    for pair in [
        ["--domain", "private.invalid"],
        ["--email", "fixture@private.invalid"],
        ["--ip", "localhost"],
    ] {
        let (code, _, _) = isolated(
            &dir,
            &[
                "auto",
                "--only",
                "recon",
                pair[0],
                pair[1],
                "--no-log",
                "--no-save",
            ],
        );
        assert_eq!(code, 1);
    }
}

#[test]
fn errors_configuration_and_logs_never_echo_sensitive_arguments() {
    let dir = temp_dir("fatal");
    std::fs::write(dir.join("kittn.toml"), "invalid = fixtureSecret").unwrap();
    for args in [
        vec!["--redact", "whois", "fixtureSecret", "--raw", "--no-log"],
        vec!["--redact", "report", "fixtureSecret.json", "--no-log"],
        vec!["--redact", "--fixtureSecret", "--no-log"],
        vec![
            "--redact",
            "--cookie",
            "fixtureSecret",
            "leak",
            "--email",
            "x@test.invalid",
            "--proxy",
            "http://user:fixtureSecret@localhost",
            "--no-log",
        ],
    ] {
        let (code, out, err) = isolated(&dir, &args);
        assert_ne!(code, 0);
        assert!(!format!("{out}{err}").contains("fixtureSecret"));
    }
    assert!(!dir.join("logs").exists());
    for args in [
        vec![
            "leak",
            "--email",
            "fixtureSecret@example.invalid",
            "--output",
            "json",
        ],
        vec!["--redact", "report", "fixtureSecret.json"],
    ] {
        isolated(&dir, &args);
    }
    let path = std::fs::read_dir(dir.join("logs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let log = std::fs::read_to_string(path).unwrap();
    assert!(log.contains("[FATAL]"));
    assert!(!log.contains("fixtureSecret"));
}

#[test]
fn local_standalone_exports_roundtrip() {
    let dir = temp_dir("standalone");
    for args in [
        vec!["osint", "--name", "Fixture Person", "--no-dorks"],
        vec!["email", "invalid-address"],
    ] {
        let mut args = args;
        args.extend(["--output", "json", "--redact", "--no-log"]);
        let (code, out, err) = isolated(&dir, &args);
        assert_eq!(code, 0, "{err}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema_version"], 3);
        std::fs::write(dir.join("test.json"), &out).unwrap();
        let (code, text, err) = isolated(
            &dir,
            &["report", "test.json", "--format", "json", "--no-log"],
        );
        assert_eq!(code, 0, "{err}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), v);
    }
}

#[test]
fn bare_command_without_a_console_prints_help_and_exits() {
    let dir = temp_dir("bare");
    let (code, out, err) = isolated(&dir, &[]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Usage: kittn") && out.contains("dashboard"));
    assert!(!out.contains("eldx") && !out.contains('\x1b'));
    assert!(!dir.join("logs").exists() && !dir.join("reports").exists());
}

#[test]
fn auto_exports_only_on_request_and_roundtrips_masked_utf8() {
    let dir = temp_dir("review");
    let private = [
        "demo@example.invalid",
        "sampleUser",
        "fake.invalid",
        "+12345678901",
        "127.0.0.1",
    ];
    let mut args = vec![
        "auto",
        "--email",
        private[0],
        "--username",
        private[1],
        "--domain",
        private[2],
        "--phone",
        private[3],
        "--ip",
        private[4],
        "--output-dir",
        "my audits",
        "--no-log",
        "--output",
        "json",
    ];
    let (code, out, err) = isolated(&dir, &args);
    assert_eq!(code, 0, "{err}");
    let review: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(review["review"]["status"], "local_only");
    assert!(!dir.join("my audits").exists());
    args.extend(["--save", "txt,json,markdown,html", "--check-breaches"]);
    let (code, out, err) = isolated(&dir, &args);
    assert_eq!(code, 0, "{err}");
    let saved: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(saved["review"]["status"], "missing_key");
    assert!(!dir.join("reports").exists() && !dir.join("logs").exists());
    let mut files = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(dir.join("my audits")).unwrap() {
        let path = entry.unwrap().path();
        assert!(path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("kittn-auto-"));
        let text = std::fs::read_to_string(&path).unwrap();
        for secret in private {
            assert!(!text.contains(secret) && !out.contains(secret) && !err.contains(secret));
        }
        files.insert(
            path.extension().unwrap().to_str().unwrap().to_owned(),
            (path, text),
        );
    }
    assert_eq!(files.len(), 4);
    let txt = &files["txt"].1;
    for label in [
        "Generated (UTC)",
        "Scope  •",
        "Sources",
        "LOCAL FORMAT CHECKS",
        "Unavailable",
        "Nothing sent",
        "NEXT STEPS",
        "LIMITS",
    ] {
        assert!(txt.contains(label), "{label}");
    }
    let (code, out, err) = isolated(
        &dir,
        &[
            "report",
            files["json"].0.to_str().unwrap(),
            "--format",
            "txt",
            "--no-log",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(&out, txt);
}

#[test]
fn piped_confirmation_cannot_authorize_an_external_request() {
    use std::io::Write;
    use std::process::Stdio;
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let mut child = bin()
        .env("KITTN_HIBP_KEY", "testKeyOnly")
        .args([
            "auto",
            "--no-log",
            "--email",
            "fake@example.invalid",
            "--check-breaches",
            "--proxy",
            &format!("http://{}", proxy.local_addr().unwrap()),
            "--http-timeout",
            "2",
            "--output",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(b"YES\n");
    let result = child.wait_with_output().unwrap();
    let err = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{err}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["review"]["status"], "declined");
    assert!(err.contains("haveibeenpwned.com") && err.contains("proxy"));
    assert!(!err.contains("fake@") && !err.contains("testKeyOnly"));
    assert_eq!(
        proxy.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn old_settings_are_read_with_deprecation_and_canonical_names_win() {
    let dir = temp_dir("settings");
    std::fs::write(dir.join(".env"), "").unwrap();
    std::fs::write(dir.join("eldx.toml"), "[net]\ntimeout_secs = 17").unwrap();
    let check = |canonical: bool| {
        let mut cmd = bin();
        cmd.current_dir(&dir)
            .env("HOME", &dir)
            .env("USERPROFILE", &dir)
            .env("ELDX_HIBP_KEY", "fakeSecret");
        if canonical {
            cmd.env("KITTN_HIBP_KEY", "otherSecret");
        }
        let result = cmd.args(["doctor", "--no-log"]).output().unwrap();
        assert!(result.status.success());
        let out = String::from_utf8(result.stdout).unwrap();
        let err = String::from_utf8(result.stderr).unwrap();
        assert!(out.contains("HIBP key: configured"));
        assert!(!out.contains("Secret") && !err.contains("Secret"));
        assert_eq!(err.contains("ELDX_HIBP_KEY is deprecated"), !canonical);
        assert_eq!(err.contains("eldx.toml is deprecated"), !canonical);
        out
    };
    assert!(check(false).contains("timeout: 17s"));
    std::fs::write(dir.join("kittn.toml"), "[net]\ntimeout_secs = 29").unwrap();
    assert!(check(true).contains("timeout: 29s"));
}

#[test]
fn local_utilities_roundtrip_utf8_reject_control_codes_and_hash_bytes() {
    let dir = temp_dir("tools");
    let (code, encoded, _) = isolated(&dir, &["encode", "Café", "--no-log"]);
    assert_eq!(code, 0);
    assert_eq!(encoded.trim(), "Q2Fmw6k=");
    assert_eq!(
        isolated(&dir, &["decode", encoded.trim(), "--no-log"]).1,
        "Café"
    );
    assert_ne!(isolated(&dir, &["decode", "Gw==", "--no-log"]).0, 0);
    std::fs::write(dir.join("abc.txt"), b"abc").unwrap();
    assert_eq!(
        isolated(&dir, &["hash", "abc.txt", "--no-log"]).1.trim(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_ne!(isolated(&dir, &["hash", "//server/file", "--no-log"]).0, 0);
}

#[test]
fn local_exif_search_and_ipgen_work_offline() {
    let dir = temp_dir("local-tools");
    let file = dir.join("notes.txt");
    std::fs::write(&file, "alpha\nBeta value\ngamma\n").unwrap();
    let (code, out, err) = isolated(
        &dir,
        &[
            "--no-banner",
            "--no-log",
            "search",
            file.to_str().unwrap(),
            "--query",
            "beta",
            "--context",
            "1",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("1-alpha") && out.contains("2:Beta value"));
    assert!(err.contains("1 match(es)"));
    let (code, _, err) = isolated(
        &dir,
        &[
            "--no-banner",
            "--no-log",
            "search",
            file.to_str().unwrap(),
            "--query",
            " ",
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("empty search text"));

    let (code, out, err) = isolated(
        &dir,
        &[
            "--no-banner",
            "--no-log",
            "ipgen",
            "--count",
            "2",
            "--cidr",
            "192.168.1.0/30",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines
        .iter()
        .all(|l| *l == "192.168.1.1" || *l == "192.168.1.2"));
    let (code, _, err) = isolated(
        &dir,
        &[
            "--no-banner",
            "--no-log",
            "ipgen",
            "--count",
            "3",
            "--cidr",
            "192.168.1.0/30",
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("CIDR"));

    let (code, _, err) = isolated(
        &dir,
        &["--no-banner", "--no-log", "exif", file.to_str().unwrap()],
    );
    assert_eq!(code, 1);
    assert!(err.contains("not a JPEG"));
    assert!(!err.contains("panicked"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hash_algos_strings_and_discord_tools_work_offline() {
    let dir = temp_dir("more-tools");
    std::fs::write(dir.join("abc.txt"), b"abc").unwrap();
    let (code, out, err) = isolated(&dir, &["hash", "abc.txt", "--algo", "md5", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "900150983cd24fb0d6963f7d28e17f72");
    let (code, out, err) = isolated(&dir, &["hash", "abc.txt", "--algo", "all", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("MD5    :") && out.contains("SHA-512:"));
    let (code, _, _) = isolated(&dir, &["hash", "abc.txt", "--algo", "nope", "--no-log"]);
    assert_ne!(code, 0);

    std::fs::write(dir.join("blob.bin"), b"\x00\x01secret-token-123\x00\xff").unwrap();
    let (code, out, err) = isolated(&dir, &["strings", "blob.bin", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("secret-token-123"));
    let (code, _, err) = isolated(&dir, &["strings", "blob.bin", "--min", "2", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("3-64"));

    let (code, out, err) = isolated(
        &dir,
        &["discord", "snowflake", "80351110224678912", "--no-log"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("2015-08-10T17:26:37Z") && out.contains("discord.com/users/80351110224678912")
    );
    let (code, out, err) = isolated(&dir, &["discord", "encode", "1420070400", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "0");
    let (code, _, err) = isolated(&dir, &["discord", "snowflake", "123", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("17 to 20 digits"));
    let (code, _, err) = isolated(&dir, &["discord", "invite", "bad code!", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid invite code"));
    let (code, _, err) = isolated(&dir, &["dns", "not a domain", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid domain"));
    let (code, _, err) = isolated(&dir, &["webcheck", "ftp://example.com", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("http and https"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn user_and_ip_commands_reject_bad_input_cleanly() {
    let dir = temp_dir("user-ip");
    let (code, _, err) = isolated(&dir, &["user", "bad name!", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("Invalid username"));
    assert!(!err.contains("panicked"));
    let (code, _, err) = isolated(&dir, &["ip", "not-an-ip", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid IP address"));
    assert!(!err.contains("panicked"));
    let (code, out, _) = isolated(&dir, &["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("Search a username on public websites"));
    assert!(out.contains("Public IP address lookup"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plugin_command_lists_and_runs_local_python_plugins() {
    let dir = temp_dir("plugins");
    std::fs::create_dir_all(dir.join("plugins")).unwrap();
    let script = [
        "import json, sys",
        "mode = sys.argv[1] if len(sys.argv) > 1 else 'describe'",
        "if mode == 'describe':",
        "    print(json.dumps({'name': 'ping', 'description': 'Echo test', 'prompt': 'Text'}))",
        "elif mode == 'run':",
        "    print(json.dumps({'lines': ['echo:' + sys.stdin.read()]}))",
    ]
    .join("\n");
    std::fs::write(dir.join("plugins/ping.py"), script).unwrap();
    let (code, list, err) = isolated(&dir, &["--no-banner", "plugin", "list", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        list.contains("ping") && list.contains("Echo test"),
        "list output: {list} / {err}"
    );
    let (code, _, err) = isolated(
        &dir,
        &[
            "--no-banner",
            "plugin",
            "run",
            "missing",
            "--input",
            "x",
            "--no-log",
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("plugin not found"));
    let (code, _, err) = isolated(
        &dir,
        &[
            "--no-banner",
            "plugin",
            "run",
            "../x",
            "--input",
            "x",
            "--no-log",
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("invalid plugin name"));
    if list.contains("Python : not found") {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let (code, out, err) = isolated(
        &dir,
        &[
            "--no-banner",
            "plugin",
            "run",
            "ping",
            "--input",
            "hello",
            "--no-log",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "echo:hello");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn discord_template_and_link_commands_work() {
    let dir = temp_dir("discord-extra");
    let (code, out, err) = isolated(
        &dir,
        &[
            "discord",
            "link",
            "https://discord.com/channels/41771983423143937/41771983423143938/41771983423143940",
            "--no-log",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Guild    : 41771983423143937"));
    assert!(out.contains("Message  : 41771983423143940"));
    let (code, _, err) = isolated(&dir, &["discord", "link", "not a link", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("expected a link"));
    let (code, _, err) = isolated(&dir, &["discord", "template", "bad code!", "--no-log"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid template code"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_reexports_saved_user_and_ip_json() {
    let dir = temp_dir("tool-reports");
    std::fs::write(
        dir.join("user.json"),
        r#"{"schema_version":3,"username":"demo","hits":[{"site":"GitHub","url":"https://github.com/demo","found":true,"note":null}]}"#,
    )
    .unwrap();
    let (code, out, err) = isolated(
        &dir,
        &["report", "user.json", "--format", "markdown", "--no-log"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Kitten Multitools Tool Report"));
    let (code, out, err) = isolated(
        &dir,
        &["report", "user.json", "--format", "json", "--no-log"],
    );
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["schema_version"], 3);
    assert!(v["hits"].is_array());
    std::fs::write(
        dir.join("ip.json"),
        r#"{"schema_version":3,"ip":{"ip":"8.8.8.8","hostname":"dns.google","city":null,"region":null,"country":"US","org":"AS15169 Google LLC","loc":null,"timezone":null,"source":"ipinfo.io"}}"#,
    )
    .unwrap();
    let (code, out, err) = isolated(&dir, &["report", "ip.json", "--format", "html", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Kitten Multitools Tool Report"));
    // Default re-export masks personal values; --no-mask keeps them.
    let (code, out, err) = isolated(
        &dir,
        &["report", "user.json", "--format", "json", "--no-log"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(!out.contains("\"demo\""));
    let (code, out, err) = isolated(
        &dir,
        &[
            "report",
            "user.json",
            "--format",
            "json",
            "--no-mask",
            "--no-log",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("\"demo\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn leak_email_requires_consent_for_third_party_fallback() {
    let dir = temp_dir("leak-consent");
    let (code, out, err) = isolated(
        &dir,
        &[
            "leak",
            "--email",
            "fakeperson@example.invalid",
            "--output",
            "json",
            "--no-log",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["stamped"], false);
    let notes = v["notes"].to_string();
    assert!(notes.contains("not used") && notes.contains("--fallback"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn search_regex_mode_works() {
    let dir = temp_dir("search-regex");
    std::fs::write(dir.join("sample.txt"), "alpha\nBeta value\ngamma\n").unwrap();
    let (code, out, err) = isolated(
        &dir,
        &[
            "search",
            "sample.txt",
            "--query",
            "^beta .*$",
            "--regex",
            "--no-log",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("2:Beta value"));
    assert!(!out.contains("alpha"));
    let (code, _, err) = isolated(
        &dir,
        &[
            "search",
            "sample.txt",
            "--query",
            "(bad",
            "--regex",
            "--no-log",
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("invalid regex"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strings_wide_and_ipgen_ipv6_work() {
    let dir = temp_dir("strings-wide");
    let mut bytes = b"plain ascii text\0".to_vec();
    for ch in "hidden wide".bytes() {
        bytes.push(ch);
        bytes.push(0);
    }
    bytes.extend_from_slice(&[0, 0]);
    std::fs::write(dir.join("sample.bin"), &bytes).unwrap();
    let (code, out, err) = isolated(&dir, &["strings", "sample.bin", "--min", "4", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("plain ascii text"));
    assert!(!out.contains("hidden wide"));
    let (code, out, err) = isolated(
        &dir,
        &["strings", "sample.bin", "--min", "4", "--wide", "--no-log"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("hidden wide"));
    let (code, out, err) = isolated(&dir, &["ipgen", "--count", "5", "--ipv6", "--no-log"]);
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 5);
    let unique: std::collections::BTreeSet<_> = lines.iter().collect();
    assert_eq!(unique.len(), 5);
    for line in lines {
        let ip: std::net::Ipv6Addr = line.parse().expect("ipv6 address");
        assert!((0x2000..=0x3fff).contains(&ip.segments()[0]));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
