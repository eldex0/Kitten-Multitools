mod banner;
mod cli;
mod config;
mod logger;
mod modules;
mod redact;
mod reporter;
mod tui;

use anyhow::{bail, Context, Result};
use clap::Parser;

use cli::*;
use config::Config;
use modules::auto::{self, AutoReport};
use modules::osint::{self, OsintInput};
use modules::{email, leak, phishing, recon, report, vuln, whois};
use reporter::Reporter;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("\n[-] Error: {e:#}");
        logger::audit("FATAL", &format!("{e:#}"));
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let (mut cfg, cfg_path) = Config::load();
    // Options globales: surchargent la configuration sans modifier eldx.toml.
    if let Some(dir) = &cli.output_dir {
        cfg.tools.reports_dir = dir.display().to_string();
    }
    if let Some(t) = cli.http_timeout {
        cfg.net.http_timeout_secs = Some(t);
    }
    if let Some(t) = cli.socket_timeout {
        cfg.net.socket_timeout_secs = Some(t);
    }
    if let Some(ua) = &cli.useragent {
        cfg.net.user_agent = ua.clone();
    }
    if let Some(p) = &cli.proxy {
        cfg.net.proxy = Some(p.clone());
    }
    if let Some(c) = &cli.cookie {
        cfg.net.cookie = Some(c.clone());
    }
    let redact_output = cli.redact;
    if cli.no_log {
        logger::disable();
    }
    logger::init(&cfg.tools.logs_dir);
    let rep = Reporter::cli(cli.quiet);

    let is_tui = matches!(cli.command, Command::Tui);
    if !cli.no_banner && !is_tui {
        banner::print();
    }

    match cli.command {
        Command::Osint(args) => cmd_osint(args, &cfg, &rep, redact_output).await,
        Command::Email(args) => cmd_email(args, &cfg, &rep, redact_output).await,
        Command::Scan(args) => cmd_scan(args, &cfg, &rep, redact_output).await,
        Command::Phishing { action } => cmd_phishing(action, &cfg, &rep).await,
        Command::Whois(args) => cmd_whois(args, &cfg, &rep).await,
        Command::Leak(args) => cmd_leak(args, &cfg, &rep, redact_output).await,
        Command::Auto(args) => cmd_auto(args, &cfg, &rep, redact_output).await,
        Command::Report(args) => cmd_report(args, &rep, redact_output).await,
        Command::Config { action } => {
            match action {
                ConfigCmd::Show => cfg.display_masked(&cfg_path),
                ConfigCmd::Path => {
                    println!(
                        "config  : {}",
                        cfg_path
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "none (defaults + environment variables)".into())
                    );
                    println!("logs    : {}", logger::log_dir());
                    println!("reports : {}", report::reports_dir(&cfg).display());
                }
            }
            Ok(())
        }
        Command::Tui => tui::run(cfg, redact_output).await,
    }
}

async fn cmd_osint(args: OsintArgs, cfg: &Config, rep: &Reporter, redact: bool) -> Result<()> {
    let input = OsintInput {
        name: args.name,
        username: args.username,
        email: args.email,
        domain: args.domain,
        ip: args.ip,
        phone: args.phone,
        discord_id: args.discord,
    };
    if input.is_empty() {
        bail!("Provide at least one option: --name, --username, --email, --domain, --ip, --phone or --discord.");
    }
    if redact {
        redact::enable(input.personal_values());
    }
    let mut r = osint::run_osint(&input, cfg, rep, !args.no_dorks).await;
    if redact {
        r = redact::struct_value(&r)?;
    }
    if args.save {
        let path = report::save_json(&r, &format!("osint-{}.json", report::now_stamp()), cfg)?;
        rep.ok(format!("JSON report saved: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        SimpleFormat::Table => osint::print_osint(&r),
    }
    Ok(())
}

async fn cmd_email(args: EmailArgs, cfg: &Config, rep: &Reporter, redact: bool) -> Result<()> {
    let addr = args.address.trim().to_string();
    if addr.is_empty() {
        bail!("Empty email address.");
    }
    if redact {
        redact::enable(vec![addr.clone()]);
    }
    let mut r = email::run_email(
        &addr,
        cfg,
        rep,
        !args.no_smtp,
        !args.no_breaches,
        !args.no_variants,
    )
    .await;
    if redact {
        r = redact::struct_value(&r)?;
    }
    if args.save {
        let path = report::save_json(&r, &format!("email-{}.json", report::now_stamp()), cfg)?;
        rep.ok(format!("JSON report saved: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        SimpleFormat::Table => email::print_email(&r),
    }
    Ok(())
}

async fn cmd_scan(args: ScanArgs, cfg: &Config, rep: &Reporter, redact: bool) -> Result<()> {
    let mut cfg = cfg.clone();
    if let Some(ms) = args.rate_limit_ms {
        cfg.net.rate_limit_ms = ms;
    }
    if redact {
        redact::enable(Vec::<String>::new());
    }
    let timeout_secs = args
        .timeout
        .unwrap_or_else(|| cfg.socket_timeout())
        .clamp(1, 30);

    // Découverte d'hôtes sur un CIDR (sans scan de cible unique).
    if let Some(cidr) = &args.hosts {
        if args.protocol != ScanProtocol::Tcp {
            bail!("--hosts does TCP discovery only: remove --protocol or scan a single target.");
        }
        if args.subdomains || args.no_http || args.no_cert || args.max_ips != 4 {
            bail!(
                "--hosts does TCP discovery only: remove --subdomains, --no-http, --no-cert and --max-ips."
            );
        }
        let ports = recon::parse_ports(&args.ports);
        let scan = recon::ScanTask {
            timeout: std::time::Duration::from_secs(timeout_secs),
            rate_limit: cfg.rate_limit(),
            concurrency: args.concurrency.unwrap_or(256),
        };
        let hosts = recon::discover_hosts(cidr, &ports, &scan, rep)
            .await
            .map_err(anyhow::Error::msg)?;
        let mut value = serde_json::json!({
            "schema_version": report::REPORT_SCHEMA_VERSION,
            "cidr": cidr,
            "hosts": hosts,
        });
        if redact {
            redact::value(&mut value);
        }
        if args.save {
            let path =
                report::save_json(&value, &format!("hosts-{}.json", report::now_stamp()), &cfg)?;
            rep.ok(format!("JSON report saved: {}", path.display()));
        }
        match args.output {
            SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&value)?),
            SimpleFormat::Table => {
                let hosts: Vec<recon::HostResult> = serde_json::from_value(value["hosts"].clone())?;
                recon::print_hosts(&hosts);
            }
        }
        return Ok(());
    }

    let target = match args.target.as_deref().map(str::trim) {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => bail!("Provide a target (domain, URL or IP) or --hosts <CIDR>."),
    };
    let (tcp, udp) = match args.protocol {
        ScanProtocol::Tcp => (true, false),
        ScanProtocol::Udp => (false, true),
        ScanProtocol::Both => (true, true),
    };
    let opts = recon::ScanOptions {
        ports: args.ports,
        subdomains: args.subdomains,
        http: !args.no_http,
        timeout_secs,
        max_ips: args.max_ips.clamp(1, 64),
        concurrency: args.concurrency,
        certs: !args.no_cert,
        tcp,
        udp,
    };
    let mut r = recon::run_scan(&target, &opts, &cfg, rep).await;
    let mut findings = vuln::analyze_recon(&r);
    if redact {
        r = redact::struct_value(&r)?;
        findings = redact::struct_value(&findings)?;
    }
    let combined = serde_json::json!({
        "schema_version": report::REPORT_SCHEMA_VERSION,
        "recon": r,
        "findings": findings,
    });
    if args.save {
        let path = report::save_json(
            &combined,
            &format!("scan-{}.json", report::now_stamp()),
            &cfg,
        )?;
        rep.ok(format!("JSON report saved: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&combined)?),
        SimpleFormat::Table => {
            recon::print_recon(&r);
            vuln::print_findings(&findings, "POTENTIAL VULNERABILITIES");
        }
    }
    Ok(())
}

async fn cmd_whois(args: WhoisArgs, cfg: &Config, rep: &Reporter) -> Result<()> {
    let target = args.target.trim().to_string();
    if target.is_empty() {
        bail!("Provide a domain, a URL or an IP address.");
    }
    let r = whois::run_whois(&target, cfg, rep).await?;
    if args.save {
        let path = report::save_json(&r, &format!("whois-{}.json", report::now_stamp()), cfg)?;
        rep.ok(format!("JSON report saved: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        SimpleFormat::Table => whois::print_whois(&r, args.raw),
    }
    Ok(())
}

async fn cmd_leak(args: LeakArgs, cfg: &Config, rep: &Reporter, redact: bool) -> Result<()> {
    let selected = [
        args.email.is_some(),
        args.domain.is_some(),
        args.password_stdin,
    ]
    .iter()
    .filter(|x| **x)
    .count();
    if selected == 0 {
        bail!("Provide one option: --email <ADDR>, --domain <DOMAIN> or --password-stdin.");
    }
    if selected > 1 {
        bail!("Provide only one option: --email, --domain or --password-stdin.");
    }
    let client = cfg.http_client();
    let mut report = if let Some(email) = args.email.as_deref() {
        let e = email.trim().to_string();
        if e.is_empty() {
            bail!("Empty email address.");
        }
        if redact {
            redact::enable(vec![e.clone()]);
        }
        leak::check_email(&client, cfg, &e, rep).await
    } else if let Some(domain) = args.domain.as_deref() {
        let d = domain.trim().to_string();
        if d.is_empty() {
            bail!("Empty domain.");
        }
        if redact {
            redact::enable(Vec::<String>::new());
        }
        leak::check_domain(&client, cfg, &d, rep)
            .await
            .map_err(anyhow::Error::msg)?
    } else {
        use std::io::Read as _;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("Cannot read password from stdin")?;
        let password = buf.trim_end_matches(['\r', '\n']).to_string();
        if password.is_empty() {
            bail!("Empty password on stdin.");
        }
        if redact {
            redact::enable(Vec::<String>::new());
        }
        leak::check_password(&client, cfg, &password, rep)
            .await
            .map_err(anyhow::Error::msg)?
    };
    if redact {
        report = redact::struct_value(&report)?;
    }
    if args.save {
        let path = report::save_json(&report, &format!("leak-{}.json", report::now_stamp()), cfg)?;
        rep.ok(format!("JSON report saved: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        SimpleFormat::Table => leak::print_leak(&report),
    }
    Ok(())
}

async fn cmd_phishing(action: PhishCmd, cfg: &Config, rep: &Reporter) -> Result<()> {
    match action {
        PhishCmd::Generate {
            template,
            output_dir,
        } => {
            phishing::generate_campaign(&template, &output_dir, cfg, rep)?;
            Ok(())
        }
        PhishCmd::Serve { port, template } => {
            let port = port.unwrap_or(cfg.tools.phishing_port);
            phishing::serve(port, &template, cfg, rep).await
        }
    }
}

async fn cmd_auto(args: AutoArgs, cfg: &Config, rep: &Reporter, redact: bool) -> Result<()> {
    let input = OsintInput {
        name: args.name,
        username: args.username,
        email: args.email,
        domain: args.domain,
        ip: args.ip,
        phone: args.phone,
        discord_id: args.discord,
    };
    if input.is_empty() {
        bail!("Provide at least one piece of information: --name, --username, --email, --domain, --ip, --phone or --discord.");
    }
    if redact {
        redact::enable(input.personal_values());
    }
    let selected = |m: AutoModule| match (&args.only, &args.skip) {
        (Some(only), _) => only.contains(&m),
        (None, Some(skip)) => !skip.contains(&m),
        (None, None) => true,
    };
    let auto_opts = auto::AutoOptions {
        do_osint: selected(AutoModule::Osint),
        do_emails: selected(AutoModule::Emails),
        do_recon: selected(AutoModule::Recon),
        do_vuln: selected(AutoModule::Vuln),
        concurrency: args.concurrency,
    };
    let mut cfg = cfg.clone();
    if let Some(ms) = args.rate_limit_ms {
        cfg.net.rate_limit_ms = ms;
    }
    let mut r = auto::run(&input, &auto_opts, &cfg, rep).await;
    if redact {
        r = redact::struct_value(&r)?;
    }
    let md = report::render_markdown(&r);

    match args.output {
        OutputFormat::Table => auto::print_auto(&r),
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        OutputFormat::Markdown => println!("{md}"),
        OutputFormat::Html => {
            let html = report::render_html(&r);
            println!("{html}");
        }
    }

    if !args.no_save {
        let stamp = report::now_stamp();
        let json_path = report::save_json(&r, &format!("auto-{stamp}.json"), &cfg)?;
        let md_path = report::save_text(&md, &format!("auto-{stamp}.md"), &cfg)?;
        let html = report::render_html(&r);
        let html_path = report::save_text(&html, &format!("auto-{stamp}.html"), &cfg)?;
        rep.ok(format!("JSON report     : {}", json_path.display()));
        rep.ok(format!("Markdown report : {}", md_path.display()));
        rep.ok(format!("HTML report     : {}", html_path.display()));
    }
    Ok(())
}

async fn cmd_report(args: ReportArgs, rep: &Reporter, redact: bool) -> Result<()> {
    let text = std::fs::read_to_string(&args.input)
        .with_context(|| format!("Cannot read: {}", args.input.display()))?;
    let mut value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("Unreadable JSON: {e}"))?;
    if redact {
        redact::enable(Vec::<String>::new());
        redact::value(&mut value);
    }

    let version = value
        .get("schema_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if version == 0 {
        bail!(
            "Report without a schema version: it was generated by an old eldx version or is not an eldx report. Regenerate it with the current version (eldx auto or eldx scan --save)."
        );
    }
    if version > report::REPORT_SCHEMA_VERSION as u64 {
        bail!(
            "Report newer than this tool (schema {version}, this eldx reads schema {}). Update eldx.",
            report::REPORT_SCHEMA_VERSION
        );
    }

    let content = if value.get("recons").is_some() {
        let r: AutoReport = serde_json::from_value(value)
            .map_err(|e| anyhow::anyhow!("Invalid auto mode report JSON: {e}"))?;
        match args.format {
            ReportFormat::Json => serde_json::to_string_pretty(&r)?,
            ReportFormat::Markdown => report::render_markdown(&r),
            ReportFormat::Html => report::render_html(&r),
        }
    } else if let Some(recon_val) = value.get("recon") {
        let recon: recon::ReconReport = serde_json::from_value(recon_val.clone())
            .map_err(|e| anyhow::anyhow!("Invalid scan JSON (recon): {e}"))?;
        let findings: Vec<vuln::Finding> = match value.get("findings") {
            Some(f) => serde_json::from_value(f.clone())
                .map_err(|e| anyhow::anyhow!("Invalid scan JSON (findings): {e}"))?,
            None => Vec::new(),
        };
        match args.format {
            ReportFormat::Json => serde_json::to_string_pretty(&value)?,
            ReportFormat::Markdown => report::render_scan_markdown(&recon, &findings),
            ReportFormat::Html => report::render_scan_html(&recon, &findings),
        }
    } else if let Some(hosts_val) = value.get("hosts") {
        let cidr = value
            .get("cidr")
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string();
        let hosts: Vec<recon::HostResult> = serde_json::from_value(hosts_val.clone())
            .map_err(|e| anyhow::anyhow!("Invalid host discovery JSON: {e}"))?;
        match args.format {
            ReportFormat::Json => serde_json::to_string_pretty(&value)?,
            ReportFormat::Markdown => report::render_hosts_markdown(&cidr, &hosts),
            ReportFormat::Html => report::render_hosts_html(&cidr, &hosts),
        }
    } else {
        bail!(
            "Unrecognized report: neither auto mode (\"recons\" field), nor scan (\"recon\" and \"findings\" fields), nor host discovery (\"hosts\" field)."
        );
    };
    match args.output {
        Some(path) => {
            std::fs::write(&path, content)
                .with_context(|| format!("Cannot write: {}", path.display()))?;
            rep.ok(format!("Report exported: {}", path.display()));
        }
        None => println!("{content}"),
    }
    Ok(())
}
