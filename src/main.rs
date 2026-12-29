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
use modules::{discord, email, leak, local, net, phishing, plugins, recon, report, vuln, whois};
use reporter::Reporter;

#[tokio::main]
async fn main() {
    use std::io::IsTerminal;
    let mut args: Vec<_> = std::env::args_os().collect();
    if args.len() == 1 {
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            use clap::CommandFactory;
            let _ = Cli::command().print_help();
            return;
        }
        args.push("tui".into());
    }
    let redact = args.iter().any(|a| a == "--redact");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) if redact && e.use_stderr() => {
            eprintln!("Invalid arguments (details redacted)");
            std::process::exit(2);
        }
        Err(e) => e.exit(),
    };
    let _ = dotenvy::dotenv();
    if cli.redact {
        redact::enable(Vec::new());
    }
    if let Err(e) = run(cli).await {
        if redact {
            eprintln!("[-] Operation failed (details redacted)");
        } else {
            eprintln!("[-] Error: {e}");
        }
        logger::audit("FATAL");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let (mut cfg, cfg_path) = Config::load();
    // Options globales: surchargent la configuration sans modifier kittn.toml.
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
    if cli.cookie.is_some() || cfg.net.cookie.is_some() {
        eprintln!("[!] Unscoped cookie ignored. No cookies are sent.");
        cfg.net.cookie = None;
    }
    let redact_output = cli.redact;
    if cli.no_log {
        logger::disable();
    }
    logger::init(&cfg.tools.logs_dir);
    let rep = Reporter::cli(cli.quiet);
    let local_tool = matches!(
        cli.command,
        Command::Encode { .. }
            | Command::Decode { .. }
            | Command::Hash { .. }
            | Command::Strings { .. }
            | Command::Exif { .. }
            | Command::Search { .. }
            | Command::Ipgen { .. }
            | Command::Doctor
    );

    let is_tui = matches!(cli.command, Command::Tui);
    if !cli.no_banner && !is_tui && !local_tool {
        banner::print();
    }

    match cli.command {
        Command::Encode { text, url } => {
            println!(
                "{}",
                local::codec_with(&local::text_input(text)?, false, url)?
            );
            Ok(())
        }
        Command::Decode { text, url } => {
            print!(
                "{}",
                local::codec_with(&local::text_input(text)?, true, url)?
            );
            Ok(())
        }
        Command::Hash { file, text, algo } => {
            if let Some(text) = text {
                if algo == HashAlgo::All {
                    println!("MD5    : {}", local::hash_bytes(text.as_bytes(), "md5")?);
                    println!("SHA-1  : {}", local::hash_bytes(text.as_bytes(), "sha1")?);
                    println!("SHA-256: {}", local::hash_bytes(text.as_bytes(), "sha256")?);
                    println!("SHA-512: {}", local::hash_bytes(text.as_bytes(), "sha512")?);
                } else {
                    println!("{}", local::hash_bytes(text.as_bytes(), algo.as_str())?);
                }
            } else {
                let Some(file) = file else {
                    bail!("Provide a local regular file or --text <TEXT>.");
                };
                if algo == HashAlgo::All {
                    for line in local::hash_file_all(&file)? {
                        println!("{line}");
                    }
                } else {
                    println!("{}", local::hash_file_with(&file, algo.as_str())?);
                }
            }
            Ok(())
        }
        Command::Strings { file, min, wide } => {
            let strings = local::extract_strings_with(&file, min, wide)?;
            for line in strings {
                println!(
                    "{}",
                    if redact_output {
                        redact::scrub_text(&line)
                    } else {
                        line
                    }
                );
            }
            Ok(())
        }
        Command::Dns {
            domain,
            types,
            output,
        } => {
            if redact_output {
                redact::enable(vec![domain.trim().to_string()]);
            }
            let filter = if types.is_empty() {
                None
            } else {
                Some(types.as_slice())
            };
            let mut r = net::collect_dns_filtered(&domain, filter).await?;
            match output {
                SimpleFormat::Json => {
                    if redact_output {
                        r = redact::struct_value(&r)?;
                    }
                    println!("{}", serde_json::to_string_pretty(&r)?);
                }
                SimpleFormat::Table => print_lines(net::dns_lines(&r), redact_output),
            }
            Ok(())
        }
        Command::Mailsec {
            domain,
            selector,
            output,
        } => {
            if redact_output {
                redact::enable(vec![domain.trim().to_string()]);
            }
            let mut r = net::collect_mailsec(&domain, selector.as_deref()).await?;
            match output {
                SimpleFormat::Json => {
                    if redact_output {
                        r = redact::struct_value(&r)?;
                    }
                    println!("{}", serde_json::to_string_pretty(&r)?);
                }
                SimpleFormat::Table => print_lines(net::mailsec_lines(&r), redact_output),
            }
            Ok(())
        }
        Command::Webcheck {
            url,
            follow,
            output,
        } => {
            if redact_output {
                redact::enable(vec![url.trim().to_string()]);
            }
            let mut r = net::run_webcheck(&url, &cfg, follow).await?;
            match output {
                SimpleFormat::Json => {
                    if redact_output {
                        r = redact::struct_value(&r)?;
                    }
                    println!("{}", serde_json::to_string_pretty(&r)?);
                }
                SimpleFormat::Table => print_lines(net::webcheck_lines(&r), redact_output),
            }
            Ok(())
        }
        Command::Plugin { action } => {
            match action {
                PluginCmd::List => {
                    let discovery = plugins::discover().await;
                    print_lines(plugins::discovery_lines(&discovery), redact_output);
                }
                PluginCmd::Run { name, input } => {
                    let value = local::text_input(input)?;
                    let lines = plugins::run(&name, &value).await?;
                    print_lines(lines, redact_output);
                }
            }
            Ok(())
        }
        Command::Discord { action } => {
            let lines = match action {
                DiscordCmd::Snowflake { id } => {
                    discord::snowflake_lines(&discord::decode_snowflake(&id)?)
                }
                DiscordCmd::Encode { timestamp } => {
                    vec![discord::encode_snowflake(&timestamp)?]
                }
                DiscordCmd::Invite { code } => {
                    let client = cfg.http_client()?;
                    discord::invite_lines(&discord::fetch_invite(&client, &code).await?)
                }
                DiscordCmd::Widget { guild_id } => {
                    let client = cfg.http_client()?;
                    discord::widget_lines(&discord::fetch_widget(&client, &guild_id).await?)
                }
                DiscordCmd::Template { code } => {
                    let client = cfg.http_client()?;
                    discord::template_lines(&discord::fetch_template(&client, &code).await?)
                }
                DiscordCmd::Link { url } => {
                    discord::link_lines(&discord::parse_discord_link(&url)?)
                }
            };
            print_lines(lines, redact_output);
            Ok(())
        }
        Command::Exif { file } => {
            for line in local::exif(&file)? {
                println!(
                    "{}",
                    if redact_output {
                        redact::scrub_text(&line)
                    } else {
                        line
                    }
                );
            }
            Ok(())
        }
        Command::Search {
            file,
            query,
            context,
            regex,
        } => {
            let (total, lines) = local::search_file_mode(&file, &query, context, regex)?;
            for line in lines {
                println!(
                    "{}",
                    if redact_output {
                        redact::scrub_text(&line)
                    } else {
                        line
                    }
                );
            }
            eprintln!("[*] {total} match(es) in local file");
            Ok(())
        }
        Command::Ipgen { count, cidr, ipv6 } => {
            let ips = if ipv6 {
                local::generate_ipv6(count)?
            } else {
                local::generate_ips(count, cidr.as_deref())?
            };
            for ip in ips {
                println!("{ip}");
            }
            Ok(())
        }
        Command::Doctor => {
            let mut lines = local::diagnostics(&cfg);
            let dir = plugins::plugins_dir();
            let count = std::fs::read_dir(&dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|p| {
                            p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("py")
                        })
                        .count()
                })
                .unwrap_or(0);
            match plugins::find_python().await {
                Some((python, version)) => lines.push(format!(
                    "Python: {python} ({version}) | plugins: {count} in {}",
                    dir.display()
                )),
                None => lines.push(format!(
                    "Python: not found | plugins: {count} in {} (set KITTN_PYTHON or install Python 3)",
                    dir.display()
                )),
            }
            println!("{}", lines.join("\n"));
            Ok(())
        }
        Command::Osint(args) => cmd_osint(args, &cfg, &rep, redact_output).await,
        Command::User {
            username,
            output,
            save,
        } => {
            let u = username.trim().trim_start_matches('@').to_string();
            if !osint::valid_username(&u) {
                bail!("Invalid username: use 1-39 letters, digits, dot, dash or underscore.");
            }
            if redact_output {
                redact::enable(vec![u.clone()]);
            }
            let client = cfg.http_client()?;
            let hits = osint::username_check(&client, &cfg, &u, &rep).await;
            let mut value = serde_json::json!({
                "schema_version": report::REPORT_SCHEMA_VERSION,
                "username": u,
                "hits": hits,
            });
            if redact_output {
                redact::value(&mut value);
            }
            if save {
                let path =
                    report::save_json(&value, &format!("user-{}.json", report::now_stamp()), &cfg)?;
                rep.ok(format!("JSON report saved: {}", path.display()));
            }
            match output {
                SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&value)?),
                SimpleFormat::Table => {
                    let hits: Vec<osint::UsernameHit> =
                        serde_json::from_value(value["hits"].clone())?;
                    print_lines(osint::username_lines(&u, &hits), redact_output);
                }
            }
            Ok(())
        }
        Command::Ip {
            address,
            output,
            save,
        } => {
            if redact_output {
                redact::enable(vec![address.trim().to_string()]);
            }
            let client = cfg.http_client()?;
            let info = osint::ip_lookup(&client, &cfg, address.trim(), &rep).await?;
            let mut value = serde_json::json!({
                "schema_version": report::REPORT_SCHEMA_VERSION,
                "ip": info,
            });
            if redact_output {
                redact::value(&mut value);
            }
            if save {
                let path =
                    report::save_json(&value, &format!("ip-{}.json", report::now_stamp()), &cfg)?;
                rep.ok(format!("JSON report saved: {}", path.display()));
            }
            match output {
                SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&value)?),
                SimpleFormat::Table => {
                    let info: osint::IpInfo = serde_json::from_value(value["ip"].clone())?;
                    print_lines(osint::ip_lines(&info), redact_output);
                }
            }
            Ok(())
        }
        Command::Email(args) => cmd_email(args, &cfg, &rep, redact_output).await,
        Command::Scan(args) => cmd_scan(args, &cfg, &rep, redact_output).await,
        Command::Phishing { action } => cmd_phishing(action, &cfg, &rep).await,
        Command::Whois(args) => cmd_whois(args, &cfg, &rep, redact_output).await,
        Command::Leak(args) => cmd_leak(args, &cfg, &rep, redact_output).await,
        Command::Auto(args) => cmd_auto(args, &cfg, &rep).await,
        Command::Report(args) => cmd_report(args, &rep).await,
        Command::Config { action } => {
            if redact_output {
                println!("Configuration details redacted");
                return Ok(());
            }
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

fn print_lines(lines: Vec<String>, redact: bool) {
    for line in lines {
        if redact {
            println!("{}", redact::scrub_text(&line));
        } else {
            println!("{line}");
        }
    }
}

async fn cmd_osint(args: OsintArgs, cfg: &Config, rep: &Reporter, redact: bool) -> Result<()> {
    let (username, extra_usernames) = osint::split_values(args.username);
    let (email, extra_emails) = osint::split_values(args.email);
    let (domain, extra_domains) = osint::split_values(args.domain);
    let input = OsintInput {
        name: args.name,
        username,
        email,
        domain,
        ip: args.ip,
        phone: args.phone,
        discord_id: args.discord,
    };
    if input.is_empty()
        && extra_usernames.is_empty()
        && extra_emails.is_empty()
        && extra_domains.is_empty()
    {
        bail!("Provide at least one option: --name, --username, --email, --domain, --ip, --phone or --discord.");
    }
    if redact {
        let mut secrets = input.personal_values();
        secrets.extend(extra_usernames.iter().cloned());
        secrets.extend(extra_emails.iter().cloned());
        redact::enable(secrets);
    }
    let mut r = osint::run_osint_multi(
        &input,
        &extra_usernames,
        &extra_emails,
        &extra_domains,
        cfg,
        rep,
        !args.no_dorks,
    )
    .await;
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
        "interpretation":vuln::NOTICE,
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
            vuln::print_findings(&findings, "HEURISTIC FINDINGS", args.explain);
        }
    }
    Ok(())
}

async fn cmd_whois(args: WhoisArgs, cfg: &Config, rep: &Reporter, redact: bool) -> Result<()> {
    let target = args.target.trim().to_string();
    if target.is_empty() {
        bail!("Provide a domain, a URL or an IP address.");
    }
    let mut r = whois::run_whois(&target, cfg, rep).await?;
    if redact {
        r = redact::struct_value(&r)?;
    }
    if args.save {
        let path = report::save_json(&r, &format!("whois-{}.json", report::now_stamp()), cfg)?;
        rep.ok(format!("JSON report saved: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        SimpleFormat::Table => whois::print_whois(&r, args.raw && !redact),
    }
    Ok(())
}

/// Ask before sending an email to the free third-party XposedOrNot API.
fn leak_fallback_consent(email: &str, cfg: &Config, assume_yes: bool) -> bool {
    use std::io::{IsTerminal, Write};
    if assume_yes {
        return true;
    }
    if cfg
        .api
        .hibp_api_key
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty())
    {
        // With an HIBP key, the fallback is only used if HIBP fails; do not
        // silently send the address to a third party in that case.
        return false;
    }
    if !std::io::stdin().is_terminal() {
        return false;
    }
    let _ = email;
    eprintln!("HIBP key is not set. Send this email address to the free XposedOrNot API? [y/N]");
    eprint!("Answer: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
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
    let client = cfg.http_client()?;
    let mut report = if let Some(email) = args.email.as_deref() {
        let e = email.trim().to_string();
        if e.is_empty() {
            bail!("Empty email address.");
        }
        if redact {
            redact::enable(vec![e.clone()]);
        }
        let consent = leak_fallback_consent(&e, cfg, args.fallback);
        leak::check_email(&client, cfg, &e, rep, consent).await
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
            .take(4096)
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

async fn cmd_auto(args: AutoArgs, cfg: &Config, rep: &Reporter) -> Result<()> {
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
    if args
        .only
        .as_ref()
        .is_some_and(|m| m.contains(&AutoModule::Recon))
    {
        bail!("Network probes are disabled in personal Auto reviews.");
    }
    let selected = |m| match (&args.only, &args.skip) {
        (Some(only), _) => only.contains(&m),
        (_, Some(skip)) => !skip.contains(&m),
        _ => true,
    };
    let sections = auto::Sections {
        skip_email: !selected(AutoModule::Emails),
        skip_other: !selected(AutoModule::Osint),
    };
    let choice = if args.check_breaches {
        use std::io::{IsTerminal, Write};
        anyhow::ensure!(
            !sections.skip_email,
            "enable the email section to request a breach check"
        );
        if auto::preflight(&input, cfg).is_ok() {
            eprintln!("{}", auto::disclosure(cfg));
            eprint!("Type YES to confirm this is your own email or you have explicit consent to send it. Default is no. ");
            std::io::stderr().flush()?;
            let mut answer = String::new();
            if std::io::stdin().is_terminal()
                && std::io::stderr().is_terminal()
                && std::io::stdin().read_line(&mut answer).is_ok()
                && answer.trim() == "YES"
            {
                auto::Choice::Confirm
            } else {
                eprintln!("No confirmation. Continuing locally.");
                auto::Choice::Decline
            }
        } else {
            auto::Choice::Decline
        }
    } else {
        auto::Choice::Local
    };
    let r = auto::run(&input, &sections, cfg, choice).await?;
    match args.output {
        OutputFormat::Table | OutputFormat::Txt => print!("{}", report::render_txt(&r)?),
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        OutputFormat::Markdown => print!("{}", report::render_markdown(&r)),
        OutputFormat::Html => println!("{}", report::render_html(&r)),
    }
    for path in report::save_review(&r, &args.save, cfg)? {
        rep.ok(format!("Masked Auto report saved: {}", path.display()));
    }
    Ok(())
}

async fn cmd_report(args: ReportArgs, rep: &Reporter) -> Result<()> {
    let text = std::fs::read_to_string(&args.input).context("Cannot read: input report")?;
    let mut value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("Unreadable JSON: {e}"))?;
    report::minimize_import(&mut value);
    if !args.no_mask {
        redact::value(&mut value);
    }

    let standalone = report::standalone_kind(&value);
    if value.get("schema_version").is_none() && standalone.is_some() {
        // A legacy file must still deserialize as a complete, known report.
        value["schema_version"] = report::REPORT_SCHEMA_VERSION.into();
    }
    let version = value
        .get("schema_version")
        .and_then(|v| v.as_u64())
        .unwrap_or_default();
    if version == 0 {
        bail!(
            "Report without a schema version: it was generated by an old kittn version or is not a kittn report. Regenerate it with the current version (kittn auto or kittn scan --save)."
        );
    }
    if version > report::REPORT_SCHEMA_VERSION as u64 {
        bail!(
            "Report newer than this tool (schema {version}, this kittn reads schema {}). Update kittn.",
            report::REPORT_SCHEMA_VERSION
        );
    }

    let content = if let Some(kind) = standalone {
        report::render_standalone(kind, value, args.format)?
    } else if value.get("recons").is_some() {
        let mut r: AutoReport = serde_json::from_value(value)
            .map_err(|e| anyhow::anyhow!("Invalid auto mode report JSON: {e}"))?;
        auto::normalize_report(&mut r)?;
        match args.format {
            ReportFormat::Txt => report::render_txt(&r)?,
            ReportFormat::Json => {
                r.summary.interpretation = vuln::notice();
                serde_json::to_string_pretty(&r)?
            }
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
            ReportFormat::Txt => bail!("TXT requires a personal Auto review"),
            ReportFormat::Json => serde_json::to_string_pretty(
                &serde_json::json!({"schema_version":version,"recon":recon,"findings":findings,"interpretation":vuln::NOTICE}),
            )?,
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
            ReportFormat::Txt => bail!("TXT requires a personal Auto review"),
            ReportFormat::Json => serde_json::to_string_pretty(
                &serde_json::json!({"schema_version":version,"cidr":cidr,"hosts":hosts}),
            )?,
            ReportFormat::Markdown => report::render_hosts_markdown(&cidr, &hosts),
            ReportFormat::Html => report::render_hosts_html(&cidr, &hosts),
        }
    } else {
        bail!("Unrecognized report: unsupported kittn format.");
    };
    match args.output {
        Some(path) => {
            report::write_new(&path, &content)?;
            rep.ok(format!("Report exported: {}", path.display()));
        }
        None if content.ends_with('\n') => print!("{content}"),
        None => println!("{content}"),
    }
    Ok(())
}
