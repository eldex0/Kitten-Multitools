mod banner;
mod cli;
mod config;
mod logger;
mod modules;
mod reporter;
mod tui;

use anyhow::{bail, Context, Result};
use clap::Parser;

use cli::*;
use config::Config;
use modules::armageddon::{self, ArmageddonReport};
use modules::osint::{self, OsintInput};
use modules::{email, phishing, recon, report, vuln};
use reporter::Reporter;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("\n[-] Erreur: {e:#}");
        logger::audit("FATAL", &format!("{e:#}"));
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let (cfg, cfg_path) = Config::load();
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
        Command::Osint(args) => cmd_osint(args, &cfg, &rep).await,
        Command::Email(args) => cmd_email(args, &cfg, &rep).await,
        Command::Scan(args) => cmd_scan(args, &cfg, &rep).await,
        Command::Phishing { action } => cmd_phishing(action, &cfg, &rep).await,
        Command::Armageddon(args) => cmd_armageddon(args, &cfg, &rep).await,
        Command::Report(args) => cmd_report(args, &rep).await,
        Command::Config { action } => {
            match action {
                ConfigCmd::Show => cfg.display_masked(&cfg_path),
                ConfigCmd::Path => {
                    println!(
                        "config  : {}",
                        cfg_path
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "aucun (défauts + variables d'environnement)".into())
                    );
                    println!("logs    : {}", logger::log_dir());
                    println!("reports : {}", report::reports_dir(&cfg).display());
                }
            }
            Ok(())
        }
        Command::Tui => tui::run(cfg).await,
    }
}

async fn cmd_osint(args: OsintArgs, cfg: &Config, rep: &Reporter) -> Result<()> {
    let input = OsintInput {
        name: args.name,
        username: args.username,
        email: args.email,
        domain: args.domain,
        ip: args.ip,
        phone: args.phone,
    };
    if input.is_empty() {
        bail!("Fournissez au moins une option: --name, --username, --email, --domain, --ip ou --phone.");
    }
    let r = osint::run_osint(&input, cfg, rep).await;
    if args.save {
        let path = report::save_json(&r, &format!("osint-{}.json", report::now_stamp()), cfg)?;
        rep.ok(format!("Rapport JSON enregistré: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        SimpleFormat::Table => osint::print_osint(&r),
    }
    Ok(())
}

async fn cmd_email(args: EmailArgs, cfg: &Config, rep: &Reporter) -> Result<()> {
    let addr = args.address.trim().to_string();
    if addr.is_empty() {
        bail!("Adresse email vide.");
    }
    let r = email::run_email(&addr, cfg, rep, !args.no_smtp, !args.no_breaches).await;
    if args.save {
        let path = report::save_json(&r, &format!("email-{}.json", report::now_stamp()), cfg)?;
        rep.ok(format!("Rapport JSON enregistré: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        SimpleFormat::Table => email::print_email(&r),
    }
    Ok(())
}

async fn cmd_scan(args: ScanArgs, cfg: &Config, rep: &Reporter) -> Result<()> {
    let target = args.target.trim().to_string();
    if target.is_empty() {
        bail!("Cible vide.");
    }
    let opts = recon::ScanOptions {
        ports: args.ports,
        subdomains: args.subdomains,
        http: !args.no_http,
        timeout_secs: args.timeout,
    };
    let r = recon::run_scan(&target, &opts, cfg, rep).await;
    let findings = vuln::analyze_recon(&r);
    let combined = serde_json::json!({
        "schema_version": report::REPORT_SCHEMA_VERSION,
        "recon": r,
        "findings": findings,
    });
    if args.save {
        let path = report::save_json(
            &combined,
            &format!("scan-{}.json", report::now_stamp()),
            cfg,
        )?;
        rep.ok(format!("Rapport JSON enregistré: {}", path.display()));
    }
    match args.output {
        SimpleFormat::Json => println!("{}", serde_json::to_string_pretty(&combined)?),
        SimpleFormat::Table => {
            recon::print_recon(&r);
            vuln::print_findings(&findings, "VULNÉRABILITÉS POTENTIELLES");
        }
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

async fn cmd_armageddon(args: ArmageddonArgs, cfg: &Config, rep: &Reporter) -> Result<()> {
    let input = OsintInput {
        name: args.name,
        username: args.username,
        email: args.email,
        domain: args.domain,
        ip: args.ip,
        phone: args.phone,
    };
    if input.is_empty() {
        bail!("Fournissez au moins une information: --name, --username, --email, --domain, --ip ou --phone.");
    }
    let r = armageddon::run(&input, cfg, rep).await;
    let md = report::render_markdown(&r);

    match args.output {
        OutputFormat::Table => armageddon::print_armageddon(&r),
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        OutputFormat::Markdown => println!("{md}"),
        OutputFormat::Html => {
            let html = report::render_html(&r);
            println!("{html}");
        }
    }

    if !args.no_save {
        let stamp = report::now_stamp();
        let json_path = report::save_json(&r, &format!("armageddon-{stamp}.json"), cfg)?;
        let md_path = report::save_text(&md, &format!("armageddon-{stamp}.md"), cfg)?;
        let html = report::render_html(&r);
        let html_path = report::save_text(&html, &format!("armageddon-{stamp}.html"), cfg)?;
        rep.ok(format!("Rapport JSON     : {}", json_path.display()));
        rep.ok(format!("Rapport Markdown : {}", md_path.display()));
        rep.ok(format!("Rapport HTML     : {}", html_path.display()));
    }
    Ok(())
}

async fn cmd_report(args: ReportArgs, rep: &Reporter) -> Result<()> {
    let text = std::fs::read_to_string(&args.input)
        .with_context(|| format!("Lecture impossible: {}", args.input.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("JSON illisible: {e}"))?;

    let version = value
        .get("schema_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if version == 0 {
        bail!(
            "Rapport sans numéro de schéma : il a été généré par une ancienne version d'eldx ou n'est pas un rapport eldx. Régénérez-le avec la version actuelle (eldx armageddon ou eldx scan --save)."
        );
    }
    if version > report::REPORT_SCHEMA_VERSION as u64 {
        bail!(
            "Rapport plus récent que cet outil (schéma {version}, cet eldx lit le schéma {}). Mettez eldx à jour.",
            report::REPORT_SCHEMA_VERSION
        );
    }

    let content = if value.get("recons").is_some() {
        let r: ArmageddonReport = serde_json::from_value(value)
            .map_err(|e| anyhow::anyhow!("JSON de rapport Armageddon invalide: {e}"))?;
        match args.format {
            ReportFormat::Json => serde_json::to_string_pretty(&r)?,
            ReportFormat::Markdown => report::render_markdown(&r),
            ReportFormat::Html => report::render_html(&r),
        }
    } else if let Some(recon_val) = value.get("recon") {
        let recon: recon::ReconReport = serde_json::from_value(recon_val.clone())
            .map_err(|e| anyhow::anyhow!("JSON de scan invalide (recon): {e}"))?;
        let findings: Vec<vuln::Finding> = match value.get("findings") {
            Some(f) => serde_json::from_value(f.clone())
                .map_err(|e| anyhow::anyhow!("JSON de scan invalide (findings): {e}"))?,
            None => Vec::new(),
        };
        match args.format {
            ReportFormat::Json => serde_json::to_string_pretty(&value)?,
            ReportFormat::Markdown => report::render_scan_markdown(&recon, &findings),
            ReportFormat::Html => report::render_scan_html(&recon, &findings),
        }
    } else {
        bail!(
            "Rapport non reconnu : ni rapport Armageddon (champ \"recons\") ni rapport de scan (champs \"recon\" et \"findings\")."
        );
    };
    match args.output {
        Some(path) => {
            std::fs::write(&path, content)
                .with_context(|| format!("Écriture impossible: {}", path.display()))?;
            rep.ok(format!("Rapport exporté: {}", path.display()));
        }
        None => println!("{content}"),
    }
    Ok(())
}
