<p align="center">
  <img src="assets/logo.svg" width="160" alt="Kitten Multitools logo">
</p>

<h1 align="center">Kitten Multitools </h1>

<p align="center">
  <strong>Personal exposure review and local utilities in Rust.</strong><br>
  CLI + real-time TUI. Made by <strong>KittenCode x eldex0</strong>.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.85%2B-orange?logo=rust" alt="Rust">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/version-1.0.0-violet" alt="Version 1.0.0">
  <img src="https://img.shields.io/badge/tests-144%20passing-brightgreen" alt="Tests">
  <img src="https://img.shields.io/badge/audit-cargo%20audit%20clean-brightgreen" alt="Audit">
</p>

---

## ✨ At a glance

| Item | Detail |
| --- | --- |
| 🎯 Purpose | Review your own exposure and run local utilities |
| 🖥️ Interfaces | CLI + ratatui TUI (violet theme) |
| 🦀 Core | Rust, single binary, no runtime dependency |
| 🐍 Extensions | 8 bundled Python plugins (JSON protocol) |
| 📄 Reports | TXT, JSON, Markdown, HTML (schema 3) |
| 🛡️ Safety | Consent for external checks, masked output, bounded network |
| 🔒 Audit | `cargo audit` clean, CI on Ubuntu and Windows |

> Use only on yourself or with explicit consent. No exploit, no email sending, no credential collection.

---

## 🖥️ Screenshots

| PowerShell | Splash screen |
| --- | --- |
| ![PowerShell screenshot](assets/screenshots/1-powershell.svg) | ![Splash screen](assets/screenshots/2-splash.svg) |

| Dashboard | Tools |
| --- | --- |
| ![Dashboard](assets/screenshots/3-dashboard.svg) | ![Tools](assets/screenshots/4-tools.svg) |

```text
kittn 1.0.0 — Kitten Multitools
Modules: osint, user, ip, email, whois, leak, scan, phishing, auto, report, ...
Report schema: 3

Run kittn with no arguments in a terminal to open the dashboard.
F1 opens Help. Esc goes back. Ctrl+C quits.
```

---

## 🚀 Quick start

```bash
# Build
cargo build --release --locked

# Run the dashboard
./target/release/kittn

# Or use the CLI
kittn doctor
kittn auto --email demo@example.invalid --save txt
kittn scan example.com --ports top100
```

Install the binary:

```bash
cargo install --path . --locked
kittn --version
```

---

## 🧭 Command catalog

| Group | Command | What it does |
| --- | --- | --- |
| 🔎 OSINT | `osint` | Name, username, email, domain, IP, phone, Discord ID |
| 👤 Identity | `user` | Username search on public sites (no login) |
| 🌐 Network | `ip` | IP lookup via IPinfo |
| 🌐 Network | `email` | Syntax, MX, SMTP, breaches, variants |
| 🌐 Network | `scan` | Ports, banners, subdomains, headers, technologies |
| 📬 Leak | `leak` | Breaches for email/domain, password via k-anonymity |
| 📬 Leak | `auto` | Personal exposure review (local by default) |
| 📬 Leak | `report` | Re-export saved JSON as TXT/JSON/MD/HTML |
| 🧰 Local | `encode` / `decode` | Base64 (stdin supported) |
| 🧰 Local | `hash` | SHA-256 file or text hash |
| 🧰 Local | `strings` | Printable strings, including UTF-16LE (`--wide`) |
| 🧰 Local | `search` | Local text search, line numbers, regex (`--regex`) |
| 🧰 Local | `exif` | JPEG EXIF metadata |
| 🧰 Local | `ipgen` | Random IPv4/IPv6 addresses |
| 🧰 Local | `dns` | DNS records and PTR |
| 🧰 Local | `mailsec` | SPF, DMARC, MTA-STS, DKIM |
| 🧰 Local | `webcheck` | HTTP security header audit and grade |
| 🧰 Local | `discord` | Snowflake, invite, widget, template, link |
| 🧰 Local | `plugin` | Run local Python plugins |
| ⚙️ Config | `config` | Show settings (secrets masked) and paths |
| ⚙️ Config | `doctor` | Local diagnostics, no network |
| 🖥️ UI | `tui` | Real-time dashboard |

---

## 🛠️ Local tools in detail

| Tool | Key flags | Notes |
| --- | --- | --- |
| `strings` | `--wide` | UTF-16LE extraction |
| `search` | `--regex` | Case-sensitive regex mode |
| `ipgen` | `--ipv6` | IPv6 generation |
| `dns` | `--types` | A, AAAA, MX, TXT, CNAME, NS, SOA, PTR |
| `report` | `--no-mask` | Keep real values instead of masking |
| `scan` | `--explain` | Show rule and confidence for each finding |
| `leak` | `--fallback` | Use free XposedOrNot with consent |

---

## ⚙️ Global options

| Option | Meaning |
| --- | --- |
| `--no-banner` | Hide banner and legal warning |
| `--quiet` | Errors and warnings only |
| `--no-log` | Disable `logs/` |
| `--output-dir <DIR>` | Report directory |
| `--redact` | Mask names, usernames, emails, phones |
| `--http-timeout <SECS>` | HTTP timeout |
| `--socket-timeout <SECS>` | TCP/SMTP/TLS timeout |
| `--proxy <URL>` | HTTP(S) proxy |
| `--useragent <UA>` | User-Agent |
| `--cookie <COOKIE>` | Deprecated and ignored |

---

## 📄 Report formats

| Format | Use |
| --- | --- |
| TXT | Quick readable summary |
| JSON | Machine-readable, schema 3 |
| Markdown | Documentation and sharing |
| HTML | Standalone styled page |

Reports include a `confidence` field (`CLUE`, `PROBABLE`, `CONFIRMED`) and a `rule` field with the exact rule used.

---

## 🔐 Security, ethics and limits

- 🚫 No exploit, no email sending, no credential collection.
- 🔐 TLS is validated first; dates are reread without validation only on failure.
- 🌐 Scan resolves up to 4 IPs by default (`--max-ips`). Sensitive ports need a second TCP connect before they are reported open.
- 📡 UDP probes are indicative and unreliable.
- 🏠 Host discovery is IPv4 only, 1024 addresses maximum.
- 🧰 Local tools never make network requests. Files are read up to 32 MiB.
- 🐍 Python plugins run as separate processes with no shell. Only run plugins you trust.
- 👤 Username search uses public pages only. A match is possible, not proof.
- 🌍 IP lookup uses IPinfo. The IP is disclosed to IPinfo.
- 💬 Discord uses public endpoints only. No token, no login.
- 📬 Leak checks use public defensive services only. Passwords are hashed locally; only the first 5 SHA-1 characters are sent.
- 📧 Email fallback (XposedOrNot) is used only with consent (`--fallback`, `y/N`, or TUI `[Y]`).
- 🌐 Public API calls use a short in-memory cache and up to 3 retries on network errors, HTTP 429 and 5xx.
- 🧾 `--redact` masks output, messages, logs, TUI and reports.

---

## 📁 Project structure

```text
kittn/
├── src/                  # Rust source
│   ├── main.rs           # CLI entry point
│   ├── cli.rs            # Clap definitions
│   ├── tui.rs            # ratatui dashboard
│   ├── config.rs         # Configuration and HTTP cache
│   ├── modules/          # Feature modules
│   └── ...
├── plugins/              # 8 bundled Python plugins
├── tests/                # CLI integration tests
├── assets/               # Logo and preview images
├── examples/             # Sample reports
├── .github/workflows/    # CI and release
├── Cargo.toml
├── Cargo.lock
├── README.md
├── CHANGELOG.md
└── LICENSE
```

---

## 🧪 Development

```bash
cargo build            # debug build
cargo build --release --locked  # optimized release
cargo test --locked    # unit + CLI tests
cargo audit            # security audit
cargo fmt --check      # formatting
cargo clippy --all-targets -- -D warnings
```

CI runs the security audit, formatting, clippy, tests and release build on Ubuntu and Windows. Dependabot checks Cargo and GitHub Actions weekly.

---

## 📜 License

MIT. See `LICENSE`.

---

Made with 🐱 by **KittenCode x eldex0**.
