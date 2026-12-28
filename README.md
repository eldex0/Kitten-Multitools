# Kitten Multitools (`eldx`)

Command-line tool (CLI + TUI) written in **stable Rust**, compiled as a **single binary**
`eldx`. Built for **offensive security and OSINT**, it is intended only for **legal,
educational or written-authorized-target use**.

> ⚠️ **Legal warning** — A warning banner is shown on every start
> (`--no-banner` to hide it). Scanning, collecting information or simulating phishing
> on a system you do not own or without written authorization is illegal. No destructive
> feature is included: passive collection, authorized TCP scan and awareness simulation.

---

## 1. Features

| Module | Command | Content |
|--------|---------|---------|
| OSINT | `eldx osint` | Username (GitHub, GitLab, Reddit, HackerNews, Keybase), email (HIBP breaches), IP (IPinfo), phone (E.164 + country code), Discord ID (snowflake: validation, account creation date, profile link), Google Dorks, pivots |
| Email | `eldx email` | Syntax, MX, SPF/DMARC, SMTP `RCPT TO` test (no send), HIBP breaches, address variants, disposable/role |
| WHOIS | `eldx whois` | Domain, URL or IP registration (port 43): registrar, registrant, creation/update/expiration dates, statuses, DNS servers, country, abuse; for an IP: netname, organization, range. Follows IANA → registrar → RIR referrals, summary or JSON, raw response with `--raw` |
| Leak | `eldx leak` | Known data breaches: email (HaveIBeenPwned API key), domain (public HIBP breach catalogue, no key), password from stdin (Pwned Passwords k-anonymity: only the first 5 SHA-1 characters are sent). No stolen database is downloaded or stored |
| Reconnaissance | `eldx scan` | Async TCP ports (tokio) on all resolved IPs (max 4), banners, subdomains (crt.sh + DNS), HTTP headers, technologies (heuristics), TLS certificates (multi-port, chain + name validation, HTTPS→HTTP redirect) |
| Vulnerabilities | included in `scan` / `auto` | Sensitive ports, outdated banners, missing headers, expired certificate, SPF/DMARC, breaches |
| Phishing (simulation) | `eldx phishing` | Test HTML templates (login, mfa), local `127.0.0.1` server with click tracking (`/stats?key=...`, key shown at startup, only actually issued tokens). No credential collected |
| Auto (automatic mode) | `eldx auto` | Chains OSINT → email → all derived domains (max 4) → subdomains → IP → ports/HTTP/TLS → prioritized findings + pivot chain |
| Exports | `eldx report`, `--output`, saves | JSON, Markdown and HTML reports |
| TUI | `eldx tui` | Real-time dashboard (ratatui + crossterm): OSINT, email, scan, WHOIS, leak check, auto mode |

Version **1.0.0**: features, CLI options and report JSON schema (version 3) are stable for the 1.x series. See [`CHANGELOG.md`](CHANGELOG.md).

**Ideas taken from RedTiger-Tools (ideas only, no code)**: username tracker,
Google dorking, email/IP/phone lookup, website scanner, port scanner, "D0x create"-style profile
→ enriched profile in auto mode. The malware/stealer/nuker/stresser modules are **not** included.

All commands are freely accessible, with no key or license.

---

## 2. Installation

Requirements: stable Rust (edition 2021, tested with rustc 1.100), Windows / Linux / macOS.

```bash
# From the project folder
cargo build --release
./target/release/eldx --help        # single binary

# Or install into ~/.cargo/bin
cargo install --path .
eldx --help
```

Prebuilt binaries (Linux x86_64, Windows x86_64, macOS) are attached to each GitHub
Release published from a `v*` tag. Each archive contains the `eldx` binary (or `eldx.exe`),
`README.md`, `LICENSE` and `CHANGELOG.md`.

No Python or web dependency. System OpenSSL not required (rustls + ring).

---

## 3. Configuration (no hardcoded keys)

Two sources, in this order of priority:

1. environment variables (`ELDX_*`) and `.env` file (loaded automatically);
2. `eldx.toml` file in the current folder, otherwise `~/.config/eldx/eldx.toml`
   (see `eldx.toml.example`).

| Variable | Role |
|----------|------|
| `ELDX_HIBP_KEY` (or `HIBP_API_KEY`) | HaveIBeenPwned API key (breach check) |
| `ELDX_IPINFO_TOKEN` (or `IPINFO_TOKEN`) | IPinfo token (optional, IPinfo works without a token with limits) |
| `ELDX_TIMEOUT_SECS`, `ELDX_RATE_LIMIT_MS` | Timeouts and delay between requests |
| `ELDX_PHISHING_PORT` | Default local port of the simulation server |
| `ELDX_CONFIG` | Explicit path to an `eldx.toml` file |

Secrets are masked on display (`first 4 characters + **** + last 2`):

```bash
eldx config show    # effective configuration, masked secrets
eldx config path    # config / logs / reports paths
```

---

## 4. Usage

```bash
# ── OSINT ────────────────────────────────────────────────────────────────
eldx osint --username torvalds --email john.doe@example.com --phone "+33 6 12 34 56 78"
eldx osint --ip 8.8.8.8 --domain example.com
eldx osint --discord 80351110224678912
eldx osint --name "John Doe" --output json --save
eldx osint --username torvalds --no-dorks --output json

# ── Email ────────────────────────────────────────────────────────────────
eldx email john.doe@example.com
eldx email contact@mydomain.tld --no-smtp --no-breaches
eldx email contact@mydomain.tld --no-variants --output json

# ── WHOIS (domain, URL or IP) ────────────────────────────────────────────
eldx whois example.com
eldx whois https://www.example.com/page
eldx whois 8.8.8.8 --raw
eldx whois example.com --output json --save

# ── Leak check (known data breaches) ────────────────────────────────────
eldx leak --email john.doe@example.com
eldx leak --domain example.com --output json --save
printf '%s' 'password' | eldx leak --password-stdin

# ── Reconnaissance (ports, banners, subdomains, headers, TLS) ────────────
eldx scan example.com --ports quick
eldx scan example.com --ports 80,443,8000-8100 --subdomains
eldx scan 192.168.1.10 --ports full --timeout 3
eldx scan example.com --output json --save
eldx scan example.com --rate-limit-ms 0 --concurrency 512 --no-cert
eldx scan example.com --protocol both --ports 53,80,443
eldx scan --hosts 192.168.1.0/24 --ports 22,80,443
eldx scan --hosts 10.0.0.0/29 --ports 445 --output json --save

# ── Phishing (simulation) ────────────────────────────────────────────────
eldx phishing generate --template login --output-dir reports/phishing
eldx phishing serve --port 8080 --template login
#   http://127.0.0.1:8080/             test page (unique token per visit)
#   http://127.0.0.1:8080/stats?key=…  JSON statistics (key shown at startup)
#   clicks are also logged in logs/phishing_clicks.jsonl (unless --no-log)

# ── Auto mode ────────────────────────────────────────────────────────────
eldx auto --name "John Doe" --username torvalds \
  --email john.doe@example.com --domain example.com --ip 8.8.8.8 \
  --phone "+33 6 12 34 56 78"
eldx auto --email john.doe@example.com --only osint,emails --no-save
eldx auto --domain example.com --skip recon,vuln --rate-limit-ms 0 --concurrency 64
eldx auto --domain example.com --redact --no-save            # anonymized reports

# ── Reports ──────────────────────────────────────────────────────────────
eldx report reports/auto-YYYYMMDD-HHMMSS-mmm.json --format markdown
eldx report reports/auto-YYYYMMDD-HHMMSS-mmm.json --format html --output report.html
eldx report reports/scan-YYYYMMDD-HHMMSS-mmm.json --format markdown

# ── TUI ──────────────────────────────────────────────────────────────────
eldx tui
```

Global options: `--version` (version, compiled modules and report schema; `-V` for the short
version), `--no-banner`, `--quiet`, `--no-log` (no log written in `logs/`),
`--output-dir <DIR>` (reports folder, overrides `reports_dir`),
`--redact` (masks names, usernames, emails and phones in outputs, messages,
logs and reports; also active with `eldx tui`),
`--proxy <URL>` (HTTP(S) proxy for HTTP requests), `--useragent <UA>`,
`--cookie <COOKIE>` (Cookie header for HTTP requests), `--http-timeout <SECS>` and
`--socket-timeout <SECS>` (separate timeouts).
Default output: `table`. `--output json` prints JSON on standard output
(OSINT, email, scan; `table|json|markdown|html` for auto mode). `--save` also writes
a JSON file in `reports/`.

Per-command options:

| Command | Option | Role |
|---------|--------|------|
| `scan` | `--rate-limit-ms <MS>` | delay between probes (overrides `rate_limit_ms`) |
| `scan` | `--concurrency <N>` | concurrent probes (default 256, max 2048) |
| `scan` | `--max-ips <N>` | IPs scanned per target (default 4, max 64) |
| `scan` | `--no-cert` | skip TLS certificate retrieval |
| `scan` | `--protocol tcp\|udp\|both` | scan protocol(s) (default `tcp`) |
| `scan` | `--hosts <CIDR>` | IPv4 TCP host discovery (max 1024 addresses, network and broadcast excluded, no positional target; rejects `--protocol udp\|both`) |
| `scan` | `--timeout <SECS>` | per-port timeout (default: `--socket-timeout` or config) |
| `auto` | `--only <MODULES>` / `--skip <MODULES>` | phases to keep / skip: `osint,emails,recon,vuln` (comma-separated, mutually exclusive) |
| `auto` | `--rate-limit-ms <MS>`, `--concurrency <N>` | same as `scan` for the reconnaissance phase |
| `osint` | `--no-dorks` | do not generate Google Dorks |
| `osint`, `auto` | `--discord <ID>` | Discord ID (17-20 digit snowflake): validation, account creation date (UTC), profile link and dorks |
| `email` | `--no-variants` | do not generate address variants |
| `report` | `--redact` (global) | mask personal data before export |

### TUI (`eldx tui`)

- Style inspired by the RedTiger Tools interface: purple ASCII **KITTEN** banner,
  purple borders and titles, numbered menu `[1]`…`[q]`, input prompt
  `┌──(kitten@multitools)─$ …` and purple progress bar.
- Kitten Multitools brand: purple `MULTITOOLS` badge + `× v…` in the header,
  title "KITTEN MULTITOOLS — Dashboard", panel "Kitten Multitools", prefix
  `Kitten Multitools ·` in the status line.
- Adaptive header: 35-column ASCII logo when the inner width is at least 35; full subtitle
  from 68 columns, badge `KITTEN MULTITOOLS × v…` from 30 columns, `KITTEN` below 30; legal
  reminder in 4 lengths (thresholds 67, 47, 36, else `Legal use only.`); title
  “KITTEN MULTITOOLS — Dashboard” from 38 columns; status on 4 lines (word wrap) below
  85 columns.
- Menu: `[1]` OSINT, `[2]` Email analysis, `[3]` Network scan, `[4]` Auto mode, `[5]` Whois, `[6]` Leak check, `[q]` Quit.
- Free input: `1` then `john.doe@example.com`, `3` then `example.com`, or
  `user=jean email=a@b.tld ip=1.2.3.4`; for auto mode, comma-separated values
  (`email, username, domain, ip, phone=+33..., discord=...`). A 17- to 20-digit Discord ID
  is recognized automatically.
- Real-time log, progress bar, automatic save of auto mode reports.
- Enriched left panel: **Session** block (last target, module, result, last report),
  **Examples** block (input formats), a random tip at startup and a small purple ASCII
  kitten. Secondary blocks are hidden when the window is too small; the Session block masks
  personal data with `--redact`.

---

## 5. Sample output: auto mode

Abbreviated real output (network warnings omitted; full output in
[`examples/auto-demo.txt`](examples/auto-demo.txt)):

```text
╔══════════════════════════════════════════════════════════════════════╗
║               KITTEN MULTITOOLS — CONSOLIDATED REPORT               ║
╚══════════════════════════════════════════════════════════════════════╝
  Generated on   : 2026-12-28T00:51:46…
  Tool           : Kitten Multitools v1.0.0
  Risk score     : 33/100   Findings: 6 (CRITICAL 0, HIGH 0, MEDIUM 3, LOW 3, INFO 0)

=== ENRICHED PROFILE ===
  Domains          : example.com
  IPs              : 104.20.23.154, 172.66.147.243
  Subdomains       : www.example.com
  Open ports       : 80, 443, 8080, 8443

  [Pivot chain]
    - domain:example.com -> subdomains / IPs / ports
    - target:example.com -> 1 subdomain(s) -> 2 IPs -> 8 open port(s)
    - IP:104.20.23.154 -> 4 open port(s) — AS13335 Cloudflare, Inc. / US
    - IP:172.66.147.243 -> 4 open port(s)

=== RECONNAISSANCE ===
  [Open ports]
    - 104.20.23.154   80   /tcp http      HTTP/1.1 403 Forbidden | Date: ... | Server: cloudflare
    - 104.20.23.154   443  /tcp https
    - 104.20.23.154   8080 /tcp http-alt  HTTP/1.1 403 Forbidden | ...
    - 104.20.23.154   8443 /tcp https-alt
    - 172.66.147.243  80   /tcp http      HTTP/1.1 403 Forbidden | ...
    - 172.66.147.243  443  /tcp https
    - 172.66.147.243  8080 /tcp http-alt  ...
    - 172.66.147.243  8443 /tcp https-alt
  [Subdomains] (1)
    - www.example.com
  [HTTP] https://example.com/
    Status        : 200
    Server        : cloudflare
    Title         : Example Domain
    Technologies  : Cloudflare
  [TLS certificate :443]
    Issuer        : C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3
    Expiration    : 2027-02-22 23:53:08 UTC
    Days left     : 57
    Validation    : valid for this name
  [TLS certificate :8443]
    ...
    Validation    : valid for this name

=== PRIORITIZED POTENTIAL VULNERABILITIES ===
  Risk score: 33/100 — CRITICAL:0 HIGH:0 MEDIUM:3 LOW:3 INFO:0

  1. [MEDIUM][headers] Missing security header: Content-Security-Policy (CSP)
     Evidence       : https://example.com/ (HTTP status 200)
     Recommendation : Set a restrictive Content-Security-Policy (default-src 'self').

  2. [MEDIUM][headers] Missing security header: Strict-Transport-Security (HSTS)
     Evidence       : https://example.com/ (HTTP status 200)
     Recommendation : Add Strict-Transport-Security: max-age=31536000; includeSubDomains.
  ...
```

Network results (subdomains, open ports) vary with the time of execution.

Markdown report generated automatically: [`examples/rapport-demo.md`](examples/rapport-demo.md).
Standalone HTML report: `--output html` or `eldx report ... --format html`.

---

## 6. Project tree

```text
eldex toolkit/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── CHANGELOG.md
├── LICENSE
├── .gitignore
├── .env.example
├── eldx.toml.example
├── .github/workflows/
│   ├── ci.yml                  # fmt, clippy, tests, release build
│   └── release.yml             # tag v* -> release archives for Linux, Windows, macOS
├── examples/
│   ├── auto-demo.txt           # auto mode sample output
│   └── rapport-demo.md         # Markdown report sample
├── tests/
│   ├── cli.rs                  # CLI integration tests (help, errors, exports)
│   └── fixtures/               # self-signed certificate/key for the local TLS test
└── src/
    ├── main.rs                 # entry point, CLI dispatch
    ├── cli.rs                  # clap subcommands (osint, email, whois, scan, phishing, auto, report, config, tui)
    ├── config.rs               # eldx.toml + env + secret masking
    ├── banner.rs               # ASCII banner + legal warning
    ├── logger.rs               # logging to logs/eldx-YYYY-MM-DD.log
    ├── reporter.rs             # CLI messages / TUI events (logs + progress)
    ├── redact.rs               # personal data masking (--redact)
    ├── tui.rs                  # real-time ratatui + crossterm interface
    └── modules/
        ├── mod.rs
        ├── osint.rs            # username, IPinfo, HIBP, phone, dorks, pivots
        ├── email.rs            # syntax, MX, SPF/DMARC, SMTP, variants, disposable/role
        ├── whois.rs            # WHOIS port 43 (domain, URL, IP), IANA/registrar/RIR referrals
        ├── recon.rs            # async ports, banners, subdomains, HTTP, technologies, TLS
        ├── vuln.rs             # prioritized findings (ports, versions, headers, TLS, email, breaches)
        ├── auto.rs             # full orchestration + enriched profile + summary
        ├── phishing.rs         # HTML templates + local click tracking server
        └── report.rs           # JSON / Markdown / HTML export
```

---

## 7. Logging and reports

- Logs: `logs/eldx-YYYY-MM-DD.log` (timestamped, every action and network error).
- Simulation clicks: `logs/phishing_clicks.jsonl` (token, time, source, user-agent).
- Reports: `reports/` (`auto-*.json`, `auto-*.md`, `auto-*.html`,
  `osint-*.json`, `email-*.json`, `scan-*.json`, `hosts-*.json`, `whois-*.json`), timestamped to the millisecond (`-mmm`).
- Each JSON report contains `schema_version` (currently 3 and stable for the 1.x series:
  addition of the `protocol` field of open ports; schema 2 reports remain readable,
  `protocol` defaults to `tcp`). Any incompatible change will increase the schema version
  and ship in a new major release.
  `eldx report` reads auto mode, scan and host discovery
  (`hosts-*.json`) reports; a report of another version shows a clear message.
- `logs/` and `reports/` are ignored by Git.

---

## 8. Security, ethics and known limits

- **No destructive action**: no exploit, no email sending, no credential collection.
- **TLS**: each certificate is first validated (trust chain + name). On failure,
  dates are reread without validation and the report shows `Valid for this name: NO`.
  Tested ports are 443 and detected open TLS ports (max 4).
- **Scan**: all resolved IPs are scanned (max 4 by default, configurable with
  `--max-ips`) and each open port shows its IP and protocol (`tcp` or `udp`).
  In auto mode, all derived domains (provided domain + email domains, max 4) are
  analyzed. `--ports all` stays long: 65,535 ports, measured at about 5 min 30 s on
  Windows localhost with the default rate limit (250 ms). `--rate-limit-ms 0` and
  `--concurrency` speed up the scan without editing `eldx.toml`. Memory is bounded
  (2 × concurrency pending tasks, cap 4096) and progress is shown every
  50 ports. `ELDX_RATE_LIMIT_MS` applies to each port probe and each certificate
  fetch (0 = no delay).
- **UDP** (`--protocol udp|both`): basic probe waiting for a response; minimal payload
  for 53 (DNS), 123 (NTP) and 161 (SNMP), empty datagram otherwise. Without a response, the
  port is considered "open or filtered" and is not reported: UDP detection remains
  indicative and unreliable. With `--protocol udp`, no HTTP or TLS request is made.
- **Host discovery** (`scan --hosts <CIDR>`): IPv4 only, 1024 addresses maximum
  per network; for a prefix ≤ 30, the network address and broadcast address are
  excluded. A host is kept if at least one tested port responds over TCP; `--protocol
  udp|both`, `--subdomains`, `--no-http`, `--no-cert` and `--max-ips` (if changed) are
  rejected with `--hosts`. Limit: 65,536 probes in total (hosts × ports). `hosts-*.json`
  reports are readable by `eldx report`.
- **Leak check** (`eldx leak`): queries only public defensive services, never a stolen
database. Email check uses the HaveIBeenPwned API (key required, `ELDX_HIBP_KEY`); domain
check reads the public HIBP breach catalogue (no key, one HTTP request); password check
reads the password on stdin, hashes it locally with SHA-1 and sends only the first 5
characters to Pwned Passwords (k-anonymity). The password and its full hash are never
written to logs, reports or output. Domain results are limited to 100 entries.
- **WHOIS** (`eldx whois`): queries `whois.iana.org` then the TLD or RIR server
  (port 43, TCP, `--socket-timeout` timeout), with at most 3 successive referrals
  (e.g. `.com` → registrar). Output: recognized fields (generic formats and `.fr`) or raw
  response with `--raw`. Limits: some TLDs hide the registrant (GDPR), port 43 may
  be blocked by the network, and `--proxy` does not apply to WHOIS.
- **Proxy** (`--proxy`): applies to HTTP(S) requests only (OSINT, HTTP headers,
  crt.sh, HIBP, IPinfo). TCP, UDP, SMTP and TLS probes do not go through the proxy.
  `--useragent` and `--cookie` also change HTTP requests only.
- **`--redact`**: masks personal fields (names, usernames, emails, phones) in the
  final outputs, progress messages, `logs/` logs, the TUI, JSON / Markdown / HTML reports
  and `eldx report`. Known usernames, emails and phones (2
  characters or more) are also removed from free text (profile URLs, pivots,
  findings) when they are delimited by a non-alphanumeric character (start/end, "/",
  ":", space, punctuation). A username glued inside a word is not removed. The name
  of a HIBP breach (`name` field, e.g. "Adobe") is not masked. The TUI does not expose
  `--no-dorks`, `--no-variants`, `--protocol` or `--hosts` (CLI options only).
- The SMTP test stops at `RCPT TO` (no `DATA`) and uses the null sender `MAIL FROM:<>`;
  port 25 is often blocked or the server is strict: failure is reported without crashing.
- Email breaches require an HIBP key; without a key, the module says "not checked"
  and continues. IPinfo is limited without a token (HTTP 429 handled). Reddit often returns HTTP 403
  to automated clients (noted in the report). crt.sh is retried once on 5xx
  or network error.
- The phone lookup is **basic** (E.164 normalization + country from calling code):
  carrier and owner require a paid API, not integrated.
- Outdated banners are heuristics (to confirm manually), not a CVE scanner.
- The phishing simulation listens only on `127.0.0.1` and has no named
  form field or credential storage. Only actually issued tokens are counted
  (an invented token returns 404) and `/stats` requires the session key shown at startup
  (`/stats?key=...`). The page clearly states it is a training exercise. `/stats`
  statistics are in memory: they are lost when the server stops (the
  `logs/phishing_clicks.jsonl` log is still written if `--no-log` is not used).
- **Personal data**: `logs/` and `reports/` contain collected data in clear text.
  Use `--redact` (masking of final outputs and reports) and `--no-log` to write no
  log at all (including the click log), delete these files after use and do not
  share them. On Unix, logs are created with
  0600 permissions; on Windows, default NTFS rights apply.
- **Reports**: file names timestamped to the millisecond (two close reports no
  longer overwrite each other).
- Network dependencies: crt.sh and public APIs may be slow or unavailable;
  each failure is logged and does not interrupt the following modules.

---

## 9. Development

```bash
cargo build            # debug (binary: target/debug/eldx)
cargo build --release  # optimized release (LTO)
cargo test             # 72 tests: 61 unit tests (reports, vuln, ports, phishing, email, OSINT,
                       #  Discord, WHOIS, leak SHA-1, redaction, CIDR, UDP probe, TUI
                       #  logo/header/left panel, local HTTPS→HTTP and SMTP) + 11 CLI
                       #  integration tests (help, version, clean errors on bad input,
                       #  report export, phishing page, leak options, config paths)
cargo fmt --check      # formatting
cargo clippy --all-targets -- -D warnings
```

GitHub Actions CI (`.github/workflows/ci.yml`): formatting, clippy, tests and release build
on Ubuntu and Windows. MIT license (`LICENSE`).

To publish a release: push a version tag, for example `v1.0.0`. The workflow
`.github/workflows/release.yml` runs the tests, builds the release binary on Linux, Windows
and macOS, packs one archive per platform and publishes them as a GitHub Release.
