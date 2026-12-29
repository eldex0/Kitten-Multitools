# Kitten Multitools (`kittn`)

Open a terminal and run **`kittn`** to launch the violet dashboard. Press `4` for a
personal exposure review, `7` for local tools, `F1` for help or `q` to quit.
Only review your own information or information supplied with explicit consent.
Use network modules only on systems you own or have written authorization to test.

---

## 1. Features

| Module | Command | Content |
|--------|---------|---------|
| OSINT | `kittn osint` | Username on 28 public sites: mainstream (GitHub, GitLab, Reddit, HackerNews, Keybase, Bluesky, Mastodon, PyPI, npm, Docker Hub, Hugging Face, Dev.to, SoundCloud, Chess.com, Scratch, Pastebin, Wattpad, CodeWars, RubyGems) and niche (crates.io, Bitbucket, Lichess, Codeberg, Gitea, Hackaday, Launchpad, MyAnimeList, itch.io). Email (HIBP breaches, or free XposedOrNot fallback with consent when no key is set), IP (IPinfo), phone (E.164 + country code), Discord ID (snowflake: validation, account creation date, profile link), Google Dorks, pivots. Several values per search: repeat `--username`, `--email` or `--domain`, or separate with commas (e.g. `--username jean,jd`). In the TUI, separate items with space, comma or `;` and use quotes for a full name: `name="Jean Dupont"; user=jean, jd; email=a@b.tld` |
| Username | `kittn user <name>` (alias `username`) | Search one username on 9 public websites with status per site (possible match, no match, unknown). No login |
| IP lookup | `kittn ip <address>` | Public IP geolocation and organization via IPinfo (hostname, city, region, country, org, coordinates, timezone). No probing of the target |
| Email | `kittn email` | Syntax, MX, SPF/DMARC, SMTP `RCPT TO` test (no send), breach check (HIBP with key; free XposedOrNot fallback with consent), address variants, disposable/role |
| WHOIS | `kittn whois` | Domain, URL or IP registration (port 43): registrar, registrant, creation/update/expiration dates, statuses, DNS servers, country, abuse; for an IP: netname, organization, range. Follows IANA → registrar → RIR referrals and merges fields from every response (registry + registrar), summary or JSON, raw response with `--raw` |
| Leak | `kittn leak` | Known data breaches: email (HaveIBeenPwned API key; free XposedOrNot fallback only with consent: `--fallback`, an interactive `y/N` answer or the TUI `[Y]` prompt; breach names only), domain (public HIBP breach catalogue, no key), password from stdin (Pwned Passwords k-anonymity: only the first 5 SHA-1 characters are sent). No stolen database is downloaded or stored |
| Reconnaissance | `kittn scan` | Async TCP ports (tokio) on all resolved IPs (max 4), banners, subdomains (crt.sh + DNS), HTTP headers, technologies (heuristics), TLS certificates (multi-port, chain + name validation, HTTPS→HTTP redirect) |
| Heuristic findings | included in `scan` | Priorities for manual review, each with a confidence level (`CLUE`, `PROBABLE` or `CONFIRMED`) and the evidence. `--explain` shows the exact rule behind each finding. A responding port identifies neither the software nor its patch level. |
| Phishing (simulation) | `kittn phishing` | Test HTML templates (login, mfa), local `127.0.0.1` server with click tracking (`/stats?key=...`, key shown at startup, only actually issued tokens). No credential collected |
| Auto | `kittn auto` | Local format checks, optional consent-based HIBP notification lookup and advice |
| DNS | `kittn dns` | DNS records for a domain: A, AAAA, MX, TXT, NS, CNAME, SOA; PTR for an IP address. Shows TTL for each record; `--types A,MX` limits the queried types |
| Email security | `kittn mailsec` | SPF, DMARC, MTA-STS and DKIM check with a clear verdict and advice. Without `--selector`, common DKIM selectors are tried (default, google, selector1, selector2, k1) |
| HTTP header audit | `kittn webcheck` | One HTTP request: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie flags and a grade A-F. Heuristic |
| Discord | `kittn discord` | Snowflake ID decode/encode (with default avatar link and account age), public invite (with server features), widget (with public channels) and guild template lookup, local decoding of message/channel links (IDs + dates). No login, no token, no private data |
| Python plugins | `kittn plugin` | Local Python scripts in `plugins/`: list and run. 8 bundled plugins preinstalled: `word_count`, `url_info`, `json_pretty`, `hash_text`, `timestamp`, `cidr_info`, `password_strength`, `jwt_decode`. Rust stays the core; Python adds tools via a small JSON protocol |
| Local tools | `encode`, `decode`, `hash`, `strings`, `exif`, `search`, `ipgen`, `doctor` | UTF-8 Base64, file hash (MD5, SHA-1, SHA-256, SHA-512), printable strings extraction (ASCII, plus UTF-16LE with `--wide`), JPEG EXIF metadata, offline text search with line numbers (or `--regex`), random IPv4/IPv6 generator (`--ipv6`) and configuration diagnostics. No network, no content log |
| Exports | `kittn report` | JSON, Markdown, HTML and UTF-8 TXT for personal reviews. Values are masked by default; `--no-mask` keeps real values |
| TUI | `kittn` or `kittn tui` | Dashboard, keyboard guide, review and local tools |

Version **1.0.0** uses report schema 3. This local revision tightens network defaults and limits exported data.

No product license key is required. Some independent providers require API credentials.

---

## 2. Installation

Install once in the project folder using stable Rust. No administrator access is required.

```sh
cargo install --locked --path .
kittn
```

Cargo normally installs to `~/.cargo/bin`. On Windows, if that folder is missing from
your user PATH, add `%USERPROFILE%\.cargo\bin` to your **user** PATH and reopen the terminal.
On Linux or macOS add `export PATH="$HOME/.cargo/bin:$PATH"` to your shell profile.

For a portable Windows install you can also run `cargo build --release --locked` and
copy `target\release\kittn.exe` into `$HOME\.cargo\bin` if the name is free.
From any trusted folder, run `kittn`, `kittn --help`, `kittn --version` or a subcommand.
With redirected input or output, running without arguments prints help and exits.
Use `kittn tui --output-dir "my audits" --no-log` to customize the dashboard session.
Relative output and log paths use the current directory. Check it for project configuration
before launching. The application uses rustls and needs no system OpenSSL.

---

## 3. Configuration (no hardcoded keys)

Two sources, in this order of priority:

1. environment variables (`KITTN_*`) and `.env` file (loaded automatically);
2. `kittn.toml` file in the current folder, otherwise `~/.config/kittn/kittn.toml`
   (see `kittn.toml.example`).

The explicit `KITTN_CONFIG` path is tried first. `ELDX_*` variables and `eldx.toml`
(current folder or `~/.config/eldx/eldx.toml`) remain read-only fallbacks with a
deprecation warning. Prefer `KITTN_*` and `kittn.toml`. Existing reports, logs and
configuration files are left in place. The command name is now `kittn`.

| Variable | Role |
|----------|------|
| `KITTN_HIBP_KEY` (or `HIBP_API_KEY`) | HaveIBeenPwned API key (breach check) |
| `KITTN_IPINFO_TOKEN` (or `IPINFO_TOKEN`) | IPinfo token (optional, IPinfo works without a token with limits) |
| `KITTN_TIMEOUT_SECS`, `KITTN_RATE_LIMIT_MS` | Timeouts and delay between requests |
| `KITTN_PHISHING_PORT` | Default local port of the simulation server |
| `KITTN_CONFIG` | Explicit path to a `kittn.toml` file |

Configuration diagnostics show whether secrets are present. Values remain hidden.

```bash
kittn config show    # effective configuration, masked secrets
kittn config path    # config / logs / reports paths
```

---

## 4. Usage

```bash
# Start locally. Check help before using any network module.
kittn
kittn --version
kittn --help
kittn auto --help

# Auto uses only the supplied fields and stays local by default
kittn auto --email demo@example.invalid --domain demo.invalid
kittn auto --email demo@example.invalid --save txt --output-dir "my audits"
kittn auto --email demo@example.invalid --save txt,json,markdown,html --no-log
kittn auto --domain demo.invalid --output json
kittn report reports/kittn-auto-YYYYMMDD-HHMMSS-mmm.json --format txt --output review.txt

# Local tools
kittn encode "Hello"
kittn decode SGVsbG8=
kittn hash README.md
kittn hash README.md --algo md5
kittn hash README.md --algo all
kittn hash --text "hello" --algo all
kittn encode --url "??>>"
kittn decode --url "Pz8-Pg=="
kittn strings app.bin --min 6
kittn exif photo.jpg
kittn search notes.txt --query invoice --context 1
kittn ipgen --count 5 --cidr 192.168.1.0/24
kittn ipgen --count 10
kittn ipgen --count 3 --ipv6
kittn doctor

# Network intelligence (public data only)
kittn ip 8.8.8.8
kittn user torvalds
kittn dns example.com
kittn mailsec example.com --selector default
kittn webcheck example.com
kittn webcheck example.com --follow

# Discord public tools (no login)
kittn discord snowflake 80351110224678912
kittn discord encode 2024-01-01T00:00:00Z
kittn discord invite <code>
kittn discord widget <server-id>
kittn discord template 2TffvPucqHkN
kittn discord link https://discord.com/channels/<guild>/<channel>/<message>

# Python plugins (plugins/ folder)
kittn plugin list
kittn plugin run word_count --input "hello world"
echo '{"a":1}' | kittn plugin run json_pretty

# Dashboard
kittn
```

Global options: `--version` (version, compiled modules and report schema; `-V` for the short
version), `--no-banner`, `--quiet`, `--no-log` (no log written in `logs/`),
`--output-dir <DIR>` (reports folder, overrides `reports_dir`),
`--redact` (masks names, usernames, emails and phones in outputs, messages,
logs and reports; also active with `kittn tui`),
`--proxy <URL>` (HTTP(S) proxy for HTTP requests), `--useragent <UA>`,
`--cookie <COOKIE>` (deprecated and ignored), `--http-timeout <SECS>` and
`--socket-timeout <SECS>` (separate timeouts).
Use `--output json` for machine-readable results. Auto accepts `txt`, `json`,
`markdown` and `html`. Saving is a separate choice. Other analysis commands use
`--save` for JSON. Saved and JSON outputs keep real values; add `--redact` to mask
them too.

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
| `auto` | `--only` / `--skip` | Local sections `emails` and `osint` (non-email formats). Legacy `--only recon` is rejected. |
| `auto` | `--check-breaches` | Preview the optional HIBP lookup and confirm interactively |
| `auto` | `--save txt` or `--save txt,json,markdown,html` | Save selected formats locally. A bare `--save` selects TXT. |
| `osint` | `--no-dorks` | do not generate Google Dorks |
| `auto` | `--discord <ID>` | Local format only, no account lookup |
| `email` | `--no-variants` | do not generate address variants |
| `report` | `--redact` (global) | mask personal data before export |

### Dashboard and Help

- Startup intro: an ASCII cat, the version and the credit `Made by KittenCode x eldex0`.
  Press any key to skip it. The CLI banner shows the same credit.
- Press `F1` at any time or `?` in the menu. `Esc` closes Help without losing input.
- `1` OSINT, `2` Email, `3` Scan, `4` Auto, `5` WHOIS, `6` Leak, `7` Local tools, `q` Quit.
- In Auto enter one field or a comma-separated list such as
  `email=demo@example.invalid,domain=demo.invalid,ip=127.0.0.1`. Input is masked.
  `Enter` runs locally. For the optional check, enter **one email** and press `F2`.
  Review the disclosure. Only `Y` authorizes a request. `N` or `Esc` returns to editing.
- Scroll the review using the arrow keys. `T` saves UTF-8 TXT. `S` saves all four formats.
  Use `Esc` to clear the result or `q` to quit. Files are created without overwriting.
- In Tools (`7`) select `1` encode, `2` decode, `3` hash, `4` EXIF, `5` local
  search, `6` random IPv4, `7` DNS, `8` email security, `9` HTTP headers,
  `s` strings, `d` Discord, `p` IP lookup, `u` username search, `i` diagnostics.
  Base64 is reversible. The CLI accepts text or stdin up to 64 KiB. Diagnostics
  show whether settings are present without sending requests or printing API keys.
  Choose a local disk, avoiding mapped drives, links and shared folders.
- `hash` uses SHA-256 by default; `--algo md5|sha1|sha256|sha512|all` selects
  another digest. `strings` extracts printable ASCII runs (default min length 4);
  `--wide` also extracts UTF-16LE runs.
- `exif` reads JPEG metadata: camera, software, dates, exposure, ISO, lens and GPS.
- `search` is case-insensitive, shows line numbers (`:`) and context lines (`-`),
  and accepts a regular expression with `--regex`.
  keeps at most 200 matches and rejects binary files and files above 32 MiB.
  `--query` (`-q`) is required, `--context` (`-c`) accepts 0 to 10 lines (default 0).
- `ipgen` makes 1 to 10,000 unique IPv4 addresses. With `--ipv6`, it makes unique
  global unicast IPv6 addresses (2000::/3). With `--cidr`, it skips network
  and broadcast addresses for prefixes up to /30. Without it, reserved ranges are
  skipped. `--count` defaults to 1.
- `dns` accepts a domain or an IP address (PTR lookup), shows TTL and accepts
  `--types A,MX` (comma-separated). Use `--output json` for scripts.
- `mailsec` gives a verdict for SPF and DMARC; add `--selector <name>` for DKIM.
- `webcheck` sends one GET request (no cookies, no redirects) and shows missing
  headers, cookie flags and a grade A-F. Do not treat the grade as a certification.
- `discord` uses only public endpoints. `invite` reads a public invite, `widget`
  reads a server widget when it is enabled, `template` reads a public guild template.
  Neither requires a token or login. `snowflake` and `link` are fully local: they
  decode IDs, dates and a legacy default avatar link, with no API request.
- Discord block in the left panel: `7` opens Tools, then `d` opens the Discord menu
  (1 invite, 2 widget, 3 snowflake decode, 4 snowflake encode, 5 template, 6 link).

---

## 4b. Python plugins (Rust core + Python tools)

The core stays in Rust: CLI, TUI, network modules and safety limits. Optional
tools are Python scripts in `plugins/` (current folder, or `KITTN_PLUGINS_DIR`).
Python 3 is needed only for plugins; `KITTN_PYTHON` selects the interpreter.

Protocol (one file per tool, standard library only is enough):

- `python plugin.py describe` prints `{"name":"...","description":"...","prompt":"..."}`.
- `python plugin.py run` reads the input text on stdin and prints
  `{"lines":["line 1","line 2"]}` or `{"error":"message"}`.

Rules: no shell, name restricted to letters/digits/`_`/`-`, input 8 KiB max,
timeout 60 s (5 s for listing), output limited to 500 lines, plugin path checked
inside `plugins/`. Only run plugins you trust: they are local code.

```bash
kittn plugin list
kittn plugin run word_count --input "hello world"
echo '{"a":1}' | kittn plugin run json_pretty
```

In the TUI, press `7` then `x` to open the plugins popup and choose a plugin by number.
Bundled plugins (standard library only, no network, written inside the binary):
`word_count` (text count), `url_info` (URL parts), `json_pretty` (validate and format
JSON), `hash_text` (MD5, SHA-1, SHA-256, SHA-512 of text), `timestamp` (Unix/ISO 8601
conversion), `cidr_info` (IPv4/IPv6 CIDR details), `password_strength` (local estimate,
password never echoed), `jwt_decode` (header and payload, signature not verified).
They are installed automatically in `plugins/` when that folder is missing or has no
Python plugin. Existing files are never overwritten.

---

## 5. Scope and interpretation

Auto checks the format of supplied fields. It performs no account discovery,
identity matching, scans, DNS, WHOIS or SMTP checks. No value inferred from a
field becomes a target. Local acceptance proves neither ownership nor safety.

For an optional breach notification check, `kittn auto --email <address> --check-breaches`
requires a valid address, `KITTN_HIBP_KEY` and an interactive `YES` after the preview.
Have I Been Pwned receives that address, the API key and User-Agent via HTTPS and
sees the connection IP. A configured proxy sees the destination. Other fields stay
local. Piped input cannot authorize a check. A missing key, declined check,
provider error and completed check with no match have separate statuses.
A match includes only the service name, date and data categories when available.
Coverage is partial. A match does not establish account compromise.

Reports omit submitted identifiers and contain scope, UTC date, sources, status,
limitations and next steps. Keep the results private. The JSON `review` section
holds the personal review. Legacy schema 3 containers remain empty for compatibility.
TXT export requires a new personal review. Older reports still support the other formats.

Separate commands such as `scan`, `email`, `osint`, `whois` and `leak` can contact
external systems. Even passive provider lookups disclose data to the provider.
A direct connection to a target, including an SMTP check, is active.

Heuristic findings require manual verification. They show a confidence level
(`CLUE`, `PROBABLE`, `CONFIRMED`) and the evidence that triggered each one. They
do not prove a vulnerability
or compromise. Scores indicate review priority only. No findings means no score
is displayed. For schema 3 compatibility the numeric field remains zero in that
case. Check `analysis_performed`, `total_findings` and the individual results.
For new email reports, `spf_checked` and `dmarc_checked` are true for a completed
query, false for a failed lookup and null for an untested check. The same convention
applies to `http_checked` in scans. Older reports may lack this information.
An HTTP body error can coexist with a successful header measurement.
The samples in `examples/` use only local checks on fictitious inputs.

---

## 6. Project tree

```text
kittn/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── CHANGELOG.md
├── LICENSE
├── .gitignore
├── .env.example
├── kittn.toml.example
├── .github/workflows/
│   ├── ci.yml                  # fmt, clippy, tests, release build
│   └── release.yml             # tag v* -> release archives for Linux, Windows, macOS
├── plugins/                    # bundled plugins (also embedded in the binary)
│   ├── word_count.py           # text counter
│   ├── url_info.py             # URL parts (no network)
│   ├── json_pretty.py          # JSON validator/formatter
│   ├── hash_text.py            # text hashes (MD5, SHA-1, SHA-256, SHA-512)
│   ├── timestamp.py            # Unix / ISO 8601 converter
│   ├── cidr_info.py            # IPv4/IPv6 CIDR details
│   ├── password_strength.py    # local password strength estimate
│   └── jwt_decode.py           # JWT header/payload decode (no verify)
├── examples/
│   ├── auto-demo.txt           # auto mode sample output
│   └── rapport-demo.md         # Markdown report sample
├── tests/
│   ├── cli.rs                  # CLI integration tests (help, errors, exports)
│   └── fixtures/               # self-signed certificate/key for the local TLS test
└── src/
    ├── main.rs                 # entry point, CLI dispatch
    ├── cli.rs                  # clap subcommands (all modules above plus config and tui)
    ├── config.rs               # kittn.toml + env + secret masking
    ├── banner.rs               # ASCII banner + legal warning
    ├── logger.rs               # logging to logs/kittn-YYYY-MM-DD.log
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
        ├── auto.rs             # personal review and optional notifications
        ├── local.rs            # Base64, hashing, strings, EXIF, offline search, IPv4 generator, diagnostics
        ├── net.rs              # DNS records, SPF/DMARC/DKIM, HTTP header audit
        ├── discord.rs          # snowflake ID, public invite, widget, template, link decode
        ├── plugins.rs          # Python plugin discovery and runner (JSON protocol)
        ├── phishing.rs         # HTML templates + local click tracking server
        └── report.rs           # TXT / JSON / Markdown / HTML export
```

---

## 7. Logging and reports

- Logs: `logs/kittn-YYYY-MM-DD.log` (time and event category only).
- Simulation clicks: `logs/kittn-phishing_clicks.jsonl` (time only).
- New reports use `reports/kittn-<module>-YYYYMMDD-HHMMSS-mmm.<format>`.
  Auto writes only requested formats to the configured directory.
- Each JSON report contains `schema_version` (currently 3 and stable for the 1.x series:
  addition of the `protocol` field of open ports; schema 2 reports remain readable,
  `protocol` defaults to `tcp`). Any incompatible change will increase the schema version
  and ship in a new major release.
  `kittn report` accepts Auto, scan, host discovery, WHOIS, Leak, Email, OSINT and
  saved `user` / `ip` reports.
  Recognizable legacy standalone reports without a version must pass typed validation.
  Future schemas are rejected. Banners and diagnostics use stderr. JSON uses stdout.
- `logs/` and `reports/` are ignored by Git.

---

## 8. Security, ethics and known limits

- **No destructive action**: no exploit, no email sending, no credential collection.
- **TLS**: each certificate is first validated (trust chain + name). On failure,
  dates are reread without validation and the report shows `TLS validation passed: NO`.
  Tested ports are 443 and detected open TLS ports (max 4).
- **Scan**: all resolved IPs are scanned (max 4 by default, configurable with
  `--max-ips`) and each open port shows its IP and protocol (`tcp` or `udp`).
  Sensitive ports must answer a second TCP connect before they are reported open,
  which reduces false positives.
  Subdomains are informational and do not extend the list of IPs to probe.
  `--ports all` stays long: 65,535 ports, measured at about 5 min 30 s on
  Windows localhost with the default rate limit (250 ms). `--rate-limit-ms 0` and
  `--concurrency` speed up the scan without editing `kittn.toml`. Memory is bounded
  (2 × concurrency pending tasks, cap 4096) and progress is shown every
  50 ports. `KITTN_RATE_LIMIT_MS` applies to each port probe and each certificate
  fetch (0 = no delay).
- **UDP** (`--protocol udp|both`): basic probe waiting for a response; minimal payload
  for 53 (DNS), 123 (NTP) and 161 (SNMP), empty datagram otherwise. Without a response, the
  port is considered "open or filtered" and is not reported: UDP detection remains
  indicative and unreliable. With `--protocol udp`, no HTTP or TLS request is made.
- **Host discovery** (`scan --hosts <CIDR>`): IPv4 only, 1024 addresses maximum
  per network; for a prefix ≤ 30, the network address and broadcast address are
  excluded. A host is kept if at least one tested port responds over TCP; `--protocol
  udp|both`, `--subdomains`, `--no-http`, `--no-cert` and `--max-ips` (if changed) are
  rejected with `--hosts`. Limit: 65,536 probes in total (hosts × ports). `kittn-hosts-*.json`
  reports are readable by `kittn report`.
- **Local tools** (`hash`, `strings`, `exif`, `search`, `ipgen`): local only, no
  network request and no file content in logs or reports. Files are read up to 32 MiB.
  `exif` accepts JPEG images, `search` rejects binary files and empty queries, and
  `ipgen` returns unique addresses. `--redact` masks their output like other results.
- **Fixes in this revision**: IPv6 targets work in HTTP header checks, UDP probes
  and host formatting; the email SMTP test uses the socket timeout (not the HTTP
  timeout); an invalid `kittn.toml` is ignored and the next configuration location
  is tried; `kittn report` can re-export saved `user` and `ip` JSON files.
- **DNS and email security** (`dns`, `mailsec`): plain DNS queries through the system
  resolver. They reveal the queried domain to your resolver. Findings are advice, not a
  guarantee: DMARC reports, DKIM keys and SPF limits need manual review.
- **HTTP header audit** (`webcheck`): one GET request to the target, controlled by
  `--http-timeout` and `--proxy`; no cookies, no redirect following. A redirect is
  reported by origin only. The grade is a heuristic based on six common headers.
- **Python plugins** (`plugin`): scripts run as separate processes with no shell.
  They can do anything your user can do, including network access. Only add or run
  plugins you trust. Input is limited to 8 KiB, output to 500 lines, runtime to 60 s.
- **Username search** (`user`): queries public profile APIs and public pages only. A
  found profile is a possible match, not proof of identity. Rate limits may mark a site
  as unknown. `--redact` masks the username in output.
- **IP lookup** (`ip`): one request to IPinfo (optional `KITTN_IPINFO_TOKEN`). The IP
  is disclosed to IPinfo. Results are approximate. No port scan or probe is made.
- **Discord** (`discord`): public endpoints `discord.com/api/v10/invites/...` and
  `/guilds/.../widget.json` only. No token, no login, no member scraping. Invite and
  widget data exist only when the server publishes them. Snowflake tools are local.
- **Leak check** (`kittn leak`): queries only public defensive services, never a stolen
database. Email check uses the HaveIBeenPwned API (key required, `KITTN_HIBP_KEY`).
When the key is missing or HIBP fails, the free XposedOrNot API is used only with
consent (`--fallback`, an interactive `y/N` answer or the TUI `[Y]` prompt);
the address is otherwise not sent. Public API calls use a short in-memory cache and
up to 3 attempts on network errors, HTTP 429 and 5xx. Domain check reads the public
HIBP breach catalogue (no key); password check
reads the password on stdin, hashes it locally with SHA-1 and sends only the first 5
characters to Pwned Passwords (k-anonymity). The password and its full hash are never
written to logs, reports or output. Domain results are limited to 100 entries.
- **WHOIS** (`kittn whois`): queries `whois.iana.org` then the TLD or RIR server
  (port 43, TCP, `--socket-timeout` timeout), with at most 3 successive referrals
  (e.g. `.com` → registrar). Output: recognized fields (generic formats and `.fr`) or raw
  response with `--raw`. Limits: some TLDs hide the registrant (GDPR), port 43 may
  be blocked by the network, and `--proxy` does not apply to WHOIS.
- **Proxy** (`--proxy`): applies to HTTP(S) requests only (OSINT, HTTP headers,
  crt.sh, HIBP, IPinfo). TCP, UDP, SMTP and TLS probes do not go through the proxy.
  Only explicitly configured HTTP(S) proxies without credentials are supported.
  System proxy autodetection, all cookies and HTTP redirect following are disabled.
  A redirect's destination origin can be reported without contacting it.
  Service credentials are confined to the original fixed HTTPS API request.
  Bodies above 250,000 bytes for a web page, 4 MiB for JSON, or 1 MiB for
  password range responses are rejected during streaming.
- **Privacy**. JSON excludes raw WHOIS text, direct registrant, organization and
  abuse contacts, response headers, page titles and port banners. `--raw` only
  affects unmasked WHOIS table output. `--redact` masks identities, network
  targets, WHOIS fields and free text in exports. It hides detailed progress,
  errors, configuration paths and TUI input. It cannot change the shell history,
  the process command line, previously saved files or provider-side records.
  `--no-log` disables both log types. Auto saves only on request. Treat reports as private even after masking.
- **TUI**. Up to 256 worker events and 32 key events wait in memory.
  Transient messages may be dropped under load. Final status waits for capacity
  on the worker. Quitting cancels the running task.
- The SMTP test stops at `RCPT TO` (no `DATA`) and uses the null sender `MAIL FROM:<>`;
  port 25 is often blocked or the server is strict: failure is reported without crashing.
- Email breaches use HaveIBeenPwned when `KITTN_HIBP_KEY` is set. Without a key, or
  if the HIBP call fails, the check uses the free public XposedOrNot API (breach
  names only, no dates or account counts). If both sources fail, the module says
  "not checked"
  and continues. IPinfo is limited without a token (HTTP 429 handled). Reddit often returns HTTP 403
  to automated clients (noted in the report). crt.sh is retried once on 5xx
  or network error.
- The phone lookup is **basic** (E.164 normalization + country from calling code):
  carrier and owner require a paid API, not integrated.
- Banners alone are insufficient to establish software versions or vulnerabilities.
- The phishing simulation listens only on `127.0.0.1` and has no named
  form field or credential storage. Only actually issued tokens are counted
  (an invented token returns 404) and `/stats` requires the session key shown at startup
  (`/stats?key=...`). The page clearly states it is a training exercise. `/stats`
  statistics are in memory: they are lost when the server stops (the
  `logs/kittn-phishing_clicks.jsonl` log is still written if `--no-log` is not used).
- **Personal data**. Treat all saved reports, especially older ones, as private.
  Use `--redact` (masking of final outputs and reports) and `--no-log` to write no
  log at all (including the click log), delete these files after use and do not
  share them. On Unix, logs are created with
  0600 permissions; on Windows, default NTFS rights apply.
- Report names include milliseconds. Store them in an access-controlled folder.

---

## 9. Development

```bash
cargo build            # debug (binary: target/debug/kittn)
cargo build --release --locked  # optimized release (LTO)
cargo test --locked    # unit tests, local fixtures and isolated CLI tests
cargo audit
cargo fmt --check      # formatting
cargo clippy --all-targets -- -D warnings
```

GitHub Actions CI (`.github/workflows/ci.yml`): security audit (`cargo audit`), formatting,
clippy, tests and release build on Ubuntu and Windows. MIT license (`LICENSE`).

The release workflow packages the binary, README, license and changelog for Windows, Linux and macOS when a version tag is pushed.
