# Changelog

All notable changes to Kitten Multitools (`kittn`) are recorded in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-28

Local release candidate with report schema 3.

- Renamed the executable and package to kittn. Legacy ELDX_* settings and eldx.toml remain readable.
- Running kittn in a terminal opens the violet dashboard. F1 opens Help.
- Added local Base64 tools, SHA-256 file hashing and configuration diagnostics.
- Auto now validates supplied fields locally. Optional HIBP notifications require interactive consent.
- Added explicit masked UTF-8 TXT, JSON, Markdown and HTML saves. No Auto network probes.
- Updated Hickory, disabled cookies and redirects, bounded HTTP reads and UI queues,
  reduced report and log content and clarified the limits of heuristic findings.

### Added
- 5 new bundled Python plugins: `hash_text`, `timestamp`, `cidr_info`,
  `password_strength`, `jwt_decode` (8 total). Bundled plugins are embedded in the
  binary and installed in `plugins/` when that folder is missing or has no Python
  plugin. Existing files are never overwritten.
- OSINT multi-value input: repeat or comma-separate `--username`, `--email` and
  `--domain` in the CLI; results (hits, breaches, dorks, pivots) merge in one report.
  TUI OSINT input accepts spaces, commas, `;` and quotes, with several values per type.
- `kittn report` now re-exports saved `user` and `ip` JSON reports (JSON, Markdown, HTML).
- Discord tools: `discord template <code>` (public guild template), `discord link <url>`
  (local decode of message/channel IDs and dates), default avatar link in snowflake
  output. TUI Discord menu block (`7` then `d`, six tools) and Discord block in the
  left panel.
- Python plugin system (Rust core + Python tools): `kittn plugin list`, `kittn plugin run`
  and TUI menu `7` then `x`. Scripts in `plugins/` use a JSON describe/run protocol.
  Included examples: `word_count`, `url_info`, `json_pretty`. `KITTN_PYTHON` and
  `KITTN_PLUGINS_DIR` select the interpreter and folder.
- Startup intro in the TUI: ASCII cat, version and credit "Made by KittenCode x eldex0".
  Any key skips it. The CLI banner shows the same credit.
- Commands `ip` (IPinfo lookup) and `user` (alias `username`): username search
  expanded to Bluesky, Mastodon, PyPI and npm (9 public sites). Both in TUI Tools
  (`p`, `u`).
- Network tools: `dns` (A, AAAA, MX, TXT, NS, CNAME, SOA, PTR), `mailsec`
  (SPF, DMARC, MTA-STS, optional DKIM selector) and `webcheck` (security headers,
  cookie flags, grade A-F). Also added to the TUI Tools menu.
- Discord public tools: `discord snowflake`, `discord encode`, `discord invite` and
  `discord widget` (public API, no token or login).
- `hash --algo md5|sha1|sha256|sha512|all`, `strings` extraction and TUI entries for
  all new tools.
- Local tools `exif`, `search` and `ipgen` (CLI and TUI menu 1-7): JPEG EXIF
  metadata reader, offline case-insensitive text search with line numbers and
  context, and unique random IPv4 generator (optional CIDR). No network request
  and no file content in logs. TUI panels use rounded borders and a section header.
- `leak` mode and `kittn leak` command: email breach check (HaveIBeenPwned key), domain
  breach catalogue (public HIBP, no key) and password exposure check (Pwned Passwords
  k-anonymity, SHA-1 computed locally). Also available as `[6] Leak check` in the TUI.
- Registered CLI integration tests (English help, version, clean errors on bad input,
  report export, phishing page generation, config paths).
- `--version` now lists the compiled modules and the supported report schema version.
- `CHANGELOG.md`.
- TUI left panel: Session block (target, module, result, last report), Examples block,
  a random startup tip and a small ASCII kitten; blocks adapt to the available height and
  mask personal data with `--redact`.
- GitHub Releases workflow: on a `v*` tag, builds the release binary on Linux, Windows
  and macOS and attaches one archive per platform (with `README.md`, `LICENSE` and
  `CHANGELOG.md`).

### Security
- Updated `tiny_http` to 0.12.2 (fixes RUSTSEC-2026-0729 header injection and
  RUSTSEC-2026-0730 request smuggling). `cargo audit` is clean.
- The interactive fallback prompt no longer prints the email address, so
  `--redact` is respected.
- The local phishing server caps issued tokens and stored clicks at 10,000.
- CI runs `cargo audit`; Dependabot checks Cargo and GitHub Actions weekly.

### Changed
- The free XposedOrNot email fallback now needs consent: `--fallback` in the CLI,
  an interactive `y/N` question, or a `[Y]` confirmation in the TUI. Without it,
  the address is not sent and the report says why.
- Public API calls (XposedOrNot, HIBP catalogue, IPinfo, crt.sh) use a short
  in-memory cache and up to 3 attempts on network errors, HTTP 429 and 5xx.
- `scan --explain` prints the exact rule behind each finding. Every finding also
  carries a `rule` field in JSON.
- Sensitive TCP ports must answer a second connect before they are reported open.
- Heuristic findings now show a confidence level: `CLUE`, `PROBABLE` or
  `CONFIRMED`, with the observed evidence. Shown in CLI output, Markdown and HTML
  reports; old saved findings default to `PROBABLE`.
- `dns` shows the TTL of every record and accepts `--types A,MX,...` to limit queries.
- `whois` merges fields from all server responses (registry + registrar) and reads
  more date field names.
- `search --regex` matches a case-insensitive regular expression.
- `discord` adds account age (snowflake), server features (invite) and public
  channels (widget).
- Breach check for emails (`leak`, `osint --email`, `email`) now falls back to the
  free public XposedOrNot API when the HIBP key is missing or HIBP fails.
- `report --no-mask` keeps real values in exports. Default stays masked.
- `mailsec` tries common DKIM selectors (default, google, selector1, selector2, k1)
  when `--selector` is not given.
- `strings --wide` also extracts UTF-16LE strings.
- `ipgen --ipv6` generates unique global unicast IPv6 addresses (2000::/3).
- `leak --email` works without an HIBP key: when the key is missing or HIBP fails,
  it falls back to the free public XposedOrNot breach API (breach names only).
  The TUI Leak action uses the same logic.
- Username search (`user` and `osint`) now checks 28 public sites instead of 9:
  Docker Hub, Hugging Face, Dev.to, SoundCloud, Chess.com, Scratch, Pastebin,
  Wattpad, CodeWars, RubyGems, crates.io, Bitbucket, Lichess, Codeberg, Gitea,
  Hackaday, Launchpad, MyAnimeList and itch.io added. No login or token.
- Improvements: `hash --text <TEXT>` hashes text (file is now optional); `encode` and
  `decode` accept `--url` for URL-safe Base64; `webcheck --follow` follows up to 3
  HTTP(S) redirects and shows the final URL; `doctor` checks Python and counts
  plugins; Reddit 403/429 is labelled as a blocked check, not a negative result;
  the TUI plugins popup shows the plugins folder.
- Bug fixes: `--output json` and `--save` keep real values (masking now happens only
  with `--redact`); `search --context` has a `-c` shortcut; `dns` drops a useless PTR query on IP input; `dns`/`mailsec` accept
  `host:port`; `webcheck` accepts uppercase URL schemes and honors `--redact`; Base64
  decode ignores line breaks; EXIF offset is checked; phone `+`/`00` without digits
  is rejected; multi-OSINT shows one final 100%; Discord links reject non-Discord
  hosts; bracketed IPv6 targets are normalized; `leak --password-stdin` reads at most
  4 KiB.
- Quality pass: IPv6 bracket handling in HTTP checks, IPv6-safe UDP probes; SMTP
  probe uses `socket_timeout`; invalid `kittn.toml` falls through to the next
  configuration location; clearer `discord` help text; one less delay in username
  search.
- Version bumped from 0.1.0 to 1.0.0.
- All user-facing text in English (CLI help, banner, TUI, messages, progress bars,
  Markdown/HTML reports, phishing simulation pages).
- `README.md` and the demo files in `examples/` translated to English and updated
  for version 1.0.0.

### Security
- Hickory DNS dependencies moved from 0.24.4 to 0.26.4. The former lockfile
  triggered 13 advisories. RUSTSEC-2026-0119 lists a fix in 0.26.1.
  RUSTSEC-2026-0487, 0489, 0490, 0491 and 0514 list fixes in 0.26.2.
  RUSTSEC-2026-0505, 0511, 0512, 0530, 0531, 0550 and 0551 mark the
  0.26 line as unaffected from 0.26.0-beta.1.
- The lockfile no longer triggers advisories for chrono (RUSTSEC-2026-0543),
  paste (RUSTSEC-2024-0436) or lru (RUSTSEC-2026-0002 and RUSTSEC-2026-0253).
- No destructive feature. Scan, OSINT, WHOIS and phishing simulation remain restricted
  to authorized and legal use only.

## [0.1.0] - 2026-12-27

Initial internal prototype.

- OSINT (username, email, IP, phone, Discord ID, Google Dorks, pivots).
- Email analysis (syntax, MX, SPF/DMARC, SMTP `RCPT TO`, HIBP breaches, variants).
- WHOIS (domain, URL, IP) following IANA and registry/registrar/RIR referrals.
- Reconnaissance: async TCP/UDP ports, banners, subdomains, HTTP headers, technologies,
  TLS certificates, HTTPS to HTTP downgrade check, IPv4 host discovery.
- Prioritized vulnerability findings (ports, banners, headers, TLS, SPF/DMARC, breaches).
- Phishing awareness simulation (HTML templates, local click-tracking server).
- Auto mode, JSON/Markdown/HTML reports, redaction, logging, TUI dashboard.
