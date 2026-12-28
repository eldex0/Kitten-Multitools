# Changelog

All notable changes to Kitten Multitools (`eldx`) are recorded in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-28

First stable release. Features, CLI options, report JSON schema (version 3) and
TUI behavior are now frozen for the 1.x series. Report JSON schema 3 stays stable;
any future incompatible change will increase the schema version and ship in a new
major release.

### Added
- `leak` mode and `eldx leak` command: email breach check (HaveIBeenPwned key), domain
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

### Changed
- Version bumped from 0.1.0 to 1.0.0.
- All user-facing text in English (CLI help, banner, TUI, messages, progress bars,
  Markdown/HTML reports, phishing simulation pages).
- `README.md` and the demo files in `examples/` translated to English and updated
  for version 1.0.0.

### Security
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
