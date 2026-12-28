# Kitten Multitools (`eldx`)

Outil en ligne de commande (CLI + TUI) écrit en **Rust stable**, compilé en **binaire unique**
`eldx`. Destiné à la **sécurité offensive et à l'OSINT**, il sert uniquement à un usage
**légal, éducatif ou sur cible autorisée par écrit**.

> ⚠️ **Avertissement légal** — Une bannière d'avertissement s'affiche à chaque démarrage
> (`--no-banner` pour la masquer). Scanner, collecter des informations ou simuler un phishing
> sur un système que vous ne possédez pas ou sans mandat écrit est illégal. Aucune fonction
> destructive n'est incluse : collecte passive, scan TCP autorisé et simulation de sensibilisation.

---

## 1. Fonctionnalités

| Module | Commande | Contenu |
|--------|----------|---------|
| OSINT | `eldx osint` | Pseudo (GitHub, GitLab, Reddit, HackerNews, Keybase), email (fuites HIBP), IP (IPinfo), téléphone (E.164 + indicatif), ID Discord (snowflake : validation, date de création du compte, lien profil), Google Dorks, pivots |
| Email | `eldx email` | Syntaxe, MX, SPF/DMARC, test SMTP `RCPT TO` (sans envoi), fuites HIBP, variantes d'adresse, jetable/rôle |
| WHOIS | `eldx whois` | Enregistrement d'un domaine, d'une URL ou d'une IP (port 43) : registrar, titulaire, dates de création/mise à jour/expiration, statuts, serveurs DNS, pays, abus ; pour une IP : netname, organisation, plage. Suit le référencement IANA → registrar → RIR, synthèse ou JSON, réponse brute avec `--raw` |
| Reconnaissance | `eldx scan` | Ports TCP async (tokio) sur toutes les IP résolues (max 4), bannières, sous-domaines (crt.sh + DNS), headers HTTP, technologies (heuristiques), certificats TLS (multi-ports, validation chaîne + nom, redirection HTTPS→HTTP) |
| Vulnérabilités | inclus dans `scan` / `auto` | Ports sensibles, bannières obsolètes, headers manquants, certificat expiré, SPF/DMARC, fuites |
| Phishing (simulation) | `eldx phishing` | Templates HTML de test (login, mfa), serveur local `127.0.0.1` avec suivi des clics (`/stats?key=...`, clé affichée au démarrage, jetons réellement émis uniquement). Aucun identifiant collecté |
| Auto (mode automatique) | `eldx auto` | Enchaîne OSINT → email → tous les domaines dérivés (max 4) → sous-domaines → IP → ports/HTTP/TLS → constats priorisés + chaîne de pivots |
| Exports | `eldx report`, `--output`, sauvegardes | Rapports JSON, Markdown et HTML |
| TUI | `eldx tui` | Tableau de bord temps réel (ratatui + crossterm) : OSINT, email, scan, WHOIS, mode auto |

**Idées reprises de RedTiger-Tools (idées seulement, aucun code)** : username tracker,
Google dorking, email/IP/phone lookup, website scanner, port scanner, profil type « D0x create »
→ profil enrichi du mode auto. Les modules malware/stealer/nuker/stresser ne sont **pas** repris.

Toutes les commandes sont accessibles librement, sans clé ni licence.

---

## 2. Installation

Prérequis : Rust stable (edition 2021, testé avec rustc 1.100), Windows / Linux / macOS.

```bash
# Depuis le dossier du projet
cargo build --release
./target/release/eldx --help        # binaire unique

# Ou installation dans ~/.cargo/bin
cargo install --path .
eldx --help
```

Aucune dépendance Python ou web. OpenSSL système non requis (rustls + ring).

---

## 3. Configuration (aucune clé en dur)

Deux sources, dans cet ordre de priorité :

1. variables d'environnement (`ELDX_*`) et fichier `.env` (chargé automatiquement) ;
2. fichier `eldx.toml` dans le dossier courant, sinon `~/.config/eldx/eldx.toml`
   (voir `eldx.toml.example`).

| Variable | Rôle |
|----------|------|
| `ELDX_HIBP_KEY` (ou `HIBP_API_KEY`) | Clé API HaveIBeenPwned (vérification des fuites) |
| `ELDX_IPINFO_TOKEN` (ou `IPINFO_TOKEN`) | Token IPinfo (optionnel, IPinfo marche sans token avec limites) |
| `ELDX_TIMEOUT_SECS`, `ELDX_RATE_LIMIT_MS` | Timeouts et temporisation entre requêtes |
| `ELDX_PHISHING_PORT` | Port local par défaut du serveur de simulation |
| `ELDX_CONFIG` | Chemin explicite d'un fichier `eldx.toml` |

Les secrets sont masqués à l'affichage (`4 premiers caractères + **** + 2 derniers`) :

```bash
eldx config show    # configuration effective, secrets masqués
eldx config path    # chemins config / logs / rapports
```

---

## 4. Utilisation

```bash
# ── OSINT ────────────────────────────────────────────────────────────────
eldx osint --username torvalds --email jean.dupont@example.com --phone "+33 6 12 34 56 78"
eldx osint --ip 8.8.8.8 --domain example.com
eldx osint --discord 80351110224678912
eldx osint --name "Jean Dupont" --output json --save
eldx osint --username torvalds --no-dorks --output json

# ── Email ────────────────────────────────────────────────────────────────
eldx email jean.dupont@example.com
eldx email contact@mondomaine.tld --no-smtp --no-breaches
eldx email contact@mondomaine.tld --no-variants --output json

# ── WHOIS (domaine, URL ou IP) ───────────────────────────────────────────
eldx whois example.com
eldx whois https://www.example.com/page
eldx whois 8.8.8.8 --raw
eldx whois example.com --output json --save

# ── Reconnaissance (ports, bannières, sous-domaines, headers, TLS) ───────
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
#   http://127.0.0.1:8080/             page de test (jeton unique par visite)
#   http://127.0.0.1:8080/stats?key=…  statistiques JSON (clé affichée au démarrage)
#   clics aussi journalisés dans logs/phishing_clicks.jsonl (sauf --no-log)

# ── Mode auto ────────────────────────────────────────────────────────────
eldx auto --name "Jean Dupont" --username torvalds \
  --email jean.dupont@example.com --domain example.com --ip 8.8.8.8 \
  --phone "+33 6 12 34 56 78"
eldx auto --email jean.dupont@example.com --only osint,emails --no-save
eldx auto --domain example.com --skip recon,vuln --rate-limit-ms 0 --concurrency 64
eldx auto --domain example.com --redact --no-save            # rapports anonymisés

# ── Rapports ─────────────────────────────────────────────────────────────
eldx report reports/auto-AAAAAMMJJ-HHMMSS-mmm.json --format markdown
eldx report reports/auto-AAAAAMMJJ-HHMMSS-mmm.json --format html --output rapport.html
eldx report reports/scan-AAAAAMMJJ-HHMMSS-mmm.json --format markdown

# ── TUI ──────────────────────────────────────────────────────────────────
eldx tui
```

Options globales : `--no-banner`, `--quiet`, `--no-log` (aucun journal dans `logs/`),
`--output-dir <DOSSIER>` (dossier des rapports, remplace `reports_dir`),
`--redact` (masque noms, pseudos, emails et téléphones dans les sorties, messages,
journaux et rapports ; actif aussi avec `eldx tui`),
`--proxy <URL>` (proxy HTTP(S) des requêtes HTTP), `--useragent <UA>`,
`--cookie <COOKIE>` (en-tête Cookie des requêtes HTTP), `--http-timeout <SECS>` et
`--socket-timeout <SECS>` (timeouts séparés).
Sortie par défaut : `table`. `--output json` affiche le JSON sur la sortie standard
(OSINT, email, scan ; `table|json|markdown|html` pour le mode auto). `--save` enregistre
en plus un fichier JSON dans `reports/`.

Options par commande :

| Commande | Option | Rôle |
|----------|--------|------|
| `scan` | `--rate-limit-ms <MS>` | temporisation entre sondes (remplace `rate_limit_ms`) |
| `scan` | `--concurrency <N>` | sondes simultanées (défaut 256, max 2048) |
| `scan` | `--max-ips <N>` | IP scannées par cible (défaut 4, max 64) |
| `scan` | `--no-cert` | pas de récupération des certificats TLS |
| `scan` | `--protocol tcp\|udp\|both` | protocole(s) de scan (défaut `tcp`) |
| `scan` | `--hosts <CIDR>` | découverte d'hôtes TCP en IPv4 (max 1024 adresses, réseau et diffusion exclus, sans cible positionnelle ; refuse `--protocol udp\|both`) |
| `scan` | `--timeout <SECS>` | timeout par port (défaut : `--socket-timeout` ou config) |
| `auto` | `--only <MODULES>` / `--skip <MODULES>` | phases à garder / ignorer : `osint,emails,recon,vuln` (séparées par des virgules, exclusives l'une de l'autre) |
| `auto` | `--rate-limit-ms <MS>`, `--concurrency <N>` | idem `scan` pour la phase reconnaissance |
| `osint` | `--no-dorks` | ne pas générer de Google Dorks |
| `osint`, `auto` | `--discord <ID>` | identifiant Discord (snowflake 17-20 chiffres) : validation, date de création du compte (UTC), lien profil et dorks |
| `email` | `--no-variants` | ne pas générer de variantes d'adresse |
| `report` | `--redact` (global) | masque les données personnelles avant export |

### TUI (`eldx tui`)

- Style inspiré de l'interface RedTiger Tools : bannière ASCII **KITTEN** en violet,
  bordures et titres violets, menu numéroté `[1]`…`[q]`, invite de saisie
  `┌──(kitten@multitools)─$ …` et jauge de progression violette.
- Marque Kitten Multitools : badge violet `MULTITOOLS` + `× v…` dans l'en-tête,
  titre « KITTEN MULTITOOLS — Tableau de bord », panneau « Kitten Multitools », préfixe
  `Kitten Multitools ·` dans la ligne de statut.
- En-tête adaptatif : logo ASCII 35 colonnes et rappel légal complet si la largeur le permet ;
  en fenêtre étroite (< 67 colonnes), badge `KITTEN MULTITOOLS × v…`, rappel légal court et
  statut sur deux lignes ; sous 37 colonnes, le logo est remplacé par le badge seul.
- Menu : `[1]` OSINT, `[2]` Analyse email, `[3]` Scan réseau, `[4]` Mode auto, `[5]` Whois, `[q]` Quitter.
- Saisie libre : `1` puis `jean.dupont@example.com`, `3` puis `example.com`, ou
  `user=jean email=a@b.tld ip=1.2.3.4` ; pour le mode auto, valeurs séparées par des virgules
  (`email, pseudo, domaine, ip, phone=+33..., discord=...`). Un identifiant Discord de
  17 à 20 chiffres est reconnu automatiquement.
- Journal en temps réel, barre de progression, sauvegarde automatique des rapports du mode auto.

---

## 5. Exemple de sortie : mode auto

Sortie réelle abrégée (avertissements réseau omis ; complète dans
[`examples/auto-demo.txt`](examples/auto-demo.txt)) :

```text
╔══════════════════════════════════════════════════════════════════════╗
║                KITTEN MULTITOOLS — RAPPORT CONSOLIDÉ                ║
╚══════════════════════════════════════════════════════════════════════╝
  Généré le     : 2026-12-28T00:51:46…
  Outil         : Kitten Multitools v0.1.0
  Score de risque: 33/100   Constats: 6 (CRITIQUE 0, ÉLEVÉ 0, MOYEN 3, FAIBLE 3, INFO 0)

=== PROFIL ENRICHI ===
  Domaines         : example.com
  IPs              : 104.20.23.154, 172.66.147.243
  Sous-domaines    : www.example.com
  Ports ouverts    : 80, 443, 8080, 8443

  [Chaîne de pivots]
    - domain:example.com -> sous-domaines / IP / ports
    - cible:example.com -> 1 sous-domaine(s) -> 2 IP -> 8 port(s) ouvert(s)
    - IP:104.20.23.154 -> 4 port(s) ouvert(s) — AS13335 Cloudflare, Inc. / US
    - IP:172.66.147.243 -> 4 port(s) ouvert(s)

=== RECONNAISSANCE ===
  [Ports ouverts]
    - 104.20.23.154   80   /tcp http      HTTP/1.1 403 Forbidden | Date: ... | Server: cloudflare
    - 104.20.23.154   443  /tcp https
    - 104.20.23.154   8080 /tcp http-alt  HTTP/1.1 403 Forbidden | ...
    - 104.20.23.154   8443 /tcp https-alt
    - 172.66.147.243  80   /tcp http      HTTP/1.1 403 Forbidden | ...
    - 172.66.147.243  443  /tcp https
    - 172.66.147.243  8080 /tcp http-alt  ...
    - 172.66.147.243  8443 /tcp https-alt
  [Sous-domaines] (1)
    - www.example.com
  [HTTP] https://example.com/
    Statut        : 200
    Serveur       : cloudflare
    Titre         : Example Domain
    Technologies  : Cloudflare
  [Certificat TLS :443]
    Émetteur      : C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3
    Expiration    : 2027-02-22 23:53:08 UTC
    Jours restants: 57
    Validation    : valide pour ce nom
  [Certificat TLS :8443]
    ...
    Validation    : valide pour ce nom

=== VULNÉRABILITÉS POTENTIELLES PRIORISÉES ===
  Score de risque: 33/100 — CRITIQUE:0 ÉLEVÉ:0 MOYEN:3 FAIBLE:3 INFO:0

  1. [MOYEN][headers] En-tête de sécurité manquant: Content-Security-Policy (CSP)
     Preuve         : https://example.com/ (statut HTTP 200)
     Recommandation : Définissez une Content-Security-Policy restrictive (default-src 'self').

  2. [MOYEN][headers] En-tête de sécurité manquant: Strict-Transport-Security (HSTS)
     Preuve         : https://example.com/ (statut HTTP 200)
     Recommandation : Ajoutez Strict-Transport-Security: max-age=31536000; includeSubDomains.
  ...
```

Les résultats réseau (sous-domaines, ports ouverts) varient selon le moment de l'exécution.

Rapport Markdown généré automatiquement : [`examples/rapport-demo.md`](examples/rapport-demo.md).
Rapport HTML autonome : `--output html` ou `eldx report ... --format html`.

---

## 6. Arborescence du projet

```text
eldex toolkit/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── LICENSE
├── .gitignore
├── .env.example
├── eldx.toml.example
├── .github/workflows/ci.yml  # fmt, clippy, tests, build release
├── examples/
│   ├── auto-demo.txt           # sortie réelle du mode auto
│   └── rapport-demo.md         # rapport Markdown généré
├── tests/fixtures/             # certificat/clé auto-signés pour le test TLS local
└── src/
    ├── main.rs                 # point d'entrée, dispatch CLI
    ├── cli.rs                  # sous-commandes clap (osint, email, whois, scan, phishing, auto, report, config, tui)
    ├── config.rs               # eldx.toml + env + masquage des secrets
    ├── banner.rs               # bannière ASCII + avertissement légal
    ├── logger.rs               # journalisation logs/eldx-YYYY-MM-DD.log
    ├── reporter.rs             # messages CLI / événements TUI (logs + progression)
    ├── redact.rs               # masquage des données personnelles (--redact)
    ├── tui.rs                  # interface ratatui + crossterm temps réel
    └── modules/
        ├── mod.rs
        ├── osint.rs            # pseudo, IPinfo, HIBP, téléphone, dorks, pivots
        ├── email.rs            # syntaxe, MX, SPF/DMARC, SMTP, variantes, jetable/rôle
        ├── whois.rs            # WHOIS port 43 (domaine, URL, IP), référencement IANA/registrar/RIR
        ├── recon.rs            # ports async, bannières, sous-domaines, HTTP, technologies, TLS
        ├── vuln.rs             # constats priorisés (ports, versions, headers, TLS, email, fuites)
        ├── auto.rs             # orchestration complète + profil enrichi + synthèse
        ├── phishing.rs         # templates HTML + serveur local de suivi des clics
        └── report.rs           # export JSON / Markdown / HTML
```

---

## 7. Journalisation et rapports

- Journaux : `logs/eldx-YYYY-MM-DD.log` (horodatés, chaque action et erreur réseau).
- Clics de simulation : `logs/phishing_clicks.jsonl` (jeton, heure, source, user-agent).
- Rapports : `reports/` (`auto-*.json`, `auto-*.md`, `auto-*.html`,
  `osint-*.json`, `email-*.json`, `scan-*.json`, `hosts-*.json`, `whois-*.json`), horodatés à la milliseconde (`-mmm`).
- Chaque rapport JSON contient `schema_version` (actuellement 3 : ajout du champ `protocol`
  des ports ouverts ; les rapports de schéma 2 restent lisibles, `protocol` vaut `tcp`).
  `eldx report` lit les rapports du mode auto, du scan et des découvertes d'hôtes
  (`hosts-*.json`) ; un rapport d'une autre version affiche un message clair.
- `logs/` et `reports/` sont ignorés par Git.

---

## 8. Sécurité, éthique et limites connues

- **Aucune action destructive** : pas d'exploit, pas d'envoi d'email, pas de collecte d'identifiants.
- **TLS** : chaque certificat est d'abord validé (chaîne de confiance + nom). En cas d'échec,
  les dates sont relues sans validation et le rapport indique `Valide pour ce nom : NON`.
  Les ports testés sont 443 et les ports TLS ouverts détectés (max 4).
- **Scan** : toutes les IP résolues sont scannées (max 4 par défaut, réglable avec
  `--max-ips`) et chaque port ouvert indique son IP et son protocole (`tcp` ou `udp`).
  En mode auto, tous les domaines dérivés (domaine fourni + domaines des emails, max 4) sont
  analysés. `--ports all` reste long : 65 535 ports, mesuré à environ 5 min 30 s sur
  localhost Windows avec la limite de débit par défaut (250 ms). `--rate-limit-ms 0` et
  `--concurrency` accélèrent le scan sans éditer `eldx.toml`. La mémoire est bornée
  (2 × concurrence tâches en attente, plafond 4096) et l'avancement s'affiche tous les
  50 ports. `ELDX_RATE_LIMIT_MS` s'applique à chaque sonde de port et à chaque récupération
  de certificat (0 = pas de temporisation).
- **UDP** (`--protocol udp|both`) : sonde basique avec attente d'une réponse ; charge utile
  minimale pour 53 (DNS), 123 (NTP) et 161 (SNMP), datagramme vide sinon. Sans réponse, le
  port est considéré « ouvert ou filtré » et n'est pas signalé : la détection UDP reste
  indicative et peu fiable. Avec `--protocol udp`, aucune requête HTTP ni TLS n'est faite.
- **Découverte d'hôtes** (`scan --hosts <CIDR>`) : IPv4 uniquement, 1024 adresses au maximum
  par réseau ; pour un préfixe ≤ 30, l'adresse réseau et l'adresse de diffusion sont
exclues. Un hôte est retenu si au moins un des ports testés répond en TCP ; `--protocol
udp|both`, `--subdomains`, `--no-http`, `--no-cert` et `--max-ips` (si modifié) sont
refusés avec `--hosts`. Limite : 65 536 sondes au total (hôtes × ports). Les rapports
`hosts-*.json` sont lisibles par `eldx report`.
- **WHOIS** (`eldx whois`) : interroge `whois.iana.org` puis le serveur du TLD ou du RIR
  (port 43, TCP, timeout `--socket-timeout`), avec au plus 3 référencements successifs
  (ex. `.com` → registrar). Sortie : champs reconnus (formats génériques et `.fr`) ou réponse
  brute avec `--raw`. Limites : certains TLD cachent le titulaire (RGPD), le port 43 peut
  être bloqué par le réseau, et `--proxy` ne s'applique pas au WHOIS.
- **Proxy** (`--proxy`) : appliqué aux requêtes HTTP(S) uniquement (OSINT, en-têtes HTTP,
  crt.sh, HIBP, IPinfo). Les sondes TCP, UDP, SMTP et TLS ne passent pas par le proxy.
  `--useragent` et `--cookie` modifient aussi les seules requêtes HTTP.
- **`--redact`** : masque les champs personnels (noms, pseudos, emails, téléphones) dans les
  sorties finales, les messages de progression, les journaux `logs/`, la TUI, les rapports
  JSON / Markdown / HTML et `eldx report`. Les pseudos, emails et téléphones connus (2
  caractères ou plus) sont aussi retirés des textes libres (URLs de profils, pivots,
  constats) quand ils sont délimités par un caractère non alphanumérique (début/fin, « / »,
  « : », espace, ponctuation). Un pseudo collé au milieu d'un mot n'est pas retiré. Le nom
  d'une fuite HIBP (champ `name`, ex. « Adobe ») n'est pas masqué. La TUI n'expose pas
  `--no-dorks`, `--no-variants`, `--protocol` ni `--hosts` (options CLI uniquement).
- Le test SMTP s'arrête à `RCPT TO` (pas de `DATA`) et utilise l'expéditeur nul `MAIL FROM:<>` ;
  le port 25 est souvent bloqué ou le serveur strict : l'échec est signalé sans planter.
- Les fuites email nécessitent une clé HIBP ; sans clé, le module indique « non vérifié »
  et continue. IPinfo est limité sans token (HTTP 429 géré). Reddit renvoie souvent HTTP 403
  aux clients automatisés (noté dans le rapport). crt.sh est retenté une fois en cas de 5xx
  ou d'erreur réseau.
- Le lookup téléphone est **basique** (normalisation E.164 + pays par indicatif) :
  opérateur et propriétaire exigent une API payante, non intégrée.
- Les bannières obsolètes sont des heuristiques (à confirmer manuellement), pas un scanner CVE.
- La simulation de phishing écoute uniquement sur `127.0.0.1`, ne comporte aucun champ de
  formulaire nommé ni stockage d'identifiant. Seuls les jetons réellement émis sont comptés
  (un jeton inventé renvoie 404) et `/stats` exige la clé de session affichée au démarrage
  (`/stats?key=...`). La page affiche clairement qu'il s'agit d'une formation. Les
  statistiques `/stats` sont en mémoire : elles sont perdues à l'arrêt du serveur (le
  journal `logs/phishing_clicks.jsonl` reste écrit si `--no-log` n'est pas utilisé).
- **Données personnelles** : `logs/` et `reports/` contiennent les données collectées en clair.
  Utilisez `--redact` (masquage des sorties finales et rapports) et `--no-log` pour n'écrire aucun
  journal (y compris le journal des clics), supprimez ces fichiers après usage et ne les
  partagez pas. Sous Unix, les journaux sont créés avec
  les permissions 0600 ; sous Windows, les droits NTFS par défaut s'appliquent.
- **Rapports** : noms de fichiers horodatés à la milliseconde (deux rapports rapprochés ne
  s'écrasent plus).
- Dépendances réseau : crt.sh et les API publiques peuvent être lents ou indisponibles ;
  chaque échec est journalisé et n'interrompt pas les modules suivants.

---

## 9. Développement

```bash
cargo build            # debug (binaire: target/debug/eldx)
cargo build --release  # release optimisée (LTO)
cargo test             # 54 tests (rapports, vuln, ports, phishing, email, OSINT, Discord, WHOIS,
                       #  redaction, CIDR, sonde UDP, logo/en-tête TUI, HTTPS→HTTP et SMTP locaux)
cargo fmt --check      # formatage
cargo clippy --all-targets -- -D warnings
```

CI GitHub Actions (`.github/workflows/ci.yml`) : formatage, clippy, tests et build release
sous Ubuntu et Windows. Licence MIT (`LICENSE`).
