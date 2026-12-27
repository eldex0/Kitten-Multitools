# Rapport Eldex Armageddon

- **Généré le** : 2026-12-27T22:43:03.731960600+00:00
- **Outil** : Eldex Toolkit v0.1.0
- **Score de risque** : 33/100
- **Constats** : 6 (critique 0, élevé 0, moyen 3, faible 3, info 0)

> ⚠️ Usage légal et éducatif uniquement. Analyse passive ou réalisée sur cible autorisée.

## 1. Synthèse priorisée

| # | Gravité | Catégorie | Constat | Preuve | Recommandation |
|---|---------|-----------|---------|--------|----------------|
| 1 | 🟡 MOYEN | headers | En-tête de sécurité manquant: Content-Security-Policy (CSP) | https://example.com/ (statut HTTP 200) | Définissez une Content-Security-Policy restrictive (default-src 'self'). |
| 2 | 🟡 MOYEN | headers | En-tête de sécurité manquant: Strict-Transport-Security (HSTS) | https://example.com/ (statut HTTP 200) | Ajoutez Strict-Transport-Security: max-age=31536000; includeSubDomains. |
| 3 | 🟡 MOYEN | headers | En-tête de sécurité manquant: X-Frame-Options | https://example.com/ (statut HTTP 200) | Ajoutez X-Frame-Options: DENY ou frame-ancestors 'none' pour contrer le clickjacking. |
| 4 | 🔵 FAIBLE | headers | En-tête de sécurité manquant: Permissions-Policy | https://example.com/ (statut HTTP 200) | Ajoutez l'en-tête de sécurité recommandé. |
| 5 | 🔵 FAIBLE | headers | En-tête de sécurité manquant: Referrer-Policy | https://example.com/ (statut HTTP 200) | Ajoutez l'en-tête de sécurité recommandé. |
| 6 | 🔵 FAIBLE | headers | En-tête de sécurité manquant: X-Content-Type-Options | https://example.com/ (statut HTTP 200) | Ajoutez X-Content-Type-Options: nosniff. |

## 2. Profil enrichi

- **Noms** : -
- **Pseudos** : -
- **Emails** : -
- **Domaines** : example.com
- **IPs** : 104.20.23.154, 172.66.147.243
- **Sous-domaines** : dev.example.com, emudhra-lab.example.com, m.example.com, products.example.com, support.example.com, www.example.com
- **Ports ouverts** : 80, 443, 8080, 8443
- **Comptes publics** : -
- **Téléphone** : -

### Chaîne de pivots

- domain:example.com -> sous-domaines / IP / ports
- cible:example.com -> 6 sous-domaine(s) -> 2 IP -> 8 port(s) ouvert(s)
- IP:104.20.23.154 -> 4 port(s) ouvert(s) — AS13335 Cloudflare, Inc. / US
- IP:172.66.147.243 -> 4 port(s) ouvert(s)

## 3. OSINT

- **IP** : 104.20.23.154 — hôte -, localisation San Francisco California US, organisation AS13335 Cloudflare, Inc., source ipinfo.io (sans token)

- **Comptes publics** : aucun trouvé


### Google Dorks suggérés

- `site:example.com -www`
- `site:example.com filetype:pdf OR filetype:xlsx OR filetype:doc OR filetype:csv`
- `site:example.com ext:env OR ext:log OR ext:bak OR ext:sql OR ext:ini`
- `site:example.com intitle:"index of"`
- `site:example.com inurl:admin OR inurl:login OR inurl:dashboard`
- `site:example.com "password" OR "api_key" OR "token"`

### Notes OSINT

- Aucune recherche active n'a pu être lancée (données manquantes ou réseau).

## 4. Analyse email

_Aucune adresse email analysée._

## 5. Reconnaissance

### Cible : example.com

- IP(s) : 104.20.23.154, 172.66.147.243

#### Ports ouverts

| IP | Port | Service | Bannière |
|----|------|---------|----------|
| 104.20.23.154 | 80/tcp | http | HTTP/1.1 403 Forbidden \| Date: Sun, 27 Dec 2026 22:42:57 GMT \| Content-Type: text/plain; charset=UTF-8 \| Content-Length: 17 \| Connection: close \| Cache-Control: private, max-age=0, no-store, no-cache, |
| 104.20.23.154 | 443/tcp | https | - |
| 104.20.23.154 | 8080/tcp | http-alt | HTTP/1.1 403 Forbidden \| Date: Sun, 27 Dec 2026 22:42:57 GMT \| Content-Type: text/plain; charset=UTF-8 \| Content-Length: 17 \| Connection: close \| Cache-Control: private, max-age=0, no-store, no-cache, |
| 104.20.23.154 | 8443/tcp | https-alt | - |
| 172.66.147.243 | 80/tcp | http | HTTP/1.1 403 Forbidden \| Date: Sun, 27 Dec 2026 22:42:57 GMT \| Content-Type: text/plain; charset=UTF-8 \| Content-Length: 17 \| Connection: close \| Cache-Control: private, max-age=0, no-store, no-cache, |
| 172.66.147.243 | 443/tcp | https | - |
| 172.66.147.243 | 8080/tcp | http-alt | HTTP/1.1 403 Forbidden \| Date: Sun, 27 Dec 2026 22:42:57 GMT \| Content-Type: text/plain; charset=UTF-8 \| Content-Length: 17 \| Connection: close \| Cache-Control: private, max-age=0, no-store, no-cache, |
| 172.66.147.243 | 8443/tcp | https-alt | - |

#### HTTP : https://example.com/

- Statut : 200
- Serveur : cloudflare
- X-Powered-By : -
- Titre : Example Domain
- Technologies : Cloudflare
- En-têtes de sécurité manquants : Strict-Transport-Security (HSTS), Content-Security-Policy (CSP), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy

#### Certificats TLS

| Port | Sujet | Émetteur | Expiration | Jours restants | Expiré | Valide pour ce nom |
|------|-------|----------|------------|----------------|--------|--------------------|
| 443 | CN=example.com | C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3 | 2027-02-22 23:53:08 UTC | 57 | false | oui |
| 8443 | CN=example.com | C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3 | 2027-02-22 23:53:08 UTC | 57 | false | oui |

#### Sous-domaines (6)

- dev.example.com
- emudhra-lab.example.com
- m.example.com
- products.example.com
- support.example.com
- www.example.com

---

*Rapport généré par Eldex Toolkit. Les constats sont des indices passifs à confirmer. Utilisation sur cibles autorisées uniquement.*
