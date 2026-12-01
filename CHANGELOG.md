# Changelog

## Unreleased (0.3.0)

### Added

- Passive page analysis of the response each scan already receives: up to 512 KiB, never retained, no extra requests. Records third-party origins, the generator meta value and external script integrity counts. `--no-body` turns it off.
- Technology identification from headers, cookie names, certificate issuers, page markers, script URLs and DNS suffixes, using an embedded, versioned fingerprint set. Includes Cloudflare Email Routing (`cloudflare-email-routing`), identified from `routeN.mx.cloudflare.net` mail exchangers.
- Offline threat context: `--kev`, `--epss` and `--intel` read local CISA KEV, FIRST EPSS and `exploited-tech.v1` files. Candidates are assessed against affected-version ranges where available, sources are recorded with SHA-256 and age, and stale snapshots are flagged. New rules: `INSPECTYN_EXPLOITED_TECH_VERSION_MATCH`, `INSPECTYN_EXPLOITED_TECH_EXPOSED`, `INSPECTYN_EXPLOITED_TECH_OUTSIDE_RANGE`.
- Attack-surface map (`surface`) in every scan and recon report, with summary counts and highlights. HTML reports draw a static map.
- Dangling-DNS review candidates: `INSPECTYN_DNS_DANGLING_CANDIDATE`.
- Redirect destinations are recorded as origins (never requested), and `INSPECTYN_HTTP_REDIRECT` evidence names them.
- Web console: page analysis and threat intel run options, Threat context and Surface map views, and `--kev`, `--epss`, `--intel` and `--intel-max-age` server flags.
- Web console redesign: verdict-first overview with needs-attention triage cards and a surface preview, findings as filterable review cards, light and dark themes, a technologies view, and a rebuilt surface map with zoom, grouped certificate names and edges coloured by type. The console bundles the Geist and Geist Mono fonts (SIL OFL 1.1) and its CSP allows `font-src 'self'`.
- Certificate details, cookie attribute checks, `--dns-details`, `--security-txt` and the `inspectyn-web` local console.
- Fictional intel fixtures in `examples/threat/`.

### Changed

- Rule IDs use the `INSPECTYN_` prefix. Reports from 0.2.0 and earlier used `SPECTYN_`; see the [alias table](docs/usage.md#rule-id-aliases-030).
- Scans read the response body by default for page analysis.

### Fixed

- A scan cancelled while reading a page or security.txt body no longer records the partial body as a complete result. The page is reported with status `error`, and security.txt as `SECURITY_TXT_INCOMPLETE`.

## 0.2.0

- Published release. See the [GitHub release](https://github.com/cwsecur1ty/inspectyn/releases/tag/v0.2.0).
