# Usage

Inspectyn provides two commands:

- `inspectyn`: native Go executable for `scan`, `recon`, `init`, `intel update`, and `inventory import`. No Node.js runtime is required.
- `inspectyn-js`: optional Node.js command for offline `review` and saved `report` rendering. Requires Node.js 22.13 or later.

The native 0.3.0 development version adds TLS connection details, cookie attribute checks, `--dns-details`, `--security-txt`, passive page analysis and technology identification, offline threat context from local KEV, EPSS and exploited-tech files, `intel update` to download KEV and EPSS, a local inventory, an attack-surface map, and dangling-DNS review candidates. Build from this source tree to use them; the published v0.2.0 release does not include these additions.

## Configuration

```sh
inspectyn init --target https://your-domain.com --out inspectyn.json
```

`init` writes configuration without making network requests. Omit `--target` to create an empty target list for editing.

```json
{
  "schemaVersion": 1,
  "targets": ["https://your-domain.com/"],
  "dns": true,
  "timeoutMs": 10000
}
```

| Field | Values |
| --- | --- |
| `schemaVersion` | Required; must be `1` |
| `targets` | 1–20 distinct targets |
| `dns` | Defaults to `true`; `false` skips SPF, DMARC, and MX queries |
| `dnsDetails` | Defaults to `false`; `true` also queries NS and the resolver's canonical name |
| `securityTxt` | Defaults to `false`; `true` adds one request for `/.well-known/security.txt`; scan only |
| `noBody` | Defaults to `false`; `true` skips [page analysis](#page-analysis-and-technologies) of the response already received |
| `intel` | Optional object with `kev`, `epss` and `feed` file paths and `maxAgeDays` (1–3650, default 14). See [threat context](#threat-context) |
| `timeoutMs` | 1,000–30,000 milliseconds per DNS/HTTPS phase; defaults to 10,000 |

```sh
inspectyn scan --config inspectyn.json --concurrency 4 --format json --out scan.json
```

`--timeout-ms` overrides the configured timeout. `--no-dns` skips mail-policy queries even when `dns` is `true`. Address lookups still run. Concurrency is a command-line option, not a JSON field: it accepts `1–16` and defaults to `4`. Checks for different hosts can run concurrently; checks for the same hostname are serialized.

`--dns-details` and `--security-txt` enable their respective checks. Use `--dns-details=false` or `--security-txt=false` to override an enabled configuration field. DNS details are independent of `--no-dns`. Recon rejects `securityTxt: true`; disable it explicitly when reusing a scan configuration.

`--no-body` disables page analysis. `--kev`, `--epss` and `--intel` add or replace the matching `intel` paths, `--intel-dir` sets them from a [cache directory](#updating-intelligence), and `--intel-max-age` sets `maxAgeDays`. Relative intel paths are resolved from the current working directory.

### Target files

Use `--list targets.txt` instead of `--target` or `--config`. Files must be UTF-8, with one target per line. Blank lines and lines beginning with `#` are ignored. At most 20 targets are accepted, and the file limit is 64 KiB.

```text
https://your-domain.com/
https://api.your-domain.com/health
```

For DNS recon, entries can be hostnames or HTTPS origins without paths:

```sh
inspectyn recon --list domains.txt --concurrency 4 --format json --out dns.json
```

### HTTPS scanning

```sh
inspectyn scan -u https://your-domain.com --format text
```

Scan targets must be HTTPS URLs on port 443 with fully qualified ASCII DNS hostnames. Use punycode for international domain names. IP literals, wildcards, credentials, query strings, and fragments are rejected. Endpoint paths are supported.

For each target, Inspectyn resolves its addresses, checks that every returned address is public, and pins one HTTPS connection to a selected address. It verifies the certificate and hostname, reads one response, then closes the connection. By default it reads up to 512 KiB of that response's body for [page analysis](#page-analysis-and-technologies); `--no-body` skips this. It does not follow redirects: a redirect's destination origin is recorded, but never requested. Response headers are capped at 32 KiB. Timeouts apply per DNS/HTTPS phase, not to the entire scan.

The verified connection supplies the leaf certificate's subject, issuer, validity dates, DNS names, serial number, SHA-256 fingerprint, signature and key algorithms, key size where available, negotiated TLS version and cipher suite, ALPN, and verified chain length. At most 64 DNS names are retained; truncation is marked. This describes the negotiated connection, not every TLS version or cipher the server supports.

Cookie checks inspect `Set-Cookie` headers on the returned response, including redirects and error responses. Reports retain names and flags for Secure, HttpOnly, SameSite, Domain presence, root Path, and Partitioned. They omit cookie values and raw headers. At most 64 cookies are assessed; malformed or ambiguous attributes leave the assessment incomplete. Missing flags are review prompts: Inspectyn does not know whether a cookie carries authentication state or needs JavaScript access.

### Page analysis and technologies

Page analysis uses the body of the response the scan already received. It makes no extra request, does not execute scripts, does not follow any reference, and never keeps the body. It runs on successful and error responses whose single `Content-Type` is HTML, XHTML, XML or plain text, reads at most 512 KiB, and skips compressed or redirect responses. The report records a status (`analyzed`, `truncated`, `skipped` with a reason, or `error`), the bytes read, the `generator` meta value, external script counts with and without `integrity`, and the third-party origins referenced by scripts, stylesheets, preconnect and preload links, frames and form actions. Only origins are kept; paths, queries, fragments and credentials are dropped. At most 100 origins are recorded.

Technologies are identified passively from the same response and the DNS answers: response headers such as `Server`, `X-Powered-By` and product-specific headers, cookie names (never values), the certificate issuer, page meta tags, script URLs, bounded body markers, and canonical-name, NS and MX suffixes. Each entry has an ID, name, category, an optional version, a confidence of `high`, `medium` or `low`, and up to eight evidence strings. The fingerprints are an embedded, versioned file (`internal/inspect/fingerprints.json`) covering web servers, frameworks, CMSs, JavaScript libraries, edge and VPN appliances, collaboration and mail products, CDNs, WAFs, hosting providers, DNS providers and mail providers.

A technology is an observation, not a vulnerability claim. Banners can be absent, generic or deliberately changed, and a version string does not show which fixes are installed.

### Threat context

```sh
inspectyn scan -u https://your-domain.com --kev known_exploited_vulnerabilities.json --epss epss_scores.csv
inspectyn scan --config inspectyn.json --intel exploited-tech.json --intel-max-age 7
```

Threat context matches observed technologies against local intelligence files. Scans never download them: supply your own, or let [`intel update`](#updating-intelligence) keep a cache. Supported inputs:

| Flag | File |
| --- | --- |
| `--kev` | CISA Known Exploited Vulnerabilities catalogue JSON (16 MiB limit) |
| `--epss` | FIRST EPSS CSV with `cve`, `epss` and `percentile` columns, optionally starting with the `#model_version:...,score_date:...` line (64 MiB limit) |
| `--intel` | `exploited-tech.v1` feed JSON from the companion threat intel project (32 MiB limit) |

Files are read and validated before any network activity; a malformed file stops the run with exit code `2`. Each source in the report records its kind, file name (not its directory), SHA-256, size, declared snapshot date, entry count and age. A source older than `maxAgeDays` is flagged stale but still used. An undated source is flagged as undated.

Matching uses each fingerprint's intel keys: KEV entries match when the vendor equals a known vendor name and the product contains a known product name, after lowercasing and removing punctuation. Feed entries match on CPE vendor and product, or on vendor and product names. EPSS scores are attached to matched CVEs only; EPSS alone cannot identify a product.

Each candidate records how it matched and an assessment:

| Assessment | Meaning |
| --- | --- |
| `in-range` | The observed version string falls inside an affected range from the feed. Fixes may be backported; confirm the deployed build. |
| `not-assessable` | No version was observed, or the intel has no version bounds. KEV lists products, not versions. |
| `outside-range` | The version string falls outside every supplied range. This does not show that the product is patched. |

Findings are grouped per target and technology:

| Rule | Severity | State | When |
| --- | --- | --- | --- |
| `INSPECTYN_EXPLOITED_TECH_VERSION_MATCH` | high | Needs review | At least one candidate is `in-range` |
| `INSPECTYN_EXPLOITED_TECH_EXPOSED` | medium | Needs review | Candidates exist but none could be version-assessed |
| `INSPECTYN_EXPLOITED_TECH_OUTSIDE_RANGE` | info | Observed | Every candidate is `outside-range` |

Threat context never makes a report incomplete. No candidates does not establish that an endpoint is free of exploited vulnerabilities. Example files with fictional entries are in `examples/threat/`.

### Updating intelligence

```sh
inspectyn intel update
inspectyn intel update --dir ./intel
inspectyn scan -u https://your-domain.com --intel-dir ./intel
```

`intel update` downloads the current CISA KEV catalogue and FIRST EPSS scores into a local cache. It is the only command that downloads intelligence, and it runs only when you run it. Without `--dir`, the cache is `inspectyn/intel` in your user cache directory: `%LocalAppData%` on Windows, `~/Library/Caches` on macOS, and `$XDG_CACHE_HOME` or `~/.cache` on Linux. The command prints the path.

| Source | Downloaded from | Published at | Terms |
| --- | --- | --- | --- |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) |
| FIRST EPSS | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | [EPSS data](https://www.first.org/epss/data) | Published freely to the community; the page names no licence |

Both URLs were checked against those pages on 2026-12-10. Each update sends one request per source, plus the EPSS redirect to that day's file, with an `Inspectyn/<version>` user agent. The requests say nothing about your targets. Standard proxy environment variables apply.

Downloads use verified HTTPS, stop after two minutes, and stay on the official host: a redirect anywhere else is refused. They have the same size limits as the files above. A file replaces the cached copy only after the loader that scans use has accepted it and found at least one entry, and the swap is atomic. If one source fails, its cached copy stays, the other still updates, and the command exits `2`.

The cache holds:

| File | Contents |
| --- | --- |
| `known_exploited_vulnerabilities.json` | KEV catalogue, as downloaded |
| `epss_scores.csv` | EPSS scores, decompressed |
| `exploited-tech.json` | Optional `exploited-tech.v1` feed. `intel update` doesn't download or change it; copy it here yourself |
| `manifest.json` | For each download: source URL, time retrieved, SHA-256, size, entry count and snapshot date |

The manifest's SHA-256 and size describe the file in the cache, so they match the source a scan report records. The manifest is a record of downloads; scans don't read it.

`--intel-dir` loads all of these through the usual limits and staleness checks. It needs both KEV and EPSS, and includes the feed when it's there. `--kev`, `--epss` and `--intel` override individual files.

### Attack-surface map

Every scan and recon report includes a `surface` graph built from evidence already in the report. Nodes are configured hosts, addresses, DNS aliases, nameservers, mail exchangers, certificates, names listed in certificates, providers (CDN, WAF, hosting, DNS, mail and certificate providers), other technologies, and third-party or redirect origins. Edges describe how they relate, such as `resolves-to`, `presents`, `covers`, `served-by`, `runs`, `loads-from` and `redirects-to`. A summary counts each type, and highlights call out shared certificates, certificates that name many hosts outside the run, dangling-DNS candidates and pages with many third-party origins.

Related names from certificates, DNS answers, redirects and page references are recorded as related assets. They are never added to the targets or contacted. The map is limited to 1,500 nodes and 4,000 edges; `truncated` marks a limit. Text and Markdown reports list relationships; HTML reports also draw a static map.

### Dangling-DNS candidates

`INSPECTYN_DNS_DANGLING_CANDIDATE` flags a hostname that may point at an unclaimed resource. It needs one of:

- the response matches a provider's page for a missing or unclaimed resource, such as GitHub Pages, Heroku, Amazon S3, Shopify or Fastly (high);
- the canonical name points at a provider where unclaimed-resource takeovers have been reported and no A or AAAA address was returned (high);
- the canonical name points at such a provider and the TLS certificate does not cover the hostname (medium).

Canonical-name evidence needs `--dns-details`. The finding is a review candidate: the provider resource is not contacted, claimed or verified. Go's resolver does not return a canonical name whose target does not exist, so some dangling records only show as missing addresses.

### security.txt

```sh
inspectyn scan -u https://your-domain.com --security-txt
```

This opt-in check sends one extra GET to the same origin's `/.well-known/security.txt`, using the already validated address and a separate HTTPS phase deadline. It does not follow redirects, try a root-path fallback, or contact any listed URI. The body is limited to 64 KiB.

Checks cover status, UTF-8 plain text, Contact presence and URI syntax, one parseable Expires field, expiry, and whether a supplied Canonical field includes the requested URL. Missing files are informational review items. Redirects, unsupported responses, nonmatching Canonical fields, and clear-signed files leave the assessment unresolved. OpenPGP signatures and contact channels are not verified; this is a subset of [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116.html), not a full compliance check. Reports retain the request URL, status, contact count, expiry, canonical flags, and issue codes, not the body or contact URIs.

### DNS recon

```sh
inspectyn recon -u example.com
```

Recon queries A, AAAA, SPF, DMARC, and MX records for the exact configured names. It does not connect to any returned address, enumerate subdomains, or request an HTTPS endpoint. `--no-dns` skips the three mail-record queries.

Use `--dns-details` to also query NS and the resolver's canonical name. The `cname` observation is the final canonical name supplied by the resolver, not a raw CNAME record set or a complete alias chain. An unchanged canonical name is represented by an empty record list. An absent NS answer at a service hostname does not establish whether the parent zone has name servers. Returned names are never added as targets.

DNS observations come from the machine's configured resolver. They are not independent authoritative-zone verification. A lookup failure is distinct from an absent record and leaves the report incomplete.

### Check coverage

| Area | Coverage |
| --- | --- |
| TLS | Certificate verification, hostname match, expiry, leaf certificate and negotiated connection details |
| HTTP | HSTS, content-type protection, CSP presence, and selected framing-policy checks |
| Cookies | Attribute metadata and selected Secure, HttpOnly, SameSite and prefix checks; no values retained |
| security.txt | Optional bounded request; selected format, required-field, expiry and Canonical checks |
| A/AAAA | Addresses returned for the configured hostname |
| SPF | Direct record presence, duplicates, and selected syntax/fallback checks |
| DMARC | Direct record presence, duplicates, and selected policy checks |
| MX | Records returned for the configured hostname |
| NS / canonical name | Optional resolver queries for the exact configured hostname; no enumeration |
| Page | Bounded analysis of the response already received; origins, generator and script counts; body not retained |
| Technologies | Passive identification from headers, cookie names, certificate issuer, page markers and DNS suffixes |
| Threat context | Optional matching against local KEV, EPSS and exploited-tech files; candidates, not vulnerability claims |
| Surface map | Graph of related assets from existing evidence; nothing added to scope |
| Dangling DNS | Review candidates from provider fingerprints, canonical names, missing addresses and certificate mismatch |

SPF is queried at the exact target hostname; DMARC at `_dmarc.<hostname>`. Parent-domain DMARC inheritance and recursive SPF mechanisms are not evaluated. A missing direct record does not establish the effective mail policy or whether a hostname sends mail.

Header presence does not establish policy strength. HTTP checks describe the returned response, including error pages and redirects. Inspectyn does not crawl, discover hosts, follow redirects or page references, scan other ports, authenticate to applications, connect to private endpoints, or execute exploits. Only `intel update` downloads intelligence.

## Inventory

```sh
inspectyn scan -u https://your-domain.com --format json --out scan.json
inspectyn inventory import scan.json
inspectyn inventory import january.json february.json --db ./inventory.db
```

`inventory import` records what saved JSON reports saw in a local SQLite database. It reads `scan` and `recon` reports from this version, from 0.2.0 and earlier, and from `inspectyn-js scan`. Markdown, HTML and review reports aren't accepted.

Importing contacts nothing and approves nothing. Each hostname in a report, and the domain it belongs to, becomes a candidate. That includes names from certificates, DNS answers and redirects, so expect some that belong to other companies. Reviewing candidates, and checking the ones you approve, come in a later version; see the [design note](asm.md).

| Recorded | Examples |
| --- | --- |
| Objects | Hosts, apex domains, addresses, certificates, technologies, providers, vulnerability candidates, third-party origins |
| Links between them | `resolves-to`, `part-of`, `presents`, `covers`, `runs`, `affected-by` |
| Properties | Response status and headers, cookie attributes, SPF and DMARC, TLS version, certificate dates, KEV and EPSS data |

Every property keeps where it came from, when it was first and last confirmed, and the run that confirmed it. Values that change are all kept. Reports can be imported in any order and more than once: an older report never replaces a newer value. A check that failed records nothing. Findings aren't imported yet.

Without `--db`, the database is `inspectyn/inspectyn.db` in your user data directory: `%LocalAppData%` on Windows, `~/Library/Application Support` on macOS, and `$XDG_DATA_HOME` or `~/.local/share` on Linux. The command prints the path. It is one file, so copying it while nothing is running is a backup. In the container, mount a writable directory and pass `--db`.

A report is refused whole if its times are invalid or in the future, if an observation's hostname doesn't match its URL, or if it names more than 10,000 objects. Entries that aren't valid hostnames, such as certificate wildcards, are left out. The exit code is `0` if every report was imported and `2` if any failed; the others are still imported.

## Offline reviews

Install the JavaScript command from the repository root:

```sh
npm install --global .
```

There is no published npm package. Without global installation, replace `inspectyn-js` with `node bin/inspectyn-js.mjs`. All review commands below read local files and make no network requests.

### HTTP baseline

```sh
inspectyn-js review http-baseline --input examples/headers.json
```

Accepts JSON observations with `url`, `headers`, and optional `observedAt`. Headers can be an object or an array of `{ "name": "...", "value": "..." }` entries. Checks cover HSTS, enforced CSP on HTML responses, and `X-Content-Type-Options`. Missing scheme or response context can leave a check **Not assessable**. Report-only CSP does not count as enforcement.

### Nuclei results

```sh
inspectyn-js review nuclei-review --input examples/nuclei.json --fail-on none
```

Accepts HTTP Nuclei JSON objects, arrays, or JSONL. Negative matcher events and errors are counted and excluded. Positive observations are grouped by template, service origin, matcher, CVE IDs, and reported severity. Counts and first/latest supplied dates remain in the report. Imported matches are review candidates; no template is executed.

### KEV matching

```sh
inspectyn-js review kev-match --input examples/nuclei.json --catalog examples/kev.json --fail-on none
```

Matches exact CVE IDs against the supplied catalogue's `vulnerabilities` array and retains `catalogVersion` and `dateReleased`. A nonmatch means the ID was absent from that snapshot. Findings without a CVE ID retain unknown KEV status. The catalogue is not downloaded or authenticated.

### CVE applicability

```sh
inspectyn-js review cve-applicability --input examples/inventory.json --advisory examples/advisory.json --fail-on none
```

Inventory rows supply `asset`, `vendor`, `product`, `version`, `source`, and `observedAt`. The advisory must be a published CVE Record in format 5.0, 5.1, or 5.2.

The comparison uses case-insensitive exact vendor/product identity and explicit exact-version CNA entries. An affected entry produces **Needs review**. An unaffected entry applies only to that advisory and observation. Version ranges, platform/module qualifiers, transitions, conflicts, and incomplete inventory remain **Not assessable**. Default status and ADP entries are not used to infer applicability.

CVE candidates have unknown severity. An enabled severity gate therefore returns `2` for actionable candidates. `--fail-on none` disables that gate but still returns `2` for incomplete evidence or errors. A candidate does not establish exploitability.

### Input limits

| Input | Limit |
| --- | --- |
| Evidence or CVE Record | 2 MiB |
| Evidence observations | 500 per review |
| KEV catalogue | 8 MiB and 20,000 entries |
| Saved report | 10 MiB |
| Configuration or target list | 64 KiB |

Inputs must be regular UTF-8 files; stdin and named pipes are not accepted. Supplied evidence and intelligence are not authenticated. Files in `examples/` are fictional fixtures, including examples that use a real CVE ID to demonstrate matching. Fixture files are not automatically identified by the CLI.

## Reports

Native `scan` and `recon`, and JavaScript `review` and `report`, support `--format text|json|markdown|html`, `--out`, and `--fail-on`. Defaults are text on stdout and a `high` severity threshold.

```sh
inspectyn scan -u https://your-domain.com --format json --out scan.json
inspectyn-js report scan.json --format html --out scan.html
inspectyn-js report scan.json --format markdown --out scan.md
```

Save JSON to render another format later. `inspectyn-js report` validates the saved schema and reapplies the selected exit gate. HTML reports contain their own styling without scripts or external assets. `--out` exclusively creates a file and refuses to overwrite an existing path.

Exit `0` means completed processing with a passed or disabled gate. Exit `1` means an actionable finding meets the threshold. Exit `2` means invalid input, an error, incomplete evidence, or unknown actionable severity with a gate enabled. **Observed** and **Not applicable** findings do not trigger severity gates; **Not assessable** findings return `2` even with `--fail-on none`.

The report's `complete` field describes evidence processing separately from severity gating. A complete report can have an unknown-severity candidate that prevents a threshold decision. Reports can still be saved when a command returns `1` or `2`.

## Docker

Build the native image from the repository root:

```sh
docker build -t inspectyn .
docker run --rm inspectyn --help
docker run --rm inspectyn recon -u example.com --format json > dns.json
docker run --rm inspectyn scan -u https://your-domain.com --format json > scan.json
```

The native image contains the Go binary and runs as UID `65532`; Node.js is not included. It uses a scratch runtime with a CA bundle for TLS verification.

Build the separate image for offline reviews:

```sh
docker build -f Dockerfile.review -t inspectyn-review .
docker run --rm --network none inspectyn-review review http-baseline --input /opt/inspectyn/examples/headers.json --format json > report.json
```

Mount your working directory read-only to review your own evidence:

```sh
docker run --rm --network none --mount "type=bind,source=${PWD},target=/work,readonly" inspectyn-review review http-baseline --input headers.json --format html > report.html
```

The review image uses Node.js and runs as the non-root `node` user. Both images write to stdout in these examples, so the containers need no write access to mounted files. Host shell redirection can overwrite files; exclusive output protection applies only to `--out`.

On Windows PowerShell 5.1, use `| Out-File -Encoding utf8 report.json` instead of `> report.json` to save UTF-8 JSON.

## Data handling

Inspectyn has no telemetry or hosted storage. Offline reviews stay on the machine running them. Live scans contact the configured endpoint and DNS resolver. DNS recon contacts the resolver without connecting to the named endpoints. `intel update` contacts `www.cisa.gov` and `epss.empiricalsecurity.com`, and sends nothing about your targets. `inventory import` contacts nothing.

The inventory database holds what the imported reports held, for every host, in one file that isn't encrypted. Inspectyn creates it readable only by you, where the system supports that, and never sends it anywhere. Treat it like the reports.

Normalized reviews exclude raw request/response bodies, replay commands, complete templates, and URL credentials, paths, and queries. Accepted titles and source labels remain supplied text. Scan and recon reports retain target names, selected headers, DNS observations, certificate metadata, cookie names and attribute flags, security.txt assessment metadata when requested, page analysis metadata (third-party origins, generator, script counts), technology evidence strings (including identifying header values such as `Server`), redirect destination origins, intel file names and hashes, and the surface map. Cookie values, raw Set-Cookie headers, response bodies, security.txt bodies, contact URIs, and the paths and queries of referenced or redirect URLs are not retained. Apply appropriate access controls to reports before sharing them.

### Compatibility

`inspectyn-js report` reads schema-version-1 reports from Inspectyn and the former Spectyn name, including native `scan` and `recon` reports. Existing report provenance is preserved, and saved reports are rendered with the rule IDs they contain.

#### Rule ID aliases (0.3.0)

From 0.3.0, native and JavaScript scan rules use the `INSPECTYN_` prefix. Reports produced by 0.2.0 and earlier used `SPECTYN_`. If you filter, suppress or track findings by rule ID, map the old IDs to the new ones below. Only the prefix changed; meaning, severity and state are unchanged. Cookie and security.txt rules were introduced with the `INSPECTYN_` prefix and have no alias.

| 0.2.0 and earlier | 0.3.0 and later |
| --- | --- |
| `SPECTYN_CONTENT_TYPE_UNASSESSED` | `INSPECTYN_CONTENT_TYPE_UNASSESSED` |
| `SPECTYN_CSP_MISSING` | `INSPECTYN_CSP_MISSING` |
| `SPECTYN_DMARC_INVALID` | `INSPECTYN_DMARC_INVALID` |
| `SPECTYN_DMARC_MONITORING` | `INSPECTYN_DMARC_MONITORING` |
| `SPECTYN_DMARC_MULTIPLE` | `INSPECTYN_DMARC_MULTIPLE` |
| `SPECTYN_DMARC_NOT_OBSERVED` | `INSPECTYN_DMARC_NOT_OBSERVED` |
| `SPECTYN_DMARC_TEST_MODE` | `INSPECTYN_DMARC_TEST_MODE` |
| `SPECTYN_DNS_CHECK_INCOMPLETE` | `INSPECTYN_DNS_CHECK_INCOMPLETE` |
| `SPECTYN_FRAMING_POLICY_BROAD` | `INSPECTYN_FRAMING_POLICY_BROAD` |
| `SPECTYN_FRAMING_POLICY_MISSING` | `INSPECTYN_FRAMING_POLICY_MISSING` |
| `SPECTYN_HSTS_DISABLED` | `INSPECTYN_HSTS_DISABLED` |
| `SPECTYN_HSTS_INVALID` | `INSPECTYN_HSTS_INVALID` |
| `SPECTYN_HSTS_MISSING` | `INSPECTYN_HSTS_MISSING` |
| `SPECTYN_HTTP_ERROR_RESPONSE` | `INSPECTYN_HTTP_ERROR_RESPONSE` |
| `SPECTYN_HTTP_REDIRECT` | `INSPECTYN_HTTP_REDIRECT` |
| `SPECTYN_NOSNIFF_MISSING_OR_INVALID` | `INSPECTYN_NOSNIFF_MISSING_OR_INVALID` |
| `SPECTYN_SPF_ALLOW_ALL` | `INSPECTYN_SPF_ALLOW_ALL` |
| `SPECTYN_SPF_IMPLICIT_NEUTRAL` | `INSPECTYN_SPF_IMPLICIT_NEUTRAL` |
| `SPECTYN_SPF_INVALID` | `INSPECTYN_SPF_INVALID` |
| `SPECTYN_SPF_MULTIPLE` | `INSPECTYN_SPF_MULTIPLE` |
| `SPECTYN_SPF_NOT_OBSERVED` | `INSPECTYN_SPF_NOT_OBSERVED` |
| `SPECTYN_SPF_SOFT_POLICY` | `INSPECTYN_SPF_SOFT_POLICY` |
| `SPECTYN_TLS_EXPIRED` | `INSPECTYN_TLS_EXPIRED` |
| `SPECTYN_TLS_EXPIRING` | `INSPECTYN_TLS_EXPIRING` |
| `SPECTYN_TLS_EXPIRY_UNKNOWN` | `INSPECTYN_TLS_EXPIRY_UNKNOWN` |
| `SPECTYN_TLS_INVALID` | `INSPECTYN_TLS_INVALID` |

The offline review workflows keep their `spectyn.*` rule IDs and the `spectyn-evidence/1.0` ruleset.

The JavaScript `init` and `scan` commands remain available as `inspectyn-js init` and `inspectyn-js scan`. They keep the earlier sequential implementation and do not accept the native `--list`, `--concurrency`, `--dns-details`, `--security-txt`, or `recon` interface. Saved native reports retain their added metadata when rendered by `inspectyn-js report`.

Results cover only the supplied evidence and requested checks. No findings does not establish that a target is secure.
