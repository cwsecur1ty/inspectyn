<div align="center">

<h1>Inspectyn</h1>
<p><strong>External exposure checks with threat context</strong></p>

[![CI](https://github.com/cwsecur1ty/inspectyn/actions/workflows/ci.yml/badge.svg)](https://github.com/cwsecur1ty/inspectyn/actions/workflows/ci.yml)
[![Go >=1.26](https://img.shields.io/badge/Go-%3E%3D1.26-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

<p>
  <a href="#install">Install</a> &bull;
  <a href="#usage">Usage</a> &bull;
  <a href="#options">Options</a> &bull;
  <a href="#evidence-review">Evidence Review</a> &bull;
  <a href="docs/usage.md">Documentation</a>
</p>

</div>

Inspectyn answers three questions about endpoints you are authorized to assess: what is exposed, whether any of it is being actively exploited, and how it connects to the rest of your attack surface. It does this passively, from one HTTPS response per endpoint and DNS, and never overclaims: every result is an observation, a review candidate, or an explicit gap.

- **Exposure checks**: TLS certificates and connection details, HTTP security headers, cookie attributes, SPF, DMARC, MX, NS and canonical names, and `security.txt`.
- **Technology identification**: products, frameworks, edge appliances, CDNs, WAFs and hosting providers, identified from headers, cookie names, certificate issuers, page markers and DNS. The response body is read once, up to 512 KiB, and never kept.
- **Threat context**: matches what was observed against your local CISA KEV, FIRST EPSS and `exploited-tech.v1` files, compares versions with affected ranges where the intel has them, and records each source's hash and age. Scans read local files only; `inspectyn intel update` downloads KEV and EPSS when you ask for them.
- **Attack-surface map**: hosts, addresses, aliases, certificates and the other names they cover, providers, technologies, third-party script origins and redirect destinations, as a graph. Related assets are recorded, never scanned.
- **Dangling-DNS candidates**: hostnames whose canonical name, missing address, certificate mismatch or response suggests an unclaimed provider resource.

The native Go binary handles scanning, DNS recon and threat context. The optional local web console runs scans from a browser and draws the surface map. The optional JavaScript command handles offline evidence review and saved reports. Scanning does not require Node.js.

The local 0.3.0 development version adds these capabilities, certificate details, cookie checks, optional NS and canonical-name lookups, the `security.txt` check and the web console. They are not included in the published v0.2.0 release. See the [changelog](CHANGELOG.md).

## Install

Download a binary from [Releases](https://github.com/cwsecur1ty/inspectyn/releases/latest), or install with Go **1.26 or later**:

```sh
go install github.com/cwsecur1ty/inspectyn/cmd/inspectyn@latest
inspectyn --help
```

To build from source:

```sh
git clone https://github.com/cwsecur1ty/inspectyn.git
cd inspectyn
go build -o inspectyn ./cmd/inspectyn
./inspectyn --help
```

On Windows, use `go build -o inspectyn.exe ./cmd/inspectyn` and run `./inspectyn.exe`. Ensure the Go binary directory is on `PATH` when using `go install`.

## Usage

Look up records for an exact hostname:

```sh
inspectyn recon -u example.com
```

Check an HTTPS endpoint you are authorized to assess:

```sh
inspectyn scan -u https://your-domain.com
```

Read up to 20 targets from a file, one per line:

```sh
inspectyn scan --list targets.txt --concurrency 4 --format json --out scan.json
```

Save a configuration for repeated runs:

```sh
inspectyn init --target https://your-domain.com --out inspectyn.json
inspectyn scan --config inspectyn.json --format html --out scan.html
```

`scan` checks one response per public HTTPS endpoint on port 443. Certificate details, cookie attributes, technologies and page references are collected from that response; a redirect's destination is recorded but not requested. `recon` queries A, AAAA, SPF, DMARC, and MX records for exact names without connecting to the endpoints. Neither command enumerates hosts, crawls, follows redirects, downloads intelligence, or runs exploits.

Add threat context. `intel update` downloads CISA KEV and FIRST EPSS into a local cache and prints where it is; scans then read that cache:

```sh
inspectyn intel update --dir ./intel
inspectyn scan -u https://your-domain.com --dns-details --intel-dir ./intel
```

To use files you downloaded yourself, pass `--kev`, `--epss` or `--intel` instead. See [updating intelligence](docs/usage.md#updating-intelligence).

Keep what scans find in a local inventory. Importing a saved JSON report contacts nothing; the hosts in it are recorded as candidates for you to review:

```sh
inspectyn inventory import scan.json
```

See [the inventory](docs/usage.md#inventory).

Include additional DNS records and request the origin's `/.well-known/security.txt`:

```sh
inspectyn scan -u https://your-domain.com --dns-details --security-txt
inspectyn recon -u your-domain.com --dns-details
```

The `security.txt` option makes one additional HTTPS request per target. Cookie values and the file's contents are not included in reports. See [coverage and limits](docs/usage.md#check-coverage).

## Options

| Option | Description |
| --- | --- |
| `--target`, `-u` | One HTTPS URL; `recon` also accepts a hostname |
| `--list`, `-l` | UTF-8 target file, one entry per line |
| `--config` | JSON configuration instead of `--target` or `--list` |
| `--concurrency` | Concurrent targets, `1–16`; default `4`, with one check per hostname |
| `--timeout-ms` | DNS/HTTPS phase timeout, `1000–30000`; default `10000` |
| `--no-dns` | Skip SPF, DMARC, and MX queries; address resolution still runs |
| `--dns-details` | Also query NS and the resolver's canonical name |
| `--security-txt` | Check `/.well-known/security.txt`; scan only, one extra request |
| `--no-body` | Skip page analysis of the response already received |
| `--kev` | Local CISA KEV catalogue JSON for threat context |
| `--epss` | Local FIRST EPSS CSV for threat context |
| `--intel` | Local `exploited-tech.v1` feed JSON for threat context |
| `--intel-dir` | Directory kept by `intel update`; loads KEV, EPSS and any `exploited-tech.json` in it |
| `--intel-max-age` | Days before an intel snapshot is flagged stale, `1–3650`; default `14` |
| `--format` | `text`, `json`, `markdown`, or `html`; default `text` |
| `--out` | Write a new file instead of stdout |
| `--fail-on` | `info`, `low`, `medium`, `high`, `critical`, or `none`; default `high` |
| `--db` | Inventory file for `inventory import` |
| `--help`, `-h` | Show help |
| `--version`, `-v` | Show version |

Use exactly one of `--target`, `--list`, or `--config` for `scan` and `recon`. `init` accepts `--target` and `--out`; `intel update` accepts `--dir`; `inventory import` accepts `--db`. Files written with `--out` are never overwritten.

## Evidence Review

Install the optional JavaScript command from the repository root. It requires Node.js **22.13 or later** and has no npm dependencies:

```sh
npm install --global .
inspectyn-js review http-baseline --input examples/headers.json
```

There is no published npm package. Without installation, use `node bin/inspectyn-js.mjs`. On Windows PowerShell, use `npm.cmd` and `inspectyn-js.cmd` if the script wrappers are blocked.

| Workflow | Input |
| --- | --- |
| `http-baseline` | HTTP observations with response headers |
| `nuclei-review` | Existing HTTP Nuclei results |
| `kev-match` | Nuclei results + supplied KEV catalogue |
| `cve-applicability` | Inventory + supplied CVE Record |

These workflows run offline. They do not execute Nuclei templates or authenticate supplied intelligence. Bundled examples are fictional fixtures. See [review commands and matching limits](docs/usage.md#offline-reviews).

Native scans produce all four report formats directly. To convert a saved JSON report later:

```sh
inspectyn-js report scan.json --format html --out scan.html
```

## Optional Local Web Interface

The local `inspectyn-web` console runs native `scan` and `recon` commands from a browser, with findings, a threat context view, an interactive attack-surface map, raw observations, cancellation, and report downloads. Build it separately and run it alongside the CLI; no Node.js or frontend build is required.

```sh
./inspectyn-web --cli ./inspectyn --kev known_exploited_vulnerabilities.json --epss epss_scores.csv
```

It listens only on `127.0.0.1`, retains recent jobs in memory, and preserves the CLI's public HTTPS and exact-name DNS scope. This addition is not part of the published v0.2.0 release. See [local web setup and boundaries](docs/web.md).

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Processing completed and the severity gate passed or was disabled |
| `1` | An actionable finding meets the selected severity threshold |
| `2` | An error, incomplete evidence, or unknown actionable severity prevents a gate decision |

**Observed** and **Not applicable** findings do not trigger the gate. **Not assessable** findings return `2`. Unknown severity is not ranked; an actionable CVE candidate with unknown severity returns `2` when a gate is enabled.

`--fail-on none` disables severity gating, including unknown-severity gating. Errors and incomplete evidence still return `2`. Reports can be saved successfully with exit `1` or `2`. No findings does not establish that an endpoint is secure.

## Documentation

- [Configuration, check coverage, and limits](docs/usage.md#configuration)
- [Page analysis, threat context, surface map and dangling DNS](docs/usage.md#page-analysis-and-technologies)
- [Updating intelligence](docs/usage.md#updating-intelligence)
- [Inventory](docs/usage.md#inventory)
- [Offline reviews](docs/usage.md#offline-reviews)
- [Docker](docs/usage.md#docker)
- [Data handling and compatibility](docs/usage.md#data-handling)
- [Optional local web interface](docs/web.md)
- [Attack surface management design note](docs/asm.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

## License

[MIT](LICENSE). Commercial use, modification, and redistribution are permitted under its terms. The executables also include modules under [their own licences](THIRD_PARTY_NOTICES.md). Assess only endpoints you own or are authorized to test.
