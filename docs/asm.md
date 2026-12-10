# Attack surface management: design note

Status: proposed on 2026-12-10. `inspectyn intel update` and `--intel-dir` are built; everything else here is a design for review. The [open questions](#open-questions) need a decision before the inventory is built.

Inspectyn today checks endpoints you list. This note turns it into an attack surface management (ASM) tool: you name what you own, it finds related names from public sources, you approve what may be checked, and it keeps an inventory that it re-checks and reports changes to.

The loop is seed, discover, approve, sweep, review changes.

| Step | Adds |
| --- | --- |
| A1 | This note |
| A2 | `intel update` and `--intel-dir` |
| A3 | Inventory database and report import |
| A4 | Seeds, passive discovery and the approval queue, with the safety tests |
| A5 | Sweeps and the change feed |
| A6 | Web console rebuild |

## Decisions

Made on 2026-12-10:

- **D4 revised: discovery is allowed, but only passively.** Candidates come from certificate transparency (crt.sh), DNS answers for names already known, RDAP for address ownership, and names seen in our own sweeps. No DNS brute-forcing and no port scans.
- **Approval gate.** A discovered object is a candidate. Nothing sends an HTTPS or TLS request to a host until it is approved. Subdomains of an approved apex domain are approved automatically; new apex domains and netblocks are always held for review. Every approval records who, when and why.
- **D3 revised: `inspectyn intel update` downloads CISA KEV and FIRST EPSS** into a local cache with a manifest. Scans still read only local files and never fetch during a run.
- **Passive-plus still holds.** Sweeps run the existing checks on approved hosts and nothing intrusive.
- **The web console doesn't change** until a design direction is approved.

## Objects and links

An object is one thing in the inventory, identified by its type and a natural key. Its short ID is for people to type and refer to.

| Type | ID | Natural key | Main properties |
| --- | --- | --- | --- |
| Apex domain | `DOM-0001` | Registrable domain name | Seed or discovered, nameservers, mail exchangers |
| Host | `HST-0193` | Fully qualified hostname | Last response, headers, cookies, email policy |
| Address | `IP-0061` | IPv4 or IPv6 address | Public or not, owner |
| Netblock | `NET-0004` | CIDR prefix | Holder, registry, registry handle |
| ASN | `ASN-0002` | AS number | Holder |
| Certificate | `CRT-0027` | SHA-256 fingerprint | Issuer, names, validity dates |
| Technology | `TEC-0011` | Fingerprint ID, such as `nginx` | Category |
| Vulnerability | `VUL-0008` | CVE ID | KEV date, ransomware use, EPSS |
| Provider | `PRV-0005` | Provider fingerprint ID | Role: CDN, hosting, DNS, mail |
| Third-party origin | `ORI-0014` | HTTPS origin | Origin only, never a path |

IDs count up per type, pad to four digits, and grow past `9999`. They are never reused, even after an object is gone. They belong to one database: the same host can have a different ID in another. An ID is only a label, so `ASN-0002` is the second ASN recorded, not AS2.

Only certificates that a sweep saw presented become objects. crt.sh reports certificates without a fingerprint, and a busy domain has thousands, so a certificate found there is recorded as evidence for a hostname instead.

Links join two objects. They reuse the relations in today's surface map (`resolves-to`, `presents`, `covers`, `delegated-to`, `mail-via`, `served-by`, `runs`, `loads-from`, `redirects-to` and so on) and add four:

| Link | From | To |
| --- | --- | --- |
| `part-of` | Host | Apex domain |
| `in-netblock` | Address | Netblock |
| `announced-by` | Netblock | ASN |
| `affected-by` | Technology on a host | Vulnerability candidate |

A fact about a pair belongs to the link. The nginx version on one host is a property of that host's `runs` link, because another host may run a different version. `affected-by` starts from a `runs` link for the same reason, and stays a candidate: it doesn't claim the host is vulnerable.

## Provenance

Every property value records:

- **source**: `ct`, `dns`, `rdap`, `sweep`, `intel`, `rule` or `manual`
- **when** it was first and last confirmed
- **run**: the run that last saw it

Two sources that disagree are both kept. The inventory shows a manual value first, then the one confirmed most recently. A lookup that fails confirms nothing and removes nothing.

## Lifecycle

| State | Meaning | DNS lookups | HTTPS and TLS |
| --- | --- | --- | --- |
| Candidate | Found, waiting for review | Yes | Never |
| Approved | Cleared by a person or a rule | Yes | Yes, in sweeps |
| Ignored | Reviewed and left out; rediscovery doesn't bring it back | No | Never |
| Gone | Was approved, then stopped resolving | Yes, to notice a return | Never |

DNS lookups go through your resolver, which may ask the domain's own nameservers. That is the most a candidate's owner can notice: nothing connects to the host itself.

**Approval.** Each approval stores who (the operating system account), when, and why (a typed reason, or the rule that matched). The history is append-only.

**Rules.**

| Rule | Default | Can be changed |
| --- | --- | --- |
| `approve-subdomains`: approve hosts under an approved apex domain | On | Yes, globally or per apex |
| `hold-apex`: hold every new apex domain | On | No |
| `hold-netblock`: hold every new netblock | On | No |

Approving a netblock only labels its addresses as yours. Inspectyn doesn't check hosts by address, sweep a range or walk reverse DNS.

**Gone.** An approved host that fails DNS for three sweeps in a row becomes gone. Tenable calls its version of this setting [asset max age](https://docs.tenable.com/release-notes/Content/attack-surface-management/2025.htm). Three details keep it safe:

- Only a definite answer counts: the name doesn't exist, or has no address. Timeouts and server failures don't.
- At most one failure counts per day, and none count from a sweep where every host failed, because that points at the resolver.
- A gone host that resolves again returns as a candidate. The name may have changed hands.

## Storage

One SQLite file, opened through a pure-Go driver so that release builds stay CGO-free. `--db` overrides the default path:

| System | Default |
| --- | --- |
| Windows | `%LocalAppData%\inspectyn\inspectyn.db` |
| macOS | `~/Library/Application Support/inspectyn/inspectyn.db` |
| Linux | `$XDG_DATA_HOME/inspectyn/inspectyn.db`, or `~/.local/share/inspectyn/inspectyn.db` |

Tables:

| Table | Holds |
| --- | --- |
| `meta` | Schema version |
| `runs` | Each discover, sweep or import: start, finish, whether it completed, tool version |
| `objects` | ID, type, natural key, state, first and last seen |
| `links` | From, to, relation, first and last seen |
| `properties` | One row per owner, name, value and source, with its confirmation dates and run |
| `approvals` | Append-only history of approve, ignore and revoke |
| `rules` | Rule settings |
| `findings` | Rule ID, host, state (open or closed), the runs that opened and closed it |
| `changes` | Append-only change feed |
| `lookups` | Cached crt.sh and RDAP answers with expiry times |

The database uses SQLite's rollback journal, not WAL, so it stays one file between runs. A run takes a lock, so a scheduled sweep can't overlap a manual one. Foreign keys are on. The file is created readable only by its owner, because it's a map of everything you run.

### Driver

Both candidates built for all six release targets without CGO on 2026-12-10:

| | `modernc.org/sqlite` v1.64.0 | `github.com/ncruces/go-sqlite3` v0.39.0 |
| --- | --- | --- |
| Licence | BSD-3-Clause | MIT |
| Added binary size | 4.4–4.9 MB | 6.1–6.6 MB |
| Third-party modules linked | 8, all BSD or MIT | 4, all BSD, MIT or MIT-0 |
| SQLite version | 3.54.1 | 3.55.0 |
| Minimum Go | 1.26 | 1.26 |

**Recommended: `modernc.org/sqlite`**, the smaller binary. Either driver has two consequences:

- The minimum Go version rises from 1.24 to 1.26, including in CI. Go supports only its [two newest major releases](https://go.dev/doc/devel/release#policy), now 1.26 and 1.27.
- Release archives need a third-party notices file. They ship only Inspectyn's own licence today, and these licences require their notices to travel with the binary.

## Change feed

| Change | Recorded when |
| --- | --- |
| `object-added`, `object-gone`, `object-returned` | An object enters the inventory, or a host's state changes |
| `property-changed` | A value differs from the last confirmed one; both are kept |
| `link-added`, `link-removed` | A relation appears, or is missing from a sweep that did observe its host |
| `finding-opened`, `finding-closed` | A finding first appears, or is missing from a completed check of that host |
| `kev-match` | A technology on an approved host newly matches a KEV entry, because the host changed or the catalogue did |

A finding keeps its identity across sweeps through its rule ID, host and, for threat findings, technology. An incomplete check never closes a finding or removes a link.

CDN addresses rotate constantly. Address changes on hosts behind a known CDN are recorded but left out of the default `changes` view.

## Commands

| Command | Does | Contacts |
| --- | --- | --- |
| `seed add`, `seed list`, `seed remove` | Manages the apex domains and netblocks you own. Adding one approves it | Nothing |
| `discover` | Finds candidates | crt.sh, RDAP, DNS |
| `queue list`, `queue approve`, `queue ignore` | Reviews candidates | Nothing |
| `rules list`, `rules set` | Shows or changes approval rules | Nothing |
| `sweep` | Runs the existing checks on approved hosts and records what changed | DNS, approved hosts |
| `changes --since 7d` | Shows the change feed | Nothing |
| `inventory import report.json` | Loads saved JSON reports. Everything in them arrives as a candidate | Nothing |
| `intel update` | Refreshes KEV and EPSS | CISA, FIRST |

`scan`, `recon` and `init` don't change. `sweep` isn't bound by the 20-target limit on `scan`; it works through the inventory in batches.

## Outside services

| Service | Why | How often | What it learns |
| --- | --- | --- | --- |
| [crt.sh](https://crt.sh/) | Names in public certificates | One query per approved apex, cached for 24 hours | The apex domain |
| [IANA RDAP bootstrap](https://data.iana.org/rdap/) ([RFC 9224](https://www.rfc-editor.org/rfc/rfc9224.html)) | Which registry answers for an address | At most weekly | Nothing about you |
| RDAP registries (AFRINIC, APNIC, ARIN, LACNIC, RIPE NCC) | Who holds an address | Once per netblock, cached for 30 days | The address |
| [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | KEV catalogue | Only when you run `intel update` | Nothing about you |
| [FIRST EPSS](https://www.first.org/epss/data), served by Empirical Security | EPSS scores | Only when you run `intel update` | Nothing about you |

Every service also sees your IP address and an `Inspectyn/<version>` user agent. `--offline` turns all of them off; discovery then uses DNS and the inventory alone.

crt.sh throttles hard: its operator cut the web limit to [5 requests a minute per IP](https://groups.google.com/g/crtsh/c/QXQFoy331pE) in 2023 and warned that 502 errors are common. Inspectyn waits at least 15 seconds between queries, and reports a failed one as a gap in discovery rather than as "no names found".

Names from crt.sh and DNS are untrusted input. Wildcards are dropped, the rest must be valid hostnames, and the number accepted per apex is capped.

## Safety invariants

Each has a test that fails if it's broken. The first two exist; the rest arrive with the code they protect.

| # | Invariant | Test |
| --- | --- | --- |
| 1 | Scans never download intelligence | `TestOnlyTheCommandLineCanDownloadIntelligence`: only the CLI may import the downloader, and the intel loader may not import networking |
| 2 | A bad download never replaces the cache | `TestUpdateNeverReplacesTheCacheWithABadDownload` |
| 3 | No HTTPS or TLS request goes to a host that isn't approved when the request is made | A fake resolver gives every name its own address. The dialer and a local TLS server fail the test on any address or server name that is a candidate, ignored or gone, or that was revoked mid-sweep |
| 4 | Only the sweep can start checks from the inventory | Import check, like invariant 1 |
| 5 | New apex domains and netblocks are always held | Table test across every source and rule setting |
| 6 | A public suffix such as `co.uk` or `github.io` can't be a seed, since it would approve strangers' hosts | Table test on `seed add` |
| 7 | Every approval has who, when and why | The database rejects one without them |
| 8 | Discovery contacts only the services listed above | A transport that fails the test on any other host |
| 9 | Discovery never guesses names | A fake resolver fails the test on any name that no source supplied |
| 10 | `--offline` contacts no outside service | A transport that fails the test on any request |
| 11 | A failed lookup never retires an object or closes a finding | Sweeps against a resolver that times out and returns server failures |
| 12 | Importing a report contacts nothing and approves nothing by itself | Import with a resolver and dialer that fail the test when used |

Invariants 3 to 6 and 8 to 10 are the safety tests for discovery (A4). 7 and 12 come with the store (A3), and 11 with sweeps (A5).

## What this doesn't do

No DNS brute-forcing, port scanning, crawling, exploitation, login attempts or form submission. It doesn't check hosts by IP address, follow redirects, or connect to private addresses. A clean inventory doesn't establish that you are secure, or that every asset was found.

## Open questions

| # | Question | Recommendation |
| --- | --- | --- |
| 1 | Which SQLite driver, and can the minimum Go version rise to 1.26? | `modernc.org/sqlite`, and yes |
| 2 | Are per-database IDs like `HST-0193` fine, given that they don't carry over to another machine? | Yes. Exports can include the natural key |
| 3 | May `scan -u` still check a host that isn't approved? | Yes. Naming a target yourself is the approval, as today; the gate covers everything discovered |
| 4 | Should a subdomain that points at someone else's service, such as a hosted shop, still be auto-approved? | Yes, with a label. A sweep sends only what a visitor's browser would |
| 5 | What happens to hosts when their seed is removed? | All return to candidate, including ones approved by hand, because ownership was the basis |
| 6 | Where do ASNs come from? No approved source reliably links an address to one: standard RDAP [has no such field](https://www.rfc-editor.org/rfc/rfc9083.html#section-5.4), and only ARIN adds one | Enter them by hand for now |
| 7 | What runs scheduled sweeps? | Task Scheduler or cron running `inspectyn sweep`, so there's no background service to secure |
| 8 | Is `golang.org/x/net/publicsuffix` (BSD-3-Clause) acceptable as a dependency? Invariant 6 needs it | Yes |
