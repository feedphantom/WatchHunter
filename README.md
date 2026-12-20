# WatchHunter

<img src="assets/watchhunter-icon.svg" width="72" alt="WatchHunter icon">

[![Tests](https://github.com/feedphantom/WatchHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/WatchHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Local MVP of the Hunter suite for monitoring mentions in public sources, reviewing them, and exporting them to CaseHunter. APTHunter serves as an ATT&CK catalog and InfoHunter as an on-demand OSINT lookup; WatchHunter keeps the monitoring history and observation dates.

![WatchHunter overview with the offline demo loaded](assets/watchhunter-overview.png)

![WatchHunter second view](assets/watchhunter-second-view.png)

## Part of the Hunter suite

WatchHunter is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and indicator matching
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [ReverseHunter](https://github.com/feedphantom/ReverseHunter) — static triage of PE/ELF/Mach-O files and sandbox-report ingest; samples are never executed

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all seven tools. Releases: [WatchHunter releases](https://github.com/feedphantom/WatchHunter/releases) · [HunterSuite releases](https://github.com/feedphantom/HunterSuite/releases).

On macOS/Linux, start it with `bash run.sh` (equivalent of `run.ps1` on Windows; `bash run.sh --install-only` only prepares `.venv`). It serves on `http://127.0.0.1:8510`. For a reproducible install of the pinned stack, `requirements-lock.txt` freezes the full dependency set (see the header of that file for the Python versions it covers); `requirements.txt` remains the direct-dependency list.

## Getting started

Requires Python 3.11 or later. From this folder, `run.ps1` prepares or uses the virtual environment and opens Streamlit. You can also prepare the environment manually:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address localhost --server.port 8510
```

Select Spanish or English in the sidebar. The application does not make network requests on startup: use **Query now** or explicitly start **Background monitoring**. Data is saved in `data/watchhunter.db`, relative to this installation. You can change the folder with `WATCHHUNTER_DATA_DIR`; the manual CLI also accepts `--db C:\path\watchhunter.db`. None of the basic sources requires an API key.

## Workflow

1. Under **Targets**, create a name, choose a **priority** (low/medium/high) and add its terms or aliases, one per line. Existing targets default to medium and their priority can be changed later. You can add 1–30 aliases, each 2–160 characters long. They are literal text, not regular expressions, and matching is case-insensitive. Word boundaries are respected; a domain such as `example.com` also matches `gateway.example.com`, but not `example.com.evil`.
2. Under **Overview**, select sources and click **Query now**. Each source has its own result; an inaccessible source produces a visible error and does not prevent results from other sources from being retained.
3. Under **Updates**, alerts that share an extracted **CVE, affected product or candidate IoC** are also shown as **correlated stories** with a combined score and a timeline across sources, above the grouped-by-title table. Product-only links additionally require the alerts to be dated within 90 days of each other (CVE/IoC links are not time-boxed), and a URL links to its bare domain. The combined score starts from the best member alert and adds distinct sources (up to 15), shared entity types (up to 10) and adapter high/critical severity (5), capped at 100. Sharing an entity does not prove the alerts describe the same incident; correlation is a local review aid over the current filters, not attribution. Each alert detail also shows **extracted entities**: CVE IDs, affected products (from explicit labels, KEV vendor/product fields, or `Product: … CVE-…` titles) and candidate IoCs (URLs, domains, IPs and MD5/SHA-1/SHA-256 hashes, including defanged `hxxp`/`[.]` forms), each with the field it came from. Extraction is automatic and conservative — file names, software versions and the advisory's own link host are not reported — but candidates are **not validated indicators** and never an attribution; review them before use. Matches are grouped by target and normalized title across sources and sorted by a transparent **relevance score (0–100)**: target priority (high 40 / medium 25 / low 10), best match field (title 25 / summary 15 / URL 10), recency (up to 20) and cross-source corroboration (up to 15). The score only orders review; it is not a severity and does not confirm an incident. Filter by source, target, status, and real/demo data. Open a detail to see the alias, field, and excerpt that caused the match. Mark the alert as pending, reviewed, or dismissed. Repeated queries preserve that decision.
4. Export the filtered matches using **Export matches to CaseHunter (JSON)**, or use **Add to case** to select an open case and send the same set. The delivery is retained locally until CaseHunter imports it. The file uses `hunter.bundle/v1` and includes stable IDs, entities, evidence, dates, status, and the demo marker. Extracted CVE/product/IoC values travel as typed bundle entities (`cve`, `product`, `ip`, `domain`, `url`, `sha256`, `sha1`, `md5`) and in each finding's `entity_values`, with full extraction provenance in `evidence.extracted_entities`, so **DetectionHunter** can import the same bundle as indicators and CaseHunter keeps the context. **Download candidate indicators for DetectionHunter (TXT)** exports only the network/hash IoCs, one per line with `#` provenance comments, ready to paste into DetectionHunter. A UI query can display/export up to 2,000 matches; narrow the filters for larger sets or to stay within the contract’s 10 MiB size limit.
5. Under **Runs**, review dates and errors by source. Under **Sources and coverage**, review endpoints and limitations, and manage your own feeds (below).

Disabling a target preserves its alerts and stops new matches. Deleting a target requires checking the confirmation box and deletes its alerts; events remain in the local database. **Reevaluate stored events** applies active targets to local material without making network requests and without changing the source observation date.

## Custom RSS/Atom feeds

Under **Sources and coverage → Custom RSS/Atom feeds** you can add up to 20 analyst-defined HTTPS RSS/Atom feeds (name + URL). Enabled custom feeds appear alongside the fixed sources in **Overview**, so manual polls and background monitoring can include them; the CLI equivalents are `collector.py --once --user-feeds` and `python -m watchhunter.scheduler start --user-feeds` (or explicit `user_feed:<id>` source IDs). Nothing is fetched until you poll or schedule it. Disabling or deleting a feed definition keeps its stored events and alerts.

Custom-feed limits are stricter than the fixed adapters: HTTPS only on port 443, no credentials in the URL, 5 s connect / 15 s read timeout, 2 MiB maximum response, at most 200 entries per poll, and at most 2 redirects. SSRF defences: `localhost`, `.local`/`.internal`-style names, `.onion`, and IP literals that are not globally routable are rejected when saving; at fetch time the hostname is resolved and **every** resolved address must be globally routable, and each redirect hop is revalidated the same way, so private, loopback, link-local (including cloud metadata), reserved and multicast targets are blocked. Residual limit, stated plainly: the HTTP client resolves DNS again when connecting, so a hostile DNS server could in principle rebind between the check and the connection; no credentials or local data are sent, and feed content is treated as untrusted — mentions require corroboration, exactly like the fixed sources. The same DTD/ENTITY rejection and HTML-to-text rules apply.

## Local notifications (opt-in)

Under **Overview → Local notifications** you can opt in to a desktop notice on
this computer when a poll — manual, CLI or the background worker — creates a
**new** alert whose target priority and relevance score meet thresholds you
choose (defaults when first enabled: priority **high**, score **70/100**).
Notifications are **off by default** and the preference is stored in the local
database, so the separate collector process honours it without the UI open.

Local-first means exactly that: delivery uses only operating-system facilities
(`notify-send` on Linux, `osascript` on macOS, the Windows toast API through
PowerShell). There is no external service, webhook, account or telemetry, and
alert text never leaves the machine. Untrusted advisory text is passed as
arguments/environment, never interpolated into a shell command.

Guardrails against noise: only alerts created by that collection run are
considered (enabling notifications never replays the backlog, and re-matching
stored events does not notify), fictional demo alerts are skipped, each
grouped story (target + normalized title, across sources) is notified **once**
even if later polls corroborate it, and more than five qualifying stories in
one run fold into a single summary notice. The score includes cross-source
corroboration from earlier polls, so a story can cross the threshold when a
second source reports it.

Delivery is best-effort and degrades cleanly: on an unsupported platform or
without the helper, collection still succeeds and the run result records the
failure. The operating system may also suppress a notice (do-not-disturb /
focus assist, notification permissions; on Windows an unregistered app
identity may not display on some versions) without WatchHunter being able to
detect it. Use **Send test notification** to verify this computer before
relying on it. CLI equivalents:

```powershell
.\.venv\Scripts\python.exe collector.py --notifications on --notify-min-score 70 --notify-min-priority high --notify-language en --notify-test
.\.venv\Scripts\python.exe collector.py --notifications off --notify-test
```

## Offline demo and tests

**Load offline demo** adds the target `DEMO · Acme` and three explicitly fictional notices from `examples/demo-feed.xml`. Two match; loading it again does not duplicate events or alerts. The demo is kept separate by source, type, and evidence marker. Under Updates, choose **Fictional demo only** or **Include demo** to view it. It does not represent real incidents or vulnerabilities.

```powershell
.\.venv\Scripts\python.exe collector.py --once --demo --db .\data\offline-demo.db
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests use temporary databases and local fixtures. They cover match boundaries, domains and aliases, deduplication, dates, persisted statuses, transactions, XML/JSON errors, response size limits, TLS, fault isolation, exports, entity extraction (CVE/products/IoCs, defanged forms, false-positive guards), alert correlation (shared CVE/IoC/product stories, product time window, combined score, timeline) and the opt-in GitHub Advisories parser (synthetic fixture, withdrawn/malformed records, opt-in defaults), custom-feed SSRF validation (local/private hosts, DNS answers, redirects) and limits, local-notification thresholds/deduplication/degradation (mocked delivery), and Streamlit startup/navigation without network access.

## Manual and scheduled collector

Under **Overview → Background monitoring**, select the sources listed above, set an interval from 60 to 604,800 seconds, and click **Start monitoring**. The actual worker runs as a separate process with its own PID and continues if you close the tab or Streamlit. The UI shows its status, attempts for that process, last attempt, last completed query, next UTC run, and result by source. **Refresh status** rereads the local status without querying sources. To change the interval or sources, stop and restart the process. The demo checkbox schedules fictional offline data only.

**Stop monitoring** requests a cooperative shutdown: the current source is allowed to finish, and the remaining sources are skipped. The UI waits up to six seconds; it may show `stopping` until that source finishes or reaches its timeout. It does not kill processes by PID. Shutting down or restarting the computer stops the process; start it again explicitly. No system service or scheduled task is installed.

The same controller is available to the Hub and through the CLI; it always writes JSON to stdout:

```powershell
.\.venv\Scripts\python.exe -m watchhunter.scheduler status
.\.venv\Scripts\python.exe -m watchhunter.scheduler start --interval 1800 --sources cert_eu cisa_advisories incibe
.\.venv\Scripts\python.exe -m watchhunter.scheduler stop

# Offline scheduled test; stop it with the same stop command.
.\.venv\Scripts\python.exe -m watchhunter.scheduler start --interval 60 --demo
```

Local API: `watchhunter.scheduler.status()`, `start(interval: int, sources: list[str], demo=False)`, and `stop()` return a dictionary. The statuses are `stopped`, `starting`, `running`, `stopping`, `stale`, `failed`, or `error`; `active` indicates a current lease. `pid` is informational; `heartbeat` and `next_run` are Unix UTC timestamps; attempt/completion dates are ISO UTC. `last_result` retains the collector’s normalized result. CLI configuration errors return exit code 1 and JSON. A second `start` returns the active instance without creating another one or changing its configuration.

Status and mutual exclusion use `data/scheduler.sqlite3`: a SQLite lease with a random token, a heartbeat every 0.5 seconds, and a 30-second expiration. An expired status is never treated as authorization to terminate another process by PID. Status errors are displayed and are not executed as commands. Worker output is retained in `data/scheduler.log` (rotated on startup if it exceeds 5 MiB). `WATCHHUNTER_DATA_DIR` changes the database and status location together. `status` does not create the database or start processes; the UI also does not automatically resume a stopped worker.

The manual collector remains available:

```powershell
# One snapshot; returns exit code 1 if any source fails.
.\.venv\Scripts\python.exe collector.py --once

# Poll every 30 minutes after the previous query finishes.
.\.venv\Scripts\python.exe collector.py --loop --interval 1800

# A subset of sources and an explicit database.
.\.venv\Scripts\python.exe collector.py --once --sources cert_eu cisa_kev --db .\data\watchhunter.db
```

The minimum interval is 60 seconds. `collector.py --loop` is a foreground loop independent of the controller: closing its console stops it; `Ctrl+C` does too. To schedule it with Windows Task Scheduler, use the absolute path to `.venv\Scripts\python.exe` as the program, the absolute path to `collector.py` and `--once` as arguments, and this folder as the starting directory. Schedule a repetition and prevent overlapping instances. Do not combine multiple mechanisms for the same sources. The console prints a JSON summary for each run.

SQLite uses WAL, foreign keys, per-source batch transactions, and lock waiting; the UI and collector can share a database. Keep data files restricted to your user account. To make a consistent database copy, stop the processes or use SQLite’s backup mechanism; while WAL is active, copying only the open `.db` file is not sufficient.

## Sources and coverage limits

| Source | Fixed endpoint | Coverage |
|---|---|---|
| CERT-EU | [security-advisories-rss](https://cert.europa.eu/publications/security-advisories-rss) | Advisory RSS window; up to 1,000 returned entries |
| CERT-FR | [alerte/feed](https://www.cert.ssi.gouv.fr/alerte/feed/) | Alert RSS window; up to 1,000 returned entries |
| CISA KEV | [known_exploited_vulnerabilities.json](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | Catalog snapshot; up to 10,000 records |
| Ransomwhere | [api/victims](https://ransomwhere.org/api/victims) | First 100 returned records; unverified third-party claims |
| CISA Advisories | [all.xml](https://www.cisa.gov/cybersecurity-advisories/all.xml) | Official cybersecurity and ICS advisory RSS; up to 1,000 entries |
| CERT Polska | [en/atom.xml](https://cert.pl/en/atom.xml) | Public investigations and advisories in English; up to 1,000 Atom entries |
| NCSC UK Reports | [report-rss-feed.xml](https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml) | Official public reports; up to 1,000 entries |
| INCIBE-CERT | [avisos/feed](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed) | Official technical advisories in Spanish; up to 1,000 entries |
| JPCERT/CC | [jpcert-en.rdf](https://www.jpcert.or.jp/english/rss/jpcert-en.rdf) | Official advisories and publications in English, RSS RDF; up to 1,000 entries |
| GitHub Security Advisories (**opt-in**) | [api.github.com/advisories](https://api.github.com/advisories?type=reviewed&per_page=100&sort=published&direction=desc) | Latest page of 100 reviewed GitHub Advisory Database entries, no key; withdrawn advisories skipped |

**GitHub Security Advisories is opt-in**: it is not preselected in the UI and not part of a default CLI/scheduler poll (`collector.py --once --sources github_advisories` or selecting it in **Overview** enables it), because the unauthenticated GitHub API is rate-limited per IP and a 403/429 is reported as a source error without retries. Only the latest 100 reviewed advisories are read per poll, so it is a recent window, not the full database; package/ecosystem, affected ranges, patched version and CVE are kept in evidence and feed entity extraction and story correlation with the same relevance scoring as every other source. CISA KEV, Ransomwhere, CERT-EU and INCIBE-CERT were already fixed sources before this addition.

The five new endpoints were verified with TLS and the actual parser on December 2, 2026: they returned 30, 100, 20, 10, and 6 entries, respectively. These are variable windows, not guarantees of quantity or availability. **Sources and coverage** shows each adapter’s health and last recorded attempt without performing a network check when the page opens.

Sources may become inaccessible, redirect, change their structure, or block queries. Such failures are shown and logged; demo data is not used as a substitute. A valid empty response is reported as zero records and does not prove that no threats exist. The first query may return old entries: **new** means new to this local database. Subsequent queries retain the first and last observation times; they do not retrieve entries that have already disappeared from a feed. There is no complete history, local asset detection, or guarantee of coverage for every incident.

The original CERT-FR endpoint currently redirects to [cert.cyber.gouv.fr](https://cert.cyber.gouv.fr/), its official domain. This domain is explicitly allowed for that adapter, and the effective URL is preserved in `evidence.retrieved_from`; arbitrary destinations are not followed.

Ransomwhere links are retained when a record has an HTTP(S) reference; otherwise, the source homepage is shown and identified as a general reference in the evidence. No victim pages are fabricated. Country, sector, activity, and original dates are preserved when supplied by the source. Private pages, credentials, and `.onion` content are not queried. A victim mention requires corroboration and does not confirm a compromise. KEV indicates known exploitation; it does not prove that your systems have the product or are vulnerable. Severity values are adapter categories, not assessments of local impact.

Fixed adapters use fixed HTTPS endpoints, verified TLS, and the system certificate store when `truststore` is available. Connection timeout is 5 seconds and each read is limited to 25 seconds; decompressed responses are limited to 8 MiB. They follow at most two HTTPS redirects to the same origin or CERT-FR’s official migration domain and do not query links found inside content. RSS/Atom parsing rejects DTDs and entity declarations, including UTF-16. HTML summaries are converted to text. Matching happens locally; your targets are not sent to sources.

The open alert detail shows a **«Ya visto en la suite» / “Already seen in the suite”** panel: prior mentions of its extracted CVE/domain/IP/hash entities (max 8, URL indicators by host) in the shared local index, via hunter-shared `find_prior_mentions`. Read-only and offline, never automatic attribution; the alert's own indexed row is excluded and a missing index stays an honest empty panel.

Saved alerts are published to the suite’s local index when querying, reevaluating, and saving reviews, even if the Hub is closed. Indexing uses small batches and preserves dates and decisions; an index failure is shown as a warning and does not undo successful collection. The Updates filters define exactly which set is sent to a case. `HUNTER_SUITE_DIR` can change the shared directory (by default, `HunterSuite/data` alongside the installations). The demo retains its fictional marker in the index and case.

## Structure

- `app.py`: Streamlit interface in Spanish/English.
- `collector.py`: CLI entry point.
- `watchhunter/core.py`: rules, matching, SQLite, and export.
- `watchhunter/sources.py`: public-source adapters and bounded parsers.
- `watchhunter/entities.py`: CVE, affected-product and candidate-IoC extraction (no network).
- `watchhunter/correlation.py`: alert stories linked by shared CVE/product/IoC, combined score and timeline (no network).
- `watchhunter/user_feeds.py`: analyst-defined RSS/Atom feeds, SSRF validation and bounded fetching.
- `watchhunter/collector.py`: explicit queries, error isolation, and demo.
- `watchhunter/notifications.py`: opt-in local desktop notifications, thresholds and deduplication.
- `watchhunter/scheduler.py`: independent process, SQLite lease, and API/CLI control.
- `watchhunter/integration.py`: paginated publication of alerts to the shared index.
- `examples/demo-feed.xml`: fictional offline fixture.
- `tests/`: unittest and Streamlit AppTest tests.

The suite’s shared contract lives in the `hunter-shared` package (v0.3.0, pinned by full commit SHA `4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` in `requirements.txt`, `requirements-lock.txt` and `pyproject.toml`); `hunter_common.py` and `hunter_bridge.py` are thin local compatibility shims re-exporting it, and `ui_states.py` is likewise a thin shim over `hunter_shared.ui_states`. The requirements and the launcher ship with this installation. This application works on its own; sidebar links open the other applications if they are already running.

## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (75%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the applied CI workflow: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (75%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, ground rules (local-first,
no automatic attribution, synthetic data only, ES/EN strings) and the PR
checklist. Security reports follow [SECURITY.md](SECURITY.md): private
first, synthetic reproducers only.

## License

MIT License. See [LICENSE](LICENSE).
