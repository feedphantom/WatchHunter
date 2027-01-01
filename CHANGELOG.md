# Changelog

All notable changes to WatchHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; tags and GitHub Releases are published on GitHub.

## [Unreleased]

### Fixed

- Changelog check: corrected the grep pattern so added `Unreleased`
  entries are detected.

### Changed

- Release automation documented: a monthly workflow prepares the
  release PR from the `Unreleased` changelog entries (merge to
  publish; nothing is auto-merged), and a changelog check requires
  every PR to add its `Unreleased` entry (`no-changelog` label for
  docs/CI-only changes). `RELEASING.md` and the PR template updated
  to match; `release.yml` already creates the tag and GitHub
  Release on merge.

### Added

- «Ya visto en la suite» panel (tanda 4): the open alert detail checks
  the shared local index for prior mentions of its extracted CVE /
  domain / IP / hash entities (URL indicators by host; products and
  rule keywords excluded as too broad), capped at 8 entities per panel
  with an on-screen note when the alert carries more. Reuses
  hunter-shared `find_prior_mentions` / `render_prior_mentions` as
  InfoHunter does: read-only, no network, no automatic attribution;
  the alert's own indexed row is excluded, and a missing index renders
  an honest empty panel without creating anything.

### Changed

- `hunter-shared` pin bumped to v0.3.0 (full commit SHA): FTS5 search
  engine in the shared index (multi-term/phrase/prefix queries, accent
  folding, BM25 ranking, snippets, severity/kind/entity-type/case/date
  filters, facets and index pruning helpers). No behaviour change in
  this tool beyond the shared search index.

## [1.2.0] - 2026-12-19

### Changed

- `ui_states.py` moved into `hunter-shared` v0.2.0
  (`hunter_shared.ui_states`, pin bumped by full commit SHA); the
  local file is now a thin compatibility shim re-exporting it,
  like `hunter_common.py` / `hunter_bridge.py`. No behaviour
  change.

- Migration to the shared `hunter-shared` package (v0.1.1, pinned by
  full commit SHA in `requirements.txt`, `requirements-lock.txt` and
  `pyproject.toml`), following the DetectionHunter pilot:
  `hunter_common.py` and `hunter_bridge.py` are now thin
  compatibility shims re-exporting from `hunter_shared.common` /
  `hunter_shared.bridge` / `hunter_shared.ui`, including the suite
  branding helpers (`setup_page`, brand header/footer, icon/version
  resolution via this checkout as `base_dir`), so
  `shared_code_manifest.json` is retired in favour of a pin test.
  Bundle/index contract unchanged; rollback is reverting this change.

- Suite visual polish: common dark theme, header/footer with version and suite link, and a per-tool SVG icon/favicon (shared crosshair system). README corrected to seven tools with release links; `run.sh` added for macOS/Linux.

### Added

- Alert correlation in **Updates**: alerts sharing an extracted CVE,
  affected product or candidate IoC are grouped into stories with a
  combined score (best alert + distinct sources + shared entity types +
  adapter severity) and a cross-source timeline. Product-only links
  require dates within 90 days; sharing an entity is a review aid, not
  proof of the same incident.
- Opt-in **GitHub Security Advisories** source (latest 100 reviewed
  entries, no key, withdrawn skipped). It is not preselected or part of
  default CLI/scheduler polls because the unauthenticated GitHub API is
  rate-limited per IP. CISA KEV, Ransomwhere, CERT-EU and INCIBE-CERT
  were already fixed sources.
- `CONTRIBUTING.md`, `SECURITY.md` (private reporting via GitHub's Security
  tab, synthetic reproducers only) and issue/PR templates.

## [1.1.0] - 2026-12-17

### Added

- Opt-in local desktop notifications for newly collected alerts meeting
  configurable priority/score thresholds (off by default; defaults high +
  70/100). Delivery uses only OS facilities (`notify-send`, `osascript`,
  Windows toast via PowerShell) — no external service or telemetry — with
  once-per-grouped-story deduplication, demo/backlog exclusion, an overflow
  summary instead of a flood, and clean degradation on unsupported
  platforms. Configurable from Overview (ES/EN) or the collector CLI, and
  honoured by the background worker through the local database.

- Versioned-release groundwork: `VERSION`, this changelog and
  `RELEASING.md`, so HunterSuite can pin known-good combinations of the
  suite once tags are published.
- Shared-code divergence check: `shared_code_manifest.json` pins the
  SHA-256 of `hunter_common.py` and `hunter_bridge.py` (copied across the
  suite) and `tests/test_shared_code_manifest.py` enforces it in the
  existing CI, with any pre-existing divergence recorded explicitly.

- Extraction of CVEs, products and IoCs from watched items, plus custom RSS/Atom feeds.
- Watchlist priorities, relevance scoring (0-100) and cross-source grouping.
- Shared code unified across the suite: every repository now carries
  the same `hunter_common.py` (suite sidebar includes ReverseHunter)
  and the same `hunter_bridge.py` (including the prior-mentions
  helpers), with `shared_code_manifest.json` back to `canonical`
  for both files. No behaviour change beyond the sidebar entry and
  the newly available bridge helpers.

## [1.0.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
