# Contributing to WatchHunter

WatchHunter is public-source monitoring with prioritised, scored alerts, part of the [Hunter suite](https://github.com/feedphantom/HunterSuite):
seven local-first CTI tools that exchange findings as `hunter.bundle/v1`
bundles. The suite's ground rules apply here too:

- **Local-first.** No telemetry, no accounts, and no network calls except
  the documented, user-triggered source queries.
- **No automatic attribution.** Observations, scores and source labels are
  presented as unverified until an analyst assesses them.
- **Synthetic data only** in tests, screenshots, demos and issues
  (`example.test`, `192.0.2.0/24`, invented names). Never commit real
  indicators, case data, credentials or samples.
- **ES/EN interface.** New user-facing strings ship in Spanish and English.

## Development setup

Requires Python 3.11 or later.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m unittest discover -s tests -q
```

Run the app locally with Streamlit on localhost only (the interface has no
authentication):

```bash
python -m streamlit run app.py --server.address 127.0.0.1
```

## Repository notes

- New feeds must be opt-in or clearly documented, bounded (timeout, size, rate) and tested with recorded synthetic payloads, never live network in tests.
- Scores are triage aids, not verdicts; keep the scoring explanation visible.

The suite's shared contract lives in the `hunter-shared` package
(v0.1.1, pinned by full commit SHA `62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8`
in `requirements.txt`, `requirements-lock.txt` and `pyproject.toml`).
`hunter_common.py` and `hunter_bridge.py` are thin local compatibility
shims re-exporting it; new code should import from `hunter_shared`
directly. Shared changes land in `hunter-shared` first and reach this
repository as a reviewed pin bump, guarded by
`tests/test_hunter_shared_pin.py`. `ui_states.py` is still vendored
identically into each repository, so changes to it must still be
replicated across the suite and kept in sync.

## Pull requests

- Keep each PR to one coherent change, based on `main`, with tests for new
  behaviour (synthetic, offline) and a `CHANGELOG.md` entry under
  *Unreleased*.
- Update the README when behaviour, limits or setup change; state limits
  plainly instead of implying coverage that does not exist.
- CI (Ubuntu + Windows) must be green. Dependabot minor/patch updates
  auto-merge after green CI; major updates are reviewed manually.
- Security fixes: see [SECURITY.md](SECURITY.md) — please do not open a
  public issue with exploit details or real data.

By contributing you agree that your contribution is licensed under the
project's MIT license.
