# Calidad y contrato del bundle / Quality and bundle contract

## ES

- **Lint**: `ruff` con la configuración de `pyproject.toml`
  (`F`, `I`, `UP`, `B`; `E501` y `ruff format --check` aún no se exigen
  porque los textos ES/EN largos y el formato heredado necesitan una
  pasada mecánica aparte). Comando: `python -m ruff check .`
- **Cobertura**: umbral mínimo (`fail_under = 75`) en
  `pyproject.toml`, unos puntos por debajo de la línea base medida el
  2026-12-18. Es un trinquete: se sube cuando mejora, no se baja para
  poner la CI en verde. Comandos:
  `python -m coverage run -m unittest discover -s tests` y
  `python -m coverage report`.
- **Herramientas de desarrollo**: `python -m pip install -r requirements-dev.txt`
  (equivale al extra `[dev]` de `pyproject.toml`).
- **Contrato del bundle** (`hunter.bundle/v1`):
  `tests/test_bundle_contract.py` genera un bundle sintético con el
  productor real de esta herramienta, lo valida contra el contrato que
  CaseHunter exige al importar (tipos de entidad, severidades, campos
  obligatorios) y lo indexa/encola con el shim local
  `hunter_bridge.py` (que reexporta `hunter-shared` v0.1.1, pinneado
  por SHA completo `62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8`) en un
  directorio temporal. Sin red. El contrato
  entre repos de verdad (generar en cada herramienta e importar en
  CaseHunter/HunterSuite) vive en `HunterSuite/contract/bundle_contract.py`
  y necesita el job de workflow de abajo, ya aplicado.

### Workflow de CI (ya aplicado)

`.github/workflows/tests.yml` ya está aplicado en este repositorio
desde el 2026-12-18 (en APTHunter sustituyó a `ci.yml`, ya borrado,
para unificar nombre y matriz con el resto de la suite) y se ejecuta
en cada push a `main` y en cada pull request: ruff y la suite de
tests con el umbral de cobertura de arriba. La fuente de verdad es
ese fichero; este es su contenido de referencia, a mantener en
sincronía si el workflow cambia:

```yaml
name: Tests

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  unit-tests:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest]
        python-version: ["3.11", "3.12", "3.13", "3.14"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - name: Install project dependencies
        run: python -m pip install -r requirements.txt
      - name: Install dev tools (ruff + coverage)
        run: python -m pip install -r requirements-dev.txt
      - name: Lint (ruff)
        run: python -m ruff check .
      - name: Run unit tests with coverage threshold
        run: |
          python -m coverage run -m unittest discover -s tests -v
          python -m coverage report
```

## EN

- **Lint**: `ruff` configured in `pyproject.toml` (`F`, `I`, `UP`, `B`;
  `E501` and `ruff format --check` are not enforced yet because the long
  ES/EN strings and legacy formatting need a separate mechanical pass).
  Command: `python -m ruff check .`
- **Coverage**: minimum threshold (`fail_under = 75`) in
  `pyproject.toml`, a few points below the baseline measured on
  2026-12-18. It is a ratchet: raise it as coverage improves, never
  lower it to go green. Commands:
  `python -m coverage run -m unittest discover -s tests` and
  `python -m coverage report`.
- **Dev tools**: `python -m pip install -r requirements-dev.txt`
  (same as the `[dev]` extra in `pyproject.toml`).
- **Bundle contract** (`hunter.bundle/v1`):
  `tests/test_bundle_contract.py` builds a synthetic bundle with this
  tool's real producer, validates it against the contract CaseHunter
  enforces on import (entity types, severities, required fields) and
  indexes/queues it through the local `hunter_bridge.py` shim
  (re-exporting `hunter-shared` v0.1.1, pinned by full commit SHA
  `62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8`) in a temporary directory. No
  network. The true cross-repo contract
  (generate in every tool, import into CaseHunter/HunterSuite) lives in
  `HunterSuite/contract/bundle_contract.py` and needs the workflow job
  above, already applied.

### CI workflow (already applied)

`.github/workflows/tests.yml` has been applied in this repository
since 2026-12-18 (in APTHunter it replaced `ci.yml`, now deleted, to
unify the name and matrix with the rest of the suite) and runs on
every push to `main` and every pull request: ruff plus the test
suite with the coverage threshold above. That file is the source of
truth; its reference content is in the Spanish section above and
must be kept in sync if the workflow changes.
