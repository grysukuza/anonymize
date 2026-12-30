# Anonymize Data — Presidio Microservice

## Overview

A Python project with two components:

1. **`presidio_service/`** — A Flask app that serves a web UI plus a REST API for anonymizing PII in text using Microsoft Presidio. Runs on port 5000.
2. **`anonymize_data/`** — A Python package that detects and removes patient identifiers from medical text.

## Architecture

- **Runtime**: Python 3.11
- **Framework**: Flask
- **NLP backend**: spaCy (`en_core_web_lg` model) via Presidio Analyzer
- **Anonymization**: Microsoft Presidio Analyzer + Anonymizer

## Routes

- `GET /` — Web UI (HTML page with two-panel input/output for trying anonymization in the browser)
- `GET /health` — Health check, returns `{"status": "ok"}`
- `POST /login`, `POST /logout`, `GET /session` — session login; failed logins are rate limited
- `POST /anonymize` — Accepts `{"text": "..."}`, returns `{"text": "..."}` with PII replaced by `<PII>`
- `POST /pii/extract` — PII detection; returns structured entities `{label, text, start, end, score}`
- `POST /pii/deidentify` — de-identification via `mask` / `replace` / `hash` / `shift_dates`

All errors are JSON.

## Package (`anonymize_data/`)

- `recognizers.py` — pattern recognizers for the HIPAA Safe Harbor identifiers stock Presidio lacks
  (ZIP codes, ages over 89, health plan, vehicle and device identifiers, facility names, street addresses).
  Every detection is redacted.
- `openmed_tools.py` — `extract_pii(text)` returns disjoint `PiiEntity` objects;
  `deidentify(text, method=)` supports `mask` (`[LABEL]`), `replace` (synthetic data in the
  original's format), `hash` (keyed HMAC tokens) and `shift_dates` (offset dates by `date_shift_days`,
  mask the rest); `BatchProcessor` runs either over many documents (`iter_texts` streams,
  `process_texts` collects). The API shape follows
  [`maziyarpanahi/openmed`](https://github.com/maziyarpanahi/openmed).
- `keys.py` — the secret key behind `hash` and `replace` output; set `ANONYMIZE_HASH_KEY` for output
  that stays the same across restarts.
- `core.py` — engine construction and the one-shot `anonymize_medical_text` pipeline.

Run the demo: `python -m anonymize_data`.

## Quality checks

- `pytest tests/` — unit, API and detection-quality tests (`tests/corpus.py` is the synthetic
  evaluation corpus; add a case there for every reported miss or over-redaction).
- `ruff check .` — lint.
- `python scripts/crap.py coverage.json anonymize_data presidio_service` — fails when a function is
  both complex and untested.

## Running the Service

The workflow runs: `cd presidio_service && python app.py` on port 5000.
Production deployment uses Gunicorn on the same port.

## Settings on Replit

The service does not start until three Secrets exist: `PRESIDIO_SESSION_SECRET`,
`PRESIDIO_USERNAME` and `PRESIDIO_PASSWORD_HASH`. `presidio_service/README.md` shows how to
generate them. Set them in the Secrets pane, never in a file.

- `PRESIDIO_TRUSTED_PROXIES` defaults to `1`, which is right here: Replit puts one proxy in front
  of the app.
- The service refuses to be shown inside another site's frame, so the workspace preview pane
  stays blank. Open the app in its own tab. To use the pane, set `PRESIDIO_FRAME_ANCESTORS` to the
  origin of the page that frames the preview (the workspace, `https://replit.com`). The published
  site opens in its own tab and needs nothing.
- Login limits are counted per worker and per instance (see the README, "Login limits and
  sessions").

## Key Files

- `presidio_service/app.py` — Flask application entry point (web UI + JSON API)
- `presidio_service/security_config.py` — required and optional settings, validated at startup
- `presidio_service/throttle.py` — failed-login rate limit
- `presidio_service/templates/index.html` — Web UI (vanilla HTML/CSS/JS)
- `anonymize_data/` — the de-identification package described above
- `tests/corpus.py` — synthetic evaluation corpus
- `setup.py` — Package setup for `anonymize_data`
- `pyproject.toml` — Root package metadata and dependency declarations
- `uv.lock` — Reproducible root dependency resolution
- `presidio_service/requirements.txt` — Deployed service dependencies

## Dependencies

Root dependencies are declared in `pyproject.toml` and locked by `uv.lock` (including `faker`, used by the `replace` de-identification method). Replit and Docker install the deployed service from `presidio_service/requirements.txt`; the spaCy `en_core_web_lg` model is installed separately during deployment.
