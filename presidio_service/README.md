# Presidio Anonymization Microservice

This microservice provides a REST API for anonymizing text using Microsoft Presidio.

## Setup

Requirements:
- Python 3.11+
- pip

```bash
git clone <your-repo-url>
cd <your-repo>/presidio_service
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
python -m spacy download en_core_web_lg
```

## Required security configuration

The service refuses to start without an explicit session secret, username, and
password hash. Generate them outside the repository so no deployable credential
is committed:

```bash
export PRESIDIO_SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export PRESIDIO_USERNAME="your-admin-username"
export PRESIDIO_PASSWORD_HASH="$(python -c 'from getpass import getpass; from werkzeug.security import generate_password_hash; print(generate_password_hash(getpass("Password: ")))')"
```

Use your platform's secret manager in production. Do not commit these values or
put them in a client-side bundle. `PRESIDIO_SESSION_SECRET` must be at least 32
characters; `PRESIDIO_PASSWORD_HASH` must be a Werkzeug scrypt or PBKDF2 hash.

## Optional settings

| Variable | Default | What it does |
|---|---|---|
| `ANONYMIZE_HASH_KEY` | random per process | Secret key behind `hash` tokens and `replace` values. Set it when the same input must give the same output after a restart (for example to join records). Without it nobody outside the process can reproduce the output, but it changes on every restart. |
| `PRESIDIO_SESSION_HOURS` | `8` | How long a login lasts, counted from sign-in. Using the service does not extend it. 1 to 720. |
| `PRESIDIO_TRUSTED_PROXIES` | `1` | Number of reverse proxies in front of the service whose `X-Forwarded-For` and `X-Forwarded-Proto` headers are trusted. Replit and most hosts have one. **Set `0` when clients connect to the service directly**: with `1` and no proxy, a client can write those headers itself, which gets it past the per-address login limit (the per-username limit still holds) and marks its own cookie `Secure` over plain HTTP. |
| `PRESIDIO_MAX_TEXT_CHARS` | `100000` | Longest `text` a request may carry. 1,000 to 1,000,000. An ordinary 100,000-character note takes about ten seconds. |
| `PRESIDIO_PATTERN_SECONDS` | `10` | Longest one detection pattern may run on one text. 1 to 60. A request that hits the limit is refused with a 422 and no text. The scan stops at the first pattern to hit it, but a pattern that finishes just inside the limit runs in full first, so a refusal can take up to about twice this long on top of the rest of the scan. Give Gunicorn a `--timeout` of twice the limit plus 60 seconds or more; the 60 is for the ten seconds that splitting the text into words may take and for the rest of the scan, which takes longer on a busy machine. The 120 seconds in the Gunicorn command below covers a limit up to 30. |
| `PRESIDIO_FRAME_ANCESTORS` | `'none'` | Sites allowed to show the page in a frame: `'none'`, or `'self'` and `https://` origins separated by spaces. A host may start with `*.`. The default refuses all framing. |

A malformed value stops the service at startup.

## Running the Service

For development/testing:
```bash
python app.py
```

In production (with Gunicorn):
```bash
gunicorn --preload -w 2 --timeout 120 -b 0.0.0.0:5000 app:app
```

`--preload` loads the app (and its spaCy model) once before forking, so the
workers share one copy of the model instead of each loading their own.
`--timeout 120` gives a slow scan time to be refused with a 422: Gunicorn's
default of 30 seconds would end the request first, with an error page.

Set `ANONYMIZE_HASH_KEY` to a secret value so `hash` tokens and `replace`
values stay the same across restarts (needed to join records on them). Without
it a random key is used per process: nobody outside the process can reproduce
the output, but it changes on every restart.

## Detection quality

`tests/corpus.py` holds synthetic notes: identifiers that must be redacted,
grouped by HIPAA Safe Harbor category; clinical facts worth keeping; phrases
that must come back unchanged; and one example per pattern.
`tests/test_detection_quality.py` runs the real engine over all of them. It
fails when:

- any part of a corpus identifier gets through, under any method;
- the engine detects less than stock Presidio does on any corpus text;
- a clinical fact that used to survive is redacted;
- a pattern is deleted, or stops finding the value in its own example;
- a pattern takes more than a second on 30,000 characters of repetitive text.

When the service misses an identifier or redacts something it should keep,
add the case to `tests/corpus.py` first, watch the test fail, then fix the
recognizer in `anonymize_data/recognizers.py`.

Known limits:

- The corpus is a floor, not a guarantee. Names and places depend on a
  statistical model and can be missed in unusual phrasing, so review output
  before releasing it. `KNOWN_LEAKS` in the corpus lists misses nobody has
  fixed: a foreign city ("Kraków"), a number plate with no label in a table,
  and names in dictated text.
- Text typed without capitals loses most names: in "pt noah fuller reports
  pain" only "noah" is caught.
- Every detection is redacted, so clinical detail is lost too. About 7 in 10
  clinical facts in the corpus survive. Most of the losses come from stock
  Presidio and spaCy, which this engine never overrides: "O2", "L4-L5" and
  "D5" are read as driver's licence numbers, "pain 4/10" and "BP 142/88" as
  dates, and durations such as "3 days" as dates.
- Detection time grows with the text, and for some text much faster than
  the text. Two limits keep a scan from running for minutes. Both refuse
  the whole text:
  - **Splitting the text into words** may take ten seconds. The limit is
    `TOKENIZER_SECONDS`, a constant in `anonymize_data.core` and not a
    setting of the service. An ordinary note of 100,000 characters uses
    a small part of it. What takes longer is a long stretch with no
    space or line break that spaCy strips one character at a time:
    20,000 emoji, commas or brackets in a row need several times the
    limit. Past it the scan stops with `TokenizerTimedOut`, which is a
    `DetectionIncomplete`. Long stretches that split quickly are not
    affected: a 5,000-character link, a base64 image, a line of CSV, a
    paragraph of Chinese.
    - The ten seconds are time on the clock, not processor time. A
      stretch that splits in six seconds on an idle machine (about
      7,000 commas in a row) is refused on one busy enough to make it
      take ten.
    - The clock is read between spaCy's searches, so no single step may
      be slow by itself. Three of spaCy's were: two searches (a run of
      dots followed by a letter, and "x:x:x:") and the check of each new
      word for a web address (a run of colons with a dot in it). All
      three now use patterns that match the same strings. The third is a
      global of spaCy's own module, so it is replaced for every spaCy
      pipeline in the process.
    - A spaCy release that words one of these patterns differently is
      not replaced: the package logs a warning when the engine is built,
      and that one step can then outlast the limit on a long stretch.
    - The limit applies to scans made through this package's functions.
      An engine from `build_analyzer()` that is called directly has the
      replaced patterns but no limit.
  - **Each pattern** has its own limit. When a pattern runs out of time,
    Presidio carries on without its matches; this package stops the scan
    there and raises `DetectionIncomplete` instead of returning that
    partial result. Two of Presidio's own patterns (email and web
    address) need more than ten seconds on about 16 KB of dotted text
    with no spaces ("a.a.a."), so the service refuses such text.
- Dots are slow for Presidio's web address pattern even with spaces around
  them, and slower the longer the run: 0.2 ms a dot in 60-dot leaders,
  1.5 ms a dot in runs of a thousand or more. At the service's ten-second
  limit a run of 8,000 dots, or a blank form that is mostly dot leaders
  (90,000 dots in 100,000 characters), is refused, where Presidio's own
  60 seconds would have scanned it in full. Raise
  `PRESIDIO_PATTERN_SECONDS` for documents like that.
- The package learns of a timeout from a warning Presidio logs. A scan
  refuses to run, with a `RuntimeError`, when that warning could not arrive:
  the `presidio-analyzer` logger or the package's handler on it is
  silenced, filtered, removed, replaced or put behind another handler.
  `logging.config.dictConfig` and `fileConfig` do this when they are not
  told to keep existing loggers (`disable_existing_loggers` set to false),
  and also when they configure the `presidio-analyzer` logger itself,
  which replaces that logger's handlers. An incremental `dictConfig` does
  neither. The service also forces one timeout at startup and does not
  start unless it is noticed, so a Presidio release that changes the
  warning stops the service instead of quietly switching the refusal off.
  Library users can run the same check with `confirm_timeouts_are_seen()`
  before any scan is running. Two things get none of this: an engine from
  `build_analyzer()` that is called directly, and a process that, after
  startup, patches logging itself so that Presidio's messages are
  rewritten or dropped: a log record factory
  (`logging.setLogRecordFactory`) or a replaced method of the logger or of
  a handler class.

## Batches

`BatchProcessor` refuses input that looks like one note split into
characters, because each character would come back unredacted. A column of
real one-character values ("M", "F") needs `allow_single_characters=True`.

## Web UI

Open `http://localhost:5000/` in a browser to use the interactive web interface
for anonymizing text.

## API

Every `POST` except `/logout` takes a JSON object with
`Content-Type: application/json`. Every error is JSON, `{"error": "..."}`:

| Status | When |
|---|---|
| 400 | Missing or wrongly typed field, unknown `method` or `lang`, text that is not valid Unicode, a number too long for `adjust_numbers` |
| 401 | Not logged in, or wrong username or password |
| 413 | `text` longer than `PRESIDIO_MAX_TEXT_CHARS` |
| 415 | Body not sent as JSON |
| 422 | The text could not be scanned in full: splitting it into words, or one detection pattern, ran out of time. Nothing is returned |
| 429 | Too many failed logins; `Retry-After` gives the wait in seconds |

Responses are sent with `Cache-Control: no-store`.

### Login limits and sessions

Five wrong passwords from one address, or twenty for one username from any
address, pause logins for that address or username for five minutes. An
attempt is counted before its password is checked, so guesses sent at the same
moment cannot get past the limit.

- The counts are kept per worker process (and per instance on an autoscaled
  host), so the real ceiling is the limit times the number of workers.
- Each worker remembers at most 10,000 addresses and 10,000 usernames with
  recent failures. When one of those lists is full, an address or username
  not yet on it is refused until an entry expires, the real user included.
  Nothing is forgotten to make room, so a flood of made-up usernames cannot
  push a paused one out.
- The per-username limit is what holds against an attacker with many
  addresses. Its cost: anyone who knows the username can keep its login
  paused by failing on purpose, about four requests a minute. Sessions already
  signed in keep working, and the pause ends five minutes after the failures
  stop.
- A session ends `PRESIDIO_SESSION_HOURS` after sign-in, whether or not it is
  in use.
- The session is a signed cookie with no record on the server. Logging out
  clears it in that browser; a copy of the cookie taken beforehand stays valid
  until the session ends. Changing `PRESIDIO_SESSION_SECRET` ends every
  session at once.

### Health Check
GET /health

Response:
```json
{ "status": "ok" }
```

### Log in
POST /login

Request JSON:
```json
{ "username": "your-admin-username", "password": "..." }
```

The response sets the session cookie that the endpoints below require.
`POST /logout` ends the session and `GET /session` reports it.

### Anonymize Text
POST /anonymize

Request JSON:
```json
{ "text": "Patient John Smith was seen at St. Mary's Hospital." }
```

Response JSON:
```json
{ "text": "Patient <PII> was seen at <PII>." }
```

### Extract PII
POST /pii/extract

Request JSON:
```json
{ "text": "Patient John Smith, SSN 126-48-6789", "lang": "en" }
```

Response JSON:
```json
{ "entities": [
  { "label": "PERSON", "text": "John Smith", "start": 8, "end": 18, "score": 0.85 },
  { "label": "US_SSN", "text": "126-48-6789", "start": 24, "end": 35, "score": 0.85 }
] }
```

### De-identify
POST /pii/deidentify

Request JSON (`method` is one of `mask`, `replace`, `hash`, `shift_dates`):
```json
{ "text": "John Smith born 01/02/1980", "method": "shift_dates", "date_shift_days": 180 }
```

Response JSON:
```json
{ "text": "[PERSON] born 06/30/1980", "method": "shift_dates" }
```

`date_shift_days` must be between -36500 and 36500. With `0`, or for a date
the service cannot parse, the date is masked instead of shifted.

The extract and de-identify endpoints follow the API of
[`maziyarpanahi/openmed`](https://github.com/maziyarpanahi/openmed), backed
here by Presidio.

## Client Example

```python
import getpass
import os
import requests

def anonymize_via_api(text: str, base_url: str = "http://localhost:5000") -> str:
    client = requests.Session()
    login = client.post(
        f"{base_url}/login",
        json={
            "username": os.environ["PRESIDIO_USERNAME"],
            "password": getpass.getpass("Presidio password: "),
        },
        timeout=5,
    )
    login.raise_for_status()
    response = client.post(f"{base_url}/anonymize", json={"text": text}, timeout=5)
    response.raise_for_status()
    return response.json().get("text", "")

clean_text = anonymize_via_api("John Doe visited the clinic.")
print(clean_text)
```

## Docker

### Build Image
Build from the repository root (the image needs the `anonymize_data` package):
```bash
docker build -f presidio_service/Dockerfile -t presidio-service .
```

### Run Container
```bash
docker run --env-file /secure/path/presidio.env -e PRESIDIO_TRUSTED_PROXIES=0 -p 5000:5000 presidio-service
```

The env file must define the three required variables above and remain outside
the image and source repository. The container runs as an unprivileged user
(uid 10001).

`-p 5000:5000` lets clients reach the service directly, hence
`PRESIDIO_TRUSTED_PROXIES=0`. Leave it out when a reverse proxy that
terminates TLS sits in front.
