<div align="center">

# ZeroSentinel

**Detect threats. Prevent leaks. Protect data.**

[![CI](https://github.com/wqzx0/ZeroSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/wqzx0/ZeroSentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.15-222222?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-222222)
![Version](https://img.shields.io/badge/Version-1.1.0-222222)

Lightweight, local-first HTTP response inspection and data leak prevention.

</div>

---

## Overview

ZeroSentinel acts as a reverse proxy between your website and its visitors. It inspects upstream HTTP responses for common credential patterns before forwarding them. The backend can use Python, PHP, Node.js, Go, or another HTTP framework.

```text
Visitor ── HTTPS / edge proxy ── ZeroSentinel ── Private web application
                                     │
                                     └── Metadata-only security events
```

## Features

- Detect common API keys, GitHub/AWS/Google/Stripe/Slack tokens, JWTs, private keys, database URLs and credential assignments.
- Scan UTF-8 response bodies, decoded JSON strings and response headers.
- Monitor, redact or block suspected leaks; preserve valid JSON where possible.
- Add custom sensitive fields and match explicitly configured environment secrets without printing their values.
- Detect requests to common sensitive files, including `.env`, `.git` and private-key files.
- Fixed upstream origin, bounded requests/responses, optional peer rate limiting and timeout enforcement.
- Rotating metadata-only JSONL event logs, terminal statistics and opt-in Discord notifications.
- Docker support, unit tests and automated dependency update proposals.

## Quick start

Recommended: Python **3.15.3**. The project also targets Python 3.12+.

```bash
git clone https://github.com/wqzx0/ZeroSentinel.git
cd ZeroSentinel
python -m venv .venv
```

Activate the environment:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

```bash
python -m pip install -r requirements.txt
python main.py check
python main.py serve
```

Start your own application at `http://127.0.0.1:8000`, then access it via `http://127.0.0.1:8080`. Change `upstream` and `port` in `config.json` as needed.

## Configuration

| Setting | Default | Description |
| :--- | :--- | :--- |
| `upstream` | `http://127.0.0.1:8000` | Fixed HTTP(S) backend origin |
| `mode` | `monitor` | Detection without altering supported responses |
| `bind` / `port` | `127.0.0.1` / `8080` | Local listener |
| `max_request_bytes` | 2 MiB | Maximum request size |
| `max_response_bytes` | 2 MiB | Maximum buffered response size |
| `timeout_seconds` | 15 | Total request/inspection deadline |
| `concurrency` | 32 | Server concurrency limit |
| `rate_per_minute` | 0 | Transport-peer requests per minute; 0 disables |
| `extra_keys` | `[]` | Additional sensitive field names |
| `ignored_response_headers` | `["set-cookie"]` | Explicit header inspection exceptions |
| `uninspected_media_types` | `[]` | Explicit media exceptions for non-UTF-8 bodies |
| `event_log` | `data/events.jsonl` | Metadata-only local event file |
| `discord_webhook` | false | Enable optional Discord notifications |
| `known_secret_env` | `[]` | Environment variable names to match by literal value |
| `guard_sensitive_paths` | true | Detect common sensitive-file paths |
| `event_log_max_bytes` | 5 MiB | Rotate event log and retain one backup |

| Mode | Behavior |
| :--- | :--- |
| Monitor | Log detected patterns and forward the original supported response. |
| Redact | Replace detected body values with `[REDACTED]`; block suspicious headers or invalid redaction. |
| Block | Return a generic HTTP 502 response for detected secrets. |

All modes reject oversized bodies, unexpected compressed responses, partial responses, event streams and unsupported non-UTF-8 bodies unless an explicit media exception applies. Monitor is a compatibility assessment mode, **not enforcement**.

```bash
python main.py --config config.local.json serve
python main.py stats
python main.py --version
python -m unittest discover -s tests -v
```

Discord alerts are disabled by default. To enable them, set `discord_webhook` to `true` and provide `ZEROSENTINEL_DISCORD_WEBHOOK` in the process environment. Alerts contain rule IDs, counts, actions and random request IDs, not matching values. Never commit your webhook URL.

### Try the protection locally

In a second terminal, start the synthetic upstream:

```bash
python examples/demo_server.py
```

Set `"mode": "block"` in `config.json` and run the proxy.

```bash
curl http://127.0.0.1:8080/
curl http://127.0.0.1:8080/leak
python main.py stats
```

The first response succeeds; the second is blocked with HTTP 502. A protected sensitive-file request gets HTTP 403. Monitor mode records but does not block detected patterns.

To match your own secrets, list only their environment-variable **names** in `known_secret_env`, and inject the corresponding values through your deployment's secret manager. Missing or invalid values prevent startup. Values are held in memory and never deliberately written to logs. Use only credentials you own; rotate any known exposed credential.

## Deployment

- Put your production HTTPS terminator (Nginx, Caddy or equivalent) in front of ZeroSentinel. Keep the upstream inaccessible to visitors, and prevent any route around inspection.
- Disable upstream compression and range responses for inspected routes. The proxy requests identity encoding and refuses unexpected compressed or partial responses.
- Keep caches outside the protected route disabled, review exceptions and false positives in monitor mode, then deliberately switch to block or redact.
- Enable rate limiting only with awareness of the network topology: behind another proxy, the socket peer can represent many visitors. No forwarded IP headers are trusted.
- Protect and rotate the event log file; configure container data storage and filesystem permissions.

Example local container, on a Docker network where the upstream service is named `app`:

```bash
docker build -t zerosentinel .
docker run --rm --network your-private-network -p 127.0.0.1:8080:8080 \
  -e ZEROSENTINEL_UPSTREAM=http://app:8000 zerosentinel
```

The image sets `"bind": "0.0.0.0"` inside the container. If you mount a custom config, retain that setting. The example assumes an existing upstream and network. Mount writable persistent storage at `/app/data` if event persistence is required.

## Security scope

ZeroSentinel is a **defense-in-depth prototype**, not a guarantee against data loss or a replacement for authentication, secret management, authorization, TLS, secure coding, or a full WAF. Detection is heuristic and may produce false positives and false negatives. Private-key markers and sensitive JSON keys block rather than attempting an unsafe partial redaction. Duplicate JSON keys and malformed JSON are rejected. The path guard is an additional check, not an access-control boundary. Encoded/obfuscated, encrypted, split or unknown secret formats can evade it. Legitimate credentials returned by login APIs may be blocked or redacted; review application behavior carefully.

By default, `Set-Cookie` is excluded to avoid breaking sessions. Any configured media/header exception can permit leaks. Binary downloads, WebSockets, server-sent events, non-UTF-8 text and transparent production streaming are not supported by default. No outbound traffic besides the fixed upstream and the opt-in validated Discord endpoint is intentionally generated. Do not expose a backend or logs directly to the internet. This release has not undergone an independent security audit.

If a secret has already leaked, revoke or rotate it, investigate its use, and remove it from the source.

## License

MIT © 2026 [wqzx0](https://github.com/wqzx0)
