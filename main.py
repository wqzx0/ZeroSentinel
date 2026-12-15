"""ZeroSentinel — local HTTP response inspection proxy, by wqzx0."""

from __future__ import annotations

import argparse
import asyncio
import collections
import dataclasses
import datetime as dt
import http.cookiejar
import json
import logging
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx
import uvicorn

VERSION = "1.1.0"
REPLACEMENT = "[REDACTED]"
MAX_FINDINGS = 2048
LOG = logging.getLogger("zerosentinel")
HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization",
       b"te", b"trailer", b"transfer-encoding", b"upgrade", b"proxy-connection"}
REQUEST_DROP = HOP | {b"host", b"content-length", b"accept-encoding", b"range",
                      b"if-range", b"expect", b"forwarded"}
CONDITIONAL = {b"if-none-match", b"if-modified-since"}
RESPONSE_DROP = HOP | {b"content-length"}
KEYS = ("password", "passwd", "pwd", "secret", "client_secret", "api_key",
        "apikey", "api-key", "client-secret", "access_token", "refresh_token", "auth_token", "token",
        "private_key", "database_url", "db_password", "aws_secret_access_key")
BUILTIN = (
    ("private-key-marker", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    ("github-token", r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})"),
    ("aws-access-key", r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    ("jwt", r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}"),
    ("bearer-token", r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/-]{12,}={0,2}"),
    ("stripe-key", r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}"),
    ("google-api-key", r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}"),
    ("openai-key", r"(?<![A-Za-z0-9_])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,255}"),
    ("slack-token", r"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("database-credential", r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s/@:]+:[^\s/@]+@"),
)
PLACEHOLDERS = {"[redacted]", "redacted", "null", "none", "undefined", "changeme",
                "your_api_key", "your_token", "example", "********"}


@dataclasses.dataclass(frozen=True)
class Finding:
    rule: str
    start: int
    end: int


class InspectionLimit(ValueError):
    pass


class Detector:
    def __init__(self, extra_keys: tuple[str, ...] = (), known_values: tuple[str, ...] = ()):
        self.keys = set(KEYS + extra_keys)
        self.rules = [(name, re.compile(pattern)) for name, pattern in BUILTIN]
        # Never report secret contents or environment-variable names.
        self.known = re.compile("|".join(re.escape(v) for v in sorted(set(known_values), key=len, reverse=True))) if known_values else None
        keys = "|".join(re.escape(k) for k in sorted(set(KEYS + extra_keys), key=len, reverse=True))
        # Named value groups preserve JSON syntax and assignment prefixes when redacting.
        prefix = rf"(?<![\w-])(?:{keys})[\x22\x27]?[ \t]*[:=][ \t]*"
        self.assigned = (
            re.compile(prefix + r'"(?P<value>(?:\\.|[^"\\\r\n]){1,8192})"', re.I),
            re.compile(prefix + r"'(?P<value>[^'\r\n]{1,8192})'", re.I),
            re.compile(prefix + r'(?P<value>[^\s"\x27<>,;&}}\]]{3,8192})', re.I),
        )

    def find(self, value: str, *, header: str = "") -> list[Finding]:
        hits = []
        def add(hit):
            if len(hits) >= MAX_FINDINGS:
                raise InspectionLimit("too many findings")
            hits.append(hit)
        if header.lower() in self.keys or header.lower() in {"authorization", "x-api-key", "proxy-authorization"}:
            if value.strip() and value.lower() not in PLACEHOLDERS:
                add(Finding("sensitive-header", 0, len(value)))
        if self.known:
            for m in self.known.finditer(value):
                add(Finding("configured-secret", m.start(), m.end()))
        for name, rule in self.rules:
            for m in rule.finditer(value):
                add(Finding(name, m.start(), m.end()))
        for rule in self.assigned:
            for m in rule.finditer(value):
                if m["value"].lower() not in PLACEHOLDERS:
                    add(Finding("credential-assignment", *m.span("value")))
        return sorted(set(hits), key=lambda h: (h.start, h.end, h.rule))

    def inspect_json(self, value: Any) -> tuple[Any, list[str]]:
        """Inspect decoded JSON, including escaped key names and string values."""
        rules: list[str] = []
        def walk(item):
            if len(rules) >= MAX_FINDINGS:
                raise InspectionLimit("too many findings")
            if isinstance(item, dict):
                output = {}
                for key, val in item.items():
                    key_hits = self.find(key)
                    if key_hits:
                        # Rewriting object keys can change application semantics or create collisions.
                        rules.append("sensitive-json-key")
                        rules.extend(h.rule for h in key_hits)
                    if (key.lower() in self.keys and val is not None and not isinstance(val, bool)
                            and str(val).lower() not in PLACEHOLDERS):
                        rules.append("json-sensitive-key")
                        output[key] = REPLACEMENT
                    else:
                        output[key] = walk(val)
                return output
            if isinstance(item, list):
                return [walk(child) for child in item]
            if isinstance(item, str):
                hits = self.find(item)
                rules.extend(h.rule for h in hits)
                return self.redact(item, hits)
            return item
        return walk(value), rules

    @staticmethod
    def redact(value: str, hits: list[Finding]) -> str:
        spans: list[list[int]] = []
        for hit in sorted(hits, key=lambda h: (h.start, h.end)):
            if spans and hit.start <= spans[-1][1]:
                spans[-1][1] = max(spans[-1][1], hit.end)
            else:
                spans.append([hit.start, hit.end])
        pieces = []
        cursor = 0
        for start, end in spans:
            pieces.extend((value[cursor:start], REPLACEMENT))
            cursor = end
        pieces.append(value[cursor:])
        return "".join(pieces)


@dataclasses.dataclass(frozen=True)
class Config:
    upstream: str
    mode: str = "monitor"
    bind: str = "127.0.0.1"
    port: int = 8080
    max_request_bytes: int = 2 * 1024 * 1024
    max_response_bytes: int = 2 * 1024 * 1024
    timeout_seconds: float = 15
    concurrency: int = 32
    rate_per_minute: int = 0
    event_log: str = "data/events.jsonl"
    extra_keys: tuple[str, ...] = ()
    uninspected_media_types: tuple[str, ...] = ()
    ignored_response_headers: tuple[str, ...] = ("set-cookie",)
    discord_webhook: bool = False
    known_secret_env: tuple[str, ...] = ()
    guard_sensitive_paths: bool = True
    event_log_max_bytes: int = 5 * 1024 * 1024

    def __post_init__(self):
        origin = httpx.URL(self.upstream)
        if (origin.scheme not in {"http", "https"} or not origin.host or origin.username
                or origin.password or origin.raw_path != b"/" or origin.fragment):
            raise ValueError("upstream must be an HTTP(S) origin with no path, query or credentials")
        if self.mode not in {"monitor", "redact", "block"}:
            raise ValueError("invalid mode")
        if not (1 <= self.port <= 65535 and 1 <= self.concurrency <= 128):
            raise ValueError("invalid port or concurrency")
        if not (1024 <= self.max_request_bytes <= 8 * 1024 * 1024
                and 1024 <= self.max_response_bytes <= 8 * 1024 * 1024):
            raise ValueError("body limits must be 1 KiB to 8 MiB")
        if not (0 < self.timeout_seconds <= 120 and 0 <= self.rate_per_minute <= 100000):
            raise ValueError("invalid timeout or rate limit")
        if not (1024 <= self.event_log_max_bytes <= 100 * 1024 * 1024):
            raise ValueError("invalid log size")
        if type(self.guard_sensitive_paths) is not bool or type(self.discord_webhook) is not bool:
            raise ValueError("invalid boolean")
        if not isinstance(self.known_secret_env, (list, tuple)) or len(self.known_secret_env) > 32 or not all(
            isinstance(v, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", v)
            for v in self.known_secret_env
        ):
            raise ValueError("invalid known_secret_env")
        object.__setattr__(self, "known_secret_env", tuple(self.known_secret_env))
        for field in ("extra_keys", "uninspected_media_types", "ignored_response_headers"):
            values = getattr(self, field)
            if not isinstance(values, (tuple, list)) or len(values) > 64 or not all(
                isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9_.+/-]{1,64}", v) for v in values
            ):
                raise ValueError(f"invalid {field}")
            object.__setattr__(self, field, tuple(v.lower() for v in values))


def load_config(path: str) -> Config:
    values = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(values, dict):
        raise ValueError("configuration must be a JSON object")
    if os.getenv("ZEROSENTINEL_UPSTREAM"):
        values["upstream"] = os.environ["ZEROSENTINEL_UPSTREAM"]
    return Config(**values)


def known_values(config: Config) -> tuple[str, ...]:
    values = tuple(os.environ.get(name, "") for name in config.known_secret_env)
    if any(not (8 <= len(value) <= 1024) for value in values):
        raise ValueError("configured secret environment variable missing or outside size limit")
    return values


def sensitive_path(path: str) -> bool:
    # Inspect common encoded forms; the upstream is still responsible for access control.
    for _ in range(3):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    for segment in path.lower().replace(chr(92), "/").split("/"):
        segment = segment.split(";", 1)[0].rstrip(" .")
        if (segment in {".git", ".ssh", ".aws", ".env", "id_rsa", "id_ed25519"}
                or segment.startswith(".env.") or segment.endswith((".pem", ".key", ".p12", ".pfx"))):
            return True
    return False


def strict_json(value):
    def pairs(items):
        result = {}
        for key, val in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = val
        return result
    def invalid_constant(_):
        raise ValueError("nonstandard JSON constant")
    return json.loads(value, object_pairs_hook=pairs, parse_constant=invalid_constant)


class RejectCookies(http.cookiejar.DefaultCookiePolicy):
    def set_ok(self, cookie, request):
        return False


class EventLog:
    def __init__(self, config: Config):
        self.path = Path(config.event_log)
        self.max_bytes = config.event_log_max_bytes
        self.webhook = os.getenv("ZEROSENTINEL_DISCORD_WEBHOOK", "") if config.discord_webhook else ""
        if self.webhook:
            url = httpx.URL(self.webhook)
            if (url.scheme != "https" or url.host != "discord.com" or url.port not in (None, 443)
                    or url.username or url.password or url.query or url.fragment
                    or not re.fullmatch(r"/api/webhooks/\d+/[A-Za-z0-9_-]+", url.path)):
                raise ValueError("invalid Discord webhook URL")
        self.last_alert = -float("inf")

    async def record(self, action: str, rules: list[str], request_id: str) -> None:
        event = {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                 "request_id": request_id, "action": action,
                 "rules": sorted(set(rules)), "finding_count": len(rules)}
        # Never include bodies, header values, URLs, paths, IPs or exception details.
        line = json.dumps(event, separators=(",", ":")) + "\n"
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.is_file() and not self.path.is_symlink() and self.path.stat().st_size + len(line.encode("utf-8")) > self.max_bytes:
                self.path.replace(self.path.with_name(self.path.name + ".1"))
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as file:
                file.write(line)
        except OSError:
            LOG.error("event log unavailable")
        LOG.info("event %s %s (%d findings)", request_id, action, len(rules))
        if self.webhook and time.monotonic() - self.last_alert >= 30:
            self.last_alert = time.monotonic()
            try:
                async with asyncio.timeout(3):
                    async with httpx.AsyncClient(trust_env=False, follow_redirects=False) as client:
                        response = await client.post(self.webhook, json={"content": "ZeroSentinel: " + line,
                                                               "allowed_mentions": {"parse": []}})
                        if not response.is_success:
                            LOG.warning("webhook delivery failed")
            except (httpx.HTTPError, TimeoutError):
                LOG.warning("webhook delivery failed")


class RateLimiter:
    def __init__(self, rate: int):
        self.rate = rate
        self.entries: dict[str, tuple[int, float]] = {}

    def allow(self, peer: str) -> bool:
        if not self.rate:
            return True
        now = time.monotonic()
        if peer not in self.entries and len(self.entries) >= 4096:
            self.entries = {k: v for k, v in self.entries.items() if now - v[1] < 60}
            if len(self.entries) >= 4096:
                return False
        count, start = self.entries.get(peer, (0, now))
        if now - start >= 60:
            count, start = 0, now
        if count >= self.rate:
            return False
        self.entries[peer] = (count + 1, start)
        return True


def clean_headers(headers, drop):
    connection = {v.strip().lower() for k, vals in headers if k.lower() == b"connection"
                  for v in vals.split(b",")}
    return [(k.lower(), v) for k, v in headers if k.lower() not in drop | connection]


async def reply(send, status, body=b"", headers=(), *, head=False):
    headers = list(headers)
    if status not in (204, 304) and not 100 <= status < 200 and not head:
        headers.append((b"content-length", str(len(body)).encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": b"" if head or status in (204, 304) else body})


async def error(send, status, code, request_id, *, head=False):
    body = json.dumps({"error": code, "request_id": request_id}).encode()
    await reply(send, status, body, [(b"content-type", b"application/json"),
                                      (b"cache-control", b"no-store"),
                                      (b"x-content-type-options", b"nosniff")], head=head)


class Proxy:
    def __init__(self, config: Config, transport=None):
        self.cfg = config
        self.origin = httpx.URL(config.upstream)
        self.detector = Detector(config.extra_keys, known_values(config))
        self.events = EventLog(config)
        self.rate = RateLimiter(config.rate_per_minute)
        self.client = httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False,
            cookies=http.cookiejar.CookieJar(policy=RejectCookies()),
            timeout=httpx.Timeout(config.timeout_seconds),
            limits=httpx.Limits(max_connections=config.concurrency,
                                max_keepalive_connections=min(config.concurrency, 16)),
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await self.client.aclose()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            return
        rid = secrets.token_hex(8)
        head = scope["method"] == "HEAD"
        try:
            async with asyncio.timeout(self.cfg.timeout_seconds):
                result = await self.process(scope, receive, rid)
        except InspectionLimit:
            await self.events.record("unsupported_response", ["finding-limit"], rid)
            result = (502, "unsupported_response", None)
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, ValueError):
            result = (502, "upstream_unavailable", None)
        if result is None:  # client disconnected
            return
        status, body, headers = result
        if headers is None:
            await error(send, status, body, rid, head=head)
        else:
            await reply(send, status, body, headers, head=head)

    async def process(self, scope, receive, rid):
        fail = lambda status, code: (status, code, None)
        method = scope["method"]
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            return fail(405, "unsupported_method")
        peer = (scope.get("client") or ("unknown", 0))[0]
        if not self.rate.allow(peer):
            return fail(429, "rate_limit")
        raw_path = scope.get("raw_path") or scope["path"].encode("utf-8")
        query = scope.get("query_string", b"")
        if not raw_path.startswith(b"/") or b"?" in raw_path or b"#" in raw_path:
            return fail(400, "invalid_path")
        if raw_path == b"/__zerosentinel/health" and method in {"GET", "HEAD"}:
            return 200, b'{"status":"ok"}', [(b"content-type", b"application/json"),
                                               (b"cache-control", b"no-store")]
        if self.cfg.guard_sensitive_paths and sensitive_path(scope["path"]):
            action = "detected_path" if self.cfg.mode == "monitor" else "blocked_path"
            await self.events.record(action, ["sensitive-path"], rid)
            if self.cfg.mode != "monitor":
                return fail(403, "sensitive_path_blocked")
        data = bytearray()
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return None
            if msg["type"] != "http.request":
                return fail(400, "invalid_request")
            data.extend(msg.get("body", b""))
            if len(data) > self.cfg.max_request_bytes:
                return fail(413, "request_too_large")
            if not msg.get("more_body"):
                break
        drop = REQUEST_DROP | (CONDITIONAL if self.cfg.mode != "monitor" else set())
        headers = [(k, v) for k, v in clean_headers(scope["headers"], drop)
                   if not k.startswith(b"x-forwarded-")]
        headers.append((b"accept-encoding", b"identity"))
        # Fixed origin, never an arbitrary client-selected host; redirects are not followed.
        target = self.origin.copy_with(raw_path=raw_path + (b"?" + query if query else b""))
        if (target.host, target.port, target.scheme) != (self.origin.host, self.origin.port, self.origin.scheme):
            return fail(400, "invalid_target")
        # A fresh Request prevents shared client cookie defaults being applied to later requests.
        req = httpx.Request(method, target, headers=headers, content=bytes(data))
        res = await self.client.send(req, stream=True)
        try:
            encoding = res.headers.get("content-encoding", "identity").lower().strip()
            media = res.headers.get("content-type", "").split(";", 1)[0].lower().strip()
            if res.status_code == 206 or (res.status_code == 304 and self.cfg.mode != "monitor") or encoding not in {"identity", ""} or media == "text/event-stream":
                await self.events.record("unsupported_response", ["uninspectable-response"], rid)
                return fail(502, "unsupported_response")
            raw = bytearray()
            async for chunk in res.aiter_raw(chunk_size=65536):
                if len(raw) + len(chunk) > self.cfg.max_response_bytes:
                    await self.events.record("response_too_large", ["size-limit"], rid)
                    return fail(502, "response_too_large")
                raw.extend(chunk)
            status = res.status_code
            if status < 200:
                return fail(502, "unsupported_response")
            body = bytes(raw)
            response_headers = clean_headers(res.headers.raw, RESPONSE_DROP)
        finally:
            await res.aclose()

        findings = []
        output_headers = []
        changed = False
        for key, value in response_headers:
            name = key.decode("ascii")
            decoded = value.decode("latin-1")
            hits = [] if name in self.cfg.ignored_response_headers else self.detector.find(decoded, header=name)
            findings.extend(h.rule for h in hits)
            # Modifying arbitrary structured headers (Location, cookies, CSP, etc.) is unsafe.
            if hits and self.cfg.mode != "monitor":
                await self.events.record("blocked", findings, rid)
                return fail(502, "sensitive_response_blocked")
            output_headers.append((key, value))

        if body:
            try:
                if b"\x00" in body:
                    raise UnicodeError("binary")
                decoded = body.decode("utf-8")
            except UnicodeError:
                if media not in self.cfg.uninspected_media_types:
                    await self.events.record("unsupported_response", ["non-utf8-body"], rid)
                    return fail(502, "unsupported_response")
                await self.events.record("uninspected_media", ["configured-media-exception"], rid)
            else:
                is_json = media == "application/json" or media.endswith("+json")
                # Inspect decoded strings first: JSON escapes cannot hide ordinary secret patterns.
                if is_json:
                    try:
                        parsed = strict_json(decoded)
                        transformed, json_rules = self.detector.inspect_json(parsed)
                    except (ValueError, RecursionError):
                        await self.events.record("unsupported_response", ["invalid-json"], rid)
                        return fail(502, "unsupported_response")
                    findings.extend(json_rules)
                    if json_rules and self.cfg.mode == "redact":
                        decoded = json.dumps(transformed, ensure_ascii=True)
                        changed = True
                hits = self.detector.find(decoded)
                findings.extend(h.rule for h in hits)
                if (hits or changed) and self.cfg.mode == "redact":
                    body = self.detector.redact(decoded, hits).encode("utf-8")
                    if media == "application/json" or media.endswith("+json"):
                        try:
                            strict_json(body)
                        except (ValueError, UnicodeError):
                            await self.events.record("blocked", findings, rid)
                            return fail(502, "sensitive_response_blocked")
                    changed = True
        # A partial PEM marker or secret-bearing JSON key is not safely redactable.
        if self.cfg.mode == "redact" and {"private-key-marker", "sensitive-json-key"}.intersection(findings):
            await self.events.record("blocked", findings, rid)
            return fail(502, "sensitive_response_blocked")
        if findings:
            action = {"monitor": "detected", "redact": "redacted", "block": "blocked"}[self.cfg.mode]
            await self.events.record(action, findings, rid)
            if self.cfg.mode == "block":
                return fail(502, "sensitive_response_blocked")
        if self.cfg.mode != "monitor":
            output_headers = [(k, v) for k, v in output_headers if k not in {b"cache-control", b"expires"}]
            output_headers.append((b"cache-control", b"no-store"))
        if changed:
            invalid = {b"etag", b"last-modified", b"content-md5", b"digest", b"content-digest",
                       b"repr-digest", b"signature", b"signature-input", b"content-range",
                       b"accept-ranges", b"cache-control", b"expires"}
            output_headers = [(k, v) for k, v in output_headers if k not in invalid]
            output_headers.append((b"cache-control", b"no-store"))
        return status, body, output_headers


def stats(path: str):
    counts: collections.Counter = collections.Counter()
    rules: collections.Counter = collections.Counter()
    p = Path(path)
    for log in (p.with_name(p.name + ".1"), p):
        if not log.exists():
            continue
        with log.open(encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line)
                    counts[event["action"]] += 1
                    rules.update(event["rules"])
                except (ValueError, KeyError, TypeError):
                    continue
    print("ZeroSentinel | Security events")
    for key, value in sorted(counts.items()):
        print(f"  {key:24} {value:>8}")
    print(f"  {'Total':24} {sum(counts.values()):>8}")
    for key, value in rules.most_common():
        print(f"  {key:24} {value:>8}")


def main():
    parser = argparse.ArgumentParser(description="ZeroSentinel — response leak prevention by wqzx0")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--config", default="config.json")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="start the HTTP inspection proxy")
    sub.add_parser("check", help="validate configuration")
    sub.add_parser("stats", help="view local security event counts")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
    # HTTPX INFO logs include URLs (possibly credentials or webhook tokens).
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    try:
        cfg = load_config(args.config)
        if args.command == "check":
            EventLog(cfg)
            known_values(cfg)
            print(f"ZeroSentinel {VERSION} | configuration valid | mode: {cfg.mode}")
        elif args.command == "stats":
            stats(cfg.event_log)
        else:
            proxy = Proxy(cfg)
            print(f"ZeroSentinel {VERSION} | {cfg.mode.upper()} | {cfg.bind}:{cfg.port}", flush=True)
            uvicorn.run(proxy, host=cfg.bind, port=cfg.port, access_log=False,
                        proxy_headers=False, server_header=False, ws="none",
                        limit_concurrency=cfg.concurrency, timeout_keep_alive=5)
    except (OSError, ValueError, TypeError, httpx.InvalidURL):
        print("ZeroSentinel: invalid configuration or unavailable local resource.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
