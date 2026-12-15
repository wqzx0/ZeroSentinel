"""ZeroSentinel: bounded HTTP response inspection proxy."""
import argparse
import asyncio
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import uvicorn

RULES = {
    "github": r"(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})",
    "aws": r"(?:AKIA|ASIA)[A-Z0-9]{16}",
    "google": r"AIza[A-Za-z0-9_-]{35}",
    "stripe": r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}",
    "slack": r"xox[baprs]-[A-Za-z0-9-]{10,255}",
    "openai": r"sk-(?:proj-)?[A-Za-z0-9_-]{20,255}",
    "jwt": r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "database": r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^ \t\r\n\"<>]+:[^ \t\r\n\"<>]+@",
}
KEYS = ["password", "passwd", "api_key", "apikey", "access_token", "refresh_token", "client_secret", "secret_key", "db_password", "authorization"]
DEFAULT = dict(upstream="http://127.0.0.1:8000", mode="monitor", bind="127.0.0.1", port=8080, max_request_bytes=2097152, max_response_bytes=2097152, timeout_seconds=15, concurrency=32, extra_keys=[], ignored_response_headers=["set-cookie"], event_log="data/events.jsonl")
HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization", b"te", b"trailer", b"transfer-encoding", b"upgrade"}

def config(path):
    c = DEFAULT | json.loads(Path(path).read_text(encoding="utf-8"))
    c["upstream"] = os.getenv("ZEROSENTINEL_UPSTREAM", c["upstream"])
    u = urlsplit(c["upstream"])
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError("Upstream must be a fixed HTTP(S) origin")
    if c["mode"] not in ("monitor", "redact", "block"):
        raise ValueError("Invalid mode")
    for k in ("max_request_bytes", "max_response_bytes", "timeout_seconds", "concurrency", "port"):
        if type(c[k]) is not int or c[k] <= 0:
            raise ValueError("Invalid positive integer: " + k)
    return c

def inspect(value, extra=()):
    hits = set()
    for name, pattern in RULES.items():
        value, count = re.subn(pattern, "[REDACTED]", value)
        if count:
            hits.add(name)
    keys = "|".join(re.escape(k) for k in KEYS + list(extra))
    pattern = r'(?i)(["\x27]?(?:' + keys + r')["\x27]?\s*[:=]\s*)(?:"[^"\r\n]+"|\x27[^\x27\r\n]+\x27|[^\s,;}\x22\x27<>]+)'
    def replace(m):
        v = m.group(0)[len(m.group(1)):]
        q = v[0] if v[0] in "\"'" else ""
        return m.group(1) + q + "[REDACTED]" + q
    value, count = re.subn(pattern, replace, value)
    if count:
        hits.add("credential_field")
    return value, hits

def headers_clean(headers, extra=()):
    excluded = HOP | set(extra)
    for k, v in headers:
        if k.lower() == b"connection":
            excluded.update(x.strip().lower() for x in v.split(b","))
    return [(k.lower(), v) for k, v in headers if k.lower() not in excluded]

def event(c, hits, action):
    record = dict(time=datetime.now(timezone.utc).isoformat(), id=uuid.uuid4().hex, rules=sorted(hits), action=action)
    p = Path(c["event_log"])
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    print("[ZeroSentinel]", action, ", ".join(sorted(hits)), flush=True)

async def respond(send, status, body, headers=None):
    h = headers if headers is not None else [(b"content-type", b"text/plain; charset=utf-8")]
    await send({"type":"http.response.start","status":status,"headers":h})
    await send({"type":"http.response.body","body":body})

def app(c):
    async def proxy(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                m = await receive()
                await send({"type":m["type"] + ".complete"})
                if m["type"] == "lifespan.shutdown":
                    return
        if scope["type"] != "http":
            await send({"type":"websocket.close","code":1008})
            return
        try:
            async with asyncio.timeout(c["timeout_seconds"]):
                body = bytearray()
                while True:
                    m = await receive()
                    if m["type"] == "http.disconnect":
                        return
                    body.extend(m.get("body", b""))
                    if len(body) > c["max_request_bytes"]:
                        return await respond(send, 413, b"Request too large")
                    if not m.get("more_body"):
                        break
                path = scope.get("raw_path", b"/")
                if not path.startswith(b"/") or path.startswith(b"//") or b"\\" in path:
                    return await respond(send, 400, b"Invalid path")
                url = c["upstream"].rstrip("/") + path.decode("ascii")
                if scope["query_string"]:
                    url += "?" + scope["query_string"].decode("ascii")
                h = headers_clean(scope["headers"], [b"host", b"content-length", b"accept-encoding", b"range", b"if-range", b"forwarded", b"x-forwarded-for", b"x-forwarded-host", b"x-forwarded-proto"])
                h.append((b"accept-encoding", b"identity"))
                async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=c["timeout_seconds"]) as client:
                    async with client.stream(scope["method"], url, headers=h, content=bytes(body)) as r:
                        if r.headers.get("content-encoding", "identity").lower() != "identity" or r.status_code == 206 or "text/event-stream" in r.headers.get("content-type", ""):
                            return await respond(send, 502, b"Unsupported upstream response")
                        data = bytearray()
                        async for chunk in r.aiter_raw():
                            data.extend(chunk)
                            if len(data) > c["max_response_bytes"]:
                                return await respond(send, 502, b"Response too large")
                        status = r.status_code
                        rh = headers_clean(r.headers.raw, [b"content-length"])
                original = data.decode("utf-8")
                clean, hits = inspect(original, c["extra_keys"])
                header_hits = set()
                for k, v in rh:
                    if k.decode("ascii").lower() not in c["ignored_response_headers"]:
                        _, found = inspect(v.decode("latin1"), c["extra_keys"])
                        header_hits.update(found)
                hits.update(header_hits)
                mode = c["mode"]
                if hits:
                    event(c, hits, mode)
                    if mode == "block" or (mode == "redact" and header_hits):
                        return await respond(send, 502, b"Response blocked by ZeroSentinel")
                    if mode == "redact":
                        if any(k == b"content-type" and b"json" in v for k,v in rh):
                            json.loads(clean)
                        data = clean.encode("utf-8")
                        rh = [(k,v) for k,v in rh if k not in (b"etag", b"content-md5", b"digest")]
                rh = [(k,v) for k,v in rh if k != b"cache-control"]
                rh.append((b"cache-control", b"no-store"))
        except (ValueError, UnicodeError, OSError, httpx.HTTPError, TimeoutError):
            return await respond(send, 502, b"Upstream inspection failed")
        await respond(send, status, bytes(data), rh)
    return proxy

def main():
    p = argparse.ArgumentParser(description="ZeroSentinel | HTTP leak prevention")
    p.add_argument("--config", default="config.json")
    p.add_argument("--version", action="version", version="ZeroSentinel 1.0.0")
    p.add_argument("command", choices=["serve", "check", "stats"], nargs="?", default="serve")
    args = p.parse_args()
    c = config(args.config)
    if args.command == "check":
        print("Configuration valid")
    elif args.command == "stats":
        path = Path(c["event_log"])
        print("Recorded events:", sum(1 for _ in path.open()) if path.exists() else 0)
    else:
        uvicorn.run(app(c), host=c["bind"], port=c["port"], limit_concurrency=c["concurrency"], proxy_headers=False, access_log=False, log_level="warning")

if __name__ == "__main__":
    main()
