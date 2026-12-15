import asyncio
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import httpx

from main import Config, Detector, Proxy, RateLimiter

SECRET = "synthetic-password-for-tests"


class Stream(httpx.AsyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk


class DetectionTests(unittest.TestCase):
    def test_assignment_redaction(self):
        d = Detector()
        value = json.dumps({"password": SECRET, "safe": "hello"})
        redacted = d.redact(value, d.find(value))
        self.assertEqual(json.loads(redacted), {"password": "[REDACTED]", "safe": "hello"})

    def test_custom_key(self):
        d = Detector(("internal_credential",))
        self.assertTrue(d.find("internal_credential=abc123"))
        self.assertEqual(d.find("public_name=hello"), [])

    def test_formats(self):
        d = Detector()
        for value in ("ghp_" + "X" * 36, "AKIA" + "A" * 16,
                      "Bearer " + "X" * 20, "-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----",
                      "postgresql://test:synthetic@localhost/db"):
            self.assertTrue(d.find(value), value)

    def test_placeholders(self):
        self.assertFalse(Detector().find('{"password":"[REDACTED]"}'))

    def test_rate_limit(self):
        r = RateLimiter(2)
        self.assertTrue(r.allow("a"))
        self.assertTrue(r.allow("a"))
        self.assertFalse(r.allow("a"))
        self.assertTrue(r.allow("b"))

    def test_fixed_origin(self):
        for url in ("file:///etc/passwd", "http://user:pass@example.org", "https://example.org/path"):
            with self.assertRaises(ValueError):
                Config(url)


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.log = str(Path(self.temp.name) / "events.jsonl")

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def call(self, mode, body=b"", headers=None, method="GET", path="/", request_headers=None,
                   request_body=None, status=200, **settings):
        seen = []

        async def handler(request):
            seen.append(request)
            return httpx.Response(status, headers=headers or {"content-type": "application/json"},
                                  stream=Stream([body[:len(body)//2], body[len(body)//2:]]))

        proxy = Proxy(Config("http://origin.test", mode=mode, event_log=self.log, **settings),
                      transport=httpx.MockTransport(handler))
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=proxy),
                                         base_url="http://proxy.test") as c:
                response = await c.request(method, path, headers=request_headers, content=request_body)
            return response, seen
        finally:
            await proxy.client.aclose()

    async def test_block_and_no_secret_in_log(self):
        result, _ = await self.call("block", json.dumps({"password": SECRET}).encode())
        self.assertEqual(result.status_code, 502)
        self.assertNotIn(SECRET, result.text)
        self.assertNotIn(SECRET, Path(self.log).read_text())
        self.assertIn("blocked", Path(self.log).read_text())

    async def test_escaped_json_key(self):
        body = b'{"pass\\u0077ord":"synthetic"}'
        response, _ = await self.call("block", body)
        self.assertEqual(response.status_code, 502)
        response, _ = await self.call("redact", body)
        self.assertEqual(response.json(), {"password": "[REDACTED]"})

    async def test_invalid_json_rejected(self):
        result, _ = await self.call("block", b'{"password":')
        self.assertEqual(result.status_code, 502)

    async def test_monitor_preserves_body(self):
        body = json.dumps({"password": SECRET}).encode()
        result, _ = await self.call("monitor", body)
        self.assertEqual(result.content, body)

    async def test_redact_and_invalidate_cache(self):
        result, _ = await self.call("redact", json.dumps({"password": SECRET}).encode(),
                                    headers={"content-type": "application/json", "etag": "stale"})
        self.assertEqual(result.json()["password"], "[REDACTED]")
        self.assertNotIn("etag", result.headers)
        self.assertEqual(result.headers["cache-control"], "no-store")

    async def test_clean_response_and_forward_request(self):
        result, seen = await self.call("block", b'{"ok":true}', method="POST",
                                       path="/api?q=1", request_body=b"hello",
                                       request_headers={"x-forwarded-for": "bad", "connection": "x-hop",
                                                        "x-hop": "bad", "range": "bytes=0-5"})
        self.assertEqual(result.json(), {"ok": True})
        self.assertEqual(str(seen[0].url), "http://origin.test/api?q=1")
        self.assertEqual(seen[0].content, b"hello")
        for key in ("x-forwarded-for", "x-hop", "range"):
            self.assertNotIn(key, seen[0].headers)

    async def test_sensitive_header_blocks_even_in_redact(self):
        result, _ = await self.call("redact", b'{}', headers={"x-api-key": SECRET})
        self.assertEqual(result.status_code, 502)

    async def test_set_cookie_preserved(self):
        result, _ = await self.call("block", b'{}', headers=[("set-cookie", "a=one"),
                                                            ("set-cookie", "b=two")])
        self.assertEqual(result.headers.get_list("set-cookie"), ["a=one", "b=two"])

    async def test_cookie_isolation(self):
        seen = []
        async def handler(request):
            seen.append(request.headers.get("cookie"))
            return httpx.Response(200, headers={"set-cookie": "session=synthetic; Path=/"},
                                  stream=Stream([b"ok"]))
        proxy = Proxy(Config("http://origin.test", event_log=self.log),
                      transport=httpx.MockTransport(handler))
        try:
            for cookie in ("first=value", None):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=proxy),
                                             base_url="http://proxy.test") as c:
                    await c.get("/", headers={"cookie": cookie} if cookie else {})
            self.assertEqual(seen, ["first=value", None])
            self.assertEqual(len(proxy.client.cookies), 0)
        finally:
            await proxy.client.aclose()

    async def test_uninspectable_and_large_responses(self):
        for body, headers, status in [(b"binary\x00", {"content-type":"image/png"}, 200),
                                      (b"fake", {"content-encoding":"gzip"}, 200),
                                      (b"x"*1025, {"content-type":"text/plain"}, 200),
                                      (b"partial", {"content-type":"text/plain"}, 206)]:
            response, _ = await self.call("block", body, headers=headers, status=status,
                                          max_response_bytes=1024)
            self.assertEqual(response.status_code, 502)

    async def test_explicit_media_exception(self):
        result, _ = await self.call("block", b"binary\x00", headers={"content-type":"image/png"},
                                    uninspected_media_types=("image/png",))
        self.assertEqual(result.content, b"binary\x00")
        self.assertIn("uninspected_media", Path(self.log).read_text())

    async def test_request_limit(self):
        result, seen = await self.call("block", b"{}", method="POST", request_body=b"x"*1025,
                                       max_request_bytes=1024)
        self.assertEqual(result.status_code, 413)
        self.assertFalse(seen)

    async def test_origin_not_selected_by_path(self):
        result, seen = await self.call("block", b"{}", path="/%2F%2Fother.test")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(seen[0].url.host, "origin.test")

    async def test_known_environment_secret(self):
        with patch.dict("os.environ", {"SENTINEL_TEST_SECRET": "opaque-test-value-123"}):
            result, _ = await self.call("redact", b'{"value":"opaque-test-value-123"}',
                                        known_secret_env=("SENTINEL_TEST_SECRET",))
            self.assertEqual(result.json()["value"], "[REDACTED]")
            self.assertNotIn("opaque-test-value", Path(self.log).read_text())
            self.assertNotIn("SENTINEL_TEST_SECRET", Path(self.log).read_text())

    async def test_path_guard(self):
        for path in ("/.env", "/%2Eenv", "/.git/config", "/backup/key.pem"):
            result, seen = await self.call("block", path=path)
            self.assertEqual(result.status_code, 403)
            self.assertFalse(seen)
        result, seen = await self.call("monitor", b"{}", path="/.env")
        self.assertEqual(result.status_code, 200)
        self.assertTrue(seen)

    async def test_private_key_redact_blocks(self):
        result, _ = await self.call("redact", b"-----BEGIN PRIVATE KEY-----\nSYNTHETIC",
                                    headers={"content-type":"text/plain"})
        self.assertEqual(result.status_code, 502)
        self.assertNotIn("SYNTHETIC", result.text)

    async def test_duplicate_json_rejected(self):
        result, _ = await self.call("block", b'{"password":"synthetic","password":"[REDACTED]"}')
        self.assertEqual(result.status_code, 502)

    async def test_sensitive_json_key_blocks(self):
        body = json.dumps({"ghp_" + "X"*36: "value"}).encode()
        result, _ = await self.call("redact", body)
        self.assertEqual(result.status_code, 502)

    async def test_event_log_rotation(self):
        for _ in range(12):
            await self.call("block", b'{"password":"synthetic"}', event_log_max_bytes=1024)
        backup = Path(self.log + ".1")
        self.assertTrue(backup.is_file())
        self.assertLessEqual(Path(self.log).stat().st_size, 1024)
        self.assertLessEqual(backup.stat().st_size, 1024)

    async def test_health_no_upstream(self):
        result, seen = await self.call("block", path="/__zerosentinel/health")
        self.assertEqual(result.json(), {"status": "ok"})
        self.assertFalse(seen)


if __name__ == "__main__":
    unittest.main()
