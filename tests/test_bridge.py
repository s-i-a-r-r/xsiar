import json
import unittest
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from queue import Queue
from unittest.mock import patch
from urllib.parse import urlsplit

from xsiar import XsiarError, browser_passkey


class Bridge(unittest.TestCase):
    def test_unavailable(self):
        for opened in (False, True):
            with self.assertRaises(XsiarError):
                browser_passkey(
                    None, bytes(32), opener=lambda _, opened=opened: opened, timeout=0
                )
        with self.assertRaises(XsiarError):
            browser_passkey(None, b"bad")

    def test_no_reverse_dns(self):
        with (
            patch("socket.getfqdn", side_effect=AssertionError("unexpected DNS lookup")),
            self.assertRaisesRegex(XsiarError, "No browser opened"),
        ):
            browser_passkey(None, bytes(32), opener=lambda _: False)

    def test_guarded_callback(self):
        urls = Queue()
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(
                browser_passkey,
                b"test",
                bytes(32),
                opener=lambda u: urls.put(u) or True,
                timeout=15,
            )
            url = urlsplit(urls.get(timeout=2))

            def request(path, body=b"{}", method="POST", **custom):
                conn = HTTPConnection("127.0.0.1", url.port, timeout=2)
                headers = {
                    "Host": url.netloc,
                    "Origin": "http://" + url.netloc,
                    "Content-Type": "application/json",
                    "X-Xsiar": url.fragment,
                }
                conn.request(method, path, body, headers | custom)
                r = conn.getresponse()
                result = r.status, r.read()
                conn.close()
                return result

            self.assertEqual(request("/", method="GET", Host="example.org")[0], 404)
            html = request("/", method="GET")[1]
            self.assertIn(b'userVerification:"required"', html)
            self.assertNotIn(url.fragment.encode(), html)
            for overrides in [
                {"Origin": "https://example.org"},
                {"Host": "example.org"},
                {"X-Xsiar": "no"},
                {"Content-Type": "text/plain"},
            ]:
                self.assertEqual(request("/request", **overrides)[0], 403)
            # A rejected request must still yield an HTTP error when its body
            # spans several TCP segments. In particular, do not reset on Windows.
            for size in (1, 4096, 5000):
                self.assertEqual(
                    request("/request", b"x" * size, Origin="https://example.org")[0], 403
                )
            self.assertEqual(request("/request", b"?" * 5000)[0], 400)
            self.assertEqual(request("/result", b"not JSON")[0], 400)
            self.assertEqual(request("/wrong")[0], 404)
            self.assertEqual(
                json.loads(request("/request")[1])["id"], b64encode(b"test").decode()
            )
            for cid, material, code in (
                (b"bad", bytes(32), 400),
                (b"test", b"x", 400),
                (b"test", bytes(32), 400),
                (b"test", bytes(range(32)), 200),
            ):
                body = json.dumps(
                    dict(id=b64encode(cid).decode(), value=b64encode(material).decode())
                )
                self.assertEqual(request("/result", body)[0], code)
            self.assertEqual(future.result(), (b"test", bytes(range(32))))
