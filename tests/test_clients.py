"""Local adapter contract tests on synthetic credentials only."""

import json
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from queue import Queue
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

import pytest

from xsiar import XsiarError
from xsiar.browser import browser_passkey
from xsiar.fido import _Touch, fido_passkey


def test_bridge():
    urls = Queue()
    with ThreadPoolExecutor(1) as pool:
        f = pool.submit(
            browser_passkey, None, bytes(32), opener=lambda u: urls.put(u) or True, timeout=15
        )
        url = urlsplit(urls.get(timeout=2))
        headers = {
            "Host": url.netloc,
            "Origin": "http://" + url.netloc,
            "X-Xsiar": url.fragment,
            "Content-Type": "application/json",
        }

        def request(path, body, expected, options=headers):
            client = HTTPConnection("127.0.0.1", url.port, timeout=3)
            client.request("POST" if body is not None else "GET", path, body, options)
            response = client.getresponse()
            assert response.status == expected
            response.read()
            client.close()

        request("/unused", None, 404)
        request("/request", "{}", 403, {})
        request("/result", "", 400)
        request("/other", "{}", 404)
        for bad in (
            "[]",
            "invalid",
            "{}",
            json.dumps({"id": "", "value": "", "flags": 5}),
            json.dumps({"id": "YQ==", "value": b64encode(b"p" * 32).decode(), "flags": True}),
        ):
            request("/result", bad, 400)
        request("/cancel", "{}", 200)
        with pytest.raises(XsiarError):
            f.result(timeout=3)
    with pytest.raises(XsiarError):
        browser_passkey(None, bytes(32), opener=lambda u: False)


def test_transport():
    device = Mock()
    with (
        patch("xsiar.fido.CtapHidDevice.list_devices", return_value=[device]),
        patch("xsiar.fido.Fido2Client"),
        patch("xsiar.fido._invoke", return_value=(b"key", b"x" * 32, 5)),
    ):
        assert fido_passkey(None, bytes(32))[0] == b"key"
        device.close.assert_called_once()
    with patch("xsiar.fido.CtapHidDevice.list_devices", return_value=[]), pytest.raises(XsiarError):
        fido_passkey(None, bytes(32))
    with patch("getpass.getpass", return_value="test"):
        assert _Touch().request_pin(None, None) == "test"
