"""Run a real local browser flow with an emulated CTAP2.1 PRF credential."""

import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

import xsiar
from xsiar import cli, keys


def exercise():
    urls = Queue()

    def provider(cid, salt, *, enrollment=None):
        return xsiar.browser_passkey(
            cid,
            salt,
            opener=lambda url: urls.put(url) or True,
            timeout=30,
            enrollment=enrollment,
        )

    sk = xsiar.generate_key()
    with sync_playwright() as p, ThreadPoolExecutor(max_workers=1) as pool:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
        page = browser.new_page()
        session = page.context.new_cdp_session(page)
        session.send("WebAuthn.enable")
        auth = session.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "ctap2Version": "ctap2_1",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "hasPrf": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        wrapped = None
        for func in (xsiar.lock, xsiar.unlock):
            job = pool.submit(func, sk if func is xsiar.lock else wrapped, passkey=provider)
            url = urls.get(timeout=5)
            assert urlsplit(url).hostname == "localhost"
            page.goto(url)
            page.locator("#go").click(timeout=5000)
            page.locator("#cancel:disabled").wait_for(timeout=12000)
            print(page.locator("#status").text_content())
            if func is xsiar.lock:
                wrapped = job.result()
            else:
                recovered = job.result()
                assert xsiar.fingerprint(recovered.public_key()) == xsiar.fingerprint(
                    sk.public_key()
                )
        print(
            "PASS - local registration, verification and re-unlock on Chromium", browser.version
        )

        def approve(holder=None):
            page.goto(urls.get(timeout=10))
            page.locator("#go:enabled").wait_for(timeout=5000)
            if holder:
                assert page.locator("#title").text_content().endswith("holder " + holder)
                assert "Recovery set" in page.locator("#intro").text_content()
            page.locator("#go").click()
            page.locator("#cancel:disabled").wait_for(timeout=15000)
            assert "Device verified" in page.locator("#status").text_content()

        with (
            TemporaryDirectory() as folder,
            chdir(folder),
            patch.object(cli, "browser_passkey", provider),
            patch.object(cli, "_ask", side_effect=AssertionError("No passphrase fallback")),
        ):
            task = pool.submit(cli.main, ["recovery-keygen", "demo", "--protect", "passkey"])
            for holder in "ABC":
                approve(holder)
            assert task.result(timeout=10) == 0
            ids = {keys.recovery_credential(Path(f"demo-{h}.key").read_bytes()) for h in "ABC"}
            assert len(ids) == 3
            Path("source").write_bytes(os.urandom(4097))
            assert (
                cli.main(["encrypt", "source", "parts", *[f"demo-{h}.pub" for h in "ABC"]]) == 0
            )
            for pair in ("AB", "AC", "BC"):
                args = [
                    "verify",
                    "parts.2.xsiar",
                    "parts.3.xsiar",
                    *[f"demo-{h}.key" for h in pair],
                    "--original",
                    "source",
                ]
                task = pool.submit(cli.main, args)
                approve()
                approve()
                assert task.result(timeout=10) == 0
            task = pool.submit(cli.main, ["recovery-keygen", "aborted", "--protect", "passkey"])
            approve("A")
            page.goto(urls.get(timeout=10))
            page.locator("#go:enabled").wait_for(timeout=5000)
            assert "holder B" in page.locator("#title").text_content()
            page.locator("#cancel").click()
            assert task.result(timeout=10) == 1
            assert not list(Path().glob("aborted*")) and not list(Path().glob(".xsiar-*"))
            print(
                "PASS - three distinct WebAuthn credentials, all holder pairs and cancellation at B"
            )
        session.send("WebAuthn.removeVirtualAuthenticator", auth)
        session.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "ctap2Version": "ctap2_1",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "hasPrf": False,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        for button in ("#go", "#cancel"):
            job = pool.submit(xsiar.lock, sk, passkey=provider)
            page.goto(urls.get(timeout=5))
            page.locator("#go").wait_for()
            page.locator("#go:enabled").wait_for(timeout=5000)
            page.locator(button).click(timeout=5000)
            page.locator("#cancel:disabled").wait_for(timeout=12000)
            try:
                job.result()
            except xsiar.XsiarError:
                print("PASS -", page.locator("#status").text_content())
            else:
                raise AssertionError("Missing PRF or cancellation must not yield a key")
        browser.close()


if __name__ == "__main__":
    exercise()
