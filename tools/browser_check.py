"""Run a real local browser flow with an emulated CTAP2.1 PRF credential."""

import os
from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

import xsiar


def exercise():
    urls = Queue()

    def provider(cid, salt):
        return xsiar.browser_passkey(
            cid, salt, opener=lambda url: urls.put(url) or True, timeout=20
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
