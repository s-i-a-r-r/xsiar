"""Virtual WebAuthn browser test. No physical device or production credentials."""

import os
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

from playwright.sync_api import sync_playwright

from xsiar import XsiarError, decrypt, encrypt, generate_signing_key
from xsiar.browser import browser_passkey
from xsiar.passkeys import derive_key, enroll


def main():
    """Test enrollment and repeat PRF without hardware claims."""
    urls = Queue()

    def provider(cid, salt):
        """Route a local test request to a controlled tab. Not for deployment."""
        return browser_passkey(cid, salt, opener=lambda u: urls.put(u) or True, timeout=15)

    with sync_playwright() as p, ThreadPoolExecutor(1) as pool:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
        page = browser.new_page()
        session = page.context.new_cdp_session(page)
        session.send("WebAuthn.enable")
        data = b""
        for prf in (True, False):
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
                        "hasPrf": prf,
                        "automaticPresenceSimulation": True,
                    }
                },
            )
            for step in range(3 if prf else 1):
                future = (
                    pool.submit(enroll, provider)
                    if not step
                    else pool.submit(derive_key, data, provider)
                )
                page.goto(urls.get(timeout=5))
                page.locator("#go:enabled").wait_for(timeout=5000)
                page.locator("#cancel" if step == 2 else "#go").click()
                if not prf or step == 2:
                    try:
                        future.result(timeout=18)
                    except XsiarError:
                        pass
                    else:
                        raise AssertionError("unexpected fallback")
                elif step == 0:
                    data, key = future.result(timeout=18)
                else:
                    assert future.result(timeout=18).export_public() == key.export_public()
            session.send("WebAuthn.removeVirtualAuthenticator", auth)
        devices = []
        descriptors = []
        public = []
        for _ in range(3):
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
            devices.append((page, session, auth))
            task = pool.submit(enroll, provider, device_bound_only=True)
            page.goto(urls.get(timeout=5))
            page.locator("#go:enabled").click(timeout=5000)
            descriptor, private = task.result(timeout=18)
            descriptors.append(descriptor)
            public.append(private.public_key())
            del private, task
        signer = generate_signing_key()
        packet = encrypt(b"browser group", public, signer=signer)
        unlocked = []
        for (page, session, auth), descriptor in reversed(
            list(zip(devices, descriptors, strict=True))
        ):
            task = pool.submit(derive_key, descriptor, provider)
            page.goto(urls.get(timeout=5))
            page.locator("#go:enabled").click(timeout=5000)
            unlocked.append(task.result(timeout=18))
            session.send("WebAuthn.removeVirtualAuthenticator", auth)
        assert decrypt(packet, unlocked, trusted_signers=[signer.public_key()]) == b"browser group"
        print("Three separate virtual WebAuthn devices opened a packet in reverse order.")
        print(
            "Virtual browser enrollment, re-derivation, cancellation and missing PRF passed",
            browser.version,
        )
        browser.close()


if __name__ == "__main__":
    main()
