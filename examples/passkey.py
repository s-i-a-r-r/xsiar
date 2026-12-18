"""Creates a persistent test passkey in your provider. Run only on a trusted desktop."""

from xsiar import browser_passkey, fingerprint, generate_key, lock, unlock

if input("Create a temporary demo key with a real passkey? Type YES: ") == "YES":
    original = generate_key()
    protected = lock(original, passkey=browser_passkey)
    restored = unlock(protected, passkey=browser_passkey)
    assert fingerprint(original.public_key()) == fingerprint(restored.public_key())
    print("Success. You can remove this demo passkey from your provider.")
