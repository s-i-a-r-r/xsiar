"""Exercise the Pocket worker against the independent portable Python implementation."""
import subprocess
import sys
from xsiar import core, keystore, generate_keypair, generate_signing_key

password = "synthetic-Café-テスト-only"
data = b"\x00Pocket\xff" * 4096


def call(mode, kit=b"", payload=b"", pw=password, reject=False):
    secret = pw.encode()
    raw = len(secret).to_bytes(4, "big") + secret + kit + payload
    r = subprocess.run([sys.argv[1], mode], input=raw, capture_output=True, timeout=60)
    assert not r.stderr
    if reject:
        assert r.returncode == 1 and not r.stdout, (mode, r.returncode)
    else:
        assert r.returncode == 0, mode
    return r.stdout


def test(kit):
    assert len(kit) == 433
    a, b, signer = [keystore.unlock(blob, password) for blob in (kit[:155], kit[155:310], kit[310:])]
    pubs = [x.public_key() for x in (a, b)]
    packet = call("seal", kit, data, "synthetic-Cafe\u0301-テスト-only")
    assert core.decrypt(packet, [a, b], trusted_signers=[signer.public_key()]) == data
    other = core.encrypt(data, pubs, signer=signer)
    assert call("open", kit, other) == data
    return packet


kit = call("create")
packet = test(kit)
foreign = b"".join(keystore.lock(x, password) for x in
                   [generate_keypair(), generate_keypair(), generate_signing_key()])
test(foreign)
for damaged in (packet[:-1], packet + b"!", bytes([packet[0] ^ 1]) + packet[1:],
                packet[:-1] + bytes([packet[-1] ^ 1])):
    call("open", kit, damaged, reject=True)
for replacement in (foreign, kit[:310] + foreign[310:], foreign[:155] + kit[155:],
                    kit[:155] * 2 + kit[310:], kit[:-1]):
    call("open", replacement, packet, reject=True)
call("create", pw="short", reject=True)
call("create", payload=b"unexpected", reject=True)
call("open", kit, packet, pw="incorrect-passphrase", reject=True)
call("seal", kit, bytes(4194305), reject=True)
call("missing", reject=True)
for sample in (b"", b"x", bytes(range(256)), bytes(4194304)):
    sealed = call("seal", kit, sample)
    assert call("open", kit, sealed) == sample
assert call("seal", kit, data) != packet
print("Pocket and Python passed two-way tests, boundary sizes and refusal checks")
