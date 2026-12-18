"""Small binary, text and JSON records without file or network access."""

import json

from xsiar import generate_key, generate_secret, open_sealed, seal

secret = generate_secret()
for suite in ("chacha20", "aes256"):
    data = json.dumps({"message": "Hello", "value": 42}).encode()
    packet = seal(data, key=secret, cipher=suite, context=b"record-42")
    print(suite, json.loads(open_sealed(packet, key=secret, context=b"record-42")))

recipient = generate_key()
packet = seal(b"Welcome", recipient=recipient.public_key())
print(open_sealed(packet, private_key=recipient).decode())
