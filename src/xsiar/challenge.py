"""Offline synthetic challenge. Never send data anywhere or store an answer in the kit."""

import json
import re
from hashlib import sha256
from pathlib import Path
from secrets import compare_digest, token_bytes
from tempfile import TemporaryDirectory

from . import armour, hybrid
from .errors import XsiarError

LABEL = b"XSIAR/treasure/v1"


def commitment(packet_hash, answer):
    return sha256(LABEL + packet_hash + answer).hexdigest()


def create(seed):
    answer = token_bytes(32)
    pub = hybrid.public(seed)
    with TemporaryDirectory() as d:
        source = Path(d) / "sample"
        out = Path(d) / "treasure.xsa"
        source.write_bytes(answer)
        armour.protect(source, out, recipient=pub, context=LABEL)
        armour.check(out, seed=seed, original=source, context=LABEL)
        packet = out.read_bytes()
    digest = sha256(packet).digest()
    doc = {
        "version": 1,
        "context": LABEL.decode(),
        "packet_sha256": digest.hex(),
        "public_sha256": hybrid.fingerprint(pub),
        "commitment": commitment(digest, answer),
    }
    return packet, pub, (json.dumps(doc, indent=2) + "\n").encode()


def verify(packet, manifest, candidate):
    try:
        doc = json.loads(manifest)
        digest = sha256(packet).digest()
        if (
            not isinstance(doc, dict)
            or doc.get("version") != 1
            or doc.get("context") != LABEL.decode()
            or doc.get("packet_sha256") != digest.hex()
            or not re.fullmatch(r"[0-9a-fA-F]{64}", candidate)
        ):
            raise ValueError
        if not compare_digest(doc["commitment"], commitment(digest, bytes.fromhex(candidate))):
            raise ValueError
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise XsiarError("Invalid challenge or incorrect candidate.") from exc
    return True
