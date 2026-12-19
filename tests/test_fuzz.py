"""Bounded property tests. Accepted inputs need additional authentication."""

import json
import os
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

import xsiar as x
from xsiar.format import parse, parse_start
from xsiar.lifecycle import issue, read_bundle, revocations

from .test_replay import fixtures


def exercise(raw):
    _, s = fixtures()
    for fn in (
        parse,
        lambda d: parse_start(d, stream=True),
        read_bundle,
        lambda d: revocations(d, s.public_key()),
    ):
        try:
            fn(raw)
        except x.XsiarError:
            pass


@settings(max_examples=int(os.getenv("XSIAR_CASES", "200")), deadline=None)
@given(st.binary(max_size=100000))
def test_random(raw):
    exercise(raw)


@settings(max_examples=int(os.getenv("XSIAR_CASES", "200")), deadline=None)
@given(st.integers(0, 100000), st.binary(max_size=64), st.integers(0, 500))
def test_seeded(i, replacement, count):
    keys, s = fixtures()
    packet = bytes.fromhex(
        json.loads((Path(__file__).parent / "vectors/signed-packets.json").read_text())[0]["packet"]
    )
    for seed in (packet, issue(keys[0].public_key(), s, "sample")):
        pos = i % len(seed)
        exercise(seed[:pos] + replacement + seed[pos + count :])


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=65536), st.binary(max_size=128), st.booleans())
def test_roundtrip(data, c, pad):
    keys, s = fixtures()
    packet = x.encrypt(data, [k.public_key() for k in keys], signer=s, context=c, pad=pad)
    assert x.decrypt(packet, keys, trusted_signers=[s.public_key()], context=c) == data
