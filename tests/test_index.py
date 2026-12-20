"""Offline consistency checks. These fixtures carry no cryptographic authority."""

import base64
import json

import pytest

from tools import index_check as idx


def test_inventory():
    """Reject missing artifacts and mismatched versions without fetching packages."""
    data = "\n".join(
        [
            "a" * 64 + "  xsiar-0.8.0.tar.gz",
            *["b" * 64 + f"  xsiar-0.8.0-platform{i}.whl" for i in range(5)],
        ]
    )
    assert len(idx.manifest(data, "0.8.0")) == 6
    for bad in (
        data.split("\n", 1)[1],
        data.replace("0.8.0", "0.7.0"),
        data.replace("platform4", "platform3"),
        data.replace("platform3", "../path"),
    ):
        with pytest.raises(ValueError):
            idx.manifest(bad, "0.8.0")


def test_index(monkeypatch):
    """Require a matching version, digest and publisher. Does not validate real signatures."""
    name = "xsiar-0.8.0.tar.gz"
    expected = {name: "a" * 64}
    entry = {"filename": name, "yanked": False, "digests": {"sha256": expected[name]}}
    release = {"info": {"version": "0.8.0", "name": "xsiar"}, "urls": [entry]}
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://docs.pypi.org/attestations/publish/v1",
        "subject": [{"name": name, "digest": {"sha256": expected[name]}}],
    }
    pub = {
        "kind": "GitHub",
        "environment": "pypi",
        "repository": "s-i-a-r-r/xsiar",
        "workflow": "release.yml",
    }

    def read(url):
        """Create a dynamic test response without reading the network."""
        if url.endswith("/json"):
            return release
        envelope = {
            "statement": base64.b64encode(json.dumps(statement).encode()),
            "signature": "example",
        }
        return {
            "attestation_bundles": [{"publisher": pub, "attestations": [{"envelope": envelope}]}]
        }

    monkeypatch.setattr(idx, "read", read)
    idx.check("pypi", "0.8.0", expected)
    for obj, key, bad in (
        (pub, "workflow", "other.yml"),
        (entry, "yanked", True),
        (entry["digests"], "sha256", "b" * 64),
        (statement, "subject", []),
        (pub, "environment", "testpypi"),
    ):
        with monkeypatch.context() as patch:
            patch.setitem(obj, key, bad)
            with pytest.raises(ValueError):
                idx.check("pypi", "0.8.0", expected)


def test_portable_inventory_is_separate():
    """Reject substitution across release types without uploading data."""
    raw = "a" * 64 + "  xsiar-0.8.0.tar.gz\n" + "b" * 64 + "  xsiar-0.8.0-py3-none-any.whl\n"
    assert len(idx.manifest(raw, "0.8.0", portable=True)) == 2
    with pytest.raises(ValueError):
        idx.manifest(raw, "0.8.0")
    with pytest.raises(ValueError):
        idx.manifest(raw.replace("py3-none-any", "cp311-abi3-win_amd64"), "0.8.0", portable=True)
