"""Validate the signed directory before any network connection is made."""

import base64
import hashlib
import ipaddress
import json
import re
from pathlib import Path

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ROOM = re.compile(r"[a-z0-9][a-z0-9-]{0,23}")
ROLES = ("entry", "middle", "exit")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def name(value):
    check(isinstance(value, str), "Expected a site name")
    value = value.removesuffix(".").lower()
    check(len(value) <= 253 and all(LABEL.fullmatch(s) for s in value.split(".")),
          "Invalid site name")
    return value


def onion(value):
    labels = name(value).split(".")
    check(len(labels) >= 2 and labels[-1] == "onion"
          and re.fullmatch("[a-z2-7]{56}", labels[-2]), "Expected a v3 onion name")
    raw = base64.b32decode(labels[-2].upper())
    checksum = hashlib.sha3_256(b".onion checksum" + raw[:32] + b"\x03").digest()[:2]
    check(raw[32:] == checksum + b"\x03", "Invalid v3 onion address")
    return ".".join(labels)


def public_key(value):
    check(isinstance(value, str), "Expected an SSH public key")
    parts = value.split()
    check(len(parts) == 2 and parts[0] == "ssh-ed25519", "Expected an Ed25519 public key")
    data = base64.b64decode(parts[1], validate=True)
    check(len(data) == 51 and data[:19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20",
          "Invalid SSH public key")
    return "ssh-ed25519 " + base64.b64encode(data).decode()


def port(value):
    check(type(value) is int and 1 <= value <= 65535, "Port outside 1–65535")
    return value


def parse(raw):
    check(len(raw) <= 65536, "Profile exceeds 64 KiB")
    def unique(entries):
        result = dict(entries)
        check(len(result) == len(entries), "Duplicate field in profile")
        return result

    obj = json.loads(raw, object_pairs_hook=unique)
    check(isinstance(obj, dict) and set(obj) == {"version", "listen_port", "tor_port", "relays", "sites"}
          and type(obj["version"]) is int and obj["version"] == 1, "Unknown profile format")
    port(obj["listen_port"])
    port(obj["tor_port"])
    check(isinstance(obj["relays"], list) and len(obj["relays"]) == 3, "Three relays required")
    for node in obj["relays"]:
        check(isinstance(node, dict) and set(node) == {"address", "port", "user", "host_key", "client_key"},
              "Invalid relay fields")
        check(isinstance(node["address"], str) and "%" not in node["address"], "Use a numeric relay IP")
        node["address"] = str(ipaddress.ip_address(node["address"]))
        port(node["port"])
        check(re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", node["user"]), "Invalid relay login")
        for key in ("host_key", "client_key"):
            node[key] = public_key(node[key])
    for field in ("address", "host_key", "client_key"):
        check(len({n[field] for n in obj["relays"]}) == 3, f"Each relay needs a distinct {field}")
    check(isinstance(obj["sites"], dict), "Expected a site directory")
    for alias, target in obj["sites"].items():
        check(alias == name(alias) and alias.endswith(".xsmog"), "Invalid .xsmog directory entry")
        obj["sites"][alias] = onion(target)
    return obj


def ssh_config(profile, directory: Path):
    config = [
        "Host *", "  BatchMode yes", "  StrictHostKeyChecking yes",
        f"  UserKnownHostsFile {directory}/hosts", "  GlobalKnownHostsFile /dev/null",
        "  HostKeyAlgorithms ssh-ed25519", "  UpdateHostKeys no", "  VerifyHostKeyDNS no",
        "  ForwardAgent no", "  ForwardX11 no", "  IdentitiesOnly yes",
        "  PreferredAuthentications publickey", "  RequestTTY no", "  LogLevel ERROR",
        "  ConnectTimeout 8", "  ServerAliveInterval 10", "  ServerAliveCountMax 2",
        "  ExitOnForwardFailure yes",
    ]
    pins = []
    for role, node in zip(ROLES, profile["relays"], strict=True):
        pins.append(f'{role} {node["host_key"]}')
        (directory / f"{role}.pub").write_text(node["client_key"] + "\n")
        config.extend([f"Host {role}", f'  HostName {node["address"]}', f'  User {node["user"]}',
                       f'  Port {node["port"]}', f"  HostKeyAlias {role}",
                       f"  IdentityFile {directory}/{role}.pub"])
    (directory / "hosts").write_text("\n".join(pins) + "\n")
    (directory / "ssh.conf").write_text("\n".join(config) + "\n")
