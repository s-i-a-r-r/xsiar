"""Real SSH relays and XSIAR credentials, with a protocol fixture at the Tor boundary."""

import base64
import contextlib
import getpass
import hashlib
import json
import os
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mogra.profile import onion
from mogra.proxy import route

PYTHON = sys.executable
KEY = bytes(range(32))
CHECKSUM = hashlib.sha3_256(b".onion checksum" + KEY + b"\x03").digest()[:2]
ONION = base64.b32encode(KEY + CHECKSUM + b"\x03").decode().lower() + ".onion"


class Names(unittest.TestCase):
    def test_case_dot_and_v3_checksum(self):
        self.assertEqual(onion(ONION.upper() + "."), ONION)
        raw = ("lab.xsmog.").encode()
        self.assertEqual(route(3, bytes([len(raw)]) + raw, {"lab.xsmog": ONION})[0], "tor")
        for bad in ("a" * 56 + ".onion", "lost.xsmog", "bad.onion..", "xsmog"):
            with self.assertRaises((ValueError, KeyError)):
                route(3, bytes([len(bad)]) + bad.encode(), {})


class Origin(socketserver.StreamRequestHandler):
    def handle(self):
        self.rfile.readline(512)
        self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Length: 7\r\n\r\nweb-ok!")


class TorBoundary(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.read(3) != b"\x05\x01\x02":
            return
        self.wfile.write(b"\x05\x02")
        if self.rfile.read(7) != b"\x01\x05mogra":
            return
        n = self.rfile.read(1)[0]
        if n != 48 or len(self.rfile.read(n)) != n:
            return
        self.wfile.write(b"\x01\x00")
        if self.rfile.read(4) != b"\x05\x01\x00\x03":
            return
        size = self.rfile.read(1)[0]
        if self.rfile.read(size).decode() != ONION or self.rfile.read(2) != b"\x00P":
            return
        self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
        self.rfile.readline(512)
        self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Length: 7\r\n\r\ntor-ok!")


def free_port(ip="127.0.0.1"):
    with socket.socket() as sock:
        sock.bind((ip, 0))
        return sock.getsockname()[1]


def call(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, timeout=55, **kw)


def ok(*args):
    result = call(*args)
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)
    return result.stdout


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("sshd"), "requires Linux sshd")
class LocalCircuit(unittest.TestCase):
    def test_service(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            d = Path(tmp)
            room = "test-" + secrets.token_hex(4)
            def mogra(*args):
                return (PYTHON, "-m", "mogra", *args, "--room", room)

            def xsiar(*args):
                return ok(PYTHON, "-m", "xsiar", *args)

            def server(handler, port=0):
                srv = socketserver.ThreadingTCPServer(("127.0.0.1", port), handler)
                srv.daemon_threads = True
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                stack.callback(srv.server_close)
                stack.callback(srv.shutdown)
                return srv

            def terminate(process):
                process.terminate()
                try:
                    process.wait(4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

            auth = str(d / "agent.sock")
            agent = subprocess.Popen(["ssh-agent", "-D", "-a", auth],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(terminate, agent)
            for _ in range(100):
                if Path(auth).exists():
                    break
                time.sleep(.03)
            stack.enter_context(patch.dict(os.environ, {"SSH_AUTH_SOCK": auth}))
            origin = server(Origin)
            tor = server(TorBoundary)
            ips = ["127.0.0.2", "127.0.0.3", "127.0.0.4"]
            ports = [free_port(ip) for ip in ips]
            live_hs = os.environ.get("MOGRA_TEST_ONION")
            live_tor_port = int(os.environ.get("MOGRA_TEST_TOR_PORT", "9006"))
            if live_hs:
                onion(live_hs)
                server(Origin, 4747)  # Chutney's v3 service maps 5858 to this origin.
            nodes = []
            daemons = []
            for i, ip in enumerate(ips):
                def key(kind):
                    path = d / f"{kind}-{i}"
                    ok("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path))
                    return path, " ".join(Path(str(path) + ".pub").read_text().split()[:2])
                host, pin = key("host")
                login, pub = key("client")
                ok("ssh-add", str(login))
                permitted = (f"{ips[i+1]}:{ports[i+1]}" if i < 2 else
                             f'localhost:{origin.server_address[1]} 127.0.0.1:{tor.server_address[1]}')
                if i == 2 and live_hs:
                    permitted += f" 127.0.0.1:{live_tor_port}"
                if i == 2 and os.environ.get("MOGRA_TEST_PUBLIC_WEB") == "1":
                    permitted += " github.com:443"
                config = d / f"sshd-{i}.conf"
                config.write_text(f"""ListenAddress {ip}
Port {ports[i]}
HostKey {host}
AuthorizedKeysFile {login}.pub
PidFile {d}/sshd-{i}.pid
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
AllowTcpForwarding local
AllowAgentForwarding no
X11Forwarding no
PermitOpen {permitted}
MaxSessions 0
""")
                log = stack.enter_context((d / f"sshd-{i}.log").open("w+"))
                proc = subprocess.Popen([shutil.which("sshd"), "-D", "-e", "-f", str(config)], stderr=log)
                stack.callback(terminate, proc)
                daemons.append(proc)
                nodes.append(dict(address=ip, port=ports[i], user=getpass.getuser(),
                                  host_key=pin, client_key=pub))
            phrase = d / "pw"
            phrase.write_text(secrets.token_urlsafe(32))
            phrase.chmod(0o600)
            owner, alice, bob = (str(d / n) for n in ("owner", "alice", "bob"))
            pw = ["--passphrase-file", str(phrase)]
            xsiar("sign-keygen", owner, *pw)
            for holder in (alice, bob):
                xsiar("keygen", holder, "--sign", owner, *pw)
            listen = free_port()
            clear, packet = d / "route.json", d / "route.xs3"
            profile = dict(version=1, listen_port=listen, tor_port=tor.server_address[1],
                           relays=nodes, sites={"lab.xsmog": ONION})
            def seal():
                packet.unlink(missing_ok=True)
                clear.write_text(json.dumps(profile))
                xsiar("seal", str(clear), str(packet), "--to", alice, "--to", bob, "--sign", owner,
                      "--context", f"mogra/route/v1/{room}", "--i-understand-no-recovery", *pw)
            seal()
            start = mogra("start", str(packet), "--trust", owner, "--key", alice, "--key", bob, *pw)
            stack.callback(call, *mogra("stop"))
            # Unauthenticated data and missing holders must fail before listening.
            original = packet.read_bytes()
            packet.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
            self.assertNotEqual(call(*start).returncode, 0)
            packet.write_bytes(original)
            self.assertNotEqual(call(*mogra("start", str(packet), "--trust", owner,
                                            "--key", alice, *pw)).returncode, 0)
            good_pin = nodes[1]["host_key"]
            nodes[1]["host_key"] = nodes[0]["client_key"]
            seal()
            self.assertNotEqual(call(*start).returncode, 0)
            self.assertNotEqual(call(*mogra("status")).returncode, 0)
            nodes[1]["host_key"] = good_pin
            seal()
            try:
                ok(*start)
            except AssertionError as exc:
                for path in d.glob("sshd-*.log"):
                    print(path.read_text()[-2000:], file=sys.stderr)
                raise exc
            self.assertIn(str(listen), ok(*mogra("status")))
            self.assertNotEqual(call(*start).returncode, 0)
            def get(url):
                return call("curl", "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{listen}",
                            "--max-time", "6", "--silent", "--show-error", url)
            public = f"http://localhost:{origin.server_address[1]}/"
            self.assertEqual(get(public).stdout, "web-ok!")
            self.assertEqual(get("http://" + ONION + "/").stdout, "tor-ok!")
            self.assertEqual(get("http://lab.xsmog/").stdout, "tor-ok!")
            self.assertNotEqual(get("http://unknown.xsmog/").returncode, 0)
            tor.shutdown()
            tor.server_close()
            self.assertNotEqual(get("http://lab.xsmog/").returncode, 0)
            self.assertEqual(get(public).stdout, "web-ok!")
            ok(*mogra("stop"))
            self.assertNotEqual(call(*mogra("status")).returncode, 0)
            self.assertNotEqual(get(public).returncode, 0)
            if live_hs:
                profile["tor_port"] = live_tor_port
                profile["sites"] = {"native.xsmog": live_hs}
                seal()
            ok(*start)
            self.assertEqual(get(public).stdout, "web-ok!")
            if os.environ.get("MOGRA_TEST_PUBLIC_WEB") == "1":
                remote_page = get("https://github.com/robots.txt")
                self.assertEqual(remote_page.returncode, 0, remote_page.stderr)
                self.assertIn("user-agent:", remote_page.stdout.lower())
                print("Fetched a public HTTPS website through the three-relay exit.")
            if live_hs:
                deadline = time.monotonic() + 140
                while True:
                    response = get(f"http://{live_hs}:5858/")
                    if response.stdout == "web-ok!" or time.monotonic() >= deadline:
                        break
                    time.sleep(1)
                self.assertEqual(response.stdout, "web-ok!", response.stderr)
                alias = get("http://native.xsmog:5858/")
                self.assertEqual(alias.stdout, "web-ok!", alias.stderr)
                print("Fetched origin over real Tor by v3 hostname and signed .xsmog alias.")
            # Drop this session's SSH transport while the SOCKS listener is active.
            prefix = f"/tmp/mogra-{os.getuid()}/{room}/".encode()
            transports = []
            for path in Path("/proc").glob("[0-9]*/cmdline"):
                try:
                    cmd = path.read_bytes().split(b"\0")
                except (FileNotFoundError, PermissionError, ProcessLookupError):
                    continue
                if b"-N" in cmd and any(arg.startswith(prefix) for arg in cmd):
                    transports.append(int(path.parent.name))
            self.assertEqual(len(transports), 1)
            os.kill(transports[0], 15)
            for _ in range(30):
                if call(*mogra("status")).returncode:
                    break
                time.sleep(.1)
            self.assertNotEqual(call(*mogra("status")).returncode, 0)
            terminate(daemons[0])
            self.assertNotEqual(call(*start).returncode, 0)
            self.assertNotEqual(get(public).returncode, 0)


if __name__ == "__main__":
    unittest.main()
