# Legacy SSH profiles

MOGRA is a Linux user service for browsers and apps that support SOCKS5. Starting a room unlocks an XSIAR-encrypted, signed profile and establishes three nested OpenSSH sessions to the entry, middle and exit hosts named in it. The local proxy starts listening after SSH authenticates the exit. Each running room has its own connection, site directory, control socket and listening port.

| Address supplied by the app | Route after the third relay |
| --- | --- |
| Ordinary hostname or IP | The exit resolves the hostname and opens a TCP connection to the website. HTTPS travels intact between the application and the site. |
| v3 `.onion` | MOGRA checks the address format, version and checksum and sends the hostname to a Tor SOCKS service bound to the exit's loopback interface. |
| Registered `.xsmog` | MOGRA looks up the exact name in the signed room profile and sends its pinned v3 onion destination to that same Tor service. Unknown names fail locally. |

### Prepare three relays

Use three SSH servers you administer or have permission to use. To separate observations, use independent operators. The entry sees your IP. The exit sees ordinary destinations, DNS requests, traffic timing and unencrypted HTTP. Reused accounts, browser fingerprints, cookies and colluding operators can link activity. This prototype has no public relay pool, traffic mixing or anonymity audit.

1. Install OpenSSH on each relay. Create a dedicated forwarding-only SSH account and a separate Ed25519 client identity per hop. Keep the three private keys on the client. Put the matching public key in the assigned account's `authorized_keys`.
2. Enable local TCP forwarding for those accounts. Limit the entry account's `PermitOpen` to the middle IP and SSH port. Limit the middle account to the exit IP and SSH port. Set `MaxSessions 0`, disable agent and X11 forwarding, and apply the exit operator's egress firewall policy. The exit needs access to web destinations and its own Tor SOCKS port. Configure exit firewall rules to protect private services and cloud metadata even if a destination name resolves to an internal IP.
3. On the exit, run a bootstrapped Tor client with `SocksPort 127.0.0.1:9050 IsolateSOCKSAuth`. Keep this port private. MOGRA sends fresh SOCKS isolation credentials for each room start so Tor can keep those rooms on separate circuits. The entry and middle need only OpenSSH. A Tor outage disables onion-backed connections while the ordinary web route can continue.
4. Obtain each server's Ed25519 host key from its administrator through an authenticated channel. Use the first two fields of `/etc/ssh/ssh_host_ed25519_key.pub`. Take the first two fields from each user's matching client public key as well. Keep an SSH agent running on the client and load the three private keys using `ssh-add`.

### Install and configure

From this source checkout on Linux, with Python 3.11+ and OpenSSH installed:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./services/mogra
umask 077
```

Create `route.json` using the structure below. Replace the documentation IPs and all six public-key placeholders. Each relay requires a distinct IP and distinct keys. The local listening port is part of the signed profile. Leave `sites` empty to start without private names.

```json
{
  "version": 1,
  "listen_port": 17650,
  "tor_port": 9050,
  "relays": [
    {"address":"192.0.2.10","port":22,"user":"mogra","host_key":"ssh-ed25519 ENTRY_HOST","client_key":"ssh-ed25519 ENTRY_CLIENT"},
    {"address":"198.51.100.20","port":22,"user":"mogra","host_key":"ssh-ed25519 MIDDLE_HOST","client_key":"ssh-ed25519 MIDDLE_CLIENT"},
    {"address":"203.0.113.30","port":22,"user":"mogra","host_key":"ssh-ed25519 EXIT_HOST","client_key":"ssh-ed25519 EXIT_CLIENT"}
  ],
  "sites": {}
}
```

Use existing XSIAR holders and your trusted route signer's verification key, or generate a signer and two new holders in a private directory. All selected holders are needed every time the service starts. Authenticate the signer's verification key separately if another operator supplies the profile.

```sh
mogra check-profile route.json
xsiar sign-keygen owner
xsiar keygen alice --sign owner
xsiar keygen bob --sign owner
xsiar seal route.json route.xs3 --sign owner --to alice --to bob --context mogra/route/v1/default
mogra start route.xs3 --trust owner --key alice --key bob
mogra status
curl --noproxy '' --proxy socks5h://127.0.0.1:17650 https://example.org/
mogra stop
```

For another room, use a different listening port, seal under `mogra/route/v1/ROOM`, and pass `--room ROOM` to start, status and stop. Use separate relay accounts, keys, exit IPs and browser profiles when you need identities to be independent. Any local process that can reach a room's loopback port can use it while it is running. Keep it on a trusted single-user machine.

Configure your browser for SOCKS5 at `127.0.0.1:17650` and enable **proxy DNS when using SOCKS v5**. Applications must pass hostnames to the proxy. Browser proxy-bypass rules, DNS prefetch, WebRTC, UDP and device-wide traffic are outside this service's coverage. A browser that blocks special names before proxying needs a compatible client. The supplied curl command forces proxy routing even when NO_PROXY is set.

### Add your first .xsmog site

To host a site, run your web application on a private listener such as `127.0.0.1:8080`. On the site operator's Tor host, add the following lines to its torrc and reload Tor. Run that web application on the same host as this Tor instance.

```text
HiddenServiceDir /var/lib/tor/mogra-portal/
HiddenServicePort 80 127.0.0.1:8080
```

Take the v3 address from the generated `hostname` file inside that directory. Keep the site's private keys with the operator. Add an entry such as `"portal.xsmog": "<your-56-character-v3-address>.onion"` under `sites`. Configure the site to accept `portal.xsmog` as an HTTP virtual host. For HTTPS, the certificate must cover that name and chain to a CA your client trusts. Keep certificate verification enabled. There is no global .xsmog registry. Two rooms can give the same name different meanings.

Validate the edited profile, seal a new packet and stop and restart the room with that packet. Then visit `http://portal.xsmog/` using the configured app. For a direct onion URL, use the site's real v3 hostname. MOGRA preserves the URL's original HTTP Host header and TLS server name.

### What is encrypted

XSIAR/XCQE protects the route configuration and the private name directory at rest, authenticates the signer and binds them to the room name. Existing XSIAR signer and holder files are supported. Profile authoring creates a plaintext JSON file. During unlock the CLI also briefly stages the authenticated JSON in a user-only directory, and while connected OpenSSH uses private runtime files containing addresses and public keys. Normal shutdown removes temporary files. An older signed profile can still be replayed if the operator accepts it.

OpenSSH provides the three nested transport encryption layers for application bytes. Ordinary destinations see the exit's network address. Tor provides the additional onion-service path for .onion and .xsmog. MOGRA does not terminate website TLS. The process closes its local listener when the SSH subprocess exits. A broken connection can take several keepalive intervals to detect. Each accepted stream has a single assigned route and no direct-network fallback.

### Verify locally

Run `python -m unittest discover -v -s services/mogra/tests` after installation on Linux with OpenSSH client/server, ssh-agent, curl and a usable local SSH account. The integration test creates temporary XSIAR and SSH keys, three separate sshd processes, a local HTTP origin and a SOCKS test endpoint in place of Tor. It tests the transport, naming and failure paths offline. The CI job also builds a private Tor network with Chutney, starts a v3 onion service and requests the origin by its onion hostname and a signed .xsmog alias. This exercises the real introduction and rendezvous protocol. The workflow also fetches a public HTTPS page through the three SSH relays. The operator still needs to validate the actual hosts used for a deployment.

[OpenSSH configuration](https://man.openbsd.org/ssh_config) · [Tor onion address encoding](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html) · [curl proxy options](https://curl.se/docs/manpage.html)
