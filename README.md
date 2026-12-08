# AnyConnect Chain

A standalone Python tool that gives Amnezia VPN clients on VM A access to a company network through a Cisco AnyConnect VPN that A keeps connected:

```text
                                  ┌→ company networks → openconnect on A → AnyConnect gateway
Amnezia client → Amnezia on A ────┤
                                  └→ everything else  → directly from A (as before)
```

Run the tool **on A only**.

- **Only company networks go through AnyConnect**: the networks the gateway tells the Cisco client to route (its split-tunnel list), refreshed on every connect.
- **Only Amnezia's traffic uses it.** A itself and other containers keep their normal routes.
- **Company names resolve through company DNS**: names under the gateway's default domain, plus any domains you add. All other lookups go to a public resolver directly from A, so the company never sees them. Or, with `anyconnect-chain dns all`, every lookup goes to company DNS while the tunnel is up, as with the Cisco client.
- **No container is changed.** The tool adds routing and firewall rules around the Amnezia container's Docker network; Amnezia keeps working the same way when chaining is off or uninstalled.
- **When the VPN session ends, only company access stops.** Company destinations are blocked rather than sent out directly; browsing keeps working.

The gateway logs in with **SAML/SSO**, so the browser login happens on your own computer and A receives the resulting session cookie.

## How login works

A has no browser. On your own computer, a tool runs the gateway's SSO login in a browser and prints a session cookie without connecting. You paste that into A; openconnect on A then connects with the cookie.

```text
your computer   openconnect-sso --server vpn.example.com --authgroup GROUP --authenticate
                → browser: SSO + MFA → prints HOST=… COOKIE=… FINGERPRINT=…
VM A            sudo anyconnect-chain login      → paste those lines, then an empty line
```

Tools that print these lines:

| Tool | When it works |
| --- | --- |
| [`openconnect-sso`](https://github.com/vlaci/openconnect-sso): `openconnect-sso --server vpn.example.com --authgroup GROUP --authenticate` | Any SAML gateway; it opens its own browser window. |
| `openconnect` 9.x: `openconnect --protocol=anyconnect --authgroup GROUP --authenticate --external-browser=BROWSER URL` | Only if the gateway offers external-browser SAML. Plain openconnect fails with "no SSO handlers" on gateways that need the Cisco client's embedded browser. |

`--authgroup` is needed when the gateway offers several login groups; openconnect-sso otherwise fails with `no such child: sso-v2-login`. `openconnect --protocol=anyconnect URL` lists the groups (`GROUP: [A|B]:`); press Ctrl+C there.

openconnect-sso on macOS needs Python 3.12 (its `lxml<5` has no wheels for newer Pythons) and `setuptools<82` (82 removed `pkg_resources`):

```bash
brew install python@3.12 pipx
pipx install --python python3.12 openconnect-sso
pipx runpip openconnect-sso install "setuptools<82"
pipx ensurepath   # then open a new terminal
```

Paste input is hidden. Paste promptly: a cookie that waits too long can be rejected. `login --auth-file FILE` reads the lines from a root-only file instead. Pasting a single bare cookie also works after the first login; it reuses the stored gateway URL and certificate pin.

## Quick start

For a step-by-step walkthrough to share, see [SETUP.md](SETUP.md).

Copy `anyconnect_chain.py` to A. Amnezia must already be installed there (from the Amnezia app) and running.

```bash
sudo python3 anyconnect_chain.py setup --install-deps --server https://vpn.example.com --authgroup GROUP
sudo anyconnect-chain login
sudo anyconnect-chain on
sudo anyconnect-chain status
```

`setup` finds the running `amnezia-*` container, installs the command as `/usr/local/sbin/anyconnect-chain` and its services, and changes nothing else. `login` prints the command to run on your computer, asks for its output, connects and tests. A rejected cookie only fails the login, so you log in again without repeating setup. `on` turns chaining on and tests from inside the Amnezia container.

Setup options:

| Option | Use |
| --- | --- |
| `--authgroup GROUP` | Shown in the login command the tool prints. |
| `--container NAME` | The Amnezia VPN container, when more than one `amnezia-*` container runs (e.g. `amnezia-awg2`). |
| `--domain corp.example.com` | Another company domain for company DNS (repeatable). The gateway's default domain is always included. Later: `anyconnect-chain domain add/remove`. |
| `--dns 9.9.9.9` | Public resolver for all other names, reached directly from A. Default `1.1.1.1`. |
| `--useragent "AnyConnect Windows 5.1.2.42"` | User agent openconnect sends. Default: openconnect-sso's, `AnyConnect Linux_64 4.7.00136`. |
| `--probe-address 198.18.254.2` | Only if it overlaps a route on A. |

## Commands

| Command | Effect |
| --- | --- |
| `sudo anyconnect-chain login` | Store a new session cookie, log the replaced session off, connect, and test. Keeps the ON/OFF mode. |
| `sudo anyconnect-chain logout` | Log the session off at the gateway and delete it on A. While ON, clients then have no company access. |
| `sudo anyconnect-chain on` | Connect, test, enable company routing and DNS for Amnezia, test from inside the container, and persist ON mode. Run it again after the Amnezia app recreates the container. |
| `sudo anyconnect-chain off` | Remove company routing and DNS and stop the tunnel; persist OFF mode. |
| `sudo anyconnect-chain test` | Ask company DNS through the tunnel; when ON, also through the local forwarder and from inside the container. |
| `sudo anyconnect-chain status` | Mode, session, tunnel, the gateway's networks/DNS/domains and announced expiry, the container's networks, firewall counters. |
| `sudo anyconnect-chain domain add NAME` / `remove NAME` | Resolve another company domain through company DNS, or stop. |
| `sudo anyconnect-chain dns all` / `dns company` | Resolve every name through company DNS while the tunnel is up, as the Cisco client does; or only company domains (the default). |
| `sudo anyconnect-chain uninstall` | Remove the rules, services and files. |

**OFF means Amnezia works as before, without company access.** `test` in OFF mode connects temporarily, then disconnects.

## How it is tested

The gateway filters internet traffic through the tunnel, so no public service can show that traffic goes through it. Company DNS can: it is reachable only through the tunnel. Each test asks for the SOA record of the first company domain:

1. From A, sourced from the probe address (routes only into the tunnel): company DNS must answer. Answers are compared by the zone's responsible mailbox, not its primary server: each Active Directory domain controller names itself there, and one company DNS address can reach a different controller per query.
2. Through the local forwarder: one of those answers, and public names resolve.
3. From inside the Amnezia container's network namespace: company DNS answers directly; the same name asked of the public resolver gets one of **company DNS's** answers (proving redirection); a public name resolves.
4. If Amnezia's own resolver (`amnezia-dns`) runs on the same network, the company name asked of it too. This only warns when it fails, because only clients with the app's AmneziaDNS setting use it.

## Session lifetime

The gateway decides how long a session lasts: its session timeout, idle timeout, and SSO re-authentication interval. openconnect logs `Session authentication will expire at …`; `status` shows it.

- **Restarts and reboots keep the session.** The tunnel unit stops openconnect with `SIGHUP`, which disconnects without logging off; the next start reconnects with the same cookie. This works while the gateway still holds the session (its idle timeout; Cisco's default is 30 minutes).
- `off` keeps the session the same way. `logout`, a new `login`, and `uninstall` log it off (`SIGTERM`) when openconnect is connected; otherwise the old session just expires on the gateway.
- When the gateway rejects the cookie, openconnect exits with status 2 and systemd stops restarting it. `status` says so. **While ON, clients then lose company access** until you run `login`: company networks are blocked, company names fail to resolve, and everything else keeps working.
- The tool sends no keepalive traffic of its own, so an idle session expires when the gateway intends.

## Network design

- **Which traffic:** `mangle/PREROUTING` marks new connections arriving from the Amnezia container's Docker bridge (`AC_MARK`, conntrack direction ORIGINAL). Replies to clients' inbound VPN packets are the other direction and stay unmarked, so they keep A's normal route even when a client's address is in a company network.
- **Where it goes:** two `ip rule`s apply to marked packets only. Priority `20878` looks up the main table without its default route, so A's own networks (LAN, Docker bridges) win. Priority `20879` looks up table `20879`, which holds the gateway's networks via `ocac0`. Anything else finds no route there and falls through to A's normal default route.
- **Fail closed:** each company network also has an `unreachable` route in table `20879` with a higher metric. It outlasts the tunnel, so while openconnect is down company destinations are refused rather than sent out directly. The gateway's list is saved to `/etc/anyconnect-chain/gateway.json` on every connect and loaded at boot. Excluded networks (`CISCO_SPLIT_EXC`) get `throw` routes. A gateway that sends no split list tunnels everything, as the Cisco client would.
- **DNS:** `nat/PREROUTING` redirects DNS (UDP/TCP 53) from the bridge to dnsmasq on the bridge's gateway address, port `20853` (`AC_DNS`; `AC_DNS_IN` accepts it in `filter/INPUT`). dnsmasq sends company domains to company DNS and everything else to `--dns` directly from A. In `dns all` mode, everything goes to company DNS while openconnect is connected; the tunnel script switches other names back to `--dns` when it disconnects or starts reconnecting, so a stalled tunnel never stalls browsing. Company domains never go to `--dns`. IPv6 DNS from the bridge is rejected (`AC_V6`), so clients fall back to IPv4.
- dnsmasq asks company DNS from the probe address, which lives on `lo` and routes only through table `20879` (priority `20880`). While the tunnel is down those queries fail as unreachable; company names are never sent to the public resolver. Without known company DNS servers, company domains are answered locally (NXDOMAIN).
- openconnect runs this tool as its `--script` instead of `vpnc-script`. It configures only `ocac0`, table `20879` and its own chains: **A's own routes and DNS are never changed**, so SSH and Amnezia's inbound port keep working.
- `nat/POSTROUTING` rewrites the source of everything leaving `ocac0` to the address the gateway assigned (`AC_NAT`). TCP MSS is clamped both ways on `ocac0` (`AC_MSS_OUT`, `AC_MSS_IN`) to the tunnel MTU.
- IPv6 is disabled on the tunnel (`--disable-ipv6`). The cookie reaches openconnect through a pipe on stdin, never through its command line.
- At boot, `anyconnect-chain.service` restores ON mode: blocks first, then the rules, then openconnect connects. Amnezia may start a few seconds earlier; company traffic in that window goes out A's normal route and is dropped there, as private addresses are.

Limits: clients that use AmneziaDNS (the Amnezia app's setting, on by default when `amnezia-dns` is installed) send lookups to the `amnezia-dns` container across the Docker bridge. iptables sees bridged traffic only when the host has bridge netfiltering (`br_netfilter`) on; then those lookups are redirected too. Otherwise `on` warns, and those clients need AmneziaDNS turned off in the app. Clients that use DNS over HTTPS or TLS (Android Private DNS, browsers' Secure DNS) bypass the redirect, so company names don't resolve for them. Short names (`wiki` instead of `wiki.corp.example.com`) don't resolve, because clients don't get the company's search domain. If the Amnezia app recreates its container on another Docker network, run `on` again; `status` says when that is needed.

## What is installed or changed

| Location/resource | Purpose |
| --- | --- |
| `/usr/local/sbin/anyconnect-chain` | Installed Python command; also openconnect's `--script`. |
| `openconnect`, `dnsmasq-base`, `dnsutils` (Ubuntu packages) | Installed by `--install-deps` if missing. `dnsmasq-base` has no system-wide DNS service. |
| `/etc/anyconnect-chain/` | Configuration, session cookie (`session.json`), the gateway's last push (`gateway.json`), dnsmasq configuration. Directory mode 0700; private files 0600. |
| `/run/anyconnect-chain/` | Current tunnel address and MTU (`link.json`), dnsmasq's company servers (`dns-servers`, readable by dnsmasq after it drops to `nobody`). |
| `anyconnect-chain.service` | Restores ON mode at boot (enabled only while ON). |
| `anyconnect-chain-tunnel.service` | Runs openconnect. Restarts on failure, but not after the gateway rejects the cookie. |
| `anyconnect-chain-dns.service` | dnsmasq on port `20853`, only while ON. |
| `ocac0`; `198.18.254.2/32` on `lo` | Tunnel interface (created by openconnect); probe address. |
| Table `20879`, priorities `20878`-`20880`, mark `0x41430001` | Reserved policy-routing resources, checked for conflicts during setup. They differ from outline-chain's. |
| `AC_MARK`, `AC_DNS`, `AC_DNS_IN`, `AC_V6`, `AC_NAT`, `AC_MSS_OUT`, `AC_MSS_IN` | Tool-owned firewall chains. Global rulesets are never flushed. |

Host DNS and Docker containers are not edited. Uninstall logs the session off (if connected) and deletes everything above.

## Supported environment

- Ubuntu 22.04 or newer, systemd, Python 3.10+.
- An Amnezia VPN container (AmneziaWG, WireGuard, Xray, …) installed by the Amnezia app on a Docker bridge network.
- A Cisco ASA/FTD AnyConnect gateway (or ocserv) that assigns an IPv4 address. Gateways that filter internet traffic through the tunnel are fine: only company networks use it.

Version 1 also supported Outline and recreated containers. Remove a version 1 installation with its own installed copy (`sudo anyconnect-chain uninstall`) before setting up version 2.

## Troubleshooting

```bash
sudo anyconnect-chain status
sudo anyconnect-chain test
sudo journalctl -u anyconnect-chain-tunnel.service -n 60 --no-pager
sudo journalctl -u anyconnect-chain-dns.service -n 60 --no-pager
```

| Symptom | Cause and fix |
| --- | --- |
| `The gateway rejected the session` | The session expired or was logged off, or the cookie waited too long. Log in again and run `login`. |
| `openconnect exited` right after `login` | Often a user-agent check. Re-run setup with `--useragent`, or check the tunnel journal. |
| `Company DNS (…) did not answer through the tunnel` | The tunnel connected but company DNS is unreachable. Check the tunnel journal. |
| `… did not get company DNS's answer` | Lookups are not redirected or dnsmasq is not using company DNS. Check the DNS journal. |
| `WARNING: Clients that use AmneziaDNS …` | Their lookups go to the `amnezia-dns` container without passing this tool. Turn off **Use AmneziaDNS** in the Amnezia app and reconnect; share configs again for clients that use config files. |
| A company name doesn't resolve on a client | Use the full name; turn off Private DNS / Secure DNS on that client; `domain add` its domain, or switch to `dns all`. |

If `on` fails while previously OFF, chaining stays off. If a test fails while already ON, the blocks stay in place. Use `off` when you want everything removed.

## Validation included with this package

**82 automated regression tests** cover login parsing and redaction, keeping the cookie out of argv, the vpnc script's order (gateway list, NAT, routes), the routing table plan and its stale-route cleanup, parsing the gateway's split list, DNS and domains, dnsmasq's configuration and its fail-closed company servers, `dns all` switching with the tunnel's state, the marking and DNS rules per bridge, finding the container and its bridges, the DNS checks (including answers from different domain controllers and the AmneziaDNS warning), the ON/OFF/boot order, setup without container changes, and refusing to touch a version 1 installation.

Version 1 ran on a real VM up to `login` and `on`. Version 2 has **not** been run on a real VM yet; the tests mock openconnect, Docker, systemd, dnsmasq and the network.

```bash
python3 -m unittest discover -s tests -v
```
