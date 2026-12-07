# AnyConnect Chain

A standalone Python tool that gives Outline (and Amnezia) clients on VM A access to a company network through a Cisco AnyConnect VPN that A keeps connected:

```text
                                         ┌→ company networks → openconnect on A → AnyConnect gateway
Outline / Amnezia client → A ────────────┤
                                         └→ everything else  → directly from A (as before)
```

Run the tool **on A only**. It is the sibling of [outline-chain](https://github.com/mugimaru/outline-chain): the same container handling and fail-closed guards, with an AnyConnect tunnel instead of a second Outline server.

- **Only company networks go through AnyConnect**: the networks the gateway tells the Cisco client to route (its split-tunnel list), refreshed on every connect.
- **Company names resolve through company DNS**: names under the gateway's default domain, plus any domains you add. All other lookups go to a public resolver directly from A, so the company never sees them.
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

Paste input is hidden. `login --auth-file FILE` reads the lines from a root-only file instead. Pasting a single bare cookie also works after the first login; it reuses the stored gateway URL and certificate pin.

## Quick start

For a step-by-step walkthrough to share, see [SETUP.md](SETUP.md).

Copy `anyconnect_chain.py` to A. Outline must already be installed there.

```bash
sudo python3 anyconnect_chain.py setup --install-deps --server https://vpn.example.com --authgroup GROUP
sudo anyconnect-chain login
sudo anyconnect-chain on
sudo anyconnect-chain test
sudo anyconnect-chain status
```

`setup` installs the command as `/usr/local/sbin/anyconnect-chain` and leaves chaining **OFF**; with chaining off, Outline works as before. It doesn't log in. `login` prints the command to run on your computer, asks for its output, connects and tests. A rejected cookie only fails the login, so you log in again without repeating setup.

Setup options:

| Option | Use |
| --- | --- |
| `--authgroup GROUP` | Shown in the login command the tool prints. |
| `--domain corp.example.com` | Another company domain for company DNS (repeatable). The gateway's default domain is always included. Later: `anyconnect-chain domain add/remove`. |
| `--dns 9.9.9.9` | Public resolver for all other names, reached directly from A. Default `1.1.1.1`. |
| `--useragent "AnyConnect Windows 5.1.2.42"` | User agent openconnect sends. Default: openconnect-sso's, `AnyConnect Linux_64 4.7.00136`. |
| `--container NAME`, `--probe-address 198.18.254.2` | Non-default Outline container name; probe address if it overlaps a route. |

## Commands

| Command | Effect |
| --- | --- |
| `sudo anyconnect-chain login` | Store a new session cookie, log the replaced session off, connect, and test. Keeps the ON/OFF mode. |
| `sudo anyconnect-chain logout` | Log the session off at the gateway and delete it on A. While ON, clients then have no company access. |
| `sudo anyconnect-chain on` | Connect, test, enable company routing and DNS, test from the containers, and persist ON mode. |
| `sudo anyconnect-chain off` | Remove company routing and DNS; restore Outline's original DNS; persist OFF mode. |
| `sudo anyconnect-chain test` | Ask company DNS through the tunnel; when ON, also through the local forwarder and from inside the containers. |
| `sudo anyconnect-chain status` | Mode, session, tunnel, the gateway's networks/DNS/domains and announced expiry, container checks, firewall counters. |
| `sudo anyconnect-chain domain add NAME` / `remove NAME` | Resolve another company domain through company DNS, or stop. |
| `sudo anyconnect-chain amnezia add NAME` / `remove NAME` | Put an Amnezia container on A behind the same ON/OFF mode, or restore it. |
| `sudo anyconnect-chain uninstall` | Restore original container settings, remove the controller and its network rules, keep private backups. |
| `sudo anyconnect-chain recover` | Recover a recorded interrupted container replacement. |

**OFF means clients work as before, without company access.** `test` in OFF mode connects temporarily, then disconnects.

## How it is tested

The gateway filters internet traffic through the tunnel, so no public service can show that traffic goes through it. Company DNS can: it is reachable only through the tunnel. Each test asks for the SOA record of the first company domain and compares answers:

1. From A, sourced from the probe address (routes only into the tunnel): company DNS must answer.
2. Through the local forwarder: the same answer as company DNS, and public names resolve.
3. From inside Outline's container (Node's resolver) and each Amnezia container's network namespace: company DNS answers directly; the same name asked of the public resolver gets **company DNS's** answer (proving redirection); a public name resolves.

## Session lifetime

The gateway decides how long a session lasts: its session timeout, idle timeout, and SSO re-authentication interval. openconnect logs `Session authentication will expire at …`; `status` shows it.

- **Restarts and reboots keep the session.** The tunnel unit stops openconnect with `SIGHUP`, which disconnects without logging off; the next start reconnects with the same cookie. This works while the gateway still holds the session (its idle timeout; Cisco's default is 30 minutes).
- `off` keeps the session the same way. `logout`, a new `login`, and `uninstall` log it off (`SIGTERM`) when openconnect is connected; otherwise the old session just expires on the gateway.
- When the gateway rejects the cookie, openconnect exits with status 2 and systemd stops restarting it. `status` says so. **While ON, clients then lose company access** until you run `login`: company networks are blocked, company names fail to resolve, and everything else keeps working. Company traffic is never sent directly through A instead.
- The tool sends no keepalive traffic of its own, so an idle session expires when the gateway intends.

## Network design

- On every connect, the vpnc script (below) saves what the gateway pushed (`CISCO_SPLIT_INC`, `CISCO_SPLIT_EXC`, `INTERNAL_IP4_DNS`, `CISCO_DEF_DOMAIN`, `CISCO_SPLIT_DNS`) to `/etc/anyconnect-chain/gateway.json` and swaps it into the ipset `acchain` (`hash:net`). The set also holds the company DNS servers. Excluded networks and A's own directly connected networks (LAN, Docker bridges) are `nomatch` entries, so they keep their normal route. The saved list is loaded at boot and kept across disconnects, so company networks stay blocked while the tunnel is down. A gateway that sends no split list tunnels everything, as the Cisco client would.
- Outline runs in the stable cgroup `anyconnectchain.slice`. `mangle/OUTPUT` marks its new connections **to destinations in the set**; the mark selects table `20879`, whose default route is the tunnel `ocac0` (or `unreachable` while it is down). A guard in `mangle/POSTROUTING` drops traffic from that cgroup to the set that is not leaving through `ocac0`.
- **DNS:** `nat/OUTPUT` redirects the cgroup's DNS (UDP/TCP 53) to dnsmasq on `127.0.0.1:20853`, except lookups addressed to a company server, which go through the tunnel unchanged. dnsmasq sends company domains to company DNS and everything else to `--dns` directly from A. IPv6 DNS from the cgroup is rejected, so clients fall back to IPv4.
- dnsmasq asks company DNS from the probe address, which lives on `lo` and routes only through table `20879`. While the tunnel is down those queries fail as unreachable; company names are never sent to the public resolver. Without known company DNS servers, company domains are answered locally (NXDOMAIN).
- openconnect itself is **not** in the cgroup: its own packets reach the gateway through A's normal routes.
- openconnect runs this tool as its `--script` instead of `vpnc-script`. It configures only `ocac0`, table `20879` and the set: **A's own routes and DNS are never changed**, so SSH and Outline's inbound port keep working.
- Outline's sockets pick A's own source address before the mark reroutes them, so `nat/POSTROUTING` rewrites the source to the address the gateway assigned (`AC_NAT`).
- TCP MSS is clamped both ways on `ocac0` (`AC_MSS_OUT`, `AC_MSS_IN`) to the tunnel MTU the gateway reports, because rerouted local sockets size segments from the external interface's MTU.
- IPv6 is disabled on the tunnel (`--disable-ipv6`).
- The cookie reaches openconnect through a pipe on stdin, never through its command line.

Limits: clients that use DNS over HTTPS or TLS (Android Private DNS, browsers' Secure DNS) bypass the redirect, so company names don't resolve for them. Short names (`wiki` instead of `wiki.corp.example.com`) don't resolve, because clients don't get the company's search domain.

## Amnezia containers on A

Works as in outline-chain, with this tool's names:

```bash
sudo docker ps --format '{{.Names}}' | grep amnezia
sudo anyconnect-chain amnezia add amnezia-awg
sudo anyconnect-chain status
```

| Resource | Purpose |
| --- | --- |
| Docker network `aa-anyconnect-chain`, bridge `acamn0`, `172.31.251.0/24` | The container's primary network and default route. Change the subnet with `--subnet` on the first `add`. |
| `AC_AMN_ROUTE` (`mangle/PREROUTING`), `AC_AMN_POST` (`mangle/POSTROUTING`) | Mark, then guard, original-direction traffic from that subnet to company networks. |
| `AC_AMN_DNS` (`nat/PREROUTING`), `AC_DNS_IN` (`filter/INPUT`) | Redirect the subnet's DNS to dnsmasq on the bridge gateway, and accept it there. |
| `/etc/anyconnect-chain/amnezia-NAME.json` | Private snapshot of the original container. |

`add` and `remove` commit the stopped container to an image `anyconnect-chain/NAME:TIMESTAMP` and keep the old container, stopped, as `ac-backup-ID`. Remove those yourself once real clients work. If the Amnezia app recreates a protocol container, the controller stops it while ON; run `amnezia add` again.

## What is installed or changed

| Location/resource | Purpose |
| --- | --- |
| `/usr/local/sbin/anyconnect-chain` | Installed Python command; also openconnect's `--script`. |
| `openconnect`, `ipset`, `dnsmasq-base`, `dnsutils` (Ubuntu packages) | Installed by `--install-deps` if missing. `dnsmasq-base` has no system-wide DNS service. |
| `/etc/anyconnect-chain/` | Configuration, session cookie (`session.json`), the gateway's last push (`gateway.json`), dnsmasq configuration, DNS backup, original Docker inspection snapshot. Directory mode 0700; private files 0600. |
| `/run/anyconnect-chain/` | Current tunnel address and MTU (`link.json`), dnsmasq's company servers (`dns-servers`, readable by dnsmasq after it drops to `nobody`). |
| `anyconnect-chain.service` | Starts/supervises the managed container and applies the selected mode. |
| `anyconnect-chain-tunnel.service` | Runs openconnect. Restarts on failure, but not after the gateway rejects the cookie. |
| `anyconnect-chain-dns.service` | dnsmasq on port `20853`, only while ON. |
| `anyconnectchain.slice` | Stable parent cgroup for Outline's sockets. |
| `ocac0`; `198.18.254.2/32` on `lo` | Tunnel interface (created by openconnect); probe address. |
| ipset `acchain` | Company networks. |
| Table `20879`, priorities `20878`/`20879`, mark `0x41430001` | Reserved policy-routing resources, checked for conflicts during setup. They differ from outline-chain's. |
| `AC_ROUTE`, `AC_POST`, `AC_DNS`, `AC_V6`, `AC_NAT`, `AC_MSS_OUT`, `AC_MSS_IN` | Tool-owned firewall chains. Global rulesets are never flushed. |

Host DNS is not edited. Uninstall deletes the session cookie (after logging it off, if connected) and preserves the rest of `/etc/anyconnect-chain/` as `/etc/anyconnect-chain-backup-TIMESTAMP/` with root-only permissions.

## Supported environment

- Ubuntu 22.04 or newer, systemd, Python 3.10+, the `iptables-nft` backend, cgroup v2, Docker with the systemd cgroup driver.
- Standard `quay.io/outline/shadowbox` container with host networking and bind-mounted state; one managed Outline container per host.
- A Cisco ASA/FTD AnyConnect gateway (or ocserv) that assigns an IPv4 address. Gateways that filter internet traffic through the tunnel are fine: only company networks use it.
- **Not together with outline-chain** on the same host: both manage the same Outline container. Setup refuses while `/etc/outline-chain` exists.

## Troubleshooting

```bash
sudo anyconnect-chain status
sudo anyconnect-chain test
sudo journalctl -u anyconnect-chain.service -n 60 --no-pager
sudo journalctl -u anyconnect-chain-tunnel.service -n 60 --no-pager
sudo journalctl -u anyconnect-chain-dns.service -n 60 --no-pager
```

| Symptom | Cause and fix |
| --- | --- |
| `The gateway rejected the session` | The session expired or was logged off. Run `login`. |
| `openconnect exited` right after `login` | Often a user-agent check. Re-run setup with `--useragent`, or check the tunnel journal. |
| `Company DNS (…) did not answer through the tunnel` | The tunnel connected but company DNS is unreachable. Check the tunnel journal. |
| `… did not get company DNS's answer` | Lookups are not redirected or dnsmasq is not using company DNS. Check the DNS journal. |
| A company name doesn't resolve on a client | Use the full name; turn off Private DNS / Secure DNS on that client; or `domain add` its domain. |

If `on` fails while previously OFF, it restores direct mode. If a test fails while already ON, the guards stay in place. Use `off` when you want direct mode restored.

## Validation included with this package

**89 automated regression tests** cover login parsing and redaction, keeping the cookie out of argv, the vpnc script's order (gateway list, set, NAT, route), parsing the gateway's split list, DNS and domains, the set's swap and exclusions, dnsmasq's configuration and its fail-closed company servers, DNS redirection for Outline and Amnezia, the DNS checks and their comparisons, MSS values, the session-preserving unit settings, rejected-cookie handling, fail-closed startup without a session, the POSTROUTING guards, and the container and Amnezia transactions ported from outline-chain.

The SAML login and an openconnect connection were tried by hand against the real gateway. The tool itself has **not** been run on a real VM yet; the tests mock openconnect, Docker, systemd, dnsmasq and the network.

```bash
python3 -m unittest discover -s tests -v
```
