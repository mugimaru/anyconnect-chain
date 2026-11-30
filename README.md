# AnyConnect Chain

A standalone Python tool for this topology:

```text
Outline client  → Outline on A          ┐
                                        ├→ openconnect on A → Cisco AnyConnect gateway → Internet
Amnezia client  → Amnezia container on A┘   (optional, see "Amnezia containers on A")
```

Run the tool **on A only**. It is the sibling of [outline-chain](https://github.com/mugimaru/outline-chain): the same container handling and fail-closed guards, with an AnyConnect tunnel instead of a second Outline server. The gateway logs in with **SAML/SSO**, so the browser login happens on your own computer and A receives the resulting session cookie.

## How login works

A has no browser. On your own computer, a tool runs the gateway's SSO login in a browser and prints a session cookie without connecting. You paste that into A; openconnect on A then connects with the cookie.

```text
your computer   openconnect --protocol=anyconnect --authenticate https://vpn.example.com/group
                → browser: SSO + MFA → prints COOKIE='…' FINGERPRINT='…' CONNECT_URL='…' RESOLVE='…'
VM A            sudo anyconnect-chain login      → paste those lines, then an empty line
```

Tools that print these lines:

| Tool | When it works |
| --- | --- |
| `openconnect` 9.x: `openconnect --protocol=anyconnect --authenticate --external-browser=BROWSER URL` (macOS: `brew install openconnect`, BROWSER `/usr/bin/open`) | Only if the gateway offers external-browser SAML. |
| [`openconnect-sso`](https://github.com/vlaci/openconnect-sso): `openconnect-sso --server vpn.example.com/group --authenticate` | Any SAML gateway; it opens its own browser window. |

Paste input is hidden. `--auth-file FILE` reads the lines from a root-only file instead. Pasting a single bare cookie also works after the first login; it reuses the stored gateway URL and certificate pin.

## Quick start

Copy `anyconnect_chain.py` to A. Outline must already be installed there.

```bash
sudo python3 anyconnect_chain.py setup --install-deps --server https://vpn.example.com/group
sudo anyconnect-chain on
sudo anyconnect-chain test
sudo anyconnect-chain status
```

`setup` prints the command to run on your computer and asks for its output. It installs the command as `/usr/local/sbin/anyconnect-chain`, tests the tunnel **before** touching Outline, and leaves chaining **OFF** until you run `on`.

Setup options:

| Option | Use |
| --- | --- |
| `--useragent "AnyConnect Windows 5.1.2.42"` | The gateway only accepts the Cisco client's user agent. |
| `--dns 10.0.0.53` | The gateway blocks outside resolvers; use one it allows (for example the one it pushes). Default `1.1.1.1`. |
| `--expected-exit-ip 203.0.113.10` | Fail tests unless traffic exits from this address. |
| `--container NAME`, `--probe-address 198.18.254.2` | Non-default Outline container name; probe address if it overlaps a route. |

## Commands

| Command | Effect |
| --- | --- |
| `sudo anyconnect-chain login` | Store a new session cookie, log the replaced session off, connect, and test. Keeps the ON/OFF mode. |
| `sudo anyconnect-chain logout` | Log the session off at the gateway and delete it on A. While ON, clients then have no internet. |
| `sudo anyconnect-chain on` | Connect, test, enable routing through AnyConnect, test Outline's egress, and persist ON mode. |
| `sudo anyconnect-chain off` | Restore direct routing through A and Outline's original DNS; persist OFF mode. |
| `sudo anyconnect-chain test` | Test HTTPS and UDP DNS through the tunnel; when ON, also from inside the Outline container. |
| `sudo anyconnect-chain status` | Mode, session, tunnel address and MTU, the gateway's announced expiry, container checks, firewall counters. |
| `sudo anyconnect-chain amnezia add NAME` / `remove NAME` | Put an Amnezia container on A behind the same ON/OFF mode, or restore it. |
| `sudo anyconnect-chain uninstall` | Restore original container settings, remove the controller and its network rules, keep private backups. |
| `sudo anyconnect-chain recover` | Recover a recorded interrupted container replacement. |

**OFF means clients still work, but exit directly through A.** `test` in OFF mode connects temporarily, then disconnects.

## Session lifetime

The gateway decides how long a session lasts: its session timeout, idle timeout, and SSO re-authentication interval.

- **Restarts and reboots keep the session.** The tunnel unit stops openconnect with `SIGHUP`, which disconnects without logging off; the next start reconnects with the same cookie. This works while the gateway still holds the session (its idle timeout; Cisco's default is 30 minutes).
- `off` keeps the session the same way. `logout`, a new `login`, and `uninstall` log it off (`SIGTERM`) when openconnect is connected; otherwise the old session just expires on the gateway.
- When the gateway rejects the cookie, openconnect exits with status 2 and systemd stops restarting it. `status` says so. **While ON, clients then have no internet** until you run `login`: traffic is never sent directly through A instead. Outline keeps accepting connections.
- The tool sends no keepalive traffic of its own, so an idle session expires when the gateway intends.

Check `status` for `Gateway: session authentication will expire at …` when the gateway announces it.

## Network design

- Outline runs in the stable cgroup `anyconnectchain.slice`. `mangle/OUTPUT` marks its new non-local connections; the mark selects table `20879`, whose default route is the tunnel `ocac0`. A guard in `mangle/POSTROUTING` drops anything from that cgroup not leaving through `ocac0`, so a dropped tunnel blocks traffic instead of leaking it through A.
- openconnect itself is **not** in that cgroup: its own packets reach the gateway through A's normal routes.
- openconnect runs this tool as its `--script` instead of `vpnc-script`. It configures only `ocac0` and table `20879`: **A's own routes and DNS are never changed**, so SSH and Outline's inbound port keep working. Routes the gateway pushes are ignored; all marked traffic goes through the tunnel.
- Outline's sockets pick A's own source address before the mark reroutes them, so `nat/POSTROUTING` rewrites the source to the address the gateway assigned (`AC_NAT`).
- TCP MSS is clamped both ways on `ocac0` (`AC_MSS_OUT`, `AC_MSS_IN`) to the tunnel MTU the gateway reports, because rerouted local sockets size segments from the external interface's MTU.
- IPv6 is disabled on the tunnel (`--disable-ipv6`); IPv6 from the cgroup is rejected (`AC_V6`).
- The cookie reaches openconnect through a pipe on stdin, never through its command line.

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
| `AC_AMN_ROUTE` (`mangle/PREROUTING`), `AC_AMN_POST` (`mangle/POSTROUTING`) | Mark, then guard, original-direction traffic from that subnet. |
| `/etc/anyconnect-chain/amnezia-NAME.json` | Private snapshot of the original container. |

`add` and `remove` commit the stopped container to an image `anyconnect-chain/NAME:TIMESTAMP` and keep the old container, stopped, as `ac-backup-ID`. Remove those yourself once real clients work. If the Amnezia app recreates a protocol container, the controller stops it while ON; run `amnezia add` again.

## What is installed or changed

| Location/resource | Purpose |
| --- | --- |
| `/usr/local/sbin/anyconnect-chain` | Installed Python command; also openconnect's `--script`. |
| `openconnect` (Ubuntu package) | AnyConnect client. Installed by `--install-deps` if missing. |
| `/etc/anyconnect-chain/` | Configuration, session cookie (`session.json`), DNS backup, original Docker inspection snapshot. Directory mode 0700; private files 0600. |
| `/run/anyconnect-chain/link.json` | Current tunnel address and MTU, written on connect. |
| `anyconnect-chain.service` | Starts/supervises the managed container and applies the selected mode. |
| `anyconnect-chain-tunnel.service` | Runs openconnect. Restarts on failure, but not after the gateway rejects the cookie. |
| `anyconnectchain.slice` | Stable parent cgroup for Outline's sockets. |
| `ocac0`, `198.18.254.2/32` | Tunnel interface (created by openconnect) and probe address on it. |
| Table `20879`, priorities `20878`/`20879`, mark `0x41430001` | Reserved policy-routing resources, checked for conflicts during setup. They differ from outline-chain's. |
| `AC_ROUTE`, `AC_POST`, `AC_V6`, `AC_NAT`, `AC_MSS_OUT`, `AC_MSS_IN` | Tool-owned firewall chains. Global rulesets are never flushed. |

While ON, Outline's container DNS is `1.1.1.1` (or `--dns`) and follows the tunnel. Host DNS is not edited.

Uninstall deletes the session cookie (after logging it off, if connected) and preserves the rest of `/etc/anyconnect-chain-backup-TIMESTAMP/` with root-only permissions.

## Supported environment

- Ubuntu 22.04 or newer (openconnect 8.20+), systemd, Python 3.10+, the `iptables-nft` backend, cgroup v2, Docker with the systemd cgroup driver.
- Standard `quay.io/outline/shadowbox` container with host networking and bind-mounted state; one managed Outline container per host.
- A Cisco ASA/FTD AnyConnect gateway (or ocserv) that assigns an IPv4 address and **allows internet traffic through the tunnel**. Corporate gateways that only route internal subnets will fail `test`; this version sends all client traffic through the tunnel.
- **Not together with outline-chain** on the same host: both manage the same Outline container. Setup refuses while `/etc/outline-chain` exists.

## Troubleshooting

```bash
sudo anyconnect-chain status
sudo anyconnect-chain test
sudo journalctl -u anyconnect-chain.service -n 60 --no-pager
sudo journalctl -u anyconnect-chain-tunnel.service -n 60 --no-pager
```

| Symptom | Cause and fix |
| --- | --- |
| `The gateway rejected the session` | The session expired or was logged off. Run `login`. |
| `openconnect exited` right after `login` | Often a user-agent check. Re-run setup with `--useragent` matching the tool you logged in with, or check the tunnel journal. |
| `UDP DNS to 1.1.1.1 through AnyConnect failed` | The gateway allows only its own resolvers. Uninstall, then set up again with `--dns`. |
| HTTPS test fails, tunnel connected | The gateway does not allow internet egress (split tunnel only). |

If `on` fails while previously OFF, it restores direct mode. If a test fails while already ON, the guards stay in place. Use `off` when you want direct egress restored.

After enabling, connect a real Outline client using **A's key** and open [the trace page](https://one.one.one.one/cdn-cgi/trace): `ip=` should be the AnyConnect exit address.

## Validation included with this package

**64 automated regression tests** cover login parsing and redaction, keeping the cookie out of argv, the vpnc script's address/NAT/route order, MSS values, the session-preserving unit settings, rejected-cookie handling, fail-closed startup without a session, the POSTROUTING guards, and the container and Amnezia transactions ported from outline-chain.

The tool has **not** been run against a real gateway or on a real VM. The tests mock openconnect, Docker, systemd and the network.

```bash
python3 -m unittest discover -s tests -v
```
