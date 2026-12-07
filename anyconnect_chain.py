#!/usr/bin/env python3
"""Give Outline (and Amnezia) clients a company's network through a Cisco AnyConnect VPN on VM A.

Only the networks the gateway routes (its split-tunnel list) go through AnyConnect; everything else
exits directly from A. Names under company domains resolve through company DNS.
Python 3.10+, standard library only, plus openconnect, ipset and dnsmasq. Run --help before installation.
openconnect connects with a session cookie from a SAML/SSO login made in a browser on another computer.
"""
from __future__ import annotations

import argparse
import copy
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

VERSION = "1.1.0"
ROOT = Path("/etc/anyconnect-chain")
STATE = ROOT / "config.json"
SESSION = ROOT / "session.json"
# What the gateway sent on the last connect: its routes, DNS servers and domains. Kept across
# disconnects, so company destinations stay blocked rather than leaking while the tunnel is down.
GATEWAY = ROOT / "gateway.json"
DNS_CONF = ROOT / "dnsmasq.conf"
BACKUP = ROOT / "original-container.json"
RESOLV = ROOT / "original-resolv.conf"
RUNTIME = Path("/run/anyconnect-chain")
LINK = RUNTIME / "link.json"
BIN = Path("/usr/local/sbin/anyconnect-chain")
UNITS = Path("/etc/systemd/system")
OUTLINE_CHAIN = Path("/etc/outline-chain")
# A dash in a slice name means nesting, so the stable cgroup has none.
SLICE = "anyconnectchain.slice"
SERVICE = "anyconnect-chain.service"
TUN_SERVICE = "anyconnect-chain-tunnel.service"
DNS_SERVICE = "anyconnect-chain-dns.service"
DNSMASQ = "/usr/sbin/dnsmasq"
DNS_PORT = 20853
LABEL = "io.anyconnect-chain.managed"
TUN = "ocac0"
# The gateway's split-tunnel networks; marking and guards match destinations in it.
SET = "acchain"
# Numbers differ from outline-chain's (table 20877, priorities 20876-20877, mark 0x4f430001).
TABLE = 20879
MARK = "0x41430001"
MARK_RULE = 20878
PROBE_RULE = 20879
# openconnect-sso's user agent: connecting with the client that logged in is least surprising.
USERAGENT = "AnyConnect Linux_64 4.7.00136"
# Read by dnsmasq after it drops privileges, so they live outside the private ROOT.
DNS_SERVERS = RUNTIME / "dns-servers"
DNS_PID = RUNTIME / "dnsmasq.pid"
AMN_CHAINS = (("mangle", "AC_AMN_ROUTE"), ("mangle", "AC_AMN_POST"), ("nat", "AC_AMN_DNS"), ("filter", "AC_DNS_IN"))
# Rewritten by the vpnc script on every connect: they depend on the address and MTU the gateway assigns.
LINK_CHAINS = (("nat", "AC_NAT"), ("mangle", "AC_MSS_OUT"), ("mangle", "AC_MSS_IN"))
LINK_HOOKS = [("iptables", "nat", "POSTROUTING", "AC_NAT"),
              ("iptables", "mangle", "POSTROUTING", "AC_MSS_OUT"),
              ("iptables", "mangle", "PREROUTING", "AC_MSS_IN")]
CHAINS = (("AC_ROUTE", "AC_POST", "AC_DNS", "AC_V6") + tuple(chain for _, chain in AMN_CHAINS) +
          tuple(chain for _, chain in LINK_CHAINS))
DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*")
# Bridge-networked Amnezia containers forward client traffic, so it is selected by a dedicated subnet.
# The name sorts before Amnezia's own networks: older Docker picks the default gateway by network name.
AMN_NET = "aa-anyconnect-chain"
AMN_BRIDGE = "acamn0"
AMN_SUBNET = "172.31.251.0/24"
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
AUTH_NAMES = ("COOKIE", "HOST", "CONNECT_URL", "FINGERPRINT", "RESOLVE")
# Terminals wrap pasted text in these when bracketed paste was left on.
PASTE_MARKERS = re.compile(r"\x1b\[20[01]~")
SECRETS: set[str] = set()


class Error(Exception):
    pass


class SessionError(Error):
    """No usable AnyConnect session; a new SSO login is needed."""


class DockerError(Error):
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


def scrub(text):
    text = str(text)
    for secret in SECRETS:
        text = text.replace(secret, "[REDACTED]")
    return re.sub(r"(?i)\b(cookie=|webvpn=)('[^']*'|\"[^\"]*\"|[^\s;\"']+)", r"\1[REDACTED]", text)


def run(args, *, check=True, input=None, timeout=60):
    env = os.environ.copy()
    env.pop("DOCKER_CONTEXT", None)
    env["LC_ALL"] = "C"
    try:
        result = subprocess.run([str(x) for x in args], input=input, text=True,
                                capture_output=True, timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Error(f"{args[0]} could not complete: {type(exc).__name__}") from None
    if check and result.returncode:
        detail = scrub(result.stderr or result.stdout).strip()[-1600:]
        raise Error(f"{args[0]} failed (exit {result.returncode}): {detail}")
    return result


def atomic(path, content, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".anyconnect-chain-", dir=path.parent)
    try:
        os.chmod(name, mode)
        with os.fdopen(fd, "w") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def save(cfg):
    atomic(STATE, json.dumps(cfg, indent=2) + "\n")


def load():
    if not STATE.exists():
        raise Error("Not installed. Run setup first.")
    return json.loads(STATE.read_text())


# --- AnyConnect session --------------------------------------------------------------------------

def parse_server(value):
    url = value.strip()
    if "://" not in url:
        url = "https://" + url
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port  # noqa: B018 - raises ValueError for a malformed port
    except ValueError:
        parts = None
    if (not parts or parts.scheme != "https" or not parts.hostname or parts.username or parts.password
            or any(c.isspace() or not c.isprintable() for c in url)):
        raise Error("Use the gateway's https:// address, for example https://vpn.example.com/group.")
    return urllib.parse.urlunsplit(parts._replace(fragment=""))


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_auth(text, server, previous=None):
    """Read the lines `openconnect --authenticate` (or openconnect-sso) prints, or a bare cookie.

    A bare cookie reuses the previous session's gateway URL, certificate pin and resolved address.
    """
    text = PASTE_MARKERS.sub("", text)
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        name, separator, value = line.partition("=")
        if not separator or name not in AUTH_NAMES:
            continue
        try:
            words = shlex.split(value)
        except ValueError:
            raise Error(f"Cannot read the {name} line.") from None
        if len(words) > 1:
            raise Error(f"The {name} line has more than one value.")
        values[name] = words[0] if words else ""
    bare = not values
    previous = (previous or {}) if bare else {}
    if bare:
        tokens = text.split()
        if len(tokens) != 1 or not previous:
            raise Error("Paste all the lines 'openconnect --authenticate' printed (COOKIE=..., FINGERPRINT=...).")
        values["COOKIE"] = tokens[0]
    cookie = values.get("COOKIE", "")
    if not cookie or len(cookie) > 16384 or any(c.isspace() or not c.isprintable() for c in cookie):
        raise Error("The COOKIE value is missing or malformed.")
    fingerprint = values.get("FINGERPRINT") or previous.get("fingerprint", "")
    if not re.fullmatch(r"[A-Za-z0-9:+/=_-]{16,200}", fingerprint):
        raise Error("FINGERPRINT is missing or malformed; paste the complete --authenticate output.")
    host = values.get("HOST", "")
    url = values.get("CONNECT_URL") or (host if "://" in host else "")
    url = parse_server(url) if url else (previous.get("url") or server)
    hostname = urllib.parse.urlsplit(url).hostname
    resolve = values.get("RESOLVE")
    if resolve is None:
        # openconnect-sso prints no RESOLVE; openconnect's HOST is the address it used.
        resolve = f"{hostname}:{host}" if is_ip(host) and not is_ip(hostname) else previous.get("resolve")
    if resolve:
        name, _, address = resolve.partition(":")
        if name.lower() != hostname.lower() or not is_ip(address):
            raise Error("RESOLVE does not match the gateway address.")
    return {"cookie": cookie, "url": url, "fingerprint": fingerprint, "resolve": resolve or None,
            "saved": int(time.time())}


def read_hidden(prompt):
    """Read pasted lines until an empty one, without echo."""
    if not sys.stdin.isatty():
        return sys.stdin.read()
    import termios
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    quiet = termios.tcgetattr(fd)
    quiet[3] &= ~termios.ECHO
    print(prompt, file=sys.stderr, flush=True)
    lines = []
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, quiet)
        while True:
            line = sys.stdin.readline()
            if not line or (not line.strip() and lines):
                break
            if line.strip():
                lines.append(line)
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, old)
    return "".join(lines)


def login_help(server, authgroup=None):
    parts = urllib.parse.urlsplit(server)
    host = shlex.quote(parts.netloc + parts.path.rstrip("/"))
    group = f" --authgroup {shlex.quote(authgroup)}" if authgroup else ""
    return (f"Log in to {server} in a browser on your own computer, then paste the result here:\n"
            f"  openconnect-sso --server {host}{group} --authenticate\n"
            f"  or: openconnect --protocol=anyconnect{group} --authenticate {shlex.quote(server)}\n")


def read_session(args, server, previous, authgroup=None):
    if args.auth_file:
        text = Path(args.auth_file).read_text()
    else:
        print(login_help(server, authgroup), file=sys.stderr, flush=True)
        text = read_hidden("Paste the lines it printed (hidden), then press Enter on an empty line:")
    session = parse_auth(text, server, previous)
    SECRETS.add(session["cookie"])
    return session


def load_session(required=True):
    try:
        session = json.loads(SESSION.read_text())
    except FileNotFoundError:
        if required:
            raise SessionError("No AnyConnect session. Run 'anyconnect-chain login'.") from None
        return None
    SECRETS.add(session["cookie"])
    return session


def openconnect_args(cfg, session):
    # The cookie goes to stdin, never to argv where any local user could read it.
    args = ["openconnect", "--protocol=anyconnect", "--interface", TUN, "--script", f"{BIN} _vpnc",
            "--non-inter", "--cookie-on-stdin", "--disable-ipv6", "--servercert", session["fingerprint"]]
    if session.get("resolve"):
        args += ["--resolve", session["resolve"]]
    if cfg.get("useragent"):
        args += ["--useragent", cfg["useragent"]]
    return args + [session["url"]]


def tunnel_exec(cfg):
    """systemd ExecStart: openconnect replaces this process and reads the cookie from a pipe."""
    session = load_session()
    tun_up(cfg)
    LINK.unlink(missing_ok=True)
    args = openconnect_args(cfg, session)
    read, write = os.pipe()
    os.write(write, (session["cookie"] + "\n").encode())
    os.close(write)
    os.dup2(read, 0)
    os.close(read)
    os.execvp(args[0], args)


# --- Company networks and DNS --------------------------------------------------------------------

def unique(items):
    return list(dict.fromkeys(items))


def clean_domain(value):
    name = value.strip().lower().rstrip(".")
    if not DOMAIN.fullmatch(name):
        raise Error(f"Not a domain name: {value!r}.")
    return name


def split_networks(env, prefix):
    """openconnect's CISCO_SPLIT_INC / CISCO_SPLIT_EXC variables as IPv4 networks."""
    try:
        count = min(int(env.get(prefix) or 0), 4096)
    except ValueError:
        count = 0
    found = []
    for index in range(count):
        try:
            net = ipaddress.IPv4Network(f"{env.get(f'{prefix}_{index}_ADDR', '')}/"
                                        f"{env.get(f'{prefix}_{index}_MASKLEN', '')}", strict=False)
        except ValueError:
            continue
        # The set type has no /0; two halves cover the same addresses.
        found += [str(n) for n in (net.subnets(new_prefix=1) if net.prefixlen == 0 else [net])]
    return found


def gateway_from_env(env):
    """What the gateway pushed: the networks it routes, its DNS servers, and its domains."""
    networks = split_networks(env, "CISCO_SPLIT_INC")
    full = not networks  # No split list: the gateway tunnels everything, like the Cisco client would.
    # 0.0.0.0/32 is Cisco's marker for "local LAN access"; A's local networks are excluded anyway.
    excluded = [n for n in split_networks(env, "CISCO_SPLIT_EXC") if not n.startswith("0.0.0.0/")]
    dns = []
    for word in env.get("INTERNAL_IP4_DNS", "").split():
        try:
            dns.append(str(ipaddress.IPv4Address(word)))
        except ValueError:
            pass
    domains = []
    for word in re.split(r"[\s,]+", env.get("CISCO_DEF_DOMAIN", "") + " " + env.get("CISCO_SPLIT_DNS", "")):
        try:
            domains.append(clean_domain(word))
        except Error:
            pass
    return {"networks": unique(["0.0.0.0/1", "128.0.0.0/1"] if full else networks), "full": full,
            "excluded": unique(excluded), "dns": unique(dns)[:8], "domains": unique(domains),
            "updated": int(time.time())}


def read_gateway():
    try:
        return json.loads(GATEWAY.read_text())
    except FileNotFoundError:
        return None


def local_networks():
    """A's directly connected networks (LAN, Docker bridges): they keep their normal route."""
    rows = json.loads(run(["ip", "-j", "-4", "route", "show", "table", "main", "scope", "link"],
                          check=False).stdout or "[]")
    found = []
    for row in rows:
        if row.get("dev") == TUN or row.get("dst", "default") == "default":
            continue
        try:
            found.append(str(ipaddress.IPv4Network(row["dst"], strict=False)))
        except ValueError:
            pass
    return found


def set_members(gw):
    """(included, excluded) networks of the company set."""
    if not gw:
        return [], []
    excluded = unique(gw["excluded"] + local_networks())
    included = [n for n in unique(gw["networks"] + [address + "/32" for address in gw["dns"]]) if n not in excluded]
    return included, excluded


def fill_set(gw):
    """Replace the company set's contents in one swap; packets never see a partial set."""
    temp = SET + "-new"
    included, excluded = set_members(gw)
    lines = [f"create {name} hash:net family inet -exist" for name in (SET, temp)] + [f"flush {temp}"]
    lines += [f"add {temp} {net}" for net in included]
    # hash:net matches the most specific prefix, so an excluded subnet of a company network wins.
    lines += [f"add {temp} {net} nomatch" for net in excluded]
    lines += [f"swap {temp} {SET}", f"destroy {temp}"]
    run(["ipset", "restore"], input="\n".join(lines + [""]))


def in_company(gw, address):
    """Whether packets to this address go through AnyConnect (the same rule as the set)."""
    ip = ipaddress.IPv4Address(address)
    included, excluded = set_members(gw)
    longest = lambda nets: max((n.prefixlen for n in map(ipaddress.IPv4Network, nets) if ip in n), default=-1)  # noqa: E731
    return longest(included) > longest(excluded)


def company_domains(cfg, gw):
    return unique(((gw or {}).get("domains") or []) + (cfg.get("domains") or []))


def dns_servers_text(cfg, gw):
    """Company domains for dnsmasq: asked of company DNS from the probe address, which routes
    only through the tunnel (see tun_up). Without known servers they are answered locally, never publicly."""
    domains = company_domains(cfg, gw)
    if not domains:
        return "# No company domains.\n"
    path = "/" + "/".join(domains) + "/"
    servers = (gw or {}).get("dns") or []
    if not servers:
        return f"server={path}\n"
    return "".join(f"server={path}{address}@{cfg['probe']}\n" for address in servers)


def runtime_dir():
    RUNTIME.mkdir(parents=True, exist_ok=True)
    RUNTIME.chmod(0o755)  # The services' umask would leave it private.


def write_dns_servers(cfg, gw):
    runtime_dir()
    atomic(DNS_SERVERS, dns_servers_text(cfg, gw), 0o644)


def dns_conf(cfg):
    listen = ["127.0.0.1"]
    if (cfg.get("amnezia") or {}).get("gateway"):
        listen.append(cfg["amnezia"]["gateway"])
    lines = ["# Written by anyconnect-chain.", f"port={DNS_PORT}"] + [f"listen-address={a}" for a in listen]
    # bind-dynamic: the Amnezia bridge address may appear after dnsmasq starts.
    lines += ["bind-dynamic", "no-resolv", "no-hosts", f"pid-file={DNS_PID}", "user=nobody", "group=nogroup",
              "cache-size=1000", f"server={cfg['dns']}", f"servers-file={DNS_SERVERS}"]
    return "\n".join(lines + [""])


def dns_up(cfg):
    """Start (or refresh) dnsmasq for clients: company domains to company DNS, the rest to cfg['dns']."""
    conf = dns_conf(cfg)
    changed = not DNS_CONF.exists() or DNS_CONF.read_text() != conf
    if changed:
        atomic(DNS_CONF, conf)
    write_dns_servers(cfg, read_gateway())
    # SIGHUP re-reads the servers file; a new configuration needs a restart.
    run(["systemctl", "restart" if changed else "reload-or-restart", DNS_SERVICE], timeout=30)


def dns_down():
    run(["systemctl", "stop", DNS_SERVICE], check=False, timeout=30)


# --- Tunnel link (vpnc script) -------------------------------------------------------------------

def link_rules(link):
    """NAT and MSS rules for the current VPN address and MTU; none while disconnected."""
    if not link:
        return []
    mss = link["mtu"] - 40
    syn = ["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN"]
    return [
        # Outline's sockets chose A's own address before the mark rerouted them, and the gateway
        # only routes the address it assigned.
        ("nat", "AC_NAT", ["-o", TUN, "-j", "SNAT", "--to-source", link["address"]]),
        ("mangle", "AC_MSS_OUT", ["-o", TUN] + syn + ["-j", "TCPMSS", "--clamp-mss-to-pmtu"]),
        # Rerouted local sockets size segments from the external interface's MTU; lower the MSS the
        # far end announces instead. Never raise it.
        ("mangle", "AC_MSS_IN", ["-i", TUN] + syn + ["-m", "tcpmss", "--mss", f"{mss + 1}:65535",
                                                     "-j", "TCPMSS", "--set-mss", str(mss)]),
    ]


def link_chains(link):
    # Declaring a chain in --noflush mode empties it, so each table is replaced in one transaction.
    lines = []
    for table in ("nat", "mangle"):
        lines.append("*" + table)
        lines += [f":{chain} - [0:0]" for owner, chain in LINK_CHAINS if owner == table]
        lines += [" ".join(["-A", chain] + rule) for owner, chain, rule in link_rules(link) if owner == table]
        lines.append("COMMIT")
    run(["iptables-restore", "-w", "5", "--noflush"], input="\n".join(lines + [""]))


def read_link():
    """The connected link, or None if openconnect is not connected right now."""
    try:
        link = json.loads(LINK.read_text())
    except (OSError, ValueError):
        return None
    rows = json.loads(run(["ip", "-j", "-4", "address", "show", "dev", TUN], check=False).stdout or "[]")
    local = {a.get("local") for row in rows for a in row.get("addr_info", [])}
    return link if link.get("address") in local else None


def link_up(cfg, env):
    try:
        address = str(ipaddress.IPv4Address(env.get("INTERNAL_IP4_ADDRESS", "")))
        mtu = min(max(int(env.get("INTERNAL_IP4_MTU") or 1300), 576), 1500)
    except ValueError:
        raise Error("The gateway assigned no usable IPv4 address or MTU.") from None
    run(["sysctl", "-q", "-w", f"net.ipv4.conf.{TUN}.rp_filter=2"])
    run(["sysctl", "-q", "-w", f"net.ipv6.conf.{TUN}.disable_ipv6=1"], check=False)
    run(["ip", "link", "set", "dev", TUN, "mtu", str(mtu), "up"])
    run(["ip", "-4", "address", "flush", "dev", TUN])
    # The only address, so Docker's MASQUERADE for Amnezia picks it.
    run(["ip", "address", "add", address + "/32", "dev", TUN])
    # The gateway's split list can change between sessions; it is kept for the next disconnect,
    # so its networks stay blocked rather than leaking while the tunnel is down.
    gw = gateway_from_env(env)
    atomic(GATEWAY, json.dumps(gw, indent=2) + "\n")
    fill_set(gw)
    link = {"address": address, "mtu": mtu, "gateway": env.get("VPNGATEWAY"), "since": int(time.time())}
    link_chains(link)  # NAT before the route, so nothing leaves with A's own address.
    run(["ip", "route", "replace", "default", "dev", TUN, "metric", "10", "table", str(TABLE)])
    atomic(LINK, json.dumps(link) + "\n", 0o644)
    # The gateway may have sent other DNS servers or domains this time.
    write_dns_servers(cfg, gw)
    run(["systemctl", "try-reload-or-restart", DNS_SERVICE], check=False, timeout=30)
    print(f"Connected: VPN address {address}, MTU {mtu}; {len(gw['networks'])} company networks, "
          f"{len(gw['dns'])} DNS servers.", flush=True)


def link_down():
    LINK.unlink(missing_ok=True)
    link_chains(None)
    run(["ip", "route", "del", "default", "dev", TUN, "table", str(TABLE)], check=False)


def vpnc(cfg, env):
    """openconnect's --script. Only the tunnel and its own routing table are configured; the
    host's routes and DNS stay as they are."""
    reason = env.get("reason", "")
    if env.get("TUNDEV", TUN) != TUN:
        raise Error(f"openconnect used {env.get('TUNDEV')}, not {TUN}.")
    if reason == "connect":
        link_up(cfg, env)
    elif reason == "reconnect" and env.get("INTERNAL_IP4_ADDRESS"):
        current = read_link()
        if not current or current["address"] != env["INTERNAL_IP4_ADDRESS"]:
            link_up(cfg, env)
    elif reason == "disconnect":
        link_down()
    # pre-init and attempt-reconnect need nothing: the host's own routes are never changed.


# --- Tunnel service ------------------------------------------------------------------------------

def tunnel_state():
    return run(["systemctl", "is-active", TUN_SERVICE], check=False).stdout.strip()


def session_rejected():
    """openconnect exits 2 when the gateway rejects the cookie; systemd does not restart it."""
    out = run(["systemctl", "show", "-p", "ActiveState", "-p", "ExecMainStatus", TUN_SERVICE], check=False).stdout
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return props.get("ActiveState") == "failed" and props.get("ExecMainStatus") == "2"


def tun_up(cfg):
    """Fail-closed routing for the tunnel. openconnect creates the device; the vpnc script configures it."""
    runtime_dir()
    # From the last session's list, so company networks are blocked until the tunnel is back.
    fill_set(read_gateway())
    run(["ip", "route", "replace", "unreachable", "default", "metric", "32760", "table", str(TABLE)])
    ensure_ip_rule(cfg, "probe")
    # The probe address routes only through the tunnel. It lives on lo, not ocac0, so it outlasts
    # disconnects: dnsmasq drops a company server it cannot bind and would then send that domain to
    # the public resolver; with the address kept, sends fail as unreachable instead.
    run(["ip", "address", "replace", cfg["probe"] + "/32", "dev", "lo"])
    for table, chain in LINK_CHAINS:
        # Create only: emptying a live chain would drop the connected link's NAT.
        if run(["iptables", "-w", "5", "-t", table, "-S", chain], check=False).returncode:
            run(["iptables", "-w", "5", "-t", table, "-N", chain])
    for tool, table, hook, chain in LINK_HOOKS:
        ensure_rule(tool, table, hook, ["-j", chain], insert=True)


def start_tunnel(cfg):
    """Start openconnect without waiting for it. False when there is no session to start with."""
    tun_up(cfg)
    if not SESSION.exists():
        return False
    run(["systemctl", "reset-failed", TUN_SERVICE], check=False)
    run(["systemctl", "start", TUN_SERVICE], timeout=90)
    return True


def wait_connected(timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        link = read_link()
        if link:
            return link
        if session_rejected():
            raise SessionError("The gateway rejected the session (expired or logged off). "
                               "Run 'anyconnect-chain login'.")
        if tunnel_state() in ("inactive", "failed"):
            raise Error(f"openconnect exited. See: journalctl -u {TUN_SERVICE} -n 50")
        if time.monotonic() > deadline:
            raise Error(f"openconnect did not connect within {timeout} seconds. "
                        f"See: journalctl -u {TUN_SERVICE} -n 50")
        time.sleep(1)


def ensure_tunnel(cfg):
    if not start_tunnel(cfg):
        raise SessionError("No AnyConnect session. Run 'anyconnect-chain login'.")
    return wait_connected()


def end_session():
    """Log the session off. SIGTERM makes openconnect do that; the unit's SIGHUP stop keeps it valid."""
    if tunnel_state() != "active":
        return False
    run(["systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", TUN_SERVICE], check=False)
    for _ in range(40):
        if tunnel_state() not in ("active", "deactivating"):
            return True
        time.sleep(0.5)
    run(["systemctl", "stop", TUN_SERVICE], check=False, timeout=40)
    return True


def keep_tunnel(last):
    """Restart openconnect after a clean exit or a start limit; a rejected cookie waits for login."""
    if not SESSION.exists() or time.monotonic() - last < 30:
        return last
    if tunnel_state() in ("inactive", "failed") and not session_rejected():
        print("openconnect is not running; starting it again.", file=sys.stderr, flush=True)
        run(["systemctl", "reset-failed", TUN_SERVICE], check=False)
        run(["systemctl", "start", "--no-block", TUN_SERVICE], check=False)
        return time.monotonic()
    return last


def stop_tunnel(cfg):
    # The unit's KillSignal is SIGHUP: openconnect disconnects without logging the session off.
    run(["systemctl", "stop", TUN_SERVICE], check=False, timeout=40)
    # Address before rule: the probe address never exists without its route into the tunnel.
    run(["ip", "address", "del", cfg["probe"] + "/32", "dev", "lo"], check=False)
    remove_ip_rule(cfg, "probe")
    for tool, table, hook, chain in LINK_HOOKS:
        unhook(tool, table, hook, chain)
    LINK.unlink(missing_ok=True)
    run(["ip", "link", "delete", TUN], check=False)
    # This table is reserved exclusively by setup; no global route/firewall flushes.
    run(["ip", "-4", "route", "flush", "table", str(TABLE)], check=False)


# --- Docker --------------------------------------------------------------------------------------

class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/docker.sock")


def api(method, path, data=None, *, allowed=(200, 201, 204), timeout=45):
    conn = UnixHTTP("localhost", timeout=timeout)
    body = None if data is None else json.dumps(data)
    try:
        conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        payload = response.read()
        if response.status not in allowed:
            # Docker payloads may contain container environment secrets; don't print them.
            raise DockerError(f"Docker API {method} {path.split('?')[0]} returned HTTP {response.status}.", response.status)
        return json.loads(payload) if payload else None
    except (OSError, http.client.HTTPException):
        raise Error("Cannot communicate with the local Docker daemon.") from None
    finally:
        conn.close()


def cpath(name, suffix=""):
    return "/containers/" + urllib.parse.quote(name, safe="") + suffix


def inspect(name):
    return api("GET", cpath(name, "/json"))


def docker_exec(cfg, args, **kwargs):
    return run(DOCKER + ["exec"] + (["-i"] if "input" in kwargs else []) +
               [cfg["container"]] + list(args), **kwargs)


def stop_container(name):
    api("POST", cpath(name, "/stop?t=15"), allowed=(204, 304), timeout=25)


def start_container(name):
    api("POST", cpath(name, "/start"), allowed=(204, 304))


def managed_payload(original, dns):
    result = copy.deepcopy(original["Config"])
    # Reuse exactly the existing local image, not a possibly moved image tag.
    result["Image"] = original["Image"]
    result["Labels"] = dict(result.get("Labels") or {})
    result["Labels"][LABEL] = "1"
    result["Labels"]["com.centurylinklabs.watchtower.enable"] = "false"
    host = copy.deepcopy(original["HostConfig"])
    host["CgroupParent"] = SLICE
    host["RestartPolicy"] = {"Name": "no", "MaximumRetryCount": 0}
    host["Dns"] = [dns]
    host["DnsSearch"] = []
    host["DnsOptions"] = []
    result["HostConfig"] = host
    return result


def outline_ready(container_id):
    return run(DOCKER + ["exec", container_id, "node", "--version"], check=False).returncode == 0


def replace_container(cfg, original, payload, *, name=None, networks=(), ready=outline_ready, kind=None,
                      snapshot=False):
    """Keep the stopped old container until the new one starts; roll back on failure.

    snapshot: the container keeps state in its own filesystem (Amnezia keys and clients), so
    the replacement starts from a commit of it and the old container is kept, not deleted.
    """
    name = name or cfg["container"]
    old_id = original["Id"]
    backup_name = "ac-backup-" + old_id[:12]
    cfg["transition"] = {"old_id": old_id, "backup_name": backup_name, "name": name, "kind": kind,
                         "restart": original["HostConfig"]["RestartPolicy"], "new_id": None}
    save(cfg)
    renamed = False
    new_id = None
    try:
        api("POST", cpath(old_id, "/update"), {"RestartPolicy": {"Name": "no"}})
        stop_container(old_id)
        if snapshot:
            query = urllib.parse.urlencode({"container": old_id, "repo": "anyconnect-chain/" + name.lower(),
                                            "tag": time.strftime("%Y%m%d-%H%M%S"), "pause": "false"})
            # A commit copies the old container's labels into the image, and containers inherit image
            # labels; set them to the replacement's, so a restored container is not marked managed.
            image = api("POST", "/commit?" + query, {"Labels": payload.get("Labels") or {}})["Id"]
            payload = dict(payload, Image=image)
        api("POST", cpath(old_id, "/rename?name=" + backup_name))
        renamed = True
        created = api("POST", "/containers/create?name=" + urllib.parse.quote(name), payload)
        new_id = created["Id"]
        cfg["transition"]["new_id"] = new_id
        save(cfg)
        # Docker creates a container on one network; attach the others before it starts.
        for network, endpoint_config in networks:
            api("POST", "/networks/" + urllib.parse.quote(network, safe="") + "/connect",
                {"Container": new_id, "EndpointConfig": endpoint_config})
        start_container(new_id)
        for _ in range(20):
            status = inspect(new_id)["State"]
            if not status["Running"]:
                raise Error(f"The replacement {name} container exited during startup.")
            if ready(new_id):
                break
            time.sleep(0.5)
        else:
            raise Error(f"The replacement {name} container did not become ready.")
    except BaseException:
        if new_id:
            api("DELETE", cpath(new_id, "?force=true"))
        if renamed:
            api("POST", cpath(old_id, "/rename?name=" + urllib.parse.quote(name)))
        api("POST", cpath(old_id, "/update"),
            {"RestartPolicy": original["HostConfig"]["RestartPolicy"]})
        start_container(old_id)
        cfg.pop("transition", None)
        save(cfg)
        raise
    if snapshot:
        print(f"Previous container kept, stopped, as {backup_name}.", flush=True)
    else:
        # Do not remove volumes. Outline state remains on the original bind mounts.
        api("DELETE", cpath(old_id))
    cfg.pop("transition", None)
    save(cfg)


def expected_managed(item):
    return (item["HostConfig"].get("CgroupParent") == SLICE and
            item["HostConfig"]["RestartPolicy"]["Name"] == "no" and
            (item["Config"].get("Labels") or {}).get(LABEL) == "1" and
            (item["Config"].get("Labels") or {}).get("com.centurylinklabs.watchtower.enable") == "false")


def require_managed(cfg):
    item = inspect(cfg["container"])
    if not expected_managed(item):
        raise Error("Outline's managed Docker settings changed. Refusing to assume its traffic is protected.")
    return item


# --- Client routing ------------------------------------------------------------------------------

COMPANY = ["-m", "set", "--match-set", SET, "dst"]
PUBLIC = ["-m", "set", "!", "--match-set", SET, "dst"]


def table_rules(cfg):
    group = ["-m", "cgroup", "--path", SLICE]
    common = group + ["-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "addrtype", "!", "--dst-type", "LOCAL"] + COMPANY
    rules = [
        # Only company destinations are marked into the tunnel; everything else leaves A directly.
        ("iptables", "mangle", "AC_ROUTE", common + ["-j", "MARK", "--set-mark", MARK]),
        # This must be POSTROUTING, not filter/OUTPUT: OUTPUT may see the old oif.
        # Match the group again, so another rule clearing the mark cannot bypass the guard.
        ("iptables", "mangle", "AC_POST", common + ["!", "-o", TUN, "-j", "DROP"]),
    ]
    for proto in ("udp", "tcp"):
        dns = group + ["-p", proto, "--dport", "53"]
        # Clients' lookups go to the local dnsmasq, which sends company domains to company DNS.
        # Lookups addressed to a company server already go through the tunnel unchanged.
        rules.append(("iptables", "nat", "AC_DNS", dns + PUBLIC + ["-j", "REDIRECT", "--to-ports", str(DNS_PORT)]))
        # Company names would not resolve over IPv6 DNS; clients retry over IPv4.
        reject = ["--reject-with", "tcp-reset"] if proto == "tcp" else []
        rules.append(("ip6tables", "filter", "AC_V6", dns + ["-j", "REJECT"] + reject))
    return rules


def amnezia_rules(cfg):
    """Forwarded traffic from registered bridge containers, selected by their stable subnet."""
    section = cfg.get("amnezia") or {}
    if not section.get("containers"):
        return []
    subnet = section["subnet"]
    # Container-to-container and Docker DNS traffic stays on its bridges.
    bridges = sorted({subnet, *(net for item in section["containers"].values() for net in item["exclude"])})
    common = ["-s", subnet, "-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "addrtype", "!", "--dst-type", "LOCAL"]
    rules = [("iptables", table, chain, ["-d", net, "-j", "RETURN"])
             for table, chain in AMN_CHAINS if chain != "AC_DNS_IN" for net in bridges]
    # Replies to clients' inbound VPN connections are REPLY direction and keep their normal route.
    rules.append(("iptables", "mangle", "AC_AMN_ROUTE",
                  ["-i", AMN_BRIDGE] + common + COMPANY + ["-j", "MARK", "--set-mark", MARK]))
    # mangle/POSTROUTING runs before Docker's SNAT, so the container source is still visible here.
    rules.append(("iptables", "mangle", "AC_AMN_POST", common + COMPANY + ["!", "-o", TUN, "-j", "DROP"]))
    for proto in ("udp", "tcp"):
        rules.append(("iptables", "nat", "AC_AMN_DNS",
                      ["-i", AMN_BRIDGE] + common + ["-p", proto, "--dport", "53"] + PUBLIC +
                      ["-j", "DNAT", "--to-destination", f"{section['gateway']}:{DNS_PORT}"]))
        # Hosts with a default-deny INPUT policy would drop the redirected lookups.
        rules.append(("iptables", "filter", "AC_DNS_IN",
                      ["-i", AMN_BRIDGE, "-s", subnet, "-d", section["gateway"], "-p", proto,
                       "--dport", str(DNS_PORT), "-j", "ACCEPT"]))
    return rules


def amnezia_chains(cfg):
    # One iptables-restore input replaces each table's chains, so a refresh never opens a gap.
    rules = amnezia_rules(cfg)
    lines = []
    for table in ("mangle", "nat", "filter"):
        lines.append("*" + table)
        lines += [f":{chain} - [0:0]" for owner, chain in AMN_CHAINS if owner == table]
        lines += [" ".join(["-A", chain] + rule) for _, owner, chain, rule in rules if owner == table]
        lines.append("COMMIT")
    run(["iptables-restore", "-w", "5", "--noflush"], input="\n".join(lines + [""]))


HOOKS = [("iptables", "mangle", "OUTPUT", "AC_ROUTE"),
         ("iptables", "mangle", "POSTROUTING", "AC_POST"),
         ("ip6tables", "filter", "OUTPUT", "AC_V6"),
         ("iptables", "mangle", "PREROUTING", "AC_AMN_ROUTE"),
         ("iptables", "mangle", "POSTROUTING", "AC_AMN_POST"),
         ("iptables", "filter", "INPUT", "AC_DNS_IN"),
         ("iptables", "nat", "OUTPUT", "AC_DNS"),
         ("iptables", "nat", "PREROUTING", "AC_AMN_DNS")]
# Guards first, then DNS redirection, then the marks that send traffic into the tunnel.
ATTACH_ORDER = (1, 2, 4, 5, 6, 7, 3, 0)


def ensure_rule(tool, table, chain, rule, *, insert=False):
    base = [tool, "-w", "5", "-t", table]
    if run(base + ["-C", chain] + rule, check=False).returncode:
        run(base + (["-I", chain, "1"] if insert else ["-A", chain]) + rule)


def unhook(tool, table, hook, chain):
    base = [tool, "-w", "5", "-t", table]
    for _ in range(10):
        if run(base + ["-C", hook, "-j", chain], check=False).returncode:
            break
        run(base + ["-D", hook, "-j", chain])
    run(base + ["-F", chain], check=False)
    run(base + ["-X", chain], check=False)


def rule_selector(cfg, kind):
    if kind == "mark":
        return ["priority", str(MARK_RULE), "fwmark", MARK + "/0xffffffff", "lookup", str(TABLE)]
    return ["priority", str(PROBE_RULE), "from", cfg["probe"] + "/32", "lookup", str(TABLE)]


def ensure_ip_rule(cfg, kind):
    priority = MARK_RULE if kind == "mark" else PROBE_RULE
    rules = json.loads(run(["ip", "-j", "-4", "rule", "show"]).stdout)
    # Priorities are reserved by preflight; never delete/re-add a live routing rule.
    if not any(r.get("priority") == priority for r in rules):
        run(["ip", "-4", "rule", "add"] + rule_selector(cfg, kind))


def remove_ip_rule(cfg, kind):
    for _ in range(10):
        result = run(["ip", "-4", "rule", "del"] + rule_selector(cfg, kind), check=False)
        if result.returncode:
            break


def attach(cfg, *, connected=True):
    """Install the guards, then mark client traffic into the tunnel's table.

    connected=False accepts a tunnel that is down: its table then answers 'unreachable'.
    """
    if not Path("/sys/fs/cgroup", SLICE).is_dir():
        raise Error("The stable Outline cgroup is missing.")
    ensure_ip_rule(cfg, "mark")
    route = run(["ip", "-4", "route", "get", "192.0.2.1", "mark", MARK], check=False)
    via_tunnel = route.returncode == 0 and "dev " + TUN in route.stdout
    blocked = route.returncode != 0 and "unreachable" in (route.stderr + route.stdout).lower()
    if not (via_tunnel or (blocked and not connected)):
        raise Error("Marked packets do not select the tunnel. No client routing activated.")
    # The rules match the company set; it must exist before them (tun_up normally fills it).
    run(["ipset", "create", SET, "hash:net", "family", "inet", "-exist"])
    for tool, table, chain, rule in table_rules(cfg):
        if run([tool, "-w", "5", "-t", table, "-S", chain], check=False).returncode:
            run([tool, "-w", "5", "-t", table, "-N", chain])
        ensure_rule(tool, table, chain, rule)
    amnezia_chains(cfg)
    for index in ATTACH_ORDER:
        tool, table, hook, chain = HOOKS[index]
        ensure_rule(tool, table, hook, ["-j", chain], insert=True)


def detach(cfg):
    for tool, table, hook, chain in HOOKS:
        unhook(tool, table, hook, chain)
    remove_ip_rule(cfg, "mark")


def set_dns(cfg, enabled):
    text = f"nameserver {cfg['dns']}\n" if enabled else RESOLV.read_text()
    docker_exec(cfg, ["sh", "-c", "cat > /etc/resolv.conf"], input=text)


# --- Tests ---------------------------------------------------------------------------------------

# The gateway filters internet traffic, so nothing public can show the tunnel works. Company DNS
# can: it is reachable only through the tunnel. An answer is a view: [status, [[mname, rname], ...]].
PUBLIC_NAME = "example.com"


def dig(server, name, rtype, *extra):
    return ["dig", "-4", *extra, "@" + server, name, rtype, "+notcp", "+ignore", "+noauthority",
            "+noadditional", "+time=4", "+tries=1"]


def soa_view(answer):
    """The SOA view of a dig reply, or None when no server answered."""
    status = re.search(r"status: ([A-Z]+)", answer)
    if not status:
        return None
    soa = {(m.lower().rstrip("."), r.lower().rstrip(".")) for m, r in re.findall(r"\sIN\s+SOA\s+(\S+)\s+(\S+)", answer)}
    return [status.group(1), [list(item) for item in sorted(soa)]]


def resolved(answer):
    """True when a dig A query got addresses; otherwise what went wrong."""
    status = re.search(r"status: ([A-Z]+)", answer)
    if status and status.group(1) == "NOERROR" and re.search(r"ANSWER: [1-9]", answer):
        return True
    return status.group(1) if status else "no reply"


def answered(view):
    return isinstance(view, list) and view[0] in ("NOERROR", "NXDOMAIN")


def ask(args):
    return run(args, check=False, timeout=12).stdout


def test_upstream(cfg):
    """Ask company DNS through the tunnel. Returns what later checks compare against."""
    gw = read_gateway()
    if not gw:
        raise Error("The gateway's networks are unknown. Reconnect: 'anyconnect-chain login'.")
    domain = (company_domains(cfg, gw) or ["."])[0]
    ref = {"gw": gw, "server": None, "domain": domain, "view": None, "compare": False,
           "intercepted": not in_company(gw, cfg["dns"])}
    scope = "all traffic (no split list)" if gw.get("full") else f"{len(gw['networks'])} company networks"
    for server in gw["dns"]:
        view = soa_view(ask(dig(server, domain, "SOA", "-b", cfg["probe"])))
        if view:
            # Without a company domain there is no name to compare clients' answers on.
            ref.update(server=server, view=view, compare=domain != ".")
            print(f"PASS: AnyConnect carries {scope}; company DNS {server} answered {view[0]} "
                  f"for {domain} through the tunnel.", flush=True)
            return ref
    if gw["dns"]:
        raise Error(f"Company DNS ({', '.join(gw['dns'])}) did not answer through the tunnel. "
                    f"See: journalctl -u {TUN_SERVICE} -n 50")
    print(f"PASS: AnyConnect carries {scope}. The gateway sent no DNS servers, so traffic through "
          "the tunnel could not be tested.", flush=True)
    return ref


def check_views(who, cfg, ref, direct, public, other):
    if ref["compare"]:
        if not answered(direct):
            raise Error(f"{who} cannot reach company DNS {ref['server']} through AnyConnect ({direct}).")
        if ref["intercepted"] and public != direct:
            raise Error(f"{who}: {ref['domain']} asked of {cfg['dns']} did not get company DNS's answer "
                        f"({public}, expected {direct}). See: journalctl -u {DNS_SERVICE}")
    if other is not True:
        raise Error(f"{who} cannot resolve public names through {cfg['dns']} ({other}).")
    reach = "reaches company DNS through AnyConnect; " if ref["compare"] else ""
    split = "company names get company answers; " if ref["compare"] and ref["intercepted"] else ""
    print(f"PASS: {who} {reach}{split}public names resolve.", flush=True)


def test_resolver(cfg, ref):
    """dnsmasq on A, as clients reach it after redirection."""
    local = ("-p", str(DNS_PORT))
    view = soa_view(ask(dig("127.0.0.1", ref["domain"], "SOA", *local))) if ref["compare"] else None
    check_views("Local DNS", cfg, ref, ref["view"], view, resolved(ask(dig("127.0.0.1", PUBLIC_NAME, "A", *local))))


OUTLINE_DNS_JS = '''const {Resolver}=require("dns").promises;
const [company,open,domain,other]=ARGS;
const ask=async(server,type,name)=>{if(!server||!name)return null;
const r=new Resolver({timeout:4000,tries:1});r.setServers([server]);
try{const a=await r.resolve(name,type);if(type!=="SOA")return a.length>0||"NOERROR";
return["NOERROR",[[a.nsname,a.hostmaster].map(s=>s.toLowerCase().replace(/\\.$/,""))]];}
catch(e){return e.code==="ENOTFOUND"?(type==="SOA"?["NXDOMAIN",[]]:"NXDOMAIN"):
e.code==="ENODATA"?(type==="SOA"?["NOERROR",[]]:"NOERROR"):(e.code||String(e));}};
Promise.all([ask(company,"SOA",domain),ask(open,"SOA",domain),ask(open,"A",other)])
.then(v=>console.log(JSON.stringify(v)));'''


def test_container(cfg, ref):
    """Lookups from inside Outline's cgroup: company DNS directly, then the same name and a public
    one through the resolver clients use (redirected to dnsmasq)."""
    require_managed(cfg)
    if ref["intercepted"]:
        test_resolver(cfg, ref)
    args = [ref["server"] or "", cfg["dns"], ref["domain"] if ref["compare"] else "", PUBLIC_NAME]
    out = docker_exec(cfg, ["node", "-e", OUTLINE_DNS_JS.replace("ARGS", json.dumps(args))], timeout=30).stdout
    try:
        direct, public, other = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise Error("The Outline container's DNS test printed no result.") from None
    check_views("Outline", cfg, ref, direct, public, other)


# --- Amnezia containers --------------------------------------------------------------------------

def amnezia_names(cfg, *, ready_only=True):
    items = (cfg.get("amnezia") or {}).get("containers", {})
    return [name for name, item in items.items() if item.get("ready") or not ready_only]


def amnezia_backup(name):
    return ROOT / f"amnezia-{name}.json"


def primary_network(item):
    mode = item["HostConfig"].get("NetworkMode") or "default"
    return "bridge" if mode == "default" else mode


def endpoint(item, network):
    """Static IPs and aliases to reuse, without Docker's generated short-ID alias."""
    settings = item["NetworkSettings"]["Networks"][network]
    result = {key: settings[key] for key in ("IPAMConfig", "DriverOpts") if settings.get(key)}
    aliases = [alias for alias in settings.get("Aliases") or [] if alias != item["Id"][:12]]
    if aliases:
        result["Aliases"] = aliases
    return result


def extra_networks(item, skip):
    # The default bridge accepts no aliases/static IPs and is replaced by the managed bridge.
    return [(network, endpoint(item, network)) for network in item["NetworkSettings"]["Networks"]
            if network not in (*skip, "bridge", AMN_NET)]


def network_subnets(name):
    net = api("GET", "/networks/" + urllib.parse.quote(name, safe=""))
    if net.get("Driver") != "bridge":
        raise Error(f"Docker network {name} is not a bridge network.")
    return [row["Subnet"] for row in (net.get("IPAM") or {}).get("Config") or [] if ":" not in row.get("Subnet", ":")]


def amnezia_network(subnet=None):
    """Return the managed bridge's subnet and gateway, creating it on first use."""
    path = "/networks/" + AMN_NET
    try:
        net = api("GET", path)
    except DockerError as exc:
        if exc.status != 404 or not subnet:
            raise
        network = ipaddress.IPv4Network(subnet)
        api("POST", "/networks/create", {"Name": AMN_NET, "Driver": "bridge", "CheckDuplicate": True,
                                         "EnableIPv6": False, "Labels": {LABEL: "1"},
                                         "IPAM": {"Config": [{"Subnet": str(network), "Gateway": str(network[1])}]},
                                         "Options": {"com.docker.network.bridge.name": AMN_BRIDGE}})
        net = api("GET", path)
    config = (net.get("IPAM") or {}).get("Config") or []
    if ((net.get("Labels") or {}).get(LABEL) != "1" or net.get("EnableIPv6") or len(config) != 1 or
            (net.get("Options") or {}).get("com.docker.network.bridge.name") != AMN_BRIDGE):
        raise Error(f"Docker network {AMN_NET} exists but was not created by this tool.")
    return config[0]["Subnet"], config[0]["Gateway"]


def amnezia_payload(original, dns):
    result = copy.deepcopy(original["Config"])
    result["Image"] = original["Image"]
    result["Labels"] = dict(result.get("Labels") or {})
    result["Labels"][LABEL] = "1"
    result["Labels"]["com.centurylinklabs.watchtower.enable"] = "false"
    host = copy.deepcopy(original["HostConfig"])
    host["NetworkMode"] = AMN_NET
    # The controller starts it only after its routing guard exists.
    host["RestartPolicy"] = {"Name": "no", "MaximumRetryCount": 0}
    # Docker's embedded DNS forwards to this from the container namespace, so it follows the tunnel.
    host["Dns"] = [dns]
    host["DnsSearch"] = []
    host["DnsOptions"] = []
    result["HostConfig"] = host
    result["NetworkingConfig"] = {"EndpointsConfig": {AMN_NET: {"GwPriority": 1000}}}
    return result


def original_payload(original):
    payload = copy.deepcopy(original["Config"])
    # Restore the original tag too, so Watchtower can resume normal image updates.
    payload["HostConfig"] = copy.deepcopy(original["HostConfig"])
    primary = primary_network(original)
    # Outline uses host networking; only a user-defined primary network carries endpoint settings.
    if primary not in ("bridge", "host", "none") and primary in original["NetworkSettings"]["Networks"]:
        payload["NetworkingConfig"] = {"EndpointsConfig": {primary: endpoint(original, primary)}}
    return payload


def amnezia_managed(item):
    labels = item["Config"].get("Labels") or {}
    return (labels.get(LABEL) == "1" and labels.get("com.centurylinklabs.watchtower.enable") == "false" and
            item["HostConfig"]["RestartPolicy"]["Name"] == "no" and item["HostConfig"].get("NetworkMode") == AMN_NET and
            AMN_NET in (item["NetworkSettings"].get("Networks") or {}))


def netns(item):
    return ["nsenter", "-t", str(item["State"]["Pid"]), "-n"]


def check_gateway(cfg, name, item):
    # The guard matches the managed subnet; a default route via another network would bypass it.
    rows = json.loads(run(netns(item) + ["ip", "-j", "-4", "route", "show", "default"]).stdout or "[]")
    if {row.get("gateway") for row in rows} != {cfg["amnezia"]["gateway"]}:
        raise Error(f"{name}'s default route does not use {AMN_NET}; refusing to run it unprotected.")


def test_amnezia(cfg, name, ref):
    item = inspect(name)
    if not amnezia_managed(item) or not item["State"]["Running"]:
        raise Error(f"{name} is not running with managed settings; run 'anyconnect-chain amnezia add {name}'.")
    check_gateway(cfg, name, item)
    # Host dig inside the container's network namespace takes the same forwarded path as its clients.
    ns = netns(item)
    direct = public = None
    if ref["compare"]:
        direct = soa_view(ask(ns + dig(ref["server"], ref["domain"], "SOA")))
        public = soa_view(ask(ns + dig(cfg["dns"], ref["domain"], "SOA")))
    check_views(name, cfg, ref, direct, public, resolved(ask(ns + dig(cfg["dns"], PUBLIC_NAME, "A"))))


def test_amnezia_all(cfg, ref):
    for name in amnezia_names(cfg):
        test_amnezia(cfg, name, ref)


def supervise_amnezia(cfg, seen):
    """Keep registered Amnezia containers running only behind the managed bridge."""
    state = {}
    for name in amnezia_names(cfg):
        try:
            item = inspect(name)
            if not amnezia_managed(item):
                raise Error(f"{name} lost its managed network settings (recreated from the Amnezia app?). "
                            f"Run 'anyconnect-chain amnezia add {name}'.")
            if not item["State"]["Running"]:
                start_container(name)
                item = inspect(name)
            state[name] = f"{item['Id']}:{item['State']['Pid']}"
            if state[name] != seen.get(name):
                check_gateway(cfg, name, item)
        except Error as exc:
            state[name] = str(exc)
            if seen.get(name) != state[name]:
                print("ERROR: " + scrub(exc), file=sys.stderr, flush=True)
            if cfg["enabled"]:
                # Fail closed: an unrecognized network layout may not be covered by the guard.
                try:
                    stop_container(name)
                except Error:
                    pass
    return state


def preflight_amnezia(item):
    mode = item["HostConfig"].get("NetworkMode") or "default"
    networks = item["NetworkSettings"].get("Networks") or {}
    if mode in ("host", "none") or mode.startswith("container:") or primary_network(item) not in networks:
        raise Error("Only bridge-networked Amnezia containers are supported.")
    if "outline/shadowbox" in item["Config"]["Image"]:
        raise Error("Outline is managed by setup, not as an Amnezia container.")
    if item["HostConfig"].get("AutoRemove") or item["HostConfig"].get("Links"):
        raise Error("AutoRemove and legacy --link containers are unsupported.")
    if any(settings.get("GlobalIPv6Address") for settings in networks.values()):
        raise Error("IPv6 on the container's Docker networks is unsupported; it would bypass the IPv4 tunnel.")
    if not shutil.which("nsenter"):
        raise Error("nsenter (util-linux) is required.")
    named = {m.get("Source") for m in item["HostConfig"].get("Mounts") or []}
    named |= {bind.split(":", 1)[0] for bind in item["HostConfig"].get("Binds") or []}
    if any(m["Type"] == "volume" and m.get("Name") not in named for m in item.get("Mounts") or []):
        # A recreated container would get a new, empty anonymous volume; a commit doesn't include it.
        raise Error("Containers with anonymous volumes are unsupported; their data would not carry over.")
    exclude = set()
    for network, _ in extra_networks(item, ()):
        exclude.update(network_subnets(network))
    return sorted(exclude)


def check_subnet(cfg, value):
    network = ipaddress.IPv4Network(value)
    if not network.is_private or network.prefixlen > 28:
        raise Error("The Amnezia subnet must be a private IPv4 network of /28 or larger.")
    if ipaddress.IPv4Address(cfg["probe"]) in network:
        raise Error("The Amnezia subnet contains the probe address.")
    routes = json.loads(run(["ip", "-j", "-4", "route", "show", "table", "all"]).stdout)
    for route in routes:
        dest = route.get("dst", "default")
        if dest != "default" and network.overlaps(ipaddress.ip_network(dest, strict=False)):
            raise Error("The Amnezia subnet overlaps an existing route; choose --subnet.")
    return str(network)


def amnezia_add(cfg, args):
    if cfg.get("transition") or not cfg.get("ready"):
        raise Error("Installation is incomplete; recover/uninstall first.")
    name = validate_name(args.name, "container")
    if name == cfg["container"]:
        raise Error("That is the managed Outline container.")
    try:
        original = inspect(name)
    except DockerError as exc:
        if exc.status != 404:
            raise
        found = [row["Names"][0].lstrip("/") for row in api("GET", "/containers/json?all=true")
                 if "amnezia" in (row["Names"][0] + row["Image"]).lower()]
        raise Error(f"No container named {name}. Amnezia containers here: {', '.join(found) or 'none'}.") from None
    # Judge by the actual settings: a label alone may be left over from an earlier snapshot.
    if amnezia_managed(original):
        raise Error(f"{name} is already managed.")
    exclude = preflight_amnezia(original)
    section = cfg.setdefault("amnezia", {"subnet": None, "gateway": None, "containers": {}})
    if not section["subnet"]:
        section["subnet"], section["gateway"] = amnezia_network(check_subnet(cfg, args.subnet))
    # Not ready yet: the controller ignores it until the replacement has committed.
    section["containers"][name] = {"exclude": exclude, "ready": False}
    atomic(amnezia_backup(name), json.dumps(original, indent=2) + "\n")
    save(cfg)
    try:
        if cfg["enabled"]:
            # Guard the new container's bridges before it restarts; dnsmasq listens on the bridge.
            attach(cfg, connected=False)
            dns_up(cfg)
        ready = lambda new_id: check_gateway(cfg, name, inspect(new_id)) or True  # noqa: E731
        replace_container(cfg, original, amnezia_payload(original, cfg["dns"]), name=name, kind="amnezia-add",
                          networks=extra_networks(original, ()), ready=ready, snapshot=True)
    except BaseException:
        del section["containers"][name]
        save(cfg)
        if cfg["enabled"]:
            amnezia_chains(cfg)
        raise
    section["containers"][name]["ready"] = True
    save(cfg)
    if not cfg["enabled"]:
        print(f"{name} is managed. Chaining is OFF; its clients have no company access until 'anyconnect-chain on'.")
        return
    try:
        wait_connected()
        test_amnezia(cfg, name, test_upstream(cfg))
    except Error:
        print(f"{name} is managed, but its test failed. Check 'anyconnect-chain status'; "
              f"'anyconnect-chain amnezia remove {name}' restores it.", file=sys.stderr)
        raise
    print(f"ON: {name} clients now reach company networks through AnyConnect. Reconnect existing clients.")


def restore_amnezia(cfg, name):
    """Recreate the original container from its backup and forget it."""
    entry = cfg["amnezia"]["containers"][name]
    entry["ready"] = False
    save(cfg)
    original = json.loads(amnezia_backup(name).read_text())
    try:
        current = inspect(name)
    except DockerError as exc:
        if exc.status != 404:
            raise
        current = None
    try:
        if current and (current["Config"].get("Labels") or {}).get(LABEL) == "1":
            replace_container(cfg, current, original_payload(original), name=name, kind="amnezia-remove",
                              networks=extra_networks(original, (primary_network(original),)),
                              ready=lambda _: True, snapshot=True)
        else:
            print(f"{name} is not managed by this script; its Docker configuration was left intact.")
    except BaseException:
        entry["ready"] = True
        save(cfg)
        raise
    del cfg["amnezia"]["containers"][name]
    save(cfg)


def amnezia_remove(cfg, args):
    if cfg.get("transition"):
        raise Error("Run recover first.")
    if args.name not in amnezia_names(cfg, ready_only=False):
        raise Error(f"{args.name} is not registered.")
    restore_amnezia(cfg, args.name)
    if cfg["enabled"]:
        amnezia_chains(cfg)
    print(f"{args.name} restored to its original Docker settings; its clients have no company access.")


# --- Commands ------------------------------------------------------------------------------------

def test_command(cfg):
    temporary = not cfg["enabled"]
    try:
        ensure_tunnel(cfg)
        ref = test_upstream(cfg)
        if cfg["enabled"]:
            test_container(cfg, ref)
            test_amnezia_all(cfg, ref)
        else:
            print("Chaining is OFF. Only the AnyConnect tunnel was tested.")
        print("Also verify a real client connected to A; this test does not perform its inbound SS handshake.")
    finally:
        if temporary:
            stop_tunnel(cfg)


def unit_texts():
    return {
        SLICE: "[Unit]\nDescription=Stable AnyConnect chaining cgroup\n[Slice]\n",
        TUN_SERVICE: f'''[Unit]
Description=AnyConnect upstream tunnel (openconnect)
Wants=network-online.target
After=network-online.target
[Service]
Type=exec
ExecStart={BIN} _tunnel
# SIGHUP disconnects without logging the session off, so restarts and reboots keep the SSO session.
KillSignal=SIGHUP
KillMode=mixed
TimeoutStopSec=20
Restart=on-failure
RestartSec=5
# openconnect exits 2 when the gateway rejects the cookie: wait for 'anyconnect-chain login'.
RestartPreventExitStatus=2
UMask=0077
''',
        DNS_SERVICE: f'''[Unit]
Description=AnyConnect chain DNS: company domains to company DNS (dnsmasq)
Wants=network-online.target
After=network-online.target
[Service]
# dnsmasq forks once its sockets are bound, so clients' first lookups find it listening.
Type=forking
PIDFile={DNS_PID}
ExecStart={DNSMASQ} --conf-file={DNS_CONF}
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5
''',
        SERVICE: f'''[Unit]
Description=AnyConnect chain controller
Requires=docker.service {SLICE}
Wants=network-online.target
After=docker.service network-online.target {SLICE}
PartOf=docker.service
[Service]
Type=notify
NotifyAccess=main
ExecStart={BIN} _serve
Restart=on-failure
RestartSec=5
TimeoutStartSec=120
TimeoutStopSec=60
UMask=0077
[Install]
WantedBy=multi-user.target docker.service
''',
    }


def notify_ready():
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(address)
            sock.sendall(b"READY=1")


def protect(cfg):
    """Apply the selected mode. ON never waits for the tunnel: without it, company networks are blocked."""
    if cfg["enabled"]:
        if not start_tunnel(cfg):
            print("WARNING: no AnyConnect session; clients have no company access until 'anyconnect-chain login'.",
                  file=sys.stderr, flush=True)
        dns_up(cfg)
        attach(cfg, connected=False)
    else:
        detach(cfg)
        dns_down()
        stop_tunnel(cfg)


def serve():
    stopped = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopped.set())
    cfg = load()
    if cfg.get("transition"):
        raise Error("Interrupted container replacement: run anyconnect-chain recover.")
    try:
        item = require_managed(cfg)
        protect(cfg)
        start_container(cfg["container"])
        set_dns(cfg, cfg["enabled"])
        last_id = item["Id"]
        amnezia = supervise_amnezia(cfg, {})
        notify_ready()
        restarted = time.monotonic()
        while not stopped.wait(3):
            cfg = load()
            item = require_managed(cfg)
            if not item["State"]["Running"] or item["Id"] != last_id:
                if cfg["enabled"]:
                    protect(cfg)
                start_container(cfg["container"])
                set_dns(cfg, cfg["enabled"])
                last_id = item["Id"]
            if cfg["enabled"]:
                restarted = keep_tunnel(restarted)
            amnezia = supervise_amnezia(cfg, amnezia)
    finally:
        # Stop Outline BEFORE removing protection, including when Docker restarts.
        stop_container(cfg["container"])
        for name in amnezia_names(cfg):
            try:
                stop_container(name)
            except Error:
                pass
        detach(cfg)
        dns_down()
        stop_tunnel(cfg)


def validate_name(value, kind):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", value):
        raise Error(f"Invalid {kind} name.")
    return value


def preflight(args):
    if platform.system() != "Linux" or not Path("/run/systemd/system").is_dir():
        raise Error("A Linux host running systemd is required.")
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    if release.get("ID", "").strip('"') != "ubuntu":
        raise Error("This version targets Ubuntu 22.04 or newer.")
    if int(release["VERSION_ID"].strip('"').split(".")[0]) < 22:
        raise Error("Ubuntu 22.04 or newer is required.")
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        raise Error("Unified cgroup v2 is required.")
    if not Path("/dev/net/tun").exists():
        raise Error("/dev/net/tun is unavailable.")
    if OUTLINE_CHAIN.exists():
        raise Error("outline-chain is installed here and manages the same Outline container. "
                    "Run 'outline-chain uninstall' first.")
    if BIN.exists() or (ROOT.exists() and any(ROOT.iterdir())):
        raise Error("Installation files already exist without active state; inspect/recover the earlier installation first.")
    if not shutil.which("docker"):
        raise Error("Install Outline/Docker first; this script does not install Outline.")
    # dnsmasq-base is the binary without Ubuntu's system-wide DNS service.
    packages = {"dig": "dnsutils", "ip": "iproute2", "iptables": "iptables", "ip6tables": "iptables",
                "ipset": "ipset", "openconnect": "openconnect", DNSMASQ: "dnsmasq-base"}
    missing = sorted({package for binary, package in packages.items() if not shutil.which(binary)})
    if missing:
        if not args.install_deps:
            raise Error("Missing packages: " + ", ".join(missing) + ". Re-run setup with --install-deps.")
        run(["apt-get", "update"], timeout=300)
        run(["apt-get", "install", "-y"] + missing, timeout=300)
    if run(["ipset", "list", "-n", SET], check=False).returncode == 0:
        raise Error(f"An ipset named {SET} already exists. Clean up the previous setup first.")
    if any(f":{DNS_PORT} " in line for line in run(["ss", "-Hlnu"], check=False).stdout.splitlines()):
        raise Error(f"UDP port {DNS_PORT} is in use; the tool's DNS forwarder needs it.")
    info = api("GET", "/info")
    if info.get("CgroupDriver") != "systemd" or str(info.get("CgroupVersion")) != "2":
        raise Error("Docker must use the systemd cgroup driver with cgroup v2.")
    if "nf_tables" not in run(["iptables", "--version"]).stdout:
        raise Error("This version requires the iptables-nft backend.")
    original = inspect(args.container)
    if original["HostConfig"]["NetworkMode"] != "host" or not original["State"]["Running"]:
        raise Error("Outline must be a running Docker container using host networking.")
    if "outline/shadowbox" not in original["Config"]["Image"]:
        raise Error("This installer supports the standard outline/shadowbox Docker image.")
    if original["HostConfig"].get("CgroupParent"):
        raise Error("The container already has a custom cgroup parent; refusing to replace it.")
    if not original["Mounts"] or any(m["Type"] != "bind" for m in original["Mounts"]):
        raise Error("Only standard Outline installations with bind-mounted persistent state are supported.")
    if original["HostConfig"].get("AutoRemove"):
        raise Error("AutoRemove containers are unsupported.")
    rules = json.loads(run(["ip", "-j", "-4", "rule", "show"]).stdout)
    if any(r.get("priority") in (MARK_RULE, PROBE_RULE) or str(r.get("table")) == str(TABLE) for r in rules):
        raise Error(f"Routing table/priorities {MARK_RULE}-{PROBE_RULE} are already in use.")
    if any(int(str(r.get("fwmark", "0")), 0) == int(MARK, 16) for r in rules):
        raise Error("The reserved firewall mark is already in use.")
    if run(["ip", "-4", "route", "show", "table", str(TABLE)], check=False).stdout.strip():
        raise Error(f"Routing table {TABLE} is already in use.")
    if run(["ip", "link", "show", TUN], check=False).returncode == 0:
        raise Error(f"Interface {TUN} already exists.")
    existing = run(["iptables-save"]).stdout + run(["ip6tables-save"]).stdout
    if any(name in existing for name in CHAINS):
        raise Error("AnyConnect chain rules already exist. Clean up the previous setup first.")
    if Path("/sys/fs/cgroup", SLICE).exists() or any((UNITS / name).exists() for name in unit_texts()):
        raise Error("AnyConnect chain units/cgroup already exist without state. Inspect the previous installation.")
    probe_address = str(ipaddress.IPv4Address(args.probe_address))
    if ipaddress.IPv4Address(probe_address) not in ipaddress.IPv4Network("198.18.0.0/15"):
        raise Error("The probe address must be within reserved benchmark range 198.18.0.0/15.")
    routes = json.loads(run(["ip", "-j", "-4", "route", "show", "table", "all"]).stdout)
    for route in routes:
        dest = route.get("dst", "default")
        if dest != "default" and ipaddress.IPv4Address(probe_address) in ipaddress.ip_network(dest, strict=False):
            raise Error("The probe address overlaps an existing route; choose --probe-address.")
    return original, probe_address


def setup(args):
    if STATE.exists():
        raise Error("Already installed. Use status, login, on, off, or uninstall; setup will not overwrite backups.")
    validate_name(args.container, "container")
    server = parse_server(args.server)
    domains = unique(clean_domain(name) for name in args.domain)
    original, probe_address = preflight(args)
    session = read_session(args, server, None, args.authgroup)
    cfg = {"version": VERSION, "container": args.container, "server": server, "authgroup": args.authgroup,
           "useragent": args.useragent, "probe": probe_address, "dns": args.dns, "domains": domains,
           "enabled": False, "ready": False}
    print("Setup will briefly recreate only Outline, preserve its bind-mounted state, and disable its Watchtower updates.", flush=True)
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    ROOT.chmod(0o700)
    atomic(BACKUP, json.dumps(original, indent=2) + "\n")
    atomic(RESOLV, docker_exec(cfg, ["cat", "/etc/resolv.conf"]).stdout)
    save(cfg)
    atomic(SESSION, json.dumps(session) + "\n")
    try:
        atomic(BIN, Path(__file__).read_text(), 0o755)
        for name, text in unit_texts().items():
            atomic(UNITS / name, text, 0o644)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "start", SLICE])
        ensure_tunnel(cfg)
        test_upstream(cfg)  # Fail before touching the original Outline container.
        stop_tunnel(cfg)  # SIGHUP: the session stays valid for 'on'.
        replace_container(cfg, original, managed_payload(original, cfg["dns"]))
        cfg["ready"] = True
        save(cfg)
        run(["systemctl", "enable", SERVICE])
        run(["systemctl", "start", SERVICE], timeout=125)
    except BaseException:
        print("Setup did not finish. Private backups were preserved. Run 'python3 anyconnect_chain.py uninstall' "
              "to restore/clean up; if instructed, run recover first.", file=sys.stderr)
        raise
    print("Setup complete. Chaining is OFF; Outline clients have no company access yet. "
          "Run 'sudo anyconnect-chain on'.")


def toggle(cfg, enabled):
    if cfg.get("transition") or not cfg.get("ready"):
        raise Error("Installation is incomplete; recover/uninstall first.")
    run(["systemctl", "is-active", "--quiet", SERVICE])
    require_managed(cfg)
    if not enabled:
        cfg["enabled"] = False
        save(cfg)  # Reboots should now restore direct mode, even if cleanup is interrupted.
        detach(cfg)
        set_dns(cfg, False)
        dns_down()
        stop_tunnel(cfg)
        print("OFF: clients have no company access; everything else still exits through A. This mode persists "
              "across reboots. The AnyConnect session stays valid until the gateway's idle timeout; "
              "'logout' ends it now.")
        return
    was_enabled = cfg["enabled"]
    try:
        ensure_tunnel(cfg)
        ref = test_upstream(cfg)
        dns_up(cfg)
        set_dns(cfg, True)
        attach(cfg)
        test_container(cfg, ref)
        test_amnezia_all(cfg, ref)
        cfg["enabled"] = True
        save(cfg)
    except BaseException:
        if not was_enabled:
            detach(cfg)
            set_dns(cfg, False)
            dns_down()
            stop_tunnel(cfg)
            print("Activation failed; restored direct mode through A.", file=sys.stderr)
        # If already on, leave guards in place; do not fail open after a failed check.
        raise
    print("ON: clients reach company networks through AnyConnect and resolve company names; everything else "
          "exits directly through A. Reconnect existing clients. This mode persists across reboots.")


def login(cfg, args):
    if cfg.get("transition") or not cfg.get("ready"):
        raise Error("Installation is incomplete; recover/uninstall first.")
    previous = load_session(required=False)
    session = read_session(args, cfg["server"], previous, cfg.get("authgroup"))
    # Saved first, so a controller restart in between already uses the new cookie.
    atomic(SESSION, json.dumps(session) + "\n")
    if previous and previous["cookie"] == session["cookie"]:
        run(["systemctl", "stop", TUN_SERVICE], check=False, timeout=40)
    else:
        end_session()  # Logs the replaced session off and frees its seat on the gateway.
    try:
        link = ensure_tunnel(cfg)
        ref = test_upstream(cfg)
        if cfg["enabled"]:
            test_container(cfg, ref)
            test_amnezia_all(cfg, ref)
    finally:
        if not cfg["enabled"]:
            stop_tunnel(cfg)
    mode = ("ON: clients reach company networks." if cfg["enabled"] else
            "Chaining is OFF; run 'anyconnect-chain on'.")
    print(f"Logged in: VPN address {link['address']}. {mode}")


def logout(cfg):
    # Deleted first: the controller must not start openconnect with it again.
    SESSION.unlink(missing_ok=True)
    ended = end_session()
    if not cfg["enabled"]:
        stop_tunnel(cfg)
    print("Logged off at the gateway." if ended else
          "The session was not connected; it was deleted here and expires on the gateway by itself.")
    if cfg["enabled"]:
        print("Chaining is ON: clients have no company access until 'anyconnect-chain login'. "
              "Everything else still works.")


def domain_command(cfg, args):
    """Company domains the gateway did not announce; their names go to company DNS too."""
    name = clean_domain(args.name)
    domains = cfg.setdefault("domains", [])
    if args.action == "add":
        if name in domains:
            raise Error(f"{name} is already a company domain.")
        domains.append(name)
    else:
        if name not in domains:
            gateway = name in ((read_gateway() or {}).get("domains") or [])
            raise Error(f"{name} comes from the gateway and cannot be removed." if gateway else
                        f"{name} was not added.")
        domains.remove(name)
    save(cfg)
    if cfg["enabled"] and cfg.get("ready"):
        dns_up(cfg)
    verb = "now resolve" if args.action == "add" else "no longer resolve"
    print(f"Names under {name} {verb} through company DNS.")


def session_expiry():
    out = run(["journalctl", "-u", TUN_SERVICE, "-o", "cat", "-n", "500", "--no-pager"], check=False).stdout
    found = re.findall(r"Session authentication will expire at (.+)", out)
    return found[-1].strip() if found else None


def status(cfg):
    session = load_session(required=False)
    print(f"Desired mode: {'ON' if cfg['enabled'] else 'OFF'}; setup {'complete' if cfg.get('ready') else 'incomplete'}")
    print(f"Outline: {cfg['container']}; gateway: {(session or {}).get('url') or cfg['server']}")
    if session:
        print("Session: saved " + time.strftime("%Y-%m-%d %H:%M", time.localtime(session["saved"])))
    else:
        print("Session: none. Run 'anyconnect-chain login'.")
    for unit in (SERVICE, TUN_SERVICE, DNS_SERVICE):
        print(f"{unit}: " + run(["systemctl", "is-active", unit], check=False).stdout.strip())
    if session and session_rejected():
        print("The gateway rejected the session (expired or logged off). Run 'anyconnect-chain login'.")
    link = read_link()
    if link:
        since = time.strftime("%Y-%m-%d %H:%M", time.localtime(link["since"]))
        print(f"Tunnel: {TUN} connected since {since}; VPN address {link['address']}; MTU {link['mtu']}")
    else:
        print(f"Tunnel: {TUN} not connected" + ("; company networks are blocked." if cfg["enabled"] else "."))
    gw = read_gateway()
    if gw:
        updated = time.strftime("%Y-%m-%d %H:%M", time.localtime(gw["updated"]))
        scope = "all traffic (no split list)" if gw.get("full") else f"{len(gw['networks'])} company networks"
        print(f"Through AnyConnect: {scope}, as the gateway sent them on {updated}"
              + (f"; {len(gw['excluded'])} excluded" if gw["excluded"] else ""))
        print(f"Company DNS: {', '.join(gw['dns']) or 'none sent'}")
    domains = company_domains(cfg, gw)
    added = set(cfg.get("domains") or [])
    print("Company domains: " + (", ".join(d + (" (added)" if d in added else "") for d in domains) or "none"))
    print(f"Other names: {cfg['dns']}, directly from A")
    expiry = session_expiry()
    if expiry:
        print(f"Gateway: session authentication will expire at {expiry}")
    try:
        item = inspect(cfg["container"])
        print(f"Container running: {item['State']['Running']}; managed settings intact: {expected_managed(item)}")
    except Error as exc:
        print(str(exc))
    for name in amnezia_names(cfg, ready_only=False):
        try:
            item = inspect(name)
            print(f"Amnezia {name}: running {item['State']['Running']}; managed settings intact: {amnezia_managed(item)}")
        except Error as exc:
            print(f"Amnezia {name}: {exc}")
    chains = dict.fromkeys([(tool, table, chain) for tool, table, chain, _ in table_rules(cfg) + amnezia_rules(cfg)] +
                           [("iptables", table, chain) for table, chain in LINK_CHAINS])
    for tool, table, chain in chains:
        result = run([tool, "-t", table, "-vnL", chain], check=False)
        if result.returncode == 0:
            print(result.stdout.rstrip())
    if cfg.get("transition"):
        print("Interrupted container replacement detected. Run recover.")


def recover(cfg):
    transition = cfg.get("transition")
    if not transition:
        raise Error("No interrupted container replacement is recorded.")
    # Do not stop the controller here: setup/replacement doesn't run it during transitions,
    # and it ignores Amnezia containers that are not marked ready.
    old_id = transition["old_id"]
    name = transition.get("name", cfg["container"])
    kind = transition.get("kind")
    try:
        old = inspect(old_id)
    except DockerError as exc:
        if exc.status != 404 or not transition.get("new_id"):
            raise
        item = inspect(transition["new_id"])
        if item["Name"].lstrip("/") != name:
            raise Error("Recovery name mismatch; no containers were changed.")
        # The replacement committed, but the process died before clearing its journal.
        cfg.pop("transition", None)
        settle_amnezia(cfg, name, kind, committed=True)
        save(cfg)
        print("Completed the replacement journal. Run status to check it.")
        return
    new_id = transition.get("new_id")
    if not new_id and old["Name"].lstrip("/") == transition["backup_name"]:
        try:
            candidate = inspect(name)
            if (candidate["Config"].get("Labels") or {}).get(LABEL) != "1":
                raise Error("An unrecognized container occupies the original name. No containers were deleted.")
            new_id = candidate["Id"]
        except DockerError as exc:
            if exc.status != 404:
                raise
    if new_id:
        api("DELETE", cpath(new_id, "?force=true"), allowed=(204, 404))
    if old["Name"].lstrip("/") != name:
        api("POST", cpath(old_id, "/rename?name=" + urllib.parse.quote(name)))
    api("POST", cpath(old_id, "/update"), {"RestartPolicy": transition["restart"]})
    start_container(old_id)
    cfg.pop("transition", None)
    settle_amnezia(cfg, name, kind, committed=False)
    save(cfg)
    if kind:
        print(f"{name} returned to its state before the interrupted change. Run status to check it.")
    else:
        print("Original container recovered. Run uninstall to finish cleanup, then setup again if desired.")


def settle_amnezia(cfg, name, kind, *, committed):
    # The container is managed after a committed add or a rolled-back remove.
    if kind not in ("amnezia-add", "amnezia-remove"):
        return
    if committed == (kind == "amnezia-add"):
        cfg["amnezia"]["containers"][name]["ready"] = True
    else:
        cfg["amnezia"]["containers"].pop(name, None)


def uninstall(cfg):
    if cfg.get("transition"):
        raise Error("Run recover before uninstalling an interrupted replacement.")
    # The cookie is never archived. Deleted before logging off, so the controller can't restart with it.
    SESSION.unlink(missing_ok=True)
    end_session()
    run(["systemctl", "disable", "--now", SERVICE], check=False, timeout=90)
    current = inspect(cfg["container"])
    detach(cfg)
    dns_down()
    stop_tunnel(cfg)
    run(["ipset", "destroy", SET], check=False)
    if (current["Config"].get("Labels") or {}).get(LABEL) == "1":
        replace_container(cfg, current, original_payload(json.loads(BACKUP.read_text())))
        docker_exec(cfg, ["sh", "-c", "cat > /etc/resolv.conf"], input=RESOLV.read_text())
    else:
        print("Container is not managed by this script; its Docker configuration was left intact.")
    for name in amnezia_names(cfg, ready_only=False):
        restore_amnezia(cfg, name)
    if cfg.get("amnezia"):
        try:
            api("DELETE", "/networks/" + AMN_NET, allowed=(204, 404))
        except Error as exc:
            print(f"Docker network {AMN_NET} was left in place: {exc}")
    for name in unit_texts():
        (UNITS / name).unlink(missing_ok=True)
    run(["systemctl", "stop", SLICE], check=False)
    run(["systemctl", "daemon-reload"])
    shutil.rmtree(RUNTIME, ignore_errors=True)
    # Preserve original private backups for audit/recovery, outside the active install path.
    archive = ROOT.with_name("anyconnect-chain-backup-" + time.strftime("%Y%m%d-%H%M%S"))
    os.rename(ROOT, archive)
    BIN.unlink(missing_ok=True)
    print(f"Uninstalled. Original Outline Docker settings restored where managed. Private backups: {archive}")


def parser():
    result = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    result.add_argument("--version", action="version", version=VERSION)
    sub = result.add_subparsers(dest="command", required=True)
    ipv4 = lambda s: str(ipaddress.IPv4Address(s))  # noqa: E731
    install = sub.add_parser("setup", help="install, log in and test; leave chaining OFF")
    install.add_argument("--server", required=True, help="AnyConnect gateway, e.g. https://vpn.example.com/group")
    install.add_argument("--authgroup", help="login group to show in the login command, e.g. Employees")
    install.add_argument("--useragent", default=USERAGENT,
                         help=f"user agent openconnect sends (default: openconnect-sso's, {USERAGENT!r})")
    install.add_argument("--container", default="shadowbox")
    install.add_argument("--probe-address", default="198.18.254.2")
    install.add_argument("--dns", type=ipv4, default="1.1.1.1",
                         help="public resolver for all names outside company domains, reached directly from A")
    install.add_argument("--domain", action="append", default=[],
                         help="another company domain for company DNS (repeatable); the gateway's are included")
    install.add_argument("--install-deps", action="store_true",
                         help="install missing dnsutils/iproute2/iptables/ipset/openconnect/dnsmasq-base packages")
    session = sub.add_parser("login", help="store a new AnyConnect session cookie from a browser login and test it")
    for cmd in (install, session):
        cmd.add_argument("--auth-file", help="read the 'openconnect --authenticate' output from a file "
                                             "instead of a hidden prompt")
    domain = sub.add_parser("domain", help="send another company domain to company DNS, or stop")
    domain_actions = domain.add_subparsers(dest="action", required=True)
    domain_actions.add_parser("add", help="resolve names under this domain through company DNS").add_argument("name")
    domain_actions.add_parser("remove", help="remove a domain added with 'domain add'").add_argument("name")
    for name, help_text in [("logout", "log the session off at the gateway and delete it here"),
                            ("on", "test, enable chaining, and persist ON mode"),
                            ("off", "remove company routing and DNS, and persist OFF mode"),
                            ("test", "test company DNS through AnyConnect and, when ON, from the containers"),
                            ("status", "show mode, session, tunnel, and packet counters"),
                            ("uninstall", "restore original Docker settings and remove this tool"),
                            ("recover", "recover an interrupted container replacement")]:
        sub.add_parser(name, help=help_text)
    amnezia = sub.add_parser("amnezia", help="also chain bridge-networked Amnezia VPN containers on A")
    actions = amnezia.add_subparsers(dest="action", required=True)
    add = actions.add_parser("add", help="recreate a container (e.g. amnezia-awg) on the managed bridge")
    add.add_argument("name")
    add.add_argument("--subnet", default=AMN_SUBNET, help="IPv4 subnet of the managed Docker bridge (first add only)")
    actions.add_parser("remove", help="restore a container's original Docker settings").add_argument("name")
    # Internal entry points are accepted but intentionally absent from public help.
    for name in ("_serve", "_tunnel", "_vpnc"):
        sub.add_parser(name)
    sub.metavar = "{setup,login,logout,on,off,test,status,domain,amnezia,uninstall,recover}"
    return result


def dispatch(args):
    if args.command == "setup":
        return setup(args)
    cfg = load()
    if args.command == "_serve":
        return serve()
    if args.command == "_tunnel":
        return tunnel_exec(cfg)
    if args.command == "_vpnc":
        return vpnc(cfg, os.environ)
    if args.command == "login":
        return login(cfg, args)
    if args.command == "logout":
        return logout(cfg)
    if args.command == "on":
        return toggle(cfg, True)
    if args.command == "off":
        return toggle(cfg, False)
    if args.command == "test":
        return test_command(cfg)
    if args.command == "amnezia":
        return amnezia_add(cfg, args) if args.action == "add" else amnezia_remove(cfg, args)
    if args.command == "domain":
        return domain_command(cfg, args)
    if args.command == "status":
        return status(cfg)
    if args.command == "uninstall":
        return uninstall(cfg)
    if args.command == "recover":
        return recover(cfg)


def main(argv=None):
    args = parser().parse_args(argv)
    if platform.system() != "Linux" or os.geteuid() != 0:
        print("Run this command as root on VM A (Ubuntu Linux).", file=sys.stderr)
        return 1
    try:
        if args.command.startswith("_"):
            # Called by systemd/openconnect while a public command may hold the lock.
            dispatch(args)
        else:
            import fcntl
            with open("/run/anyconnect-chain.lock", "a") as lock:
                os.chmod(lock.name, 0o600)
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise Error("Another anyconnect-chain command is running.") from None
                dispatch(args)
        return 0
    except KeyboardInterrupt:
        print("Interrupted. Run status; recover/uninstall if setup was interrupted.", file=sys.stderr)
        return 130
    except SessionError as exc:
        # Exit 2 also stops systemd restarting the tunnel without a session.
        print("ERROR: " + scrub(exc), file=sys.stderr)
        return 2
    except (Error, OSError, ValueError) as exc:
        print("ERROR: " + scrub(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
