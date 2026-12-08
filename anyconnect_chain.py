#!/usr/bin/env python3
"""Give Amnezia VPN clients a company's network through a Cisco AnyConnect VPN on VM A.

Only traffic from the Amnezia container's Docker network to the networks the gateway routes (its
split-tunnel list) goes through AnyConnect. Everything else, and A itself, is unchanged. Names under
company domains resolve through company DNS. No container is changed.
Python 3.10+, standard library only, plus openconnect, iptables and dnsmasq. Run --help before installation.
openconnect connects with a session cookie from a SAML/SSO login made in a browser on another computer.
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

VERSION = "2.1.0"
ROOT = Path("/etc/anyconnect-chain")
STATE = ROOT / "config.json"
SESSION = ROOT / "session.json"
# What the gateway sent on the last connect: its routes, DNS servers and domains. Kept across
# disconnects, so company destinations stay blocked rather than leaking while the tunnel is down.
GATEWAY = ROOT / "gateway.json"
DNS_CONF = ROOT / "dnsmasq.conf"
RUNTIME = Path("/run/anyconnect-chain")
LINK = RUNTIME / "link.json"
# Read by dnsmasq after it drops privileges, so they live outside the private ROOT.
DNS_SERVERS = RUNTIME / "dns-servers"
DNS_PID = RUNTIME / "dnsmasq.pid"
BIN = Path("/usr/local/sbin/anyconnect-chain")
UNITS = Path("/etc/systemd/system")
SERVICE = "anyconnect-chain.service"
TUN_SERVICE = "anyconnect-chain-tunnel.service"
DNS_SERVICE = "anyconnect-chain-dns.service"
DNSMASQ = "/usr/sbin/dnsmasq"
DNS_PORT = 20853
TUN = "ocac0"
# Numbers differ from outline-chain's (table 20877, priorities 20876-20877, mark 0x4f430001).
TABLE = 20879
MARK = "0x41430001"
LOCAL_RULE = 20878  # marked traffic: A's own specific routes (Docker networks, LAN) win
MARK_RULE = 20879  # marked traffic: company networks through the tunnel
PROBE_RULE = 20880  # dnsmasq's queries to company DNS
TUN_METRIC = 10
# Outlasts the tunnel: while it is down, company networks are unreachable instead of leaking.
BLOCK_METRIC = 32760
AMNEZIA_DNS = "amnezia-dns"  # Amnezia's resolver container, not a VPN server
# openconnect-sso's user agent: connecting with the client that logged in is least surprising.
USERAGENT = "AnyConnect Linux_64 4.7.00136"
CLIENT_CHAINS = (("iptables", "mangle", "AC_MARK"), ("iptables", "nat", "AC_DNS"),
                 ("iptables", "filter", "AC_DNS_IN"), ("ip6tables", "filter", "AC_V6"))
HOOKS = [("iptables", "mangle", "PREROUTING", "AC_MARK"),
         ("iptables", "nat", "PREROUTING", "AC_DNS"),
         ("iptables", "filter", "INPUT", "AC_DNS_IN"),
         ("ip6tables", "filter", "FORWARD", "AC_V6")]
# DNS first, so lookups work by the time company traffic is marked into the tunnel.
ATTACH_ORDER = (2, 1, 3, 0)
# Rewritten by the vpnc script on every connect: they depend on the address and MTU the gateway assigns.
LINK_CHAINS = (("nat", "AC_NAT"), ("mangle", "AC_MSS_OUT"), ("mangle", "AC_MSS_IN"))
LINK_HOOKS = [("iptables", "nat", "POSTROUTING", "AC_NAT"),
              ("iptables", "mangle", "POSTROUTING", "AC_MSS_OUT"),
              ("iptables", "mangle", "PREROUTING", "AC_MSS_IN")]
CHAINS = tuple(chain for _, _, chain in CLIENT_CHAINS) + tuple(chain for _, chain in LINK_CHAINS)
DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*")
INTERFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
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


def legacy(cfg):
    """Version 1 recreated the Outline and Amnezia containers; only its own copy can restore them."""
    return int(str(cfg.get("version", "1")).split(".")[0]) < 2


LEGACY = ("An installation by version 1 is present; it recreated containers. Remove it with its own "
          "installed copy first: sudo /usr/local/sbin/anyconnect-chain uninstall")


def load():
    if not STATE.exists():
        raise Error("Not installed. Run setup first.")
    cfg = json.loads(STATE.read_text())
    if legacy(cfg):
        raise Error(LEGACY)
    return cfg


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
    # A killed run left its link and servers behind; nothing is connected yet.
    LINK.unlink(missing_ok=True)
    dns_follow(cfg, read_gateway(), False)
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
        # No /0 in the table: it would also replace A's own routes. Two halves cover the same addresses.
        found += [str(n) for n in (net.subnets(new_prefix=1) if net.prefixlen == 0 else [net])]
    return found


def gateway_from_env(env):
    """What the gateway pushed: the networks it routes, its DNS servers, and its domains."""
    networks = split_networks(env, "CISCO_SPLIT_INC")
    full = not networks  # No split list: the gateway tunnels everything, like the Cisco client would.
    # 0.0.0.0/32 is Cisco's marker for "local LAN access"; A's own networks keep their routes anyway.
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


def company_routes(gw):
    """(included, excluded) networks. Company DNS servers always go through the tunnel."""
    if not gw:
        return [], []
    excluded = unique(gw["excluded"])
    included = [n for n in unique(gw["networks"] + [address + "/32" for address in gw["dns"]]) if n not in excluded]
    return included, excluded


def route_plan(gw, connected):
    """`ip -batch` lines for the tunnel's table. Networks it has no route for fall through to A's
    normal routing; an excluded network's throw route sends it there too."""
    included, excluded = company_routes(gw)
    lines = [f"route replace unreachable {net} metric {BLOCK_METRIC} table {TABLE}" for net in included]
    lines += [f"route replace throw {net} table {TABLE}" for net in excluded]
    if connected:
        lines += [f"route replace {net} dev {TUN} metric {TUN_METRIC} table {TABLE}" for net in included]
    return lines


def route_key(row):
    dst = row.get("dst", "default")
    net = "0.0.0.0/0" if dst == "default" else str(ipaddress.IPv4Network(dst, strict=False))
    return row.get("type", "unicast"), net, row.get("dev"), row.get("metric")


def sync_routes(gw, connected):
    """Connected: the table becomes exactly the gateway's list (new routes first, then stale ones
    go). Disconnected: only the blocks are added; the gateway's list may be older than the table."""
    lines = route_plan(gw, connected)
    if lines:
        run(["ip", "-4", "-batch", "-"], input="\n".join(lines + [""]))
    if not connected:
        return
    included, excluded = company_routes(gw)
    wanted = {("unreachable", net, None, BLOCK_METRIC) for net in included}
    wanted |= {("throw", net, None, None) for net in excluded}
    wanted |= {("unicast", net, TUN, TUN_METRIC) for net in included}
    rows = json.loads(run(["ip", "-j", "-4", "route", "show", "table", str(TABLE)], check=False).stdout or "[]")
    stale = []
    for row in rows:
        kind, net, dev, metric = route_key(row)
        if (kind, net, dev, metric) in wanted:
            continue
        words = ["route", "del"] + ([net] if kind == "unicast" else [kind, net])
        words += (["dev", dev] if dev else []) + (["metric", str(metric)] if metric is not None else [])
        stale.append(" ".join(words + ["table", str(TABLE)]))
    if stale:
        run(["ip", "-4", "-batch", "-"], input="\n".join(stale + [""]), check=False)


def company_domains(cfg, gw):
    return unique(((gw or {}).get("domains") or []) + (cfg.get("domains") or []))


def dns_servers_text(cfg, gw, connected):
    """dnsmasq's upstream servers. Company DNS is asked from the probe address, which routes only
    through the tunnel (see tun_up). Company domains always go there; without known servers they
    are answered locally, never publicly. Other names go to cfg['dns'], or, in 'dns all' mode and
    while connected, to company DNS as with the Cisco client."""
    via = [f"{address}@{cfg['probe']}" for address in (gw or {}).get("dns") or []]
    lines = []
    domains = company_domains(cfg, gw)
    if domains:
        path = "/" + "/".join(domains) + "/"
        lines += [f"server={path}{server}" for server in via] or [f"server={path}"]
    # While the tunnel is down or reconnecting, the public resolver keeps browsing working.
    lines += [f"server={server}" for server in via] if cfg.get("dns_all") and connected and via else \
        [f"server={cfg['dns']}"]
    return "".join(line + "\n" for line in lines)


def runtime_dir():
    RUNTIME.mkdir(parents=True, exist_ok=True)
    RUNTIME.chmod(0o755)  # The services' umask would leave it private.


def write_dns_servers(cfg, gw, connected):
    """True when the servers file changed."""
    text = dns_servers_text(cfg, gw, connected)
    try:
        if DNS_SERVERS.read_text() == text:
            return False
    except OSError:
        pass
    runtime_dir()
    atomic(DNS_SERVERS, text, 0o644)
    return True


def dns_follow(cfg, gw, connected):
    """Point dnsmasq at the servers for the tunnel's state. SIGHUP re-reads the file and empties
    the cache; it is sent only while dnsmasq runs (ON) and only when the servers changed."""
    if write_dns_servers(cfg, gw, connected):
        run(["systemctl", "try-reload-or-restart", DNS_SERVICE], check=False, timeout=30)


def dns_conf(cfg):
    listen = unique(["127.0.0.1"] + [bridge["gateway"] for bridge in cfg.get("bridges") or []])
    lines = ["# Written by anyconnect-chain.", f"port={DNS_PORT}"] + [f"listen-address={a}" for a in listen]
    # bind-dynamic: a Docker bridge address may appear after dnsmasq starts.
    lines += ["bind-dynamic", "no-resolv", "no-hosts", f"pid-file={DNS_PID}", "user=nobody", "group=nogroup",
              "cache-size=1000", f"servers-file={DNS_SERVERS}"]
    return "\n".join(lines + [""])


def dns_up(cfg):
    """Start (or refresh) dnsmasq for clients: company domains to company DNS, the rest as dns_servers_text says."""
    conf = dns_conf(cfg)
    changed = not DNS_CONF.exists() or DNS_CONF.read_text() != conf
    if changed:
        atomic(DNS_CONF, conf)
    write_dns_servers(cfg, read_gateway(), read_link() is not None)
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
        # The gateway only routes the address it assigned: Amnezia's clients and dnsmasq's probe
        # address both leave with it.
        ("nat", "AC_NAT", ["-o", TUN, "-j", "SNAT", "--to-source", link["address"]]),
        ("mangle", "AC_MSS_OUT", ["-o", TUN] + syn + ["-j", "TCPMSS", "--clamp-mss-to-pmtu"]),
        # Lower the MSS the far end announces to fit the tunnel. Never raise it.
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
    # Replies from company networks arrive here, though A's main table has no route back this way.
    run(["sysctl", "-q", "-w", f"net.ipv4.conf.{TUN}.rp_filter=2"])
    run(["sysctl", "-q", "-w", f"net.ipv6.conf.{TUN}.disable_ipv6=1"], check=False)
    run(["ip", "link", "set", "dev", TUN, "mtu", str(mtu), "up"])
    run(["ip", "-4", "address", "flush", "dev", TUN])
    run(["ip", "address", "add", address + "/32", "dev", TUN])
    # The gateway's split list can change between sessions; it is kept for the next disconnect,
    # so its networks stay blocked rather than leaking while the tunnel is down.
    gw = gateway_from_env(env)
    atomic(GATEWAY, json.dumps(gw, indent=2) + "\n")
    link = {"address": address, "mtu": mtu, "gateway": env.get("VPNGATEWAY"), "since": int(time.time())}
    link_chains(link)  # NAT before the routes, so nothing leaves with an address the gateway drops.
    sync_routes(gw, connected=True)
    atomic(LINK, json.dumps(link) + "\n", 0o644)
    # The gateway may have sent other DNS servers or domains this time.
    dns_follow(cfg, gw, True)
    print(f"Connected: VPN address {address}, MTU {mtu}; {len(gw['networks'])} company networks, "
          f"{len(gw['dns'])} DNS servers.", flush=True)


def link_down(cfg):
    LINK.unlink(missing_ok=True)
    link_chains(None)
    # The tunnel's routes go with its device; the unreachable ones stay.
    dns_follow(cfg, read_gateway(), False)


def vpnc(cfg, env):
    """openconnect's --script. Only the tunnel and its own routing table are configured; the
    host's routes and DNS stay as they are."""
    reason = env.get("reason", "")
    if env.get("TUNDEV", TUN) != TUN:
        raise Error(f"openconnect used {env.get('TUNDEV')}, not {TUN}.")
    if reason == "connect":
        link_up(cfg, env)
    elif reason == "attempt-reconnect":
        # Lookups must not wait on a stalled tunnel.
        dns_follow(cfg, read_gateway(), False)
    elif reason == "reconnect":
        current = read_link()
        address = env.get("INTERNAL_IP4_ADDRESS")
        if address and (not current or current["address"] != address):
            link_up(cfg, env)
        elif current:
            dns_follow(cfg, read_gateway(), True)
    elif reason == "disconnect":
        link_down(cfg)
    # pre-init needs nothing: the host's own routes are never changed.


# --- Tunnel service ------------------------------------------------------------------------------

def tunnel_state():
    return run(["systemctl", "is-active", TUN_SERVICE], check=False).stdout.strip()


def session_rejected():
    """openconnect exits 2 when the gateway rejects the cookie; systemd does not restart it."""
    out = run(["systemctl", "show", "-p", "ActiveState", "-p", "ExecMainStatus", TUN_SERVICE], check=False).stdout
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return props.get("ActiveState") == "failed" and props.get("ExecMainStatus") == "2"


def rule_selector(cfg, kind):
    mark = ["fwmark", MARK + "/0xffffffff"]
    if kind == "local":
        return ["priority", str(LOCAL_RULE)] + mark + ["lookup", "main", "suppress_prefixlength", "0"]
    if kind == "mark":
        return ["priority", str(MARK_RULE)] + mark + ["lookup", str(TABLE)]
    return ["priority", str(PROBE_RULE), "from", cfg["probe"] + "/32", "lookup", str(TABLE)]


RULE_PRIORITY = {"local": LOCAL_RULE, "mark": MARK_RULE, "probe": PROBE_RULE}


def ensure_ip_rule(cfg, kind):
    rules = json.loads(run(["ip", "-j", "-4", "rule", "show"]).stdout)
    # Priorities are reserved by preflight; never delete/re-add a live routing rule.
    if not any(r.get("priority") == RULE_PRIORITY[kind] for r in rules):
        run(["ip", "-4", "rule", "add"] + rule_selector(cfg, kind))


def remove_ip_rule(cfg, kind):
    for _ in range(10):
        if run(["ip", "-4", "rule", "del"] + rule_selector(cfg, kind), check=False).returncode:
            break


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


def tun_up(cfg):
    """The tunnel's routing, before openconnect creates the device; the vpnc script adds its routes."""
    runtime_dir()
    # From the last session's list, so company networks are blocked until the tunnel is back.
    sync_routes(read_gateway(), connected=False)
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


def stop_tunnel(cfg):
    """Only while OFF: the tunnel and everything routed through it go away."""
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


# --- Docker (read only) --------------------------------------------------------------------------

class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/docker.sock")


def api(path, *, timeout=20):
    conn = UnixHTTP("localhost", timeout=timeout)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        payload = response.read()
        if response.status != 200:
            # Docker payloads may contain container environment secrets; don't print them.
            raise DockerError(f"Docker API {path.split('?')[0]} returned HTTP {response.status}.", response.status)
        return json.loads(payload)
    except (OSError, http.client.HTTPException):
        raise Error("Cannot communicate with the local Docker daemon.") from None
    finally:
        conn.close()


def inspect(name):
    return api("/containers/" + urllib.parse.quote(name, safe="") + "/json")


def amnezia_dns(cfg):
    """Amnezia's own resolver on the VPN container's network: clients use it when the Amnezia app's
    AmneziaDNS setting is on. Their lookups reach it across the bridge, which iptables sees only
    with bridge netfiltering, so whether they are redirected depends on the host."""
    try:
        item = inspect(AMNEZIA_DNS)
    except DockerError:
        return None
    if not item["State"]["Running"]:
        return None
    shared = {bridge["network"] for bridge in cfg["bridges"]}
    for name, net in (item["NetworkSettings"].get("Networks") or {}).items():
        if name in shared and net.get("IPAddress"):
            return net["IPAddress"]
    return None


def amnezia_candidates():
    rows = api("/containers/json")
    names = sorted(row["Names"][0].lstrip("/") for row in rows if row.get("Names"))
    return [name for name in names if name.startswith("amnezia-") and name != AMNEZIA_DNS]


def find_container():
    found = amnezia_candidates()
    if len(found) != 1:
        raise Error("Name the Amnezia VPN container with --container. Running Amnezia containers: "
                    + (", ".join(found) or "none") + ".")
    return found[0]


def container_bridges(item):
    """The container's IPv4 Docker bridges: their host interface, subnet and gateway address."""
    found = []
    for name in item["NetworkSettings"].get("Networks") or {}:
        net = api("/networks/" + urllib.parse.quote(name, safe=""))
        if net.get("Driver") != "bridge":
            continue
        options = net.get("Options") or {}
        interface = options.get("com.docker.network.bridge.name") or (
            "docker0" if net.get("Name") == "bridge" else "br-" + net["Id"][:12])
        if not INTERFACE.fullmatch(interface):
            raise Error(f"Unexpected bridge interface name for Docker network {name}.")
        for row in (net.get("IPAM") or {}).get("Config") or []:
            subnet = row.get("Subnet", "")
            if not subnet or ":" in subnet:
                continue
            network = ipaddress.IPv4Network(subnet)
            gateway = str(ipaddress.IPv4Address(row.get("Gateway") or network[1]))
            found.append({"network": net.get("Name", name), "interface": interface,
                          "subnet": str(network), "gateway": gateway})
    if not found:
        raise Error(f"{item['Name'].lstrip('/')} is on no IPv4 Docker bridge network; only bridge-networked "
                    "Amnezia containers are supported.")
    return found


# --- Client routing ------------------------------------------------------------------------------

def client_rules(cfg):
    """Rules for traffic arriving from the Amnezia container's bridges."""
    rules = []
    for interface in unique(bridge["interface"] for bridge in cfg["bridges"]):
        source = ["-i", interface]
        # Connections Amnezia's clients open. Replies to their inbound VPN packets are the REPLY
        # direction and keep A's normal route, even when a client's address is a company network.
        rules.append(("iptables", "mangle", "AC_MARK",
                      source + ["-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "MARK", "--set-mark", MARK]))
        for proto in ("udp", "tcp"):
            dns = source + ["-p", proto, "--dport", "53"]
            # Clients ask public resolvers; dnsmasq sends company domains to company DNS instead.
            rules.append(("iptables", "nat", "AC_DNS", dns + ["-j", "REDIRECT", "--to-ports", str(DNS_PORT)]))
            # Hosts with a default-deny INPUT policy would drop the redirected lookups.
            rules.append(("iptables", "filter", "AC_DNS_IN",
                          source + ["-p", proto, "--dport", str(DNS_PORT), "-j", "ACCEPT"]))
            # Company names would not resolve over IPv6 DNS; clients retry over IPv4.
            reject = ["--reject-with", "tcp-reset"] if proto == "tcp" else []
            rules.append(("ip6tables", "filter", "AC_V6", dns + ["-j", "REJECT"] + reject))
    return rules


def write_chains(cfg):
    # One restore input per tool replaces the chains' contents, so a refresh never opens a gap.
    rules = client_rules(cfg)
    for tool, tables in (("iptables", ("mangle", "nat", "filter")), ("ip6tables", ("filter",))):
        lines = []
        for table in tables:
            lines.append("*" + table)
            lines += [f":{chain} - [0:0]" for t, tb, chain in CLIENT_CHAINS if (t, tb) == (tool, table)]
            lines += [" ".join(["-A", chain] + rule) for t, tb, chain, rule in rules if (t, tb) == (tool, table)]
            lines.append("COMMIT")
        run([tool + "-restore", "-w", "5", "--noflush"], input="\n".join(lines + [""]))


def attach(cfg):
    """Route marked client traffic: A's own networks first, then company networks into the tunnel."""
    ensure_ip_rule(cfg, "local")
    ensure_ip_rule(cfg, "mark")
    write_chains(cfg)
    for index in ATTACH_ORDER:
        tool, table, hook, chain = HOOKS[index]
        ensure_rule(tool, table, hook, ["-j", chain], insert=True)


def detach(cfg):
    for tool, table, hook, chain in HOOKS:
        unhook(tool, table, hook, chain)
    remove_ip_rule(cfg, "mark")
    remove_ip_rule(cfg, "local")


def refresh_bridges(cfg):
    """The container's current bridges; the Amnezia app may have recreated it on another network."""
    cfg["bridges"] = container_bridges(inspect(cfg["container"]))
    return cfg["bridges"]


# --- Tests ---------------------------------------------------------------------------------------

# The gateway filters internet traffic, so nothing public can show the tunnel works. Company DNS
# can: it is reachable only through the tunnel. An answer is a view: [status, [responsible mailbox, ...]].
PUBLIC_NAME = "example.com"


def dig(server, name, rtype, *extra):
    return ["dig", "-4", *extra, "@" + server, name, rtype, "+notcp", "+ignore", "+noauthority",
            "+noadditional", "+time=4", "+tries=1"]


def soa_view(answer):
    """The SOA view of a dig reply, or None when no server answered. The primary server's name is
    left out: each Active Directory domain controller names itself there, and a company DNS address
    can reach a different one per query. They share the zone's mailbox, which public DNS doesn't."""
    status = re.search(r"status: ([A-Z]+)", answer)
    if not status:
        return None
    # Line by line: dig's question line (";name. IN SOA") must not run into the next line.
    records = (re.search(r"\sIN\s+SOA\s+(\S+)\s+(\S+)", line) for line in answer.splitlines()
               if not line.startswith(";"))
    return [status.group(1), sorted({m.group(2).lower().rstrip(".") for m in records if m})]


def resolved(answer):
    """True when a dig A query got addresses; otherwise what went wrong."""
    status = re.search(r"status: ([A-Z]+)", answer)
    if status and status.group(1) == "NOERROR" and re.search(r"ANSWER: [1-9]", answer):
        return True
    return status.group(1) if status else "no reply"


def ask(args):
    return run(args, check=False, timeout=12).stdout


def test_upstream(cfg):
    """Ask company DNS through the tunnel. Returns what later checks compare against."""
    gw = read_gateway()
    if not gw:
        raise Error("The gateway's networks are unknown. Reconnect: 'anyconnect-chain login'.")
    domain = (company_domains(cfg, gw) or ["."])[0]
    ref = {"server": None, "domain": domain, "view": None, "compare": False}
    scope = "all traffic (no split list)" if gw.get("full") else f"{len(gw['networks'])} company networks"
    for server in gw["dns"]:
        view = soa_view(ask(dig(server, domain, "SOA", "-b", cfg["probe"])))
        if view:
            # Without a company domain there is no name to compare clients' answers on.
            ref.update(server=server, view=view, compare=domain != ".")
            break
    if ref["server"]:
        print(f"PASS: AnyConnect carries {scope}; company DNS {ref['server']} answered {ref['view'][0]} "
              f"for {domain} through the tunnel.", flush=True)
        return ref
    if gw["dns"]:
        raise Error(f"Company DNS ({', '.join(gw['dns'])}) did not answer through the tunnel. "
                    f"See: journalctl -u {TUN_SERVICE} -n 50")
    print(f"PASS: AnyConnect carries {scope}. The gateway sent no DNS servers, so traffic through "
          "the tunnel could not be tested.", flush=True)
    return ref


def check_views(who, cfg, ref, direct, public, other):
    """direct: company DNS asked by address; public: a company name asked of the public resolver,
    which dnsmasq answers; other: a public name through the same path."""
    if ref["server"] and direct is None:
        raise Error(f"{who} cannot reach company DNS {ref['server']} through AnyConnect.")
    if ref["compare"]:
        if public not in (ref["view"], direct):
            raise Error(f"{who}: {ref['domain']} asked of {cfg['dns']} did not get company DNS's answer "
                        f"({public}, expected {ref['view']}). See: journalctl -u {DNS_SERVICE}")
    if other is not True:
        raise Error(f"{who} cannot resolve public names through {cfg['dns']} ({other}).")
    reach = "reaches company DNS through AnyConnect; " if ref["server"] else ""
    split = "company names get company answers; " if ref["compare"] else ""
    print(f"PASS: {who} {reach}{split}public names resolve.", flush=True)


def test_resolver(cfg, ref):
    """dnsmasq on A, as clients reach it after redirection."""
    local = ("-p", str(DNS_PORT))
    view = soa_view(ask(dig("127.0.0.1", ref["domain"], "SOA", *local))) if ref["compare"] else None
    check_views("Local DNS", cfg, ref, ref["view"], view, resolved(ask(dig("127.0.0.1", PUBLIC_NAME, "A", *local))))


def test_amnezia(cfg, ref):
    """Host dig inside the container's network namespace takes the same forwarded path as its clients."""
    item = inspect(cfg["container"])
    if not item["State"]["Running"]:
        raise Error(f"{cfg['container']} is not running. Start it (e.g. from the Amnezia app), then retry.")
    ns = ["nsenter", "-t", str(item["State"]["Pid"]), "-n"]
    direct = soa_view(ask(ns + dig(ref["server"], ref["domain"], "SOA"))) if ref["server"] else None
    public = soa_view(ask(ns + dig(cfg["dns"], ref["domain"], "SOA"))) if ref["compare"] else None
    check_views(cfg["container"], cfg, ref, direct, public, resolved(ask(ns + dig(cfg["dns"], PUBLIC_NAME, "A"))))
    resolver = amnezia_dns(cfg) if ref["compare"] else None
    if resolver:
        # A warning, not a failure: clients with other DNS settings work either way.
        view = soa_view(ask(ns + dig(resolver, ref["domain"], "SOA")))
        if view in (ref["view"], direct):
            print(f"PASS: Lookups sent to AmneziaDNS ({resolver}) are redirected; company names get company "
                  "answers.", flush=True)
        else:
            print(f"WARNING: Clients that use AmneziaDNS ({resolver}) will not resolve company names: their "
                  "lookups bypass this tool. Turn off 'Use AmneziaDNS' in the Amnezia app and reconnect, or "
                  "share configs again with it off.", flush=True)


def test_command(cfg):
    temporary = not cfg["enabled"]
    try:
        ensure_tunnel(cfg)
        ref = test_upstream(cfg)
        if cfg["enabled"]:
            test_resolver(cfg, ref)
            test_amnezia(cfg, ref)
        else:
            print("Chaining is OFF. Only the AnyConnect tunnel was tested.")
        print("Also verify a real Amnezia client; this test does not perform its VPN handshake.")
    finally:
        if temporary:
            stop_tunnel(cfg)


# --- Installation and modes ----------------------------------------------------------------------

def unit_texts():
    return {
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
Description=AnyConnect chain: restore ON mode at boot
Wants=network-online.target
After=network-online.target docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={BIN} _apply
Restart=on-failure
RestartSec=10
[Install]
WantedBy=multi-user.target
''',
    }


def apply_on(cfg):
    """Boot: blocks and routing first, then the tunnel connects in the background."""
    if not cfg["enabled"]:
        return
    saved = cfg.get("bridges")
    try:
        if refresh_bridges(cfg) != saved:
            save(cfg)
    except Error as exc:
        print(f"Using the saved Docker bridges: {scrub(exc)}", file=sys.stderr, flush=True)
    if not start_tunnel(cfg):
        print("WARNING: no AnyConnect session; clients have no company access until 'anyconnect-chain login'.",
              file=sys.stderr, flush=True)
    dns_up(cfg)
    attach(cfg)


def toggle(cfg, enabled):
    if not enabled:
        cfg["enabled"] = False
        save(cfg)  # Reboots should now keep OFF mode, even if cleanup is interrupted.
        run(["systemctl", "disable", SERVICE], check=False)
        detach(cfg)
        dns_down()
        stop_tunnel(cfg)
        print("OFF: Amnezia clients have no company access; everything else is unchanged. This mode persists "
              "across reboots. The AnyConnect session stays valid until the gateway's idle timeout; "
              "'logout' ends it now.")
        return
    was_enabled = cfg["enabled"]
    try:
        refresh_bridges(cfg)
        ensure_tunnel(cfg)
        ref = test_upstream(cfg)
        dns_up(cfg)
        attach(cfg)
        test_resolver(cfg, ref)
        test_amnezia(cfg, ref)
        cfg["enabled"] = True
        save(cfg)
        run(["systemctl", "enable", SERVICE])
    except BaseException:
        if not was_enabled:
            detach(cfg)
            dns_down()
            stop_tunnel(cfg)
            print("Activation failed; chaining stays OFF.", file=sys.stderr)
        # If already on, leave the blocks in place; do not fail open after a failed check.
        raise
    print("ON: Amnezia clients reach company networks through AnyConnect and resolve company names; "
          "everything else is unchanged. Reconnect existing clients. This mode persists across reboots.")


def login(cfg, args):
    previous = load_session(required=False)
    session = read_session(args, cfg["server"], previous, cfg.get("authgroup"))
    # Saved first, so a tunnel restart in between already uses the new cookie.
    atomic(SESSION, json.dumps(session) + "\n")
    if previous and previous["cookie"] == session["cookie"]:
        run(["systemctl", "stop", TUN_SERVICE], check=False, timeout=40)
    else:
        end_session()  # Logs the replaced session off and frees its seat on the gateway.
    try:
        link = ensure_tunnel(cfg)
        ref = test_upstream(cfg)
        if cfg["enabled"]:
            test_resolver(cfg, ref)
            test_amnezia(cfg, ref)
    finally:
        if not cfg["enabled"]:
            stop_tunnel(cfg)
    mode = ("ON: clients reach company networks." if cfg["enabled"] else
            "Chaining is OFF; run 'anyconnect-chain on'.")
    print(f"Logged in: VPN address {link['address']}. {mode}")


def logout(cfg):
    # Deleted first: the tunnel must not start with it again.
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
    if cfg["enabled"]:
        dns_up(cfg)
    verb = "now resolve" if args.action == "add" else "no longer resolve"
    print(f"Names under {name} {verb} through company DNS.")


def dns_command(cfg, args):
    """Where names outside company domains go: the public resolver, or company DNS as with the Cisco client."""
    cfg["dns_all"] = args.mode == "all"
    save(cfg)
    if cfg["enabled"]:
        dns_up(cfg)
    if cfg["dns_all"]:
        print("While the tunnel is up, all names resolve through company DNS, as with the Cisco client, so the "
              f"company sees every lookup. While it is down or reconnecting, other names use {cfg['dns']}.")
    else:
        print(f"Only company domains resolve through company DNS; other names use {cfg['dns']} directly from A.")


def session_expiry():
    out = run(["journalctl", "-u", TUN_SERVICE, "-o", "cat", "-n", "500", "--no-pager"], check=False).stdout
    found = re.findall(r"Session authentication will expire at (.+)", out)
    return found[-1].strip() if found else None


def status(cfg):
    session = load_session(required=False)
    print(f"Mode: {'ON' if cfg['enabled'] else 'OFF'}")
    print(f"Gateway: {(session or {}).get('url') or cfg['server']}")
    if session:
        print("Session: saved " + time.strftime("%Y-%m-%d %H:%M", time.localtime(session["saved"])))
    else:
        print("Session: none. Run 'anyconnect-chain login'.")
    for unit in (TUN_SERVICE, DNS_SERVICE):
        print(f"{unit}: " + run(["systemctl", "is-active", unit], check=False).stdout.strip())
    print(f"{SERVICE} (restores ON at boot): " + run(["systemctl", "is-enabled", SERVICE], check=False).stdout.strip())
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
    print("Other names: " + (f"company DNS while connected, otherwise {cfg['dns']}" if cfg.get("dns_all") else
                             f"{cfg['dns']}, directly from A"))
    expiry = session_expiry()
    if expiry:
        print(f"Gateway: session authentication will expire at {expiry}")
    saved = cfg.get("bridges") or []
    print(f"Amnezia container: {cfg['container']}; bridges "
          + (", ".join(f"{b['interface']} ({b['subnet']})" for b in saved) or "not set yet (run 'on')"))
    try:
        item = inspect(cfg["container"])
        current = container_bridges(item)
        print(f"Container running: {item['State']['Running']}")
        if saved and current != saved:
            print("The container's Docker networks changed. Run 'anyconnect-chain on' to follow them.")
    except Error as exc:
        print(f"Container: {scrub(exc)}")
    for tool, table, chain in list(CLIENT_CHAINS) + [("iptables", table, chain) for table, chain in LINK_CHAINS]:
        result = run([tool, "-t", table, "-vnL", chain], check=False)
        if result.returncode == 0:
            print(result.stdout.rstrip())


def uninstall(cfg):
    # The cookie is deleted before logging off, so nothing can restart the tunnel with it.
    SESSION.unlink(missing_ok=True)
    end_session()
    run(["systemctl", "disable", SERVICE], check=False)
    detach(cfg)
    dns_down()
    stop_tunnel(cfg)
    for name in unit_texts():
        (UNITS / name).unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"])
    shutil.rmtree(RUNTIME, ignore_errors=True)
    shutil.rmtree(ROOT, ignore_errors=True)
    BIN.unlink(missing_ok=True)
    print("Uninstalled. No container was ever changed, so there is nothing to restore.")


def preflight(args):
    if platform.system() != "Linux" or not Path("/run/systemd/system").is_dir():
        raise Error("A Linux host running systemd is required.")
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    if release.get("ID", "").strip('"') != "ubuntu":
        raise Error("This version targets Ubuntu 22.04 or newer.")
    if int(release["VERSION_ID"].strip('"').split(".")[0]) < 22:
        raise Error("Ubuntu 22.04 or newer is required.")
    if not Path("/dev/net/tun").exists():
        raise Error("/dev/net/tun is unavailable.")
    if BIN.exists() or (ROOT.exists() and any(ROOT.iterdir())):
        raise Error("Installation files already exist without active state; inspect/remove the earlier installation first.")
    # dnsmasq-base is the binary without Ubuntu's system-wide DNS service.
    packages = {"dig": "dnsutils", "ip": "iproute2", "iptables": "iptables", "ip6tables": "iptables",
                "nsenter": "util-linux", "openconnect": "openconnect", DNSMASQ: "dnsmasq-base"}
    missing = sorted({package for binary, package in packages.items() if not shutil.which(binary)})
    if missing:
        if not args.install_deps:
            raise Error("Missing packages: " + ", ".join(missing) + ". Re-run setup with --install-deps.")
        run(["apt-get", "update"], timeout=300)
        run(["apt-get", "install", "-y"] + missing, timeout=300)
    if any(f":{DNS_PORT} " in line for line in run(["ss", "-Hlnu"], check=False).stdout.splitlines()):
        raise Error(f"UDP port {DNS_PORT} is in use; the tool's DNS forwarder needs it.")
    container = args.container or find_container()
    try:
        item = inspect(container)
    except DockerError as exc:
        if exc.status != 404:
            raise
        raise Error(f"No container named {container}. Running Amnezia containers: "
                    + (", ".join(amnezia_candidates()) or "none") + ".") from None
    if not item["State"]["Running"]:
        raise Error(f"{container} is not running; start it first.")
    if item["HostConfig"].get("NetworkMode") == "host":
        raise Error(f"{container} uses host networking; only bridge-networked Amnezia containers are supported.")
    bridges = container_bridges(item)
    rules = json.loads(run(["ip", "-j", "-4", "rule", "show"]).stdout)
    if any(r.get("priority") in RULE_PRIORITY.values() or str(r.get("table")) == str(TABLE) for r in rules):
        raise Error(f"Routing table {TABLE} or priorities {LOCAL_RULE}-{PROBE_RULE} are already in use.")
    if any(int(str(r.get("fwmark", "0")), 0) == int(MARK, 16) for r in rules):
        raise Error("The reserved firewall mark is already in use.")
    if run(["ip", "-4", "route", "show", "table", str(TABLE)], check=False).stdout.strip():
        raise Error(f"Routing table {TABLE} is already in use.")
    if run(["ip", "link", "show", TUN], check=False).returncode == 0:
        raise Error(f"Interface {TUN} already exists.")
    existing = run(["iptables-save"]).stdout + run(["ip6tables-save"]).stdout
    if any(re.search(rf"^:{chain} ", existing, re.M) for chain in CHAINS):
        raise Error("AnyConnect chain rules already exist. Clean up the previous setup first.")
    if any((UNITS / name).exists() for name in unit_texts()):
        raise Error("AnyConnect chain units already exist without state. Inspect the previous installation.")
    probe = ipaddress.IPv4Address(args.probe_address)
    if probe not in ipaddress.IPv4Network("198.18.0.0/15"):
        raise Error("The probe address must be within reserved benchmark range 198.18.0.0/15.")
    for route in json.loads(run(["ip", "-j", "-4", "route", "show", "table", "all"]).stdout):
        dest = route.get("dst", "default")
        if dest != "default" and probe in ipaddress.ip_network(dest, strict=False):
            raise Error("The probe address overlaps an existing route; choose --probe-address.")
    return container, bridges, str(probe)


def setup(args):
    if STATE.exists():
        raise Error(LEGACY if legacy(json.loads(STATE.read_text())) else
                    "Already installed. Use status, login, on, off, or uninstall.")
    server = parse_server(args.server)
    domains = unique(clean_domain(name) for name in args.domain)
    container, bridges, probe = preflight(args)
    cfg = {"version": VERSION, "container": container, "bridges": bridges, "server": server,
           "authgroup": args.authgroup, "useragent": args.useragent, "probe": probe, "dns": args.dns,
           "domains": domains, "dns_all": False, "enabled": False}
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    ROOT.chmod(0o700)
    save(cfg)
    try:
        atomic(BIN, Path(__file__).read_text(), 0o755)
        for name, text in unit_texts().items():
            atomic(UNITS / name, text, 0o644)
        run(["systemctl", "daemon-reload"])
    except BaseException:
        print("Setup did not finish. Run 'python3 anyconnect_chain.py uninstall' to clean up.", file=sys.stderr)
        raise
    nets = ", ".join(f"{b['network']} ({b['subnet']})" for b in bridges)
    print(f"Setup complete for {container} on {nets}. Chaining is OFF; nothing on A has changed yet.\n"
          "Next: 'sudo anyconnect-chain login' (it shows the command to run on your computer), "
          "then 'sudo anyconnect-chain on'.")


def parser():
    result = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    result.add_argument("--version", action="version", version=VERSION)
    sub = result.add_subparsers(dest="command", required=True)
    ipv4 = lambda s: str(ipaddress.IPv4Address(s))  # noqa: E731
    install = sub.add_parser("setup", help="install and leave chaining OFF; log in afterwards with login")
    install.add_argument("--server", required=True, help="AnyConnect gateway, e.g. https://vpn.example.com/group")
    install.add_argument("--authgroup", help="login group to show in the login command, e.g. Employees")
    install.add_argument("--useragent", default=USERAGENT,
                         help=f"user agent openconnect sends (default: openconnect-sso's, {USERAGENT!r})")
    install.add_argument("--container", help="the Amnezia VPN container (default: the only running amnezia-* container)")
    install.add_argument("--probe-address", default="198.18.254.2")
    install.add_argument("--dns", type=ipv4, default="1.1.1.1",
                         help="public resolver for all names outside company domains, reached directly from A")
    install.add_argument("--domain", action="append", default=[],
                         help="another company domain for company DNS (repeatable); the gateway's are included")
    install.add_argument("--install-deps", action="store_true",
                         help="install missing dnsutils/iproute2/iptables/util-linux/openconnect/dnsmasq-base packages")
    session = sub.add_parser("login", help="store a new AnyConnect session cookie from a browser login and test it")
    session.add_argument("--auth-file", help="read the 'openconnect --authenticate' output from a file "
                                             "instead of a hidden prompt")
    domain = sub.add_parser("domain", help="send another company domain to company DNS, or stop")
    domain_actions = domain.add_subparsers(dest="action", required=True)
    domain_actions.add_parser("add", help="resolve names under this domain through company DNS").add_argument("name")
    domain_actions.add_parser("remove", help="remove a domain added with 'domain add'").add_argument("name")
    resolver = sub.add_parser("dns", help="resolve all names through company DNS while connected, or only "
                                          "company domains")
    resolver.add_argument("mode", choices=("all", "company"))
    for name, help_text in [("logout", "log the session off at the gateway and delete it here"),
                            ("on", "test, enable chaining, and persist ON mode"),
                            ("off", "remove company routing and DNS, and persist OFF mode"),
                            ("test", "test company DNS through AnyConnect and, when ON, from the container"),
                            ("status", "show mode, session, tunnel, and packet counters"),
                            ("uninstall", "remove this tool's rules, services and files")]:
        sub.add_parser(name, help=help_text)
    # Internal entry points are accepted but intentionally absent from public help.
    for name in ("_apply", "_tunnel", "_vpnc"):
        sub.add_parser(name)
    sub.metavar = "{setup,login,logout,on,off,test,status,domain,uninstall}"
    return result


def dispatch(args):
    if args.command == "setup":
        return setup(args)
    cfg = load()
    handlers = {
        "_apply": lambda: apply_on(cfg),
        "_tunnel": lambda: tunnel_exec(cfg),
        "_vpnc": lambda: vpnc(cfg, os.environ),
        "login": lambda: login(cfg, args),
        "logout": lambda: logout(cfg),
        "on": lambda: toggle(cfg, True),
        "off": lambda: toggle(cfg, False),
        "test": lambda: test_command(cfg),
        "domain": lambda: domain_command(cfg, args),
        "dns": lambda: dns_command(cfg, args),
        "status": lambda: status(cfg),
        "uninstall": lambda: uninstall(cfg),
    }
    return handlers[args.command]()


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
        print("Interrupted. Run status; run uninstall if setup was interrupted.", file=sys.stderr)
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
