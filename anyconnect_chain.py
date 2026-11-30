#!/usr/bin/env python3
"""Chain Outline (and Amnezia) clients through a Cisco AnyConnect VPN on a local Ubuntu Docker host.

Python 3.10+, standard library only, plus the openconnect client. Run --help before installation.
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

VERSION = "1.0.0"
ROOT = Path("/etc/anyconnect-chain")
STATE = ROOT / "config.json"
SESSION = ROOT / "session.json"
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
LABEL = "io.anyconnect-chain.managed"
TUN = "ocac0"
# Numbers differ from outline-chain's (table 20877, priorities 20876-20877, mark 0x4f430001).
TABLE = 20879
MARK = "0x41430001"
MARK_RULE = 20878
PROBE_RULE = 20879
AMN_CHAINS = ("AC_AMN_ROUTE", "AC_AMN_POST")
# Rewritten by the vpnc script on every connect: they depend on the address and MTU the gateway assigns.
LINK_CHAINS = (("nat", "AC_NAT"), ("mangle", "AC_MSS_OUT"), ("mangle", "AC_MSS_IN"))
LINK_HOOKS = [("iptables", "nat", "POSTROUTING", "AC_NAT"),
              ("iptables", "mangle", "POSTROUTING", "AC_MSS_OUT"),
              ("iptables", "mangle", "PREROUTING", "AC_MSS_IN")]
CHAINS = ("AC_ROUTE", "AC_POST", "AC_V6") + AMN_CHAINS + tuple(chain for _, chain in LINK_CHAINS)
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


def login_help(server):
    target = shlex.quote(server)
    return (f"Log in to {server} in a browser on your own computer, then paste the result here:\n"
            f"  openconnect --protocol=anyconnect --authenticate {target}\n"
            f"  or: openconnect-sso --server {target} --authenticate\n")


def read_session(args, server, previous):
    if args.auth_file:
        text = Path(args.auth_file).read_text()
    else:
        print(login_help(server), file=sys.stderr, flush=True)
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
    # The assigned address stays primary: Docker's MASQUERADE for Amnezia picks the first one.
    run(["ip", "address", "add", address + "/32", "dev", TUN])
    run(["ip", "address", "add", cfg["probe"] + "/32", "dev", TUN])
    link = {"address": address, "mtu": mtu, "gateway": env.get("VPNGATEWAY"), "since": int(time.time())}
    link_chains(link)  # NAT before the route, so nothing leaves with A's own address.
    run(["ip", "route", "replace", "default", "dev", TUN, "metric", "10", "table", str(TABLE)])
    atomic(LINK, json.dumps(link) + "\n", 0o644)
    print(f"Connected: VPN address {address}, MTU {mtu}.", flush=True)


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
    RUNTIME.mkdir(mode=0o755, parents=True, exist_ok=True)
    run(["ip", "route", "replace", "unreachable", "default", "metric", "32760", "table", str(TABLE)])
    ensure_ip_rule(cfg, "probe")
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

def table_rules(cfg):
    common = ["-m", "cgroup", "--path", SLICE, "-m", "conntrack", "--ctdir", "ORIGINAL",
              "-m", "addrtype", "!", "--dst-type", "LOCAL"]
    return [
        ("iptables", "mangle", "AC_ROUTE", common + ["-j", "MARK", "--set-mark", MARK]),
        # This must be POSTROUTING, not filter/OUTPUT: OUTPUT may see the old oif.
        # Match the group again, so another rule clearing the mark cannot bypass the guard.
        ("iptables", "mangle", "AC_POST", common + ["!", "-o", TUN, "-j", "DROP"]),
        ("ip6tables", "filter", "AC_V6", common + ["-j", "REJECT"]),
    ]


def amnezia_rules(cfg):
    """Forwarded traffic from registered bridge containers, selected by their stable subnet."""
    section = cfg.get("amnezia") or {}
    if not section.get("containers"):
        return []
    subnet = section["subnet"]
    # Container-to-container and Docker DNS traffic stays on its bridges.
    bridges = sorted({subnet, *(net for item in section["containers"].values() for net in item["exclude"])})
    common = ["-s", subnet, "-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "addrtype", "!", "--dst-type", "LOCAL"]
    rules = [("iptables", "mangle", chain, ["-d", net, "-j", "RETURN"]) for chain in AMN_CHAINS for net in bridges]
    # Replies to clients' inbound VPN connections are REPLY direction and keep their normal route.
    rules.append(("iptables", "mangle", "AC_AMN_ROUTE", ["-i", AMN_BRIDGE] + common + ["-j", "MARK", "--set-mark", MARK]))
    # mangle/POSTROUTING runs before Docker's SNAT, so the container source is still visible here.
    rules.append(("iptables", "mangle", "AC_AMN_POST", common + ["!", "-o", TUN, "-j", "DROP"]))
    return rules


def amnezia_chains(cfg):
    # One iptables-restore transaction replaces both chains, so a refresh never opens a gap.
    lines = ["*mangle"] + [f":{chain} - [0:0]" for chain in AMN_CHAINS]
    lines += [" ".join(["-A", chain] + rule) for _, _, chain, rule in amnezia_rules(cfg)]
    run(["iptables-restore", "-w", "5", "--noflush"], input="\n".join(lines + ["COMMIT", ""]))


HOOKS = [("iptables", "mangle", "OUTPUT", "AC_ROUTE"),
         ("iptables", "mangle", "POSTROUTING", "AC_POST"),
         ("ip6tables", "filter", "OUTPUT", "AC_V6"),
         ("iptables", "mangle", "PREROUTING", "AC_AMN_ROUTE"),
         ("iptables", "mangle", "POSTROUTING", "AC_AMN_POST")]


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
    route = run(["ip", "-4", "route", "get", "1.1.1.1", "mark", MARK], check=False)
    via_tunnel = route.returncode == 0 and "dev " + TUN in route.stdout
    blocked = route.returncode != 0 and "unreachable" in (route.stderr + route.stdout).lower()
    if not (via_tunnel or (blocked and not connected)):
        raise Error("Marked packets do not select the tunnel. No client routing activated.")
    for tool, table, chain, rule in table_rules(cfg):
        if run([tool, "-w", "5", "-t", table, "-S", chain], check=False).returncode:
            run([tool, "-w", "5", "-t", table, "-N", chain])
        ensure_rule(tool, table, chain, rule)
    amnezia_chains(cfg)
    # Install guards first; then redirect new outbound packets.
    for tool, table, hook, chain in [HOOKS[1], HOOKS[2], HOOKS[4], HOOKS[3], HOOKS[0]]:
        ensure_rule(tool, table, hook, ["-j", chain], insert=True)


def detach(cfg):
    for tool, table, hook, chain in HOOKS:
        unhook(tool, table, hook, chain)
    remove_ip_rule(cfg, "mark")


def set_dns(cfg, enabled):
    text = f"nameserver {cfg['dns']}\n" if enabled else RESOLV.read_text()
    docker_exec(cfg, ["sh", "-c", "cat > /etc/resolv.conf"], input=text)


# --- Tests ---------------------------------------------------------------------------------------

def trace_ip(body):
    match = re.search(r"^ip=(\S+)\s*$", body, re.M)
    if not match:
        raise Error("The HTTPS trace did not return an IP address.")
    try:
        return str(ipaddress.IPv4Address(match.group(1)))
    except ValueError:
        raise Error("The trace did not return an IPv4 address.") from None


def trace_curl(*extra):
    return ["curl", "--noproxy", "*", "-4", "--silent", "--show-error", "--fail", *extra,
            "--connect-timeout", "8", "--max-time", "20", "--resolve", "one.one.one.one:443:1.1.1.1",
            "https://one.one.one.one/cdn-cgi/trace"]


def dig_query(cfg, *extra):
    return ["dig", "-4", *extra, "@" + cfg["dns"], "example.com", "A", "+notcp", "+ignore", "+time=4", "+tries=1"]


def dns_ok(answer):
    return "status: NOERROR" in answer and "(UDP)" in answer and bool(re.search(r"ANSWER: [1-9]", answer))


def probe(cfg, *, container=False):
    if container:
        js = '''const https=require("https");
const req=https.get({hostname:"one.one.one.one",path:"/cdn-cgi/trace",family:4,
lookup:(h,o,cb)=>cb(null,"1.1.1.1",4)},r=>{r.pipe(process.stdout);
r.on("end",()=>{clearTimeout(timer);if(r.statusCode!==200)process.exitCode=1;});});
const timer=setTimeout(()=>{req.destroy(new Error("request timeout"));},20000);
req.on("error",e=>{clearTimeout(timer);console.error(e.message);process.exitCode=1;});'''
        body = docker_exec(cfg, ["node", "-e", js], timeout=30).stdout
    else:
        body = run(trace_curl("--interface", cfg["probe"]), timeout=25).stdout
    actual = trace_ip(body)
    expected = cfg.get("expected_exit")
    if expected and actual != expected:
        raise Error(f"Exit IP is {actual}, expected {expected}.")
    return actual


def test_upstream(cfg):
    address = probe(cfg)
    answer = run(dig_query(cfg, "-b", cfg["probe"]), timeout=10).stdout
    if not dns_ok(answer):
        raise Error(f"UDP DNS to {cfg['dns']} through AnyConnect failed. If the gateway only allows its own "
                    "resolvers, uninstall and run setup again with --dns.")
    print(f"PASS: AnyConnect HTTPS exit {address}; UDP DNS answered.", flush=True)
    return address


def test_container(cfg, upstream):
    require_managed(cfg)
    actual = probe(cfg, container=True)
    if actual != upstream:
        raise Error(f"Outline exits via {actual}, but the tested tunnel exits via {upstream}.")
    # A real UDP DNS exchange originating inside the selected cgroup.
    dns = str(ipaddress.IPv4Address(cfg["dns"]))
    js = '''const dgram=require("dgram"),s=dgram.createSocket("udp4");
const q=Buffer.from("414301000001000000000000076578616d706c6503636f6d0000010001","hex");
const timer=setTimeout(()=>{console.error("UDP DNS timeout");s.close();process.exitCode=1;},5000);
s.on("error",e=>{clearTimeout(timer);console.error(e.message);s.close();process.exitCode=1;});
s.on("message",(m,r)=>{if(r.address!=="DNS"||r.port!==53||m.length<12||m.readUInt16BE(0)!==0x4143)return;
clearTimeout(timer);s.close();if(!(m[2]&128)||(m[3]&15)!==0||m.readUInt16BE(6)===0){process.exitCode=1;}
else console.log("UDP_DNS_OK");});s.send(q,53,"DNS");'''.replace("DNS", dns)
    answer = docker_exec(cfg, ["node", "-e", js], timeout=10).stdout
    if "UDP_DNS_OK" not in answer:
        raise Error("Outline container UDP DNS failed.")
    print(f"PASS: Outline container HTTPS exit {actual}; container UDP DNS answered.", flush=True)
    return actual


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


def test_amnezia(cfg, name, upstream):
    item = inspect(name)
    if not amnezia_managed(item) or not item["State"]["Running"]:
        raise Error(f"{name} is not running with managed settings; run 'anyconnect-chain amnezia add {name}'.")
    check_gateway(cfg, name, item)
    # Host curl/dig inside the container's network namespace take the same forwarded path as its clients.
    actual = trace_ip(run(netns(item) + trace_curl(), timeout=25).stdout)
    if actual != upstream:
        raise Error(f"{name} exits via {actual}, but the tested tunnel exits via {upstream}.")
    if not dns_ok(run(netns(item) + dig_query(cfg), timeout=10).stdout):
        raise Error(f"{name} UDP DNS failed.")
    print(f"PASS: {name} HTTPS exit {actual}; UDP DNS answered.", flush=True)


def test_amnezia_all(cfg, upstream):
    for name in amnezia_names(cfg):
        test_amnezia(cfg, name, upstream)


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
            # Guard the new container's bridges before it restarts.
            attach(cfg, connected=False)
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
        print(f"{name} is managed. Chaining is OFF; its clients exit directly through A until 'anyconnect-chain on'.")
        return
    try:
        wait_connected()
        test_amnezia(cfg, name, test_upstream(cfg))
    except Error:
        print(f"{name} is managed, but its test failed. Check 'anyconnect-chain status'; "
              f"'anyconnect-chain amnezia remove {name}' restores it.", file=sys.stderr)
        raise
    print(f"ON: {name} clients now exit through AnyConnect. Reconnect existing clients.")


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
    print(f"{args.name} restored to its original Docker settings; its clients exit directly through A.")


# --- Commands ------------------------------------------------------------------------------------

def test_command(cfg):
    temporary = not cfg["enabled"]
    try:
        ensure_tunnel(cfg)
        upstream = test_upstream(cfg)
        if cfg["enabled"]:
            test_container(cfg, upstream)
            test_amnezia_all(cfg, upstream)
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
    """Apply the selected mode. ON never waits for the tunnel: without it, clients get no route."""
    if cfg["enabled"]:
        if not start_tunnel(cfg):
            print("WARNING: no AnyConnect session; clients have no internet until 'anyconnect-chain login'.",
                  file=sys.stderr, flush=True)
        attach(cfg, connected=False)
    else:
        detach(cfg)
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
    packages = {"curl": "curl", "dig": "dnsutils", "ip": "iproute2", "iptables": "iptables",
                "ip6tables": "iptables", "openconnect": "openconnect"}
    missing = sorted({package for binary, package in packages.items() if not shutil.which(binary)})
    if missing:
        if not args.install_deps:
            raise Error("Missing packages: " + ", ".join(missing) + ". Re-run setup with --install-deps.")
        run(["apt-get", "update"], timeout=300)
        run(["apt-get", "install", "-y"] + missing, timeout=300)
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
    original, probe_address = preflight(args)
    session = read_session(args, server, None)
    cfg = {"version": VERSION, "container": args.container, "server": server, "useragent": args.useragent,
           "probe": probe_address, "dns": args.dns, "enabled": False,
           "expected_exit": args.expected_exit_ip, "ready": False}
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
    print("Setup complete. Chaining is OFF; Outline still exits directly through A. Run 'sudo anyconnect-chain on'.")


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
        stop_tunnel(cfg)
        print("OFF: Outline exits directly through A. This mode persists across reboots. "
              "The AnyConnect session stays valid until the gateway's idle timeout; 'logout' ends it now.")
        return
    was_enabled = cfg["enabled"]
    try:
        ensure_tunnel(cfg)
        upstream = test_upstream(cfg)
        set_dns(cfg, True)
        attach(cfg)
        actual = test_container(cfg, upstream)
        test_amnezia_all(cfg, upstream)
        cfg["enabled"] = True
        save(cfg)
    except BaseException:
        if not was_enabled:
            detach(cfg)
            set_dns(cfg, False)
            stop_tunnel(cfg)
            print("Activation failed; restored direct mode through A.", file=sys.stderr)
        # If already on, leave guards in place; do not fail open after a failed check.
        raise
    print(f"ON: Outline container exits via {actual}. Reconnect existing clients. This mode persists across reboots.")


def login(cfg, args):
    if cfg.get("transition") or not cfg.get("ready"):
        raise Error("Installation is incomplete; recover/uninstall first.")
    previous = load_session(required=False)
    session = read_session(args, cfg["server"], previous)
    if args.expected_exit_ip:
        cfg["expected_exit"] = args.expected_exit_ip
    # Saved first, so a controller restart in between already uses the new cookie.
    atomic(SESSION, json.dumps(session) + "\n")
    if previous and previous["cookie"] == session["cookie"]:
        run(["systemctl", "stop", TUN_SERVICE], check=False, timeout=40)
    else:
        end_session()  # Logs the replaced session off and frees its seat on the gateway.
    try:
        link = ensure_tunnel(cfg)
        upstream = test_upstream(cfg)
        if cfg["enabled"]:
            test_container(cfg, upstream)
            test_amnezia_all(cfg, upstream)
        save(cfg)
    finally:
        if not cfg["enabled"]:
            stop_tunnel(cfg)
    mode = "ON: clients exit through AnyConnect." if cfg["enabled"] else "Chaining is OFF; run 'anyconnect-chain on'."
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
        print("Chaining is ON: clients have no internet until 'anyconnect-chain login'.")


def session_expiry():
    out = run(["journalctl", "-u", TUN_SERVICE, "-o", "cat", "-n", "500", "--no-pager"], check=False).stdout
    found = re.findall(r"Session authentication will expire at (.+)", out)
    return found[-1].strip() if found else None


def status(cfg):
    session = load_session(required=False)
    print(f"Desired mode: {'ON' if cfg['enabled'] else 'OFF'}; setup {'complete' if cfg.get('ready') else 'incomplete'}")
    print(f"Outline: {cfg['container']}; gateway: {(session or {}).get('url') or cfg['server']}; DNS: {cfg['dns']}")
    if session:
        print("Session: saved " + time.strftime("%Y-%m-%d %H:%M", time.localtime(session["saved"])))
    else:
        print("Session: none. Run 'anyconnect-chain login'.")
    for unit in (SERVICE, TUN_SERVICE):
        print(f"{unit}: " + run(["systemctl", "is-active", unit], check=False).stdout.strip())
    if session and session_rejected():
        print("The gateway rejected the session (expired or logged off). Run 'anyconnect-chain login'.")
    link = read_link()
    if link:
        since = time.strftime("%Y-%m-%d %H:%M", time.localtime(link["since"]))
        print(f"Tunnel: {TUN} connected since {since}; VPN address {link['address']}; MTU {link['mtu']}")
    else:
        print(f"Tunnel: {TUN} not connected" + ("; clients have no internet." if cfg["enabled"] else "."))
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
    stop_tunnel(cfg)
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
    install.add_argument("--useragent", help="user agent openconnect sends, if the gateway requires one")
    install.add_argument("--container", default="shadowbox")
    install.add_argument("--probe-address", default="198.18.254.2")
    install.add_argument("--dns", type=ipv4, default="1.1.1.1",
                         help="resolver for Outline and Amnezia while ON, reached through AnyConnect")
    install.add_argument("--install-deps", action="store_true",
                         help="install missing curl/dig/iproute2/iptables/openconnect packages")
    session = sub.add_parser("login", help="store a new AnyConnect session cookie from a browser login and test it")
    for cmd in (install, session):
        cmd.add_argument("--auth-file", help="read the 'openconnect --authenticate' output from a file "
                                             "instead of a hidden prompt")
        cmd.add_argument("--expected-exit-ip", type=ipv4, help="require this IPv4 exit address during tests")
    for name, help_text in [("logout", "log the session off at the gateway and delete it here"),
                            ("on", "test, enable chaining, and persist ON mode"),
                            ("off", "restore direct routing and persist OFF mode"),
                            ("test", "test HTTPS/UDP through AnyConnect and, when ON, container egress"),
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
    sub.metavar = "{setup,login,logout,on,off,test,status,amnezia,uninstall,recover}"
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
