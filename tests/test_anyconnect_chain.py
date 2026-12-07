"""Regression tests: run on any Python 3.10+ host, without root, Docker or openconnect."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "anyconnect_chain.py"
spec = importlib.util.spec_from_file_location("anyconnect_chain", SOURCE)
ac = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ac)

SERVER = "https://vpn.example.com/group"
AUTH = """POST https://vpn.example.com/group
Got CONNECT response: HTTP/1.1 200 OK
COOKIE='3C1F2A@40960@ABCD@0123456789ABCDEF'
HOST='203.0.113.5'
CONNECT_URL='https://vpn.example.com/group'
FINGERPRINT='pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='
RESOLVE='vpn.example.com:203.0.113.5'
"""
COOKIE = "3C1F2A@40960@ABCD@0123456789ABCDEF"


def done(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def cfg(enabled=False):
    return {"enabled": enabled, "ready": True, "container": "shadowbox", "probe": "198.18.254.2",
            "server": SERVER, "authgroup": None, "useragent": None, "dns": "1.1.1.1", "domains": []}


SPLIT_ENV = {"CISCO_SPLIT_INC": "3",
             "CISCO_SPLIT_INC_0_ADDR": "10.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "8",
             "CISCO_SPLIT_INC_1_ADDR": "172.16.5.7", "CISCO_SPLIT_INC_1_MASKLEN": "16",
             "CISCO_SPLIT_INC_2_ADDR": "bogus", "CISCO_SPLIT_INC_2_MASKLEN": "24",
             "CISCO_SPLIT_EXC": "2",
             "CISCO_SPLIT_EXC_0_ADDR": "0.0.0.0", "CISCO_SPLIT_EXC_0_MASKLEN": "32",
             "CISCO_SPLIT_EXC_1_ADDR": "10.9.0.0", "CISCO_SPLIT_EXC_1_MASKLEN": "16",
             "INTERNAL_IP4_DNS": "10.53.0.1 10.53.0.2 not-an-ip",
             "CISCO_DEF_DOMAIN": "Corp.Example.com. other.example", "CISCO_SPLIT_DNS": "a.example,b.example"}


def gateway(**changes):
    gw = {"networks": ["10.0.0.0/8", "172.16.0.0/16"], "full": False, "excluded": [],
          "dns": ["10.53.0.1", "10.53.0.2"], "domains": ["corp.example.com"], "updated": 1700000000}
    gw.update(changes)
    return gw


def ref(**changes):
    result = {"gw": gateway(), "server": "10.53.0.1", "domain": "corp.example.com", "compare": True,
              "intercepted": True, "view": ["NOERROR", [["dc1.corp.example.com", "hostmaster.corp.example.com"]]]}
    result.update(changes)
    return result


def reply(status, soa=None, answers=0):
    """Enough of dig's output for the parser."""
    text = (f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4321\n"
            f";; flags: qr rd ra; QUERY: 1, ANSWER: {answers or int(bool(soa))}, AUTHORITY: 0, ADDITIONAL: 1\n")
    if soa:
        text += f";; ANSWER SECTION:\ncorp.example.com.\t3600\tIN\tSOA\t{soa}. hostmaster.corp.example.com. 42 900 600 86400 3600\n"
    return text


TIMEOUT = ";; connection timed out; no servers could be reached\n"
COMPANY_SOA = reply("NOERROR", "dc1.corp.example.com")
PUBLIC_SOA = reply("NOERROR", "ns1.public-dns.example")


def session():
    return {"cookie": COOKIE, "url": SERVER, "resolve": "vpn.example.com:203.0.113.5",
            "fingerprint": "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", "saved": 1700000000}


def original():
    return {"Id": "abcdef0123456789", "Name": "/shadowbox", "Image": "sha256:original",
            "Config": {"Image": "quay.io/outline/shadowbox:stable", "Env": ["SECRET=keep-this"],
                       "Cmd": ["/cmd.sh"], "Labels": {"custom": "keep", "com.centurylinklabs.watchtower.enable": "true"}},
            "HostConfig": {"NetworkMode": "host", "RestartPolicy": {"Name": "always"},
                           "Binds": ["/opt/outline:/opt/outline"], "LogConfig": {"Type": "local"}},
            "State": {"Running": True}}


def amn_cfg(enabled=False, ready=True):
    state = cfg(enabled)
    state["amnezia"] = {"subnet": "172.31.251.0/24", "gateway": "172.31.251.1",
                        "containers": {"amnezia-awg": {"exclude": ["172.29.172.0/24"], "ready": ready}}}
    return state


def amn_original():
    return {"Id": "fedcba9876543210", "Name": "/amnezia-awg", "Image": "sha256:awg",
            "Config": {"Image": "amnezia-awg", "Env": ["AWG=1"], "Labels": {}},
            "HostConfig": {"NetworkMode": "default", "RestartPolicy": {"Name": "always"}, "Privileged": True,
                           "PortBindings": {"51820/udp": [{"HostPort": "51820"}]}},
            "NetworkSettings": {"Networks": {
                "bridge": {"IPAddress": "172.17.0.2"},
                "amnezia-dns-net": {"IPAMConfig": {"IPv4Address": "172.29.172.2"},
                                    "Aliases": ["fedcba987654", "awg"]}}},
            "State": {"Running": True, "Pid": 4242}}


def amn_managed():
    item = amn_original()
    payload = ac.amnezia_payload(item, "1.1.1.1")
    item["Config"]["Labels"] = payload["Labels"]
    item["HostConfig"] = payload["HostConfig"]
    item["NetworkSettings"]["Networks"] = {ac.AMN_NET: {}, "amnezia-dns-net": {}}
    return item


class AddArgs:
    name = "amnezia-awg"
    subnet = ac.AMN_SUBNET


class Session(unittest.TestCase):
    def test_openconnect_authenticate_output(self):
        parsed = ac.parse_auth(AUTH, SERVER)
        self.assertEqual(parsed["cookie"], COOKIE)
        self.assertEqual(parsed["url"], SERVER)
        self.assertEqual(parsed["resolve"], "vpn.example.com:203.0.113.5")
        self.assertTrue(parsed["fingerprint"].startswith("pin-sha256:"))

    def test_openconnect_sso_output_and_shell_quoting(self):
        text = ("HOST=https://vpn.example.com/other\n"
                "export COOKIE='abc'\\''def'\n"
                "FINGERPRINT=0123456789abcdef0123456789abcdef01234567\n")
        parsed = ac.parse_auth(text, SERVER)
        self.assertEqual(parsed["cookie"], "abc'def")
        self.assertEqual(parsed["url"], "https://vpn.example.com/other")
        self.assertIsNone(parsed["resolve"])  # no RESOLVE line and HOST is a URL

    def test_host_address_pins_the_gateway_when_resolve_is_missing(self):
        text = "COOKIE=abc\nHOST=203.0.113.9\nFINGERPRINT=0123456789abcdef0123456789abcdef01234567\n"
        self.assertEqual(ac.parse_auth(text, SERVER)["resolve"], "vpn.example.com:203.0.113.9")
        self.assertIsNone(ac.parse_auth(text + "RESOLVE=\n", SERVER)["resolve"])  # openconnect: no unique host

    def test_bracketed_paste_markers_are_ignored(self):
        self.assertEqual(ac.parse_auth("\x1b[200~" + AUTH + "\x1b[201~", SERVER)["cookie"], COOKIE)

    def test_bare_cookie_reuses_previous_gateway_details(self):
        parsed = ac.parse_auth("  NEWCOOKIE@1@2  \n", SERVER, session())
        self.assertEqual(parsed["cookie"], "NEWCOOKIE@1@2")
        self.assertEqual(parsed["fingerprint"], session()["fingerprint"])
        self.assertEqual(parsed["resolve"], session()["resolve"])
        with self.assertRaises(ac.Error):
            ac.parse_auth("NEWCOOKIE@1@2", SERVER)  # first login needs the fingerprint

    def test_rejects_malformed_input(self):
        cases = ["", "two tokens", "COOKIE=\nFINGERPRINT=0123456789abcdef0123\n",
                 "COOKIE=abc\n", "COOKIE=abc\nFINGERPRINT=short\n",
                 "COOKIE='a b'\nFINGERPRINT=0123456789abcdef0123\n",
                 "COOKIE=abc\nFINGERPRINT=0123456789abcdef0123\nCONNECT_URL=http://vpn.example.com\n",
                 "COOKIE=abc\nFINGERPRINT=0123456789abcdef0123\nRESOLVE=other.example.com:203.0.113.5\n",
                 "COOKIE='unterminated\nFINGERPRINT=0123456789abcdef0123\n"]
        for text in cases:
            with self.subTest(text=text), self.assertRaises(ac.Error):
                ac.parse_auth(text, SERVER, session() if text == "" else None)

    def test_server_address(self):
        self.assertEqual(ac.parse_server("vpn.example.com/group"), SERVER)
        for value in ("http://vpn.example.com", "https://user:pw@vpn.example.com", "https://", "https://vpn.example.com:99999"):
            with self.subTest(value=value), self.assertRaises(ac.Error):
                ac.parse_server(value)

    def test_cookie_never_in_argv(self):
        args = ac.openconnect_args(cfg(), session())
        self.assertNotIn(COOKIE, " ".join(args))
        self.assertIn("--cookie-on-stdin", args)
        self.assertEqual(args[args.index("--interface") + 1], ac.TUN)
        self.assertEqual(args[args.index("--script") + 1], f"{ac.BIN} _vpnc")
        self.assertEqual(args[args.index("--servercert") + 1], session()["fingerprint"])
        self.assertEqual(args[args.index("--resolve") + 1], "vpn.example.com:203.0.113.5")
        self.assertIn("--disable-ipv6", args)
        self.assertIn("--non-inter", args)
        self.assertEqual(args[-1], SERVER)
        self.assertNotIn("--useragent", args)
        state = cfg()
        state["useragent"] = "AnyConnect Windows 5.1.2.42"
        self.assertIn("AnyConnect Windows 5.1.2.42", ac.openconnect_args(state, session()))

    def test_tunnel_feeds_cookie_on_stdin_and_execs_openconnect(self):
        kept, executed = [], []
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(ac, "LINK", Path(directory) / "link.json"), \
             patch.object(ac, "load_session", return_value=session()), patch.object(ac, "tun_up"), \
             patch.object(ac.os, "dup2", side_effect=lambda fd, target: kept.append((os.dup(fd), target))), \
             patch.object(ac.os, "execvp", side_effect=lambda path, args: executed.append(args)):
            (Path(directory) / "link.json").write_text("{}")
            ac.tunnel_exec(cfg())
            self.assertFalse((Path(directory) / "link.json").exists())  # stale link from a killed run
        (fd, target), = kept
        with os.fdopen(fd) as stdin:
            self.assertEqual(stdin.read(), COOKIE + "\n")
        self.assertEqual(target, 0)
        self.assertEqual(executed[0][0], "openconnect")

    def test_redaction(self):
        ac.SECRETS.add("s3cr3t-cookie-value")
        self.assertEqual(ac.scrub("openconnect: bad s3cr3t-cookie-value"), "openconnect: bad [REDACTED]")
        self.assertEqual(ac.scrub("Set-Cookie: webvpn=ABC123; path=/"), "Set-Cookie: webvpn=[REDACTED]; path=/")
        self.assertEqual(ac.scrub("COOKIE='x'"), "COOKIE=[REDACTED]")

    def test_new_cookie_logs_the_old_session_off_after_saving(self):
        events = []
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "SESSION", Path(directory) / "session.json"), \
             patch.object(ac, "load_session", return_value=session()), \
             patch.object(ac, "read_session", return_value=dict(session(), cookie="NEW")), \
             patch.object(ac, "atomic", side_effect=lambda *a, **k: events.append("save session")), \
             patch.object(ac, "end_session", side_effect=lambda: events.append("log off")), \
             patch.object(ac, "ensure_tunnel", side_effect=lambda c: events.append("connect") or {"address": "10.8.0.5"}), \
             patch.object(ac, "test_upstream", return_value=ref()), patch.object(ac, "save"), \
             patch.object(ac, "stop_tunnel"), patch("sys.stdout"):
            ac.login(cfg(), type("Args", (), {"auth_file": None})())
        self.assertEqual(events, ["save session", "log off", "connect"])

    def test_same_cookie_restarts_without_logging_off(self):
        calls = []
        with patch.object(ac, "load_session", return_value=session()), \
             patch.object(ac, "read_session", return_value=session()), patch.object(ac, "atomic"), \
             patch.object(ac, "run", side_effect=lambda args, **k: calls.append(args) or done()), \
             patch.object(ac, "end_session") as end, \
             patch.object(ac, "ensure_tunnel", return_value={"address": "10.8.0.5"}), \
             patch.object(ac, "test_upstream", return_value=ref()), patch.object(ac, "save"), \
             patch.object(ac, "stop_tunnel"), patch("sys.stdout"):
            ac.login(cfg(), type("Args", (), {"auth_file": None})())
        end.assert_not_called()
        self.assertIn(["systemctl", "stop", ac.TUN_SERVICE], calls)

    def test_failed_login_while_on_keeps_guards(self):
        with patch.object(ac, "load_session", return_value=None), \
             patch.object(ac, "read_session", return_value=session()), patch.object(ac, "atomic"), \
             patch.object(ac, "end_session"), \
             patch.object(ac, "ensure_tunnel", side_effect=ac.SessionError("rejected")), \
             patch.object(ac, "stop_tunnel") as stop, patch.object(ac, "detach") as detach, patch.object(ac, "save") as save:
            with self.assertRaises(ac.SessionError):
                ac.login(cfg(True), type("Args", (), {"auth_file": None})())
        stop.assert_not_called()
        detach.assert_not_called()
        save.assert_not_called()

    def test_logout_deletes_cookie_before_logging_off(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "session.json"
            path.write_text("{}")
            seen = []
            with patch.object(ac, "SESSION", path), \
                 patch.object(ac, "end_session", side_effect=lambda: seen.append(path.exists()) or True), \
                 patch.object(ac, "stop_tunnel") as stop, patch("sys.stdout"):
                ac.logout(cfg(True))
            self.assertEqual(seen, [False])
            stop.assert_not_called()  # ON: the tunnel's unreachable route stays in place

    def test_login_command_names_the_group(self):
        text = ac.login_help("https://vpn.example.com/", "GROUP_A")
        self.assertIn("openconnect-sso --server vpn.example.com --authgroup GROUP_A --authenticate", text)
        self.assertIn("--authgroup GROUP_A --authenticate https://vpn.example.com/", text)
        self.assertNotIn("--authgroup", ac.login_help(SERVER))

    def test_default_user_agent_is_openconnect_ssos(self):
        args = ac.parser().parse_args(["setup", "--server", SERVER])
        self.assertEqual(args.useragent, ac.USERAGENT)
        self.assertEqual(args.domain, [])

    def test_setup_installs_without_a_login(self):
        # A rejected cookie must not leave setup half-finished: login is its own step.
        saved = []
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(ac, "STATE", Path(directory) / "state.json"), \
             patch.object(ac, "ROOT", Path(directory) / "root"), \
             patch.object(ac, "preflight", return_value=({"Id": "old"}, "198.18.254.2")), \
             patch.object(ac, "read_session") as read_session, patch.object(ac, "ensure_tunnel") as ensure, \
             patch.object(ac, "atomic"), patch.object(ac, "docker_exec", return_value=done("nameserver 1.1.1.1\n")), \
             patch.object(ac, "save", side_effect=lambda c: saved.append(dict(c))), \
             patch.object(ac, "run", return_value=done()), patch.object(ac, "managed_payload", return_value={}), \
             patch.object(ac, "replace_container") as replace, patch("sys.stdout"):
            ac.setup(ac.parser().parse_args(["setup", "--server", SERVER]))
        read_session.assert_not_called()
        ensure.assert_not_called()
        replace.assert_called_once()
        self.assertTrue(saved[-1]["ready"])
        self.assertFalse(saved[-1]["enabled"])

    def test_only_login_reads_an_auth_file(self):
        self.assertEqual(ac.parser().parse_args(["login", "--auth-file", "a.txt"]).auth_file, "a.txt")
        with patch("sys.stderr"), self.assertRaises(SystemExit):
            ac.parser().parse_args(["setup", "--server", SERVER, "--auth-file", "a.txt"])

    def test_end_session_sends_sigterm_to_openconnect_only(self):
        states = iter(["active", "active", "inactive"])
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            return done(next(states) + "\n") if args[1] == "is-active" else done()
        with patch.object(ac, "run", side_effect=run), patch.object(ac.time, "sleep"):
            self.assertTrue(ac.end_session())
        self.assertIn(["systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", ac.TUN_SERVICE], calls)
        self.assertNotIn(["systemctl", "stop", ac.TUN_SERVICE], calls)


class Link(unittest.TestCase):
    ENV = dict(SPLIT_ENV, reason="connect", TUNDEV="ocac0", INTERNAL_IP4_ADDRESS="10.8.0.5",
               INTERNAL_IP4_MTU="1390", VPNGATEWAY="203.0.113.5")

    def connect(self, env):
        calls = []
        def run(args, **kwargs):
            calls.append((args, kwargs.get("input")))
            return done()
        def write(path, content, *args, **kwargs):
            calls.append((["write " + Path(path).name], content))
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "LINK", Path(directory) / "link.json"), \
             patch.object(ac, "run", side_effect=run), patch.object(ac, "atomic", side_effect=write), \
             patch.object(ac, "write_dns_servers", side_effect=lambda c, gw: calls.append((["write dns-servers"], gw))), \
             patch("sys.stdout"):
            ac.vpnc(cfg(), env)
        return calls

    def test_connect_configures_only_the_tunnel(self):
        calls = self.connect(self.ENV)
        commands = [" ".join(args) for args, _ in calls]
        reads = ("write ", "ip -j", "iptables-restore", "ipset restore", "systemctl try-reload-or-restart")
        changes = [c for c in commands if not c.startswith(reads)]
        self.assertTrue(all("ocac0" in c for c in changes), changes)  # A's own routes and DNS are untouched
        self.assertFalse(any("resolv" in c for c in commands))
        self.assertIn("ip route replace default dev ocac0 metric 10 table 20879", commands)
        self.assertIn(f"systemctl try-reload-or-restart {ac.DNS_SERVICE}", commands)

    def test_set_and_nat_precede_route_and_link_is_written_last(self):
        commands = [" ".join(args) for args, _ in self.connect(self.ENV)]
        self.assertNotIn("ip address add 198.18.254.2/32 dev ocac0", commands)  # the probe address lives on lo
        gateway_file = commands.index("write gateway.json")
        fill = commands.index("ipset restore")
        nat = next(i for i, c in enumerate(commands) if c.startswith("iptables-restore"))
        route = commands.index("ip route replace default dev ocac0 metric 10 table 20879")
        link = commands.index("write link.json")
        self.assertLess(gateway_file, fill)
        self.assertLess(fill, route)
        self.assertLess(nat, route)
        self.assertLess(route, link)  # 'connected' is only reported once routing works
        self.assertLess(link, commands.index("write dns-servers"))

    def test_connect_keeps_what_the_gateway_pushed(self):
        calls = self.connect(self.ENV)
        saved = json.loads(next(content for args, content in calls if args == ["write gateway.json"]))
        self.assertEqual(saved["networks"], ["10.0.0.0/8", "172.16.0.0/16"])
        self.assertEqual(saved["dns"], ["10.53.0.1", "10.53.0.2"])
        restore = next(text for args, text in calls if args == ["ipset", "restore"])
        self.assertIn("add acchain-new 10.53.0.1/32", restore)

    def test_link_rules_follow_address_and_mtu(self):
        calls = self.connect(self.ENV)
        restore = next(text for args, text in calls if args[0] == "iptables-restore")
        self.assertIn("-A AC_NAT -o ocac0 -j SNAT --to-source 10.8.0.5", restore)
        self.assertIn("-A AC_MSS_IN -i ocac0 -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1351:65535 "
                      "-j TCPMSS --set-mss 1350", restore)
        self.assertIn("-A AC_MSS_OUT -o ocac0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", restore)
        self.assertTrue(restore.startswith("*nat\n:AC_NAT - [0:0]\n"))
        self.assertEqual(restore.count("COMMIT"), 2)

    def test_disconnect_empties_link_chains(self):
        calls = self.connect(dict(self.ENV, reason="disconnect"))
        restore = next(text for args, text in calls if args[0] == "iptables-restore")
        self.assertNotIn("-A ", restore)
        self.assertIn(":AC_NAT - [0:0]", restore)

    def test_reconnect_with_same_address_changes_nothing(self):
        with patch.object(ac, "read_link", return_value={"address": "10.8.0.5"}), patch.object(ac, "link_up") as up:
            ac.vpnc(cfg(), dict(self.ENV, reason="reconnect"))
            up.assert_not_called()
            ac.vpnc(cfg(), dict(self.ENV, reason="reconnect", INTERNAL_IP4_ADDRESS="10.8.0.9"))
            up.assert_called_once()

    def test_unexpected_device_or_missing_address_is_refused(self):
        with self.assertRaises(ac.Error):
            ac.vpnc(cfg(), dict(self.ENV, TUNDEV="tun0"))
        with patch.object(ac, "run", return_value=done()), self.assertRaises(ac.Error):
            ac.vpnc(cfg(), dict(self.ENV, INTERNAL_IP4_ADDRESS=""))

    def test_other_reasons_do_nothing(self):
        for reason in ("pre-init", "attempt-reconnect", "unknown"):
            with self.subTest(reason=reason), patch.object(ac, "run") as run:
                ac.vpnc(cfg(), dict(self.ENV, reason=reason))
            run.assert_not_called()

    def test_tun_up_creates_link_chains_without_emptying_them(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            if args[:2] == ["ip", "-j"]:
                return done("[]")
            return done(returncode=1 if "-S" in args or "-C" in args else 0)
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "RUNTIME", Path(directory)), \
             patch.object(ac, "read_gateway", return_value=gateway()), patch.object(ac, "local_networks", return_value=[]), \
             patch.object(ac, "run", side_effect=run):
            ac.tun_up(cfg())
        self.assertFalse(any(args[0] == "iptables-restore" or "-F" in args for args in calls))
        # Company networks are blocked from the last session's list before openconnect is back.
        self.assertLess(calls.index(["ipset", "restore"]), calls.index(["ip", "-4", "rule", "add"] + ac.rule_selector(cfg(), "probe")))
        self.assertIn(["ip", "address", "replace", "198.18.254.2/32", "dev", "lo"], calls)
        self.assertIn(["iptables", "-w", "5", "-t", "nat", "-N", "AC_NAT"], calls)
        self.assertIn(["iptables", "-w", "5", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "AC_NAT"], calls)
        self.assertIn(["ip", "route", "replace", "unreachable", "default", "metric", "32760", "table", "20879"], calls)

    def test_read_link_requires_the_address_on_the_device(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "link.json"
            path.write_text(json.dumps({"address": "10.8.0.5", "mtu": 1390}))
            rows = json.dumps([{"addr_info": [{"local": "10.8.0.5"}, {"local": "198.18.254.2"}]}])
            with patch.object(ac, "LINK", path), patch.object(ac, "run", return_value=done(rows)):
                self.assertEqual(ac.read_link()["mtu"], 1390)
            with patch.object(ac, "LINK", path), patch.object(ac, "run", return_value=done("", 1)):
                self.assertIsNone(ac.read_link())  # device gone after openconnect was killed


class Tunnel(unittest.TestCase):
    def show(self, state, status):
        return done(f"ActiveState={state}\nExecMainStatus={status}\n")

    def test_rejected_cookie_asks_for_login(self):
        def run(args, **kwargs):
            if args[1] == "show":
                return self.show("failed", 2)
            return done("failed\n")
        with patch.object(ac, "read_link", return_value=None), patch.object(ac, "run", side_effect=run):
            with self.assertRaises(ac.SessionError) as raised:
                ac.wait_connected()
        self.assertIn("login", str(raised.exception))

    def test_other_exit_points_to_journal(self):
        def run(args, **kwargs):
            return self.show("inactive", 0) if args[1] == "show" else done("inactive\n")
        with patch.object(ac, "read_link", return_value=None), patch.object(ac, "run", side_effect=run):
            with self.assertRaises(ac.Error) as raised:
                ac.wait_connected()
        self.assertNotIsInstance(raised.exception, ac.SessionError)
        self.assertIn("journalctl", str(raised.exception))

    def test_no_session_does_not_start_openconnect(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "SESSION", Path(directory) / "none"), \
             patch.object(ac, "tun_up") as up, patch.object(ac, "run") as run:
            self.assertFalse(ac.start_tunnel(cfg()))
            with self.assertRaises(ac.SessionError):
                ac.ensure_tunnel(cfg())
        up.assert_called()
        run.assert_not_called()

    def test_keeper_restarts_clean_exit_but_not_rejected_cookie(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "session.json"
            path.write_text("{}")
            for show, restarts in ((self.show("inactive", 0), True), (self.show("failed", 2), False)):
                calls = []
                def run(args, **kwargs):
                    calls.append(args)
                    return show if args[1] == "show" else done(show.stdout.split("\n")[0].split("=")[1] + "\n")
                with self.subTest(restarts=restarts), patch.object(ac, "SESSION", path), \
                     patch.object(ac, "run", side_effect=run), patch("sys.stderr"):
                    ac.keep_tunnel(-1000)
                self.assertEqual(["systemctl", "start", "--no-block", ac.TUN_SERVICE] in calls, restarts)

    def test_units_keep_the_session_across_restarts(self):
        tunnel = ac.unit_texts()[ac.TUN_SERVICE]
        self.assertIn("KillSignal=SIGHUP", tunnel)  # SIGTERM would log the session off
        self.assertIn("KillMode=mixed", tunnel)
        self.assertIn("RestartPreventExitStatus=2", tunnel)
        self.assertIn("Restart=on-failure", tunnel)
        self.assertIn(f"ExecStart={ac.BIN} _tunnel", tunnel)
        self.assertNotIn("ExecStop", tunnel)  # a crash must not remove the fail-closed route
        self.assertNotIn("[Install]", tunnel)  # the controller starts it
        self.assertNotIn("Slice=", tunnel)  # openconnect's own packets must never be marked

    def test_stop_unhooks_link_chains(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            return done(returncode=1 if "-C" in args or args[:3] == ["ip", "-4", "rule"] else 0)
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "LINK", Path(directory) / "link.json"), \
             patch.object(ac, "run", side_effect=run):
            ac.stop_tunnel(cfg())
        self.assertEqual(calls[0], ["systemctl", "stop", ac.TUN_SERVICE])
        address = calls.index(["ip", "address", "del", "198.18.254.2/32", "dev", "lo"])
        self.assertLess(address, calls.index(["ip", "-4", "rule", "del"] + ac.rule_selector(cfg(), "probe")))
        self.assertIn(["iptables", "-w", "5", "-t", "nat", "-X", "AC_NAT"], calls)
        self.assertIn(["ip", "-4", "route", "flush", "table", "20879"], calls)


class NetworkPolicy(unittest.TestCase):
    def test_guard_is_postrouting(self):
        rules = ac.table_rules(cfg())
        post = next(row for row in rules if row[2] == "AC_POST")
        self.assertEqual(post[1], "mangle")
        self.assertEqual(post[3][-2:], ["-j", "DROP"])
        self.assertEqual(post[3][post[3].index("-o") - 1:post[3].index("-o") + 2], ["!", "-o", "ocac0"])
        self.assertIn(ac.SLICE, post[3])
        self.assertNotIn("--mark", post[3])  # protection does not depend on the mark surviving
        self.assertIn(("iptables", "mangle", "POSTROUTING", "AC_POST"), ac.HOOKS)

    def test_only_company_destinations_of_original_connections_in_stable_group(self):
        for chain in ("AC_ROUTE", "AC_POST"):
            rule = next(row for row in ac.table_rules(cfg()) if row[2] == chain)[3]
            self.assertEqual(rule[rule.index("--path") + 1], "anyconnectchain.slice")
            self.assertEqual(rule[rule.index("--ctdir") + 1], "ORIGINAL")
            self.assertEqual(rule[rule.index("--match-set") - 1:rule.index("--match-set") + 3],
                             ["set", "--match-set", ac.SET, "dst"])
        mark = ac.table_rules(cfg())[0][3]
        self.assertEqual(mark[-1], ac.MARK)

    def test_client_dns_goes_to_local_forwarder_unless_addressed_to_company(self):
        rules = [row for row in ac.table_rules(cfg()) if row[2] == "AC_DNS"]
        self.assertEqual({(row[0], row[1]) for row in rules}, {("iptables", "nat")})
        self.assertEqual(sorted(row[3][row[3].index("-p") + 1] for row in rules), ["tcp", "udp"])
        for _, _, _, rule in rules:
            self.assertIn(ac.SLICE, rule)
            self.assertEqual(rule[rule.index("--match-set") - 1], "!")
            self.assertEqual(rule[-4:], ["-j", "REDIRECT", "--to-ports", str(ac.DNS_PORT)])
        self.assertIn(("iptables", "nat", "OUTPUT", "AC_DNS"), ac.HOOKS)

    def test_only_ipv6_dns_is_rejected(self):
        v6 = [row for row in ac.table_rules(cfg()) if row[2] == "AC_V6"]
        self.assertEqual(len(v6), 2)
        for tool, _, _, rule in v6:
            self.assertEqual(tool, "ip6tables")
            self.assertIn(ac.SLICE, rule)
            self.assertEqual(rule[rule.index("--dport") + 1], "53")
            self.assertIn("REJECT", rule)

    def test_reserved_numbers_differ_from_outline_chain(self):
        self.assertNotIn(ac.TABLE, (20876, 20877))
        self.assertNotIn(ac.MARK_RULE, (20876, 20877))
        self.assertNotIn(ac.PROBE_RULE, (20876, 20877))
        self.assertNotEqual(ac.MARK, "0x4f430001")
        self.assertFalse(any(chain.startswith("OC_") for chain in ac.CHAINS))

    def test_route_via_main_table_does_not_attach_hooks(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            return done("1.1.1.1 via 192.0.2.1 dev eth0\n")
        with patch.object(ac.Path, "is_dir", return_value=True), patch.object(ac, "ensure_ip_rule"), \
             patch.object(ac, "run", side_effect=run):
            for connected in (True, False):
                with self.subTest(connected=connected), self.assertRaises(ac.Error):
                    ac.attach(cfg(), connected=connected)
        self.assertFalse(any(args[0] in ("iptables", "ip6tables") for args in calls))

    def test_unreachable_table_is_accepted_only_while_disconnected(self):
        down = done("", 2, "RTNETLINK answers: Network is unreachable\n")
        with patch.object(ac.Path, "is_dir", return_value=True), patch.object(ac, "ensure_ip_rule"), \
             patch.object(ac, "run", return_value=down), patch.object(ac, "ensure_rule"), \
             patch.object(ac, "amnezia_chains"):
            with self.assertRaises(ac.Error):
                ac.attach(cfg())
            ac.attach(cfg(), connected=False)

    def test_guards_activated_before_marking(self):
        order = []
        def ensure(tool, table, chain, rule, **kwargs):
            if kwargs.get("insert"):
                order.append((chain, rule[-1]))
        calls = []
        with patch.object(ac.Path, "is_dir", return_value=True), patch.object(ac, "ensure_ip_rule"), \
             patch.object(ac, "run", side_effect=lambda args, **k: calls.append(args) or done("192.0.2.1 dev ocac0 table 20879")), \
             patch.object(ac, "ensure_rule", side_effect=ensure):
            ac.attach(cfg())
        self.assertEqual(order[-1], ("OUTPUT", "AC_ROUTE"))
        self.assertEqual(order[0], ("POSTROUTING", "AC_POST"))
        self.assertLess(order.index(("OUTPUT", "AC_DNS")), order.index(("OUTPUT", "AC_ROUTE")))
        self.assertIn(["ipset", "create", ac.SET, "hash:net", "family", "inet", "-exist"], calls)


class Amnezia(unittest.TestCase):
    def test_guard_is_postrouting_by_source_without_mark(self):
        rules = ac.amnezia_rules(amn_cfg())
        post = [r for r in rules if r[2] == "AC_AMN_POST"]
        self.assertEqual(post[-1][3][-2:], ["-j", "DROP"])
        self.assertIn("172.31.251.0/24", post[-1][3])
        self.assertNotIn("--mark", post[-1][3])
        self.assertIn(("iptables", "mangle", "POSTROUTING", "AC_AMN_POST"), ac.HOOKS)

    def test_mark_only_original_forwarded_traffic_to_company_from_managed_bridge(self):
        mark = [r for r in ac.amnezia_rules(amn_cfg()) if r[2] == "AC_AMN_ROUTE"][-1][3]
        self.assertEqual(mark[mark.index("-i") + 1], ac.AMN_BRIDGE)
        self.assertEqual(mark[mark.index("--ctdir") + 1], "ORIGINAL")
        self.assertEqual(mark[mark.index("--match-set") + 1], ac.SET)
        self.assertEqual(mark[-1], ac.MARK)

    def test_bridge_exclusions_precede_actions(self):
        for chain in ("AC_AMN_ROUTE", "AC_AMN_POST", "AC_AMN_DNS"):
            rules = [r[3] for r in ac.amnezia_rules(amn_cfg()) if r[2] == chain]
            returns = [r for r in rules if r[-1] == "RETURN"]
            self.assertEqual(rules[:len(returns)], returns)
            self.assertEqual([r[1] for r in returns], ["172.29.172.0/24", "172.31.251.0/24"])
        self.assertEqual(ac.amnezia_rules(cfg()), [])

    def test_client_dns_goes_to_forwarder_on_bridge_gateway(self):
        rules = ac.amnezia_rules(amn_cfg())
        dnat = [r[3] for r in rules if r[2] == "AC_AMN_DNS" and r[3][-1] != "RETURN"]
        self.assertEqual(len(dnat), 2)
        for rule in dnat:
            self.assertEqual(rule[-2:], ["--to-destination", f"172.31.251.1:{ac.DNS_PORT}"])
            self.assertEqual(rule[rule.index("--match-set") - 1], "!")  # company DNS is reached directly
        accept = [r[3] for r in rules if r[2] == "AC_DNS_IN"]
        self.assertTrue(all(r[-1] == "ACCEPT" and str(ac.DNS_PORT) in r for r in accept))
        self.assertIn(("iptables", "nat", "PREROUTING", "AC_AMN_DNS"), ac.HOOKS)

    def test_chain_refresh_is_one_restore_input(self):
        with patch.object(ac, "run") as run:
            ac.amnezia_chains(amn_cfg())
        args, kwargs = run.call_args
        self.assertEqual(args[0][:1], ["iptables-restore"])
        self.assertIn("--noflush", args[0])
        text = kwargs["input"]
        self.assertTrue(text.startswith("*mangle\n:AC_AMN_ROUTE - [0:0]\n:AC_AMN_POST - [0:0]\n"))
        self.assertIn("*nat\n:AC_AMN_DNS - [0:0]\n", text)
        self.assertIn("*filter\n:AC_DNS_IN - [0:0]\n", text)
        self.assertEqual(text.count("COMMIT"), 3)

    def test_all_guards_hooked_before_any_marking(self):
        order = []
        def ensure(tool, table, chain, rule, **kwargs):
            if kwargs.get("insert"):
                order.append(rule[-1])
        with patch.object(ac.Path, "is_dir", return_value=True), patch.object(ac, "ensure_ip_rule"), \
             patch.object(ac, "run", return_value=done("dev ocac0")), \
             patch.object(ac, "ensure_rule", side_effect=ensure):
            ac.attach(amn_cfg(True))
        self.assertEqual(order[:3], ["AC_POST", "AC_V6", "AC_AMN_POST"])
        self.assertEqual(sorted(order[-2:]), ["AC_AMN_ROUTE", "AC_ROUTE"])
        self.assertEqual(len(order), len(ac.HOOKS))

    def test_payload_moves_to_managed_bridge_and_preserves_settings(self):
        before = amn_original()
        payload = ac.amnezia_payload(before, "1.1.1.1")
        self.assertEqual(payload["Env"], ["AWG=1"])
        self.assertEqual(payload["HostConfig"]["PortBindings"], before["HostConfig"]["PortBindings"])
        self.assertEqual(payload["HostConfig"]["NetworkMode"], ac.AMN_NET)
        self.assertEqual(payload["HostConfig"]["RestartPolicy"]["Name"], "no")
        self.assertTrue(ac.amnezia_managed(amn_managed()))
        self.assertFalse(ac.amnezia_managed(before))

    def test_extra_networks_keep_static_ip_and_drop_generated_alias(self):
        self.assertEqual(ac.extra_networks(amn_original(), ()),
                         [("amnezia-dns-net", {"IPAMConfig": {"IPv4Address": "172.29.172.2"}, "Aliases": ["awg"]})])

    def test_snapshot_replacement_keeps_container_filesystem(self):
        calls = []
        def api(method, path, data=None, **kw):
            calls.append((method, path, data))
            if path.startswith("/commit"):
                return {"Id": "sha256:snapshot"}
            return {"Id": "new-container"} if path.startswith("/containers/create") else None
        with patch.object(ac, "api", side_effect=api), patch.object(ac, "save"), \
             patch.object(ac, "stop_container"), patch.object(ac, "start_container"), \
             patch.object(ac, "inspect", return_value={"State": {"Running": True}}), patch("sys.stdout"):
            ac.replace_container(amn_cfg(), amn_original(), {"Image": "sha256:awg"}, name="amnezia-awg",
                                 ready=lambda _: True, snapshot=True)
        paths = [c[1] for c in calls]
        commit = next(i for i, p in enumerate(paths) if p.startswith("/commit"))
        create = next(i for i, p in enumerate(paths) if p.startswith("/containers/create"))
        self.assertLess(commit, create)
        self.assertEqual(calls[create][2]["Image"], "sha256:snapshot")
        self.assertFalse(any(m == "DELETE" for m, *_ in calls))
        self.assertTrue(any("rename?name=ac-backup-" in p for p in paths))

    def test_add_while_on_hooks_guards_before_replacing(self):
        state = amn_cfg(True)
        state["amnezia"]["containers"] = {}
        events = []
        with patch.object(ac, "inspect", return_value=amn_original()), patch.object(ac, "preflight_amnezia", return_value=[]), \
             patch.object(ac, "atomic"), patch.object(ac, "save"), \
             patch.object(ac, "attach", side_effect=lambda *a, **k: events.append(("attach", k))), \
             patch.object(ac, "dns_up", side_effect=lambda *a: events.append(("dns", {}))), \
             patch.object(ac, "replace_container", side_effect=lambda *a, **k: events.append(("replace", {}))), \
             patch.object(ac, "wait_connected"), patch.object(ac, "test_upstream", return_value=ref()), \
             patch.object(ac, "test_amnezia"), patch("sys.stdout"):
            ac.amnezia_add(state, AddArgs())
        self.assertEqual(events, [("attach", {"connected": False}), ("dns", {}), ("replace", {})])

    def test_failed_add_forgets_container(self):
        state = cfg(False)
        state["amnezia"] = {"subnet": "172.31.251.0/24", "gateway": "172.31.251.1", "containers": {}}
        with patch.object(ac, "inspect", return_value=amn_original()), patch.object(ac, "preflight_amnezia", return_value=[]), \
             patch.object(ac, "atomic"), patch.object(ac, "save"), \
             patch.object(ac, "replace_container", side_effect=ac.Error("create failed")):
            with self.assertRaises(ac.Error):
                ac.amnezia_add(state, AddArgs())
        self.assertEqual(state["amnezia"]["containers"], {})

    def test_supervisor_stops_unmanaged_container_only_while_on(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled), patch.object(ac, "inspect", return_value=amn_original()), \
                 patch.object(ac, "stop_container") as stop, patch.object(ac, "start_container") as start, \
                 patch("sys.stderr"):
                ac.supervise_amnezia(amn_cfg(enabled), {})
            self.assertEqual(stop.called, enabled)
            start.assert_not_called()

    def dns_test(self, public):
        commands = []
        def run(args, **kwargs):
            commands.append(args)
            if "route" in args:
                return done(json.dumps([{"gateway": "172.31.251.1"}]))
            if "A" in args:
                return done(reply("NOERROR", answers=1))
            return done(COMPANY_SOA if "@10.53.0.1" in args else public)
        with patch.object(ac, "inspect", return_value=amn_managed()), patch.object(ac, "run", side_effect=run), \
             patch("sys.stdout"):
            ac.test_amnezia(amn_cfg(True), "amnezia-awg", ref())
        return commands

    def test_dns_test_runs_in_container_namespace(self):
        commands = self.dns_test(COMPANY_SOA)
        self.assertTrue(all(c[:4] == ["nsenter", "-t", "4242", "-n"] for c in commands))
        self.assertTrue(any("@10.53.0.1" in c for c in commands))  # straight to company DNS

    def test_public_answer_for_company_name_fails(self):
        with self.assertRaises(ac.Error) as raised:
            self.dns_test(PUBLIC_SOA)
        self.assertIn("did not get company DNS's answer", str(raised.exception))

    def test_recover_settles_registration(self):
        for kind, committed, expected in [("amnezia-add", True, True), ("amnezia-add", False, None),
                                          ("amnezia-remove", True, None), ("amnezia-remove", False, True)]:
            with self.subTest(kind=kind, committed=committed):
                state = amn_cfg(ready=False)
                ac.settle_amnezia(state, "amnezia-awg", kind, committed=committed)
                entry = state["amnezia"]["containers"].get("amnezia-awg")
                self.assertEqual(entry and entry["ready"], expected)


class Transactions(unittest.TestCase):
    def test_managed_clone_preserves_settings_and_mounts(self):
        before = original()
        cloned = ac.managed_payload(before, "1.1.1.1")
        self.assertEqual(cloned["Env"], before["Config"]["Env"])
        self.assertEqual(cloned["HostConfig"]["Binds"], before["HostConfig"]["Binds"])
        self.assertEqual(cloned["HostConfig"]["CgroupParent"], ac.SLICE)
        self.assertEqual(cloned["HostConfig"]["RestartPolicy"]["Name"], "no")
        self.assertEqual(cloned["Labels"]["com.centurylinklabs.watchtower.enable"], "false")
        self.assertEqual(cloned["Image"], before["Image"])
        self.assertNotIn(ac.LABEL, before["Config"]["Labels"])

    def test_failed_recreate_restores_old_container(self):
        calls = []
        state = cfg()
        def api(method, path, data=None, **kw):
            calls.append((method, path, data))
            if path.startswith("/containers/create"):
                raise ac.Error("create failed")
        with patch.object(ac, "api", side_effect=api), patch.object(ac, "save"), \
             patch.object(ac, "stop_container"), patch.object(ac, "start_container") as start:
            with self.assertRaises(ac.Error):
                ac.replace_container(state, original(), {})
        self.assertNotIn("transition", state)
        start.assert_called_once_with(original()["Id"])
        self.assertEqual(calls[-1][2], {"RestartPolicy": {"Name": "always"}})

    def test_failed_activation_restores_direct_mode(self):
        state = cfg(False)
        with patch.object(ac, "run"), patch.object(ac, "require_managed"), \
             patch.object(ac, "ensure_tunnel"), patch.object(ac, "test_upstream", side_effect=ac.Error("unreachable")), \
             patch.object(ac, "detach") as detach, patch.object(ac, "set_dns") as dns, patch.object(ac, "stop_tunnel") as stop, \
             patch.object(ac, "dns_down") as forwarder, patch("sys.stderr"):
            with self.assertRaises(ac.Error):
                ac.toggle(state, True)
        detach.assert_called_once()
        dns.assert_called_once_with(state, False)
        forwarder.assert_called_once()
        stop.assert_called_once()
        self.assertFalse(state["enabled"])

    def test_failed_recheck_while_on_does_not_fail_open(self):
        with patch.object(ac, "run"), patch.object(ac, "require_managed"), \
             patch.object(ac, "ensure_tunnel", side_effect=ac.SessionError("expired")), \
             patch.object(ac, "detach") as detach, patch.object(ac, "stop_tunnel") as stop:
            with self.assertRaises(ac.Error):
                ac.toggle(cfg(True), True)
        detach.assert_not_called()
        stop.assert_not_called()

    def test_off_mode_test_cleans_up_even_on_tunnel_start_failure(self):
        with patch.object(ac, "ensure_tunnel", side_effect=ac.SessionError("no session")), \
             patch.object(ac, "stop_tunnel") as stop:
            with self.assertRaises(ac.Error):
                ac.test_command(cfg())
        stop.assert_called_once()


class Controller(unittest.TestCase):
    class ImmediateStop:
        def wait(self, timeout):
            return True

        def set(self):
            pass

    def serve(self, state, start_tunnel=True):
        events = []
        def action(name):
            return lambda *a, **k: events.append(name)
        with patch.object(ac, "load", return_value=state), \
             patch.object(ac, "require_managed", return_value=original()), \
             patch.object(ac.threading, "Event", return_value=self.ImmediateStop()), \
             patch.object(ac.signal, "signal"), \
             patch.object(ac, "start_tunnel", side_effect=lambda *a: events.append("tunnel") or start_tunnel), \
             patch.object(ac, "attach", side_effect=lambda *a, **k: events.append(("guard", k))), \
             patch.object(ac, "start_container", side_effect=action("start")), \
             patch.object(ac, "set_dns", side_effect=action("dns")), \
             patch.object(ac, "notify_ready", side_effect=action("ready")), \
             patch.object(ac, "stop_container", side_effect=action("stop")), \
             patch.object(ac, "detach", side_effect=action("detach")), \
             patch.object(ac, "dns_up", side_effect=action("dns_up")), \
             patch.object(ac, "dns_down", side_effect=action("dns_down")), \
             patch.object(ac, "stop_tunnel", side_effect=action("stop_tunnel")), \
             patch.object(ac, "supervise_amnezia", side_effect=lambda *a: events.append("amnezia") or {}), \
             patch("sys.stderr"):
            ac.serve()
        return events

    def test_boot_protection_precedes_container_start_and_stop_precedes_cleanup(self):
        events = self.serve(cfg(True))
        guard = events.index(("guard", {"connected": False}))
        self.assertLess(events.index("tunnel"), guard)
        self.assertLess(guard, events.index("start"))
        self.assertLess(guard, events.index("amnezia"))
        self.assertLess(events.index("tunnel"), events.index("dns_up"))  # the probe address exists first
        self.assertLess(events.index("dns_up"), guard)  # redirected lookups find dnsmasq listening
        self.assertLess(events.index("stop"), events.index("detach"))
        self.assertLess(events.index("detach"), events.index("dns_down"))
        self.assertLess(events.index("dns_down"), events.index("stop_tunnel"))

    def test_expired_session_still_starts_outline_behind_guards(self):
        events = self.serve(cfg(True), start_tunnel=False)
        self.assertLess(events.index(("guard", {"connected": False})), events.index("start"))


class Gateway(unittest.TestCase):
    def test_split_list_dns_and_domains_from_openconnect(self):
        gw = ac.gateway_from_env(SPLIT_ENV)
        self.assertEqual(gw["networks"], ["10.0.0.0/8", "172.16.0.0/16"])  # host bits cleared, junk skipped
        self.assertFalse(gw["full"])
        self.assertEqual(gw["excluded"], ["10.9.0.0/16"])  # 0.0.0.0/32 is Cisco's local-LAN marker
        self.assertEqual(gw["dns"], ["10.53.0.1", "10.53.0.2"])
        self.assertEqual(gw["domains"], ["corp.example.com", "other.example", "a.example", "b.example"])

    def test_no_split_list_means_everything(self):
        gw = ac.gateway_from_env({"INTERNAL_IP4_DNS": "10.0.0.53"})
        self.assertTrue(gw["full"])
        self.assertEqual(gw["networks"], ["0.0.0.0/1", "128.0.0.0/1"])
        zero = {"CISCO_SPLIT_INC": "1", "CISCO_SPLIT_INC_0_ADDR": "0.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "0"}
        self.assertEqual(ac.gateway_from_env(zero)["networks"], ["0.0.0.0/1", "128.0.0.0/1"])  # no /0 in the set

    def test_set_is_replaced_in_one_swap(self):
        gw = gateway(networks=["10.0.0.0/8", "10.1.0.0/16"], excluded=["10.1.0.0/16"], dns=["10.53.0.1"])
        with patch.object(ac, "local_networks", return_value=["10.0.0.0/24"]), patch.object(ac, "run") as run:
            ac.fill_set(gw)
        self.assertEqual(run.call_args.args[0], ["ipset", "restore"])
        lines = run.call_args.kwargs["input"].splitlines()
        self.assertEqual(lines[:3], ["create acchain hash:net family inet -exist",
                                     "create acchain-new hash:net family inet -exist", "flush acchain-new"])
        self.assertIn("add acchain-new 10.0.0.0/8", lines)
        self.assertIn("add acchain-new 10.53.0.1/32", lines)  # company DNS always goes through the tunnel
        self.assertIn("add acchain-new 10.1.0.0/16 nomatch", lines)
        self.assertIn("add acchain-new 10.0.0.0/24 nomatch", lines)  # A's own LAN keeps its route
        self.assertNotIn("add acchain-new 10.1.0.0/16", lines)
        self.assertEqual(lines[-2:], ["swap acchain-new acchain", "destroy acchain-new"])

    def test_unknown_gateway_leaves_set_empty(self):
        with patch.object(ac, "run") as run:
            ac.fill_set(None)
        self.assertFalse(any(line.startswith("add ") for line in run.call_args.kwargs["input"].splitlines()))

    def test_membership_follows_most_specific_prefix(self):
        gw = gateway(networks=["10.0.0.0/8"], excluded=["10.9.0.0/16"], dns=["192.0.2.53"])
        with patch.object(ac, "local_networks", return_value=["10.0.0.0/24"]):
            self.assertTrue(ac.in_company(gw, "10.5.5.5"))
            self.assertFalse(ac.in_company(gw, "10.9.1.1"))
            self.assertFalse(ac.in_company(gw, "10.0.0.7"))
            self.assertTrue(ac.in_company(gw, "192.0.2.53"))
            self.assertFalse(ac.in_company(gw, "1.1.1.1"))

    def test_local_networks_skip_tunnel_and_default(self):
        rows = [{"dst": "10.0.0.0/24", "dev": "eth0"}, {"dst": "169.254.169.254", "dev": "eth0"},
                {"dst": "default", "dev": "eth0"}, {"dst": "10.8.0.0/24", "dev": "ocac0"},
                {"dst": "172.17.0.0/16", "dev": "docker0"}]
        with patch.object(ac, "run", return_value=done(json.dumps(rows))):
            self.assertEqual(ac.local_networks(), ["10.0.0.0/24", "169.254.169.254/32", "172.17.0.0/16"])


class CompanyDns(unittest.TestCase):
    def test_company_domains_go_to_company_dns_from_the_probe_address(self):
        state = dict(cfg(), domains=["extra.example"])
        text = ac.dns_servers_text(state, gateway())
        self.assertEqual(text.splitlines(), [
            "server=/corp.example.com/extra.example/10.53.0.1@198.18.254.2",
            "server=/corp.example.com/extra.example/10.53.0.2@198.18.254.2"])

    def test_without_company_dns_names_are_answered_locally_not_publicly(self):
        self.assertEqual(ac.dns_servers_text(cfg(), gateway(dns=[])), "server=/corp.example.com/\n")
        self.assertNotIn("server=", ac.dns_servers_text(cfg(), gateway(domains=[])))
        self.assertNotIn("server=", ac.dns_servers_text(cfg(), None))

    def test_forwarder_configuration(self):
        conf = ac.dns_conf(cfg()).splitlines()
        for line in (f"port={ac.DNS_PORT}", "listen-address=127.0.0.1", "bind-dynamic", "no-resolv", "no-hosts",
                     "user=nobody", "server=1.1.1.1", f"servers-file={ac.DNS_SERVERS}"):
            self.assertIn(line, conf)
        self.assertNotIn("listen-address=172.31.251.1", conf)
        self.assertIn("listen-address=172.31.251.1", ac.dns_conf(amn_cfg()).splitlines())

    def test_new_configuration_restarts_otherwise_reloads(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "DNS_CONF", Path(directory) / "dnsmasq.conf"), \
             patch.object(ac, "read_gateway", return_value=gateway()), patch.object(ac, "write_dns_servers"), \
             patch.object(ac, "run") as run:
            ac.dns_up(cfg())
            ac.dns_up(cfg())
            ac.dns_up(amn_cfg())
        verbs = [call.args[0][1] for call in run.call_args_list]
        self.assertEqual(verbs, ["restart", "reload-or-restart", "restart"])

    def test_forwarder_unit(self):
        unit = ac.unit_texts()[ac.DNS_SERVICE]
        self.assertIn("Type=forking", unit)  # ready once its sockets are bound
        self.assertIn(f"PIDFile={ac.DNS_PID}", unit)
        self.assertIn("ExecReload=/bin/kill -HUP $MAINPID", unit)  # re-reads the servers file
        self.assertIn(f"--conf-file={ac.DNS_CONF}", unit)
        self.assertNotIn("[Install]", unit)  # the controller starts it only while ON

    def test_domains_can_be_added_and_removed(self):
        state = cfg(True)
        args = lambda action, name: type("Args", (), {"action": action, "name": name})()  # noqa: E731
        with patch.object(ac, "save"), patch.object(ac, "dns_up") as up, \
             patch.object(ac, "read_gateway", return_value=gateway()), patch("sys.stdout"):
            ac.domain_command(state, args("add", "Extra.Example."))
            self.assertEqual(state["domains"], ["extra.example"])
            with self.assertRaises(ac.Error):
                ac.domain_command(state, args("remove", "corp.example.com"))  # the gateway's own
            with self.assertRaises(ac.Error):
                ac.domain_command(state, args("add", "not a domain"))
            ac.domain_command(state, args("remove", "extra.example"))
        self.assertEqual(state["domains"], [])
        self.assertEqual(up.call_count, 2)

    def test_domain_names(self):
        self.assertEqual(ac.clean_domain(" Corp.Example.COM. "), "corp.example.com")
        for value in ("", "two words", "-bad.example", "a..b", "x" * 64 + ".example"):
            with self.subTest(value=value), self.assertRaises(ac.Error):
                ac.clean_domain(value)


class Checks(unittest.TestCase):
    def test_reply_parsing(self):
        self.assertEqual(ac.soa_view(COMPANY_SOA), ["NOERROR", [["dc1.corp.example.com", "hostmaster.corp.example.com"]]])
        self.assertEqual(ac.soa_view(reply("NXDOMAIN")), ["NXDOMAIN", []])
        self.assertIsNone(ac.soa_view(TIMEOUT))
        self.assertIs(ac.resolved(reply("NOERROR", answers=2)), True)
        self.assertEqual(ac.resolved(reply("SERVFAIL")), "SERVFAIL")
        self.assertEqual(ac.resolved(TIMEOUT), "no reply")

    def upstream(self, replies, gw=None, state=None):
        asked = []
        def run(args, **kwargs):
            asked.append(args)
            return done(replies.get(next(a[1:] for a in args if a.startswith("@")), TIMEOUT))
        with patch.object(ac, "read_gateway", return_value=gw or gateway()), \
             patch.object(ac, "local_networks", return_value=[]), patch.object(ac, "run", side_effect=run), \
             patch("sys.stdout"):
            return ac.test_upstream(state or cfg()), asked

    def test_first_answering_company_server_through_the_tunnel(self):
        result, asked = self.upstream({"10.53.0.2": COMPANY_SOA})
        self.assertEqual(result["server"], "10.53.0.2")
        self.assertTrue(result["compare"] and result["intercepted"])
        self.assertTrue(all(args[args.index("-b") + 1] == "198.18.254.2" for args in asked))
        self.assertTrue(all("corp.example.com" in args and "SOA" in args for args in asked))

    def test_silent_company_dns_fails(self):
        with self.assertRaises(ac.Error) as raised:
            self.upstream({})
        self.assertIn("did not answer through the tunnel", str(raised.exception))

    def test_without_company_dns_or_domains(self):
        result, asked = self.upstream({}, gateway(dns=[]))
        self.assertIsNone(result["server"])
        self.assertEqual(asked, [])
        result, _ = self.upstream({"10.53.0.1": reply("REFUSED")}, gateway(domains=[]))
        self.assertEqual(result["server"], "10.53.0.1")  # any reply proves the path
        self.assertFalse(result["compare"])

    def test_company_resolver_is_not_redirected(self):
        result, _ = self.upstream({"10.53.0.1": COMPANY_SOA}, state=dict(cfg(), dns="10.53.0.1"))
        self.assertFalse(result["intercepted"])

    def test_views(self):
        company = ref()["view"]
        with patch("sys.stdout"):
            ac.check_views("Outline", cfg(), ref(), company, company, True)
            ac.check_views("Outline", cfg(), ref(intercepted=False), company, ["NXDOMAIN", []], True)
            ac.check_views("Outline", cfg(), ref(compare=False), None, None, True)
        for direct, public, other in ((None, company, True), ("ETIMEOUT", company, True),
                                      (company, ["NXDOMAIN", []], True), (company, company, "SERVFAIL")):
            with self.subTest(direct=direct, public=public, other=other), self.assertRaises(ac.Error):
                ac.check_views("Outline", cfg(), ref(), direct, public, other)

    def test_container_check_runs_in_outline(self):
        company = ref()["view"]
        output = done("noise\n" + json.dumps([company, company, True]) + "\n")
        with patch.object(ac, "require_managed"), patch.object(ac, "test_resolver") as resolver, \
             patch.object(ac, "docker_exec", return_value=output) as run, patch("sys.stdout"):
            ac.test_container(cfg(), ref())
        resolver.assert_called_once()
        node, flag, script = run.call_args.args[1]
        self.assertEqual((node, flag), ("node", "-e"))
        self.assertIn(json.dumps(["10.53.0.1", "1.1.1.1", "corp.example.com", ac.PUBLIC_NAME]), script)
        self.assertNotIn("ARGS", script)
        bad = done(json.dumps([company, ["NXDOMAIN", []], True]) + "\n")
        with patch.object(ac, "require_managed"), patch.object(ac, "test_resolver"), \
             patch.object(ac, "docker_exec", return_value=bad), self.assertRaises(ac.Error):
            ac.test_container(cfg(), ref())

    def test_local_forwarder_must_match_company_dns(self):
        def run(args, **kwargs):
            self.assertIn("127.0.0.1", " ".join(args))
            self.assertEqual(args[args.index("-p") + 1], str(ac.DNS_PORT))
            return done(reply("NOERROR", answers=1) if "A" in args else PUBLIC_SOA)
        with patch.object(ac, "run", side_effect=run), self.assertRaises(ac.Error):
            ac.test_resolver(cfg(), ref())


class FilesAndUnits(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "POSIX file modes")
    def test_private_atomic_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "secret"
            ac.atomic(path, "private")
            self.assertEqual(path.read_text(), "private")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            ac.atomic(path, "replacement")
            self.assertEqual(len(list(Path(directory).iterdir())), 1)

    def test_atomic_replace_leaves_no_temporary_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state"
            ac.atomic(path, "one")
            ac.atomic(path, "two")
            self.assertEqual(path.read_text(), "two")
            self.assertEqual([p.name for p in Path(directory).iterdir()], ["state"])

    def test_controller_unit(self):
        controller = ac.unit_texts()[ac.SERVICE]
        self.assertIn("Type=notify", controller)
        self.assertIn("anyconnectchain.slice", controller)
        self.assertIn("WantedBy=multi-user.target docker.service", controller)
        self.assertIn("PartOf=docker.service", controller)
        self.assertNotIn("-", ac.SLICE.removesuffix(".slice"))  # a dash would nest the slice

    def test_session_expiry_from_journal(self):
        log = "Connected as 10.8.0.5\nSession authentication will expire at Tue Dec  1 08:00:00 2026\n"
        with patch.object(ac, "run", return_value=done(log)):
            self.assertEqual(ac.session_expiry(), "Tue Dec  1 08:00:00 2026")
        with patch.object(ac, "run", return_value=done("")):
            self.assertIsNone(ac.session_expiry())

    def test_help_without_root(self):
        result = subprocess.run([sys.executable, str(SOURCE), "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("login", result.stdout)
        self.assertNotIn("_vpnc", result.stdout)
        self.assertNotIn("==SUPPRESS==", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
