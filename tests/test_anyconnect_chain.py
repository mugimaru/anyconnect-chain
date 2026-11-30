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
            "server": SERVER, "useragent": None, "dns": "1.1.1.1", "expected_exit": None}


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
             patch.object(ac, "test_upstream", return_value="198.51.100.7"), patch.object(ac, "save"), \
             patch.object(ac, "stop_tunnel"), patch("sys.stdout"):
            ac.login(cfg(), type("Args", (), {"expected_exit_ip": None})())
        self.assertEqual(events, ["save session", "log off", "connect"])

    def test_same_cookie_restarts_without_logging_off(self):
        calls = []
        with patch.object(ac, "load_session", return_value=session()), \
             patch.object(ac, "read_session", return_value=session()), patch.object(ac, "atomic"), \
             patch.object(ac, "run", side_effect=lambda args, **k: calls.append(args) or done()), \
             patch.object(ac, "end_session") as end, \
             patch.object(ac, "ensure_tunnel", return_value={"address": "10.8.0.5"}), \
             patch.object(ac, "test_upstream", return_value="198.51.100.7"), patch.object(ac, "save"), \
             patch.object(ac, "stop_tunnel"), patch("sys.stdout"):
            ac.login(cfg(), type("Args", (), {"expected_exit_ip": None})())
        end.assert_not_called()
        self.assertIn(["systemctl", "stop", ac.TUN_SERVICE], calls)

    def test_failed_login_while_on_keeps_guards(self):
        with patch.object(ac, "load_session", return_value=None), \
             patch.object(ac, "read_session", return_value=session()), patch.object(ac, "atomic"), \
             patch.object(ac, "end_session"), \
             patch.object(ac, "ensure_tunnel", side_effect=ac.SessionError("rejected")), \
             patch.object(ac, "stop_tunnel") as stop, patch.object(ac, "detach") as detach, patch.object(ac, "save") as save:
            with self.assertRaises(ac.SessionError):
                ac.login(cfg(True), type("Args", (), {"expected_exit_ip": None})())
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
    ENV = {"reason": "connect", "TUNDEV": "ocac0", "INTERNAL_IP4_ADDRESS": "10.8.0.5",
           "INTERNAL_IP4_MTU": "1390", "VPNGATEWAY": "203.0.113.5"}

    def connect(self, env):
        calls = []
        def run(args, **kwargs):
            calls.append((args, kwargs.get("input")))
            return done()
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "LINK", Path(directory) / "link.json"), \
             patch.object(ac, "run", side_effect=run), \
             patch.object(ac, "atomic", side_effect=lambda *a, **k: calls.append((["write link"], None))), \
             patch("sys.stdout"):
            ac.vpnc(cfg(), env)
        return calls

    def test_connect_configures_only_the_tunnel(self):
        calls = self.connect(self.ENV)
        commands = [" ".join(args) for args, _ in calls]
        self.assertTrue(all("ocac0" in c or c.startswith("iptables-restore") or c == "write link" for c in commands))
        self.assertFalse(any(" main" in c or "resolv" in c for c in commands))
        self.assertIn("ip route replace default dev ocac0 metric 10 table 20879", commands)

    def test_vpn_address_is_primary_and_nat_precedes_route(self):
        commands = [" ".join(args) for args, _ in self.connect(self.ENV)]
        vpn = commands.index("ip address add 10.8.0.5/32 dev ocac0")
        probe = commands.index("ip address add 198.18.254.2/32 dev ocac0")
        nat = next(i for i, c in enumerate(commands) if c.startswith("iptables-restore"))
        route = commands.index("ip route replace default dev ocac0 metric 10 table 20879")
        self.assertLess(vpn, probe)
        self.assertLess(nat, route)
        self.assertEqual(commands[-1], "write link")  # 'connected' is only reported once routing works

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
             patch.object(ac, "run", side_effect=run):
            ac.tun_up(cfg())
        self.assertFalse(any(args[0] == "iptables-restore" or "-F" in args for args in calls))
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

    def test_only_original_connections_in_stable_group(self):
        mark = ac.table_rules(cfg())[0][3]
        self.assertEqual(mark[mark.index("--path") + 1], "anyconnectchain.slice")
        self.assertEqual(mark[mark.index("--ctdir") + 1], "ORIGINAL")
        self.assertEqual(mark[-1], ac.MARK)

    def test_ipv6_blocked_for_outline_only(self):
        v6 = ac.table_rules(cfg())[2]
        self.assertEqual(v6[0], "ip6tables")
        self.assertIn(ac.SLICE, v6[3])
        self.assertEqual(v6[3][-1], "REJECT")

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
        with patch.object(ac.Path, "is_dir", return_value=True), patch.object(ac, "ensure_ip_rule"), \
             patch.object(ac, "run", return_value=done("1.1.1.1 dev ocac0 table 20879")), \
             patch.object(ac, "ensure_rule", side_effect=ensure):
            ac.attach(cfg())
        self.assertEqual(order[-1], ("OUTPUT", "AC_ROUTE"))
        self.assertEqual(order[0], ("POSTROUTING", "AC_POST"))

    def test_parse_trace_and_expected_ip(self):
        with patch.object(ac, "run", return_value=done("fl=abc\nip=203.0.113.10\n")):
            self.assertEqual(ac.probe(cfg()), "203.0.113.10")
            state = cfg()
            state["expected_exit"] = "203.0.113.11"
            with self.assertRaises(ac.Error):
                ac.probe(state)
        with self.assertRaises(ac.Error):
            ac.trace_ip("an HTML error page")

    def test_dns_follows_configuration(self):
        state = cfg()
        state["dns"] = "10.0.0.53"
        self.assertIn("@10.0.0.53", ac.dig_query(state))
        self.assertEqual(ac.managed_payload(original(), "10.0.0.53")["HostConfig"]["Dns"], ["10.0.0.53"])
        with patch.object(ac, "require_managed"), patch.object(ac, "probe", return_value="203.0.113.10"), \
             patch.object(ac, "docker_exec", return_value=done("UDP_DNS_OK\n")) as run, patch("sys.stdout"):
            ac.test_container(state, "203.0.113.10")
        script = run.call_args.args[1][2]
        self.assertIn('s.send(q,53,"10.0.0.53")', script)
        self.assertIn("076578616d706c6503636f6d00", script)  # example.com


class Amnezia(unittest.TestCase):
    def test_guard_is_postrouting_by_source_without_mark(self):
        rules = ac.amnezia_rules(amn_cfg())
        post = [r for r in rules if r[2] == "AC_AMN_POST"]
        self.assertEqual(post[-1][3][-2:], ["-j", "DROP"])
        self.assertIn("172.31.251.0/24", post[-1][3])
        self.assertNotIn("--mark", post[-1][3])
        self.assertIn(("iptables", "mangle", "POSTROUTING", "AC_AMN_POST"), ac.HOOKS)

    def test_mark_only_original_forwarded_traffic_from_managed_bridge(self):
        mark = [r for r in ac.amnezia_rules(amn_cfg()) if r[2] == "AC_AMN_ROUTE"][-1][3]
        self.assertEqual(mark[mark.index("-i") + 1], ac.AMN_BRIDGE)
        self.assertEqual(mark[mark.index("--ctdir") + 1], "ORIGINAL")
        self.assertEqual(mark[-1], ac.MARK)

    def test_bridge_exclusions_precede_actions(self):
        for chain in ac.AMN_CHAINS:
            rules = [r[3] for r in ac.amnezia_rules(amn_cfg()) if r[2] == chain]
            self.assertEqual([r[1] for r in rules[:-1]], ["172.29.172.0/24", "172.31.251.0/24"])
            self.assertTrue(all(r[-1] == "RETURN" for r in rules[:-1]))
        self.assertEqual(ac.amnezia_rules(cfg()), [])

    def test_chain_refresh_is_one_restore_transaction(self):
        with patch.object(ac, "run") as run:
            ac.amnezia_chains(amn_cfg())
        args, kwargs = run.call_args
        self.assertEqual(args[0][:1], ["iptables-restore"])
        self.assertIn("--noflush", args[0])
        self.assertTrue(kwargs["input"].startswith("*mangle\n:AC_AMN_ROUTE - [0:0]\n:AC_AMN_POST - [0:0]\n"))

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
        self.assertEqual(sorted(order[3:]), ["AC_AMN_ROUTE", "AC_ROUTE"])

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
             patch.object(ac, "replace_container", side_effect=lambda *a, **k: events.append(("replace", {}))), \
             patch.object(ac, "wait_connected"), patch.object(ac, "test_upstream", return_value="203.0.113.10"), \
             patch.object(ac, "test_amnezia"), patch("sys.stdout"):
            ac.amnezia_add(state, AddArgs())
        self.assertEqual(events, [("attach", {"connected": False}), ("replace", {})])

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

    def test_egress_test_runs_in_container_namespace(self):
        commands = []
        def run(args, **kwargs):
            commands.append(args)
            if "route" in args:
                return done(json.dumps([{"gateway": "172.31.251.1"}]))
            if args[4] == "curl":
                return done("ip=203.0.113.10\n")
            return done()  # no DNS answer
        with patch.object(ac, "inspect", return_value=amn_managed()), patch.object(ac, "run", side_effect=run):
            with self.assertRaises(ac.Error) as raised:
                ac.test_amnezia(amn_cfg(True), "amnezia-awg", "203.0.113.10")
        self.assertIn("UDP DNS", str(raised.exception))
        self.assertTrue(all(c[:4] == ["nsenter", "-t", "4242", "-n"] for c in commands))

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
             patch("sys.stderr"):
            with self.assertRaises(ac.Error):
                ac.toggle(state, True)
        detach.assert_called_once()
        dns.assert_called_once_with(state, False)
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
        self.assertLess(events.index("stop"), events.index("detach"))
        self.assertLess(events.index("detach"), events.index("stop_tunnel"))

    def test_expired_session_still_starts_outline_behind_guards(self):
        events = self.serve(cfg(True), start_tunnel=False)
        self.assertLess(events.index(("guard", {"connected": False})), events.index("start"))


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
