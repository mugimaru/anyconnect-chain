"""Regression tests: run on any Python 3.10+ host, without root, Docker or openconnect."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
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
BRIDGE = {"network": "amnezia-dns-net", "interface": "br-0123456789ab", "subnet": "172.29.172.0/24",
          "gateway": "172.29.172.1"}


def done(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def cfg(enabled=False):
    return {"version": ac.VERSION, "enabled": enabled, "container": "amnezia-awg2", "bridges": [dict(BRIDGE)],
            "probe": "198.18.254.2", "server": SERVER, "authgroup": None, "useragent": None, "dns": "1.1.1.1",
            "domains": []}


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
    result = {"server": "10.53.0.1", "domain": "corp.example.com", "compare": True,
              "view": ["NOERROR", ["hostmaster.corp.example.com"]]}
    result.update(changes)
    return result


def reply(status, soa=None, answers=0, rname="hostmaster.corp.example.com"):
    """Enough of dig's output for the parser, in dig's layout."""
    text = (f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4321\n"
            f";; flags: qr rd ra; QUERY: 1, ANSWER: {answers or int(bool(soa))}, AUTHORITY: 0, ADDITIONAL: 1\n"
            # The question line once ran into the next line's ";; ANSWER".
            ";; QUESTION SECTION:\n;corp.example.com.\t\tIN\tSOA\n\n")
    if soa:
        text += f";; ANSWER SECTION:\ncorp.example.com.\t3600\tIN\tSOA\t{soa}. {rname}. 42 900 600 86400 3600\n"
    return text


TIMEOUT = ";; connection timed out; no servers could be reached\n"
COMPANY_SOA = reply("NOERROR", "dc1.corp.example.com")
# Active Directory: each domain controller names itself as the primary server.
SECOND_DC_SOA = reply("NOERROR", "dc2.corp.example.com")
PUBLIC_SOA = reply("NOERROR", "ns1.public-dns.example", rname="dns-admin.public-dns.example")


def session():
    return {"cookie": COOKIE, "url": SERVER, "resolve": "vpn.example.com:203.0.113.5",
            "fingerprint": "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", "saved": 1700000000}


def only_vpn(name):
    """inspect() on a host without Amnezia's resolver container."""
    if name == "amnezia-dns":
        raise ac.DockerError("missing", 404)
    return container()


def container(**changes):
    item = {"Id": "fedcba9876543210", "Name": "/amnezia-awg2",
            "HostConfig": {"NetworkMode": "amnezia-dns-net"},
            "NetworkSettings": {"Networks": {"amnezia-dns-net": {"IPAddress": "172.29.172.2"}}},
            "State": {"Running": True, "Pid": 4242}}
    item.update(changes)
    return item


NETWORKS = {
    "amnezia-dns-net": {"Name": "amnezia-dns-net", "Id": "0123456789abcdef0123", "Driver": "bridge", "Options": {},
                        "IPAM": {"Config": [{"Subnet": "172.29.172.0/24", "Gateway": "172.29.172.1"},
                                            {"Subnet": "fd00::/64"}]}},
    "bridge": {"Name": "bridge", "Id": "aaaaaaaaaaaaaaaa", "Driver": "bridge",
               "Options": {"com.docker.network.bridge.name": "docker0"},
               "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}},
    "host": {"Name": "host", "Id": "bbbbbbbbbbbb", "Driver": "host", "IPAM": {"Config": []}},
}


def docker_api(path, **kwargs):
    if path.startswith("/networks/"):
        return NETWORKS[path.rsplit("/", 1)[1]]
    raise AssertionError(path)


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
        state = dict(cfg(), useragent="AnyConnect Windows 5.1.2.42")
        self.assertIn("AnyConnect Windows 5.1.2.42", ac.openconnect_args(state, session()))

    def test_tunnel_feeds_cookie_on_stdin_and_execs_openconnect(self):
        kept, executed = [], []
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(ac, "LINK", Path(directory) / "link.json"), \
             patch.object(ac, "load_session", return_value=session()), patch.object(ac, "tun_up"), \
             patch.object(ac, "read_gateway", return_value=gateway()), patch.object(ac, "dns_follow") as follow, \
             patch.object(ac.os, "dup2", side_effect=lambda fd, target: kept.append((os.dup(fd), target))), \
             patch.object(ac.os, "execvp", side_effect=lambda path, args: executed.append(args)):
            (Path(directory) / "link.json").write_text("{}")
            ac.tunnel_exec(cfg())
            self.assertFalse((Path(directory) / "link.json").exists())  # stale link from a killed run
            self.assertIs(follow.call_args.args[2], False)  # not connected yet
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
        with patch.object(ac, "load_session", return_value=session()), \
             patch.object(ac, "read_session", return_value=dict(session(), cookie="NEW")), \
             patch.object(ac, "atomic", side_effect=lambda *a, **k: events.append("save session")), \
             patch.object(ac, "end_session", side_effect=lambda: events.append("log off")), \
             patch.object(ac, "ensure_tunnel", side_effect=lambda c: events.append("connect") or {"address": "10.8.0.5"}), \
             patch.object(ac, "test_upstream", return_value=ref()), \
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
             patch.object(ac, "test_upstream", return_value=ref()), \
             patch.object(ac, "stop_tunnel"), patch("sys.stdout"):
            ac.login(cfg(), type("Args", (), {"auth_file": None})())
        end.assert_not_called()
        self.assertIn(["systemctl", "stop", ac.TUN_SERVICE], calls)

    def test_failed_login_while_on_keeps_blocks(self):
        with patch.object(ac, "load_session", return_value=None), \
             patch.object(ac, "read_session", return_value=session()), patch.object(ac, "atomic"), \
             patch.object(ac, "end_session"), \
             patch.object(ac, "ensure_tunnel", side_effect=ac.SessionError("rejected")), \
             patch.object(ac, "stop_tunnel") as stop, patch.object(ac, "detach") as detach:
            with self.assertRaises(ac.SessionError):
                ac.login(cfg(True), type("Args", (), {"auth_file": None})())
        stop.assert_not_called()
        detach.assert_not_called()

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
            stop.assert_not_called()  # ON: the unreachable routes stay in place

    def test_login_command_names_the_group(self):
        text = ac.login_help("https://vpn.example.com/", "GROUP_A")
        self.assertIn("openconnect-sso --server vpn.example.com --authgroup GROUP_A --authenticate", text)
        self.assertIn("--authgroup GROUP_A --authenticate https://vpn.example.com/", text)
        self.assertNotIn("--authgroup", ac.login_help(SERVER))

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
        self.assertEqual(ac.gateway_from_env(zero)["networks"], ["0.0.0.0/1", "128.0.0.0/1"])


class Routes(unittest.TestCase):
    GW = gateway(networks=["10.0.0.0/8", "10.9.0.0/16"], excluded=["10.9.0.0/16"], dns=["10.53.0.1"])

    def test_company_dns_always_and_excluded_never_routed(self):
        included, excluded = ac.company_routes(self.GW)
        self.assertEqual(included, ["10.0.0.0/8", "10.53.0.1/32"])
        self.assertEqual(excluded, ["10.9.0.0/16"])
        self.assertEqual(ac.company_routes(None), ([], []))

    def test_disconnected_plan_only_blocks(self):
        lines = ac.route_plan(self.GW, connected=False)
        self.assertEqual(lines, ["route replace unreachable 10.0.0.0/8 metric 32760 table 20879",
                                 "route replace unreachable 10.53.0.1/32 metric 32760 table 20879",
                                 "route replace throw 10.9.0.0/16 table 20879"])

    def test_connected_plan_adds_tunnel_routes_in_front_of_blocks(self):
        lines = ac.route_plan(self.GW, connected=True)
        self.assertIn("route replace 10.0.0.0/8 dev ocac0 metric 10 table 20879", lines)
        self.assertIn("route replace unreachable 10.0.0.0/8 metric 32760 table 20879", lines)
        self.assertLess(ac.TUN_METRIC, ac.BLOCK_METRIC)
        self.assertFalse(any("default" in line for line in lines))  # other traffic falls through to A's routes

    def sync(self, gw, connected, table):
        calls = []
        def run(args, **kwargs):
            calls.append((args, kwargs.get("input")))
            return done(json.dumps(table)) if "show" in args else done()
        with patch.object(ac, "run", side_effect=run):
            ac.sync_routes(gw, connected)
        return calls

    def test_connected_sync_adds_first_then_removes_stale_routes(self):
        table = [{"type": "unreachable", "dst": "10.0.0.0/8", "metric": 32760},
                 {"dst": "10.0.0.0/8", "dev": "ocac0", "metric": 10},
                 {"type": "unreachable", "dst": "192.168.50.0/24", "metric": 32760},
                 {"dst": "192.168.50.0/24", "dev": "ocac0", "metric": 10},
                 {"type": "throw", "dst": "10.9.0.0/16"},
                 {"type": "unreachable", "dst": "10.53.0.1", "metric": 32760}]
        calls = self.sync(self.GW, True, table)
        self.assertEqual(calls[0][0], ["ip", "-4", "-batch", "-"])
        self.assertIn("route replace 10.53.0.1/32 dev ocac0 metric 10 table 20879", calls[0][1])
        removed = calls[-1][1].splitlines()
        self.assertEqual(sorted(removed), ["route del 192.168.50.0/24 dev ocac0 metric 10 table 20879",
                                           "route del unreachable 192.168.50.0/24 metric 32760 table 20879"])

    def test_disconnected_sync_never_removes(self):
        calls = self.sync(self.GW, False, [{"dst": "192.168.50.0/24", "dev": "ocac0", "metric": 10}])
        self.assertEqual(len(calls), 1)
        self.assertNotIn("dev ocac0", calls[0][1])

    def test_unknown_gateway_changes_nothing_while_disconnected(self):
        with patch.object(ac, "run") as run:
            ac.sync_routes(None, False)
        run.assert_not_called()


class Link(unittest.TestCase):
    ENV = dict(SPLIT_ENV, reason="connect", TUNDEV="ocac0", INTERNAL_IP4_ADDRESS="10.8.0.5",
               INTERNAL_IP4_MTU="1390", VPNGATEWAY="203.0.113.5")

    def connect(self, env):
        calls = []
        def run(args, **kwargs):
            calls.append((args, kwargs.get("input")))
            return done("[]") if "show" in args else done()
        def write(path, content, *args, **kwargs):
            calls.append((["write " + Path(path).name], content))
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "LINK", Path(directory) / "link.json"), \
             patch.object(ac, "run", side_effect=run), patch.object(ac, "atomic", side_effect=write), \
             patch.object(ac, "read_gateway", return_value=gateway()), \
             patch.object(ac, "write_dns_servers",
                          side_effect=lambda c, gw, connected: calls.append((["write dns-servers"], connected)) or True), \
             patch("sys.stdout"):
            ac.vpnc(cfg(), env)
        return calls

    def test_connect_configures_only_the_tunnel_and_its_table(self):
        calls = self.connect(self.ENV)
        commands = [" ".join(args) for args, _ in calls]
        reads = ("write ", "ip -j", "iptables-restore", "ip -4 -batch", "systemctl try-reload-or-restart")
        changes = [c for c in commands if not c.startswith(reads)]
        self.assertTrue(all("ocac0" in c for c in changes), changes)  # A's own routes and DNS are untouched
        batch = next(text for args, text in calls if args[:3] == ["ip", "-4", "-batch"])
        self.assertTrue(all(line.endswith("table 20879") for line in batch.splitlines()))
        self.assertIn("route replace 10.0.0.0/8 dev ocac0 metric 10 table 20879", batch)
        self.assertIn("route replace throw 10.9.0.0/16 table 20879", batch)
        self.assertIn(f"systemctl try-reload-or-restart {ac.DNS_SERVICE}", commands)

    def test_nat_precedes_routes_and_link_is_written_last(self):
        commands = [" ".join(args) for args, _ in self.connect(self.ENV)]
        gateway_file = commands.index("write gateway.json")
        nat = next(i for i, c in enumerate(commands) if c.startswith("iptables-restore"))
        routes = commands.index("ip -4 -batch -")
        link = commands.index("write link.json")
        self.assertLess(gateway_file, nat)
        self.assertLess(nat, routes)
        self.assertLess(routes, link)  # 'connected' is only reported once routing works
        self.assertLess(link, commands.index("write dns-servers"))

    def test_link_rules_follow_address_and_mtu(self):
        calls = self.connect(self.ENV)
        restore = next(text for args, text in calls if args[0] == "iptables-restore")
        self.assertIn("-A AC_NAT -o ocac0 -j SNAT --to-source 10.8.0.5", restore)
        self.assertIn("-A AC_MSS_IN -i ocac0 -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1351:65535 "
                      "-j TCPMSS --set-mss 1350", restore)
        self.assertIn("-A AC_MSS_OUT -o ocac0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", restore)
        self.assertEqual(restore.count("COMMIT"), 2)

    def test_disconnect_empties_link_chains_and_keeps_routes(self):
        calls = self.connect(dict(self.ENV, reason="disconnect"))
        restore = next(text for args, text in calls if args[0] == "iptables-restore")
        self.assertNotIn("-A ", restore)
        self.assertFalse(any(args[0] == "ip" for args, _ in calls))
        self.assertIn((["write dns-servers"], False), calls)  # other names back to the public resolver

    def test_reconnect_with_same_address_only_restores_dns(self):
        with patch.object(ac, "read_link", return_value={"address": "10.8.0.5"}), patch.object(ac, "link_up") as up, \
             patch.object(ac, "read_gateway", return_value=gateway()), patch.object(ac, "dns_follow") as follow:
            ac.vpnc(cfg(), dict(self.ENV, reason="reconnect"))
            up.assert_not_called()
            self.assertIs(follow.call_args.args[2], True)
            ac.vpnc(cfg(), dict(self.ENV, reason="reconnect", INTERNAL_IP4_ADDRESS="10.8.0.9"))
            up.assert_called_once()

    def test_reconnect_attempt_falls_back_to_public_dns(self):
        with patch.object(ac, "read_gateway", return_value=gateway()), patch.object(ac, "dns_follow") as follow, \
             patch.object(ac, "run") as run:
            ac.vpnc(cfg(), dict(self.ENV, reason="attempt-reconnect"))
        self.assertIs(follow.call_args.args[2], False)
        run.assert_not_called()  # routes stay

    def test_unexpected_device_or_missing_address_is_refused(self):
        with self.assertRaises(ac.Error):
            ac.vpnc(cfg(), dict(self.ENV, TUNDEV="tun0"))
        with patch.object(ac, "run", return_value=done()), self.assertRaises(ac.Error):
            ac.vpnc(cfg(), dict(self.ENV, INTERNAL_IP4_ADDRESS=""))

    def test_other_reasons_do_nothing(self):
        for reason in ("pre-init", "unknown"):
            with self.subTest(reason=reason), patch.object(ac, "run") as run:
                ac.vpnc(cfg(), dict(self.ENV, reason=reason))
            run.assert_not_called()

    def test_read_link_requires_the_address_on_the_device(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "link.json"
            path.write_text(json.dumps({"address": "10.8.0.5", "mtu": 1390}))
            rows = json.dumps([{"addr_info": [{"local": "10.8.0.5"}]}])
            with patch.object(ac, "LINK", path), patch.object(ac, "run", return_value=done(rows)):
                self.assertEqual(ac.read_link()["mtu"], 1390)
            with patch.object(ac, "LINK", path), patch.object(ac, "run", return_value=done("", 1)):
                self.assertIsNone(ac.read_link())  # device gone after openconnect was killed


class Tunnel(unittest.TestCase):
    def show(self, state, status):
        return done(f"ActiveState={state}\nExecMainStatus={status}\n")

    def test_rejected_cookie_asks_for_login(self):
        def run(args, **kwargs):
            return self.show("failed", 2) if args[1] == "show" else done("failed\n")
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

    def test_tun_up_blocks_before_the_probe_route_and_never_empties_chains(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            if args[:2] == ["ip", "-j"]:
                return done("[]")
            return done(returncode=1 if "-S" in args or "-C" in args else 0)
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "RUNTIME", Path(directory)), \
             patch.object(ac, "read_gateway", return_value=gateway()), patch.object(ac, "run", side_effect=run):
            ac.tun_up(cfg())
        self.assertFalse(any(args[0] == "iptables-restore" or "-F" in args for args in calls))
        blocks = calls.index(["ip", "-4", "-batch", "-"])
        self.assertLess(blocks, calls.index(["ip", "-4", "rule", "add"] + ac.rule_selector(cfg(), "probe")))
        self.assertIn(["ip", "address", "replace", "198.18.254.2/32", "dev", "lo"], calls)
        self.assertIn(["iptables", "-w", "5", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "AC_NAT"], calls)

    def test_units_keep_the_session_across_restarts(self):
        tunnel = ac.unit_texts()[ac.TUN_SERVICE]
        self.assertIn("KillSignal=SIGHUP", tunnel)  # SIGTERM would log the session off
        self.assertIn("RestartPreventExitStatus=2", tunnel)
        self.assertIn("Restart=on-failure", tunnel)
        self.assertIn(f"ExecStart={ac.BIN} _tunnel", tunnel)
        self.assertNotIn("ExecStop", tunnel)  # a crash must not remove the unreachable routes
        self.assertNotIn("[Install]", tunnel)  # started by on/login/boot only

    def test_boot_unit_restores_on_mode(self):
        unit = ac.unit_texts()[ac.SERVICE]
        self.assertIn("Type=oneshot", unit)
        self.assertIn(f"ExecStart={ac.BIN} _apply", unit)
        self.assertIn("WantedBy=multi-user.target", unit)

    def test_stop_removes_probe_before_its_rule_and_flushes_table(self):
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


class Rules(unittest.TestCase):
    def test_mark_only_original_direction_from_the_amnezia_bridge(self):
        mark = [r for r in ac.client_rules(cfg()) if r[2] == "AC_MARK"]
        self.assertEqual(len(mark), 1)
        tool, table, _, rule = mark[0]
        self.assertEqual((tool, table), ("iptables", "mangle"))
        self.assertEqual(rule[:2], ["-i", "br-0123456789ab"])
        self.assertEqual(rule[rule.index("--ctdir") + 1], "ORIGINAL")  # replies to inbound clients stay direct
        self.assertEqual(rule[-1], ac.MARK)
        self.assertNotIn("--match-set", rule)  # the routing table decides what is company

    def test_client_dns_goes_to_dnsmasq_on_the_bridge(self):
        rules = ac.client_rules(cfg())
        redirect = [r[3] for r in rules if r[2] == "AC_DNS"]
        self.assertEqual(sorted(r[r.index("-p") + 1] for r in redirect), ["tcp", "udp"])
        self.assertTrue(all(r[-4:] == ["-j", "REDIRECT", "--to-ports", str(ac.DNS_PORT)] for r in redirect))
        accept = [r[3] for r in rules if r[2] == "AC_DNS_IN"]
        self.assertTrue(all(r[-1] == "ACCEPT" and str(ac.DNS_PORT) in r for r in accept))
        v6 = [r for r in rules if r[2] == "AC_V6"]
        self.assertTrue(all(tool == "ip6tables" and "REJECT" in rule for tool, _, _, rule in v6))

    def test_each_bridge_once(self):
        state = cfg()
        state["bridges"].append(dict(BRIDGE, subnet="172.29.173.0/24"))  # two subnets, one interface
        state["bridges"].append(dict(BRIDGE, interface="docker0", subnet="172.17.0.0/16"))
        interfaces = [r[3][1] for r in ac.client_rules(state) if r[2] == "AC_MARK"]
        self.assertEqual(interfaces, ["br-0123456789ab", "docker0"])

    def test_chains_written_in_one_restore_per_tool(self):
        with patch.object(ac, "run") as run:
            ac.write_chains(cfg())
        (v4, k4), (v6, k6) = [(c.args[0], c.kwargs["input"]) for c in run.call_args_list]
        self.assertEqual(v4[:1], ["iptables-restore"])
        self.assertIn("--noflush", v4)
        self.assertIn("*mangle\n:AC_MARK - [0:0]\n", k4)
        self.assertIn("*nat\n:AC_DNS - [0:0]\n", k4)
        self.assertIn("*filter\n:AC_DNS_IN - [0:0]\n", k4)
        self.assertEqual(v6[:1], ["ip6tables-restore"])
        self.assertIn("*filter\n:AC_V6 - [0:0]\n", k6)

    def test_routing_rules_let_a_own_routes_win_then_the_company_table(self):
        local = ac.rule_selector(cfg(), "local")
        self.assertEqual(local[local.index("lookup") + 1:], ["main", "suppress_prefixlength", "0"])
        mark = ac.rule_selector(cfg(), "mark")
        self.assertEqual(mark[mark.index("lookup") + 1], str(ac.TABLE))
        self.assertLess(ac.LOCAL_RULE, ac.MARK_RULE)
        probe = ac.rule_selector(cfg(), "probe")
        self.assertEqual(probe[probe.index("from") + 1], "198.18.254.2/32")

    def test_attach_adds_routing_rules_then_dns_hooks_then_marking(self):
        order = []
        with patch.object(ac, "ensure_ip_rule", side_effect=lambda c, kind: order.append(kind)), \
             patch.object(ac, "write_chains", side_effect=lambda c: order.append("chains")), \
             patch.object(ac, "ensure_rule", side_effect=lambda *a, **k: order.append(a[3][-1])):
            ac.attach(cfg())
        self.assertEqual(order[:3], ["local", "mark", "chains"])
        self.assertEqual(order[-1], "AC_MARK")
        self.assertEqual(sorted(order[3:]), sorted(chain for *_, chain in ac.HOOKS))

    def test_reserved_numbers_differ_from_outline_chain(self):
        self.assertNotEqual(ac.TABLE, 20877)
        self.assertFalse({ac.LOCAL_RULE, ac.MARK_RULE, ac.PROBE_RULE} & {20876, 20877})
        self.assertNotEqual(ac.MARK, "0x4f430001")
        self.assertFalse(any(chain.startswith("OC_") for chain in ac.CHAINS))


class Docker(unittest.TestCase):
    def test_bridges_from_the_container_networks(self):
        item = container(NetworkSettings={"Networks": {"amnezia-dns-net": {}, "bridge": {}, "host": {}}})
        with patch.object(ac, "api", side_effect=docker_api):
            bridges = ac.container_bridges(item)
        self.assertEqual(bridges, [BRIDGE, {"network": "bridge", "interface": "docker0",
                                            "subnet": "172.17.0.0/16", "gateway": "172.17.0.1"}])

    def test_no_bridge_is_refused(self):
        with patch.object(ac, "api", side_effect=docker_api), self.assertRaises(ac.Error):
            ac.container_bridges(container(NetworkSettings={"Networks": {"host": {}}}))

    def test_single_running_amnezia_container_is_found(self):
        rows = [{"Names": ["/amnezia-awg2"]}, {"Names": ["/amnezia-dns"]}, {"Names": ["/shadowbox"]}]
        with patch.object(ac, "api", return_value=rows):
            self.assertEqual(ac.find_container(), "amnezia-awg2")
        rows.append({"Names": ["/amnezia-xray"]})
        with patch.object(ac, "api", return_value=rows), self.assertRaises(ac.Error) as raised:
            ac.find_container()
        self.assertIn("amnezia-awg2, amnezia-xray", str(raised.exception))


class CompanyDns(unittest.TestCase):
    def test_company_domains_go_to_company_dns_from_the_probe_address(self):
        state = dict(cfg(), domains=["extra.example"])
        for connected in (True, False):
            self.assertEqual(ac.dns_servers_text(state, gateway(), connected).splitlines(), [
                "server=/corp.example.com/extra.example/10.53.0.1@198.18.254.2",
                "server=/corp.example.com/extra.example/10.53.0.2@198.18.254.2",
                "server=1.1.1.1"])

    def test_without_company_dns_names_are_answered_locally_not_publicly(self):
        self.assertEqual(ac.dns_servers_text(cfg(), gateway(dns=[]), True), "server=/corp.example.com/\nserver=1.1.1.1\n")
        self.assertEqual(ac.dns_servers_text(cfg(), gateway(domains=[]), True), "server=1.1.1.1\n")
        self.assertEqual(ac.dns_servers_text(cfg(), None, False), "server=1.1.1.1\n")

    def test_dns_all_sends_everything_to_company_dns_only_while_connected(self):
        state = dict(cfg(), dns_all=True)
        self.assertEqual(ac.dns_servers_text(state, gateway(), True).splitlines()[2:], [
            "server=10.53.0.1@198.18.254.2", "server=10.53.0.2@198.18.254.2"])
        down = ac.dns_servers_text(state, gateway(), False).splitlines()
        self.assertEqual(down[2:], ["server=1.1.1.1"])
        self.assertTrue(all(line.startswith("server=/corp.example.com/") for line in down[:2]))  # never public
        self.assertEqual(ac.dns_servers_text(state, gateway(dns=[]), True).splitlines()[-1], "server=1.1.1.1")

    def test_dnsmasq_reloads_only_when_its_servers_change(self):
        state = dict(cfg(), dns_all=True)
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "RUNTIME", Path(directory)), \
             patch.object(ac, "DNS_SERVERS", Path(directory) / "dns-servers"), patch.object(ac, "run") as run:
            ac.dns_follow(state, gateway(), True)
            ac.dns_follow(state, gateway(), True)
            ac.dns_follow(state, gateway(), False)
            ac.dns_follow(cfg(), gateway(), True)  # company mode: same servers either way
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["try-reload-or-restart"] * 2)

    def test_dns_mode_can_be_switched(self):
        state = cfg(True)
        mode = lambda value: type("Args", (), {"mode": value})()  # noqa: E731
        with patch.object(ac, "save") as save, patch.object(ac, "dns_up") as up, patch("sys.stdout"):
            ac.dns_command(state, mode("all"))
            self.assertTrue(state["dns_all"])
            ac.dns_command(state, mode("company"))
            self.assertFalse(state["dns_all"])
        self.assertEqual((save.call_count, up.call_count), (2, 2))
        self.assertEqual(ac.parser().parse_args(["dns", "all"]).mode, "all")

    def test_forwarder_listens_on_the_bridge_gateway(self):
        conf = ac.dns_conf(cfg()).splitlines()
        for line in (f"port={ac.DNS_PORT}", "listen-address=127.0.0.1", "listen-address=172.29.172.1",
                     "bind-dynamic", "no-resolv", "no-hosts", "user=nobody", f"servers-file={ac.DNS_SERVERS}"):
            self.assertIn(line, conf)
        self.assertFalse(any(line.startswith("server=") for line in conf))  # all in the servers file

    def test_new_configuration_restarts_otherwise_reloads(self):
        moved = dict(cfg(), bridges=[dict(BRIDGE, gateway="172.30.0.1")])
        with tempfile.TemporaryDirectory() as directory, patch.object(ac, "DNS_CONF", Path(directory) / "dnsmasq.conf"), \
             patch.object(ac, "read_gateway", return_value=gateway()), patch.object(ac, "write_dns_servers"), \
             patch.object(ac, "run") as run:
            ac.dns_up(cfg())
            ac.dns_up(cfg())
            ac.dns_up(moved)
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["restart", "reload-or-restart", "restart"])

    def test_forwarder_unit(self):
        unit = ac.unit_texts()[ac.DNS_SERVICE]
        self.assertIn("Type=forking", unit)  # ready once its sockets are bound
        self.assertIn("ExecReload=/bin/kill -HUP $MAINPID", unit)  # re-reads the servers file
        self.assertNotIn("[Install]", unit)  # started only while ON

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


class Checks(unittest.TestCase):
    def test_reply_parsing(self):
        self.assertEqual(ac.soa_view(COMPANY_SOA), ["NOERROR", ["hostmaster.corp.example.com"]])
        self.assertEqual(ac.soa_view(SECOND_DC_SOA), ac.soa_view(COMPANY_SOA))
        self.assertNotEqual(ac.soa_view(PUBLIC_SOA), ac.soa_view(COMPANY_SOA))
        self.assertEqual(ac.soa_view(reply("NXDOMAIN")), ["NXDOMAIN", []])
        self.assertEqual(ac.soa_view(";; ->>HEADER<<- status: NOERROR\n;corp.example.com. IN SOA\n;; Query time: 1 msec\n"),
                         ["NOERROR", []])
        self.assertIsNone(ac.soa_view(TIMEOUT))
        self.assertIs(ac.resolved(reply("NOERROR", answers=2)), True)
        self.assertEqual(ac.resolved(reply("SERVFAIL")), "SERVFAIL")
        self.assertEqual(ac.resolved(TIMEOUT), "no reply")

    def upstream(self, replies, gw=None):
        asked = []
        def run(args, **kwargs):
            asked.append(args)
            return done(replies.get(next(a[1:] for a in args if a.startswith("@")), TIMEOUT))
        with patch.object(ac, "read_gateway", return_value=gw or gateway()), \
             patch.object(ac, "run", side_effect=run), patch("sys.stdout"):
            return ac.test_upstream(cfg()), asked

    def test_company_dns_asked_from_the_probe_address(self):
        result, asked = self.upstream({"10.53.0.2": COMPANY_SOA})
        self.assertEqual(result["server"], "10.53.0.2")
        self.assertTrue(result["compare"])
        self.assertTrue(all(args[args.index("-b") + 1] == "198.18.254.2" for args in asked))

    def test_first_answering_server_is_the_reference(self):
        result, asked = self.upstream({"10.53.0.1": COMPANY_SOA, "10.53.0.2": SECOND_DC_SOA})
        self.assertEqual(result["server"], "10.53.0.1")
        self.assertEqual(len(asked), 1)

    def test_silent_company_dns_fails(self):
        with self.assertRaises(ac.Error) as raised:
            self.upstream({})
        self.assertIn("did not answer through the tunnel", str(raised.exception))

    def test_without_company_dns_or_domains(self):
        result, asked = self.upstream({}, gateway(dns=[]))
        self.assertIsNone(result["server"])
        self.assertEqual(asked, [])
        result, asked = self.upstream({"10.53.0.1": reply("REFUSED")}, gateway(domains=[]))
        self.assertEqual(result["server"], "10.53.0.1")  # any reply proves the path
        self.assertFalse(result["compare"])
        self.assertEqual(len(asked), 1)

    def test_views(self):
        company = ref()["view"]
        with patch("sys.stdout"):
            ac.check_views("x", cfg(), ref(), company, company, True)
            ac.check_views("x", cfg(), ref(), company, ac.soa_view(SECOND_DC_SOA), True)  # another DC
            ac.check_views("x", cfg(), ref(compare=False), ["REFUSED", []], None, True)
        for direct, public, other in ((None, company, True), (company, ["NXDOMAIN", []], True),
                                      (company, ac.soa_view(PUBLIC_SOA), True), (company, company, "SERVFAIL")):
            with self.subTest(direct=direct, public=public, other=other), self.assertRaises(ac.Error):
                ac.check_views("x", cfg(), ref(), direct, public, other)

    def test_amnezia_check_runs_in_the_container_namespace(self):
        commands = []
        def run(args, **kwargs):
            commands.append(args)
            if "A" in args:
                return done(reply("NOERROR", answers=1))
            return done(COMPANY_SOA)
        with patch.object(ac, "inspect", return_value=container()), patch.object(ac, "run", side_effect=run), \
             patch("sys.stdout"):
            ac.test_amnezia(cfg(), ref())
        self.assertTrue(all(c[:4] == ["nsenter", "-t", "4242", "-n"] for c in commands))
        self.assertTrue(any("@10.53.0.1" in c for c in commands))  # straight to company DNS
        self.assertTrue(any("@1.1.1.1" in c for c in commands))  # redirected to dnsmasq

    def test_public_answer_for_company_name_fails(self):
        def run(args, **kwargs):
            return done(COMPANY_SOA if "@10.53.0.1" in args else PUBLIC_SOA)
        with patch.object(ac, "inspect", return_value=container()), patch.object(ac, "run", side_effect=run), \
             self.assertRaises(ac.Error) as raised:
            ac.test_amnezia(cfg(), ref())
        self.assertIn("did not get company DNS's answer", str(raised.exception))

    def amnezia_dns_check(self, answer):
        """Clients that use AmneziaDNS: its lookups are checked separately and only warn."""
        resolver = container(Name="/amnezia-dns",
                             NetworkSettings={"Networks": {"amnezia-dns-net": {"IPAddress": "172.29.172.254"}}})
        def run(args, **kwargs):
            if "A" in args:
                return done(reply("NOERROR", answers=1))
            return done(answer if "@172.29.172.254" in args else COMPANY_SOA)
        out = io.StringIO()
        with patch.object(ac, "inspect", side_effect=lambda name: resolver if name == "amnezia-dns" else container()),              patch.object(ac, "run", side_effect=run), patch("sys.stdout", out):
            ac.test_amnezia(cfg(), ref())
        return out.getvalue()

    def test_redirected_amnezia_dns_passes(self):
        self.assertIn("PASS: Lookups sent to AmneziaDNS (172.29.172.254) are redirected", self.amnezia_dns_check(COMPANY_SOA))

    def test_bypassed_amnezia_dns_only_warns(self):
        output = self.amnezia_dns_check(PUBLIC_SOA)
        self.assertIn("WARNING: Clients that use AmneziaDNS (172.29.172.254)", output)
        self.assertIn("Use AmneziaDNS", output)

    def test_without_amnezia_dns_it_is_not_asked(self):
        def inspect(name):
            if name == "amnezia-dns":
                raise ac.DockerError("missing", 404)
            return container()
        commands = []
        def run(args, **kwargs):
            commands.append(args)
            return done(reply("NOERROR", answers=1) if "A" in args else COMPANY_SOA)
        with patch.object(ac, "inspect", side_effect=inspect), patch.object(ac, "run", side_effect=run),              patch("sys.stdout"):
            ac.test_amnezia(cfg(), ref())
        self.assertEqual(len(commands), 3)

    def test_stopped_container_is_reported(self):
        with patch.object(ac, "inspect", return_value=container(State={"Running": False, "Pid": 0})), \
             self.assertRaises(ac.Error) as raised:
            ac.test_amnezia(cfg(), ref())
        self.assertIn("not running", str(raised.exception))


class Modes(unittest.TestCase):
    def test_on_tests_before_persisting(self):
        events = []
        def step(name):
            return lambda *a, **k: events.append(name)
        state = cfg()
        with patch.object(ac, "refresh_bridges", side_effect=step("bridges")), \
             patch.object(ac, "ensure_tunnel", side_effect=step("tunnel")), \
             patch.object(ac, "test_upstream", side_effect=lambda c: events.append("upstream") or ref()), \
             patch.object(ac, "dns_up", side_effect=step("dns")), patch.object(ac, "attach", side_effect=step("attach")), \
             patch.object(ac, "test_resolver", side_effect=step("resolver")), \
             patch.object(ac, "test_amnezia", side_effect=step("amnezia")), \
             patch.object(ac, "save", side_effect=lambda c: events.append(("save", c["enabled"]))), \
             patch.object(ac, "run", side_effect=lambda args, **k: events.append(" ".join(args))), patch("sys.stdout"):
            ac.toggle(state, True)
        self.assertEqual(events, ["bridges", "tunnel", "upstream", "dns", "attach", "resolver", "amnezia",
                                  ("save", True), f"systemctl enable {ac.SERVICE}"])

    def test_failed_activation_stays_off(self):
        state = cfg()
        with patch.object(ac, "refresh_bridges"), patch.object(ac, "ensure_tunnel"), \
             patch.object(ac, "test_upstream", side_effect=ac.Error("unreachable")), \
             patch.object(ac, "detach") as detach, patch.object(ac, "stop_tunnel") as stop, \
             patch.object(ac, "dns_down") as forwarder, patch.object(ac, "save") as save, patch("sys.stderr"):
            with self.assertRaises(ac.Error):
                ac.toggle(state, True)
        detach.assert_called_once()
        forwarder.assert_called_once()
        stop.assert_called_once()
        save.assert_not_called()
        self.assertFalse(state["enabled"])

    def test_failed_recheck_while_on_does_not_fail_open(self):
        with patch.object(ac, "refresh_bridges"), \
             patch.object(ac, "ensure_tunnel", side_effect=ac.SessionError("expired")), \
             patch.object(ac, "detach") as detach, patch.object(ac, "stop_tunnel") as stop:
            with self.assertRaises(ac.Error):
                ac.toggle(cfg(True), True)
        detach.assert_not_called()
        stop.assert_not_called()

    def test_off_persists_first_and_removes_everything(self):
        events = []
        with patch.object(ac, "save", side_effect=lambda c: events.append(("save", c["enabled"]))), \
             patch.object(ac, "run", side_effect=lambda args, **k: events.append(" ".join(args))), \
             patch.object(ac, "detach", side_effect=lambda c: events.append("detach")), \
             patch.object(ac, "dns_down", side_effect=lambda: events.append("dns_down")), \
             patch.object(ac, "stop_tunnel", side_effect=lambda c: events.append("stop")), patch("sys.stdout"):
            ac.toggle(cfg(True), False)
        self.assertEqual(events, [("save", False), f"systemctl disable {ac.SERVICE}", "detach", "dns_down", "stop"])

    def test_off_mode_test_cleans_up_even_on_tunnel_start_failure(self):
        with patch.object(ac, "ensure_tunnel", side_effect=ac.SessionError("no session")), \
             patch.object(ac, "stop_tunnel") as stop:
            with self.assertRaises(ac.Error):
                ac.test_command(cfg())
        stop.assert_called_once()

    def test_boot_blocks_and_routes_before_marking(self):
        events = []
        with patch.object(ac, "refresh_bridges", side_effect=lambda c: [BRIDGE]), \
             patch.object(ac, "start_tunnel", side_effect=lambda c: events.append("tunnel") or True), \
             patch.object(ac, "dns_up", side_effect=lambda c: events.append("dns")), \
             patch.object(ac, "attach", side_effect=lambda c: events.append("attach")), \
             patch.object(ac, "save") as save:
            ac.apply_on(cfg(True))
            save.assert_not_called()  # bridges unchanged
            ac.apply_on(cfg(False))
        self.assertEqual(events, ["tunnel", "dns", "attach"])

    def test_boot_follows_a_recreated_container_network(self):
        moved = [dict(BRIDGE, interface="br-ffffffffffff")]
        state = cfg(True)
        with patch.object(ac, "inspect", return_value=container()), \
             patch.object(ac, "container_bridges", return_value=moved), \
             patch.object(ac, "start_tunnel", return_value=True), patch.object(ac, "dns_up"), \
             patch.object(ac, "attach") as attach, patch.object(ac, "save") as save:
            ac.apply_on(state)
        save.assert_called_once()
        self.assertEqual(attach.call_args.args[0]["bridges"], moved)


class Install(unittest.TestCase):
    def test_setup_changes_no_container_and_does_not_log_in(self):
        saved, written = [], []
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(ac, "STATE", Path(directory) / "config.json"), patch.object(ac, "ROOT", Path(directory) / "root"), \
             patch.object(ac, "preflight", return_value=("amnezia-awg2", [BRIDGE], "198.18.254.2")), \
             patch.object(ac, "read_session") as read_session, patch.object(ac, "ensure_tunnel") as tunnel, \
             patch.object(ac, "atomic", side_effect=lambda path, *a, **k: written.append(Path(path).name)), \
             patch.object(ac, "save", side_effect=lambda c: saved.append(dict(c))), \
             patch.object(ac, "run", return_value=done()), patch("sys.stdout"):
            ac.setup(ac.parser().parse_args(["setup", "--server", SERVER]))
        read_session.assert_not_called()
        tunnel.assert_not_called()
        self.assertEqual(saved[-1]["container"], "amnezia-awg2")
        self.assertEqual(saved[-1]["bridges"], [BRIDGE])
        self.assertFalse(saved[-1]["enabled"])
        self.assertEqual(saved[-1]["version"], ac.VERSION)
        self.assertEqual(sorted(written), sorted([ac.BIN.name] + list(ac.unit_texts())))

    def test_version_1_installation_is_left_to_its_own_uninstall(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"version": "1.2.0", "container": "shadowbox"}))
            with patch.object(ac, "STATE", path):
                with self.assertRaises(ac.Error) as raised:
                    ac.load()
                self.assertIn("/usr/local/sbin/anyconnect-chain uninstall", str(raised.exception))
                with self.assertRaises(ac.Error):
                    ac.setup(ac.parser().parse_args(["setup", "--server", SERVER]))

    def test_cli_defaults(self):
        args = ac.parser().parse_args(["setup", "--server", SERVER])
        self.assertEqual(args.useragent, ac.USERAGENT)
        self.assertIsNone(args.container)
        self.assertEqual(args.domain, [])
        self.assertEqual(ac.parser().parse_args(["login", "--auth-file", "a.txt"]).auth_file, "a.txt")
        for gone in (["amnezia", "add", "x"], ["recover"], ["setup", "--server", SERVER, "--auth-file", "a"]):
            with self.subTest(args=gone), patch("sys.stderr"), self.assertRaises(SystemExit):
                ac.parser().parse_args(gone)

    def test_uninstall_removes_rules_before_files(self):
        events = []
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(ac, "SESSION", Path(directory) / "session.json"), \
             patch.object(ac, "ROOT", Path(directory) / "root"), patch.object(ac, "RUNTIME", Path(directory) / "run"), \
             patch.object(ac, "UNITS", Path(directory)), patch.object(ac, "BIN", Path(directory) / "bin"), \
             patch.object(ac, "end_session", side_effect=lambda: events.append("logoff")), \
             patch.object(ac, "detach", side_effect=lambda c: events.append("detach")), \
             patch.object(ac, "dns_down", side_effect=lambda: events.append("dns_down")), \
             patch.object(ac, "stop_tunnel", side_effect=lambda c: events.append("stop")), \
             patch.object(ac, "run", side_effect=lambda args, **k: events.append(" ".join(args))), patch("sys.stdout"):
            ac.uninstall(cfg(True))
        self.assertEqual(events[:5], ["logoff", f"systemctl disable {ac.SERVICE}", "detach", "dns_down", "stop"])
        self.assertEqual(events[-1], "systemctl daemon-reload")


if __name__ == "__main__":
    unittest.main()
