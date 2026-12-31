import json
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

launcher = runpy.run_path(str(Path(__file__).resolve().parents[1] / "start"))
conflicts = launcher["conflicts"]


class StartTests(unittest.TestCase):
    def test_detects_host_rpcbind_even_without_permission_to_see_process_names(self):
        sockets = ('tcp LISTEN 0 4096 0.0.0.0:111 0.0.0.0:* users:(("rpcbind",pid=125,fd=4))\n'
                   'udp UNCONN 0 0 [::]:111 [::]:*')
        ports = [{"target": 111, "published": "111", "protocol": proto} for proto in ("tcp", "udp")]
        with patch("subprocess.check_output", return_value=sockets):
            busy = list(conflicts(ports, [], [], launcher["host_listeners"]()))
        self.assertEqual(busy, [(111, "111", "tcp", "rpcbind"), (111, "111", "udp", "")])

    def test_ignores_own_proxy_and_checks_other_containers_even_without_a_proxy(self):
        ports = [{"target": 8080, "published": "8888"}, {"target": 445, "published": "445"}]
        bindings = [("own", "tcp", "127.0.0.1", "8888", "sharecovex"),
                    ("other", "tcp", "0.0.0.0", "445", "files")]
        listeners = [("tcp", "127.0.0.1", "8888", "docker-proxy")]
        self.assertEqual(list(conflicts(ports, ["own"], bindings, listeners)),
                         [(445, "445", "tcp", "files")])

    def test_specific_address_does_not_conflict_with_another_ipv4_address(self):
        ports = [{"target": 8080, "published": "8080", "host_ip": "127.0.0.1"}]
        listeners = [("tcp", "192.0.2.1", "8080", "other")]
        self.assertEqual(list(conflicts(ports, [], [], listeners)), [])

    def run_start(self, config, listeners="", options=()):
        def answer(args, **_):
            if "config" in args:
                return json.dumps(config)
            if args[:3] == ("docker", "network", "inspect"):
                return "macvlan\n"
            return listeners if args[0] == "ss" else ""
        with (patch("subprocess.check_output", side_effect=answer) as asked,
              patch("subprocess.call", return_value=0) as called,
              patch("sys.stderr"), patch("os.chdir")):
            code = launcher["main"](options)
        return code, [call.args[0] for call in asked.call_args_list], [call.args[0] for call in called.call_args_list]

    def test_compose_files_reach_every_compose_command(self):
        files = ["-f", "compose.yaml", "-f", "compose.nfsv4.yaml"]
        config = {"services": {"sharecovex": {"ports": [{"target": 111, "published": "111"}]}}}
        code, asked, called = self.run_start(config, options=files)
        self.assertEqual((code, called), (0, [["docker", "compose", *files, "up", "-d"]]))
        for args in asked:
            if args[1] == "compose":
                self.assertEqual(list(args[2:6]), files)

    def test_an_own_lan_address_or_host_networking_needs_no_port_of_the_host(self):
        rpcbind = 'tcp LISTEN 0 4096 0.0.0.0:111 0.0.0.0:* users:(("rpcbind",pid=125,fd=4))\n'
        ports = [{"target": 111, "published": "111", "protocol": "tcp"}]
        external = {"lan": {"name": "lan", "external": True}}
        bridge = {"default": {"name": "scx_default"}}
        for service, networks, started in (
            ({"networks": {"default": None}}, bridge, False),
            ({"networks": {"lan": {}}}, external, True),
            ({"networks": {"lan": {}}}, {"lan": {"name": "lan", "driver": "ipvlan"}}, True),
            ({"networks": {"lan": {}, "default": None}}, {**external, **bridge}, False),
            ({"network_mode": "host"}, {}, True),
        ):
            with self.subTest(service=service):
                code, _, called = self.run_start(
                    {"services": {"sharecovex": {"ports": ports, **service}}, "networks": networks}, rpcbind)
                self.assertEqual((code, bool(called)), (0, True) if started else (1, False))
