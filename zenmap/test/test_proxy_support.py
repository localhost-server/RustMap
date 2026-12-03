#!/usr/bin/env python3

import os
import socket
import stat
import sys
import tempfile
import threading
import unittest

# Ensure zenmap package root is importable when run directly.
ZENMAP_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ZENMAP_ROOT not in sys.path:
    sys.path.insert(0, ZENMAP_ROOT)

from zenmapCore.NmapOptions import NmapOptions
from zenmapCore.ProxySupport import (
    ProxySettings,
    adapt_nmap_options_for_proxy,
    find_proxychains_binary,
    render_proxychains_config,
    test_proxy_connection,
    validate_proxy_settings,
)


class ProxySettingsValidationTest(unittest.TestCase):
    def test_valid_socks5_settings(self):
        s = ProxySettings(
            enabled=True,
            proxy_type="socks5",
            host="192.168.31.204",
            port=10000,
            proxy_dns=True,
        )
        validate_proxy_settings(s)
        self.assertEqual(s.display_url(), "socks5h://192.168.31.204:10000")

    def test_valid_http_and_socks5_no_remote_dns_display_url(self):
        s_http = ProxySettings(enabled=True, proxy_type="http", host="192.168.31.204", port=8080)
        validate_proxy_settings(s_http)
        self.assertEqual(s_http.display_url(), "http://192.168.31.204:8080")

        s_socks = ProxySettings(
            enabled=True, proxy_type="socks5", host="192.168.31.204", port=10000, proxy_dns=False
        )
        self.assertEqual(s_socks.display_url(), "socks5://192.168.31.204:10000")

    def test_rejects_invalid_type(self):
        s = ProxySettings(enabled=True, proxy_type="ftp", host="127.0.0.1", port=1080)
        with self.assertRaises(ValueError):
            validate_proxy_settings(s)

    def test_rejects_empty_or_injected_host(self):
        for bad_host in ("", "   ", "127.0.0.1 8080", "127.0.0.1\nhttp 1.2.3.4 80"):
            s = ProxySettings(enabled=True, proxy_type="socks5", host=bad_host, port=1080)
            with self.assertRaises(ValueError, msg=f"Should reject host {bad_host!r}"):
                validate_proxy_settings(s)

    def test_rejects_invalid_port(self):
        for bad_port in (0, -1, 65536, "notaport"):
            s = ProxySettings(enabled=True, proxy_type="socks5", host="127.0.0.1", port=bad_port)
            with self.assertRaises(ValueError, msg=f"Should reject port {bad_port!r}"):
                validate_proxy_settings(s)

    def test_rejects_injected_or_incomplete_credentials(self):
        s_space = ProxySettings(
            enabled=True, proxy_type="socks5", host="127.0.0.1", port=1080,
            username="bad user", password="secret"
        )
        with self.assertRaises(ValueError):
            validate_proxy_settings(s_space)

        s_newline = ProxySettings(
            enabled=True, proxy_type="socks5", host="127.0.0.1", port=1080,
            username="user", password="bad\npass"
        )
        with self.assertRaises(ValueError):
            validate_proxy_settings(s_newline)

        s_only_user = ProxySettings(
            enabled=True, proxy_type="socks5", host="127.0.0.1", port=1080,
            username="user", password=""
        )
        with self.assertRaises(ValueError):
            validate_proxy_settings(s_only_user)

    def test_rejects_invalid_concurrency_or_max_retries(self):
        for bad_c in (-1, 1001, "fast"):
            s = ProxySettings(
                enabled=True, proxy_type="socks5", host="127.0.0.1", port=1080,
                concurrency=bad_c,
            )
            with self.assertRaises(ValueError, msg=f"Should reject concurrency={bad_c!r}"):
                validate_proxy_settings(s)

        for bad_r in (-2, 21, "many"):
            s = ProxySettings(
                enabled=True, proxy_type="socks5", host="127.0.0.1", port=1080,
                max_retries=bad_r,
            )
            with self.assertRaises(ValueError, msg=f"Should reject max_retries={bad_r!r}"):
                validate_proxy_settings(s)


class ProxychainsConfigRenderTest(unittest.TestCase):
    def test_render_socks5_with_remote_dns(self):
        s = ProxySettings(
            enabled=True, proxy_type="socks5", host="192.168.31.204", port=10000, proxy_dns=True
        )
        cfg = render_proxychains_config(s)
        self.assertIn("strict_chain", cfg)
        self.assertIn("quiet_mode", cfg)
        self.assertIn("proxy_dns", cfg)
        self.assertIn("[ProxyList]\nsocks5 192.168.31.204 10000\n", cfg)

    def test_render_http_without_remote_dns_and_with_auth(self):
        s = ProxySettings(
            enabled=True, proxy_type="http", host="192.168.31.204", port=8080,
            proxy_dns=False, username="alice", password="pw"
        )
        cfg = render_proxychains_config(s)
        self.assertNotIn("proxy_dns", cfg)
        self.assertIn("[ProxyList]\nhttp 192.168.31.204 8080 alice pw\n", cfg)


class ProxychainsDiscoveryTest(unittest.TestCase):
    def test_find_configured_executable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_bin = os.path.join(tmpdir, "proxychains4")
            with open(fake_bin, "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(fake_bin, 0o755)

            self.assertEqual(find_proxychains_binary(configured_path=fake_bin), fake_bin)
            self.assertEqual(find_proxychains_binary(search_path=tmpdir), fake_bin)

    def test_missing_returns_none(self):
        self.assertIsNone(
            find_proxychains_binary(
                configured_path="",
                search_path="/nonexistent_zenmap_test_dir_12345",
                include_default_dirs=False,
            )
        )


class AdaptNmapOptionsForProxyTest(unittest.TestCase):
    def test_replaces_syn_os_and_traceroute(self):
        ops = NmapOptions()
        ops.parse_string("nmap -sS -O --traceroute -p 80,443 scanme.nmap.org")
        changes = adapt_nmap_options_for_proxy(ops, proxy_dns=True)
        rendered = ops.render()

        self.assertIn("-sT", rendered)
        self.assertNotIn("-sS", rendered)
        self.assertIn("-Pn", rendered)
        self.assertIn("-n", rendered)
        self.assertNotIn("-O", rendered)
        self.assertNotIn("--traceroute", rendered)
        self.assertIn("scanme.nmap.org", rendered)
        self.assertTrue(len(changes) > 0)

    def test_expands_aggressive_flag_without_os_or_traceroute(self):
        ops = NmapOptions()
        ops.parse_string("nmap -T4 -A -v scanme.nmap.org")
        changes = adapt_nmap_options_for_proxy(ops, proxy_dns=True)
        rendered = ops.render()

        self.assertNotIn("-A", rendered)
        self.assertIn("-sV", rendered)
        self.assertIn("-sC", rendered)
        self.assertIn("-sT", rendered)
        self.assertIn("-Pn", rendered)
        self.assertIn("-n", rendered)
        self.assertEqual(ops["-T"], 4)
        self.assertIn("-v", rendered)
        self.assertTrue(any("-A" in c for c in changes))

    def test_strips_udp_and_raw_ping_flags(self):
        ops = NmapOptions()
        ops.parse_string("nmap -sU -sS -PE -PP 1.2.3.4")
        adapt_nmap_options_for_proxy(ops, proxy_dns=False)
        rendered = ops.render()

        self.assertIn("-sT", rendered)
        self.assertNotIn("-sU", rendered)
        self.assertNotIn("-sS", rendered)
        self.assertIn("-Pn", rendered)
        self.assertNotIn("-PE", rendered)
        self.assertNotIn("-PP", rendered)
        self.assertNotIn("-n", rendered)

    def test_plain_command_adds_connect_and_pn(self):
        ops = NmapOptions()
        ops.parse_string("nmap scanme.nmap.org")
        adapt_nmap_options_for_proxy(ops, proxy_dns=True)
        rendered = ops.render()

        self.assertIn("-sT", rendered)
        self.assertIn("-Pn", rendered)
        self.assertIn("-n", rendered)

    def test_already_safe_command_makes_no_changes(self):
        ops = NmapOptions()
        ops.parse_string("nmap -sT -Pn -n -p 80 scanme.nmap.org")
        changes = adapt_nmap_options_for_proxy(ops, proxy_dns=True)
        self.assertEqual(changes, [])

    def test_applies_concurrency_and_max_retries(self):
        ops = NmapOptions()
        ops.parse_string("nmap -p 1-100 scanme.nmap.org")
        changes = adapt_nmap_options_for_proxy(
            ops, proxy_dns=True, concurrency=50, max_retries=1
        )
        rendered = ops.render()
        self.assertEqual(ops["--min-parallelism"], 50)
        self.assertEqual(ops["--max-retries"], 1)
        self.assertIn("--min-parallelism", rendered)
        self.assertIn("--max-retries", rendered)
        self.assertTrue(any("--min-parallelism 50" in c for c in changes))
        self.assertTrue(any("--max-retries 1" in c for c in changes))

    def test_respects_explicit_cli_concurrency_and_retries(self):
        ops = NmapOptions()
        ops.parse_string("nmap --min-parallelism 20 --max-retries 3 scanme.nmap.org")
        adapt_nmap_options_for_proxy(ops, proxy_dns=True, concurrency=80, max_retries=1)
        self.assertEqual(ops["--min-parallelism"], 20)
        self.assertEqual(ops["--max-retries"], 3)

    def test_zero_concurrency_omits_min_parallelism(self):
        ops = NmapOptions()
        ops.parse_string("nmap -sT -Pn -n scanme.nmap.org")
        adapt_nmap_options_for_proxy(ops, proxy_dns=True, concurrency=0, max_retries=-1)
        self.assertIsNone(ops["--min-parallelism"])
        self.assertIsNone(ops["--max-retries"])


class MockProxyConnectionTest(unittest.TestCase):
    def _start_server(self, handler):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            try:
                conn, _ = srv.accept()
                try:
                    handler(conn)
                finally:
                    conn.close()
            finally:
                srv.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        return port, t

    def test_socks5_no_auth_success(self):
        def handler(conn):
            greeting = conn.recv(16)
            if greeting.startswith(b"\x05\x01\x00"):
                conn.sendall(b"\x05\x00")

        port, t = self._start_server(handler)
        s = ProxySettings(enabled=True, proxy_type="socks5", host="127.0.0.1", port=port)
        ok, msg = test_proxy_connection(s, timeout=2.0)
        t.join(timeout=2.0)
        self.assertTrue(ok, msg)
        self.assertIn("SOCKS5", msg)

    def test_socks5_auth_success(self):
        def handler(conn):
            greeting = conn.recv(16)
            if greeting.startswith(b"\x05"):
                conn.sendall(b"\x05\x02")
                auth = conn.recv(64)
                if auth.startswith(b"\x01"):
                    conn.sendall(b"\x01\x00")

        port, t = self._start_server(handler)
        s = ProxySettings(
            enabled=True, proxy_type="socks5", host="127.0.0.1", port=port,
            username="u", password="p"
        )
        ok, msg = test_proxy_connection(s, timeout=2.0)
        t.join(timeout=2.0)
        self.assertTrue(ok, msg)

    def test_socks5_auth_rejected(self):
        def handler(conn):
            conn.recv(16)
            conn.sendall(b"\x05\x02")
            conn.recv(64)
            conn.sendall(b"\x01\x01")

        port, t = self._start_server(handler)
        s = ProxySettings(
            enabled=True, proxy_type="socks5", host="127.0.0.1", port=port,
            username="u", password="bad"
        )
        ok, msg = test_proxy_connection(s, timeout=2.0)
        t.join(timeout=2.0)
        self.assertFalse(ok)
        self.assertIn("auth", msg.lower())

    def test_http_proxy_reachable(self):
        def handler(conn):
            conn.recv(1024)
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")

        port, t = self._start_server(handler)
        s = ProxySettings(enabled=True, proxy_type="http", host="127.0.0.1", port=port)
        ok, msg = test_proxy_connection(s, timeout=2.0)
        t.join(timeout=2.0)
        self.assertTrue(ok, msg)
        self.assertIn("HTTP", msg)

    def test_unreachable_proxy_fails(self):
        # Bind and close to get a port unlikely to be listening
        tmp = socket.socket()
        tmp.bind(("127.0.0.1", 0))
        port = tmp.getsockname()[1]
        tmp.close()

        s = ProxySettings(enabled=True, proxy_type="socks5", host="127.0.0.1", port=port)
        ok, msg = test_proxy_connection(s, timeout=1.0)
        self.assertFalse(ok)
        self.assertTrue(len(msg) > 0)


class ProxyConfigTest(unittest.TestCase):
    def test_roundtrip_proxy_config_with_isolated_parser(self):
        from zenmapCore.UmitConfigParser import UmitConfigParser
        from zenmapCore.UmitConf import ProxyConfig

        parser = UmitConfigParser()
        cfg = ProxyConfig(parser=parser)
        # Defaults
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.proxy_type, "socks5")
        self.assertEqual(cfg.port, 10000)
        self.assertTrue(cfg.proxy_dns)

        new_settings = ProxySettings(
            enabled=True,
            proxy_type="http",
            host="192.168.31.204",
            port=8080,
            proxy_dns=False,
            username="u1",
            password="p1",
            proxychains_path="/custom/proxychains4",
            concurrency=75,
            max_retries=2,
        )
        cfg.from_settings(new_settings)
        loaded = ProxyConfig(parser=parser).to_settings()
        self.assertEqual(loaded, new_settings)


class NmapCommandProxyTest(unittest.TestCase):
    def test_disabled_proxy_leaves_command_unchanged(self):
        from zenmapCore.NmapCommand import NmapCommand

        cmd = NmapCommand("nmap -sS -p 80 scanme.nmap.org", proxy_settings=ProxySettings(enabled=False))
        try:
            self.assertIsNone(cmd.proxychains_config_filename)
            self.assertEqual(cmd.proxy_notice, "")
            argv = cmd.build_execution_command()
            self.assertIn("-sS", argv)
            self.assertNotIn("proxychains4", argv[0])
        finally:
            cmd.close()

    def test_enabled_proxy_wraps_with_proxychains_and_cleans_up(self):
        from zenmapCore.NmapCommand import NmapCommand

        with tempfile.TemporaryDirectory() as tmpdir:
            fake_pc = os.path.join(tmpdir, "proxychains4")
            with open(fake_pc, "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(fake_pc, 0o755)

            settings = ProxySettings(
                enabled=True,
                proxy_type="socks5",
                host="192.168.31.204",
                port=10000,
                proxy_dns=True,
                proxychains_path=fake_pc,
            )
            cmd = NmapCommand("nmap -sS -O -p 80 scanme.nmap.org", proxy_settings=settings)
            cfg_path = cmd.proxychains_config_filename
            xml_path = cmd.xml_output_filename
            try:
                self.assertIsNotNone(cfg_path)
                self.assertTrue(os.path.exists(cfg_path))
                mode = stat.S_IMODE(os.stat(cfg_path).st_mode)
                self.assertEqual(mode, 0o600)

                with open(cfg_path, "r") as f:
                    content = f.read()
                self.assertIn("socks5 192.168.31.204 10000", content)
                self.assertIn("proxy_dns", content)

                argv = cmd.build_execution_command()
                self.assertEqual(argv[:4], [fake_pc, "-q", "-f", cfg_path])
                self.assertIn("-sT", argv)
                self.assertIn("-Pn", argv)
                self.assertIn("-n", argv)
                self.assertNotIn("-sS", argv)
                self.assertNotIn("-O", argv)
                self.assertIn("socks5h://192.168.31.204:10000", cmd.proxy_notice)
            finally:
                cmd.close()

            self.assertFalse(os.path.exists(cfg_path))
            self.assertFalse(os.path.exists(xml_path))

    def test_missing_proxychains_raises_clear_error_and_cleans_xml(self):
        from zenmapCore.NmapCommand import NmapCommand

        settings = ProxySettings(
            enabled=True,
            proxy_type="socks5",
            host="192.168.31.204",
            port=10000,
            proxychains_path="/nonexistent/proxychains4_missing",
        )
        with self.assertRaises(RuntimeError) as ctx:
            NmapCommand("nmap -p 80 scanme.nmap.org", proxy_settings=settings)
        self.assertIn("proxychains4", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
