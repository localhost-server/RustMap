#!/usr/bin/env python3

import os
import sys
import unittest

ZENMAP_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ZENMAP_ROOT not in sys.path:
    sys.path.insert(0, ZENMAP_ROOT)

from zenmapCore.TargetNormalizer import normalize_target, normalize_targets


class TargetNormalizerTest(unittest.TestCase):
    def test_strips_https_and_path(self):
        self.assertEqual(
            normalize_target("https://github.com/termux/termux-docker"),
            "github.com",
        )

    def test_strips_http_port_query_fragment_and_preserves_subdomain(self):
        self.assertEqual(
            normalize_target("http://api.example.co.in:8443/v1/users?id=1#top"),
            "api.example.co.in",
        )

    def test_strips_userinfo_and_lowercases_host(self):
        self.assertEqual(
            normalize_target("https://user:pass@Docs.GitHub.COM:443/en/get-started"),
            "docs.github.com",
        )

    def test_handles_schemeless_url_with_path_or_port(self):
        self.assertEqual(
            normalize_target("github.com/termux/termux-docker"),
            "github.com",
        )
        self.assertEqual(
            normalize_target("example.org/"),
            "example.org",
        )
        self.assertEqual(
            normalize_target("example.in:8080/login"),
            "example.in",
        )
        self.assertEqual(
            normalize_target("192.168.1.10:8080"),
            "192.168.1.10",
        )
        self.assertEqual(
            normalize_target("example.com/8080"),
            "example.com",
        )
        self.assertEqual(
            normalize_target("example.com/24/extra"),
            "example.com",
        )

    def test_handles_ipv4_and_ipv6_urls(self):
        self.assertEqual(
            normalize_target("http://192.168.1.10:8080/admin"),
            "192.168.1.10",
        )
        self.assertEqual(
            normalize_target("http://[2001:db8::1]:8080/path"),
            "2001:db8::1",
        )
        self.assertEqual(
            normalize_target("[2001:db8::1]:8080/path"),
            "2001:db8::1",
        )

    def test_preserves_valid_nmap_targets(self):
        unchanged_cases = [
            "scanme.nmap.org",
            "192.168.1.1",
            "192.168.1.0/24",
            "10.0.0.0/8",
            "example.com/24",
            "192.168.1.1-50",
            "10.0.0-255.1,2",
            "2001:db8::1",
            "2001:db8::/32",
            "::1",
            "fe80::1%eth0",
        ]
        for target in unchanged_cases:
            self.assertEqual(
                normalize_target(target),
                target,
                msg=f"Valid Nmap target should stay unchanged: {target!r}",
            )

    def test_incomplete_scheme_while_typing_stays_unchanged(self):
        self.assertEqual(normalize_target("https://"), "https://")
        self.assertEqual(normalize_target(""), "")

    def test_normalize_targets_list_reports_changes(self):
        targets = [
            "https://github.com/termux/termux-docker",
            "192.168.1.0/24",
            "http://example.org:8080/a/b",
        ]
        normalized, changes = normalize_targets(targets)
        self.assertEqual(normalized, ["github.com", "192.168.1.0/24", "example.org"])
        self.assertEqual(
            changes,
            [
                ("https://github.com/termux/termux-docker", "github.com"),
                ("http://example.org:8080/a/b", "example.org"),
            ],
        )

    def test_nmap_command_normalizes_pasted_url(self):
        from zenmapCore.NmapCommand import NmapCommand

        cmd = NmapCommand("nmap -p 80 https://github.com/termux/termux-docker")
        try:
            argv = cmd.build_execution_command()
            self.assertIn("github.com", argv)
            self.assertNotIn("https://github.com/termux/termux-docker", argv)
            self.assertIn("Normalized target", cmd.get_output())
        finally:
            cmd.close()


if __name__ == "__main__":
    unittest.main()
