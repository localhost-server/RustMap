#!/usr/bin/env python3

import os
import sys
import unittest

ZENMAP_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ZENMAP_ROOT not in sys.path:
    sys.path.insert(0, ZENMAP_ROOT)

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk

from zenmapCore.UmitConf import ProxyConfig
from zenmapCore.UmitConfigParser import UmitConfigParser
from zenmapGUI.ScanToolbar import ScanProxyToolbar


class ScanProxyToolbarTest(unittest.TestCase):
    def _make_toolbar(self, **initial):
        parser = UmitConfigParser()
        cfg = ProxyConfig(parser=parser)
        for key, value in initial.items():
            setattr(cfg, key, value)
        # Avoid touching disk during unit tests.
        cfg.save_changes = lambda: None
        return ScanProxyToolbar(proxy_config=cfg), cfg

    def test_loads_initial_config_and_sensitivity(self):
        tb, _ = self._make_toolbar(
            enabled=False,
            proxy_type="socks5",
            host="192.168.31.204",
            port=10000,
            proxy_dns=True,
        )
        self.assertFalse(tb.proxy_enabled_check.get_active())
        self.assertFalse(tb.host_entry.get_sensitive())
        self.assertEqual(tb.host_entry.get_text(), "192.168.31.204")
        self.assertEqual(tb.port_entry.get_text(), "10000")
        self.assertEqual(tb.type_combo.get_active_id(), "socks5")
        self.assertTrue(tb.proxy_dns_check.get_active())

    def test_toggling_enabled_updates_sensitivity_and_persists(self):
        tb, cfg = self._make_toolbar(
            enabled=False,
            proxy_type="socks5",
            host="192.168.31.204",
            port=10000,
            proxy_dns=True,
        )
        tb.proxy_enabled_check.set_active(True)
        self.assertTrue(tb.host_entry.get_sensitive())
        self.assertTrue(tb.test_button.get_sensitive())
        self.assertTrue(cfg.enabled)

        settings = tb.get_proxy_settings(validate=True)
        self.assertTrue(settings.enabled)
        self.assertEqual(settings.display_url(), "socks5h://192.168.31.204:10000")

    def test_switching_to_http_updates_settings(self):
        tb, cfg = self._make_toolbar(
            enabled=True,
            proxy_type="socks5",
            host="192.168.31.204",
            port=10000,
            proxy_dns=True,
        )
        tb.type_combo.set_active_id("http")
        tb.port_entry.set_text("8080")
        tb.save_config()

        self.assertEqual(cfg.proxy_type, "http")
        self.assertEqual(cfg.port, 8080)
        settings = tb.get_proxy_settings(validate=True)
        self.assertEqual(settings.display_url(), "http://192.168.31.204:8080")

    def test_invalid_port_raises_value_error_and_preserves_saved_config(self):
        tb, cfg = self._make_toolbar(
            enabled=True,
            proxy_type="socks5",
            host="192.168.31.204",
            port=10000,
            proxy_dns=True,
        )
        tb.port_entry.set_text("not-a-number")
        tb.save_config()
        # Saved config should remain intact
        self.assertEqual(cfg.port, 10000)
        with self.assertRaises(ValueError):
            tb.get_proxy_settings(validate=True)

    def test_scan_interface_mounts_proxy_toolbar(self):
        from zenmapGUI.ScanInterface import ScanInterface

        iface = ScanInterface()
        self.assertIsInstance(iface.proxy_toolbar, ScanProxyToolbar)

    def test_scan_interface_normalizes_pasted_url_in_command(self):
        from zenmapGUI.ScanInterface import ScanInterface

        iface = ScanInterface()
        iface.toolbar.set_selected_target("https://github.com/termux/termux-docker")
        cmd_text = iface.command_toolbar.get_command()
        self.assertIn("github.com", cmd_text)
        self.assertNotIn("https://", cmd_text)
        self.assertNotIn("/termux/termux-docker", cmd_text)

    def test_concurrency_and_max_retries_spinbuttons_persist(self):
        tb, cfg = self._make_toolbar(
            enabled=True,
            proxy_type="socks5",
            host="192.168.31.204",
            port=10000,
            proxy_dns=True,
            concurrency=50,
            max_retries=1,
        )
        self.assertEqual(tb.concurrency_spin.get_value_as_int(), 50)
        self.assertEqual(tb.max_retries_spin.get_value_as_int(), 1)

        tb.concurrency_spin.set_value(100)
        tb.max_retries_spin.set_value(2)

        self.assertEqual(cfg.concurrency, 100)
        self.assertEqual(cfg.max_retries, 2)
        settings = tb.get_proxy_settings(validate=True)
        self.assertEqual(settings.concurrency, 100)
        self.assertEqual(settings.max_retries, 2)


if __name__ == "__main__":
    unittest.main()
