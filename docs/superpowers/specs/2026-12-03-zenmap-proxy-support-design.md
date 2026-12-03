# Zenmap Native HTTP/SOCKS Proxy Support Design

**Date:** 2026-12-03
**Branch:** `feat/proxy-support`
**Target:** `zenmap/` inside forked `nmap/nmap` (`localhost-server/nmap`)

## Intent & Why

Stock Zenmap has no GUI or config support for routing scans through HTTP or SOCKS5 proxies, and Nmap's built-in `--proxies` flag does not support SOCKS5 or port scanning. Users running a rotating proxy gateway (e.g., Tor-backed `socks5h://192.168.31.204:10000` or `http://192.168.31.204:8080`) need an interactive, leak-free way to enable, configure, test, and toggle proxying directly inside Zenmap.

## Goals, Non-Goals, Anti-Goals

- **Goals:**
  - Add a compact Proxy toolbar in Zenmap (`Use Proxy`, proxy type `SOCKS5h` / `HTTP` / `SOCKS4`, `Host`, `Port`, `Remote DNS`, optional `Auth`, and live `Test` button).
  - Persist proxy configuration in `~/.zenmap/zenmap.conf` under `[proxy]`.
  - Route Nmap scans through `proxychains4 -q -f <temp-conf>` when enabled, using `0600` temporary config files cleaned up on scan completion.
  - Automatically sanitize raw-socket Nmap flags when proxying (`-sT`, `-Pn`, `-n` with remote DNS, expand `-A` to `-sV -sC`, strip `-sS`/`-sU`/`-O`/`--traceroute`) and display a clear notice in the Nmap Output tab.
- **Non-Goals:**
  - Implementing a proxy rotator inside Zenmap (the user's upstream gateway rotates IPs).
  - Supporting raw-packet scans (`-sS`, `-sU`, `-O`, traceroute) over TCP proxies (protocol-impossible).
- **Anti-Goals:**
  - Silently leaking raw-socket probes or local DNS outside the proxy when proxy mode is enabled.
  - Leaving temporary `proxychains4` config files (potentially containing credentials) on disk or world-readable.
  - Blocking the GTK main loop while testing proxy connectivity.

## Constraints

- Python >= 3.8, PyGObject / GTK 3 (matching `zenmap/pyproject.toml`).
- No new third-party Python dependencies (standard library + existing PyGObject only).
- `proxychains4` binary auto-discovered on `PATH` and `~/.local/bin` (with optional override in `zenmap.conf`).
- Must preserve existing Zenmap behavior identically when **Use Proxy** is unchecked.

## Approaches Considered

1. **Fork Zenmap + GUI Proxy Toolbar + `proxychains4` execution (Selected):** Full native GUI controls, preserves all Zenmap features (Profiles, Topology, Host Details, Diff, Scan DB), supports `SOCKS5h`, `HTTP`, and `SOCKS4` with zero real-IP port-scan leaks.
2. **Wrapper script via `nmap_command_path`:** Fast but offers no GUI toggle, proxy switcher, test button, or flag safety checks.
3. **Hybrid RustMap rewrite:** Better proxy-level retry semantics, but requires rebuilding the entire GUI from scratch.

## Architecture Summary

- `zenmap/zenmapCore/ProxySupport.py`: Pure-Python `ProxySettings`, validation (rejecting config-injection characters), `proxychains4` discovery, config generation, Nmap option sanitization (`adapt_nmap_options_for_proxy`), and live socket/protocol proxy testing (`test_proxy_connection`).
- `zenmap/zenmapCore/UmitConf.py`: `ProxyConfig` class persisting `[proxy]` in `zenmap.conf`.
- `zenmap/zenmapCore/NmapCommand.py`: Optional `proxy_settings` parameter; creates `0600` temp `proxychains4` config, adapts flags, prepends proxy notice in `get_output()`, wraps subprocess invocation, cleans up temp config in `close()`.
- `zenmap/zenmapGUI/ScanToolbar.py` & `ScanInterface.py`: `ScanProxyToolbar` packed beneath `ScanCommandToolbar`, threaded `Test` action via `GLib.idle_add`, persists edits to `ProxyConfig`, passes `ProxySettings` to `NmapCommand`.
