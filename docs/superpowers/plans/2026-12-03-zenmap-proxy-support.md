# Zenmap Native HTTP/SOCKS Proxy Support Implementation Plan

> **For agentic workers:** Implementing inline task-by-task with TDD and verification before completion.

**Goal:** Add interactive HTTP/SOCKS4/SOCKS5h proxy controls, live connectivity testing, config persistence, and safe `proxychains4` scan execution to Zenmap.

**Architecture:** Isolate proxy validation, `proxychains4` config generation, Nmap option sanitization, and live handshake testing into `zenmapCore/ProxySupport.py`. Persist settings via `ProxyConfig` in `zenmapCore/UmitConf.py`, hook execution in `zenmapCore/NmapCommand.py`, and expose a compact GTK 3 `ScanProxyToolbar` in `zenmapGUI/ScanToolbar.py` wired into `zenmapGUI/ScanInterface.py`.

**Tech Stack:** Python 3.10, PyGObject / GTK 3, `unittest`, `proxychains4`.

**Spec:** `docs/superpowers/specs/2026-12-03-zenmap-proxy-support-design.md`

## Global Constraints

- Python >= 3.8, standard library + PyGObject (GTK 3) only.
- Existing Zenmap behavior is untouched when `ProxySettings.enabled` is `False`.
- Temporary `proxychains4` configs must be created with `0o600` permissions and removed in `NmapCommand.close()`.
- Never block the GTK UI thread during proxy connectivity checks.

## Review Focus

- Config injection via whitespace/newlines in host, username, or password -> rejected by `validate_proxy_settings`.
- Running `-A`, `-sS`, `-sU`, `-O`, `--traceroute`, or ICMP ping flags with proxy enabled -> sanitized to `-sT -Pn` (and `-sV -sC` for `-A`) with an explicit notice.
- Local rDNS leakage / bogus `224.0.0.x` reverse lookups when `proxy_dns=True` -> `-n` automatically added unless already present.
- Missing `proxychains4` binary -> raises clear `RuntimeError` before spawning subprocess (and cleans up temp files).
- Invalid port string (non-numeric, `0`, `> 65535`) entered in GUI -> clear validation error dialog without crashing or corrupting `zenmap.conf`.

---

### Task 1: `zenmapCore/ProxySupport.py` (Settings, Config, Flag Adaptation, Live Tester)

**Files:**
- Create: `zenmap/zenmapCore/ProxySupport.py`
- Create: `zenmap/test/test_proxy_support.py`

**Interfaces:**
- Produces:
  - `ProxySettings(enabled=False, proxy_type="socks5", host="", port=10000, proxy_dns=True, username="", password="", proxychains_path="")`
  - `validate_proxy_settings(settings: ProxySettings) -> None`
  - `find_proxychains_binary(configured_path: str = "", search_path: Optional[str] = None) -> Optional[str]`
  - `render_proxychains_config(settings: ProxySettings) -> str`
  - `adapt_nmap_options_for_proxy(ops: NmapOptions, proxy_dns: bool = True) -> list[str]`
  - `test_proxy_connection(settings: ProxySettings, timeout: float = 5.0) -> tuple[bool, str]`

- [ ] **Step 1:** Write failing unit tests in `zenmap/test/test_proxy_support.py` covering validation (valid/invalid types, ports, config injection), `render_proxychains_config` (socks5/http/auth/remote DNS), `find_proxychains_binary`, `adapt_nmap_options_for_proxy` (`-sS`, `-A`, `-sU`, `-O`, `--traceroute`, `-PE`, `-n`, plain `nmap target`), and `test_proxy_connection` against a local mock SOCKS5/HTTP socket server.
- [ ] **Step 2:** Run `unittest` to confirm failure.
- [ ] **Step 3:** Implement `zenmap/zenmapCore/ProxySupport.py`.
- [ ] **Step 4:** Run `unittest` to confirm all tests pass.
- [ ] **Step 5:** Commit.

---

### Task 2: `ProxyConfig` in `zenmapCore/UmitConf.py` & `NmapCommand` Integration

**Files:**
- Modify: `zenmap/zenmapCore/UmitConf.py`
- Modify: `zenmap/zenmapCore/data/config/zenmap.conf`
- Modify: `zenmap/zenmapCore/NmapCommand.py`
- Modify: `zenmap/test/test_proxy_support.py`

**Interfaces:**
- Consumes: `ProxySettings`, `validate_proxy_settings`, `find_proxychains_binary`, `render_proxychains_config`, `adapt_nmap_options_for_proxy` from `zenmapCore.ProxySupport`.
- Produces:
  - `ProxyConfig` in `zenmapCore.UmitConf` with properties `enabled`, `proxy_type`, `host`, `port`, `proxy_dns`, `username`, `password`, `proxychains_path`, `save_changes()`, `to_settings() -> ProxySettings`, `from_settings(settings: ProxySettings)`.
  - `NmapCommand(command, proxy_settings=None)` with `proxychains_config_filename`, `proxy_notice`, `build_execution_command()`, `0o600` temp file handling, and cleanup in `close()`.

- [ ] **Step 1:** Write failing unit tests for `ProxyConfig` persistence/round-trip and `NmapCommand` proxied vs non-proxied command building, notice header, missing `proxychains4` error, `0o600` temp file permissions, and `close()` cleanup.
- [ ] **Step 2:** Run tests to verify failure.
- [ ] **Step 3:** Implement `ProxyConfig` in `UmitConf.py`, add `[proxy]` defaults to `zenmap/zenmapCore/data/config/zenmap.conf`, and integrate `proxy_settings` into `NmapCommand.py`.
- [ ] **Step 4:** Run full test suite to verify pass.
- [ ] **Step 5:** Commit.

---

### Task 3: `ScanProxyToolbar` GUI & `ScanInterface` Wiring

**Files:**
- Modify: `zenmap/zenmapGUI/ScanToolbar.py`
- Modify: `zenmap/zenmapGUI/ScanInterface.py`
- Create: `zenmap/test/test_proxy_gui.py`

**Interfaces:**
- Consumes: `ProxySettings`, `validate_proxy_settings`, `test_proxy_connection` from `zenmapCore.ProxySupport`; `ProxyConfig` from `zenmapCore.UmitConf`; `NmapCommand(command, proxy_settings=...)`.
- Produces:
  - `ScanProxyToolbar(HIGHBox)` in `zenmapGUI.ScanToolbar` with `get_proxy_settings() -> ProxySettings`, `save_config()`, inline `Test` button running on a worker thread + `GLib.idle_add`, and an `Auth...` dialog for optional username/password.
  - `ScanInterface` packs `self.proxy_toolbar` beneath `self.command_toolbar` and passes `self.proxy_toolbar.get_proxy_settings()` into `NmapCommand`.

- [ ] **Step 1:** Implement `ScanProxyToolbar` in `zenmapGUI/ScanToolbar.py` and wire into `zenmapGUI/ScanInterface.py`.
- [ ] **Step 2:** Add headless/display GTK widget tests in `zenmap/test/test_proxy_gui.py` verifying widget creation, settings extraction, config persistence, and invalid port handling.
- [ ] **Step 3:** Run unit + GUI tests.
- [ ] **Step 4:** Commit.

---

### Task 4: Install Updated Zenmap Locally, Configure User Proxy, and Verify End-to-End

**Files:**
- Local install to `~/.local` (`pip install --no-build-isolation --no-deps --user` or equivalent matching existing `~/.local` install).
- Update `~/.zenmap/zenmap.conf` with user's `socks5` proxy (`192.168.31.204:10000`, `proxy_dns = True`, `enabled = True`).

- [ ] **Step 1:** Install updated `zenmap` from the fork into `~/.local`.
- [ ] **Step 2:** Verify `NmapCommand` end-to-end against both live `socks5://192.168.31.204:10000` and `http://192.168.31.204:8080` proxies (checking XML output, proxy notice, adjusted flags, and temp file cleanup).
- [ ] **Step 3:** Verify `test_proxy_connection` live against both `192.168.31.204:10000` and `192.168.31.204:8080`.
- [ ] **Step 4:** Run full `unittest` suite and verify git status/branch cleanliness.
