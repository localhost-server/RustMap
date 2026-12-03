#!/usr/bin/env python3

"""Proxy configuration, proxychains4 integration, flag adaptation, and
connectivity testing for Zenmap."""

from dataclasses import dataclass
import os
import shutil
import socket
from typing import List, Optional, Tuple

from zenmapCore.NmapOptions import NmapOptions, options as nmap_options_matcher

VALID_PROXY_TYPES = ("socks5", "http", "socks4")

# Scan type letters under -s<X> that require raw sockets or cannot traverse
# standard TCP proxies.
RAW_SCANTYPE_FLAGS = frozenset("SAFMWNXUOYZIb")


@dataclass
class ProxySettings:
    enabled: bool = False
    proxy_type: str = "socks5"
    host: str = ""
    port: int = 10000
    proxy_dns: bool = True
    username: str = ""
    password: str = ""
    proxychains_path: str = ""
    concurrency: int = 50
    max_retries: int = 1

    def display_url(self) -> str:
        scheme = self.proxy_type.strip().lower()
        if scheme == "socks5" and self.proxy_dns:
            scheme = "socks5h"
        return f"{scheme}://{self.host.strip()}:{self.port}"


def _has_forbidden_chars(value: str) -> bool:
    return any(ch.isspace() or ch in "\r\n\x00" for ch in value)


def validate_proxy_settings(settings: ProxySettings) -> None:
    """Validate proxy settings and guard against proxychains config injection."""
    ptype = (settings.proxy_type or "").strip().lower()
    if ptype not in VALID_PROXY_TYPES:
        raise ValueError(
            f"Unsupported proxy type '{settings.proxy_type}'. "
            f"Expected one of: {', '.join(VALID_PROXY_TYPES)}."
        )

    host = (settings.host or "").strip()
    if not host or _has_forbidden_chars(host):
        raise ValueError("Proxy host must be a non-empty hostname or IP without spaces.")

    if isinstance(settings.port, bool):
        raise ValueError("Proxy port must be an integer between 1 and 65535.")
    try:
        port = int(settings.port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Proxy port must be an integer between 1 and 65535.") from exc
    if not (1 <= port <= 65535):
        raise ValueError("Proxy port must be between 1 and 65535.")

    user = settings.username or ""
    pw = settings.password or ""
    if bool(user) != bool(pw):
        raise ValueError("Proxy authentication requires both username and password.")
    if user and (_has_forbidden_chars(user) or _has_forbidden_chars(pw)):
        raise ValueError("Proxy username and password cannot contain whitespace or newlines.")

    if isinstance(settings.concurrency, bool):
        raise ValueError("Concurrency must be an integer between 0 and 1000.")
    try:
        concurrency = int(settings.concurrency)
    except (TypeError, ValueError) as exc:
        raise ValueError("Concurrency must be an integer between 0 and 1000.") from exc
    if not (0 <= concurrency <= 1000):
        raise ValueError("Concurrency must be between 0 and 1000.")

    if isinstance(settings.max_retries, bool):
        raise ValueError("Max retries must be an integer between -1 and 20.")
    try:
        max_retries = int(settings.max_retries)
    except (TypeError, ValueError) as exc:
        raise ValueError("Max retries must be an integer between -1 and 20.") from exc
    if not (-1 <= max_retries <= 20):
        raise ValueError("Max retries must be between -1 and 20.")


def find_proxychains_binary(
    configured_path: str = "",
    search_path: Optional[str] = None,
    include_default_dirs: bool = True,
) -> Optional[str]:
    """Locate a usable proxychains4 (or proxychains) executable."""
    if configured_path:
        expanded = os.path.expanduser(configured_path.strip())
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
        found = shutil.which(expanded, path=search_path)
        if found:
            return found
        return None

    dirs: List[str] = []
    if search_path is not None:
        dirs.extend(p for p in search_path.split(os.pathsep) if p)
    else:
        env_path = os.getenv("PATH", "")
        dirs.extend(p for p in env_path.split(os.pathsep) if p)

    if include_default_dirs:
        for extra in (
            os.path.expanduser("~/.local/bin"),
            "/usr/local/bin",
            "/usr/bin",
        ):
            if extra not in dirs:
                dirs.append(extra)

    effective_path = os.pathsep.join(dirs)
    for name in ("proxychains4", "proxychains"):
        found = shutil.which(name, path=effective_path)
        if found:
            return found
    return None


def render_proxychains_config(settings: ProxySettings) -> str:
    """Render a minimal single-proxy proxychains4 configuration."""
    validate_proxy_settings(settings)

    ptype = settings.proxy_type.strip().lower()
    host = settings.host.strip()
    port = int(settings.port)

    lines = [
        "strict_chain",
        "quiet_mode",
    ]
    if settings.proxy_dns:
        lines.append("proxy_dns")
        lines.append("remote_dns_subnet 224")

    lines.extend([
        "tcp_read_time_out 15000",
        "tcp_connect_time_out 8000",
        "",
        "[ProxyList]",
    ])

    proxy_entry = f"{ptype} {host} {port}"
    if settings.username and settings.password:
        proxy_entry += f" {settings.username} {settings.password}"
    lines.append(proxy_entry)
    lines.append("")
    return "\n".join(lines)


def _find_option_key(ops: NmapOptions, name: str):
    for opt in list(ops.d.keys()):
        if getattr(opt, "name", None) == name:
            return opt
    return None


def adapt_nmap_options_for_proxy(
    ops: NmapOptions,
    proxy_dns: bool = True,
    concurrency: int = 0,
    max_retries: int = -1,
) -> List[str]:
    """Mutate NmapOptions in-place so scans work cleanly through a TCP proxy.

    Returns a list of human-readable descriptions of any changes made.
    """
    changes: List[str] = []

    # 1. Expand -A to -sV -sC (dropping -O and --traceroute).
    opt_A = _find_option_key(ops, "A")
    if opt_A is not None:
        del ops.d[opt_A]
        ops["-sV"] = True
        ops["-sC"] = True
        changes.append("Expanded -A to -sV -sC (OS detection and traceroute require raw sockets)")

    # 2. Remove OS detection (-O) and --traceroute.
    opt_O = _find_option_key(ops, "O")
    if opt_O is not None:
        del ops.d[opt_O]
        changes.append("Removed -O (OS detection requires raw sockets)")

    opt_tr = _find_option_key(ops, "traceroute")
    if opt_tr is not None:
        del ops.d[opt_tr]
        changes.append("Removed --traceroute (requires raw sockets)")

    # 3. Remove idle scan (-sI) if present.
    opt_sI = _find_option_key(ops, "sI")
    if opt_sI is not None:
        del ops.d[opt_sI]
        changes.append("Removed -sI (idle scan requires raw sockets)")

    # 4. Sanitize -s* scan types and ensure TCP connect scan (-sT).
    opt_s = _find_option_key(ops, "s")
    if opt_s is not None:
        scantypes = set(ops.d[opt_s])
        removed = sorted(scantypes.intersection(RAW_SCANTYPE_FLAGS))
        if removed:
            scantypes.difference_update(RAW_SCANTYPE_FLAGS)
            removed_str = ", ".join(f"-s{flag}" for flag in removed)
            changes.append(f"Removed proxy-incompatible scan flag(s): {removed_str}")
        if "T" not in scantypes and "L" not in scantypes:
            scantypes.add("T")
            changes.append("Added -sT (TCP connect scan required for proxies)")
        ops.d[opt_s] = scantypes
    else:
        ops["-sT"] = True
        changes.append("Added -sT (TCP connect scan required for proxies)")

    # 5. Ensure host discovery is skipped (-Pn) instead of ICMP/raw pings.
    opt_P = _find_option_key(ops, "P")
    if opt_P is not None:
        pval = ops.d[opt_P]
        if pval not in ("n", "0", "D", "N"):
            old_flag = f"-P{pval}" if isinstance(pval, str) else "-P"
            ops.d[opt_P] = "n"
            changes.append(f"Replaced {old_flag} with -Pn (proxies cannot forward ICMP/raw pings)")
    else:
        ops["-Pn"] = True
        changes.append("Added -Pn (skip ICMP/raw host discovery through proxy)")

    # Also strip any duplicate/extra raw ping flags that NmapOptions placed in extras.
    if ops.extras:
        kept_extras = []
        removed_extras = []
        for token in ops.extras:
            if (
                token.startswith("-P")
                and token not in ("-Pn", "-P0", "-PD", "-PN")
            ) or token in ("-O", "--traceroute"):
                removed_extras.append(token)
            else:
                kept_extras.append(token)
        if removed_extras:
            ops.extras = kept_extras
            changes.append(
                "Removed extra proxy-incompatible flag(s): " + ", ".join(removed_extras)
            )

    # 6. Disable reverse DNS (-n) when proxy_dns is active to avoid bogus rDNS
    #    on proxychains' 224.0.0.x placeholder IPs and avoid local UDP leaks.
    if proxy_dns and _find_option_key(ops, "n") is None:
        _, opt_n = nmap_options_matcher.get_item("n")
        if opt_n is not None:
            ops.d[opt_n] = True
            changes.append("Added -n (disable reverse DNS lookups on proxied placeholder IPs)")

    # 7. Apply proxy concurrency (--min-parallelism) and retry cap (--max-retries)
    #    unless the user already specified them explicitly in the command.
    if concurrency and concurrency > 0 and _find_option_key(ops, "min-parallelism") is None:
        ops["--min-parallelism"] = str(int(concurrency))
        changes.append(f"Added --min-parallelism {int(concurrency)} (proxy concurrency)")

    if max_retries is not None and max_retries >= 0 and _find_option_key(ops, "max-retries") is None:
        ops["--max-retries"] = str(int(max_retries))
        changes.append(f"Added --max-retries {int(max_retries)} (limit stalls on slow/dead exits)")

    return changes


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def test_proxy_connection(settings: ProxySettings, timeout: float = 5.0) -> Tuple[bool, str]:
    """Verify TCP reachability and basic protocol handshake with the proxy."""
    try:
        validate_proxy_settings(settings)
    except ValueError as exc:
        return False, str(exc)

    ptype = settings.proxy_type.strip().lower()
    host = settings.host.strip()
    port = int(settings.port)

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            if ptype == "socks5":
                if settings.username and settings.password:
                    sock.sendall(b"\x05\x02\x00\x02")
                else:
                    sock.sendall(b"\x05\x01\x00")
                resp = _recv_exact(sock, 2)
                if len(resp) < 2 or resp[0] != 0x05:
                    return False, "Server did not respond with valid SOCKS5 handshake"
                method = resp[1]
                if method == 0xFF:
                    return False, "SOCKS5 proxy rejected authentication methods"
                if method == 0x02:
                    if not (settings.username and settings.password):
                        return False, "SOCKS5 proxy requires username/password authentication"
                    u_bytes = settings.username.encode("utf-8")
                    p_bytes = settings.password.encode("utf-8")
                    if len(u_bytes) > 255 or len(p_bytes) > 255:
                        return False, "SOCKS5 credentials exceed 255 bytes"
                    sock.sendall(
                        bytes([0x01, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
                    )
                    auth_resp = _recv_exact(sock, 2)
                    if len(auth_resp) < 2 or auth_resp[1] != 0x00:
                        return False, "SOCKS5 authentication failed"
                return True, f"OK ({settings.display_url()} SOCKS5 handshake succeeded)"

            if ptype == "http":
                sock.sendall(b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                try:
                    data = sock.recv(64)
                except socket.timeout:
                    # Some HTTP CONNECT proxies wait silently until a full CONNECT target is sent.
                    return True, f"OK ({settings.display_url()} TCP reachable)"
                if data.startswith(b"HTTP/"):
                    status_line = data.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                    return True, f"OK (HTTP proxy responded: {status_line})"
                return True, f"OK ({settings.display_url()} TCP reachable)"

            # socks4
            return True, f"OK ({settings.display_url()} TCP reachable)"

    except socket.timeout:
        return False, f"Timed out connecting to {host}:{port}"
    except OSError as exc:
        return False, f"Connection failed ({host}:{port}): {exc.strerror or exc}"
