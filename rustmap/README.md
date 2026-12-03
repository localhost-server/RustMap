# RustMap

Modern dark desktop UI for Nmap built with **Tauri v2 (Rust + TypeScript)**, featuring native HTTP/SOCKS4/SOCKS5h proxy controls, URL target auto-normalization, and rotating-proxy concurrency tuning.

## Features

- **Modern Dark UI:** Live streaming terminal output, searchable/filterable Ports & Services table, Host Details cards, interactive SVG Topology view, and persisted Scan History.
- **First-Class Proxy Bar:** One-click presets (`SOCKS5h :10000`, `HTTP :8080`, `Direct`), Remote DNS (`proxy_dns` + `-n`), Concurrency (`--min-parallelism`), Max Retries (`--max-retries`), optional authentication, and non-blocking live proxy handshake testing.
- **Automatic URL Target Normalization:** Paste full URLs like `https://github.com/termux/termux-docker` and RustMap extracts `github.com` automatically while preserving valid Nmap targets (CIDR ranges, IP ranges, IPv6).
- **Proxy-Safe Flag Adaptation:** Automatically converts raw-socket flags (`-sS`, `-sU`, `-A`, `-O`, `--traceroute`, ICMP pings) to proxy-compatible TCP connect scans (`-sT -Pn`) when proxying is enabled.

## Build & Run

```bash
cd rustmap
npm install
npm run build
cd src-tauri
cargo test
cargo build --release
./target/release/rustmap
```

Requires `nmap` (and `proxychains4` on `PATH` or `~/.local/bin` for proxied scans).
