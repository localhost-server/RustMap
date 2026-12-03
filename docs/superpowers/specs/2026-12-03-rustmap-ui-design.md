# RustMap — Modern Tauri v2 UI Design

**Date:** 2026-12-03
**Branch:** `feat/rustmap-ui`
**Repository:** `localhost-server/RustMap` (`rustmap/` directory)

## Intent & Scope

Build **RustMap**, a modern, fast dark-themed desktop UI in **Tauri v2** (Rust backend + Vite/TypeScript frontend) replacing Zenmap's dated GTK 3 interface, while keeping `nmap` + `proxychains4` as the scanning engine for Phase 1. The Rust backend is structured cleanly behind modular engine boundaries so a native Rust `tokio` async proxy scanner can be dropped in for Phase 2 without modifying the UI.

## Goals

- Modern dark desktop UI: Target input with instant URL-to-host auto-normalization, Scan Profile selector, live editable Command bar, Scan/Stop controls.
- First-class Proxy bar: Enable toggle, `SOCKS5` / `HTTP` / `SOCKS4` switcher (with quick presets), Host, Port, Concurrency (`--min-parallelism`), Max Retries (`--max-retries`), Remote DNS (`proxy_dns` + `-n`), optional Auth popover, and live non-blocking `Test` pill.
- Rich live scan workspace:
  - Left sidebar: Hosts & Scan History (persisted locally, clickable to inspect or delete).
  - Right tabs: **Live Output** (streaming terminal), **Ports / Services** (searchable, filterable table with state badges), **Host Details** (status, addresses, OS, scripts), and **Topology** (clean SVG host-port map).
- Full feature parity with our upgraded Zenmap proxy & URL features, validated by `cargo test` unit tests and live proxied scan verification.

## Non-Goals (Phase 1)

- Rewriting Nmap's packet/service/NSE engine in Rust (Phase 2).
- Bundling `.deb` / AppImage installers (native release binary + `~/.local/bin/rustmap` launcher is sufficient for Phase 1).

## Architecture

```text
rustmap/
├── package.json / vite.config.ts / index.html
├── src/                      # Modern dark TypeScript + CSS frontend
│   ├── main.ts               # State management, Tauri IPC, event listeners
│   ├── types.ts              # Shared TypeScript interfaces matching Rust structs
│   ├── styles.css            # Modern dark slate/cyan theme
│   └── topology.ts           # Clean SVG host/port topology renderer
└── src-tauri/                # Rust Tauri v2 backend
    ├── Cargo.toml / tauri.conf.json / build.rs
    └── src/
        ├── target.rs         # URL-to-host normalizer (CIDR/IPv6/range-safe)
        ├── proxy.rs          # Proxy settings, persistence, validation, handshake test, proxychains4 config, flag sanitizer
        ├── profiles.rs       # Built-in Zenmap-equivalent + Proxy scan profiles
        ├── xml_parser.rs     # Nmap -oX XML parser -> structured Hosts/Ports/Services
        ├── scanner.rs        # Async process runner with streaming events, cancel, temp cleanup, history persistence
        ├── lib.rs            # Tauri commands & managed state
        └── main.rs           # Entry point
```
