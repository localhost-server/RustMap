# RustMap Tauri v2 UI Implementation Plan

**Goal:** Build the `rustmap/` Tauri v2 desktop application with a modern dark UI, native Rust backend bridge to `nmap` + `proxychains4`, URL auto-normalization, and full proxy controls.

**Spec:** `docs/superpowers/specs/2026-12-03-rustmap-ui-design.md`

## Tasks

- [ ] **Task 1: Scaffold `rustmap/` (Vite + TypeScript frontend + Tauri v2 Cargo project + icons)**
- [ ] **Task 2: Implement Rust core modules (`target.rs`, `proxy.rs`, `profiles.rs`, `xml_parser.rs`, `scanner.rs`, `lib.rs`) with `cargo test` unit tests**
- [ ] **Task 3: Build modern dark frontend (`index.html`, `src/styles.css`, `src/types.ts`, `src/topology.ts`, `src/main.ts`) and verify `npm run build`**
- [ ] **Task 4: Compile `rustmap` Tauri binary, run `cargo test` + live proxied scan verification, install `~/.local/bin/rustmap` launcher, and push `feat/rustmap-ui` to `localhost-server/RustMap`**
