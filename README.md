<p align="center">
  <img src="docs/assets/banner-v1.svg" alt="TeleSense by Lustresense" width="100%" />
</p>

<p align="center">
  <strong>Pure-Go multi-harness platform with a smart &amp; persistent agent workflow.</strong><br/>
  Control <code>Claude Code</code>, <code>Codex</code>, <code>Gemini</code>, <code>OMP</code>, <code>AGY</code> &amp; custom coding CLIs straight from Telegram. One shared memory, fail-closed approvals, zero bloat.
</p>

---

## Why TeleSense?

If you run more than one AI coding subscription (for example Antigravity alongside Claude Code, or Antigravity alongside OMP, Codex, and Gemini), you already know the friction: every CLI is great at what it does, yet each one traps your history, prompts, and project context inside its own terminal silo.

[Hermes Agent](https://github.com/NousResearch/hermes-agent) by Nous Research showed how powerful a persistent, self-learning agent workflow feels when it lives inside Telegram (shared memory, adaptive learning, forum topics, cron jobs, project notes, and interactive approvals). Because Hermes is built first as a general-purpose agent workflow, heavy day-to-day coding still feels sharper inside dedicated coding CLIs.

**TeleSense gives you both in one place.** Keep the smart & persistent Hermes-style workflow while plugging in your own coding CLI subscriptions underneath. Switch harnesses mid-project with a single command (`/omp`, `/agy`, `/claude`, `/codex`, `/gemini`), carry one shared `hub.db` and memory layer across every engine, and approve risky tool calls from your phone before they execute.

### Why Telegram?

- **30-second setup, zero friction:** Creating a bot token with `@BotFather` requires no app review, no webhook domain, no paid messaging gateway, and no complex OAuth dance.
- **Built for multi-project engineering:** Native Forum Topics map cleanly to separate workspaces, while inline buttons make `PreToolUse` confirmations and `/stop` controls instant.

### Current Scope & Support Status (`v0.0.1`)

- **Channel Support:** TeleSense currently supports **Telegram only** as its messaging interface. The core brain, persistent memory, and multi-harness orchestration layer are decoupled from the transport so additional channels can be added cleanly later.
- **Tested Harnesses:** Live-tested end-to-end on **OMP** and **Antigravity (`agy`)**, including seamless live engine switching (`/omp` <-> `/agy`) with shared context, model scoping, and native prompt sync. Built-in drivers for **Claude Code**, **Codex**, and **Gemini CLI**, plus **1-Click Auto-Rakit** TOML drivers for custom CLIs, are included and ready to calibrate.

## What You Get

- **Pure Go, Zero External Runtime (`CGO_ENABLED=0`):** Compiles into standalone binaries for `linux/amd64`, `linux/arm64`, and `windows/amd64`, running at ~18 MB RAM on Linux systemd.
- **Multi-Engine Harness Routing:** Switch engines per Telegram forum topic or globally (`/omp`, `/agy`, `/claude`, `/codex`, `/gemini`, `/model`, `/model list <filter>`) with strict per-engine model scoping.
- **Native Windows Setup Wizard (Zero `C:` Trash):** `telesense-setup-windows-amd64.exe` lets you pick any install directory (defaulting to `D:\TeleSense` when `D:` exists) and co-locates all binaries plus `.telesense\` inside that folder, writing zero TeleSense files to `C:\Users\` or `AppData`.
- **Unified SQLite Hub (`hub.db`):** WAL-mode SQLite database with `sessions`, `messages` + FTS5 full-text search, `delegations`, `pending_approvals`, `cron_jobs`, and `kv_meta`.
- **Live 4-File Memory Mirror:** Synchronizes `SOUL.md` (32 KB), `RULES.md` (32 KB), `memories/USER.md` (1,375 chars), and `memories/MEMORY.md` (2,200 chars) across Telegram, Web Console, and native CLI hooks (`agy` `SessionStart` hook, `omp` `APPEND_SYSTEM.md`).
- **Fail-Closed `PreToolUse` Gate:** Classifies tool calls before execution, routes risky operations to interactive Telegram confirmation buttons, and denies on timeout or error.
- **Embedded Loopback Web Console:** Binds sequentially to `127.0.0.1:18790..18799` with persistent global password lock (salted 100k-round SHA-256, brute-force lockout, 30m idle autolock), `HttpOnly; SameSite=Strict` cookies, strict Host/Origin checks, and On-Device vs Remote mode switching.

## System Architecture

<p align="center">
  <img src="docs/diagrams/architecture.svg" alt="TeleSense System Architecture" width="100%" />
</p>

## Windows Portable Layout (Zero `C:` Trash)

<p align="center">
  <img src="docs/diagrams/portable-windows-layout.svg" alt="Windows Portable Directory Layout" width="100%" />
</p>

TeleSense resolves its data directory in strict order:
1. `TELESENSE_HOME` environment variable (if set).
2. Portable marker `<exeDir>/telesense.home` or co-located `<exeDir>/.telesense` next to the running binary.
3. Fallback to OS user home `~/.telesense`.

On Windows, the native Setup Wizard writes `telesense.home` pointing to `.telesense` inside your chosen install folder (for example `D:\TeleSense\.telesense`), so `telesense.exe`, `telesense-app.exe`, startup entries, and Auto-Rakit temp workspaces stay completely off `C:`.

## Policy Gate and Session Lifecycle

<p align="center">
  <img src="docs/diagrams/security-session-flow.svg" alt="PreToolUse Policy Gate and Session Lifecycle" width="100%" />
</p>

## Quick Start

### Windows (Native Setup Wizard)

1. Download **`TeleSense-Setup-v0.0.1-windows-amd64.exe`** from the [Releases](https://github.com/lustresense/telesense/releases/tag/v0.0.1) page.
2. Double-click it, pick your target directory (e.g. `D:\TeleSense` or `E:\TeleSense`), and click **Install**.
3. Click **Selesai**: TeleSense starts in the system tray with its own icon and immediately opens the local Web Console (`http://127.0.0.1:18790/ui`) to set your global password, connect your `@BotFather` token, and pair Telegram.

### Linux (Build from Source)

Requires Go 1.24+ (Pure Go, `CGO_ENABLED=0`):

```bash
make release
```

This builds stripped binaries and `dist/SHA256SUMS.txt`:
- `dist/telesense-linux-amd64`
- `dist/telesense-linux-arm64`
- `dist/telesense-windows-amd64.exe`
- `dist/telesense-app-windows-amd64.exe`
- `dist/telesense-setup-windows-amd64.exe`

Install and run as a systemd user service:

```bash
install -m 755 dist/telesense-linux-amd64 ~/.local/bin/telesense
telesense calibrate
telesense service install
```

Check health with `telesense doctor`.

## Telegram Commands

- `/status` : Active engine, model, session, RAM, and gateway status
- `/omp`, `/agy`, `/claude`, `/codex`, `/gemini` : Switch engine for the current topic
- `/model` / `/model list <filter>` / `/model <id>` : Inspect or change engine-scoped model
- `/new` : Start a fresh session in the active engine
- `/stop` : Cancel an in-flight turn immediately
- `/reset` : Finalize and absorb the current TeleSense session
- `/start <code>` : Pair owner Telegram account during first-run setup

## Verification

```bash
gofmt -w .
go vet -mod=readonly ./...
go test -race -count=1 -mod=readonly ./...
```

> Note: When running `go test ./cmd/telesense` on a host with a live `telesense.service`, tests isolate `TELESENSE_HOME` to temporary directories so they do not touch the live daemon.

## License

Apache License 2.0. See [LICENSE](LICENSE).
