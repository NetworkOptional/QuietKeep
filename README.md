# QuietKeep

Standalone desktop app for Debian 13, Ubuntu and Windows 11 that keeps the Linux hosts in a small to medium homelab patched and monitored. It runs entirely on the local machine with no external server, no account and no telemetry.

## Status

**Release candidate.** QuietKeep v1.0.0-rc.7 is feature complete for the 1.0.0 release and is being soaked on a live homelab before the final tag. The final v1.0.0 is expected roughly two weeks after the most recent release candidate, provided that candidate runs cleanly with no security fixes needed; any security fix ships as a new candidate and restarts the soak. Download the `.deb` or the Windows setup from the [v1.0.0-rc.7 release](https://github.com/NetworkOptional/QuietKeep/releases/tag/v1.0.0-rc.7) or build from source.

QuietKeep manages hosts through a small agent installed on each one. There is no SSH access, no passwords and no shared keys: the app and every agent prove their identity to each other with their own keys over an encrypted connection. Releases before 1.0 used SSH keys during development; that transport is gone.

**Linux hosts only:** QuietKeep runs on Linux or Windows 11, but it scans and patches Linux hosts only: Debian, Ubuntu, Kali, Proxmox and Arch. It does not patch Windows computers, including the one it runs on. Windows patching is planned for a build after the 1.0.0 release.

## Features

- Host list with CSV import and export in the original QuietKeep format
- Agent based management with mutual key verification, explicit fingerprint approval and one-time enrollment tokens
- In-app user guide covering installation, enrollment, patching, Docker and the security model
- Read only patch scans for apt, Kali, Proxmox and pacman hosts
- Held back apt updates (phased by Ubuntu or kept back) shown apart from installable ones
- Host telemetry charts for load, memory, root disk and uptime
- Confirmed patching and rebooting through an exact command sudoers rule the agent installer writes
- Docker inventory with release tracking, pin moves, `.env` tag updates, moving `docker run` containers to compose and confirmed compose updates
- CISA KEV catalog with offline search, downloaded only after you allow it
- Fixed version checks from OSV for Debian, Ubuntu, Kali, Parrot and Proxmox hosts
- Scheduled background scans from the tray, off by default
- Inform only update awareness: a manual or scheduled check tells you when a newer release exists, never downloads anything and requires your explicit network approval before the first request
- Agent versions shown per host, so stale agents are visible at a glance
- Compose file access guidance: scans detect unreachable or unwritable compose files and show the exact host computed commands that repair them
- Panels you can hide and reorder
- System, light and dark themes

## Known issues

- The Windows installers are not code signed yet, so Windows SmartScreen may warn about them.
- The dashboard is still being worked out. What it shows and how it is arranged will change after 1.0.0.

## Planned features

- Windows patching, planned for a build after the 1.0.0 release
- Wider distribution coverage, with Red Hat, Fedora and Gentoo under consideration

## Getting started

1. Install QuietKeep on your desktop or laptop.
2. Install the agent on each Linux computer you want to manage: copy `quietkeep-agent-install-VERSION.tar.gz` to the host, unpack it and run `sudo sh install-agent.sh`. The installer prints the agent fingerprint and a one-time enrollment token.
3. In QuietKeep, add the host, verify its fingerprint against what the installer printed, trust it and enroll with the token.

The in-app Guide walks through every step in detail, including what the installer changes on the host and how to undo it. The same guide ships as [USERGUIDE.md](USERGUIDE.md) so you can read it before installing anything.

## Screenshots

The hosts and addresses below are made up examples.

**Dashboard:** host counts, recent activity and 24 hour telemetry for every trusted host.

![Dashboard](docs/screenshots/01-dashboard.png)

**Hosts:** key verification, enrollment and CSV import and export.

![Hosts](docs/screenshots/02-hosts.png)

**Patches:** pending and security updates, reboot state and confirmed patching.

![Patches](docs/screenshots/03-patches.png)

**Docker:** containers by compose project with release tracking.

![Docker](docs/screenshots/04-docker.png)

**Settings:** scheduled scans, panels you can hide and reorder and project links.

![Settings](docs/screenshots/05-settings.png)

**Dark mode:** system, light or dark.

![Dark mode](docs/screenshots/06-dark.png)

## Security model

- QuietKeep opens no listening port. It only connects out to hosts you add.
- Every connection is encrypted end to end and both sides prove their identity with ed25519 keys. There are no passwords and no shared secrets anywhere in the system.
- It never trusts an agent key on its own. You approve each fingerprint, and a changed key blocks the connection until you approve it yourself.
- Enrollment is one time and one direction: the agent learns the key of this one copy of QuietKeep and answers nobody else. The token is destroyed on use.
- The agent understands only a fixed list of requests such as scan, patch or update a container. There is no way to make it run an arbitrary command.
- The agent runs as its own unprivileged system user. Root access is limited to the exact patching commands listed in `/etc/sudoers.d/quietkeep-agent`, written by the installer and validated before use.
- Scans never use sudo. Every patch, reboot, container update and download asks for confirmation first.
- Nothing about your hosts is ever sent anywhere. The only internet contact QuietKeep ever makes is downloading the public CISA and OSV vulnerability lists, and only after you allow it.

## Data

QuietKeep keeps its database, keys and settings in its own folder under your user account and nothing outside it. Every install makes its own random identity key on first start. No key ships in the source code or in any package, and no two installs share one.

## Building

QuietKeep is a Rust workspace. Build it with `cargo tauri build` from `crates/quietkeep`, which also makes a `.deb` in `target/release/bundle/deb/`. On Windows it makes a setup `.exe` in `target/release/bundle/nsis/` and an `.msi` in `target/release/bundle/msi/`. The agent is built as a static musl binary so the same file runs on every supported distribution. See `CONTRIBUTING.md` for the project rules.

## Layout

| Crate | Purpose |
|---|---|
| `qk-core` | Shared domain types, validation, CSV and update parsers |
| `qk-store` | Local SQLite storage and migrations |
| `qk-net` | Key identities, encrypted transport and verification |
| `qk-proto` | The fixed request and response shapes the agent understands |
| `qk-agent` | The host agent and its installer support |
| `qk-collect` | Package and Docker collectors, patch and reboot actions |
| `qk-intel` | CISA KEV catalog, OSV fixed versions and host matching |
| `quietkeep` | Tauri 2 desktop shell, tray and scheduler |
| `qk-ui` | Rust/WebAssembly user interface (Leptos) |

## How this project is made

QuietKeep is designed and maintained by Dennis Ayotte. He decides what it does and how it works, tests every build on his own homelab and approves every change before it is published. Devin, an AI software engineer from Cognition, assists with development, testing, screenshots and opening requests.

## License

Copyright (C) 2026 Dennis Ayotte

QuietKeep is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License or (at your option) any later version. See [LICENSE](LICENSE).

Network Optional™ is a trademark of Dennis Ayotte. U.S. Trademark Application Serial No. 50280315 is pending.
