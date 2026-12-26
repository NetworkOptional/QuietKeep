# Changelog

QuietKeep follows semantic versioning. Versions below 1.0.0 are pre-release builds of the Rust rewrite.

## 1.0.0-rc.7

- Update checks now require explicit network approval before the first check runs, manual or automatic. The consent dialog explains exactly what leaves the machine, approval can be withdrawn at any time and withdrawing turns automatic checks off.
- The user guide documents where update alerts appear: a note in the sidebar visible on every screen.
- The compose access remediation now installs the acl package first when the host lacks it, since minimal cloud images ship without setfacl.

## 1.0.0-rc.6

- Compose file backups now live in the agent's own backup directory instead of beside the compose file, so updates no longer need write permission on the project directory, only on the file itself.
- The scan probe is path-aware: it detects directories that block traversal, such as private home directories, and computes the exact remediation commands on the host, including targeted ACL grants. The Docker page and update errors show those commands.
- The agent package is now versioned by name, such as quietkeep-agent-install-1.0.0-rc.6.tar.gz.

## 1.0.0-rc.5

- New update awareness on the Settings page: a manual Check now button plus optional daily or weekly automatic checks, off by default. When a newer release exists a note appears in the sidebar with a link to the release page. The check informs only; it never downloads or installs anything, and the reasoning is documented in the guide.
- The user guide gains an agent update answer and an update check answer.

## 1.0.0-rc.4

- Compose file permission errors now open a centered red dialog with the remediation command instead of a toolbar notice that was easy to miss.
- The scan-time compose file warning on the Docker page is now red.

## 1.0.0-rc.3

- Docker scans now probe whether the agent can write each compose file and the Docker page names the exact file with the one-time fix command before an update is attempted.
- Update errors for unwritable compose files now include the exact remediation command.
- The user guide gains a compose file permissions answer explaining guided delegation and why sudo and docker daemon write alternatives were rejected.

## 1.0.0-rc.2

- Hosts can be selected with checkboxes and deleted in batches from the hosts page.
- A delete all hosts option removes the whole fleet after a typed confirmation.
- Dependency updates: sha2 0.11.3.

## 1.0.0-rc.1

First release candidate for 1.0.0.

- The SSH transport is removed entirely. Hosts are managed only through the quietkeep agent: mutual ed25519 key verification, one-time enrollment tokens and an exact command sudoers rule. There are no passwords and no shared keys anywhere in the system
- All Docker write operations now run through the agent: compose updates, image tag edits, moving containers to compose, rollback cleanup and image removal
- New in-app user guide covering installation, enrollment, patching, Docker and the security model, also shipped as USERGUIDE.md
- The agent answers only the enrolled copy of QuietKeep and understands a fixed list of requests with no arbitrary command operation

## 0.16.6

- Hosts can be edited in place from the Hosts page: name, address, SSH user, package manager and the patching and Docker flags. The trusted key, access and scan history are kept, so a rename or address change no longer means deleting the host and starting over
- Fixed the Docker cleanup count not clearing after images were removed. The row did not repaint when only the count changed, so the button kept showing the old count until the next scan

## 0.16.5

- Docker scans now count the images no container uses. The cleanup button shows the count and the warning color when images can be removed and it is disabled when a scan found nothing to remove, mirroring how autoremove works on the Patches page. The count refreshes after removal
- Trusted hosts can verify their key again. Before, a changed host key blocked scans with no way to approve the new key short of deleting the host. Hosts whose access already works skip the access setup after trusting the new key
- The telemetry card refreshes itself every minute, so samples collected by later scans appear without revisiting the page

## 0.16.4

- The Settings About panel now links to the QuietKeep GitHub repository and project website

## 0.16.3

Security update.

- p521 is updated to 0.14.1, which fixes RUSTSEC-2026-0662. QuietKeep generates Ed25519 keys and does not use the affected prehash signing API, but the vulnerable crate was present in 0.16.2
- base64, rand, russh, rusqlite, ureq and windows-sys are updated to current compatible versions
- The checksum file is now `quietkeep_0.16.3_SHA256SUMS.txt`, so a browser cannot confuse it with a checksum file from another release

## 0.16.2

- The app ID is now `com.networkoptional.quietkeep`. On first start, QuietKeep copies its database, access key and cached security data from `dev.quietwire.quietkeep` and leaves the old folder as a backup. The database copy uses SQLite's online backup API, so a live WAL database is copied consistently
- The SSH key passphrase is reused from the old keyring entry and copied to the Network Optional entry when the keyring accepts the write. The old entry is left in place
- Project links and package metadata now use Network Optional and networkoptional.com

## 0.16.1

Windows 11 support.

- A per-user setup `.exe` and an `.msi` for Windows 11. The setup needs no admin rights
- On Windows the passphrase for QuietKeep's SSH key is kept in Windows Credential Manager. QuietKeep never keeps its SSH key unencrypted on Windows. If Credential Manager cannot be used, QuietKeep shows an error and does not start
- Set up access works with the Windows OpenSSH Authentication Agent
- CVE pages open in the default browser on Windows too
- With the System theme on a light desktop, status banners now use the darker light theme colors, so the text is easy to read. The amber note on Docker rollback copies kept for 30 days is also readable in the light theme

## 0.16.0

First beta. The code is the same as 0.15.1.

- QuietKeep moves from alpha to beta. Versions 0.15.1 and earlier were alpha builds
- This release has a `.deb` for Debian 13 and Ubuntu on GitHub, with a `SHA256SUMS` file

## 0.15.1

Security update.

- The bundled SQLite is updated through rusqlite 0.43, which fixes RUSTSEC-2026-0459
- cookie 0.18.3, curve25519-dalek 5.1.0 and url 2.5.9 fix RUSTSEC-2026-0594, RUSTSEC-2026-0620 and RUSTSEC-2026-0592
- Tauri is updated to 2.13, which drops the unsound glib 0.18 (RUSTSEC-2024-0429)
- On Linux the open and save dialogs are now the desktop's own file picker
- The CodeQL workflow pins every action to a commit
- A cargo-deny policy checks crate sources, licenses and advisories

## 0.15.0

- Security: a "Version checked on N of N hosts" line shows how many saved hosts are compared with the fixed versions and says why any host is not
- Patches: Last scan now counts up while the page is open, and the page reloads its data every 30 seconds without contacting any host
- Settings: scheduled scans can run every 5, 15 or 30 minutes. Scans stay read only and only read each host's local package state
- Scheduled scans add to the activity log only when a host's updates, reboot state or scan error change

## 0.14.0

- Security: Kali hosts are now version checked against Debian testing and Parrot 7 hosts against Debian 13, with Debian testing as a fallback for newer Parrot kernels
- Security: Proxmox VE and Proxmox Backup Server kernels are now version checked. Scans read the running kernel's changelog without sudo. A CVE the changelog names counts as fixed. Otherwise the Ubuntu kernel it is built on is compared with Ubuntu's fix
- Security: only the running Proxmox kernel is checked. Older installed kernels are cleanup for Autoremove, not exposure
- Security: when upstream has a fix that Kali, Parrot or Proxmox does not offer yet, the host shows "Waiting on Kali", "Waiting on Parrot" or "Waiting on Proxmox" instead of Patch
- Click Scan trusted hosts once after upgrading so Proxmox hosts record their kernel changelog

## 0.13.1

- Fix: on hosts that use sudo-rs, such as Ubuntu 26.04, QuietKeep did not recognize its own sudoers rule and kept asking to install it

## 0.13.0

- Patches: Install held installs updates apt keeps back because they need new packages, such as new kernels, using apt-get dist-upgrade. The button is amber and shows how many are waiting
- Patches: Autoremove removes packages that are no longer needed, such as old kernels. Scans count them so the button shows how many
- Patches: Reboot is red when a reboot is needed
- Patches: when a host's sudoers rule is missing or older than the current one, type the sudo password once and Install rule updates it. The password is never stored
- Fix: the sudoers check no longer reports a command as allowed when sudo would still ask for a password
- Long running work now shows an amber status banner

## 0.12.1

- Security: findings the distribution rates unimportant, such as an OpenSSH bug that only affects builds without PAM, are labeled "Rated unimportant" and hidden by default instead of shown as No fix yet
- Security: Patch on Patches page opens Patches with only the hosts that need the fix, where Patch or Patch all installs it
- Security: CVE details have Debian tracker and Ubuntu tracker buttons that show each release's status
- Click Update fixed versions once after upgrading to pick up the urgency ratings

## 0.12.0

- Security: Check fixed versions looks up the Debian and Ubuntu security tracker records for the catalog CVEs at api.osv.dev, after asking permission. Only public CVE IDs are sent
- Affecting your hosts now lists a Debian or Ubuntu host only when its installed version is older than the fixed version, or when no fix is released yet. Each CVE shows the installed version, the fixed version and whether the update is ready to install
- Hosts without tracker data, such as Kali, Arch, Proxmox kernels and container images, are hidden by default and shown as not version checked
- Patch scans now record source packages and the OS release so versions can be compared

## 0.11.0

- Security: Affecting your hosts lists known exploited vulnerabilities for software installed on the hosts saved in QuietKeep, grouped by product. Click a product to see its CVEs and click a CVE for details
- It follows the host list: new hosts are checked after their first patch scan and removed hosts drop out
- By default it shows only products with a pending update on the matched hosts, which are the ones to patch first
- Patch scans now also record installed packages (read only, no sudo)

## 0.10.0

- Docker: database containers with a new major release get a Details button. It explains why there is no one click upgrade, how a safe upgrade works and how long the current PostgreSQL version gets security fixes
- Docker: Snooze until next major hides that notice until a newer major release appears
- Docker: Clean up images on each host lists images no container uses, including stopped rollback copies, with their size. Only the images you select are removed with docker image rm. Volumes and containers are never touched
- Docker rows now refresh when only their update state changes

## 0.9.0

- Even spacing between sections on every page. The access key on Settings has its own section
- Security: click a CVE to see its description, required action and dates, with buttons that open its NVD or CVE.org page in your browser
- Hosts: Add host adds a single host. The OS column shows the release a host reports, such as Debian 13, Ubuntu 26.04 LTS or Proxmox VE 9.0. The SSH user moved into the host name tooltip
- Patches: filter hosts by operating system. Patch all installs updates on every host in the view one at a time after one confirmation and never reboots

## 0.8.1

- Rollback copies are listed under each host's table instead of inside it, with how long ago they stopped and a Remove button. After 30 days QuietKeep highlights them and asks whether to remove them. Removing a copy never touches data volumes
- When a registry cannot be reached or limits requests, QuietKeep keeps the last known result instead of showing Unknown
- Fewer registry requests for images with very large tag lists, which avoids ghcr.io rate limits

## 0.8.0

- Move pin: an image pinned to an older build can be pointed at the newest build of its tag, with a backup of the compose file
- Image tags set through a `.env` variable (such as Immich's `IMMICH_VERSION`) are updated in the `.env` file, after a backup
- Move to compose: a container started with `docker run` can be moved to a compose file built from its current settings. The preview hides environment values, settings QuietKeep cannot copy block the move, and the original container is kept stopped for rollback. If the new container does not start, the original is started again
- Stopped rollback copies show Kept for rollback instead of update actions
- Table row lines no longer break next to empty action cells

## 0.7.0

- Docker release tracking: with your permission QuietKeep reads tag lists and digests from the registries your images come from (Docker Hub, ghcr.io, quay.io, codeberg.org and others). It never logs in or pulls. A new release of the same kind of tag shows as "v0.13.4 available"
- Update to a new release: QuietKeep backs up the compose file, changes the one image line and then pulls and recreates the project
- Major releases are flagged. Database images (PostgreSQL, MySQL, MariaDB, MongoDB) never get a one click major upgrade because their data needs a migration
- Pinned images show whether the pin is still the newest build of its tag or has fallen behind
- Containers not started with docker compose show Update by hand instead of a button
- Results are cached for three hours and Docker Hub rate limits are explained, so scheduled scans stay within Docker Hub's hourly limit
- Rust 1.82 or newer is required to build

## 0.6.1

- Docker: each host is its own bordered card with a colored header, and columns line up across hosts
- Docker: images pinned to a digest show Pinned, and Unknown now explains why on hover (docker buildx missing, locally built image or registry unreachable)
- Patches and Docker: the status line is a colored banner with a spinner while work runs, then green, amber or red when it finishes

## 0.6.0

- APT and Kali scans detect updates that `apt upgrade` holds back, either phased by Ubuntu or kept back for new dependencies. They show as "+N held" next to the pending count, are labeled in Details with an explanation and no longer count as patchable, so Patch is not offered for updates it cannot install

## 0.5.1

- Patches panel: Patch is amber when updates are pending and Reboot is amber when a reboot is needed. Both are disabled when there is nothing to do, and disabled buttons are clearly grayed out with a tooltip
- Set up access explains a read-only disk in plain words, does not rewrite ~/.ssh permissions that are already correct and clears an old error when you switch login method

## 0.5.0

- Set up all hosts: one approval trusts each reachable host's key and installs QuietKeep's key with your SSH key, with a result for every host
- Hosts where QuietKeep's own key works show Access ready instead of Set up access

## 0.4.2

- Set up access is one approval step: the fingerprint check no longer shows commands to run, and an optional detail covers checking it yourself
- Toolbar Access key button renamed to Show public key

## 0.4.1

- Hosts that are not set up yet show a Set up access button that verifies the host key and then installs QuietKeep's key
- Deleting a host requires typing its name to confirm

## 0.4.0

- Set up access can log in with your own SSH key through your ssh-agent, for hosts that only accept key logins. A password is only asked for as the sudo password when installing the sudoers rule
- QuietKeep's SSH key is encrypted, with its passphrase kept in the desktop keyring (GNOME Keyring or KWallet). Existing keys are encrypted in place on first start
- Shows a "QuietKeep was updated" banner with a Restart button after the package is upgraded while the app is running
- Panels section in Settings: show, hide and reorder sidebar panels

## 0.3.1

- Licensed under GPL-3.0-or-later
- Package shows the author, license and app name in software centers (AppStream metadata and Debian copyright file)

## 0.3.0

- Set up access button: enter a host password once and QuietKeep installs its key and optional sudoers rule. The password is never stored
- Hosts logged in as root run patch and reboot commands without sudo
- Remove button renamed to Delete host
- Host telemetry on the dashboard: load, memory, root disk and uptime with 24 hour and 7 day charts

## 0.2.0

- Package renamed to `quietkeep`
- About section in Settings with version, build, data folder and access key
- Patch scans for apt, Kali, Proxmox and pacman hosts
- Confirmed patching and rebooting through an exact command sudoers rule
- Docker inventory, image update checks and confirmed compose updates
- CISA KEV catalog with download permission and offline search
- Scheduled background scans and a tray scan action

## 0.1.0

- Tauri 2 desktop shell with tray, themes and single instance
- Host list with CSV import and export
- SSH host key pinning and app owned access key
