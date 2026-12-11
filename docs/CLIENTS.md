# Desktop clients (Windows, macOS)

Status: preview. The installers are unsigned (see below); always check the SHA-256 checksum first.

## Downloads and checksums

The installers are built in CI (`.github/workflows/clients.yml`) and published as
GitHub release assets on `client-v*` tags, together with `SHA256SUMS.txt`:

| File | Platform |
|---|---|
| `FindMichi-<version>-x64.msi` | Windows 10/11, x64 |
| `FindMichi-<version>-arm64.msi` | Windows 11, ARM (built, not run in CI) |
| `FindMichi-<version>.dmg` | macOS 12+, Intel and Apple silicon (contains the installer pkg) |
| `FindMichi-<version>-windows-<arch>-portable.zip` | Windows, no installer (secondary) |

The installers are **unsigned**: Windows SmartScreen and macOS Gatekeeper warn
about them. Verify the SHA-256 checksum first:

```powershell
Get-FileHash .\FindMichi-0.5.0-x64.msi -Algorithm SHA256        # compare with SHA256SUMS.txt
```

```sh
shasum -a 256 FindMichi-0.5.0.dmg                                # compare with SHA256SUMS.txt
```

Nothing in the clients phones home: there is no telemetry, no update check and
no built-in server. The client talks only to the server you pair it with.

## Windows

1. Double-click the `.msi` (a UAC prompt appears). SmartScreen may say "Windows
   protected your PC": choose **More info → Run anyway** (only if the checksum matched).
   Silent install: `msiexec /i FindMichi-0.5.0-x64.msi /qn`.
2. The installer puts the program in `C:\Program Files\FindMichi`, registers the
   `FindMichi` service (waiting for pairing), adds a Start-menu entry **FindMichi** and
   starts the tray icon at every sign-in. Start it now from the Start menu.
3. Click the tray icon → **Open FindMichi**. The window shows "Pair this device":
   enter your server address (`https://vpn.example.org`) and the pairing code from
   the panel (**Native devices → New pairing code**). The tunnel connects at once.
   Command line alternative (any terminal): `findmichi.exe pair https://vpn.example.org CODE`.
4. The tray offers Connect/Disconnect, Internet exit, Kill switch and the window
   (dark/light follows the Windows theme).

What runs where:

* The `FindMichi` Windows service (LocalSystem, auto start, restarts on failure)
  owns the Wintun adapter `findmichi`, routes, DNS and firewall filters.
* The tray runs as you. It talks to the service only over the named pipe
  `\\.\pipe\findmichi` (SYSTEM and Administrators full; interactive users may send the
  fixed command set, and may pair the device **only while it is not paired yet**;
  stopping the service is not possible over the pipe).
* Configuration and device key: `%ProgramData%\FindMichi` (SYSTEM and Administrators only).

Kill switch: Windows Filtering Platform filters in a dynamic session owned by the
service. Everything outside the tunnel is blocked except the server itself, loopback,
DHCP and IPv6 neighbour discovery. **LAN access is blocked while the kill switch is
on** (turn it off to reach local devices). If the service crashes the filters
disappear with it; the service manager restarts it within seconds and they are
re-applied.

**Uninstall**: Settings → Apps → FindMichi → Uninstall, or
`msiexec /x FindMichi-0.5.0-x64.msi /qn`. This stops the tray, removes the service and
the Wintun adapter, restores routes and DNS, removes the firewall filters
(`findmichi.exe teardown --purge`, which includes `cleanup --all`) and deletes the device
key and configuration. Then revoke the device in the panel. Upgrading to a newer MSI keeps
the pairing.

The portable zip contains the same files plus `install.ps1` / `uninstall.ps1` for use
from an elevated PowerShell without the installer.

## macOS

1. Open the `.dmg`, then double-click `FindMichi.pkg`. Gatekeeper says it cannot
   verify the developer: **right-click the pkg → Open → Open**, or System Settings →
   Privacy & Security → **Open Anyway**, or in Terminal
   `xattr -d com.apple.quarantine ~/Downloads/FindMichi-0.5.0.dmg` before opening it.
   Only do this if the checksum matched.
2. The installer adds `/Applications/FindMichi.app` (menu-bar icon, starts at login),
   `/usr/local/bin/findmichi` and the `com.findmichi.client` launchd daemon (waiting for pairing).
3. Click the menu-bar icon → **Open FindMichi**, enter the server address and the pairing
   code (**Native devices → New pairing code**). Or: `sudo findmichi pair https://vpn.example.org CODE`.

* The daemon (root) owns the `utun` interface, routes, DNS (via `networksetup`,
  originals saved) and the pf anchor `com.apple/250.FindMichi`.
* The menu-bar app runs as you and uses `/var/run/findmichi/findmichi.sock` (root:admin,
  0660), so only administrator accounts can control the tunnel. Stopping the daemon needs `sudo`.
* Configuration and device key: `/Library/Application Support/FindMichi` (root only).

Kill switch: pf blocks everything outside the tunnel except the server, LAN (if allowed)
and DHCP; DNS (port 53) is only allowed through the tunnel. The pf rules **stay in place
if the daemon crashes** (fail closed); launchd restarts the daemon.

**Uninstall**: double-click `Uninstall FindMichi.command` in the dmg (right-click → Open the
first time), or `sudo /usr/local/share/findmichi/uninstall.sh` (`--keep-data` keeps the
device key). It removes the app, the daemon, routes, DNS, pf rules and the device key.
Then revoke the device in the panel.

## The FindMichi window

"Open FindMichi" in the tray serves a small page on `127.0.0.1` on a random
port behind a random 256-bit token, opened in your browser. It shows status
the pairing form (while unpaired) and the same switches, follows the system day/night mode (with a manual
toggle) and only accepts requests carrying the token, the exact Host and a
same-origin `Origin` header.
